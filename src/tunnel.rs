use crate::config::WgConfig;
use crate::dpi_cover::CoverEngine;
use crate::packet::{
    build_ipv4_udp, build_ipv6_udp, is_cloudflare_warp_ip, is_warp_connected_packet,
    is_warp_handshake_init, parse_ip_udp,
};
use boringtun::noise::errors::WireGuardError;
use boringtun::noise::{Tunn, TunnResult};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::io::RawFd;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouterMode {
    /// Phase 1: All WARP packets go exclusively through boringtun; Direct is locked out.
    BootstrapTunnel,
    /// Phase 2: Traffic migrated to Direct, boringtun kept warm in RAM for Fast Failback.
    MigratedStandby {
        entered_at: Instant,
        last_direct_rx: Option<Instant>,
        direct_rx_count: u32,
    },
    /// Phase 3: Direct path verified; boringtun dropped from RAM and wg_fd closed.
    DirectLockedTeardown,
}

#[derive(Debug, Clone, Copy)]
pub struct ProxySocket {
    pub app_fd: RawFd,
    pub peer_fd: RawFd,
    pub real_fd: RawFd,
    pub domain: libc::c_int,
}

pub type RealSocketFn = unsafe extern "C" fn(libc::c_int, libc::c_int, libc::c_int) -> libc::c_int;
pub type RealSendToFn = unsafe extern "C" fn(
    libc::c_int,
    *const libc::c_void,
    libc::size_t,
    libc::c_int,
    *const libc::sockaddr,
    libc::socklen_t,
) -> libc::ssize_t;
pub type RealRecvFromFn = unsafe extern "C" fn(
    libc::c_int,
    *mut libc::c_void,
    libc::size_t,
    libc::c_int,
    *mut libc::sockaddr,
    *mut libc::socklen_t,
) -> libc::ssize_t;
pub type RealSetSockOptFn = unsafe extern "C" fn(
    libc::c_int,
    libc::c_int,
    libc::c_int,
    *const libc::c_void,
    libc::socklen_t,
) -> libc::c_int;

pub struct RouterState {
    pub config: WgConfig,
    pub tunn: Option<Tunn>,
    pub wg_fd: RawFd,
    pub mode: RouterMode,
    pub started_at: Instant,
    pub last_wg_rx: Option<Instant>,
    pub connected_at: Option<Instant>,
    pub teardown_at: Option<Instant>,
    pub last_timer_tick: Instant,
    pub last_wg_attempt_at: Instant,
    pub wg_attempt: u32,
    pub max_wg_attempts: u32,
    pub handshake_retry_interval: Duration,
    pub grace_duration: Duration,
    pub wg_timeout: Duration,
    pub standby_duration: Duration,
    pub failback_timeout: Duration,
    pub min_direct_rx: u32,
    pub strict_bootstrap: bool,
    pub all_traffic: bool,
    pub log_enabled: bool,
    pub logged_first_pkt: bool,
    pub cover: CoverEngine,
    pub wg_session_locked: bool,
    pub wg_cover_sent: bool,
    pub pending_warp_packets: VecDeque<Vec<u8>>,
    pub direct_covered_fds: HashSet<RawFd>,
    pub active_warp_fds: HashSet<RawFd>,
    pub proxies: HashMap<RawFd, ProxySocket>,
    pub port_to_fd: HashMap<u16, RawFd>,
    pub fd_to_port: HashMap<RawFd, u16>,
    pub inbound_queues: HashMap<RawFd, VecDeque<(SocketAddr, Vec<u8>)>>,
    pub real_socket: RealSocketFn,
    pub real_sendto: RealSendToFn,
    pub real_recvfrom: RealRecvFromFn,
    pub real_setsockopt: RealSetSockOptFn,
}

unsafe impl Send for RouterState {}

static ROUTER: OnceLock<Mutex<Option<RouterState>>> = OnceLock::new();

pub fn get_router() -> &'static Mutex<Option<RouterState>> {
    ROUTER.get_or_init(|| Mutex::new(None))
}

pub fn init_router(
    real_socket: RealSocketFn,
    real_sendto: RealSendToFn,
    real_recvfrom: RealRecvFromFn,
    real_setsockopt: RealSetSockOptFn,
) {
    let mtx = get_router();
    let mut guard = match mtx.lock() {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    };
    if guard.is_some() {
        return;
    }

    let log_enabled = std::env::var("WARP_RAM_LOG").map(|v| v != "0").unwrap_or(true);
    let all_traffic = std::env::var("WARP_RAM_ALL_TRAFFIC")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let strict_bootstrap = std::env::var("WARP_STRICT_BOOTSTRAP")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(true);
    let grace_ms: u64 = std::env::var("WARP_RAM_GRACE_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(2500);
    let timeout_ms: u64 = std::env::var("WARP_RAM_WG_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(10000);
    let standby_ms: u64 = std::env::var("WARP_STANDBY_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(15000);
    let failback_ms: u64 = std::env::var("WARP_FAILBACK_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000);
    let min_direct_rx: u32 = std::env::var("WARP_DIRECT_MIN_RX")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(25);
    let retry_ms: u64 = std::env::var("WARP_WG_RETRY_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(750);

    let config = match WgConfig::load_default() {
        Ok(c) => c,
        Err(e) => {
            if log_enabled {
                log_msg(&format!("[warp-ram-router] disabled (config error: {})", e));
            }
            return;
        }
    };

    let af = match config.endpoint {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    let wg_fd = unsafe { real_socket(af, libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) };
    if wg_fd < 0 {
        if log_enabled {
            log_msg("[warp-ram-router] failed to create wg UDP socket");
        }
        return;
    }

    let tunn = Tunn::new(
        config.private_key.clone(),
        config.peer_public_key,
        config.preshared_key,
        config.persistent_keepalive,
        0,
        None,
    );

    let cover = CoverEngine::from_env();

    if log_enabled {
        log_msg(&format!(
            "[warp-ram-router] initialized in RAM (endpoint={}, cover_proto={}({}), cover_count={}, strict_bootstrap={}, retry={}ms, failback={}ms, min_rx={})",
            config.endpoint,
            cover.configured_proto,
            CoverEngine::proto_name(cover.configured_proto),
            cover.cover_count,
            strict_bootstrap,
            retry_ms,
            failback_ms,
            min_direct_rx
        ));
    }

    let mut state = RouterState {
        config,
        tunn: Some(tunn),
        wg_fd,
        mode: RouterMode::BootstrapTunnel,
        started_at: Instant::now(),
        last_wg_rx: None,
        connected_at: None,
        teardown_at: None,
        last_timer_tick: Instant::now(),
        last_wg_attempt_at: Instant::now(),
        wg_attempt: 1,
        max_wg_attempts: 10,
        handshake_retry_interval: Duration::from_millis(retry_ms),
        grace_duration: Duration::from_millis(grace_ms),
        wg_timeout: Duration::from_millis(timeout_ms),
        standby_duration: Duration::from_millis(standby_ms),
        failback_timeout: Duration::from_millis(failback_ms),
        min_direct_rx,
        strict_bootstrap,
        all_traffic,
        log_enabled,
        logged_first_pkt: false,
        cover,
        wg_session_locked: false,
        wg_cover_sent: false,
        pending_warp_packets: VecDeque::new(),
        direct_covered_fds: HashSet::new(),
        active_warp_fds: HashSet::new(),
        proxies: HashMap::new(),
        port_to_fd: HashMap::new(),
        fd_to_port: HashMap::new(),
        inbound_queues: HashMap::new(),
        real_socket,
        real_sendto,
        real_recvfrom,
        real_setsockopt,
    };

    // Proactive Pre-Warm: start WireGuard handshake immediately on load
    state.proactive_prewarm();

    *guard = Some(state);
    drop(guard);

    std::thread::Builder::new()
        .name("warp-ram-pump".to_string())
        .spawn(move || loop {
            let mut pollfds: Vec<(RawFd, RawFd, RawFd)> = Vec::new();
            if let Ok(g) = get_router().lock() {
                if let Some(ref st) = *g {
                    if st.wg_fd >= 0 {
                        pollfds.push((st.wg_fd, -1, -1));
                    }
                    for p in st.proxies.values() {
                        pollfds.push((p.real_fd, p.app_fd, p.peer_fd));
                    }
                } else {
                    break;
                }
            }

            let mut pfds: Vec<libc::pollfd> = pollfds
                .iter()
                .map(|&(fd, _, _)| libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                })
                .collect();

            if !pfds.is_empty() {
                unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 50) };
            } else {
                std::thread::sleep(Duration::from_millis(50));
            }

            if let Ok(mut g) = get_router().lock() {
                if let Some(ref mut st) = *g {
                    st.poll_wg_socket();
                    for (idx, &(_, app_fd, peer_fd)) in pollfds.iter().enumerate() {
                        if app_fd >= 0 && (pfds[idx].revents & libc::POLLIN) != 0 {
                            st.poll_real_fd(pfds[idx].fd, app_fd, peer_fd);
                        }
                    }
                } else {
                    break;
                }
            }
        })
        .ok();
}

impl RouterState {
    #[inline]
    pub fn is_direct(&self) -> bool {
        matches!(
            self.mode,
            RouterMode::MigratedStandby { .. } | RouterMode::DirectLockedTeardown
        )
    }

    pub fn proactive_prewarm(&mut self) {
        if self.wg_session_locked || self.wg_fd < 0 {
            return;
        }
        let mut hs_buf = [0u8; 256];
        let pkt_opt = {
            let Some(ref mut tunn) = self.tunn else {
                return;
            };
            match tunn.format_handshake_initiation(&mut hs_buf, true) {
                TunnResult::WriteToNetwork(pkt) => Some(pkt.to_vec()),
                _ => None,
            }
        };
        if let Some(pkt) = pkt_opt {
            self.last_wg_attempt_at = Instant::now();
            self.maybe_send_wg_cover(&pkt);
            let _ = self.send_wg_raw(&pkt);
        }
    }

    /// Dead-Port Eviction: closes the blocked wg_fd, opens a fresh ephemeral port,
    /// rotates to the next non-QUIC-v1 cover protocol, and retries handshake.
    pub fn rotate_wg_port_and_retry(&mut self) {
        if self.wg_session_locked || self.wg_attempt >= self.max_wg_attempts {
            return;
        }
        if self.wg_fd >= 0 {
            unsafe { libc::close(self.wg_fd) };
            self.wg_fd = -1;
        }
        let af = match self.config.endpoint {
            SocketAddr::V4(_) => libc::AF_INET,
            SocketAddr::V6(_) => libc::AF_INET6,
        };
        let new_fd = unsafe {
            (self.real_socket)(
                af,
                libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                0,
            )
        };
        if new_fd < 0 {
            return;
        }
        self.wg_fd = new_fd;
        self.tunn = Some(Tunn::new(
            self.config.private_key.clone(),
            self.config.peer_public_key,
            self.config.preshared_key,
            self.config.persistent_keepalive,
            0,
            None,
        ));
        self.wg_attempt += 1;
        self.wg_cover_sent = false;
        if self.log_enabled {
            log_msg(&format!(
                "[warp-ram-router] -> WG DEAD-PORT EVICTION (attempt {}/{}, new wg_fd={})",
                self.wg_attempt, self.max_wg_attempts, self.wg_fd
            ));
        }
        self.proactive_prewarm();
    }

    fn flush_pending_warp_packets(&mut self) {
        while let Some(ip_pkt) = self.pending_warp_packets.pop_front() {
            let mut wg_out = [0u8; 4096];
            let pkt_opt = {
                let Some(ref mut tunn) = self.tunn else {
                    break;
                };
                match tunn.encapsulate(&ip_pkt, &mut wg_out) {
                    TunnResult::WriteToNetwork(p) => Some(p.to_vec()),
                    _ => None,
                }
            };
            if let Some(p) = pkt_opt {
                let _ = self.send_wg_raw(&p);
            }
        }
    }

    pub fn should_intercept(&mut self, fd: RawFd, dst: &SocketAddr) -> bool {
        let is_warp = self.all_traffic || is_cloudflare_warp_ip(&dst.ip());
        if is_warp {
            self.active_warp_fds.insert(fd);
        }
        if self.is_direct() {
            return false;
        }
        is_warp
    }

    /// Strict Direct Handshake Gate: never allow a new WARP Handshake Init out via Direct.
    pub fn maybe_rearm_on_new_handshake(&mut self, fd: RawFd, dst: &SocketAddr, payload: &[u8]) {
        if !self.is_direct() {
            return;
        }
        if !self.all_traffic && !is_cloudflare_warp_ip(&dst.ip()) {
            return;
        }
        if dst.port() == 123 || self.direct_covered_fds.contains(&fd) {
            return;
        }
        if !is_warp_handshake_init(payload) {
            return;
        }
        match self.mode {
            RouterMode::MigratedStandby { .. } => {
                self.fast_failback("strict handshake gate intercepted new WARP init");
            }
            RouterMode::DirectLockedTeardown => {
                let elapsed_ok = self
                    .teardown_at
                    .map(|t| t.elapsed() >= Duration::from_millis(200))
                    .unwrap_or(true);
                if elapsed_ok {
                    self.rearm_for_next_session();
                }
            }
            RouterMode::BootstrapTunnel => {}
        }
    }

    pub fn enter_migrated_standby(&mut self, reason: &str) {
        if matches!(self.mode, RouterMode::BootstrapTunnel) {
            self.mode = RouterMode::MigratedStandby {
                entered_at: Instant::now(),
                last_direct_rx: None,
                direct_rx_count: 0,
            };
            if self.log_enabled {
                log_msg(&format!(
                    "[warp-ram-router] -> MIGRATED_STANDBY ({}; standby={}ms, failback={}ms, min_rx={})",
                    reason,
                    self.standby_duration.as_millis(),
                    self.failback_timeout.as_millis(),
                    self.min_direct_rx
                ));
            }
        }
    }

    pub fn fast_failback(&mut self, reason: &str) {
        if matches!(self.mode, RouterMode::MigratedStandby { .. }) && self.tunn.is_some() {
            self.mode = RouterMode::BootstrapTunnel;
            self.connected_at = None;
            self.direct_covered_fds.clear();
            if self.log_enabled {
                log_msg(&format!("[warp-ram-router] -> FAST_FAILBACK ({})", reason));
            }
        }
    }

    pub fn teardown_wg_tunnel(&mut self, reason: &str) {
        if self.mode != RouterMode::DirectLockedTeardown {
            self.mode = RouterMode::DirectLockedTeardown;
            self.teardown_at = Some(Instant::now());
            self.tunn = None;
            if self.wg_fd >= 0 {
                unsafe { libc::close(self.wg_fd) };
                self.wg_fd = -1;
            }
            // Phase 3: Restore full Path MTU Discovery on all active sockets for direct speed
            for p in self.proxies.values() {
                apply_pmtu_policy(self.real_setsockopt, p.real_fd, p.domain, false);
            }
            if self.log_enabled {
                log_msg(&format!(
                    "[warp-ram-router] -> DIRECT_LOCKED_TEARDOWN (WG TUNNEL CLOSED + PMTUD_DO restored: {})",
                    reason
                ));
            }
        }
    }

    pub fn rearm_for_next_session(&mut self) {
        if self.wg_fd < 0 {
            let af = match self.config.endpoint {
                SocketAddr::V4(_) => libc::AF_INET,
                SocketAddr::V6(_) => libc::AF_INET6,
            };
            let new_fd = unsafe {
                (self.real_socket)(
                    af,
                    libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                )
            };
            if new_fd >= 0 {
                self.wg_fd = new_fd;
            }
        }
        self.tunn = Some(Tunn::new(
            self.config.private_key.clone(),
            self.config.peer_public_key,
            self.config.preshared_key,
            self.config.persistent_keepalive,
            0,
            None,
        ));
        self.mode = RouterMode::BootstrapTunnel;
        self.started_at = Instant::now();
        self.last_wg_rx = None;
        self.connected_at = None;
        self.teardown_at = None;
        self.wg_session_locked = false;
        self.wg_cover_sent = false;
        self.wg_attempt = 1;
        self.logged_first_pkt = false;
        self.pending_warp_packets.clear();
        self.direct_covered_fds.clear();
        if self.log_enabled {
            log_msg("[warp-ram-router] -> REARMED_FOR_NEW_SESSION");
        }
        self.proactive_prewarm();
    }

    pub fn check_timers_and_timeouts(&mut self) {
        let now = Instant::now();

        match self.mode {
            RouterMode::BootstrapTunnel => {
                if !self.wg_session_locked
                    && now.duration_since(self.last_wg_attempt_at) >= self.handshake_retry_interval
                    && self.wg_attempt < self.max_wg_attempts
                {
                    self.rotate_wg_port_and_retry();
                    return;
                }

                if let Some(conn) = self.connected_at {
                    if now.duration_since(conn) >= self.grace_duration {
                        self.enter_migrated_standby("WARP 1-RTT / Connected grace elapsed");
                        return;
                    }
                }

                if !self.strict_bootstrap && self.wg_timeout > Duration::ZERO {
                    let ref_time = self.last_wg_rx.unwrap_or(self.started_at);
                    if now.duration_since(ref_time) >= self.wg_timeout {
                        self.teardown_wg_tunnel("WireGuard peer timeout / unreachable");
                        return;
                    }
                }

                self.tick_boringtun(now);
            }
            RouterMode::MigratedStandby {
                entered_at,
                last_direct_rx: _,
                direct_rx_count,
            } => {
                if direct_rx_count >= self.min_direct_rx
                    || (direct_rx_count > 0 && now.duration_since(entered_at) >= self.standby_duration)
                {
                    self.teardown_wg_tunnel(&format!(
                        "direct path verified (rx_count={})",
                        direct_rx_count
                    ));
                    return;
                }

                if direct_rx_count == 0 && now.duration_since(entered_at) >= self.failback_timeout {
                    self.fast_failback("direct RX stalled; returning to warm boringtun");
                    return;
                }

                self.tick_boringtun(now);
            }
            RouterMode::DirectLockedTeardown => {}
        }
    }

    fn tick_boringtun(&mut self, now: Instant) {
        if now.duration_since(self.last_timer_tick) < Duration::from_millis(200) {
            return;
        }
        self.last_timer_tick = now;
        let mut buf = [0u8; 2048];
        let Some(ref mut tunn) = self.tunn else {
            return;
        };
        let res = tunn.update_timers(&mut buf);
        match res {
            TunnResult::WriteToNetwork(pkt) => {
                let pkt_copy = pkt.to_vec();
                let _ = self.send_wg_raw(&pkt_copy);
            }
            TunnResult::Err(WireGuardError::ConnectionExpired) => {
                if !self.strict_bootstrap {
                    self.teardown_wg_tunnel("WireGuard connection expired");
                }
            }
            _ => {}
        }
    }

    pub fn register_fd_port(&mut self, fd: RawFd, port: u16) {
        if port != 0 {
            self.fd_to_port.insert(fd, port);
            self.port_to_fd.insert(port, fd);
        }
    }

    pub fn remove_fd(&mut self, fd: RawFd) -> Option<ProxySocket> {
        if let Some(port) = self.fd_to_port.remove(&fd) {
            if self.port_to_fd.get(&port) == Some(&fd) {
                self.port_to_fd.remove(&port);
            }
        }
        self.inbound_queues.remove(&fd);
        self.direct_covered_fds.remove(&fd);
        let removed_warp = self.active_warp_fds.remove(&fd);
        if removed_warp
            && self.active_warp_fds.is_empty()
            && self.mode != RouterMode::BootstrapTunnel
        {
            self.rearm_for_next_session();
        }
        self.proxies.remove(&fd)
    }

    pub fn take_direct_cover_burst(
        &mut self,
        fd: RawFd,
        dst: &SocketAddr,
    ) -> Option<(u8, Vec<Vec<u8>>)> {
        if !self.is_direct() {
            return None;
        }
        if !self.all_traffic && !is_cloudflare_warp_ip(&dst.ip()) {
            return None;
        }
        if !self.direct_covered_fds.insert(fd) {
            return None;
        }
        let proto_id = self.cover.next_proto_id();
        let count = self.cover.cover_count;
        let mut burst = Vec::with_capacity(count);
        for seq in 1..=count {
            burst.push(self.cover.build_packet(proto_id, seq as u32));
        }
        if self.log_enabled {
            log_msg(&format!(
                "[warp-ram-router] -> DIRECT COVER BURST (fd={} dst={} proto={}({}) count={})",
                fd,
                dst,
                proto_id,
                CoverEngine::proto_name(proto_id),
                count
            ));
        }
        Some((proto_id, burst))
    }

    fn maybe_send_wg_cover(&mut self, wg_pkt: &[u8]) {
        if self.wg_session_locked || self.wg_cover_sent {
            return;
        }
        if wg_pkt.len() >= 148 && wg_pkt[0] == 1 {
            self.wg_cover_sent = true;
            let proto_id = self.cover.next_proto_id();
            let count = self.cover.cover_count;
            if self.log_enabled {
                log_msg(&format!(
                    "[warp-ram-router] -> WG COVER BURST (endpoint={} proto={}({}) count={} attempt={})",
                    self.config.endpoint,
                    proto_id,
                    CoverEngine::proto_name(proto_id),
                    count,
                    self.wg_attempt
                ));
            }
            for seq in 1..=count {
                let cover_pkt = self.cover.build_packet(proto_id, seq as u32);
                let _ = self.send_wg_raw(&cover_pkt);
            }
        }
    }

    pub fn encapsulate_and_send(
        &mut self,
        fd: RawFd,
        src_port: u16,
        dst: SocketAddr,
        payload: &[u8],
    ) -> bool {
        self.check_timers_and_timeouts();
        if !self.should_intercept(fd, &dst) {
            return false;
        }

        self.register_fd_port(fd, src_port);
        if self.log_enabled && !self.logged_first_pkt {
            self.logged_first_pkt = true;
            log_msg(&format!(
                "[warp-ram-router] -> TUNNEL TX (first fd={} src_port={} dst={} len={} wg_locked={})",
                fd, src_port, dst, payload.len(), self.wg_session_locked
            ));
        }

        let mut ip_buf = [0u8; 4096];
        let ip_len = match dst {
            SocketAddr::V4(v4_dst) => {
                let src_ip = self.config.local_v4.unwrap_or(Ipv4Addr::new(10, 2, 0, 2));
                match build_ipv4_udp(src_ip, *v4_dst.ip(), src_port, v4_dst.port(), payload, &mut ip_buf) {
                    Some(n) => n,
                    None => return false,
                }
            }
            SocketAddr::V6(v6_dst) => {
                let src_ip = self
                    .config
                    .local_v6
                    .unwrap_or_else(|| Ipv6Addr::new(0x2a07, 0xb944, 0, 0, 0, 0, 2, 2));
                match build_ipv6_udp(src_ip, *v6_dst.ip(), src_port, v6_dst.port(), payload, &mut ip_buf) {
                    Some(n) => n,
                    None => return false,
                }
            }
        };

        // Pre-WARP Handshake Barrier: buffer WARP packets until WG 92B response locks the session
        if !self.wg_session_locked {
            if self.pending_warp_packets.len() < 64 {
                self.pending_warp_packets.push_back(ip_buf[..ip_len].to_vec());
            }
            return true;
        }

        let mut wg_out = [0u8; 4096];
        let enc_res = {
            let Some(ref mut tunn) = self.tunn else {
                return false;
            };
            match tunn.encapsulate(&ip_buf[..ip_len], &mut wg_out) {
                TunnResult::WriteToNetwork(pkt) => Some(Ok(pkt.to_vec())),
                TunnResult::Done => Some(Err(false)),
                TunnResult::Err(_) => Some(Err(true)),
                _ => Some(Err(false)),
            }
        };

        match enc_res {
            Some(Ok(pkt_copy)) => {
                if let Err(err) = self.send_wg_raw(&pkt_copy) {
                    if !self.strict_bootstrap
                        && (err == libc::ECONNREFUSED
                            || err == libc::ENETUNREACH
                            || err == libc::EHOSTUNREACH)
                    {
                        self.teardown_wg_tunnel("WireGuard socket send error");
                        return false;
                    }
                }
                true
            }
            Some(Err(true)) => {
                if !self.strict_bootstrap {
                    self.teardown_wg_tunnel("boringtun encapsulate error");
                    false
                } else {
                    true
                }
            }
            _ => true,
        }
    }

    fn push_to_app_queue(&mut self, app_fd: RawFd, src_addr: SocketAddr, data: Vec<u8>) {
        self.inbound_queues
            .entry(app_fd)
            .or_default()
            .push_back((src_addr, data));
        if let Some(proxy) = self.proxies.get(&app_fd) {
            let b: u8 = 1;
            unsafe {
                (self.real_sendto)(
                    proxy.peer_fd,
                    &b as *const u8 as *const libc::c_void,
                    1,
                    libc::MSG_DONTWAIT,
                    std::ptr::null(),
                    0,
                );
            }
        }
    }

    pub fn poll_real_fd(&mut self, real_fd: RawFd, app_fd: RawFd, peer_fd: RawFd) {
        let mut buf = [0u8; 4096];
        let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        loop {
            let mut slen = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            let n = unsafe {
                (self.real_recvfrom)(
                    real_fd,
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    libc::MSG_DONTWAIT,
                    &mut storage as *mut _ as *mut libc::sockaddr,
                    &mut slen,
                )
            };
            if n <= 0 {
                break;
            }
            let src = unsafe { raw_to_socket_addr(&storage as *const _ as *const libc::sockaddr, slen) }
                .unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0));

            if let RouterMode::MigratedStandby {
                ref mut last_direct_rx,
                ref mut direct_rx_count,
                ..
            } = self.mode
            {
                if self.all_traffic || is_cloudflare_warp_ip(&src.ip()) {
                    *last_direct_rx = Some(Instant::now());
                    *direct_rx_count += 1;
                }
            }

            self.inbound_queues
                .entry(app_fd)
                .or_default()
                .push_back((src, buf[..n as usize].to_vec()));
            let b: u8 = 1;
            unsafe {
                (self.real_sendto)(
                    peer_fd,
                    &b as *const u8 as *const libc::c_void,
                    1,
                    libc::MSG_DONTWAIT,
                    std::ptr::null(),
                    0,
                );
            }
        }
        self.check_timers_and_timeouts();
    }

    pub fn poll_wg_socket(&mut self) {
        self.check_timers_and_timeouts();
        if self.wg_fd < 0 || self.tunn.is_none() {
            return;
        }
        let mut rx_buf = [0u8; 4096];
        let mut dec_buf = [0u8; 4096];

        loop {
            let n = unsafe {
                (self.real_recvfrom)(
                    self.wg_fd,
                    rx_buf.as_mut_ptr() as *mut libc::c_void,
                    rx_buf.len(),
                    libc::MSG_DONTWAIT,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };

            if n <= 0 {
                if n < 0 && !self.strict_bootstrap {
                    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    if err == libc::ECONNREFUSED || err == libc::ENETUNREACH || err == libc::EHOSTUNREACH {
                        self.teardown_wg_tunnel("WireGuard peer unreachable on recv");
                    }
                }
                break;
            }

            let pkt = &rx_buf[..n as usize];
            let mut just_locked = false;
            if !self.wg_session_locked && pkt.len() >= 92 && pkt[0] == 2 {
                self.wg_session_locked = true;
                self.last_wg_rx = Some(Instant::now());
                just_locked = true;
                if self.log_enabled {
                    log_msg(&format!(
                        "[warp-ram-router] -> WG SESSION LOCKED (92B server handshake response on attempt {})",
                        self.wg_attempt
                    ));
                }
            }

            enum Step {
                Net(Vec<u8>),
                Tun(Vec<u8>),
                Done,
            }

            let mut input_slice: &[u8] = pkt;
            loop {
                let step = {
                    let Some(ref mut tunn) = self.tunn else {
                        break;
                    };
                    match tunn.decapsulate(None, input_slice, &mut dec_buf) {
                        TunnResult::WriteToNetwork(resp) => Step::Net(resp.to_vec()),
                        TunnResult::WriteToTunnelV4(ip_pkt, _)
                        | TunnResult::WriteToTunnelV6(ip_pkt, _) => Step::Tun(ip_pkt.to_vec()),
                        TunnResult::Done | TunnResult::Err(_) => Step::Done,
                    }
                };
                input_slice = &[];

                match step {
                    Step::Net(resp) => {
                        let _ = self.send_wg_raw(&resp);
                    }
                    Step::Tun(ip_pkt) => {
                        self.last_wg_rx = Some(Instant::now());
                        if let Some((src_addr, dst_port, udp_payload)) = parse_ip_udp(&ip_pkt) {
                            let connected = is_warp_connected_packet(udp_payload);
                            if connected && self.connected_at.is_none() {
                                self.connected_at = Some(Instant::now());
                                if self.log_enabled {
                                    log_msg(&format!(
                                        "[warp-ram-router] <- WARP 1-RTT / CONNECTED (src={} dst_port={} len={})",
                                        src_addr,
                                        dst_port,
                                        udp_payload.len()
                                    ));
                                }
                                if self.grace_duration.is_zero() {
                                    self.enter_migrated_standby("WARP 1-RTT / Connected received");
                                }
                            }
                            if let Some(&target_fd) = self.port_to_fd.get(&dst_port) {
                                self.push_to_app_queue(target_fd, src_addr, udp_payload.to_vec());
                            }
                        }
                    }
                    Step::Done => break,
                }
            }

            if just_locked {
                self.flush_pending_warp_packets();
            }
        }
    }

    pub fn pop_inbound(&mut self, fd: RawFd) -> Option<(SocketAddr, Vec<u8>)> {
        self.poll_wg_socket();
        let item = self.inbound_queues.get_mut(&fd).and_then(|q| q.pop_front());
        if item.is_some() && self.proxies.contains_key(&fd) {
            let mut dummy = [0u8; 8];
            unsafe {
                (self.real_recvfrom)(
                    fd,
                    dummy.as_mut_ptr() as *mut libc::c_void,
                    dummy.len(),
                    libc::MSG_DONTWAIT,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                );
            }
        }
        item
    }

    fn send_wg_raw(&self, data: &[u8]) -> Result<(), i32> {
        if self.wg_fd < 0 {
            return Err(libc::EBADF);
        }
        let (sa_storage, sa_len) = socket_addr_to_raw(self.config.endpoint);
        let sent = unsafe {
            (self.real_sendto)(
                self.wg_fd,
                data.as_ptr() as *const libc::c_void,
                data.len(),
                libc::MSG_DONTWAIT,
                &sa_storage as *const libc::sockaddr_storage as *const libc::sockaddr,
                sa_len,
            )
        };
        if sent < 0 {
            Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
        } else {
            Ok(())
        }
    }
}

pub fn apply_outer_wg_pmtu(real_setsockopt: RealSetSockOptFn, wg_fd: RawFd, af: libc::c_int) {
    let probe: libc::c_int = libc::IP_PMTUDISC_PROBE;
    unsafe {
        if af == libc::AF_INET6 {
            let _ = real_setsockopt(
                wg_fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                &probe as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        } else if af == libc::AF_INET {
            let _ = real_setsockopt(
                wg_fd,
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                &probe as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

pub fn apply_pmtu_policy(
    real_setsockopt: RealSetSockOptFn,
    fd: RawFd,
    domain: libc::c_int,
    clamp_1280: bool,
) {
    let disc: libc::c_int = if clamp_1280 {
        libc::IP_PMTUDISC_DONT
    } else {
        libc::IP_PMTUDISC_DO
    };
    unsafe {
        if domain == libc::AF_INET6 {
            let _ = real_setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_MTU_DISCOVER,
                &disc as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            if clamp_1280 {
                let min_mtu: libc::c_int = 1280;
                const IPV6_MIN_MTU: libc::c_int = 67;
                let _ = real_setsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    IPV6_MIN_MTU,
                    &min_mtu as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
        } else if domain == libc::AF_INET {
            let _ = real_setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_MTU_DISCOVER,
                &disc as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

pub fn log_msg(msg: &str) {
    eprintln!("{}", msg);
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("/tmp/warp-ram-router.log")
    {
        use std::io::Write;
        let _ = writeln!(f, "{}", msg);
    }
}

pub fn socket_addr_to_raw(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            let sa = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in) };
            sa.sin_family = libc::AF_INET as libc::sa_family_t;
            sa.sin_port = v4.port().to_be();
            sa.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            (storage, std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t)
        }
        SocketAddr::V6(v6) => {
            let sa = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in6) };
            sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sa.sin6_port = v6.port().to_be();
            sa.sin6_flowinfo = v6.flowinfo();
            sa.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            sa.sin6_scope_id = v6.scope_id();
            (storage, std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t)
        }
    }
}

pub unsafe fn raw_to_socket_addr(
    addr: *const libc::sockaddr,
    addrlen: libc::socklen_t,
) -> Option<SocketAddr> {
    if addr.is_null() || (addrlen as usize) < std::mem::size_of::<libc::sa_family_t>() {
        return None;
    }
    let family = (*addr).sa_family as libc::c_int;
    match family {
        libc::AF_INET if (addrlen as usize) >= std::mem::size_of::<libc::sockaddr_in>() => {
            let sin = &*(addr as *const libc::sockaddr_in);
            let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        libc::AF_INET6 if (addrlen as usize) >= std::mem::size_of::<libc::sockaddr_in6>() => {
            let sin6 = &*(addr as *const libc::sockaddr_in6);
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some(SocketAddr::new(IpAddr::V6(ip), port))
        }
        _ => None,
    }
}
