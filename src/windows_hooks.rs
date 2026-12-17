#![allow(non_snake_case, non_camel_case_types)]

use crate::config::WgConfig;
use crate::dpi_cover::CoverEngine;
use crate::packet::{
    build_ipv4_udp, build_ipv6_udp, is_cloudflare_warp_ip, is_warp_connected_packet,
    is_warp_handshake_init, parse_ip_udp,
};
use boringtun::noise::{Tunn, TunnResult};
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

pub type SOCKET = usize;
pub type DWORD = u32;
pub type WORD = u16;
pub type BOOL = i32;
pub type LPWSABUF = *mut WSABUF;

#[repr(C)]
pub struct WSABUF {
    pub len: u32,
    pub buf: *mut u8,
}

#[repr(C)]
pub struct WSAMSG {
    pub name: *mut c_void,
    pub namelen: i32,
    pub lpBuffers: LPWSABUF,
    pub dwBufferCount: DWORD,
    pub Control: WSABUF,
    pub dwFlags: DWORD,
}

#[repr(C)]
pub struct OVERLAPPED {
    pub Internal: usize,
    pub InternalHigh: usize,
    pub Offset: DWORD,
    pub OffsetHigh: DWORD,
    pub hEvent: *mut c_void,
}
pub type LPWSAOVERLAPPED = *mut OVERLAPPED;

#[repr(C)]
pub struct SOCKADDR_IN {
    pub sin_family: u16,
    pub sin_port: u16,
    pub sin_addr: [u8; 4],
    pub sin_zero: [u8; 8],
}

#[repr(C)]
pub struct SOCKADDR_IN6 {
    pub sin6_family: u16,
    pub sin6_port: u16,
    pub sin6_flowinfo: u32,
    pub sin6_addr: [u8; 16],
    pub sin6_scope_id: u32,
}

#[repr(C)]
struct IMAGE_DOS_HEADER {
    e_magic: WORD,
    _pad: [WORD; 29],
    e_lfanew: i32,
}

#[repr(C)]
struct IMAGE_DATA_DIRECTORY {
    VirtualAddress: DWORD,
    Size: DWORD,
}

#[repr(C)]
struct IMAGE_FILE_HEADER {
    Machine: WORD,
    NumberOfSections: WORD,
    TimeDateStamp: DWORD,
    PointerToSymbolTable: DWORD,
    NumberOfSymbols: DWORD,
    SizeOfOptionalHeader: WORD,
    Characteristics: WORD,
}

#[repr(C)]
struct IMAGE_OPTIONAL_HEADER64 {
    Magic: WORD,
    _pad1: [u8; 106],
    NumberOfRvaAndSizes: DWORD,
    DataDirectory: [IMAGE_DATA_DIRECTORY; 16],
}

#[repr(C)]
struct IMAGE_NT_HEADERS64 {
    Signature: DWORD,
    FileHeader: IMAGE_FILE_HEADER,
    OptionalHeader: IMAGE_OPTIONAL_HEADER64,
}

#[repr(C)]
struct IMAGE_IMPORT_DESCRIPTOR {
    OriginalFirstThunk: DWORD,
    TimeDateStamp: DWORD,
    ForwarderChain: DWORD,
    Name: DWORD,
    FirstThunk: DWORD,
}

const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;
const SOCK_DGRAM: i32 = 2;
const IPPROTO_UDP: i32 = 17;
const WSA_FLAG_OVERLAPPED: DWORD = 0x01;
const FIONBIO: u32 = 0x8004_667E;
const SIO_GET_EXTENSION_FUNCTION_POINTER: DWORD = 0xC800_0006;
const SIO_BSP_HANDLE: DWORD = 0x4800_001B;
const SIO_BSP_HANDLE_SELECT: DWORD = 0x4800_001C;
const SIO_BSP_HANDLE_POLL: DWORD = 0x4800_001D;
const SIO_BASE_HANDLE: DWORD = 0x4800_0022;
const WSAID_WSARECVMSG: [u8; 16] = [
    0xc8, 0xd7, 0x89, 0xf6, 0x1f, 0x6f, 0x6b, 0x43, 0x8a, 0x53, 0xe5, 0x4f, 0xe3, 0x51, 0xc3, 0x22,
];
const WSAID_WSASENDMSG: [u8; 16] = [
    0x12, 0xe7, 0x41, 0xa4, 0x4f, 0x75, 0xca, 0x43, 0x84, 0xa7, 0x0d, 0xee, 0x44, 0xcf, 0x60, 0x6d,
];
const DLL_PROCESS_ATTACH: DWORD = 1;
const PAGE_READWRITE: DWORD = 0x04;
const WSA_IO_PENDING: i32 = 997;
const WSAEWOULDBLOCK: i32 = 10035;
const WSAEMSGSIZE: i32 = 10040;
const INVALID_HANDLE_VALUE: *mut c_void = -1isize as *mut c_void;

type FnWSASocketW = unsafe extern "system" fn(i32, i32, i32, *mut c_void, u32, DWORD) -> SOCKET;
type FnSocket = unsafe extern "system" fn(i32, i32, i32) -> SOCKET;
type FnConnect = unsafe extern "system" fn(SOCKET, *const c_void, i32) -> i32;
type FnBind = unsafe extern "system" fn(SOCKET, *const c_void, i32) -> i32;
type FnGetSockName = unsafe extern "system" fn(SOCKET, *mut c_void, *mut i32) -> i32;
type FnGetPeerName = unsafe extern "system" fn(SOCKET, *mut c_void, *mut i32) -> i32;
type FnSetSockOpt = unsafe extern "system" fn(SOCKET, i32, i32, *const c_void, i32) -> i32;
type FnGetSockOpt = unsafe extern "system" fn(SOCKET, i32, i32, *mut c_void, *mut i32) -> i32;
type FnIoctlSocket = unsafe extern "system" fn(SOCKET, u32, *mut u32) -> i32;
type FnWSAIoctl = unsafe extern "system" fn(
    SOCKET,
    DWORD,
    *const c_void,
    DWORD,
    *mut c_void,
    DWORD,
    *mut DWORD,
    LPWSAOVERLAPPED,
    *const c_void,
) -> i32;
type FnWSARecvMsg = unsafe extern "system" fn(
    SOCKET,
    *mut WSAMSG,
    *mut DWORD,
    LPWSAOVERLAPPED,
    *const c_void,
) -> i32;
type FnWSASendMsg = unsafe extern "system" fn(
    SOCKET,
    *const WSAMSG,
    DWORD,
    *mut DWORD,
    LPWSAOVERLAPPED,
    *const c_void,
) -> i32;
type FnWSASendTo = unsafe extern "system" fn(
    SOCKET,
    LPWSABUF,
    DWORD,
    *mut DWORD,
    DWORD,
    *const c_void,
    i32,
    LPWSAOVERLAPPED,
    *const c_void,
) -> i32;
type FnWSARecvFrom = unsafe extern "system" fn(
    SOCKET,
    LPWSABUF,
    DWORD,
    *mut DWORD,
    *mut DWORD,
    *mut c_void,
    *mut i32,
    LPWSAOVERLAPPED,
    *const c_void,
) -> i32;
type FnWSASend = unsafe extern "system" fn(
    SOCKET,
    LPWSABUF,
    DWORD,
    *mut DWORD,
    DWORD,
    LPWSAOVERLAPPED,
    *const c_void,
) -> i32;
type FnWSARecv = unsafe extern "system" fn(
    SOCKET,
    LPWSABUF,
    DWORD,
    *mut DWORD,
    *mut DWORD,
    LPWSAOVERLAPPED,
    *const c_void,
) -> i32;
type FnSendTo =
    unsafe extern "system" fn(SOCKET, *const u8, i32, i32, *const c_void, i32) -> i32;
type FnRecvFrom =
    unsafe extern "system" fn(SOCKET, *mut u8, i32, i32, *mut c_void, *mut i32) -> i32;
type FnSend = unsafe extern "system" fn(SOCKET, *const u8, i32, i32) -> i32;
type FnRecv = unsafe extern "system" fn(SOCKET, *mut u8, i32, i32) -> i32;
type FnCloseSocket = unsafe extern "system" fn(SOCKET) -> i32;

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleA(lpModuleName: *const u8) -> *mut c_void;
    fn GetModuleHandleW(lpModuleName: *const u16) -> *mut c_void;
    fn GetProcAddress(hModule: *mut c_void, lpProcName: *const u8) -> *mut c_void;
    fn VirtualProtect(
        lpAddress: *mut c_void,
        dwSize: usize,
        flNewProtect: DWORD,
        lpflOldProtect: *mut DWORD,
    ) -> BOOL;
    fn SetEvent(hEvent: *mut c_void) -> BOOL;
    fn PostQueuedCompletionStatus(
        CompletionPort: *mut c_void,
        dwNumberOfBytesTransferred: DWORD,
        dwCompletionKey: usize,
        lpOverlapped: LPWSAOVERLAPPED,
    ) -> BOOL;
}

type FnCreateIoCompletionPort =
    unsafe extern "system" fn(*mut c_void, *mut c_void, usize, DWORD) -> *mut c_void;
type FnGetProcAddress =
    unsafe extern "system" fn(*mut c_void, *const u8) -> *mut c_void;
static ORIG_CREATE_IOCP: OnceLock<FnCreateIoCompletionPort> = OnceLock::new();
static ORIG_GETPROCADDRESS: OnceLock<FnGetProcAddress> = OnceLock::new();

fn win_log(msg: &str) {
    use std::io::Write;
    let paths = [r"C:\warp-ram\warp-ram-router.log", r"C:\Windows\Temp\warp-ram-router.log"];
    for p in paths {
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
            let _ = writeln!(f, "{}", msg);
            return;
        }
    }
}

#[link(name = "ws2_32")]
extern "system" {
    fn WSASetLastError(iError: i32);
    fn ioctlsocket(s: SOCKET, cmd: u32, argp: *mut u32) -> i32;
}

static ORIG_WSASOCKETW: OnceLock<FnWSASocketW> = OnceLock::new();
static ORIG_SOCKET: OnceLock<FnSocket> = OnceLock::new();
static ORIG_CONNECT: OnceLock<FnConnect> = OnceLock::new();
static ORIG_BIND: OnceLock<FnBind> = OnceLock::new();
static ORIG_GETSOCKNAME: OnceLock<FnGetSockName> = OnceLock::new();
static ORIG_GETPEERNAME: OnceLock<FnGetPeerName> = OnceLock::new();
static ORIG_SETSOCKOPT: OnceLock<FnSetSockOpt> = OnceLock::new();
static ORIG_GETSOCKOPT: OnceLock<FnGetSockOpt> = OnceLock::new();
static ORIG_IOCTLSOCKET: OnceLock<FnIoctlSocket> = OnceLock::new();
static ORIG_WSAIOCTL: OnceLock<FnWSAIoctl> = OnceLock::new();
static ORIG_WSARECVMSG: OnceLock<FnWSARecvMsg> = OnceLock::new();
static ORIG_WSASENDMSG: OnceLock<FnWSASendMsg> = OnceLock::new();
static ORIG_WSASENDTO: OnceLock<FnWSASendTo> = OnceLock::new();
static ORIG_WSARECVFROM: OnceLock<FnWSARecvFrom> = OnceLock::new();
static ORIG_WSASEND: OnceLock<FnWSASend> = OnceLock::new();
static ORIG_WSARECV: OnceLock<FnWSARecv> = OnceLock::new();
static ORIG_SENDTO: OnceLock<FnSendTo> = OnceLock::new();
static ORIG_RECVFROM: OnceLock<FnRecvFrom> = OnceLock::new();
static ORIG_SEND: OnceLock<FnSend> = OnceLock::new();
static ORIG_RECV: OnceLock<FnRecv> = OnceLock::new();
static ORIG_CLOSESOCKET: OnceLock<FnCloseSocket> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WinMode {
    BootstrapTunnel,
    MigratedStandby {
        entered_at: Instant,
        direct_rx_count: u32,
    },
    DirectLockedTeardown,
}

struct PendingRecv {
    buf_ptr: *mut u8,
    buf_len: usize,
    from: *mut c_void,
    from_len: *mut i32,
    overlapped: LPWSAOVERLAPPED,
}
unsafe impl Send for PendingRecv {}

#[derive(Clone, Copy)]
struct WinProxySocket {
    app_s: SOCKET,
    real_s: SOCKET,
    app_loopback_port: u16,
}

struct WinRouter {
    config: WgConfig,
    tunn: Option<Tunn>,
    wg_sock: Option<UdpSocket>,
    wake_sock: Option<UdpSocket>,
    mode: WinMode,
    started_at: Instant,
    last_wg_rx: Option<Instant>,
    connected_at: Option<Instant>,
    teardown_at: Option<Instant>,
    last_timer_tick: Instant,
    last_wg_attempt_at: Instant,
    wg_attempt: u32,
    same_port_attempts: u32,
    max_wg_attempts: u32,
    retry_interval: Duration,
    grace: Duration,
    standby_duration: Duration,
    failback_timeout: Duration,
    min_direct_rx: u32,
    cover: CoverEngine,
    wg_session_locked: bool,
    wg_cover_sent: bool,
    warmup_until: Option<Instant>,
    pending_warp_packets: VecDeque<Vec<u8>>,
    direct_covered: HashSet<SOCKET>,
    proxies: HashMap<SOCKET, WinProxySocket>,
    port_to_sock: HashMap<u16, SOCKET>,
    inbound: HashMap<SOCKET, VecDeque<(SocketAddr, Vec<u8>)>>,
    pending_recvs: HashMap<SOCKET, VecDeque<PendingRecv>>,
    iocp_map: HashMap<SOCKET, (*mut c_void, usize)>,
    logged_first_tx: bool,
    delivered_log_count: u32,
    tunnel_rx_logs: u32,
    quiche_socks: HashSet<SOCKET>,
    quiche_poll_logs: u32,
}
unsafe impl Send for WinRouter {}

static WIN_ROUTER: OnceLock<Mutex<Option<WinRouter>>> = OnceLock::new();

fn get_win_router() -> &'static Mutex<Option<WinRouter>> {
    WIN_ROUTER.get_or_init(|| Mutex::new(None))
}

fn new_wg_sock(endpoint: SocketAddr) -> Option<UdpSocket> {
    let bind_addr = match endpoint {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let s = UdpSocket::bind(bind_addr).ok()?;
    let _ = s.set_nonblocking(true);
    Some(s)
}

fn ensure_win_router() {
    let mtx = get_win_router();
    let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
    if g.is_some() {
        return;
    }

    let config = match WgConfig::load_default() {
        Ok(c) => c,
        Err(e) => {
            win_log(&format!("[win-router] config error: {}", e));
            return;
        }
    };
    let Some(wg_sock) = new_wg_sock(config.endpoint) else {
        win_log("[win-router] failed to bind wg_sock");
        return;
    };
    win_log(&format!(
        "[win-router] initialized in RAM (endpoint={})",
        config.endpoint
    ));
    let tunn = Tunn::new(
        config.private_key.clone(),
        config.peer_public_key,
        config.preshared_key,
        config.persistent_keepalive,
        0,
        None,
    );

    let wake_sock = UdpSocket::bind("127.0.0.1:0").ok();
    if let Some(ref ws) = wake_sock {
        let _ = ws.set_nonblocking(true);
    }

    let mut rt = WinRouter {
        config,
        tunn: Some(tunn),
        wg_sock: Some(wg_sock),
        wake_sock,
        mode: WinMode::BootstrapTunnel,
        started_at: Instant::now(),
        last_wg_rx: None,
        connected_at: None,
        teardown_at: None,
        last_timer_tick: Instant::now(),
        last_wg_attempt_at: Instant::now(),
        wg_attempt: 1,
        same_port_attempts: 1,
        max_wg_attempts: 12,
        retry_interval: Duration::from_millis(1600),
        grace: Duration::from_millis(5000),
        standby_duration: Duration::from_millis(15000),
        failback_timeout: Duration::from_millis(1000),
        min_direct_rx: 25,
        cover: CoverEngine::from_env(),
        wg_session_locked: false,
        wg_cover_sent: false,
        warmup_until: None,
        pending_warp_packets: VecDeque::new(),
        direct_covered: HashSet::new(),
        proxies: HashMap::new(),
        port_to_sock: HashMap::new(),
        inbound: HashMap::new(),
        pending_recvs: HashMap::new(),
        iocp_map: HashMap::new(),
        logged_first_tx: false,
        delivered_log_count: 0,
        tunnel_rx_logs: 0,
        quiche_socks: HashSet::new(),
        quiche_poll_logs: 0,
    };
    rt.proactive_prewarm();
    *g = Some(rt);
    drop(g);

    std::thread::spawn(|| {
        let mut last_rx = Instant::now();
        loop {
            let sleep_ms = if last_rx.elapsed() < Duration::from_millis(250) {
                1
            } else {
                5
            };
            std::thread::sleep(Duration::from_millis(sleep_ms));
            if let Ok(mut g) = get_win_router().lock() {
                if let Some(ref mut rt) = *g {
                    rt.poll_wg();
                    let rx = rt.poll_direct_proxies();
                    if rx > 0 {
                        last_rx = Instant::now();
                    }
                    rt.check_timers();
                } else {
                    break;
                }
            }
        }
    });
}

impl WinRouter {
    fn is_direct(&self) -> bool {
        matches!(
            self.mode,
            WinMode::MigratedStandby { .. } | WinMode::DirectLockedTeardown
        )
    }

    fn proactive_prewarm(&mut self) {
        if self.wg_session_locked || self.wg_sock.is_none() {
            return;
        }
        let mut hs_buf = [0u8; 256];
        let pkt_opt = {
            let Some(ref mut tunn) = self.tunn else {
                return;
            };
            match tunn.format_handshake_initiation(&mut hs_buf, true) {
                TunnResult::WriteToNetwork(p) => Some(p.to_vec()),
                _ => None,
            }
        };
        if let Some(pkt) = pkt_opt {
            self.last_wg_attempt_at = Instant::now();
            if !self.wg_cover_sent {
                self.wg_cover_sent = true;
                let pid = self.cover.next_proto_id();
                win_log(&format!(
                    "[win-router] -> WG COVER BURST (endpoint={} proto={}({}) count={} attempt={})",
                    self.config.endpoint,
                    pid,
                    CoverEngine::proto_name(pid),
                    self.cover.cover_count,
                    self.wg_attempt
                ));
                if let Some(ref sock) = self.wg_sock {
                    for seq in 1..=self.cover.cover_count {
                        let c = self.cover.build_packet(pid, seq as u32);
                        let _ = sock.send_to(&c, self.config.endpoint);
                    }
                }
            }
            if let Some(ref sock) = self.wg_sock {
                let _ = sock.send_to(&pkt, self.config.endpoint);
            }
        }
    }

    fn rotate_wg_port_and_retry(&mut self) {
        if self.wg_session_locked || self.wg_attempt >= self.max_wg_attempts {
            return;
        }
        self.wg_attempt += 1;
        if self.same_port_attempts < 2 && self.wg_sock.is_some() {
            self.same_port_attempts += 1;
            let cur_port = self
                .wg_sock
                .as_ref()
                .and_then(|s| s.local_addr().ok())
                .map(|a| a.port())
                .unwrap_or(0);
            win_log(&format!(
                "[win-router] -> WG HANDSHAKE RETRY (attempt={}/{}, same source port={})",
                self.wg_attempt, self.max_wg_attempts, cur_port
            ));
            self.proactive_prewarm();
            return;
        }

        let old_port = self
            .wg_sock
            .as_ref()
            .and_then(|s| s.local_addr().ok())
            .map(|a| a.port())
            .unwrap_or(0);
        self.wg_sock = None;
        self.wg_sock = new_wg_sock(self.config.endpoint);
        let new_port = self
            .wg_sock
            .as_ref()
            .and_then(|s| s.local_addr().ok())
            .map(|a| a.port())
            .unwrap_or(0);
        self.tunn = Some(Tunn::new(
            self.config.private_key.clone(),
            self.config.peer_public_key,
            self.config.preshared_key,
            self.config.persistent_keepalive,
            0,
            None,
        ));
        self.same_port_attempts = 1;
        self.wg_cover_sent = false;
        win_log(&format!(
            "[win-router] -> WG HANDSHAKE RETRY (attempt={}, rotating source port: {} -> {})",
            self.wg_attempt, old_port, new_port
        ));
        self.proactive_prewarm();
    }

    fn rearm_for_next_session(&mut self) {
        if let Ok(new_cfg) = WgConfig::load_default() {
            if new_cfg.endpoint != self.config.endpoint || new_cfg.peer_public_key != self.config.peer_public_key {
                win_log(&format!(
                    "[win-router] reloaded wg.conf (endpoint={})",
                    new_cfg.endpoint
                ));
                self.wg_sock = None;
            }
            self.config = new_cfg;
        }
        if self.wg_sock.is_none() {
            self.wg_sock = new_wg_sock(self.config.endpoint);
        }
        self.tunn = Some(Tunn::new(
            self.config.private_key.clone(),
            self.config.peer_public_key,
            self.config.preshared_key,
            self.config.persistent_keepalive,
            0,
            None,
        ));
        self.mode = WinMode::BootstrapTunnel;
        self.started_at = Instant::now();
        self.last_wg_rx = None;
        self.connected_at = None;
        self.teardown_at = None;
        self.wg_session_locked = false;
        self.wg_cover_sent = false;
        self.warmup_until = None;
        self.wg_attempt = 1;
        self.same_port_attempts = 1;
        self.grace = Duration::from_millis(5000);
        self.pending_warp_packets.clear();
        self.direct_covered.clear();
        self.proactive_prewarm();
    }

    fn teardown_wg_tunnel(&mut self) {
        if self.mode != WinMode::DirectLockedTeardown {
            self.mode = WinMode::DirectLockedTeardown;
            self.teardown_at = Some(Instant::now());
            self.tunn = None;
            if self.wg_sock.is_some() {
                win_log("[win-router] -> DIRECT_LOCKED_TEARDOWN (WG TUNNEL CLOSED)");
            }
            self.wg_sock = None;
        }
    }

    fn check_timers(&mut self) {
        let now = Instant::now();
        match self.mode {
            WinMode::BootstrapTunnel => {
                if !self.wg_session_locked {
                    if self.wg_attempt < self.max_wg_attempts
                        && now.duration_since(self.last_wg_attempt_at) >= self.retry_interval
                    {
                        self.rotate_wg_port_and_retry();
                        return;
                    }
                    if self.wg_attempt >= self.max_wg_attempts
                        && now.duration_since(self.last_wg_attempt_at) >= Duration::from_secs(4)
                    {
                        self.wg_attempt = 0;
                        self.rotate_wg_port_and_retry();
                        return;
                    }
                }
                if let Some(c) = self.connected_at {
                    if now.duration_since(c) >= self.grace {
                        win_log("[win-router] -> MIGRATED_STANDBY");
                        win_log("[win-router] -> WARMUP GATE ACTIVE (2500ms, max_payload=350B)");
                        self.warmup_until = Some(now + Duration::from_millis(2500));
                        self.mode = WinMode::MigratedStandby {
                            entered_at: now,
                            direct_rx_count: 0,
                        };
                        return;
                    }
                }
            }
            WinMode::MigratedStandby {
                entered_at,
                direct_rx_count,
            } => {
                if self.warmup_until.map(|u| now >= u).unwrap_or(false) {
                    self.warmup_until = None;
                    win_log(&format!(
                        "[win-router] -> WARMUP GATE OPEN (timer elapsed, direct rx={})",
                        direct_rx_count
                    ));
                }
                if direct_rx_count >= self.min_direct_rx
                    || (direct_rx_count > 0 && now.duration_since(entered_at) >= self.standby_duration)
                {
                    self.warmup_until = None;
                    self.teardown_wg_tunnel();
                    return;
                }
                if direct_rx_count == 0 && now.duration_since(entered_at) >= self.failback_timeout {
                    self.warmup_until = None;
                    self.mode = WinMode::BootstrapTunnel;
                    self.connected_at = None;
                    self.direct_covered.clear();
                    self.grace = (self.grace * 2).min(Duration::from_secs(30));
                    return;
                }
            }
            WinMode::DirectLockedTeardown => {}
        }

        if now.duration_since(self.last_timer_tick) >= Duration::from_millis(200) {
            self.last_timer_tick = now;
            if let Some(ref mut tunn) = self.tunn {
                let mut buf = [0u8; 2048];
                if let TunnResult::WriteToNetwork(p) = tunn.update_timers(&mut buf) {
                    if let Some(ref sock) = self.wg_sock {
                        let _ = sock.send_to(p, self.config.endpoint);
                    }
                }
            }
        }
    }

    fn flush_pending_warp(&mut self) {
        while let Some(ip_pkt) = self.pending_warp_packets.pop_front() {
            let mut out = [0u8; 4096];
            if let Some(ref mut tunn) = self.tunn {
                if let TunnResult::WriteToNetwork(p) = tunn.encapsulate(&ip_pkt, &mut out) {
                    if let Some(ref sock) = self.wg_sock {
                        let _ = sock.send_to(p, self.config.endpoint);
                    }
                }
            }
        }
    }

    fn lookup_real_sock(&self, s: SOCKET) -> SOCKET {
        self.proxies.get(&s).map(|p| p.real_s).unwrap_or(s)
    }

    fn send_wakeup(&self, s: SOCKET) -> Option<std::io::Result<usize>> {
        if let Some(proxy) = self.proxies.get(&s) {
            if let Some(ref ws) = self.wake_sock {
                let dst = SocketAddr::from(([127, 0, 0, 1], proxy.app_loopback_port));
                return Some(ws.send_to(&[0u8; 1], dst));
            }
        }
        None
    }

    fn pop_inbound(&mut self, s: SOCKET) -> Option<(SocketAddr, Vec<u8>)> {
        if self.proxies.contains_key(&s) {
            if let Some(orig) = ORIG_RECVFROM.get() {
                let mut drain = [0u8; 64];
                unsafe {
                    while orig(
                        s,
                        drain.as_mut_ptr(),
                        drain.len() as i32,
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    ) > 0
                    {}
                }
            }
        }
        let item = self.inbound.get_mut(&s)?.pop_front();
        if let Some((ref src, ref pay)) = item {
            if (src.port() != 53 && src.port() != 123 && self.delivered_log_count < 24)
                || self.delivered_log_count < 4
            {
                self.delivered_log_count += 1;
                win_log(&format!(
                    "[win-router] -> APP RX DELIVERED (sock={} src={} len={})",
                    s,
                    src,
                    pay.len()
                ));
            }
        }
        item
    }

    fn poll_direct_proxies(&mut self) -> usize {
        let Some(orig) = ORIG_RECVFROM.get() else {
            return 0;
        };
        let mut drained = 0usize;
        let pairs: Vec<(SOCKET, SOCKET)> = self
            .proxies
            .values()
            .map(|p| (p.app_s, p.real_s))
            .collect();
        let mut buf = [0u8; 4096];
        let mut addr_buf = [0u8; 64];
        for (app_s, real_s) in pairs {
            loop {
                let mut addr_len = addr_buf.len() as i32;
                let n = unsafe {
                    orig(
                        real_s,
                        buf.as_mut_ptr(),
                        buf.len() as i32,
                        0,
                        addr_buf.as_mut_ptr() as *mut c_void,
                        &mut addr_len,
                    )
                };
                if n <= 0 {
                    break;
                }
                drained += 1;
                if let Some(src) = unsafe { parse_win_sockaddr(addr_buf.as_ptr() as *const c_void, addr_len) } {
                    if let WinMode::MigratedStandby {
                        ref mut direct_rx_count,
                        ..
                    } = self.mode
                    {
                        if is_cloudflare_warp_ip(&src.ip()) {
                            *direct_rx_count += 1;
                            if self.warmup_until.is_some() && *direct_rx_count >= 2 {
                                self.warmup_until = None;
                                win_log(&format!(
                                    "[win-router] -> WARMUP GATE OPEN (direct rx={})",
                                    *direct_rx_count
                                ));
                            }
                        }
                    }
                    self.deliver_to_socket(app_s, src, buf[..n as usize].to_vec());
                }
            }
        }
        drained
    }

    fn deliver_to_socket(&mut self, s: SOCKET, src: SocketAddr, pay: Vec<u8>) {
        if let Some(pend) = self.pending_recvs.get_mut(&s).and_then(|q| q.pop_front()) {
            let n = pay.len().min(pend.buf_len);
            unsafe {
                if !pend.buf_ptr.is_null() {
                    std::ptr::copy_nonoverlapping(pay.as_ptr(), pend.buf_ptr, n);
                }
                write_win_sockaddr(pend.from, pend.from_len, src);
                if !pend.overlapped.is_null() {
                    (*pend.overlapped).Internal = 0;
                    (*pend.overlapped).InternalHigh = n;
                    let ev = (*pend.overlapped).hEvent;
                    if !ev.is_null() && ((ev as usize) & 1) == 0 {
                        SetEvent(ev);
                    }
                    if let Some(&(iocp, key)) = self.iocp_map.get(&s) {
                        PostQueuedCompletionStatus(iocp, n as DWORD, key, pend.overlapped);
                    }
                }
            }
        } else {
            let pay_len = pay.len();
            self.inbound.entry(s).or_default().push_back((src, pay));
            let wake_res = self.send_wakeup(s);
            if src.port() != 53 && self.delivered_log_count < 16 {
                self.delivered_log_count += 1;
                win_log(&format!(
                    "[win-router] -> DELIVER_QUEUED (sock={} in_proxies={} wake={:?} src={} len={})",
                    s,
                    self.proxies.contains_key(&s),
                    wake_res,
                    src,
                    pay_len
                ));
            }
        }
    }

    fn poll_wg(&mut self) {
        let mut rx = [0u8; 4096];
        let mut dec = [0u8; 4096];
        loop {
            let pkt_opt = match self.wg_sock {
                Some(ref sock) => match sock.recv_from(&mut rx) {
                    Ok((n, _)) => Some(rx[..n].to_vec()),
                    Err(_) => None,
                },
                None => None,
            };
            let Some(pkt) = pkt_opt else {
                break;
            };
            let mut just_locked = false;
            if !self.wg_session_locked && pkt.len() >= 92 && pkt[0] == 2 {
                self.wg_session_locked = true;
                self.last_wg_rx = Some(Instant::now());
                just_locked = true;
                win_log(&format!(
                    "[win-router] -> WG SESSION LOCKED (92B response on attempt {})",
                    self.wg_attempt
                ));
            }

            enum Step {
                Net(Vec<u8>),
                Tun(Vec<u8>),
                Done,
            }
            let mut input_slice: &[u8] = &pkt;
            loop {
                let step = match self.tunn {
                    Some(ref mut tunn) => match tunn.decapsulate(None, input_slice, &mut dec) {
                        TunnResult::WriteToNetwork(r) => Step::Net(r.to_vec()),
                        TunnResult::WriteToTunnelV4(ip, _) | TunnResult::WriteToTunnelV6(ip, _) => {
                            Step::Tun(ip.to_vec())
                        }
                        _ => Step::Done,
                    },
                    None => Step::Done,
                };
                input_slice = &[];
                match step {
                    Step::Net(resp) => {
                        if let Some(ref sock) = self.wg_sock {
                            let _ = sock.send_to(&resp, self.config.endpoint);
                        }
                    }
                    Step::Tun(ip) => {
                        self.last_wg_rx = Some(Instant::now());
                        if let Some((src, dst_port, pay)) = parse_ip_udp(&ip) {
                            if self.tunnel_rx_logs < 10 {
                                self.tunnel_rx_logs += 1;
                                win_log(&format!(
                                    "[win-router] <- TUNNEL RX (src={} dst_port={} len={})",
                                    src,
                                    dst_port,
                                    pay.len()
                                ));
                            }
                            if is_warp_connected_packet(pay) && self.connected_at.is_none() {
                                self.connected_at = Some(Instant::now());
                                win_log("[win-router] <- WARP 1-RTT / CONNECTED");
                            }
                            if let Some(&s) = self.port_to_sock.get(&dst_port) {
                                self.deliver_to_socket(s, src, pay.to_vec());
                            }
                        }
                    }
                    Step::Done => break,
                }
            }
            if just_locked {
                self.flush_pending_warp();
            }
        }
    }

    fn maybe_rearm_on_new_handshake(&mut self, s: SOCKET, dst: &SocketAddr, payload: &[u8]) {
        if !self.is_direct() || !is_cloudflare_warp_ip(&dst.ip()) || dst.port() == 123 {
            return;
        }
        if self.direct_covered.contains(&s) || !is_warp_handshake_init(payload) {
            return;
        }
        match self.mode {
            WinMode::MigratedStandby { .. } => {
                if self
                    .last_wg_rx
                    .map(|t| t.elapsed() >= Duration::from_secs(20))
                    .unwrap_or(true)
                {
                    self.rearm_for_next_session();
                } else {
                    self.mode = WinMode::BootstrapTunnel;
                    self.connected_at = None;
                    self.direct_covered.clear();
                }
            }
            WinMode::DirectLockedTeardown => {
                if self
                    .teardown_at
                    .map(|t| t.elapsed() >= Duration::from_millis(200))
                    .unwrap_or(true)
                {
                    self.rearm_for_next_session();
                }
            }
            WinMode::BootstrapTunnel => {}
        }
    }

    fn send_via_tunnel(&mut self, sock: SOCKET, src_port: u16, dst: SocketAddr, payload: &[u8]) -> bool {
        self.check_timers();
        if self.is_direct() || !is_cloudflare_warp_ip(&dst.ip()) {
            return false;
        }
        if src_port != 0 {
            self.port_to_sock.insert(src_port, sock);
        }
        if dst.port() == 8443 && self.quiche_socks.insert(sock) && self.quiche_socks.len() <= 3 {
            let real_s = self.lookup_real_sock(sock);
            let lo_port = self.proxies.get(&sock).map(|p| p.app_loopback_port).unwrap_or(0);
            win_log(&format!(
                "[win-router] -> QUICHE SOCK (app_s={} real_s={} lo_port={} src_port={})",
                sock, real_s, lo_port, src_port
            ));
        }
        if !self.logged_first_tx {
            self.logged_first_tx = true;
            win_log(&format!(
                "[win-router] -> TUNNEL TX (first sock={} src_port={} dst={} len={} wg_locked={})",
                sock,
                src_port,
                dst,
                payload.len(),
                self.wg_session_locked
            ));
        }

        let mut ip_buf = [0u8; 4096];
        let ip_len = match dst {
            SocketAddr::V4(v4) => {
                let src_ip = self.config.local_v4.unwrap_or(Ipv4Addr::new(10, 2, 0, 2));
                match build_ipv4_udp(src_ip, *v4.ip(), src_port, v4.port(), payload, &mut ip_buf) {
                    Some(n) => n,
                    None => return false,
                }
            }
            SocketAddr::V6(v6) => {
                let src_ip = self
                    .config
                    .local_v6
                    .unwrap_or_else(|| Ipv6Addr::new(0x2a07, 0xb944, 0, 0, 0, 0, 2, 2));
                match build_ipv6_udp(src_ip, *v6.ip(), src_port, v6.port(), payload, &mut ip_buf) {
                    Some(n) => n,
                    None => return false,
                }
            }
        };

        if !self.wg_session_locked {
            if self.pending_warp_packets.len() < 64 {
                self.pending_warp_packets.push_back(ip_buf[..ip_len].to_vec());
            }
            return true;
        }

        let mut wg_out = [0u8; 4096];
        if let Some(ref mut tunn) = self.tunn {
            if let TunnResult::WriteToNetwork(pkt) = tunn.encapsulate(&ip_buf[..ip_len], &mut wg_out) {
                if let Some(ref sock) = self.wg_sock {
                    let _ = sock.send_to(pkt, self.config.endpoint);
                }
            }
        }
        true
    }
}

unsafe fn parse_win_sockaddr(addr: *const c_void, len: i32) -> Option<SocketAddr> {
    if addr.is_null() || len < 2 {
        return None;
    }
    let family = *(addr as *const u16);
    match family {
        AF_INET if len >= std::mem::size_of::<SOCKADDR_IN>() as i32 => {
            let sin = &*(addr as *const SOCKADDR_IN);
            Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(sin.sin_addr)),
                u16::from_be(sin.sin_port),
            ))
        }
        AF_INET6 if len >= std::mem::size_of::<SOCKADDR_IN6>() as i32 => {
            let sin6 = &*(addr as *const SOCKADDR_IN6);
            Some(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr)),
                u16::from_be(sin6.sin6_port),
            ))
        }
        _ => None,
    }
}

unsafe fn write_win_sockaddr(addr: *mut c_void, len_ptr: *mut i32, src: SocketAddr) {
    if addr.is_null() || len_ptr.is_null() {
        return;
    }
    match src {
        SocketAddr::V4(v4) if *len_ptr >= std::mem::size_of::<SOCKADDR_IN>() as i32 => {
            let sin = &mut *(addr as *mut SOCKADDR_IN);
            sin.sin_family = AF_INET;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr = v4.ip().octets();
            sin.sin_zero = [0; 8];
            *len_ptr = std::mem::size_of::<SOCKADDR_IN>() as i32;
        }
        SocketAddr::V6(v6) if *len_ptr >= std::mem::size_of::<SOCKADDR_IN6>() as i32 => {
            let sin6 = &mut *(addr as *mut SOCKADDR_IN6);
            sin6.sin6_family = AF_INET6;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_flowinfo = 0;
            sin6.sin6_addr = v6.ip().octets();
            sin6.sin6_scope_id = 0;
            *len_ptr = std::mem::size_of::<SOCKADDR_IN6>() as i32;
        }
        _ => {}
    }
}

unsafe fn get_win_local_port(s: SOCKET) -> u16 {
    let mut buf = [0u8; 32];
    let mut len = buf.len() as i32;
    if hooked_getsockname(s, buf.as_mut_ptr() as *mut c_void, &mut len) == 0 {
        parse_win_sockaddr(buf.as_ptr() as *const c_void, len)
            .map(|sa| sa.port())
            .unwrap_or(0)
    } else {
        0
    }
}

unsafe fn lookup_real_sock(s: SOCKET) -> SOCKET {
    if let Ok(g) = get_win_router().lock() {
        if let Some(ref rt) = *g {
            return rt.lookup_real_sock(s);
        }
    }
    s
}

unsafe fn create_win_proxy_socket(real_s: SOCKET) -> SOCKET {
    const INVALID_SOCKET: SOCKET = usize::MAX;
    if real_s == INVALID_SOCKET {
        return real_s;
    }
    ensure_win_router();
    let Some(orig_wsa_sock) = ORIG_WSASOCKETW.get() else {
        return real_s;
    };
    let Some(orig_bind) = ORIG_BIND.get() else {
        return real_s;
    };
    let Some(orig_gsn) = ORIG_GETSOCKNAME.get() else {
        return real_s;
    };

    let app_s = orig_wsa_sock(
        AF_INET as i32,
        SOCK_DGRAM,
        IPPROTO_UDP,
        std::ptr::null_mut(),
        0,
        WSA_FLAG_OVERLAPPED,
    );
    if app_s == INVALID_SOCKET {
        return real_s;
    }

    let lo = SOCKADDR_IN {
        sin_family: AF_INET,
        sin_port: 0,
        sin_addr: [127, 0, 0, 1],
        sin_zero: [0; 8],
    };
    if orig_bind(
        app_s,
        &lo as *const SOCKADDR_IN as *const c_void,
        std::mem::size_of::<SOCKADDR_IN>() as i32,
    ) != 0
    {
        if let Some(orig_close) = ORIG_CLOSESOCKET.get() {
            orig_close(app_s);
        }
        return real_s;
    }

    let mut bound = SOCKADDR_IN {
        sin_family: 0,
        sin_port: 0,
        sin_addr: [0; 4],
        sin_zero: [0; 8],
    };
    let mut blen = std::mem::size_of::<SOCKADDR_IN>() as i32;
    if orig_gsn(
        app_s,
        &mut bound as *mut SOCKADDR_IN as *mut c_void,
        &mut blen,
    ) != 0
    {
        if let Some(orig_close) = ORIG_CLOSESOCKET.get() {
            orig_close(app_s);
        }
        return real_s;
    }
    let app_loopback_port = u16::from_be(bound.sin_port);

    let mut nb1: u32 = 1;
    let _ = ioctlsocket(real_s, FIONBIO, &mut nb1);
    let mut nb2: u32 = 1;
    let _ = ioctlsocket(app_s, FIONBIO, &mut nb2);

    if let Ok(mut g) = get_win_router().lock() {
        if let Some(ref mut rt) = *g {
            rt.proxies.insert(
                app_s,
                WinProxySocket {
                    app_s,
                    real_s,
                    app_loopback_port,
                },
            );
            return app_s;
        }
    }
    if let Some(orig_close) = ORIG_CLOSESOCKET.get() {
        orig_close(app_s);
    }
    real_s
}

#[no_mangle]
pub unsafe extern "system" fn hooked_WSASocketW(
    af: i32,
    typ: i32,
    protocol: i32,
    lpProtocolInfo: *mut c_void,
    g: u32,
    dwFlags: DWORD,
) -> SOCKET {
    let real_s = if let Some(orig) = ORIG_WSASOCKETW.get() {
        orig(af, typ, protocol, lpProtocolInfo, g, dwFlags)
    } else {
        usize::MAX
    };
    if typ == SOCK_DGRAM && (af == AF_INET as i32 || af == AF_INET6 as i32) {
        return create_win_proxy_socket(real_s);
    }
    real_s
}

#[no_mangle]
pub unsafe extern "system" fn hooked_socket(af: i32, typ: i32, protocol: i32) -> SOCKET {
    let real_s = if let Some(orig) = ORIG_SOCKET.get() {
        orig(af, typ, protocol)
    } else {
        usize::MAX
    };
    if typ == SOCK_DGRAM && (af == AF_INET as i32 || af == AF_INET6 as i32) {
        return create_win_proxy_socket(real_s);
    }
    real_s
}

#[no_mangle]
pub unsafe extern "system" fn hooked_connect(
    s: SOCKET,
    name: *const c_void,
    namelen: i32,
) -> i32 {
    let rs = lookup_real_sock(s);
    if let Some(orig) = ORIG_CONNECT.get() {
        orig(rs, name, namelen)
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "system" fn hooked_bind(s: SOCKET, name: *const c_void, namelen: i32) -> i32 {
    let rs = lookup_real_sock(s);
    if let Some(orig) = ORIG_BIND.get() {
        orig(rs, name, namelen)
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "system" fn hooked_getsockname(
    s: SOCKET,
    name: *mut c_void,
    namelen: *mut i32,
) -> i32 {
    let rs = lookup_real_sock(s);
    if let Some(orig) = ORIG_GETSOCKNAME.get() {
        orig(rs, name, namelen)
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "system" fn hooked_getpeername(
    s: SOCKET,
    name: *mut c_void,
    namelen: *mut i32,
) -> i32 {
    let rs = lookup_real_sock(s);
    if let Some(orig) = ORIG_GETPEERNAME.get() {
        orig(rs, name, namelen)
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "system" fn hooked_setsockopt(
    s: SOCKET,
    level: i32,
    optname: i32,
    optval: *const c_void,
    optlen: i32,
) -> i32 {
    let rs = lookup_real_sock(s);
    if let Some(orig) = ORIG_SETSOCKOPT.get() {
        orig(rs, level, optname, optval, optlen)
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "system" fn hooked_getsockopt(
    s: SOCKET,
    level: i32,
    optname: i32,
    optval: *mut c_void,
    optlen: *mut i32,
) -> i32 {
    let rs = lookup_real_sock(s);
    if let Some(orig) = ORIG_GETSOCKOPT.get() {
        orig(rs, level, optname, optval, optlen)
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "system" fn hooked_ioctlsocket(
    s: SOCKET,
    cmd: u32,
    argp: *mut u32,
) -> i32 {
    let rs = lookup_real_sock(s);
    if let Some(orig) = ORIG_IOCTLSOCKET.get() {
        if rs != s && cmd == FIONBIO {
            let _ = orig(s, cmd, argp);
        }
        orig(rs, cmd, argp)
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "system" fn hooked_WSARecvMsg(
    s: SOCKET,
    lpMsg: *mut WSAMSG,
    lpdwNumberOfBytesRecvd: *mut DWORD,
    lpOverlapped: LPWSAOVERLAPPED,
    lpCompletionRoutine: *const c_void,
) -> i32 {
    if !lpMsg.is_null() {
        let msg = &mut *lpMsg;
        let mut flags = msg.dwFlags;
        let mut namelen = msg.namelen;
        let res = hooked_WSARecvFrom(
            s,
            msg.lpBuffers,
            msg.dwBufferCount,
            lpdwNumberOfBytesRecvd,
            &mut flags,
            msg.name,
            &mut namelen,
            lpOverlapped,
            lpCompletionRoutine,
        );
        if res == 0 {
            msg.namelen = namelen;
            msg.dwFlags = flags;
            msg.Control.len = 0;
        }
        return res;
    }
    let rs = lookup_real_sock(s);
    if let Some(orig) = ORIG_WSARECVMSG.get() {
        orig(
            rs,
            lpMsg,
            lpdwNumberOfBytesRecvd,
            lpOverlapped,
            lpCompletionRoutine,
        )
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "system" fn hooked_WSASendMsg(
    s: SOCKET,
    lpMsg: *const WSAMSG,
    dwFlags: DWORD,
    lpNumberOfBytesSent: *mut DWORD,
    lpOverlapped: LPWSAOVERLAPPED,
    lpCompletionRoutine: *const c_void,
) -> i32 {
    if !lpMsg.is_null() {
        let msg = &*lpMsg;
        return hooked_WSASendTo(
            s,
            msg.lpBuffers,
            msg.dwBufferCount,
            lpNumberOfBytesSent,
            dwFlags,
            msg.name,
            msg.namelen,
            lpOverlapped,
            lpCompletionRoutine,
        );
    }
    let rs = lookup_real_sock(s);
    if let Some(orig) = ORIG_WSASENDMSG.get() {
        orig(
            rs,
            lpMsg,
            dwFlags,
            lpNumberOfBytesSent,
            lpOverlapped,
            lpCompletionRoutine,
        )
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "system" fn hooked_WSAIoctl(
    s: SOCKET,
    dwIoControlCode: DWORD,
    lpvInBuffer: *const c_void,
    cbInBuffer: DWORD,
    lpvOutBuffer: *mut c_void,
    cbOutBuffer: DWORD,
    lpcbBytesReturned: *mut DWORD,
    lpOverlapped: LPWSAOVERLAPPED,
    lpCompletionRoutine: *const c_void,
) -> i32 {
    let is_base_handle_query = matches!(
        dwIoControlCode,
        SIO_BASE_HANDLE | SIO_BSP_HANDLE | SIO_BSP_HANDLE_SELECT | SIO_BSP_HANDLE_POLL
    );
    let target_s = if is_base_handle_query {
        s
    } else {
        lookup_real_sock(s)
    };
    let Some(orig) = ORIG_WSAIOCTL.get() else {
        return -1;
    };
    let res = orig(
        target_s,
        dwIoControlCode,
        lpvInBuffer,
        cbInBuffer,
        lpvOutBuffer,
        cbOutBuffer,
        lpcbBytesReturned,
        lpOverlapped,
        lpCompletionRoutine,
    );
    if res == 0
        && dwIoControlCode == SIO_GET_EXTENSION_FUNCTION_POINTER
        && !lpvInBuffer.is_null()
        && cbInBuffer >= 16
        && !lpvOutBuffer.is_null()
        && (cbOutBuffer as usize) >= std::mem::size_of::<usize>()
    {
        let guid = std::slice::from_raw_parts(lpvInBuffer as *const u8, 16);
        let out_ptr = lpvOutBuffer as *mut usize;
        if guid == WSAID_WSARECVMSG {
            let _ = ORIG_WSARECVMSG.set(std::mem::transmute(*out_ptr));
            *out_ptr = hooked_WSARecvMsg as *const () as usize;
            win_log("[win-router] WSAIoctl hooked WSAID_WSARECVMSG");
        } else if guid == WSAID_WSASENDMSG {
            let _ = ORIG_WSASENDMSG.set(std::mem::transmute(*out_ptr));
            *out_ptr = hooked_WSASendMsg as *const () as usize;
            win_log("[win-router] WSAIoctl hooked WSAID_WSASENDMSG");
        }
    }
    res
}

#[no_mangle]
pub unsafe extern "system" fn hooked_WSASendTo(
    s: SOCKET,
    lpBuffers: LPWSABUF,
    dwBufferCount: DWORD,
    lpNumberOfBytesSent: *mut DWORD,
    dwFlags: DWORD,
    lpTo: *const c_void,
    iTolen: i32,
    lpOverlapped: LPWSAOVERLAPPED,
    lpCompletionRoutine: *const c_void,
) -> i32 {
    ensure_win_router();
    if let Some(dst) = parse_win_sockaddr(lpTo, iTolen) {
        if !lpBuffers.is_null() && dwBufferCount > 0 {
            let bufs = std::slice::from_raw_parts(lpBuffers, dwBufferCount as usize);
            let mut payload = Vec::new();
            for b in bufs {
                if !b.buf.is_null() && b.len > 0 {
                    payload.extend_from_slice(std::slice::from_raw_parts(b.buf, b.len as usize));
                }
            }
            let src_port = get_win_local_port(s);
            let mut emsg = false;
            let mut would_block = false;
            let mut sent_ok = false;
            if let Ok(mut g) = get_win_router().lock() {
                if let Some(ref mut rt) = *g {
                    rt.maybe_rearm_on_new_handshake(s, &dst, &payload);
                    if rt.mode == WinMode::BootstrapTunnel
                        && is_cloudflare_warp_ip(&dst.ip())
                        && payload.len() > 1361
                    {
                        emsg = true;
                    } else if rt.send_via_tunnel(s, src_port, dst, &payload) {
                        sent_ok = true;
                    } else if rt.is_direct() && is_cloudflare_warp_ip(&dst.ip()) {
                        if rt.direct_covered.insert(s) {
                            if let Some(orig) = ORIG_WSASENDTO.get() {
                                let real_s = rt.lookup_real_sock(s);
                                let pid = rt.cover.next_proto_id();
                                for seq in 1..=rt.cover.cover_count {
                                    let mut c = rt.cover.build_packet(pid, seq as u32);
                                    let mut wb = WSABUF {
                                        len: c.len() as u32,
                                        buf: c.as_mut_ptr(),
                                    };
                                    let mut sent = 0;
                                    let _ = orig(
                                        real_s,
                                        &mut wb,
                                        1,
                                        &mut sent,
                                        dwFlags,
                                        lpTo,
                                        iTolen,
                                        std::ptr::null_mut(),
                                        std::ptr::null(),
                                    );
                                }
                            }
                        }
                        if rt.warmup_until.map(|u| Instant::now() < u).unwrap_or(false)
                            && payload.len() > 350
                        {
                            would_block = true;
                        }
                    }
                }
            }
            if emsg {
                WSASetLastError(WSAEMSGSIZE);
                return -1;
            }
            if would_block {
                WSASetLastError(WSAEWOULDBLOCK);
                return -1;
            }
            if sent_ok {
                if !lpNumberOfBytesSent.is_null() {
                    *lpNumberOfBytesSent = payload.len() as DWORD;
                }
                if !lpOverlapped.is_null() {
                    (*lpOverlapped).Internal = 0;
                    (*lpOverlapped).InternalHigh = payload.len();
                    let ev = (*lpOverlapped).hEvent;
                    if !ev.is_null() && ((ev as usize) & 1) == 0 {
                        SetEvent(ev);
                    }
                }
                return 0;
            }
        }
    }
    let real_s = lookup_real_sock(s);
    if let Some(orig) = ORIG_WSASENDTO.get() {
        orig(
            real_s,
            lpBuffers,
            dwBufferCount,
            lpNumberOfBytesSent,
            dwFlags,
            lpTo,
            iTolen,
            lpOverlapped,
            lpCompletionRoutine,
        )
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "system" fn hooked_WSASend(
    s: SOCKET,
    lpBuffers: LPWSABUF,
    dwBufferCount: DWORD,
    lpNumberOfBytesSent: *mut DWORD,
    dwFlags: DWORD,
    lpOverlapped: LPWSAOVERLAPPED,
    lpCompletionRoutine: *const c_void,
) -> i32 {
    let real_s = lookup_real_sock(s);
    if real_s != s {
        let mut peer = [0u8; 32];
        let mut plen = peer.len() as i32;
        if hooked_getpeername(s, peer.as_mut_ptr() as *mut c_void, &mut plen) == 0 {
            return hooked_WSASendTo(
                s,
                lpBuffers,
                dwBufferCount,
                lpNumberOfBytesSent,
                dwFlags,
                peer.as_ptr() as *const c_void,
                plen,
                lpOverlapped,
                lpCompletionRoutine,
            );
        }
    }
    if let Some(orig) = ORIG_WSASEND.get() {
        orig(
            real_s,
            lpBuffers,
            dwBufferCount,
            lpNumberOfBytesSent,
            dwFlags,
            lpOverlapped,
            lpCompletionRoutine,
        )
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "system" fn hooked_WSARecvFrom(
    s: SOCKET,
    lpBuffers: LPWSABUF,
    dwBufferCount: DWORD,
    lpNumberOfBytesRecvd: *mut DWORD,
    lpFlags: *mut DWORD,
    lpFrom: *mut c_void,
    lpFromlen: *mut i32,
    lpOverlapped: LPWSAOVERLAPPED,
    lpCompletionRoutine: *const c_void,
) -> i32 {
    if !lpBuffers.is_null() && dwBufferCount > 0 {
        if let Ok(mut g) = get_win_router().lock() {
            if let Some(ref mut rt) = *g {
                rt.poll_wg();
                rt.poll_direct_proxies();
                if let Some((src, data)) = rt.pop_inbound(s) {
                    let b = &mut *lpBuffers;
                    let n = data.len().min(b.len as usize);
                    if !b.buf.is_null() {
                        std::ptr::copy_nonoverlapping(data.as_ptr(), b.buf, n);
                    }
                    write_win_sockaddr(lpFrom, lpFromlen, src);
                    if !lpNumberOfBytesRecvd.is_null() {
                        *lpNumberOfBytesRecvd = n as DWORD;
                    }
                    if !lpOverlapped.is_null() {
                        (*lpOverlapped).Internal = 0;
                        (*lpOverlapped).InternalHigh = n;
                        let ev = (*lpOverlapped).hEvent;
                        if !ev.is_null() && ((ev as usize) & 1) == 0 {
                            SetEvent(ev);
                        }
                    }
                    return 0;
                } else {
                    if rt.quiche_socks.contains(&s) && rt.quiche_poll_logs < 10 {
                        rt.quiche_poll_logs += 1;
                        win_log(&format!(
                            "[win-router] <- QUICHE RECVFROM_MISS (sock={} ov={})",
                            s,
                            !lpOverlapped.is_null()
                        ));
                    }
                    if !lpOverlapped.is_null() && rt.proxies.contains_key(&s) {
                    let b = &*lpBuffers;
                    rt.pending_recvs.entry(s).or_default().push_back(PendingRecv {
                        buf_ptr: b.buf,
                        buf_len: b.len as usize,
                        from: lpFrom,
                        from_len: lpFromlen,
                        overlapped: lpOverlapped,
                    });
                    WSASetLastError(WSA_IO_PENDING);
                    return -1;
                    }
                }
            }
        }
    }
    let real_s = lookup_real_sock(s);
    if let Some(orig) = ORIG_WSARECVFROM.get() {
        orig(
            real_s,
            lpBuffers,
            dwBufferCount,
            lpNumberOfBytesRecvd,
            lpFlags,
            lpFrom,
            lpFromlen,
            lpOverlapped,
            lpCompletionRoutine,
        )
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "system" fn hooked_WSARecv(
    s: SOCKET,
    lpBuffers: LPWSABUF,
    dwBufferCount: DWORD,
    lpNumberOfBytesRecvd: *mut DWORD,
    lpFlags: *mut DWORD,
    lpOverlapped: LPWSAOVERLAPPED,
    lpCompletionRoutine: *const c_void,
) -> i32 {
    if !lpBuffers.is_null() && dwBufferCount > 0 {
        if let Ok(mut g) = get_win_router().lock() {
            if let Some(ref mut rt) = *g {
                rt.poll_wg();
                rt.poll_direct_proxies();
                if let Some((_src, data)) = rt.pop_inbound(s) {
                    let b = &mut *lpBuffers;
                    let n = data.len().min(b.len as usize);
                    if !b.buf.is_null() {
                        std::ptr::copy_nonoverlapping(data.as_ptr(), b.buf, n);
                    }
                    if !lpNumberOfBytesRecvd.is_null() {
                        *lpNumberOfBytesRecvd = n as DWORD;
                    }
                    if !lpOverlapped.is_null() {
                        (*lpOverlapped).Internal = 0;
                        (*lpOverlapped).InternalHigh = n;
                        let ev = (*lpOverlapped).hEvent;
                        if !ev.is_null() && ((ev as usize) & 1) == 0 {
                            SetEvent(ev);
                        }
                    }
                    return 0;
                } else if rt.quiche_socks.contains(&s) && rt.quiche_poll_logs < 10 {
                    rt.quiche_poll_logs += 1;
                    win_log(&format!(
                        "[win-router] <- QUICHE RECV_MISS (sock={} ov={})",
                        s,
                        !lpOverlapped.is_null()
                    ));
                }
            }
        }
    }
    let real_s = lookup_real_sock(s);
    if let Some(orig) = ORIG_WSARECV.get() {
        orig(
            real_s,
            lpBuffers,
            dwBufferCount,
            lpNumberOfBytesRecvd,
            lpFlags,
            lpOverlapped,
            lpCompletionRoutine,
        )
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "system" fn hooked_sendto(
    s: SOCKET,
    buf: *const u8,
    len: i32,
    flags: i32,
    to: *const c_void,
    tolen: i32,
) -> i32 {
    let mut wb = WSABUF {
        len: len.max(0) as u32,
        buf: buf as *mut u8,
    };
    let mut sent = 0u32;
    if hooked_WSASendTo(
        s,
        &mut wb,
        1,
        &mut sent,
        flags as u32,
        to,
        tolen,
        std::ptr::null_mut(),
        std::ptr::null(),
    ) == 0
    {
        sent as i32
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "system" fn hooked_send(s: SOCKET, buf: *const u8, len: i32, flags: i32) -> i32 {
    let mut wb = WSABUF {
        len: len.max(0) as u32,
        buf: buf as *mut u8,
    };
    let mut sent = 0u32;
    if hooked_WSASend(
        s,
        &mut wb,
        1,
        &mut sent,
        flags as u32,
        std::ptr::null_mut(),
        std::ptr::null(),
    ) == 0
    {
        sent as i32
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "system" fn hooked_recvfrom(
    s: SOCKET,
    buf: *mut u8,
    len: i32,
    flags: i32,
    from: *mut c_void,
    fromlen: *mut i32,
) -> i32 {
    let mut wb = WSABUF {
        len: len.max(0) as u32,
        buf,
    };
    let mut recvd = 0u32;
    let mut f = flags as u32;
    if hooked_WSARecvFrom(
        s,
        &mut wb,
        1,
        &mut recvd,
        &mut f,
        from,
        fromlen,
        std::ptr::null_mut(),
        std::ptr::null(),
    ) == 0
    {
        recvd as i32
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "system" fn hooked_recv(s: SOCKET, buf: *mut u8, len: i32, flags: i32) -> i32 {
    let mut wb = WSABUF {
        len: len.max(0) as u32,
        buf,
    };
    let mut recvd = 0u32;
    let mut f = flags as u32;
    if hooked_WSARecv(
        s,
        &mut wb,
        1,
        &mut recvd,
        &mut f,
        std::ptr::null_mut(),
        std::ptr::null(),
    ) == 0
    {
        recvd as i32
    } else {
        -1
    }
}

#[no_mangle]
pub unsafe extern "system" fn hooked_closesocket(s: SOCKET) -> i32 {
    let mut real_s = s;
    if let Ok(mut g) = get_win_router().lock() {
        if let Some(ref mut rt) = *g {
            if let Some(proxy) = rt.proxies.remove(&s) {
                real_s = proxy.real_s;
            }
            rt.inbound.remove(&s);
            rt.pending_recvs.remove(&s);
            rt.direct_covered.remove(&s);
            rt.iocp_map.remove(&s);
            rt.port_to_sock.retain(|_, &mut v| v != s);
        }
    }
    if let Some(orig) = ORIG_CLOSESOCKET.get() {
        if real_s != s {
            let _ = orig(real_s);
        }
        orig(s)
    } else {
        0
    }
}

#[no_mangle]
pub unsafe extern "system" fn hooked_GetProcAddress(
    hModule: *mut c_void,
    lpProcName: *const u8,
) -> *mut c_void {
    let res = if let Some(orig) = ORIG_GETPROCADDRESS.get() {
        orig(hModule, lpProcName)
    } else {
        std::ptr::null_mut()
    };
    if !res.is_null() && !lpProcName.is_null() && (lpProcName as usize) > 0xFFFF {
        if let Ok(name) = std::ffi::CStr::from_ptr(lpProcName as *const i8).to_str() {
            match name {
                "WSARecv" => {
                    win_log("[win-router] GetProcAddress hooked WSARecv");
                    return hooked_WSARecv as *const () as *mut c_void;
                }
                "WSARecvFrom" => {
                    win_log("[win-router] GetProcAddress hooked WSARecvFrom");
                    return hooked_WSARecvFrom as *const () as *mut c_void;
                }
                "WSARecvMsg" => {
                    win_log("[win-router] GetProcAddress hooked WSARecvMsg");
                    return hooked_WSARecvMsg as *const () as *mut c_void;
                }
                "WSASendTo" => {
                    win_log("[win-router] GetProcAddress hooked WSASendTo");
                    return hooked_WSASendTo as *const () as *mut c_void;
                }
                "WSASendMsg" => {
                    win_log("[win-router] GetProcAddress hooked WSASendMsg");
                    return hooked_WSASendMsg as *const () as *mut c_void;
                }
                "recv" => {
                    win_log("[win-router] GetProcAddress hooked recv");
                    return hooked_recv as *const () as *mut c_void;
                }
                "recvfrom" => {
                    win_log("[win-router] GetProcAddress hooked recvfrom");
                    return hooked_recvfrom as *const () as *mut c_void;
                }
                _ => {}
            }
        }
    }
    res
}

#[no_mangle]
pub unsafe extern "system" fn hooked_CreateIoCompletionPort(
    file_handle: *mut c_void,
    existing_iocp: *mut c_void,
    completion_key: usize,
    concurrent_threads: DWORD,
) -> *mut c_void {
    let res = if let Some(orig) = ORIG_CREATE_IOCP.get() {
        orig(file_handle, existing_iocp, completion_key, concurrent_threads)
    } else {
        std::ptr::null_mut()
    };
    if !res.is_null() && file_handle != INVALID_HANDLE_VALUE {
        if let Ok(mut g) = get_win_router().lock() {
            if let Some(ref mut rt) = *g {
                rt.iocp_map.insert(file_handle as SOCKET, (res, completion_key));
            }
        }
    }
    res
}

unsafe fn patch_module_iat(base: *mut u8, hooks: &[(usize, usize)]) -> usize {
    if base.is_null() {
        return 0;
    }
    let dos = &*(base as *const IMAGE_DOS_HEADER);
    if dos.e_magic != 0x5A4D {
        return 0;
    }
    let nt = &*(base.add(dos.e_lfanew as usize) as *const IMAGE_NT_HEADERS64);
    if nt.Signature != 0x0000_4550 || nt.OptionalHeader.Magic != 0x020B {
        return 0;
    }
    let imp_dir = &nt.OptionalHeader.DataDirectory[1];
    if imp_dir.VirtualAddress == 0 || imp_dir.Size == 0 {
        return 0;
    }

    let mut patched = 0usize;
    let mut desc = base.add(imp_dir.VirtualAddress as usize) as *const IMAGE_IMPORT_DESCRIPTOR;
    while (*desc).Name != 0 && (*desc).FirstThunk != 0 {
        let mut thunk = base.add((*desc).FirstThunk as usize) as *mut usize;
        while *thunk != 0 {
            let cur = *thunk;
            for &(orig_fn, hook_fn) in hooks {
                if cur == orig_fn {
                    let mut old_prot: DWORD = 0;
                    if VirtualProtect(
                        thunk as *mut c_void,
                        std::mem::size_of::<usize>(),
                        PAGE_READWRITE,
                        &mut old_prot,
                    ) != 0
                    {
                        *thunk = hook_fn;
                        patched += 1;
                        let mut dummy: DWORD = 0;
                        let _ = VirtualProtect(
                            thunk as *mut c_void,
                            std::mem::size_of::<usize>(),
                            old_prot,
                            &mut dummy,
                        );
                    }
                    break;
                }
            }
            thunk = thunk.add(1);
        }
        desc = desc.add(1);
    }
    patched
}

unsafe fn install_iat_hooks() {
    let ws2 = GetModuleHandleA(b"ws2_32.dll\0".as_ptr());
    let k32 = GetModuleHandleA(b"kernel32.dll\0".as_ptr());
    if ws2.is_null() {
        win_log("[win-router] ws2_32.dll not loaded");
        return;
    }

    let mut pairs: Vec<(usize, usize)> = Vec::new();
    let mut reg = |dll: *mut c_void, name: &'static [u8], hook: usize| -> Option<*mut c_void> {
        let p = GetProcAddress(dll, name.as_ptr());
        if !p.is_null() {
            pairs.push((p as usize, hook));
            Some(p)
        } else {
            None
        }
    };

    if let Some(p) = reg(ws2, b"WSASocketW\0", hooked_WSASocketW as *const () as usize) {
        let _ = ORIG_WSASOCKETW.set(std::mem::transmute(p));
    }
    if let Some(p) = reg(ws2, b"socket\0", hooked_socket as *const () as usize) {
        let _ = ORIG_SOCKET.set(std::mem::transmute(p));
    }
    if let Some(p) = reg(ws2, b"connect\0", hooked_connect as *const () as usize) {
        let _ = ORIG_CONNECT.set(std::mem::transmute(p));
    }
    if let Some(p) = reg(ws2, b"bind\0", hooked_bind as *const () as usize) {
        let _ = ORIG_BIND.set(std::mem::transmute(p));
    }
    if let Some(p) = reg(ws2, b"getsockname\0", hooked_getsockname as *const () as usize) {
        let _ = ORIG_GETSOCKNAME.set(std::mem::transmute(p));
    }
    if let Some(p) = reg(ws2, b"getpeername\0", hooked_getpeername as *const () as usize) {
        let _ = ORIG_GETPEERNAME.set(std::mem::transmute(p));
    }
    if let Some(p) = reg(ws2, b"setsockopt\0", hooked_setsockopt as *const () as usize) {
        let _ = ORIG_SETSOCKOPT.set(std::mem::transmute(p));
    }
    if let Some(p) = reg(ws2, b"getsockopt\0", hooked_getsockopt as *const () as usize) {
        let _ = ORIG_GETSOCKOPT.set(std::mem::transmute(p));
    }
    if let Some(p) = reg(ws2, b"ioctlsocket\0", hooked_ioctlsocket as *const () as usize) {
        let _ = ORIG_IOCTLSOCKET.set(std::mem::transmute(p));
    }
    if let Some(p) = reg(ws2, b"WSAIoctl\0", hooked_WSAIoctl as *const () as usize) {
        let _ = ORIG_WSAIOCTL.set(std::mem::transmute(p));
    }
    if let Some(p) = reg(ws2, b"WSASendTo\0", hooked_WSASendTo as *const () as usize) {
        let _ = ORIG_WSASENDTO.set(std::mem::transmute(p));
    }
    if let Some(p) = reg(ws2, b"WSARecvFrom\0", hooked_WSARecvFrom as *const () as usize) {
        let _ = ORIG_WSARECVFROM.set(std::mem::transmute(p));
    }
    if let Some(p) = reg(ws2, b"WSASend\0", hooked_WSASend as *const () as usize) {
        let _ = ORIG_WSASEND.set(std::mem::transmute(p));
    }
    if let Some(p) = reg(ws2, b"WSARecv\0", hooked_WSARecv as *const () as usize) {
        let _ = ORIG_WSARECV.set(std::mem::transmute(p));
    }
    if let Some(p) = reg(ws2, b"sendto\0", hooked_sendto as *const () as usize) {
        let _ = ORIG_SENDTO.set(std::mem::transmute(p));
    }
    if let Some(p) = reg(ws2, b"recvfrom\0", hooked_recvfrom as *const () as usize) {
        let _ = ORIG_RECVFROM.set(std::mem::transmute(p));
    }
    if let Some(p) = reg(ws2, b"send\0", hooked_send as *const () as usize) {
        let _ = ORIG_SEND.set(std::mem::transmute(p));
    }
    if let Some(p) = reg(ws2, b"recv\0", hooked_recv as *const () as usize) {
        let _ = ORIG_RECV.set(std::mem::transmute(p));
    }
    if let Some(p) = reg(ws2, b"closesocket\0", hooked_closesocket as *const () as usize) {
        let _ = ORIG_CLOSESOCKET.set(std::mem::transmute(p));
    }
    if !k32.is_null() {
        if let Some(p) = reg(
            k32,
            b"CreateIoCompletionPort\0",
            hooked_CreateIoCompletionPort as *const () as usize,
        ) {
            let _ = ORIG_CREATE_IOCP.set(std::mem::transmute(p));
        }
        if let Some(p) = reg(
            k32,
            b"GetProcAddress\0",
            hooked_GetProcAddress as *const () as usize,
        ) {
            let _ = ORIG_GETPROCADDRESS.set(std::mem::transmute(p));
        }
    }

    let exe_base = GetModuleHandleW(std::ptr::null()) as *mut u8;
    let total_patched = patch_module_iat(exe_base, &pairs);
    win_log(&format!(
        "[win-router] DllMain IAT hooks installed on exe_base={:?} (patched_entries={})",
        exe_base, total_patched
    ));
}

#[no_mangle]
pub unsafe extern "system" fn DllMain(
    _hinst: *mut c_void,
    reason: DWORD,
    _reserved: *mut c_void,
) -> BOOL {
    if reason == DLL_PROCESS_ATTACH {
        win_log("[win-router] DLL_PROCESS_ATTACH");
        install_iat_hooks();
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(80));
            ensure_win_router();
        });
    }
    1
}
