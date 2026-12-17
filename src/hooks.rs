use crate::tunnel::{
    apply_pmtu_policy, get_router, init_router, raw_to_socket_addr, socket_addr_to_raw,
    ProxySocket, RealRecvFromFn, RealSendToFn, RealSetSockOptFn, RealSocketFn, RouterMode,
};
use std::cell::Cell;
use std::ffi::CStr;
use std::net::SocketAddr;
use std::os::unix::io::RawFd;
use std::sync::OnceLock;

type RealConnectFn =
    unsafe extern "C" fn(libc::c_int, *const libc::sockaddr, libc::socklen_t) -> libc::c_int;
type RealBindFn =
    unsafe extern "C" fn(libc::c_int, *const libc::sockaddr, libc::socklen_t) -> libc::c_int;
type RealGetSockNameFn =
    unsafe extern "C" fn(libc::c_int, *mut libc::sockaddr, *mut libc::socklen_t) -> libc::c_int;
type RealGetPeerNameFn =
    unsafe extern "C" fn(libc::c_int, *mut libc::sockaddr, *mut libc::socklen_t) -> libc::c_int;
type RealGetSockOptFn = unsafe extern "C" fn(
    libc::c_int,
    libc::c_int,
    libc::c_int,
    *mut libc::c_void,
    *mut libc::socklen_t,
) -> libc::c_int;
type RealSendMsgFn =
    unsafe extern "C" fn(libc::c_int, *const libc::msghdr, libc::c_int) -> libc::ssize_t;
type RealRecvMsgFn =
    unsafe extern "C" fn(libc::c_int, *mut libc::msghdr, libc::c_int) -> libc::ssize_t;
type RealCloseFn = unsafe extern "C" fn(libc::c_int) -> libc::c_int;

static REAL_SOCKET: OnceLock<RealSocketFn> = OnceLock::new();
static REAL_CONNECT: OnceLock<RealConnectFn> = OnceLock::new();
static REAL_BIND: OnceLock<RealBindFn> = OnceLock::new();
static REAL_GETSOCKNAME: OnceLock<RealGetSockNameFn> = OnceLock::new();
static REAL_GETPEERNAME: OnceLock<RealGetPeerNameFn> = OnceLock::new();
static REAL_SETSOCKOPT: OnceLock<RealSetSockOptFn> = OnceLock::new();
static REAL_GETSOCKOPT: OnceLock<RealGetSockOptFn> = OnceLock::new();
static REAL_SENDTO: OnceLock<RealSendToFn> = OnceLock::new();
static REAL_SENDMSG: OnceLock<RealSendMsgFn> = OnceLock::new();
static REAL_RECVFROM: OnceLock<RealRecvFromFn> = OnceLock::new();
static REAL_RECVMSG: OnceLock<RealRecvMsgFn> = OnceLock::new();
static REAL_CLOSE: OnceLock<RealCloseFn> = OnceLock::new();

thread_local! {
    static IN_HOOK: Cell<bool> = const { Cell::new(false) };
}

unsafe fn dlsym_next<T>(name: &'static [u8]) -> T {
    let cstr = CStr::from_bytes_with_nul_unchecked(name);
    let ptr = libc::dlsym(libc::RTLD_NEXT, cstr.as_ptr());
    assert!(!ptr.is_null(), "dlsym(RTLD_NEXT, {:?}) failed", cstr);
    std::mem::transmute_copy(&ptr)
}

#[inline]
fn real_socket() -> RealSocketFn {
    *REAL_SOCKET.get_or_init(|| unsafe { dlsym_next(b"socket\0") })
}
#[inline]
fn real_connect() -> RealConnectFn {
    *REAL_CONNECT.get_or_init(|| unsafe { dlsym_next(b"connect\0") })
}
#[inline]
fn real_bind() -> RealBindFn {
    *REAL_BIND.get_or_init(|| unsafe { dlsym_next(b"bind\0") })
}
#[inline]
fn real_getsockname() -> RealGetSockNameFn {
    *REAL_GETSOCKNAME.get_or_init(|| unsafe { dlsym_next(b"getsockname\0") })
}
#[inline]
fn real_getpeername() -> RealGetPeerNameFn {
    *REAL_GETPEERNAME.get_or_init(|| unsafe { dlsym_next(b"getpeername\0") })
}
#[inline]
fn real_setsockopt() -> RealSetSockOptFn {
    *REAL_SETSOCKOPT.get_or_init(|| unsafe { dlsym_next(b"setsockopt\0") })
}
#[inline]
fn real_getsockopt() -> RealGetSockOptFn {
    *REAL_GETSOCKOPT.get_or_init(|| unsafe { dlsym_next(b"getsockopt\0") })
}
#[inline]
fn real_sendto() -> RealSendToFn {
    *REAL_SENDTO.get_or_init(|| unsafe { dlsym_next(b"sendto\0") })
}
#[inline]
fn real_sendmsg() -> RealSendMsgFn {
    *REAL_SENDMSG.get_or_init(|| unsafe { dlsym_next(b"sendmsg\0") })
}
#[inline]
fn real_recvfrom() -> RealRecvFromFn {
    *REAL_RECVFROM.get_or_init(|| unsafe { dlsym_next(b"recvfrom\0") })
}
#[inline]
fn real_recvmsg() -> RealRecvMsgFn {
    *REAL_RECVMSG.get_or_init(|| unsafe { dlsym_next(b"recvmsg\0") })
}
#[inline]
fn real_close() -> RealCloseFn {
    *REAL_CLOSE.get_or_init(|| unsafe { dlsym_next(b"close\0") })
}

fn ensure_initialized() {
    init_router(
        real_socket(),
        real_sendto(),
        real_recvfrom(),
        real_setsockopt(),
    );
}

fn lookup_real_fd(app_fd: RawFd) -> Option<RawFd> {
    if let Ok(guard) = get_router().try_lock() {
        if let Some(ref st) = *guard {
            return st.proxies.get(&app_fd).map(|p| p.real_fd);
        }
    }
    None
}

unsafe fn get_peer_addr(fd: RawFd) -> Option<SocketAddr> {
    let mut storage: libc::sockaddr_storage = std::mem::zeroed();
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    if real_getpeername()(fd, &mut storage as *mut _ as *mut libc::sockaddr, &mut len) == 0 {
        raw_to_socket_addr(&storage as *const _ as *const libc::sockaddr, len)
    } else {
        None
    }
}

unsafe fn get_local_port(fd: RawFd) -> u16 {
    let mut storage: libc::sockaddr_storage = std::mem::zeroed();
    let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    if real_getsockname()(fd, &mut storage as *mut _ as *mut libc::sockaddr, &mut len) == 0 {
        raw_to_socket_addr(&storage as *const _ as *const libc::sockaddr, len)
            .map(|sa| sa.port())
            .unwrap_or(0)
    } else {
        0
    }
}

unsafe fn is_udp_socket(fd: RawFd) -> bool {
    let mut sock_type: libc::c_int = 0;
    let mut optlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    if real_getsockopt()(
        fd,
        libc::SOL_SOCKET,
        libc::SO_TYPE,
        &mut sock_type as *mut _ as *mut libc::c_void,
        &mut optlen,
    ) == 0
    {
        sock_type == libc::SOCK_DGRAM
    } else {
        false
    }
}

#[no_mangle]
pub unsafe extern "C" fn socket(
    domain: libc::c_int,
    ty: libc::c_int,
    protocol: libc::c_int,
) -> libc::c_int {
    let orig = real_socket();
    let base_ty = ty & 0xF;
    if (domain != libc::AF_INET && domain != libc::AF_INET6)
        || base_ty != libc::SOCK_DGRAM
        || std::env::var_os("WARP_RAM_DISABLE_HOOKS").is_some()
    {
        return orig(domain, ty, protocol);
    }

    let already_in = IN_HOOK.with(|c| {
        if c.get() {
            true
        } else {
            c.set(true);
            false
        }
    });
    if already_in {
        return orig(domain, ty, protocol);
    }

    let real_fd = orig(domain, ty | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, protocol);
    if real_fd < 0 {
        IN_HOOK.with(|c| c.set(false));
        return real_fd;
    }

    ensure_initialized();

    let mut sv = [-1i32; 2];
    let pair_flags = libc::SOCK_DGRAM | (ty & (libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC));
    if libc::socketpair(libc::AF_UNIX, pair_flags, 0, sv.as_mut_ptr()) != 0 {
        IN_HOOK.with(|c| c.set(false));
        return real_fd;
    }

    let mut registered = false;
    let mut should_clamp = false;
    if let Ok(mut guard) = get_router().lock() {
        if let Some(ref mut st) = *guard {
            should_clamp = st.mode == RouterMode::BootstrapTunnel;
            st.proxies.insert(
                sv[0],
                ProxySocket {
                    app_fd: sv[0],
                    peer_fd: sv[1],
                    real_fd,
                    domain,
                },
            );
            registered = true;
        }
    }
    if should_clamp {
        apply_pmtu_policy(real_setsockopt(), real_fd, domain, true);
    }

    IN_HOOK.with(|c| c.set(false));

    if registered {
        sv[0]
    } else {
        real_close()(sv[0]);
        real_close()(sv[1]);
        real_fd
    }
}

#[no_mangle]
pub unsafe extern "C" fn connect(
    sockfd: libc::c_int,
    addr: *const libc::sockaddr,
    addrlen: libc::socklen_t,
) -> libc::c_int {
    let target_fd = lookup_real_fd(sockfd).unwrap_or(sockfd);
    real_connect()(target_fd, addr, addrlen)
}

#[no_mangle]
pub unsafe extern "C" fn bind(
    sockfd: libc::c_int,
    addr: *const libc::sockaddr,
    addrlen: libc::socklen_t,
) -> libc::c_int {
    let target_fd = lookup_real_fd(sockfd).unwrap_or(sockfd);
    real_bind()(target_fd, addr, addrlen)
}

#[no_mangle]
pub unsafe extern "C" fn getsockname(
    sockfd: libc::c_int,
    addr: *mut libc::sockaddr,
    addrlen: *mut libc::socklen_t,
) -> libc::c_int {
    let target_fd = lookup_real_fd(sockfd).unwrap_or(sockfd);
    real_getsockname()(target_fd, addr, addrlen)
}

#[no_mangle]
pub unsafe extern "C" fn getpeername(
    sockfd: libc::c_int,
    addr: *mut libc::sockaddr,
    addrlen: *mut libc::socklen_t,
) -> libc::c_int {
    let target_fd = lookup_real_fd(sockfd).unwrap_or(sockfd);
    real_getpeername()(target_fd, addr, addrlen)
}

#[no_mangle]
pub unsafe extern "C" fn setsockopt(
    sockfd: libc::c_int,
    level: libc::c_int,
    optname: libc::c_int,
    optval: *const libc::c_void,
    optlen: libc::socklen_t,
) -> libc::c_int {
    let target_fd = lookup_real_fd(sockfd).unwrap_or(sockfd);
    let mut is_bootstrap = false;
    if level == libc::SOL_SOCKET && optname == libc::SO_MARK && !optval.is_null() {
        if let Ok(guard) = get_router().try_lock() {
            if let Some(ref st) = *guard {
                if st.wg_fd >= 0 {
                    let _ = real_setsockopt()(st.wg_fd, level, optname, optval, optlen);
                    if st.log_enabled {
                        let mark = *(optval as *const libc::c_int);
                        crate::tunnel::log_msg(&format!(
                            "[warp-ram-router] copied SO_MARK={:#x} to wg_fd={}",
                            mark, st.wg_fd
                        ));
                    }
                }
            }
        }
    }
    if let Ok(guard) = get_router().try_lock() {
        if let Some(ref st) = *guard {
            is_bootstrap = st.proxies.contains_key(&sockfd) && st.mode == RouterMode::BootstrapTunnel;
        }
    }
    // Keep PMTU clamped to 1280 during BootstrapTunnel even if app requests PMTUD_DO
    if is_bootstrap
        && ((level == libc::IPPROTO_IP && optname == libc::IP_MTU_DISCOVER)
            || (level == libc::IPPROTO_IPV6 && optname == libc::IPV6_MTU_DISCOVER))
    {
        let dont: libc::c_int = libc::IP_PMTUDISC_DONT;
        return real_setsockopt()(
            target_fd,
            level,
            optname,
            &dont as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    real_setsockopt()(target_fd, level, optname, optval, optlen)
}

#[no_mangle]
pub unsafe extern "C" fn getsockopt(
    sockfd: libc::c_int,
    level: libc::c_int,
    optname: libc::c_int,
    optval: *mut libc::c_void,
    optlen: *mut libc::socklen_t,
) -> libc::c_int {
    let target_fd = lookup_real_fd(sockfd).unwrap_or(sockfd);
    let res = real_getsockopt()(target_fd, level, optname, optval, optlen);
    if res == 0 && !optval.is_null() && !optlen.is_null() {
        let mut is_bootstrap = false;
        if let Ok(guard) = get_router().try_lock() {
            if let Some(ref st) = *guard {
                is_bootstrap =
                    st.proxies.contains_key(&sockfd) && st.mode == RouterMode::BootstrapTunnel;
            }
        }
        if is_bootstrap
            && (*optlen as usize) >= std::mem::size_of::<libc::c_int>()
            && ((level == libc::IPPROTO_IP && optname == libc::IP_MTU)
                || (level == libc::IPPROTO_IPV6 && optname == libc::IPV6_MTU))
        {
            let mtu_ptr = optval as *mut libc::c_int;
            if *mtu_ptr > 1280 {
                *mtu_ptr = 1280;
            }
        }
    }
    res
}

#[no_mangle]
pub unsafe extern "C" fn send(
    sockfd: libc::c_int,
    buf: *const libc::c_void,
    len: libc::size_t,
    flags: libc::c_int,
) -> libc::ssize_t {
    sendto(sockfd, buf, len, flags, std::ptr::null(), 0)
}

#[no_mangle]
pub unsafe extern "C" fn sendto(
    sockfd: libc::c_int,
    buf: *const libc::c_void,
    len: libc::size_t,
    flags: libc::c_int,
    dest_addr: *const libc::sockaddr,
    addrlen: libc::socklen_t,
) -> libc::ssize_t {
    let orig = real_sendto();
    let already_in = IN_HOOK.with(|c| {
        if c.get() {
            true
        } else {
            c.set(true);
            false
        }
    });
    if already_in {
        return orig(sockfd, buf, len, flags, dest_addr, addrlen);
    }

    let result = (|| {
        let net_fd = lookup_real_fd(sockfd).unwrap_or(sockfd);
        if buf.is_null() || !is_udp_socket(net_fd) {
            return orig(net_fd, buf, len, flags, dest_addr, addrlen);
        }

        let dst = if !dest_addr.is_null() && addrlen > 0 {
            raw_to_socket_addr(dest_addr, addrlen)
        } else {
            get_peer_addr(net_fd)
        };

        let Some(dst_addr) = dst else {
            return orig(net_fd, buf, len, flags, dest_addr, addrlen);
        };

        ensure_initialized();
        let src_port = get_local_port(net_fd);
        let payload = std::slice::from_raw_parts(buf as *const u8, len);

        let (handled, direct_burst, reject_emsgsize) = if let Ok(mut guard) = get_router().lock() {
            if let Some(ref mut state) = *guard {
                state.maybe_rearm_on_new_handshake(sockfd, &dst_addr, payload);
                // Clamp oversized Active PMTUD probes (> 1300B) during BootstrapTunnel
                // while never dropping below RFC 8200 minimum 1280B.
                if state.mode == RouterMode::BootstrapTunnel
                    && (state.all_traffic
                        || crate::packet::is_cloudflare_warp_ip(&dst_addr.ip()))
                    && payload.len() > 1300
                {
                    (false, None, true)
                } else if state.encapsulate_and_send(sockfd, src_port, dst_addr, payload) {
                    (true, None, false)
                } else {
                    state.register_fd_port(sockfd, src_port);
                    (false, state.take_direct_cover_burst(sockfd, &dst_addr), false)
                }
            } else {
                (false, None, false)
            }
        } else {
            (false, None, false)
        };

        if reject_emsgsize {
            *libc::__errno_location() = libc::EMSGSIZE;
            return -1;
        }

        if handled {
            len as libc::ssize_t
        } else {
            if let Some((_proto, burst)) = direct_burst {
                for pkt in burst {
                    let _ = orig(
                        net_fd,
                        pkt.as_ptr() as *const libc::c_void,
                        pkt.len(),
                        flags,
                        dest_addr,
                        addrlen,
                    );
                }
            }
            orig(net_fd, buf, len, flags, dest_addr, addrlen)
        }
    })();

    IN_HOOK.with(|c| c.set(false));
    result
}

#[no_mangle]
pub unsafe extern "C" fn sendmsg(
    sockfd: libc::c_int,
    msg: *const libc::msghdr,
    flags: libc::c_int,
) -> libc::ssize_t {
    let orig = real_sendmsg();
    let already_in = IN_HOOK.with(|c| {
        if c.get() {
            true
        } else {
            c.set(true);
            false
        }
    });
    if already_in {
        return orig(sockfd, msg, flags);
    }

    let result = (|| {
        let net_fd = lookup_real_fd(sockfd).unwrap_or(sockfd);
        if msg.is_null() || !is_udp_socket(net_fd) {
            return orig(net_fd, msg, flags);
        }
        let m = &*msg;
        let dst = if !m.msg_name.is_null() && m.msg_namelen > 0 {
            raw_to_socket_addr(m.msg_name as *const libc::sockaddr, m.msg_namelen)
        } else {
            get_peer_addr(net_fd)
        };
        let Some(dst_addr) = dst else {
            return orig(net_fd, msg, flags);
        };

        ensure_initialized();
        let src_port = get_local_port(net_fd);

        let iovecs = std::slice::from_raw_parts(m.msg_iov, m.msg_iovlen as usize);
        let total_len: usize = iovecs.iter().map(|v| v.iov_len).sum();
        let mut payload = Vec::with_capacity(total_len);
        for v in iovecs {
            if !v.iov_base.is_null() && v.iov_len > 0 {
                payload.extend_from_slice(std::slice::from_raw_parts(
                    v.iov_base as *const u8,
                    v.iov_len,
                ));
            }
        }

        let (should_try, direct_burst, reject_emsgsize) = if let Ok(mut guard) = get_router().lock() {
            if let Some(ref mut s) = *guard {
                s.maybe_rearm_on_new_handshake(sockfd, &dst_addr, &payload);
                if s.mode == RouterMode::BootstrapTunnel
                    && (s.all_traffic || crate::packet::is_cloudflare_warp_ip(&dst_addr.ip()))
                    && payload.len() > 1300
                {
                    (false, None, true)
                } else if s.should_intercept(sockfd, &dst_addr) {
                    (true, None, false)
                } else {
                    s.register_fd_port(sockfd, src_port);
                    (false, s.take_direct_cover_burst(sockfd, &dst_addr), false)
                }
            } else {
                (false, None, false)
            }
        } else {
            (false, None, false)
        };

        if reject_emsgsize {
            *libc::__errno_location() = libc::EMSGSIZE;
            return -1;
        }

        if !should_try {
            if let Some((_proto, burst)) = direct_burst {
                let sendto_orig = real_sendto();
                let (sa_storage, sa_len) = socket_addr_to_raw(dst_addr);
                for pkt in burst {
                    let _ = sendto_orig(
                        net_fd,
                        pkt.as_ptr() as *const libc::c_void,
                        pkt.len(),
                        flags,
                        &sa_storage as *const _ as *const libc::sockaddr,
                        sa_len,
                    );
                }
            }
            return orig(net_fd, msg, flags);
        }

        let handled = if let Ok(mut guard) = get_router().lock() {
            if let Some(ref mut state) = *guard {
                state.encapsulate_and_send(sockfd, src_port, dst_addr, &payload)
            } else {
                false
            }
        } else {
            false
        };

        if handled {
            total_len as libc::ssize_t
        } else {
            orig(net_fd, msg, flags)
        }
    })();

    IN_HOOK.with(|c| c.set(false));
    result
}

#[no_mangle]
pub unsafe extern "C" fn recv(
    sockfd: libc::c_int,
    buf: *mut libc::c_void,
    len: libc::size_t,
    flags: libc::c_int,
) -> libc::ssize_t {
    recvfrom(
        sockfd,
        buf,
        len,
        flags,
        std::ptr::null_mut(),
        std::ptr::null_mut(),
    )
}

#[no_mangle]
pub unsafe extern "C" fn recvfrom(
    sockfd: libc::c_int,
    buf: *mut libc::c_void,
    len: libc::size_t,
    flags: libc::c_int,
    src_addr: *mut libc::sockaddr,
    addrlen: *mut libc::socklen_t,
) -> libc::ssize_t {
    let orig = real_recvfrom();
    let already_in = IN_HOOK.with(|c| {
        if c.get() {
            true
        } else {
            c.set(true);
            false
        }
    });
    if already_in {
        return orig(sockfd, buf, len, flags, src_addr, addrlen);
    }

    let result = (|| {
        let is_proxy = lookup_real_fd(sockfd).is_some();
        if !buf.is_null() && (is_proxy || is_udp_socket(sockfd)) {
            if let Ok(mut guard) = get_router().lock() {
                if let Some(ref mut state) = *guard {
                    if let Some((peer, data)) = state.pop_inbound(sockfd) {
                        if state.log_enabled {
                            crate::tunnel::log_msg(&format!(
                                "[warp-ram-router] -> APP recvfrom(fd={} len={})",
                                sockfd,
                                data.len()
                            ));
                        }
                        let copy_len = data.len().min(len);
                        std::ptr::copy_nonoverlapping(data.as_ptr(), buf as *mut u8, copy_len);
                        if !src_addr.is_null() && !addrlen.is_null() {
                            let (raw, raw_len) = socket_addr_to_raw(peer);
                            let to_copy = (*addrlen).min(raw_len) as usize;
                            std::ptr::copy_nonoverlapping(
                                &raw as *const _ as *const u8,
                                src_addr as *mut u8,
                                to_copy,
                            );
                            *addrlen = raw_len;
                        }
                        return copy_len as libc::ssize_t;
                    }
                }
            }
        }
        orig(sockfd, buf, len, flags, src_addr, addrlen)
    })();

    IN_HOOK.with(|c| c.set(false));
    result
}

#[no_mangle]
pub unsafe extern "C" fn recvmsg(
    sockfd: libc::c_int,
    msg: *mut libc::msghdr,
    flags: libc::c_int,
) -> libc::ssize_t {
    let orig = real_recvmsg();
    let already_in = IN_HOOK.with(|c| {
        if c.get() {
            true
        } else {
            c.set(true);
            false
        }
    });
    if already_in {
        return orig(sockfd, msg, flags);
    }

    let result = (|| {
        let is_proxy = lookup_real_fd(sockfd).is_some();
        if !msg.is_null() && (is_proxy || is_udp_socket(sockfd)) {
            if let Ok(mut guard) = get_router().lock() {
                if let Some(ref mut state) = *guard {
                    if let Some((peer, data)) = state.pop_inbound(sockfd) {
                        if state.log_enabled {
                            crate::tunnel::log_msg(&format!(
                                "[warp-ram-router] -> APP recvfrom(fd={} len={})",
                                sockfd,
                                data.len()
                            ));
                        }
                        let m = &mut *msg;
                        let iovecs =
                            std::slice::from_raw_parts_mut(m.msg_iov, m.msg_iovlen as usize);
                        let mut offset = 0usize;
                        for v in iovecs {
                            if offset >= data.len() {
                                break;
                            }
                            if !v.iov_base.is_null() && v.iov_len > 0 {
                                let n = (data.len() - offset).min(v.iov_len);
                                std::ptr::copy_nonoverlapping(
                                    data[offset..].as_ptr(),
                                    v.iov_base as *mut u8,
                                    n,
                                );
                                offset += n;
                            }
                        }
                        if !m.msg_name.is_null() && m.msg_namelen > 0 {
                            let (raw, raw_len) = socket_addr_to_raw(peer);
                            let to_copy = (m.msg_namelen).min(raw_len) as usize;
                            std::ptr::copy_nonoverlapping(
                                &raw as *const _ as *const u8,
                                m.msg_name as *mut u8,
                                to_copy,
                            );
                            m.msg_namelen = raw_len;
                        }
                        m.msg_controllen = 0;
                        m.msg_flags = 0;
                        return offset as libc::ssize_t;
                    }
                }
            }
        }
        orig(sockfd, msg, flags)
    })();

    IN_HOOK.with(|c| c.set(false));
    result
}

#[no_mangle]
pub unsafe extern "C" fn close(fd: libc::c_int) -> libc::c_int {
    let orig = real_close();
    if let Ok(mut guard) = get_router().try_lock() {
        if let Some(ref mut state) = *guard {
            if let Some(proxy) = state.remove_fd(fd) {
                orig(proxy.peer_fd);
                orig(proxy.real_fd);
            }
        }
    }
    orig(fd)
}
