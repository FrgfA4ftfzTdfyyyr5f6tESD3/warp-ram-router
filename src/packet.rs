use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

/// Returns true if `ip` belongs to Cloudflare WARP anycast IPv4/IPv6 ranges (AS13335).
#[inline]
pub fn is_cloudflare_warp_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [b0, b1, b2, _] = v4.octets();
            (b0 == 162 && b1 == 159 && (192..=203).contains(&b2))
                || (b0 == 188 && b1 == 114 && (96..=99).contains(&b2))
        }
        IpAddr::V6(v6) => {
            let b = v6.octets();
            b[0] == 0x26
                && b[1] == 0x06
                && b[2] == 0x47
                && b[3] == 0x00
                && ((b[4] == 0x01 && b[5] <= 0x03)
                    || (b[4] == 0x00 && (b[5] == 0xd0 || b[5] == 0xd1)))
        }
    }
}

/// Detects whether an inbound UDP payload from Cloudflare WARP indicates an
/// established session (QUIC 1-RTT Short Header or WireGuard Transport Data).
#[inline]
pub fn is_warp_connected_packet(payload: &[u8]) -> bool {
    if payload.is_empty() {
        return false;
    }
    let b0 = payload[0];
    let wg_type = b0 & 0x3F;

    // Exclude WireGuard control packets (Init=148B, Resp=92B, Cookie=64B)
    if (wg_type == 1 && payload.len() == 148)
        || (wg_type == 2 && payload.len() == 92)
        || (b0 == 3 && payload.len() == 64)
    {
        return false;
    }

    // Cloudflare WARP WireGuard Transport Data (type 0x04 or masked 0x44/0xC4, >= 32 bytes)
    if wg_type == 4 && payload.len() >= 32 {
        return true;
    }

    // QUIC Short Header (1-RTT): bit 7 == 0 (short header), bit 6 == 1 (fixed bit)
    if (b0 & 0x80) == 0 && (b0 & 0x40) != 0 && payload.len() >= 20 {
        return true;
    }

    false
}

/// Detects a fresh WARP session handshake initiation (QUIC Long Header Initial >= 1200B
/// or WireGuard Handshake Initiation 148B).
#[inline]
pub fn is_warp_handshake_init(payload: &[u8]) -> bool {
    if payload.len() >= 1200 && (payload[0] & 0x80) != 0 {
        return true;
    }
    if payload.len() >= 148 {
        let b0 = payload[0];
        let wg_type = b0 & 0x3F;
        if wg_type == 1 && (b0 == 1 || (b0 & 0xC0) == 0xC0) {
            return true;
        }
    }
    false
}

/// Build a raw IPv4 + UDP packet into `out` and return total byte length.
pub fn build_ipv4_udp(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let udp_len = 8usize.checked_add(payload.len())?;
    let total_len = 20usize.checked_add(udp_len)?;
    if out.len() < total_len || total_len > u16::MAX as usize {
        return None;
    }

    // IPv4 Header (20 bytes)
    out[0] = 0x45;
    out[1] = 0x00;
    out[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    out[4..6].copy_from_slice(&[0x12, 0x34]); // Identification
    out[6..8].copy_from_slice(&[0x40, 0x00]); // Don't Fragment
    out[8] = 64; // TTL
    out[9] = 17; // Protocol: UDP
    out[10..12].copy_from_slice(&[0, 0]);
    out[12..16].copy_from_slice(&src_ip.octets());
    out[16..20].copy_from_slice(&dst_ip.octets());

    let ip_cksum = ones_complement_checksum(&out[..20], 0);
    out[10..12].copy_from_slice(&ip_cksum.to_be_bytes());

    // UDP Header (8 bytes)
    out[20..22].copy_from_slice(&src_port.to_be_bytes());
    out[22..24].copy_from_slice(&dst_port.to_be_bytes());
    out[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    out[26..28].copy_from_slice(&[0, 0]);
    out[28..total_len].copy_from_slice(payload);

    let mut pseudo_sum: u32 = 0;
    pseudo_sum += sum_words(&src_ip.octets());
    pseudo_sum += sum_words(&dst_ip.octets());
    pseudo_sum += 17u32 + (udp_len as u32);
    let mut udp_cksum = ones_complement_checksum(&out[20..total_len], pseudo_sum);
    if udp_cksum == 0 {
        udp_cksum = 0xFFFF;
    }
    out[26..28].copy_from_slice(&udp_cksum.to_be_bytes());

    Some(total_len)
}

/// Build a raw IPv6 + UDP packet into `out` and return total byte length.
pub fn build_ipv6_udp(
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
    out: &mut [u8],
) -> Option<usize> {
    let udp_len = 8usize.checked_add(payload.len())?;
    let total_len = 40usize.checked_add(udp_len)?;
    if out.len() < total_len || udp_len > u16::MAX as usize {
        return None;
    }

    // IPv6 Header (40 bytes)
    out[0..4].copy_from_slice(&[0x60, 0x00, 0x00, 0x00]);
    out[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    out[6] = 17; // Next Header: UDP
    out[7] = 64; // Hop Limit
    out[8..24].copy_from_slice(&src_ip.octets());
    out[24..40].copy_from_slice(&dst_ip.octets());

    // UDP Header (8 bytes)
    out[40..42].copy_from_slice(&src_port.to_be_bytes());
    out[42..44].copy_from_slice(&dst_port.to_be_bytes());
    out[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
    out[46..48].copy_from_slice(&[0, 0]);
    out[48..total_len].copy_from_slice(payload);

    let mut pseudo_sum: u32 = 0;
    pseudo_sum += sum_words(&src_ip.octets());
    pseudo_sum += sum_words(&dst_ip.octets());
    pseudo_sum += 17u32 + (udp_len as u32);
    let mut udp_cksum = ones_complement_checksum(&out[40..total_len], pseudo_sum);
    if udp_cksum == 0 {
        udp_cksum = 0xFFFF;
    }
    out[46..48].copy_from_slice(&udp_cksum.to_be_bytes());

    Some(total_len)
}

/// Parse a raw IPv4/IPv6 UDP packet, returning `(src_addr, dst_port, udp_payload)`.
pub fn parse_ip_udp(pkt: &[u8]) -> Option<(SocketAddr, u16, &[u8])> {
    if pkt.is_empty() {
        return None;
    }
    let version = pkt[0] >> 4;
    match version {
        4 => {
            if pkt.len() < 28 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 8 || pkt[9] != 17 {
                return None;
            }
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            let end = total_len.min(pkt.len());
            if end < ihl + 8 {
                return None;
            }
            let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            let udp = &pkt[ihl..end];
            let src_port = u16::from_be_bytes([udp[0], udp[1]]);
            let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
            let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
            if udp_len < 8 || udp.len() < udp_len {
                return None;
            }
            Some((SocketAddr::new(IpAddr::V4(src_ip), src_port), dst_port, &udp[8..udp_len]))
        }
        6 => {
            if pkt.len() < 48 || pkt[6] != 17 {
                return None;
            }
            let payload_len = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            let end = (40 + payload_len).min(pkt.len());
            if end < 48 {
                return None;
            }
            let mut src_bytes = [0u8; 16];
            src_bytes.copy_from_slice(&pkt[8..24]);
            let src_ip = Ipv6Addr::from(src_bytes);
            let udp = &pkt[40..end];
            let src_port = u16::from_be_bytes([udp[0], udp[1]]);
            let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
            let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
            if udp_len < 8 || udp.len() < udp_len {
                return None;
            }
            Some((SocketAddr::new(IpAddr::V6(src_ip), src_port), dst_port, &udp[8..udp_len]))
        }
        _ => None,
    }
}

#[inline]
fn sum_words(bytes: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < bytes.len() {
        sum += u16::from_be_bytes([bytes[i], bytes[i + 1]]) as u32;
        i += 2;
    }
    if i < bytes.len() {
        sum += (bytes[i] as u32) << 8;
    }
    sum
}

#[inline]
fn ones_complement_checksum(data: &[u8], initial: u32) -> u16 {
    let mut sum = initial + sum_words(data);
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}
