use std::time::{SystemTime, UNIX_EPOCH};

/// Tier-1 Golden Protocols for AUTO mode (0), excluding quic_v1 (2):
/// [4] webrtc, [17] discord, [10] stun, [15] zoom, [6] dns
const TIER1_PROTOS: [u8; 5] = [4, 17, 10, 15, 6];

#[derive(Clone, Debug)]
pub struct CoverEngine {
    pub configured_proto: u8,
    pub cover_count: usize,
    pub tier1_idx: usize,
    rng_state: u64,
}

impl CoverEngine {
    pub fn from_env() -> Self {
        let proto = std::env::var("WARP_COVER_PROTO")
            .ok()
            .and_then(|v| v.parse::<u8>().ok())
            .filter(|&p| p <= 17)
            .unwrap_or(0);
        let count = std::env::var("WARP_COVER_COUNT")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .map(|c| c.clamp(1, 8))
            .unwrap_or(4);
        Self::new(proto, count)
    }

    pub fn new(configured_proto: u8, cover_count: usize) -> Self {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x9E37_79B9_7F4A_7C15);
        Self {
            configured_proto: if configured_proto <= 17 { configured_proto } else { 0 },
            cover_count: cover_count.clamp(1, 8),
            tier1_idx: 0,
            rng_state: seed ^ 0x517C_C1B7_2722_0A95,
        }
    }

    /// Pick the active protocol ID (`1..=17`). If `configured_proto == 0` (AUTO),
    /// rotates cleanly across the 6 Tier-1 Golden Protocols without repeating.
    pub fn next_proto_id(&mut self) -> u8 {
        if self.configured_proto != 0 {
            return self.configured_proto;
        }
        let p = TIER1_PROTOS[self.tier1_idx % TIER1_PROTOS.len()];
        self.tier1_idx = (self.tier1_idx + 1) % TIER1_PROTOS.len();
        p
    }

    pub fn proto_name(id: u8) -> &'static str {
        match id {
            0 => "auto",
            1 => "junk",
            2 => "quic_v1",
            3 => "quic_v2",
            4 => "webrtc",
            5 => "dtls",
            6 => "dns",
            7 => "esp",
            8 => "utp",
            9 => "raknet",
            10 => "stun",
            11 => "turn",
            12 => "steam",
            13 => "sdr",
            14 => "riot",
            15 => "zoom",
            16 => "rdp",
            17 => "discord",
            _ => "quic_v1",
        }
    }

    /// Build a Stateful CPS Cover Packet for `proto_id` (`1..=17`) and 1-based `seq`.
    /// - `seq == 1` (I1): Authentic protocol signature + entropy
    /// - `seq >  1` (I2): Dynamic session with 32-bit BE Unix timestamp + 32-bit BE seq
    pub fn build_packet(&mut self, proto_id: u8, seq: u32) -> Vec<u8> {
        let (s_min, s_max) = Self::size_range(proto_id);
        let size = self.rand_range(s_min, s_max);
        let mut hdr = Vec::with_capacity(32);

        match proto_id {
            1 => {
                // Classic Random Junk (AmneziaWG)
                let mut out = vec![0u8; size];
                if seq > 1 && size >= 8 {
                    let ts = Self::unix_ts_u32();
                    out[0..4].copy_from_slice(&ts.to_be_bytes());
                    out[4..8].copy_from_slice(&seq.to_be_bytes());
                    self.fill_random(&mut out[8..]);
                } else {
                    self.fill_random(&mut out);
                }
                return out;
            }
            2 => {
                // QUIC v1 / HTTP/3 Short Header (0x43)
                hdr.push(0x43);
                self.push_random(&mut hdr, 8);
                hdr.extend_from_slice(&(seq as u16).to_be_bytes());
                hdr.extend_from_slice(&[0x00, 0x00]);
                self.push_random(&mut hdr, 7);
            }
            3 => {
                // QUIC v2 / RFC 9369 Initial Long Header
                hdr.extend_from_slice(&[0xD0, 0x6B, 0x33, 0x43, 0xCF, 0x08]);
                self.push_random(&mut hdr, 8);
                hdr.extend_from_slice(&[0x00, 0x00, 0x44, 0x50, (seq & 0xFF) as u8]);
            }
            4 => {
                // WebRTC / SRTP (RTP v2 PT=96)
                let ts = seq.wrapping_mul(160);
                hdr.extend_from_slice(&[0x80, 0x60]);
                hdr.extend_from_slice(&(seq as u16).to_be_bytes());
                hdr.extend_from_slice(&ts.to_be_bytes());
                hdr.extend_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x00, 0x00]);
                self.push_random(&mut hdr, 6);
            }
            5 => {
                // DTLS 1.2 Application Data Record
                let frag_len = size.saturating_sub(13) as u16;
                hdr.extend_from_slice(&[0x17, 0xFE, 0xFD, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
                hdr.extend_from_slice(&(seq as u16).to_be_bytes());
                hdr.extend_from_slice(&frag_len.to_be_bytes());
                hdr.extend_from_slice(&[0x00, 0x00]);
                self.push_random(&mut hdr, 5);
            }
            6 => {
                // DNS Query (RFC 1035)
                let tx_id = (self.next_u64() as u16).max(1);
                hdr.extend_from_slice(&tx_id.to_be_bytes());
                hdr.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
                self.push_random(&mut hdr, 8);
                hdr.extend_from_slice(&[0x00, 0x01]);
            }
            7 => {
                // IPsec NAT-T ESP
                hdr.extend_from_slice(&[0x19, 0x84, 0x07, 0x10]);
                hdr.extend_from_slice(&seq.to_be_bytes());
                hdr.extend_from_slice(&[0x00, 0x00]);
                self.push_random(&mut hdr, 8);
                hdr.extend_from_slice(&[0x00, 0x00]);
            }
            8 => {
                // uTP BitTorrent
                let micros = Self::unix_micros_u32();
                hdr.extend_from_slice(&[0x21, 0x00, 0x04, 0xD2]);
                hdr.extend_from_slice(&micros.to_be_bytes());
                hdr.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00]);
                hdr.extend_from_slice(&(seq as u16).to_be_bytes());
                hdr.extend_from_slice(&(seq.saturating_sub(1) as u16).to_be_bytes());
            }
            9 => {
                // RakNet Gaming (Minecraft Bedrock)
                let body_bytes = size.saturating_sub(7);
                let bit_len = (body_bytes.saturating_mul(8)) as u16;
                hdr.push(0x84);
                Self::push_u24le(&mut hdr, seq);
                hdr.push(0x40);
                hdr.extend_from_slice(&bit_len.to_be_bytes());
                Self::push_u24le(&mut hdr, seq);
                hdr.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
                self.push_random(&mut hdr, 6);
            }
            10 => {
                // STUN / ICE Binding Request
                let msg_len = (size.saturating_sub(20) / 4) * 4;
                hdr.extend_from_slice(&[0x00, 0x01]);
                hdr.extend_from_slice(&(msg_len as u16).to_be_bytes());
                hdr.extend_from_slice(&[0x21, 0x12, 0xA4, 0x42]);
                self.push_random(&mut hdr, 12);
                return self.finish_lead_payload(hdr, 20 + msg_len, seq);
            }
            11 => {
                // TURN ChannelData
                let data_len = size.saturating_sub(4) as u16;
                hdr.extend_from_slice(&[0x40, 0x00]);
                hdr.extend_from_slice(&data_len.to_be_bytes());
                hdr.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
                self.push_random(&mut hdr, 12);
            }
            12 => {
                // Steam / Valve Source Query
                hdr.extend_from_slice(b"\xFF\xFF\xFF\xFFTSource Engine Query\x00");
            }
            13 => {
                // Steam Datagram Relay (CS2 SDR)
                hdr.extend_from_slice(&[0x01, 0x00, 0x01, 0x00, 0x00]);
                hdr.extend_from_slice(&seq.to_be_bytes());
                hdr.extend_from_slice(&[0x00, 0x00]);
                self.push_random(&mut hdr, 9);
            }
            14 => {
                // Riot Games (Valorant / LoL)
                hdr.extend_from_slice(&[0x00, 0x01, 0x02]);
                hdr.extend_from_slice(&seq.to_be_bytes());
                hdr.extend_from_slice(&[0x00, 0x00]);
                self.push_random(&mut hdr, 11);
            }
            15 => {
                // Zoom Media Stream
                let ts = seq.wrapping_mul(3000);
                hdr.extend_from_slice(&[0x80, 0x62]);
                hdr.extend_from_slice(&(seq as u16).to_be_bytes());
                hdr.extend_from_slice(&ts.to_be_bytes());
                hdr.extend_from_slice(&[0x4A, 0x53, 0x54, 0x55, 0x00, 0x00]);
                self.push_random(&mut hdr, 6);
            }
            16 => {
                // Microsoft RDP over UDP (MS-RDPEUDP)
                hdr.extend_from_slice(&[0xD0, 0x00, 0x00, 0x01]);
                hdr.extend_from_slice(&seq.to_be_bytes());
                hdr.extend_from_slice(&[0x00, 0x00]);
                self.push_random(&mut hdr, 8);
                hdr.extend_from_slice(&[0x00, 0x00]);
            }
            17 => {
                // Discord Voice & Media
                let ts = seq.wrapping_mul(960);
                hdr.extend_from_slice(&[0x80, 0x78]);
                hdr.extend_from_slice(&(seq as u16).to_be_bytes());
                hdr.extend_from_slice(&ts.to_be_bytes());
                hdr.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00]);
                self.push_random(&mut hdr, 6);
            }
            _ => {
                // Fallback to QUIC v1
                hdr.push(0x43);
                self.push_random(&mut hdr, 8);
                hdr.extend_from_slice(&(seq as u16).to_be_bytes());
                hdr.extend_from_slice(&[0x00, 0x00]);
                self.push_random(&mut hdr, 7);
            }
        }

        self.finish_lead_payload(hdr, size, seq)
    }

    fn finish_lead_payload(&mut self, mut out: Vec<u8>, target_size: usize, seq: u32) -> Vec<u8> {
        let pad_len = target_size.saturating_sub(out.len());
        if pad_len == 0 {
            return out;
        }
        out.reserve(pad_len);
        if seq > 1 && pad_len >= 8 {
            let ts = Self::unix_ts_u32();
            out.extend_from_slice(&ts.to_be_bytes());
            out.extend_from_slice(&seq.to_be_bytes());
            self.push_random(&mut out, pad_len - 8);
        } else if seq > 1 && pad_len >= 4 {
            let ts = Self::unix_ts_u32();
            out.extend_from_slice(&ts.to_be_bytes());
            self.push_random(&mut out, pad_len - 4);
        } else {
            self.push_random(&mut out, pad_len);
        }
        out
    }

    fn size_range(proto_id: u8) -> (usize, usize) {
        match proto_id {
            1 => (100, 950),
            2 | 3 => (1200, 1250),
            4 => (64, 220),
            5 => (180, 350),
            6 => (42, 68),
            7 => (100, 850),
            8 => (60, 400),
            9 => (100, 500),
            10 => (48, 120),
            11 => (48, 100),
            12 => (40, 120),
            13 => (60, 150),
            14 => (50, 120),
            15 => (80, 240),
            16 => (70, 200),
            17 => (60, 160),
            _ => (1200, 1250),
        }
    }

    fn push_u24le(buf: &mut Vec<u8>, n: u32) {
        buf.push((n & 0xFF) as u8);
        buf.push(((n >> 8) & 0xFF) as u8);
        buf.push(0);
    }

    fn unix_ts_u32() -> u32 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0)
    }

    fn unix_micros_u32() -> u32 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros() as u32)
            .unwrap_or(0)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.rng_state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        if x == 0 {
            x = 0x9E37_79B9_7F4A_7C15;
        }
        self.rng_state = x;
        x
    }

    fn rand_range(&mut self, min: usize, max: usize) -> usize {
        if min >= max {
            return min;
        }
        min + (self.next_u64() as usize % (max - min + 1))
    }

    fn fill_random(&mut self, buf: &mut [u8]) {
        let mut i = 0;
        while i < buf.len() {
            let r = self.next_u64().to_le_bytes();
            let take = (buf.len() - i).min(8);
            buf[i..i + take].copy_from_slice(&r[..take]);
            i += take;
        }
    }

    fn push_random(&mut self, out: &mut Vec<u8>, count: usize) {
        let start = out.len();
        out.resize(start + count, 0);
        self.fill_random(&mut out[start..]);
    }
}
