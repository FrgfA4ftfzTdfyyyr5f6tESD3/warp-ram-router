use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use boringtun::x25519::{PublicKey, StaticSecret};

/// Parsed WireGuard peer & interface configuration from `wg.conf`.
#[derive(Clone)]
pub struct WgConfig {
    pub private_key: StaticSecret,
    pub peer_public_key: PublicKey,
    pub preshared_key: Option<[u8; 32]>,
    pub endpoint: SocketAddr,
    pub local_v4: Option<Ipv4Addr>,
    pub local_v6: Option<Ipv6Addr>,
    pub persistent_keepalive: Option<u16>,
}

impl WgConfig {
    /// Load `WgConfig` from `WARP_RAM_WG_CONF` env var or default paths.
    pub fn load_default() -> Result<Self, String> {
        let candidates = [
            std::env::var("WARP_RAM_WG_CONF").ok(),
            Some("wg.conf".to_string()),
            #[cfg(windows)]
            Some(r"C:\warp-ram\wg.conf".to_string()),
            #[cfg(unix)]
            Some("/home/gtf/projects/warp-ram-router/wg.conf".to_string()),
            #[cfg(unix)]
            Some("/etc/warp-ram-router/wg.conf".to_string()),
        ];

        for candidate in candidates.into_iter().flatten() {
            let p = Path::new(&candidate);
            if p.exists() {
                let text = fs::read_to_string(p)
                    .map_err(|e| format!("failed to read {}: {}", p.display(), e))?;
                return Self::parse(&text);
            }
        }
        Err("wg.conf not found (set WARP_RAM_WG_CONF)".to_string())
    }

    /// Parse standard INI-style `wg.conf` contents.
    pub fn parse(content: &str) -> Result<Self, String> {
        let mut section = "";
        let mut private_key: Option<StaticSecret> = None;
        let mut peer_public_key: Option<PublicKey> = None;
        let mut preshared_key: Option<[u8; 32]> = None;
        let mut endpoint: Option<SocketAddr> = None;
        let mut local_v4: Option<Ipv4Addr> = None;
        let mut local_v6: Option<Ipv6Addr> = None;
        let mut persistent_keepalive: Option<u16> = None;

        for raw_line in content.lines() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = &line[1..line.len() - 1];
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();

            match (section, key.as_str()) {
                ("Interface", "privatekey") => {
                    let bytes = decode_key32(val, "PrivateKey")?;
                    private_key = Some(StaticSecret::from(bytes));
                }
                ("Interface", "address") => {
                    for part in val.split(',') {
                        let ip_str = part.trim().split('/').next().unwrap_or("").trim();
                        if let Ok(v4) = ip_str.parse::<Ipv4Addr>() {
                            if local_v4.is_none() {
                                local_v4 = Some(v4);
                            }
                        } else if let Ok(v6) = ip_str.parse::<Ipv6Addr>() {
                            if local_v6.is_none() {
                                local_v6 = Some(v6);
                            }
                        }
                    }
                }
                ("Peer", "publickey") => {
                    let bytes = decode_key32(val, "PublicKey")?;
                    peer_public_key = Some(PublicKey::from(bytes));
                }
                ("Peer", "presharedkey") => {
                    let bytes = decode_key32(val, "PresharedKey")?;
                    preshared_key = Some(bytes);
                }
                ("Peer", "endpoint") => {
                    endpoint = Some(
                        val.parse::<SocketAddr>()
                            .map_err(|e| format!("invalid Endpoint '{}': {}", val, e))?,
                    );
                }
                ("Peer", "persistentkeepalive") => {
                    if let Ok(secs) = val.parse::<u16>() {
                        if secs > 0 {
                            persistent_keepalive = Some(secs);
                        }
                    }
                }
                _ => {}
            }
        }

        Ok(Self {
            private_key: private_key.ok_or("missing [Interface] PrivateKey")?,
            peer_public_key: peer_public_key.ok_or("missing [Peer] PublicKey")?,
            preshared_key,
            endpoint: endpoint.ok_or("missing [Peer] Endpoint")?,
            local_v4,
            local_v6,
            persistent_keepalive,
        })
    }
}

fn decode_key32(b64: &str, name: &str) -> Result<[u8; 32], String> {
    let raw = BASE64
        .decode(b64.trim())
        .map_err(|e| format!("invalid base64 {}: {}", name, e))?;
    if raw.len() != 32 {
        return Err(format!("{} must be 32 bytes, got {}", name, raw.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}
