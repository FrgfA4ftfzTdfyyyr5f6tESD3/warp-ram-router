use crate::dpi_cover::CoverEngine;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const PROTON_GEN_EXE: &str = r"C:\warp-ram\protonvpn-wg-confgen.exe";
pub const SERVERS_JSON: &str = r"C:\warp-ram\servers.json";
pub const BASE_IDENTITY_CONF: &str = r"C:\warp-ram\base_identity.conf";
pub const HEALTHY_POOL_JSON: &str = r"C:\warp-ram\healthy_pool.json";
pub const WG_CONF_PATH: &str = r"C:\warp-ram\wg.conf";

#[derive(Clone, Debug)]
pub struct ProtonServer {
    pub name: String,
    pub country: String,
    pub city: String,
    pub load: u32,
    pub score: f64,
    pub has_ipv6: bool,
    pub hostname: String,
    pub entry_ip: String,
    pub ipv6_ip: Option<String>,
    pub public_key: String,
    pub rtt_v4_ms: Option<u32>,
    pub rtt_v6_ms: Option<u32>,
}

impl ProtonServer {
    pub fn best_rtt(&self, prefer_ipv6: bool) -> u32 {
        if prefer_ipv6 {
            self.rtt_v6_ms.or(self.rtt_v4_ms).unwrap_or(9999)
        } else {
            self.rtt_v4_ms.or(self.rtt_v6_ms).unwrap_or(9999)
        }
    }
}

fn json_unescape(s: &str) -> String {
    s.replace("\\\"", "\"")
        .replace("\\\\", "\\")
        .replace("\\/", "/")
}

fn extract_str_field(block: &str, key: &str) -> Option<String> {
    let pat = format!("\"{}\"", key);
    let idx = block.find(&pat)?;
    let rest = &block[idx + pat.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if let Some(s) = after.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                if let Some(nc) = chars.next() {
                    out.push(nc);
                }
            } else if c == '"' {
                return Some(json_unescape(&out));
            } else {
                out.push(c);
            }
        }
    }
    None
}

fn extract_num_field(block: &str, key: &str) -> Option<f64> {
    let pat = format!("\"{}\"", key);
    let idx = block.find(&pat)?;
    let rest = &block[idx + pat.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    let end = after
        .find(|c: char| !c.is_ascii_digit() && c != '.' && c != '-')
        .unwrap_or(after.len());
    after[..end].parse::<f64>().ok()
}

fn extract_bool_field(block: &str, key: &str) -> Option<bool> {
    let pat = format!("\"{}\"", key);
    let idx = block.find(&pat)?;
    let rest = &block[idx + pat.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if after.starts_with("true") {
        Some(true)
    } else if after.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

pub fn parse_servers_json(path: &str) -> Result<Vec<ProtonServer>, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("Cannot read {}: {}", path, e))?;
    let mut servers = Vec::new();
    let mut pos = 0usize;
    while let Some(rel) = raw[pos..].find("\"name\"") {
        let start = pos + rel;
        let next_pos = raw[start + 6..]
            .find("\"name\"")
            .map(|n| start + 6 + n)
            .unwrap_or(raw.len());
        let block = &raw[start..next_pos];
        pos = next_pos;

        let name = extract_str_field(block, "name").unwrap_or_default();
        let country = extract_str_field(block, "country").unwrap_or_default();
        let city = extract_str_field(block, "city").unwrap_or_default();
        let load = extract_num_field(block, "load").unwrap_or(100.0) as u32;
        let score = extract_num_field(block, "score").unwrap_or(99.0);
        let online = extract_bool_field(block, "online").unwrap_or(true);
        if !online || name.is_empty() || country.is_empty() {
            continue;
        }
        let has_ipv6 = block.contains("\"IPv6\"") || extract_str_field(block, "ipv6_ip").is_some();
        let hostname = extract_str_field(block, "hostname").unwrap_or_default();
        let entry_ip = extract_str_field(block, "entry_ip").unwrap_or_default();
        let ipv6_ip = extract_str_field(block, "ipv6_ip").filter(|s| !s.is_empty());
        let public_key = extract_str_field(block, "public_key").unwrap_or_default();
        let rtt_v4_ms = extract_num_field(block, "rtt_v4_ms").map(|v| v as u32);
        let rtt_v6_ms = extract_num_field(block, "rtt_v6_ms").map(|v| v as u32);

        if entry_ip.is_empty() || public_key.is_empty() {
            continue;
        }

        servers.push(ProtonServer {
            name,
            country,
            city,
            load,
            score,
            has_ipv6,
            hostname,
            entry_ip,
            ipv6_ip,
            public_key,
            rtt_v4_ms,
            rtt_v6_ms,
        });
    }
    Ok(servers)
}

pub fn save_healthy_pool(path: &str, servers: &[ProtonServer]) -> Result<(), String> {
    let mut out = String::from("[\n");
    for (i, s) in servers.iter().enumerate() {
        let comma = if i + 1 < servers.len() { "," } else { "" };
        let v6_str = s.ipv6_ip.as_deref().unwrap_or("");
        let r4 = s
            .rtt_v4_ms
            .map(|v| v.to_string())
            .unwrap_or_else(|| "null".to_string());
        let r6 = s
            .rtt_v6_ms
            .map(|v| v.to_string())
            .unwrap_or_else(|| "null".to_string());
        out.push_str(&format!(
            "  {{\"name\":\"{}\",\"country\":\"{}\",\"city\":\"{}\",\"load\":{},\"score\":{:.4},\"has_ipv6\":{},\"hostname\":\"{}\",\"entry_ip\":\"{}\",\"ipv6_ip\":\"{}\",\"public_key\":\"{}\",\"rtt_v4_ms\":{},\"rtt_v6_ms\":{}}}{}\n",
            s.name.replace('"', "\\\""),
            s.country,
            s.city.replace('"', "\\\""),
            s.load,
            s.score,
            s.has_ipv6,
            s.hostname,
            s.entry_ip,
            v6_str,
            s.public_key,
            r4,
            r6,
            comma
        ));
    }
    out.push_str("]\n");
    let tmp = format!("{}.tmp", path);
    fs::write(&tmp, out).map_err(|e| e.to_string())?;
    fs::rename(&tmp, path).map_err(|e| e.to_string())
}

pub fn load_base_private_key() -> Result<String, String> {
    let content = fs::read_to_string(BASE_IDENTITY_CONF)
        .map_err(|e| format!("Missing {}: {}", BASE_IDENTITY_CONF, e))?;
    for line in content.lines() {
        let t = line.trim();
        if let Some((k, v)) = t.split_once('=') {
            if k.trim().eq_ignore_ascii_case("PrivateKey") {
                return Ok(v.trim().to_string());
            }
        }
    }
    Err("No PrivateKey found in base_identity.conf".to_string())
}

fn decode_key_32(b64: &str) -> Option<[u8; 32]> {
    let bytes = B64.decode(b64.trim()).ok()?;
    if bytes.len() != 32 {
        return None;
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Some(arr)
}

fn probe_wg_handshake(
    priv_bytes: [u8; 32],
    peer_pub_b64: &str,
    addr: SocketAddr,
    port: u16,
    cover: &mut CoverEngine,
) -> Option<u32> {
    let pub_bytes = decode_key_32(peer_pub_b64)?;
    let bind_addr = match addr {
        SocketAddr::V4(_) => "0.0.0.0:0",
        SocketAddr::V6(_) => "[::]:0",
    };
    let target = SocketAddr::new(addr.ip(), port);
    let mut rx = [0u8; 512];

    for _attempt in 0..3 {
        let priv_key = StaticSecret::from(priv_bytes);
        let peer_pub = PublicKey::from(pub_bytes);
        let mut tunn = Tunn::new(priv_key, peer_pub, None, None, 0, None);
        let mut hs_buf = [0u8; 256];
        let pkt = match tunn.format_handshake_initiation(&mut hs_buf, true) {
            TunnResult::WriteToNetwork(p) => p.to_vec(),
            _ => return None,
        };

        let sock = UdpSocket::bind(bind_addr).ok()?;
        let _ = sock.set_read_timeout(Some(Duration::from_millis(1200)));
        let pid = cover.next_proto_id();
        for seq in 1..=cover.cover_count {
            let c = cover.build_packet(pid, seq as u32);
            let _ = sock.send_to(&c, target);
        }
        let t0 = Instant::now();
        if sock.send_to(&pkt, target).is_ok() {
            if let Ok((n, _)) = sock.recv_from(&mut rx) {
                if n >= 92 && rx[0] == 2 {
                    return Some(t0.elapsed().as_millis().max(1) as u32);
                }
            }
        }
    }
    None
}

fn resolve_ipv6(hostname: &str) -> Option<String> {
    if hostname.is_empty() {
        return None;
    }
    let addrs = (hostname, 51820).to_socket_addrs().ok()?;
    for a in addrs {
        if let SocketAddr::V6(v6) = a {
            return Some(v6.ip().to_string());
        }
    }
    None
}

pub fn scan_healthy_pool(stack_mode: &str, require_enter: bool) -> Result<Vec<ProtonServer>, String> {
    let priv_b64 = load_base_private_key()?;
    let priv_bytes = decode_key_32(&priv_b64).ok_or("Invalid PrivateKey in base_identity.conf")?;
    let servers = parse_servers_json(SERVERS_JSON)?;
    if servers.is_empty() {
        return Err("servers.json is empty".to_string());
    }

    if require_enter {
        println!("\n[IMPORTANT] Direct UDP Handshake Scan requires NO active VPN.");
        print!("Please ensure any VPN (including WARP) is disconnected, then press Enter...");
        io::stdout().flush().ok();
        let mut dummy = String::new();
        let _ = io::stdin().read_line(&mut dummy);
    }

    let do_v4 = stack_mode != "ipv6";
    let do_v6 = stack_mode != "ipv4";

    println!(
        "\n=== Scanning {} ProtonVPN servers (Pass1 V4={}, Pass2 V6={}) ===",
        servers.len(),
        do_v4,
        do_v6
    );

    let queue = Arc::new(Mutex::new((0usize, servers)));
    let results = Arc::new(Mutex::new(Vec::<ProtonServer>::new()));
    let workers = 16usize;
    let mut handles = Vec::new();

    for _ in 0..workers {
        let q = queue.clone();
        let res = results.clone();
        handles.push(thread::spawn(move || loop {
            let mut item = {
                let mut g = q.lock().unwrap();
                if g.0 >= g.1.len() {
                    break;
                }
                let idx = g.0;
                g.0 += 1;
                g.1[idx].clone()
            };

            let mut cover = CoverEngine::from_env();
            if do_v4 {
                if let Ok(ip4) = item.entry_ip.parse::<std::net::Ipv4Addr>() {
                    let addr = SocketAddr::new(std::net::IpAddr::V4(ip4), 51820);
                    item.rtt_v4_ms =
                        probe_wg_handshake(priv_bytes, &item.public_key, addr, 51820, &mut cover);
                }
            }
            if do_v6 && item.has_ipv6 {
                let v6_str = item
                    .ipv6_ip
                    .clone()
                    .or_else(|| resolve_ipv6(&item.hostname));
                if let Some(ref s6) = v6_str {
                    item.ipv6_ip = Some(s6.clone());
                    if let Ok(ip6) = s6.parse::<std::net::Ipv6Addr>() {
                        let addr = SocketAddr::new(std::net::IpAddr::V6(ip6), 51820);
                        item.rtt_v6_ms =
                            probe_wg_handshake(priv_bytes, &item.public_key, addr, 51820, &mut cover);
                    }
                }
            }

            if item.rtt_v4_ms.is_some() || item.rtt_v6_ms.is_some() {
                res.lock().unwrap().push(item);
            }
        }));
    }

    for h in handles {
        let _ = h.join();
    }

    let mut healthy = Arc::try_unwrap(results).unwrap().into_inner().unwrap();
    healthy.sort_by(|a, b| {
        a.country
            .cmp(&b.country)
            .then_with(|| a.best_rtt(true).cmp(&b.best_rtt(true)))
            .then_with(|| a.load.cmp(&b.load))
    });

    save_healthy_pool(HEALTHY_POOL_JSON, &healthy)?;

    let mut by_country: BTreeMap<String, (usize, usize, u32)> = BTreeMap::new();
    for s in &healthy {
        let e = by_country.entry(s.country.clone()).or_insert((0, 0, 9999));
        if let Some(r4) = s.rtt_v4_ms {
            e.0 += 1;
            e.2 = e.2.min(r4);
        }
        if let Some(r6) = s.rtt_v6_ms {
            e.1 += 1;
            e.2 = e.2.min(r6);
        }
    }

    println!("\nCountry | Healthy V4 | Healthy V6 | Best RTT");
    println!("--------+------------+------------+---------");
    for (c, (v4, v6, rtt)) in &by_country {
        println!("{:<7} | {:<10} | {:<10} | {}ms", c, v4, v6, rtt);
    }
    println!(
        "Total healthy servers: {} -> saved to {}\n",
        healthy.len(),
        HEALTHY_POOL_JSON
    );
    Ok(healthy)
}

pub fn write_wg_conf_atomic(
    priv_key: &str,
    server: &ProtonServer,
    prefer_ipv6: bool,
    port: u16,
) -> Result<bool, String> {
    let use_v6 = prefer_ipv6 && server.rtt_v6_ms.is_some() && server.ipv6_ip.is_some();
    let content = if use_v6 {
        let ip6 = server.ipv6_ip.as_deref().unwrap();
        format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.2.0.2/32, 2a07:b944::2:2/128\nDNS = 10.2.0.1, 2a07:b944::2:1\n\n[Peer]\n# {} ({}, IPv6)\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = [{}]:{}\nPersistentKeepalive = 25\n",
            priv_key, server.name, server.country, server.public_key, ip6, port
        )
    } else {
        format!(
            "[Interface]\nPrivateKey = {}\nAddress = 10.2.0.2/32\nDNS = 10.2.0.1\n\n[Peer]\n# {} ({}, IPv4)\nPublicKey = {}\nAllowedIPs = 0.0.0.0/0\nEndpoint = {}:{}\nPersistentKeepalive = 25\n",
            priv_key, server.name, server.country, server.public_key, server.entry_ip, port
        )
    };
    let tmp = format!("{}.tmp", WG_CONF_PATH);
    fs::write(&tmp, content).map_err(|e| e.to_string())?;
    fs::rename(&tmp, WG_CONF_PATH).map_err(|e| e.to_string())?;
    Ok(use_v6)
}

pub fn bootstrap_proton(
    username: &str,
    password_opt: Option<&str>,
    use_warp_tcp_bootstrap: bool,
) -> Result<(), String> {
    if !Path::new(PROTON_GEN_EXE).exists() {
        return Err(format!("Missing {}", PROTON_GEN_EXE));
    }
    if use_warp_tcp_bootstrap {
        println!("[Bootstrap] Starting WARP in MASQUE h3-with-h2-fallback (TCP 443)...");
        let _ = Command::new("warp-cli").args(["--accept-tos", "tunnel", "protocol", "set", "MASQUE"]).output();
        let _ = Command::new("warp-cli").args(["--accept-tos", "tunnel", "masque-options", "set", "h3-with-h2-fallback"]).output();
        let _ = Command::new("warp-cli").args(["--accept-tos", "mode", "warp"]).output();
        let _ = Command::new("warp-cli").args(["--accept-tos", "connect"]).output();
        for _ in 0..30 {
            if let Ok(o) = Command::new("warp-cli").args(["--accept-tos", "status"]).output() {
                if String::from_utf8_lossy(&o.stdout).contains("Connected") {
                    break;
                }
            }
            thread::sleep(Duration::from_millis(500));
        }
    }

    let run_gen = |args: &[&str]| -> Result<Vec<u8>, String> {
        let mut cmd = Command::new(PROTON_GEN_EXE);
        cmd.arg("--username").arg(username);
        if password_opt.is_some() {
            cmd.arg("--password-stdin").stdin(Stdio::piped());
        }
        cmd.args(args);
        let mut child = cmd.stdout(Stdio::piped()).spawn().map_err(|e| e.to_string())?;
        if let Some(pw) = password_opt {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(pw.as_bytes());
                let _ = stdin.write_all(b"\n");
            }
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("protonvpn-wg-confgen failed (exit {:?})", out.status.code()));
        }
        Ok(out.stdout)
    };

    println!("[Bootstrap] Fetching server list -> {} ...", SERVERS_JSON);
    let json_bytes = run_gen(&["--list-servers", "--free-only", "--json"])?;
    fs::write(SERVERS_JSON, &json_bytes).map_err(|e| e.to_string())?;

    if !Path::new(BASE_IDENTITY_CONF).exists() {
        println!("[Bootstrap] Generating 365d base identity -> {} ...", BASE_IDENTITY_CONF);
        let _ = run_gen(&[
            "--countries",
            "NL",
            "--free-only",
            "--ipv6",
            "--device-name",
            "warp-ram-router",
            "--output",
            BASE_IDENTITY_CONF,
        ])?;
    }

    if use_warp_tcp_bootstrap {
        let _ = Command::new("warp-cli").args(["--accept-tos", "disconnect"]).output();
        let _ = Command::new("warp-cli").args(["--accept-tos", "mode", "proxy"]).output();
        let _ = Command::new("warp-cli").args(["--accept-tos", "tunnel", "masque-options", "set", "h3-only"]).output();
    }
    Ok(())
}
