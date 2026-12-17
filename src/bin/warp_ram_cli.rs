#![allow(non_snake_case, non_camel_case_types)]

#[cfg(not(windows))]
fn main() {
    eprintln!("warp_ram_cli is a Windows-only tool. Build with --target x86_64-pc-windows-gnu.");
    std::process::exit(1);
}

#[cfg(windows)]
mod win_cli {
    use std::collections::BTreeMap;
    use std::ffi::c_void;
    use std::fs;
    use std::io::{self, BufRead, Write};
    use std::path::Path;
    use std::process::Command;
    use std::thread;
    use std::time::{Duration, Instant};
    use warp_ram_router::proton_pool::{
        self, HEALTHY_POOL_JSON, SERVERS_JSON,
    };

    type DWORD = u32;
    type BOOL = i32;
    type HANDLE = *mut c_void;
    type HINSTANCE = *mut c_void;

    const TH32CS_SNAPPROCESS: DWORD = 0x0000_0002;
    const TH32CS_SNAPMODULE: DWORD = 0x0000_0008;
    const TH32CS_SNAPMODULE32: DWORD = 0x0000_0010;
    const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;

    const BASE_DIR: &str = r"C:\warp-ram";
    const CONFIGS_DIR: &str = r"C:\warp-ram\configs";
    const SETTINGS_PATH: &str = r"C:\warp-ram\settings.conf";
    const DEFAULT_WG_CONF: &str = r"C:\warp-ram\wg.conf";
    const LOG_PATH: &str = r"C:\warp-ram\warp-ram-router.log";
    const DLL_PATH: &str = r"C:\warp-ram\warp_ram_router.dll";
    const INJECTOR_PATH: &str = r"C:\warp-ram\warp_injector.exe";

    #[repr(C)]
    struct PROCESSENTRY32W {
        dwSize: DWORD,
        cntUsage: DWORD,
        th32ProcessID: DWORD,
        th32DefaultHeapID: usize,
        th32ModuleID: DWORD,
        cntThreads: DWORD,
        th32ParentProcessID: DWORD,
        pcPriClassBase: i32,
        dwFlags: DWORD,
        szExeFile: [u16; 260],
    }

    #[repr(C)]
    struct MODULEENTRY32W {
        dwSize: DWORD,
        th32ModuleID: DWORD,
        th32ProcessID: DWORD,
        GlblcntUsage: DWORD,
        ProccntUsage: DWORD,
        modBaseAddr: *mut u8,
        modBaseSize: DWORD,
        hModule: HINSTANCE,
        szModule: [u16; 256],
        szExePath: [u16; 260],
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn CloseHandle(hObject: HANDLE) -> BOOL;
        fn CreateToolhelp32Snapshot(dwFlags: DWORD, th32ProcessID: DWORD) -> HANDLE;
        fn Process32FirstW(hSnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
        fn Process32NextW(hSnapshot: HANDLE, lppe: *mut PROCESSENTRY32W) -> BOOL;
        fn Module32FirstW(hSnapshot: HANDLE, lpme: *mut MODULEENTRY32W) -> BOOL;
        fn Module32NextW(hSnapshot: HANDLE, lpme: *mut MODULEENTRY32W) -> BOOL;
    }

    fn from_wide(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    unsafe fn find_warp_svc_pid() -> Option<DWORD> {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as DWORD;
        let mut found = None;
        if Process32FirstW(snap, &mut pe) != 0 {
            loop {
                if from_wide(&pe.szExeFile).eq_ignore_ascii_case("warp-svc.exe") {
                    found = Some(pe.th32ProcessID);
                    break;
                }
                if Process32NextW(snap, &mut pe) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        found
    }

    unsafe fn is_dll_loaded(pid: DWORD, dll_name: &str) -> bool {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if snap == INVALID_HANDLE_VALUE {
            return false;
        }
        let mut me: MODULEENTRY32W = std::mem::zeroed();
        me.dwSize = std::mem::size_of::<MODULEENTRY32W>() as DWORD;
        let mut loaded = false;
        if Module32FirstW(snap, &mut me) != 0 {
            loop {
                if from_wide(&me.szModule).eq_ignore_ascii_case(dll_name) {
                    loaded = true;
                    break;
                }
                if Module32NextW(snap, &mut me) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        loaded
    }

    #[derive(Clone)]
    struct Settings {
        protocol: String,
        mode: String,
        endpoint: String,
        wg_conf: String,
        excluded_cidr: String,
        active_profile: String,
        auto_failover: bool,
        selected_location: String,
        stack_pref: String,
    }

    impl Default for Settings {
        fn default() -> Self {
            Self {
                protocol: "MASQUE".to_string(),
                mode: "proxy".to_string(),
                endpoint: String::new(),
                wg_conf: DEFAULT_WG_CONF.to_string(),
                excluded_cidr: String::new(),
                active_profile: "AUTO".to_string(),
                auto_failover: true,
                selected_location: "AUTO".to_string(),
                stack_pref: "auto".to_string(),
            }
        }
    }

    impl Settings {
        fn load() -> Self {
            let mut s = Self::default();
            if let Ok(content) = fs::read_to_string(SETTINGS_PATH) {
                for line in content.lines() {
                    if let Some((k, v)) = line.split_once('=') {
                        match k.trim() {
                            "protocol" if !v.trim().is_empty() => s.protocol = v.trim().to_string(),
                            "mode" if !v.trim().is_empty() => s.mode = v.trim().to_string(),
                            "endpoint" => s.endpoint = v.trim().to_string(),
                            "wg_conf" if !v.trim().is_empty() => s.wg_conf = v.trim().to_string(),
                            "excluded_cidr" => s.excluded_cidr = v.trim().to_string(),
                            "active_profile" if !v.trim().is_empty() => {
                                s.active_profile = v.trim().to_string()
                            }
                            "auto_failover" => {
                                s.auto_failover = v.trim().eq_ignore_ascii_case("true")
                            }
                            "selected_location" if !v.trim().is_empty() => {
                                s.selected_location = v.trim().to_string()
                            }
                            "stack_pref" if !v.trim().is_empty() => {
                                s.stack_pref = v.trim().to_string()
                            }
                            _ => {}
                        }
                    }
                }
            } else {
                s.save();
            }
            s
        }

        fn save(&self) {
            let _ = fs::create_dir_all(BASE_DIR);
            let txt = format!(
                "protocol={}\nmode={}\nendpoint={}\nwg_conf={}\nexcluded_cidr={}\nactive_profile={}\nauto_failover={}\nselected_location={}\nstack_pref={}\n",
                self.protocol,
                self.mode,
                self.endpoint,
                self.wg_conf,
                self.excluded_cidr,
                self.active_profile,
                self.auto_failover,
                self.selected_location,
                self.stack_pref
            );
            let _ = fs::write(SETTINGS_PATH, txt);
        }
    }

    fn extract_wg_endpoint_cidr(wg_conf_path: &str) -> Option<String> {
        let content = fs::read_to_string(wg_conf_path).ok()?;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('#') || trimmed.is_empty() {
                continue;
            }
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim().eq_ignore_ascii_case("Endpoint") {
                    let ep = v.trim();
                    let ip = if let Some(rest) = ep.strip_prefix('[') {
                        rest.split(']').next().unwrap_or("").trim()
                    } else if ep.matches(':').count() == 1 {
                        ep.split(':').next().unwrap_or("").trim()
                    } else {
                        ep
                    };
                    if ip.is_empty() {
                        return None;
                    }
                    if ip.contains('/') {
                        return Some(ip.to_string());
                    }
                    return if ip.contains(':') {
                        Some(format!("{}/128", ip))
                    } else {
                        Some(format!("{}/32", ip))
                    };
                }
            }
        }
        None
    }

    fn sync_split_tunnel_exclude(settings: &mut Settings) {
        let desired = if settings.mode.eq_ignore_ascii_case("warp") {
            extract_wg_endpoint_cidr(&settings.wg_conf)
        } else {
            None
        };

        if !settings.excluded_cidr.is_empty()
            && desired.as_deref() != Some(settings.excluded_cidr.as_str())
        {
            let _ = run_warp_cli(&["tunnel", "ip", "remove-range", &settings.excluded_cidr]);
            settings.excluded_cidr.clear();
            settings.save();
        }

        if let Some(cidr) = desired {
            if settings.excluded_cidr != cidr {
                let (ok, msg) = run_warp_cli(&["tunnel", "ip", "add-range", &cidr]);
                if ok {
                    println!("      Split-tunnel exclude added: {}", cidr);
                    settings.excluded_cidr = cidr;
                    settings.save();
                } else {
                    println!("      Split-tunnel exclude warning ({}): {}", cidr, msg);
                }
            }
        }
    }

    fn run_warp_cli(args: &[&str]) -> (bool, String) {
        match Command::new("warp-cli")
            .arg("--accept-tos")
            .args(args)
            .output()
        {
            Ok(o) => {
                let out = String::from_utf8_lossy(&o.stdout).trim().to_string();
                let err = String::from_utf8_lossy(&o.stderr).trim().to_string();
                let msg = if !out.is_empty() { out } else { err };
                (o.status.success(), msg)
            }
            Err(e) => (false, format!("warp-cli error: {}", e)),
        }
    }

    struct TraceResult {
        ok: bool,
        warp: String,
        loc: String,
        colo: String,
        ip: String,
        raw_err: String,
    }

    fn run_trace(mode: &str) -> TraceResult {
        let mut cmd = Command::new("curl.exe");
        cmd.args(["-s", "--max-time", "10"]);
        if mode.eq_ignore_ascii_case("proxy") {
            cmd.args(["-x", "socks5h://127.0.0.1:40000"]);
        }
        cmd.arg("https://www.cloudflare.com/cdn-cgi/trace");

        match cmd.output() {
            Ok(o) if o.status.success() => {
                let txt = String::from_utf8_lossy(&o.stdout);
                let mut res = TraceResult {
                    ok: false,
                    warp: String::new(),
                    loc: String::new(),
                    colo: String::new(),
                    ip: String::new(),
                    raw_err: String::new(),
                };
                for line in txt.lines() {
                    if let Some(v) = line.strip_prefix("warp=") {
                        res.warp = v.trim().to_string();
                    } else if let Some(v) = line.strip_prefix("loc=") {
                        res.loc = v.trim().to_string();
                    } else if let Some(v) = line.strip_prefix("colo=") {
                        res.colo = v.trim().to_string();
                    } else if let Some(v) = line.strip_prefix("ip=") {
                        res.ip = v.trim().to_string();
                    }
                }
                res.ok = !res.warp.is_empty();
                if !res.ok {
                    res.raw_err = "empty trace response".to_string();
                }
                res
            }
            Ok(o) => TraceResult {
                ok: false,
                warp: String::new(),
                loc: String::new(),
                colo: String::new(),
                ip: String::new(),
                raw_err: format!(
                    "curl exit {:?}: {}",
                    o.status.code(),
                    String::from_utf8_lossy(&o.stderr).trim()
                ),
            },
            Err(e) => TraceResult {
                ok: false,
                warp: String::new(),
                loc: String::new(),
                colo: String::new(),
                ip: String::new(),
                raw_err: format!("curl.exe error: {}", e),
            },
        }
    }

    #[derive(PartialEq, Eq)]
    enum CheckOutcome {
        Pass,
        Timeout,
        FailLeak,
    }

    fn verify_non_ir_trace(mode: &str, label: &str) -> CheckOutcome {
        let tr = run_trace(mode);
        if !tr.ok {
            if tr.raw_err.contains("exit Some(28)")
                || tr.raw_err.contains("exit Some(7)")
                || tr.raw_err.contains("exit Some(97)")
            {
                println!(
                    "      {}  -->  WARN / Transient ({})",
                    label, tr.raw_err
                );
                return CheckOutcome::Timeout;
            }
            println!("      {}  -->  FAIL ({})", label, tr.raw_err);
            return CheckOutcome::FailLeak;
        }
        if tr.loc.eq_ignore_ascii_case("IR") {
            println!(
                "      {}  -->  FAIL / LEAK (Migration Leak / Reconnect to IR: warp={} loc={} colo={} ip={})",
                label, tr.warp, tr.loc, tr.colo, tr.ip
            );
            return CheckOutcome::FailLeak;
        }
        if tr.warp != "on" {
            println!(
                "      {}  -->  FAIL / LEAK (warp={} loc={} colo={} ip={})",
                label, tr.warp, tr.loc, tr.colo, tr.ip
            );
            return CheckOutcome::FailLeak;
        }
        println!(
            "      {}  -->  PASS (warp={} | loc={} | colo={} | ip={})",
            label, tr.warp, tr.loc, tr.colo, tr.ip
        );
        CheckOutcome::Pass
    }

    fn read_log_from(offset: usize) -> String {
        let Ok(bytes) = fs::read(LOG_PATH) else {
            return String::new();
        };
        if offset >= bytes.len() {
            return String::new();
        }
        String::from_utf8_lossy(&bytes[offset..]).into_owned()
    }

    fn current_log_len() -> usize {
        fs::metadata(LOG_PATH).map(|m| m.len() as usize).unwrap_or(0)
    }

    fn connect_flow(settings: &mut Settings, soak_secs: u64) -> bool {
        println!("\n=== Starting WARP RAM Router Connection ===");

        // [1/5] Service & Injector
        print!("[1/5] Service & Injector  -->  Checking warp-svc.exe... ");
        io::stdout().flush().ok();
        let mut pid_opt = unsafe { find_warp_svc_pid() };
        if let Some(pid) = pid_opt {
            if unsafe { is_dll_loaded(pid, "warp_ram_router.dll") } {
                print!("Disconnecting & restarting CloudflareWARP for clean WG session... ");
                io::stdout().flush().ok();
                let _ = run_warp_cli(&["disconnect"]);
                thread::sleep(Duration::from_millis(1200));
                let _ = Command::new("sc").args(["stop", "CloudflareWARP"]).output();
                for _ in 0..20 {
                    thread::sleep(Duration::from_millis(400));
                    if unsafe { find_warp_svc_pid() }.is_none() {
                        break;
                    }
                }
                pid_opt = None;
            }
        }
        if pid_opt.is_none() {
            let _ = Command::new("sc").args(["start", "CloudflareWARP"]).output();
            for _ in 0..24 {
                thread::sleep(Duration::from_millis(500));
                pid_opt = unsafe { find_warp_svc_pid() };
                if pid_opt.is_some() {
                    thread::sleep(Duration::from_secs(4));
                    break;
                }
            }
        }
        let Some(pid) = pid_opt else {
            println!("FAILED (warp-svc.exe not running; Run as Administrator)");
            return false;
        };

        let log_offset = current_log_len();
        if !Path::new(INJECTOR_PATH).exists() || !Path::new(DLL_PATH).exists() {
            println!("FAILED (missing warp_injector.exe or warp_ram_router.dll in C:\\warp-ram\\)");
            return false;
        }
        match Command::new(INJECTOR_PATH)
            .arg(pid.to_string())
            .arg(DLL_PATH)
            .output()
        {
            Ok(o) if o.status.success() => {
                thread::sleep(Duration::from_millis(300));
            }
            Ok(o) => {
                println!(
                    "FAILED (inject error: {})",
                    String::from_utf8_lossy(&o.stderr).trim()
                );
                return false;
            }
            Err(e) => {
                println!("FAILED ({})", e);
                return false;
            }
        }
        println!("Ready (DLL injected into warp-svc.exe PID {})", pid);

        // [2/5] WireGuard Tunnel (STRICT FAIL-CLOSED GATE BEFORE warp-cli connect)
        println!("[2/5] WireGuard Tunnel    -->  Connecting...");
        let mut wg_locked = false;
        let mut last_seen_len = 0usize;
        let t_start = Instant::now();
        while t_start.elapsed() < Duration::from_secs(22) {
            let chunk = read_log_from(log_offset);
            if chunk.len() > last_seen_len {
                for line in chunk[last_seen_len..].lines() {
                    if line.contains("WG HANDSHAKE RETRY") {
                        println!("      {}", line.trim());
                    }
                }
                last_seen_len = chunk.len();
            }
            if chunk.contains("WG SESSION LOCKED") {
                wg_locked = true;
                break;
            }
            thread::sleep(Duration::from_millis(350));
        }
        if !wg_locked {
            println!("[2/5] WireGuard Tunnel    -->  FAILED (Aborting: WARP will NOT start without WG lock)");
            return false;
        }
        println!("[2/5] WireGuard Tunnel    -->  Connected (92B Session Locked)");

        // Apply saved settings & start WARP ONLY after WG lock
        sync_split_tunnel_exclude(settings);
        let _ = run_warp_cli(&["mode", &settings.mode]);
        let _ = run_warp_cli(&["tunnel", "protocol", "set", &settings.protocol]);
        if settings.protocol.eq_ignore_ascii_case("MASQUE") {
            let _ = run_warp_cli(&["tunnel", "masque-options", "set", "h3-only"]);
        }
        if settings.endpoint.is_empty() {
            let _ = run_warp_cli(&["tunnel", "endpoint", "reset"]);
        } else {
            let _ = run_warp_cli(&["tunnel", "endpoint", "set", &settings.endpoint]);
        }

        let (_, conn_msg) = run_warp_cli(&["connect"]);
        if !conn_msg.is_empty() && !conn_msg.contains("Success") {
            println!("      warp-cli connect: {}", conn_msg);
        }

        // [3/5] WARP / MASQUE
        println!("[3/5] WARP / {}       -->  Connecting...", settings.protocol);
        let mut warp_connected = false;
        let t_warp = Instant::now();
        while t_warp.elapsed() < Duration::from_secs(40) {
            let (_, st) = run_warp_cli(&["status"]);
            let chunk = read_log_from(log_offset);
            if st.contains("Connected") {
                warp_connected = true;
                let tag = if chunk.contains("WARP 1-RTT") {
                    "Connected (1-RTT)"
                } else {
                    "Connected"
                };
                println!("[3/5] WARP / {}       -->  {}", settings.protocol, tag);
                break;
            }
            if st.contains("Unable") && t_warp.elapsed() >= Duration::from_secs(5) {
                break;
            }
            thread::sleep(Duration::from_millis(500));
        }
        if !warp_connected {
            let (_, st) = run_warp_cli(&["status"]);
            println!("[3/5] WARP / {}       -->  FAILED ({})", settings.protocol, st.replace('\n', " | "));
            return false;
        }

        // [4/5] Migration
        println!("[4/5] Migration           -->  Migrating to Direct...");
        let mut migrated_standby = false;
        let mut direct_teardown = false;
        let t_mig = Instant::now();
        while t_mig.elapsed() < Duration::from_secs(8) {
            let chunk = read_log_from(log_offset);
            if chunk.contains("DIRECT_LOCKED_TEARDOWN") {
                direct_teardown = true;
                break;
            }
            if chunk.contains("MIGRATED_STANDBY") {
                migrated_standby = true;
            }
            thread::sleep(Duration::from_millis(400));
        }
        if direct_teardown {
            println!("[4/5] Migration           -->  Active (WireGuard Tunnel Closed)");
        } else if migrated_standby {
            println!("[4/5] Migration           -->  Standby (Failback-guarded Direct Probe)");
        } else {
            println!("[4/5] Migration           -->  Tunnel Active (Staying on WireGuard Bootstrap)");
        }

        // [5/5] Verification (Post-migration Soak)
        println!(
            "[5/5] Verification        -->  Checking Egress IP & Location ({}s soak)...",
            soak_secs
        );
        let steps = (soak_secs / 5).max(1);
        let mut has_leak = false;
        let mut consec_timeouts = 0u32;
        let mut max_consec_timeouts = 0u32;
        let mut total_timeouts = 0u32;
        let mut last_outcome = CheckOutcome::FailLeak;
        for i in 1..=steps {
            thread::sleep(Duration::from_secs(5));
            let label = format!("Check {}/{} (+{}s)", i, steps, i * 5);
            let outcome = verify_non_ir_trace(&settings.mode, &label);
            match outcome {
                CheckOutcome::Pass => {
                    consec_timeouts = 0;
                }
                CheckOutcome::Timeout => {
                    total_timeouts += 1;
                    consec_timeouts += 1;
                    max_consec_timeouts = max_consec_timeouts.max(consec_timeouts);
                }
                CheckOutcome::FailLeak => {
                    has_leak = true;
                }
            }
            last_outcome = outcome;
        }
        let overall_pass = !has_leak && max_consec_timeouts < 2 && last_outcome == CheckOutcome::Pass;
        if overall_pass && total_timeouts == 0 {
            println!("=== RESULT: PASS (Stable non-IR Egress after {}s) ===\n", steps * 5);
        } else if overall_pass {
            println!(
                "=== RESULT: PASS (Stable non-IR Egress after {}s; {} transient timeout recovered) ===\n",
                steps * 5,
                total_timeouts
            );
        } else if has_leak {
            println!("=== RESULT: FAIL / LEAK (loc=IR or warp=off detected) ===\n");
        } else {
            println!("=== RESULT: FAILED (Persistent timeout / drop detected) ===\n");
        }
        overall_pass
    }

    fn read_line(prompt: &str) -> String {
        print!("{}", prompt);
        io::stdout().flush().ok();
        let mut s = String::new();
        let _ = io::stdin().lock().read_line(&mut s);
        s.trim().to_string()
    }

    fn mode_label(mode: &str) -> &'static str {
        if mode.eq_ignore_ascii_case("proxy") {
            "proxy [SOCKS5 :40000]"
        } else {
            "warp [Full Tunnel]"
        }
    }

    fn list_preset_configs() -> Vec<String> {
        let mut list = Vec::new();
        if let Ok(entries) = fs::read_dir(CONFIGS_DIR) {
            for e in entries.flatten() {
                let p = e.path();
                if p.extension().and_then(|s| s.to_str()) == Some("conf") {
                    if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
                        list.push(name.to_string());
                    }
                }
            }
        }
        list.sort();
        list
    }

    fn activate_preset_config(settings: &mut Settings, name: &str) -> Result<(), String> {
        let src = Path::new(CONFIGS_DIR).join(name);
        let content = fs::read_to_string(&src).map_err(|e| e.to_string())?;
        fs::write(&settings.wg_conf, content).map_err(|e| e.to_string())?;
        settings.active_profile = name.to_string();
        settings.save();
        Ok(())
    }

    fn connect_with_failover(settings: &mut Settings, soak_secs: u64) -> bool {
        if let Ok(pool) = proton_pool::parse_servers_json(HEALTHY_POOL_JSON) {
            if !pool.is_empty() {
                let priv_key = match proton_pool::load_base_private_key() {
                    Ok(k) => k,
                    Err(e) => {
                        println!("Base identity error: {}", e);
                        return false;
                    }
                };
                let prefer_v6 = settings.stack_pref != "ipv4";
                let mut candidates: Vec<_> = pool
                    .into_iter()
                    .filter(|s| {
                        settings.selected_location == "AUTO"
                            || s.country.eq_ignore_ascii_case(&settings.selected_location)
                    })
                    .filter(|s| {
                        if settings.stack_pref == "ipv6" {
                            s.rtt_v6_ms.is_some()
                        } else if settings.stack_pref == "ipv4" {
                            s.rtt_v4_ms.is_some()
                        } else {
                            true
                        }
                    })
                    .collect();
                candidates.sort_by(|a, b| {
                    a.best_rtt(prefer_v6)
                        .cmp(&b.best_rtt(prefer_v6))
                        .then_with(|| a.load.cmp(&b.load))
                });
                if candidates.is_empty() {
                    println!(
                        "No healthy servers match location={} stack={}. Run option 8 to scan.",
                        settings.selected_location, settings.stack_pref
                    );
                    return false;
                }
                let max_tries = if settings.auto_failover {
                    candidates.len().min(6)
                } else {
                    1
                };
                for srv in candidates.into_iter().take(max_tries) {
                    if let Ok(used_v6) =
                        proton_pool::write_wg_conf_atomic(&priv_key, &srv, prefer_v6, 51820)
                    {
                        settings.active_profile = format!(
                            "{} ({})",
                            srv.name,
                            if used_v6 { "IPv6" } else { "IPv4" }
                        );
                        settings.save();
                        println!(
                            "\n[Pool] Selected {} ({}, load={}%, stack={})",
                            srv.name,
                            srv.country,
                            srv.load,
                            if used_v6 { "IPv6" } else { "IPv4" }
                        );
                        if connect_flow(settings, soak_secs) {
                            return true;
                        }
                        if settings.auto_failover
                            && proton_pool::write_wg_conf_atomic(&priv_key, &srv, prefer_v6, 5060)
                                .is_ok()
                        {
                            println!("[Pool] Retrying {} on Proton port 5060...", srv.name);
                            if connect_flow(settings, soak_secs) {
                                return true;
                            }
                        }
                        thread::sleep(Duration::from_secs(2));
                    }
                }
                return false;
            }
        }

        if Path::new(DEFAULT_WG_CONF).exists() && connect_flow(settings, soak_secs) {
            return true;
        }
        if !settings.auto_failover {
            return false;
        }
        let presets = list_preset_configs();
        if presets.is_empty() {
            println!("No healthy_pool.json or wg.conf found. Run option 8 (Proton Bootstrap & Scan) first.");
            return false;
        }
        println!("\n[Auto-Failover] Primary config failed; trying remaining presets...");
        for name in presets {
            if name == settings.active_profile {
                continue;
            }
            thread::sleep(Duration::from_secs(2));
            if activate_preset_config(settings, &name).is_ok() {
                println!("[Auto-Failover] Switching to {} ...", name);
                if connect_flow(settings, soak_secs) {
                    return true;
                }
                if set_wg_endpoint_port(&settings.wg_conf, 5060).is_ok() {
                    println!("[Auto-Failover] Retrying {} on Proton port 5060 ...", name);
                    if connect_flow(settings, soak_secs) {
                        return true;
                    }
                }
            }
        }
        false
    }

    fn select_config_menu(settings: &mut Settings) {
        if let Ok(pool) = proton_pool::parse_servers_json(HEALTHY_POOL_JSON) {
            if !pool.is_empty() {
                let mut by_country: BTreeMap<String, (usize, usize, u32)> = BTreeMap::new();
                for s in &pool {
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
                let countries: Vec<String> = by_country.keys().cloned().collect();
                println!("\n--- Healthy Locations (Stack: {}) ---", settings.stack_pref);
                for (idx, c) in countries.iter().enumerate() {
                    let (v4, v6, rtt) = by_country[c];
                    let mark = if settings.selected_location == *c { " *" } else { "" };
                    println!("{}) {} (V4:{}, V6:{}, best={}ms){}", idx + 1, c, v4, v6, rtt, mark);
                }
                let auto_mark = if settings.selected_location == "AUTO" { " *" } else { "" };
                println!("A) Auto (Best server across all countries){}", auto_mark);
                println!("0) Back");
                let choice = read_line("Select> ");
                if choice.eq_ignore_ascii_case("a") {
                    settings.selected_location = "AUTO".to_string();
                    settings.active_profile = "AUTO".to_string();
                    settings.save();
                    println!("Location set to AUTO.");
                    return;
                }
                if let Ok(n) = choice.parse::<usize>() {
                    if n >= 1 && n <= countries.len() {
                        let c = countries[n - 1].clone();
                        settings.selected_location = c.clone();
                        settings.active_profile = format!("{} (Best)", c);
                        settings.save();
                        println!("Location set to {} (will auto-select best healthy server in {}).", c, c);
                    }
                }
                return;
            }
        }

        let presets = list_preset_configs();
        if presets.is_empty() {
            println!(
                "\nNo healthy_pool.json or .conf presets found.\nRun option 8) Proton Bootstrap & Handshake Scan first."
            );
            return;
        }
        println!("\n--- Preset Configs ({}) ---", CONFIGS_DIR);
        for (idx, name) in presets.iter().enumerate() {
            let mark = if *name == settings.active_profile {
                " *"
            } else {
                ""
            };
            println!("{}) {}{}", idx + 1, name, mark);
        }
        println!("A) Auto-Connect (Try presets until PASS)");
        println!("0) Back");
        let choice = read_line("Select> ");
        if choice.eq_ignore_ascii_case("a") {
            let prev = settings.auto_failover;
            settings.auto_failover = true;
            let _ = connect_with_failover(settings, 15);
            settings.auto_failover = prev;
            return;
        }
        if let Ok(n) = choice.parse::<usize>() {
            if n >= 1 && n <= presets.len() {
                let name = &presets[n - 1];
                match activate_preset_config(settings, name) {
                    Ok(_) => println!("Active config set to {} -> {}", name, settings.wg_conf),
                    Err(e) => println!("Failed to load {}: {}", name, e),
                }
            }
        }
    }

    fn proton_bootstrap_menu(settings: &mut Settings) {
        loop {
            println!("\n--- ProtonVPN Bootstrap & Handshake Scanner ---");
            println!(
                "   servers.json: {} | healthy_pool.json: {}",
                if Path::new(SERVERS_JSON).exists() { "OK" } else { "Missing" },
                if Path::new(HEALTHY_POOL_JSON).exists() { "OK" } else { "Missing" }
            );
            println!("1) Scan Healthy Servers (2-Pass UDP Handshake on Direct Internet)");
            println!("2) Fetch/Refresh servers.json & base_identity.conf (protonvpn-wg-confgen)");
            println!("3) Stack Preference : {}", settings.stack_pref);
            println!("0) Back");
            match read_line("Select> ").as_str() {
                "1" => {
                    if let Err(e) = proton_pool::scan_healthy_pool(&settings.stack_pref, true) {
                        println!("Scan failed: {}", e);
                    }
                }
                "2" => {
                    let user = read_line("Proton username: ");
                    if user.is_empty() {
                        continue;
                    }
                    let pw = read_line("Proton password (leave empty to use saved session): ");
                    let use_warp = read_line("Use WARP TCP fallback (h3-with-h2-fallback) first? (y/N): ")
                        .eq_ignore_ascii_case("y");
                    let pw_opt = if pw.is_empty() { None } else { Some(pw.as_str()) };
                    match proton_pool::bootstrap_proton(&user, pw_opt, use_warp) {
                        Ok(_) => println!("Bootstrap complete! Now disconnect any VPN and run option 1 (Scan)."),
                        Err(e) => println!("Bootstrap failed: {}", e),
                    }
                }
                "3" => {
                    settings.stack_pref = match settings.stack_pref.as_str() {
                        "auto" => "ipv6".to_string(),
                        "ipv6" => "ipv4".to_string(),
                        _ => "auto".to_string(),
                    };
                    settings.save();
                    println!("Stack preference set to {}", settings.stack_pref);
                }
                "0" => break,
                _ => println!("Invalid option."),
            }
        }
    }

    fn set_wg_endpoint_port(wg_conf_path: &str, new_port: u16) -> Result<(), String> {
        let content = fs::read_to_string(wg_conf_path).map_err(|e| e.to_string())?;
        let mut out = Vec::new();
        let mut replaced = false;
        for line in content.lines() {
            let trimmed = line.trim();
            if !trimmed.starts_with('#') {
                if let Some((k, v)) = trimmed.split_once('=') {
                    if k.trim().eq_ignore_ascii_case("Endpoint") {
                        let ep = v.trim();
                        let host = if let Some(rest) = ep.strip_prefix('[') {
                            let ip = rest.split(']').next().unwrap_or("").trim();
                            format!("[{}]", ip)
                        } else if ep.matches(':').count() == 1 {
                            ep.split(':').next().unwrap_or("").trim().to_string()
                        } else {
                            ep.to_string()
                        };
                        out.push(format!("Endpoint = {}:{}", host, new_port));
                        replaced = true;
                        continue;
                    }
                }
            }
            out.push(line.to_string());
        }
        if !replaced {
            return Err("No active Endpoint line found in wg.conf".to_string());
        }
        fs::write(wg_conf_path, out.join("\n") + "\n").map_err(|e| e.to_string())
    }

    fn settings_menu(settings: &mut Settings) {
        loop {
            println!("\n--- Settings (Saved in {}) ---", SETTINGS_PATH);
            println!("1) Protocol        : {}", settings.protocol);
            println!("2) Mode            : {}", mode_label(&settings.mode));
            println!(
                "3) Custom Endpoint : {}",
                if settings.endpoint.is_empty() {
                    "(Default)".to_string()
                } else {
                    settings.endpoint.clone()
                }
            );
            println!("4) Update wg.conf  : {} (Paste new config)", settings.wg_conf);
            println!("5) Load wg.conf from file path");
            println!("6) Change WG Port  : (Proton ports: 500, 1194, 1224, 4500, 4569, 5060, 51820)");
            println!(
                "7) Auto-Failover   : {}",
                if settings.auto_failover { "ON" } else { "OFF" }
            );
            println!("0) Back");
            match read_line("Select> ").as_str() {
                "1" => {
                    settings.protocol = if settings.protocol == "MASQUE" {
                        "WireGuard".to_string()
                    } else {
                        "MASQUE".to_string()
                    };
                    settings.save();
                    let (_, r) = run_warp_cli(&["tunnel", "protocol", "set", &settings.protocol]);
                    println!("Protocol set to {} ({})", settings.protocol, r);
                }
                "2" => {
                    settings.mode = if settings.mode == "proxy" {
                        "warp".to_string()
                    } else {
                        "proxy".to_string()
                    };
                    settings.save();
                    let (_, r) = run_warp_cli(&["mode", &settings.mode]);
                    println!("Mode set to {} ({})", settings.mode, r);
                }
                "3" => {
                    let ep = read_line("Enter host:port (or empty to reset): ");
                    settings.endpoint = ep;
                    settings.save();
                    if settings.endpoint.is_empty() {
                        let (_, r) = run_warp_cli(&["tunnel", "endpoint", "reset"]);
                        println!("Endpoint reset ({})", r);
                    } else {
                        let (_, r) = run_warp_cli(&["tunnel", "endpoint", "set", &settings.endpoint]);
                        println!("Endpoint set to {} ({})", settings.endpoint, r);
                    }
                }
                "4" => {
                    println!("Paste wg.conf content, then type END on a new line:");
                    let mut lines = Vec::new();
                    let stdin = io::stdin();
                    for line in stdin.lock().lines().map_while(Result::ok) {
                        if line.trim() == "END" {
                            break;
                        }
                        lines.push(line);
                    }
                    let txt = lines.join("\n") + "\n";
                    if let Err(e) = fs::write(&settings.wg_conf, txt) {
                        println!("Save failed: {}", e);
                    } else {
                        println!("Saved {}. (Will auto-reload on next Connect/Reconnect)", settings.wg_conf);
                    }
                }
                "5" => {
                    let src = read_line("Path to .conf file: ");
                    match fs::read_to_string(&src) {
                        Ok(txt) => {
                            if let Err(e) = fs::write(&settings.wg_conf, txt) {
                                println!("Write failed: {}", e);
                            } else {
                                println!("Imported {} -> {}", src, settings.wg_conf);
                            }
                        }
                        Err(e) => println!("Read failed: {}", e),
                    }
                }
                "6" => {
                    let p_str = read_line("Enter WG port (500/1194/1224/4500/4569/5060/51820): ");
                    match p_str.parse::<u16>() {
                        Ok(port) if port > 0 => match set_wg_endpoint_port(&settings.wg_conf, port) {
                            Ok(_) => println!("Updated wg.conf Endpoint port to {}", port),
                            Err(e) => println!("Failed: {}", e),
                        },
                        _ => println!("Invalid port."),
                    }
                }
                "7" => {
                    settings.auto_failover = !settings.auto_failover;
                    settings.save();
                    println!(
                        "Auto-Failover is now {}",
                        if settings.auto_failover { "ON" } else { "OFF" }
                    );
                }
                "0" => break,
                _ => println!("Invalid choice."),
            }
        }
    }

    fn show_live_log() {
        println!("\n--- Last 30 lines of {} ---", LOG_PATH);
        match fs::read_to_string(LOG_PATH) {
            Ok(txt) => {
                let lines: Vec<&str> = txt.lines().collect();
                let start = lines.len().saturating_sub(30);
                for l in &lines[start..] {
                    println!("{}", l);
                }
            }
            Err(e) => println!("(Cannot read log: {})", e),
        }
    }

    fn disconnect_clean() -> String {
        let (_, r) = run_warp_cli(&["disconnect"]);
        if let Some(pid) = unsafe { find_warp_svc_pid() } {
            if unsafe { is_dll_loaded(pid, "warp_ram_router.dll") } {
                let _ = Command::new("sc").args(["stop", "CloudflareWARP"]).output();
                for _ in 0..20 {
                    thread::sleep(Duration::from_millis(300));
                    if unsafe { find_warp_svc_pid() }.is_none() {
                        break;
                    }
                }
                let _ = Command::new("sc").args(["start", "CloudflareWARP"]).output();
                for _ in 0..20 {
                    thread::sleep(Duration::from_millis(300));
                    if unsafe { find_warp_svc_pid() }.is_some() {
                        break;
                    }
                }
                return format!("{} (DLL unloaded cleanly)", r);
            }
        }
        r
    }

    pub fn run() {
        let mut settings = Settings::load();
        let args: Vec<String> = std::env::args().collect();

        if args.len() > 1 {
            let mut soak = 20u64;
            if let Some(pos) = args.iter().position(|a| a == "--soak") {
                if let Some(v) = args.get(pos + 1).and_then(|s| s.parse::<u64>().ok()) {
                    soak = v;
                }
            }
            match args[1].as_str() {
                "--connect" => {
                    let ok = connect_flow(&mut settings, soak);
                    std::process::exit(if ok { 0 } else { 1 });
                }
                "--reconnect" => {
                    let _ = run_warp_cli(&["disconnect"]);
                    thread::sleep(Duration::from_secs(2));
                    let ok = connect_flow(&mut settings, soak);
                    std::process::exit(if ok { 0 } else { 1 });
                }
                "--disconnect" => {
                    let r = disconnect_clean();
                    println!("Disconnected: {}", r);
                    return;
                }
                "--trace" => {
                    let (_, st) = run_warp_cli(&["status"]);
                    println!("Status: {}", st.replace('\n', " | "));
                    let ok = verify_non_ir_trace(&settings.mode, "Trace") == CheckOutcome::Pass;
                    std::process::exit(if ok { 0 } else { 1 });
                }
                "--scan-pool" => {
                    let stack = args.get(2).map(|s| s.as_str()).unwrap_or("both");
                    match proton_pool::scan_healthy_pool(stack, false) {
                        Ok(_) => std::process::exit(0),
                        Err(e) => {
                            eprintln!("Scan error: {}", e);
                            std::process::exit(1);
                        }
                    }
                }
                _ => {}
            }
        }

        loop {
            println!("\n==========================================");
            println!("   WARP RAM Router - Terminal Control");
            println!(
                "   [{} | {} | {}]",
                settings.protocol,
                mode_label(&settings.mode),
                settings.active_profile
            );
            println!("==========================================");
            println!("1) Connect (Step-by-step + Migration Check)");
            println!("2) Reconnect");
            println!("3) Disconnect");
            println!("4) Settings");
            println!("5) Test IP & Trace");
            println!("6) Show Live Log");
            println!("7) Select / Auto-Test Location");
            println!("8) Proton Bootstrap & Handshake Scan");
            println!("0) Exit");

            match read_line("Select> ").as_str() {
                "1" => {
                    settings = Settings::load();
                    connect_with_failover(&mut settings, 20);
                }
                "2" => {
                    settings = Settings::load();
                    println!("Disconnecting...");
                    let _ = run_warp_cli(&["disconnect"]);
                    thread::sleep(Duration::from_secs(2));
                    connect_with_failover(&mut settings, 20);
                }
                "3" => {
                    let r = disconnect_clean();
                    println!("Disconnect: {}", r);
                }
                "4" => settings_menu(&mut settings),
                "5" => {
                    let (_, st) = run_warp_cli(&["status"]);
                    println!("Status: {}", st.replace('\n', " | "));
                    let _ = verify_non_ir_trace(&settings.mode, "Trace");
                }
                "6" => show_live_log(),
                "7" => select_config_menu(&mut settings),
                "8" => proton_bootstrap_menu(&mut settings),
                "0" => break,
                _ => println!("Invalid option."),
            }
        }
    }
}

#[cfg(windows)]
fn main() {
    win_cli::run();
}
