# ⚡ warp-ram-router

**In-Memory Userspace WireGuard (`boringtun`) Handshake Migration Router for Cloudflare WARP**

`warp-ram-router` enables **Cloudflare WARP** (`MASQUE` and `WireGuard` protocols, in both `Full Tunnel` and `SOCKS5 Proxy` modes) to bootstrap through an in-memory userspace WireGuard tunnel (`boringtun`) and then **migrate cleanly to a direct connection** (`DirectLockedTeardown`)—without requiring a personal VPS relay.

---

## 🌟 How It Works (Comparison with `warp-migration-engine`)

Unlike [warp-migration-engine](https://github.com/FrgfA4ftfzTdfyyyr5f6tESD3/warp-migration-engine) (which operates at Layer 3 via WinDivert + an external VPS relay), `warp-ram-router` runs **in-process inside `warp-svc.exe`** (via Winsock IAT hooking on Windows, or `LD_PRELOAD` on Linux) using an embedded `boringtun` WireGuard stack in RAM:

| Feature | Traditional VPN / Proxy | `warp-migration-engine` | `warp-ram-router` |
| :--- | :--- | :--- | :--- |
| **Bootstrap Path** | 100% tunneled via VPS | External VPS Relay (WFP / WinDivert) | In-Memory `boringtun` (ProtonVPN Free or custom `wg.conf`) |
| **Post-Migration Path** | 100% through VPN | Direct Wire-Speed | Direct (`DIRECT_LOCKED_TEARDOWN` — WG tunnel closed) |
| **VPS Requirement** | Required | Required | **None** (uses free ProtonVPN peers or any `wg.conf`) |
| **Protocols** | Varies | MASQUE & WireGuard | **MASQUE** (`h3-only` / `h3-with-h2-fallback`) & **WireGuard** |
| **WARP Modes** | Tun / Proxy | `warp` (Full Tunnel) & `proxy` | **`warp` (Full Tunnel)** & **`proxy` (`SOCKS5 :40000`)** |

---

## 🚀 Key Features

- **Dual-Protocol & Dual-Mode Support:** Works with both **`MASQUE`** and **`WireGuard`** in **`warp` (Full Tunnel)** and **`proxy` (`127.0.0.1:40000`)** modes via the official `warp-cli.exe`.
- **In-Memory `boringtun` Bootstrap + Clean Teardown:**
  - Routes only the initial WARP handshake through the userspace WireGuard tunnel (`92B Session Locked`).
  - Transitions to `MIGRATED_STANDBY` and then **`DIRECT_LOCKED_TEARDOWN (WG TUNNEL CLOSED)`**, tearing down `tunn` and `wg_sock` completely so traffic never double-tunnels.
- **WarmupGate (`2500ms`, `max_payload=350B`):**
  - Right after migration to Direct, holds back large payload packets (`> 350B` with `WSAEWOULDBLOCK`) while letting small control/DNS packets through until at least 2 direct RX packets arrive (`WARMUP GATE OPEN (direct rx=2)`), preventing sudden burst drops during QUIC connection migration.
- **2-Pass Direct UDP Handshake Scanner (`proton_pool.rs`):**
  - Integrates with [`protonvpn-wg-confgen`](https://github.com/hatemosphere/protonvpn-wg-confgen) (`servers.json` + 365-day `base_identity.conf` using *One Cert, Many Peers*).
  - Pass 1 scans IPv4 (`entry_ip:51820`), Pass 2 scans IPv6 (`AAAA` record `:51820`) using real `boringtun` handshakes + `CoverEngine` DPI bursts, saving healthy servers grouped by country to `healthy_pool.json`.
- **Auto-Failover & Egress Verification (`Soak Check`):**
  - Automatically fails over across healthy servers in the selected country (or `AUTO` across all countries) and verifies non-`IR` egress (`warp=on | loc != IR`) over a 20-second soak check.
- **Clean DLL Unload on Disconnect:**
  - Option `3) Disconnect` (`--disconnect`) disconnects WARP and restarts `CloudflareWARP` if `warp_ram_router.dll` is loaded, unloading the DLL cleanly so the official WARP UI button returns to normal unhooked behavior.

---

## 📦 Quick Start (Windows)

### Prerequisites
1. Install the official **Cloudflare WARP** Windows client (`warp-svc.exe` + `warp-cli.exe`).
2. Download `warp-ram-router-v0.1.0-windows-x86_64.zip` from [Releases](https://github.com/FrgfA4ftfzTdfyyyr5f6tESD3/warp-ram-router/releases) and extract it into a clean folder (e.g. `C:\warp-ram\`):
   - `warp_ram_cli.exe`
   - `warp_ram_router.dll`
   - `warp_injector.exe`
   - `wg.conf.example`
3. Download `protonvpn-wg-confgen.exe` from [hatemosphere/protonvpn-wg-confgen Releases](https://github.com/hatemosphere/protonvpn-wg-confgen/releases) and place it in the same folder (`C:\warp-ram\`) if you want automatic ProtonVPN pool bootstrap/scanning (alternatively, you can paste or load any `wg.conf` from `4) Settings`).

### Running
1. Open **PowerShell / Terminal as Administrator** in `C:\warp-ram\` and run:
   ```powershell
   .\warp_ram_cli.exe
   ```
2. Run **`8) Proton Bootstrap & Handshake Scan`** (first time only, with temporary internet access to ProtonVPN API if needed) to generate `base_identity.conf`, `servers.json`, and scan `healthy_pool.json` on your direct network.
3. Choose **`7) Select / Auto-Test Location`** to pick a country or `AUTO`.
4. Choose **`4) Settings`** to switch between `MASQUE` / `WireGuard` and `proxy` / `warp` (Full Tunnel).
5. Choose **`1) Connect (Step-by-step + Migration Check)`**.
6. When finished, choose **`3) Disconnect`** to disconnect and unload the DLL cleanly.

### CLI Flags (Non-Interactive)
- `warp_ram_cli.exe --connect --soak 20`
- `warp_ram_cli.exe --reconnect --soak 20`
- `warp_ram_cli.exe --disconnect`
- `warp_ram_cli.exe --trace`
- `warp_ram_cli.exe --scan-pool [both|v4|v6]`

---

## 🐧 Quick Start (Linux `LD_PRELOAD`)

1. Download `warp-ram-router-v0.1.0-linux-x86_64.tar.gz` from [Releases](https://github.com/FrgfA4ftfzTdfyyyr5f6tESD3/warp-ram-router/releases) and extract it:
   ```bash
   tar -xzf warp-ram-router-v0.1.0-linux-x86_64.tar.gz
   cp wg.conf.example wg.conf   # fill in your WireGuard peer config
   ```
2. Run `warp-svc` with `LD_PRELOAD` pointing to `libwarp_ram_router.so` (and `WARP_RAM_CONFIG=./wg.conf`), then connect with `warp-cli connect`.

---

## 🛠️ Building from Source

### Cross-Compiling for Windows from Linux / WSL
```bash
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
```
Outputs in `target/x86_64-pc-windows-gnu/release/`:
- `warp_ram_router.dll`
- `warp_ram_cli.exe`
- `warp_injector.exe`

### Linux (`LD_PRELOAD`)
```bash
cargo build --release
```

---

## ⚠️ Known Limitations & Notes
- **Pre-release / Experimental:** Tested on Windows 10/11 with Cloudflare WARP (`MASQUE` and `WireGuard`, `proxy` and `warp` modes). Behavior may vary across ISPs, mobile carriers, and WARP client updates.
- **Single-Session Free ProtonVPN Accounts:** Free ProtonVPN accounts typically allow one active WireGuard peer session at a time; avoid running the same `base_identity.conf` simultaneously on multiple devices.
- **Administrator Privileges Required on Windows:** Needed for `sc stop/start CloudflareWARP` and DLL injection into `warp-svc.exe`.
- **Never commit personal files:** `base_identity.conf`, `wg.conf`, `settings.conf`, `servers.json`, `healthy_pool.json`, `*.session.json`, and `*.log` are excluded by `.gitignore`.

---

## 📄 License
Distributed under the MIT License. See [LICENSE](LICENSE) for details.

- External sidecar tool referenced for optional ProtonVPN config bootstrap: [hatemosphere/protonvpn-wg-confgen](https://github.com/hatemosphere/protonvpn-wg-confgen)
