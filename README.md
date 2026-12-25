# ⚡ warp-ram-router

**In-Memory Userspace WireGuard (`boringtun`) Handshake Migration Router for Cloudflare WARP**

> **Repository Scope & Methodology Note:** The temporary diagnostic IAT-hook modifications used to capture live wire packets from the official Cloudflare WARP client are intentionally omitted from this public repository to comply with repository policies and distribution guidelines. This repository publishes the verified empirical protocol findings, byte-level packet anatomy, and controlled test proofs below, while keeping the main codebase focused on its core in-memory handshake migration architecture.

---

## 🔬 Cloudflare WARP WireGuard Wire-Protocol Analysis (Empirical Findings)

Based on live packet-level captures of the official Cloudflare WARP client (`2026.9.x` on Windows & Linux against `[2606:4700:d1::a29f:c36a]:3581` with `MTU=1280`) and controlled in-flight handshake-tail experiments, the modern official WARP WireGuard transport differs significantly from both **Standard WireGuard** (`boringtun` / `wireguard-go`) and **Legacy/Manual WARP configs**.

### 1. Three-Way Protocol Comparison

| Feature | Standard WireGuard (Official WG) | WARP WireGuard (Legacy / Manual Config) | WARP WireGuard (Official Client 2026) |
| :--- | :--- | :--- | :--- |
| **First Byte (`b0` / Message Type)** | `0x01` (Init), `0x02` (Resp), `0x03` (Cookie), `0x04` (Data) | `0x01`, `0x02`, `0x03`, `0x04` *(WARP edge still accepts & replies with these)* | Top 2 bits set (`0xC0` mask): **`0xc1`**, **`0xc2`**, **`0xc4`** |
| **Session Affinity Tag (`reserved` / `client_id`)** | Always `00 00 00` (`[1..4]`) | Either `00 00 00` (connects, breaks on NAT/IP change) or static 3-byte API `client_id` (e.g. `"/rF8"` = `fe b1 7c`) | **4-byte `session_affinity_tag`** placed in **`[1..5]`** after moving byte `[4]` to **`[7]`**: `00 00 00 00` in `0xc1`; server assigns a 4-byte tag in `0xc2` (e.g. `02 7d 00 00` or `05 35 00 67`), echoed in all `0xc4` packets |
| **Handshake Initiation Size (Type 1)** | Fixed **148 bytes** | Fixed **148 bytes** (`0x01`) | `148B` standard + **variable Random Junk Padding** (`+22B` to `+142B`; observed `170, 178, 208, 271, 282, 289, 290B`) |
| **Handshake Response Size (Type 2)** | Fixed **92 bytes** | Fixed **92 bytes** (`0x02`) | **Adaptive to Init**: returns exact **`92B` (`extra=0`)** if `0xc1` is `148B`; returns `92B` + **variable Random Junk Padding** (`376, 768, 771, 1117, 1255B`) if `0xc1` is padded |
| **`mac2` Field in Type 2** | `16B` zeros (when not under load) | `16B` zeros (when not under load) | Exact `16B` zeros at bytes `76..92` right before the junk tail |
| **Data Packet Padding (Type 4)** | Always padded to **16-byte multiple** (`len % 16 == 0`) | 16-byte multiple (standard client behavior) | **No 16-byte padding**; `len = IP_len + 32` (arbitrary even/odd sizes: `72, 78, 84, 92, 105, 113, 161, 181, 1310B`, capped at `1312B` for `MTU=1280`) |
| **Data Header & Counter** | `16B` header + `16B` Poly1305 tag (`32B` overhead) + `ridx` `4B LE` + `ctr` `8B LE` | Identical | Identical (`32B` fixed overhead, `ridx` `4B LE`, sequential `counter` `8B LE`: `0, 1, 2, ...`) |
| **Cryptography & Inner Payload** | `Noise_IKpsk2`, `X25519`, `ChaCha20-Poly1305`, `BLAKE2s` + raw IP packet | Identical | Identical (no custom framing inside the encrypted tunnel) |
| **Key Provisioning & PSK** | Static keys in `wg.conf` (PSK optional) | Cloudflare registration API (X25519 keys, PSK, tunnel v4/v6) | Cloudflare registration API (required PSK + automated key management) |
| **Endpoint & Connection Racing** | Single fixed IP:Port (typically `:51820`) | Selected Cloudflare edge IP:Port (e.g. `162.159.192.7:2408`) | Anycast IPv4/IPv6 + **Happy Eyeballs** parallel race across ports (`2408, 500, 1701, 4500, 3581`) |
| **Parallel Control Traffic** | None | None | Parallel health/time probes (TLS on `:443` to `162.159.197.4` and NTP on `:123`) |
| **DPI & NAT Resilience** | Vulnerable to `01 00 00 00`, `148B/92B`, and NAT port changes | Connects, but more exposed to `01 00 00 00` / `148B/92B` DPI filters and NAT shifts (if no `client_id`) | Resilient to `01 00 00 00`, fixed `148B/92B`, and mod-16 DPI signatures, plus NAT/IP-shift affinity via dynamic `client_id` |

### 2. Core Implementation Deltas (For `boringtun` / `wireguard-go` Clients)

1. **`0xC0` Message-Type Bitmask (`0xc1`, `0xc2`, `0xc4`):**
   - Official WARP sets the two highest bits of byte `[0]` (`msg_type | 0xC0`), turning standard `0x01`/`0x02`/`0x04` into `0xc1`/`0xc2`/`0xc4`.
   - This immediately breaks naive DPI signatures matching `01 00 00 00` (`[0x01, 0x00, 0x00, 0x00]`) or `04 00 00 00`.
2. **4-Byte `session_affinity_tag` & Byte `4 -> 7` Relocation (`cf_tunnel_hacks`):**
   - Standard `boringtun` generates a completely standard WireGuard packet (`0x01` / `0x02` / `0x04`), computes `mac1` over `[0..116]` using standard `BLAKE2s("mac1----" || peer_pubkey)`, and fills `mac2` (`[132..148]`) with 16 random bytes when no cookie is active.
   - Immediately before sending on the wire (`add_session_affinity_tag`), the client transforms only the first 8 bytes **without recomputing `mac1`**:
     ```text
     Standard WireGuard (when mac1 is computed):
     Byte:   [ 0 ]  [ 1   2   3 ]  [ 4   5   6   7 ]
     Value:  [0x01] [00  00  00 ]  [ S0  S1  S2  00]
                                     └─ sender_index ─┘

     On-Wire WARP Format (after add_session_affinity_tag):
     Byte:   [ 0 ]  [ 1   2   3   4 ]  [ 5   6   7 ]
     Value:  [0xc1] [ T0  T1  T2  T3]  [ S1  S2  S0]
                      └─ 4-byte tag ─┘           ▲
                                       S0 moved here
     ```
   - In `0xc1`, the 4-byte tag `T0..T3` is `00 00 00 00` **only on the initial handshake** of a new connection (with `S0` moved from `[4]` to `[7]`).
   - **Important (Rekey Behavior):** On subsequent **rekeys** of an active session (`lport` unchanged), the official client **must reuse the existing `session_affinity_tag`** from the previous `0xc2` (e.g. sending `c1 03 e3 00 38` on rekey, NOT `c1 00 00 00 00`), and still applies **both** 16-byte random `mac2` (`[132..148]`, when no cookie is active) and variable random tail padding after byte `148` on **every** `0xc1` (initial, retries, and rekeys). Reusing the tag keeps ECMP pinned to the exact same backend server (`c2 03 e3 00 38` returned), whereas resetting to `00 00 00 00` on rekey causes ECMP to land on a different backend and issue a different tag.
   - In `0xc2`, Cloudflare's edge returns the assigned 4-byte `session_affinity_tag` in `[1..5]` (e.g. `05 35 00 67`, where the 4th byte can be non-zero).
   - On receive (`clear_session_affinity_tag`), the client extracts `tag = u32::from_le_bytes(pkt[1..5])`, restores `pkt[0] &= 0x0f` (explicitly skipping `pkt[0] == 0xcf`, which is a separate 16-byte control packet handled as type `5` in `boringtun::RateLimiter::verify_packet` and not needed for normal `0xc1`/`0xc2`/`0xc4` traffic), restores `pkt[4] = pkt[7]`, and zeroes `[1..4]` and `[7]` before passing the packet to `boringtun`.
   - Every subsequent `0xc4` transport packet echoes that 4-byte `tag` in `[1..5]` and moves `receiver_index[0]` from `[4]` to `[7]`.
3. **Unauthenticated Adaptive Handshake Tail Padding:**
   - The official client appends random variable-length junk bytes immediately after the standard `148B` `0xc1` Noise initiation (`170B` to `290B` observed).
   - Cloudflare's edge responds with a `0xc2` packet whose first `92B` are standard (including `16B` zero `mac2` at `[76..92]`), followed by a variable random tail (`376B` to `1255B` observed).
   - As proven in Section 4 below, these trailing bytes sit completely outside `mac1`/`mac2` and are not authenticated—yet Cloudflare's edge adapts its `0xc2` padding behavior to match the incoming `0xc1`.
4. **No 16-Byte Data Alignment Padding (`0xc4`):**
   - Standard WireGuard pads inner IP packets to a 16-byte boundary before AEAD encryption, making every Type 4 packet satisfy `len % 16 == 0`.
   - Official WARP omits this alignment step: `len = IP_len + 32` (`16B` header + `16B` Poly1305 tag), producing arbitrary even and odd packet sizes (`72, 78, 84, 92, 105, 113, 161, 181, 1310B`) and defeating `len % 16 == 0` DPI heuristics.

### 3. Byte-Level Packet Anatomy (Captured on Wire)

- **Type 1 Initiation (`0xc1`, captured `len=170`, `std_len=148`, `extra=22`):**
  - `[0]`: `c1` (`0xC0 | 0x01`)
  - `[1..5]`: `00 00 00 00` (4-byte `session_affinity_tag`, zero in `0xc1`; byte `[4]` of `sender_index` moved to `[7]`)
  - `[5..8]`: `01 be 01` (`S1, S2, S0` — remaining `sender_index` bytes + relocated byte `4` at `[7]`)
  - `[8..116]`: Standard `Noise_IKpsk2` body (`ephemeral` + `encrypted_static` + `encrypted_timestamp`)
  - `[116..132]`: Standard `mac1` computed **before** `add_session_affinity_tag` (over the untagged `0x01` header with `[4]=S0, [7]=00`)
  - `[132..148]`: `mac2` (16 random bytes when no cookie is present; ignored by edge)
  - `[148..170]`: `46fa0d80...96a2c7e77164` (22-byte random junk tail)

- **Type 2 Response (`0xc2`, captured `len=376`, `std_len=92`, `extra=284`):**
  - `[0]`: `c2` (`0xC0 | 0x02`)
  - `[1..5]`: `02 7d 00 41` / `05 35 00 67` (server-assigned 4-byte `session_affinity_tag` for ECMP; original byte `[4]` of `sender_index` moved to `[7]`)
  - `[5..8]`: `1e 2a 00` (`S1, S2, S0` of server `sender_index`)
  - `[8..12]`: `01 01 be 00` (client `receiver_index`)
  - `[12..76]`: `ephemeral` (`32B`) + `encrypted_nothing` (`16B`) + `mac1` (`16B`)
  - `[76..92]`: `00000000000000000000000000000000` (standard 16-byte zero `mac2`, confirming the exact 92B boundary)
  - `[92..376]`: `dedb4ce5...31b0d3a5` (284-byte random junk tail)

- **Type 4 Transport Data (`0xc4`):**
  ```text
  [0]      : 0xc4                      (0xC0 | 0x04)
  [1..5]   : 05 35 00 67               (4-byte session_affinity_tag from 0xc2)
  [5..8]   : 82 f2 00                  (S1, S2, S0 of peer receiver_index)
  [8..16]  : 01 00 00 00 00 00 00 00   (sequential 64-bit LE counter)
  [16..N]  : Encrypted IP packet + 16B Poly1305 tag (no 16-byte padding)
  ```

### 4. Controlled Handshake Proofs (`tail`, `mac1`/`mac2`, and `session_affinity_tag`)

To verify every byte of the `0xc1`/`0xc2`/`0xc4` handshake, we ran controlled in-flight mutations and a standalone `boringtun` client (`0xc1 -> 0xc2 -> 0xc4`) against `[2606:4700:d1::a29f:c36a]:3581`:

| Test | Modification | Server Response | Result |
| :--- | :--- | :--- | :--- |
| **Strip tail (`extra=0`)** | `len=148` (exact standard size) | **`len=92` (`extra=0`)** | Connected & passed traffic cleanly |
| **Synthetic `0xAA` tail (`extra=200`)** | `len=348` (`148B` + `200` × `0xAA`) | **`len=1117` (`extra=1025`)** | Connected & passed traffic cleanly |
| **Zero `mac2` (`132..148 = 0`)** | Cleared random `mac2` bytes | **`0xc2`** (`res3=053500`) | Connected & passed `0xc4` traffic cleanly |
| **Flip 1 bit in `mac1` (`[116] ^= 1`)** | Corrupted `mac1` | None (0 / 6 retries) | Dropped silently (`mac1` strictly verified) |
| **`0xc1` + recomputed std `mac1`** | Recomputed `mac1` on tagged `0xc1` | None (0 / 14 retries) | Dropped (`mac1` must be computed **before** tagging) |
| **`0x01` + recomputed std `mac1`** | Reverted `[0]=0x01` + std `mac1` | **`0x02`** (`len=705`, `len=200`) | Edge accepted `0x01` and replied `0x02` |
| **Standalone `boringtun` + `add_session_affinity_tag`** | Standard `0x01` + `mac1` -> `add_session_affinity_tag(0)` + 48B tail | **`0xc2`** (`len=92`, `tag=05350067`) | Handshake verified & **`0xc4`** keepalive sent |
| **Rekey capture (`--hs-only --dump-hs`)** | Initial (`154B`, `mac2=94391863...`) & Rekey (`244B`, `c1 041f0067`, `mac2=e1a85abb...`) | **`0xc2`** (`620B` & `310B`, same `041f0067` tag) | Rekey keeps tag, random `mac2`, and random tail |

**Key Takeaways:**
1. Trailing bytes after `148B` (`0xc1`) and `92B` (`0xc2`) are **100% unauthenticated random junk padding**—neither encrypted nor covered by `mac1`/`mac2`.
2. `mac1` (`[116..132]`) is **strictly verified** by Cloudflare's edge **after** reversing `add_session_affinity_tag` (meaning clients must compute standard `BLAKE2s("mac1----" || peer_pubkey)` on the **untagged `0x01`** packet before applying `0xC0` and moving `[4] -> [7]`).
3. `mac2` (`[132..148]`) is filled with 16 random bytes on **every `0xc1`** (initial, retries, and rekeys) when no cookie is active (only when `[132..148]` would otherwise be all-zero, preserving real cookie `mac2` if received) and is not verified by the edge (`zero-mac2` passed cleanly).
4. **3-byte (24-bit) API `client_id` is outdated:** Legacy community notes claiming WARP WireGuard uses a static 3-byte (24-bit) `client_id` from the registration API in `[1..4]`, fixed `148B`/`92B` handshakes, unchanged `0x01`/`0x02`/`0x04` message types, and 16-byte data padding are **wrong/outdated** for the modern official client. Official WARP (`conf.json`) has no static `client_id`; instead, the edge dynamically assigns a **4-byte (32-bit) `session_affinity_tag`** in `0xc2` (`[1..5]`, relocating byte `[4]` to `[7]`).

---

## 🌐 Cloudflare WARP MASQUE (QUIC / HTTP/3) Protocol Analysis (Empirical Findings)

In addition to WireGuard, we decrypted `QUIC Initial` packets (via RFC 9001 HKDF/AES-128-GCM key derivation from `DCID`) and sampled `Handshake` / `1-RTT` traffic from the official Cloudflare WARP client (`2026.9.x`, MASQUE mode against `[2606:4700:103::2]:8443`) under both **default MTU** and **`MTU=1280`**.

### 1. QUIC Wire & Header Behavior (RFC 9000 / 9001)

- **Standard QUIC v1 Framing:** Uses standard `0x00000001` (`QUIC v1`) with no custom header bitmasks (unlike WARP WireGuard's `0xC0` mask).
- **Connection IDs:** Both `DCID` and `SCID` are fixed at **20 bytes**.
- **Stateless Retry Flow:** The edge server immediately replies with a `128B` `Retry` packet, and the client retransmits its `Initial` packets with a `65B` token (`token_len=65`).
- **`1-RTT` Short Headers:** Always `fixed=1` and `spin=0` (Spin Bit disabled), with alternating `key_phase` (`0`/`1`) and unaligned packet lengths (`42B` up to `1353B` at default MTU, or `1350B` at `MTU=1280`).
- **MASQUE Tunneling:** Runs `HTTP/3` (`ALPN = "h3"`) with `CONNECT-IP` (RFC 9484) and `QUIC DATAGRAM` frames (RFC 9221 / RFC 9297, `max_datagram_frame_size=65536`).

### 2. `Initial` Packet Fragmentation & Out-of-Frame Padding

Because the post-quantum `ClientHello` is **`1552` bytes**, it exceeds a single `1200B` QUIC `Initial` packet and is split across two `Initial` packets:

| Phase | Packet | `plain_len` | `quic_len` | `CRYPTO` Offset Range | Out-of-Frame Zero Padding (`TRAILING_PAD`) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Pre-Retry** | `TX pn=0` | `1137B` | `1200B` | `0..1133` | `0B` |
| **Pre-Retry** | `TX pn=1` | `428B` | `491B` | `1133..1556` | **`709B`** (`0x00` outside QUIC frame → `1200B` UDP) |
| **Post-Retry (`token=65B`)** | `TX pn=2` | `1067B` | `1200B` | `0..1063` | `0B` |
| **Post-Retry (`token=65B`)** | `TX pn=3` | `498B` | `631B` | `1063..1556` | **`569B`** (`0x00` outside QUIC frame → `1200B` UDP) |

- Inside the QUIC `Initial` frames themselves, `quic_pad=0B`. Instead, both the official client and Cloudflare's edge (e.g., `72B + 1128B`, `160B + 1040B`) pad the remaining UDP datagram to `1200B` with `0x00` bytes **after** the QUIC packet length boundary.

### 3. TLS 1.3 `ClientHello` Fingerprint (`len=1552`, BoringSSL FIPS / Post-Quantum Profile)

| Field | Observed Official WARP Value | Notes for `quiche` / `tokio-quiche` Implementers |
| :--- | :--- | :--- |
| **SNI (`0x0000`)** | `consumer-masque.cloudflareclient.com` | Consumer MASQUE endpoint hostname |
| **ALPN (`0x0010`)** | `["h3"]` | HTTP/3 only |
| **Supported Versions (`0x002b`)** | `[0x0304]` | TLS 1.3 only |
| **Cipher Suites** | **`[0x1302]`** (`TLS_AES_256_GCM_SHA384`) | Single cipher suite only (distinct from browsers that advertise `1301`/`1302`/`1303`) |
| **Supported Groups (`0x000a`)** | `P256Kyber768Draft00 (0xfe32)`, `secp256r1 (0x0017)`, `secp384r1 (0x0018)`, `secp521r1 (0x0019)` | **No `X25519 (0x001d)`** — NIST curves + PQC avoid FIPS 140-2 `HelloRetryRequest` (`HRR`) round-trips *(Note: `2026.9` stable, e.g. `2026.9.4083.0`, uses `0xfe32`; `2026.10+` desktop starting with `2026.10.2792.1` beta transitions to `X25519MLKEM768`)* |
| **Key Share (`0x0033`)** | `P256Kyber768Draft00 (1249B)` + `secp256r1 (65B)` | Both key shares sent upfront in `ClientHello` |
| **Signature Algorithms (`0x000d`)** | `[0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0401, 0x0501]` | `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ecdsa_secp521r1_sha512`, `rsa_pss_rsae_sha256`, `rsa_pss_rsae_sha384`, `rsa_pkcs1_sha256`, `rsa_pkcs1_sha384` |
| **Extension Order** | `0x0000, 0x000a, 0x0010, 0x000d, 0x0033, 0x002d, 0x002b, 0x0039` | Exact 8-extension sequence (`0x0039` = standard QUIC transport params) |

### 4. Exact `quic_transport_parameters` (For `quiche::Config` / `tokio-quiche`)

No proprietary parameters or `grease_quic_bit (0x2ab2)` are sent—do **not** call `enable_grease(true)` in `quiche::Config`. All 13 parameters match standard `quiche` configuration:

| Parameter | ID | Default MTU Value | `MTU=1280` Value | Implementation Note |
| :--- | :--- | :--- | :--- | :--- |
| `max_idle_timeout` | `0x01` | **`5000`** (5s) | `5000` | Very short timeout — send periodic `PING`/keepalives every `2–3s` |
| `max_udp_payload_size` | `0x03` | **`1500`** | **`1350`** | Configure via `set_max_recv_udp_payload_size` / `set_max_send_udp_payload_size` (`1500` by default, allowing `1353B` `1-RTT` packets; `1350` when `mtu=1280` is forced) |
| `initial_max_data` | `0x04` | **`10_000_000`** | `10_000_000` | 10 MB connection-level flow control window |
| `initial_max_stream_data_bidi_local` | `0x05` | **`1_000_000`** | `1_000_000` | 1 MB local bidi stream window |
| `initial_max_stream_data_bidi_remote` | `0x06` | **`1_000_000`** | `1_000_000` | 1 MB remote bidi stream window |
| `initial_max_stream_data_uni` | `0x07` | **`1_000_000`** | `1_000_000` | 1 MB uni stream window (HTTP/3 control/QPACK) |
| `initial_max_streams_bidi` | `0x08` | **`100`** | `100` | Max concurrent bidirectional streams |
| `initial_max_streams_uni` | `0x09` | **`100`** | `100` | Max concurrent unidirectional streams |
| `ack_delay_exponent` | `0x0a` | **`3`** | `3` | Standard RFC 9000 default |
| `max_ack_delay` | `0x0b` | **`25`** (ms) | `25` | Standard RFC 9000 default |
| `disable_active_migration` | `0x0c` | **`true`** (`flag`) | `true` | Set `true` for 1:1 fingerprint parity; set `false` if IP/port handoff is needed |
| `initial_source_connection_id` | `0x0f` | **20 bytes** | 20 bytes | Matches the 20-byte `SCID` |
| `max_datagram_frame_size` | `0x20` | **`65536`** | `65536` | Required for `QUIC DATAGRAM` (`enable_dgram`) carrying MASQUE IP packets |

---

## 🔒 Cloudflare WARP MASQUE H2 (TLS 1.3 over TCP) Protocol Analysis (Empirical Findings)

Verified in both **`h2-only`** mode and **`h3-with-h2-fallback`** (with UDP blocked) against `[2606:4700:103::2]:8443` (`PASS` over 20s soak, zero UDP/QUIC leakage):

### 1. TLS Record & Data Framing on TCP

- **`ClientHello` Record:** Sent as a single unfragmented TLS record:
  - `ContentType`: `0x16` (Handshake), `Record Version`: `0x0301`, `Record Length`: **`1524B`** (`ClientHello` = **`1520B`**), with **no** TLS padding extension (`0x0015`).
- **`ServerHello` Record:**
  - `ContentType`: `0x16`, `Record Version`: `0x0303`, `Record Length`: **`1243B`** (`ServerHello` = **`1239B`**).
- **`ChangeCipherSpec` (`0x14`):** Both sides send a 1-byte `CCS` record (`rec_ver=0x0303`, `rec_len=1`) for TLS 1.3 middlebox compatibility.
- **Application Data (`0x17`):** No 16-byte alignment (`mod16` varies freely); observed record lengths range from **`26B` to `1058B`** (common sizes: `41, 77, 89, 97, 110, 119, 160, 161, 292, 294, 1041B`).

### 2. `ClientHello` (`len=1520`) & `ServerHello` (`len=1239`) Fingerprint

- **SNI (`0x0000`):** `consumer-masque.cloudflareclient.com`
- **ALPN (`0x0010`):** **Omitted (`alpn=[]`)** — unlike `H3` (`["h3"]`) and standard HTTP/2 browsers (`["h2", "http/1.1"]`), WARP `H2` sends no ALPN extension even in `h2-only` mode.
- **Supported Versions (`0x002b`):** **`[0x0304, 0x0303]`** (TLS 1.3 + TLS 1.2, whereas `H3` advertises `0x0304` only).
- **Cipher Suites (3 suites, all AES-256-GCM):**
  - `0x1302` (`TLS_AES_256_GCM_SHA384`)
  - `0xc030` (`TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384`)
  - `0xc02c` (`TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`)
- **Supported Groups (`0x000a`) & Key Share (`0x0033`):** Identical to `H3` (`P256Kyber768Draft00 (0xfe32)`, `secp256r1`, `secp384r1`, `secp521r1` — **no `X25519`**; sends both `P256Kyber768Draft00 (1249B)` and `secp256r1 (65B)` upfront).
- **Signature Algorithms (`0x000d`):** `[0x0403 (ecdsa_secp256r1_sha256), 0x0503 (ecdsa_secp384r1_sha384), 0x0603 (ecdsa_secp521r1_sha512), 0x0804 (rsa_pss_rsae_sha256), 0x0805 (rsa_pss_rsae_sha384), 0x0401 (rsa_pkcs1_sha256), 0x0501 (rsa_pkcs1_sha384)]` (identical to `H3`).
- **Exact 10-Extension Order:**
  `0x0000` (`server_name`) → `0x0017` (`extended_master_secret`) → `0xff01` (`renegotiation_info`) → `0x000a` (`supported_groups`) → `0x000b` (`ec_point_formats`) → `0x0023` (`session_ticket`) → `0x000d` (`signature_algorithms`) → `0x0033` (`key_share`) → `0x002d` (`psk_key_exchange_modes`) → `0x002b` (`supported_versions`).
- **Server Selection (`ServerHello`):** Selects `0x0304` (TLS 1.3), `0x1302` (`TLS_AES_256_GCM_SHA384`), and `P256Kyber768Draft00 (1153B)` (`exts=[0x0033, 0x002b]`) without `HelloRetryRequest`.
- **Rust / BoringSSL Implementation Note (`H2`):** Set `min_proto_version(TLS1_2)` (unlike `TLS1_3` for `H3`) so `[0x0304, 0x0303]` and the `0xc030`/`0xc02c` TLS 1.2 cipher suites are advertised, and do **not** configure an ALPN list.

### 3. Three-Way Comparison: Standard H2 vs. WARP H3 vs. WARP H2

| Feature | Standard H2 Client / Browser | WARP H3 (QUIC / UDP) | WARP H2 (TLS / TCP) |
| :--- | :--- | :--- | :--- |
| **Transport** | TCP + TLS 1.3 | QUIC v1 (UDP) | TCP + TLS 1.3 / 1.2 |
| **ALPN (`0x0010`)** | `["h2", "http/1.1"]` | `["h3"]` | **None (`[]`)** |
| **Cipher Suites** | `1301, 1302, 1303` + TLS 1.2 suites | **`[0x1302]`** only | **`[0x1302, 0xc030, 0xc02c]`** (AES-256-GCM only) |
| **TLS Versions** | `0x0304, 0x0303` | `0x0304` only | `0x0304, 0x0303` |
| **Supported Groups** | `X25519MLKEM768` / `X25519` first | `0xfe32`, `secp256r1`, `secp384r1`, `secp521r1` (no `X25519`) | `0xfe32`, `secp256r1`, `secp384r1`, `secp521r1` (no `X25519`) |
| **Extensions Count** | ~15–18 + GREASE | 8 (includes `0x0039`) | 10 (includes `0x0017, 0xff01, 0x000b, 0x0023`) |
| **GREASE** | Yes | **None** | **None** |
| **`ClientHello` Size** | ~517B (or ~1800B with PQC) | `1552B` (2 `Initial` packets) | `1520B` (1 record `1524B`) |
| **Data Padding** | Standard TLS / HTTP2 | Unaligned (`42B..1353B`) | Unaligned (`26B..1058B`) |

### 4. Encrypted Tunnel Layer (`CF-CONNECT-IP`, mTLS, Framing & QUIC Params)

Verified directly from the official `2026.9.3927.0` `warp-svc` binary (`warp_edge::masque`, `warp_edge::h3_tun`, `warp_edge::h2_tun`, `http_capsule`, and `tokio_quiche`):

- **TLS / mTLS & Server Verification (`warp_edge::masque::ClientCertificateHook`):**
  - **No HTTP auth headers:** Neither `H3` nor `H2` sends an `Authorization` or token header in `CONNECT`. Client authentication uses **mTLS** at the TLS layer with the registration ECDSA P-256 `private_key` (`set_certificate` / `set_private_key`).
  - **Server pinning & EKU check:** `validate_server_pubkey` / `validate_server_chain` verifies the edge leaf public key against `endpoint_pub_key` and requires the `serverAuth` EKU (`missing serverAuth EKU`).
  - **4 Official SNIs (`resolve_edge_tls_config`):**
    - Consumer Full Tunnel: `consumer-masque.cloudflareclient.com`
    - Consumer Proxy: `consumer-masque-proxy.cloudflareclient.com`
    - Zero Trust Full Tunnel: `zt-masque.cloudflareclient.com`
    - Zero Trust Proxy: `zt-masque-proxy.cloudflareclient.com`
  - **Exact BoringSSL `fips` Strings:**
    - `set_cipher_list` (H2 TLS 1.2): `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`
    - `set_sigalgs_list`: `ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pkcs1_sha256:rsa_pkcs1_sha384`

- **`CF-CONNECT-IP` Request & Server Response (Non-Standard RFC 9484):**

| Field / Behavior | WARP H3 (`h3_tun::MasqueTunnel`) | WARP H2 (`h2_tun::H2Tunnel`) |
| :--- | :--- | :--- |
| **`:method`** | `CONNECT` | `CONNECT` |
| **URI** | **`http://cloudflareaccess.com`** (`http://`) | **`https://cloudflareaccess.com`** (`https://`) |
| **Protocol** | **`:protocol: cf-connect-ip`** *(not `connect-ip`)* | No `:protocol`; uses header **`cf-connect-proto: cf-connect-ip`** |
| **Extra Headers** | `pq-enabled: "true" \| "false"`, optional `vnet` (ZT) | `pq-enabled: "true" \| "false"`, optional `vnet` (ZT) |
| **Success Response (`200`)** | `cf-warp-colo`, `cf-warp-metal`, `CfConnectionId` | `cf-warp-colo`, `cf-warp-metal`, `CfConnectionId` |
| **Error Response (`403`)** | `cf-warp-error` | `cf-warp-error` |
| **Data Framing** | `QUIC DATAGRAM` (`Quarter Stream ID = stream_id / 4` via `tokio_quiche`); **no `Context ID = 0` (`0x00`) byte** in `encapsulate`/`decapsulate` (raw IP payload) | `http_capsule::DatagramCapsuleSocket` on `Upgraded` H2 stream: `[Type=0x00 varint][Length varint][Raw IP Packet]` (**no `Context ID = 0` byte**) |

- **Internal QUIC Parameters (`h3_tun::create_connection_params`) & Post-Connect Behavior:**
  - `initial_max_data = 10_000_000` (`10 MB`), `initial_max_stream_data_bidi_local / bidi_remote / uni = 1_000_000` (`1 MB`).
  - `max_recv_udp_payload_size = 1500`, `max_send_udp_payload_size = 1353`.
  - **Congestion Control (`TunnelUsage::congestion_control`):** Supports both `Cubic` and `BBRv2` (`quiche::recovery::gcongestion::bbr2`).
  - **Control / Health Probes:** Sends `/h3-stats` on H3 for remote tunnel stats, runs `inside_tunnel_check` against `connectivity.cloudflareclient.com`, and falls back to IPv4 if IPv6 path MTU drops below `1280` (`Ipv6PathMtuTooLow`).

### Control-Plane API: Registration, Key Rotation & Endpoint Discovery (`TCP:443 HTTPS`)

Verified against both `/usr/bin/warp-svc` (`2026.9.3927.0`) and live requests to `https://api.cloudflareclient.com/v0/reg` (see [`scripts/test_warp_api.py`](scripts/test_warp_api.py)):

- **API Hosts & Required Headers:**
  - **Hosts:** `api.cloudflareclient.com` (Consumer), `api.devices.cloudflare.com` (Zero Trust), `api.devices.fed.cloudflare.com` (FedRAMP).
  - **Headers:**
    - `Content-Type: application/json; charset=UTF-8`
    - `CF-Client-Version: linux-2026.9.3927.0`
    - `User-Agent: okhttp/3.12.1` *(mandatory — requests without a valid `User-Agent` are blocked by Cloudflare WAF with `403 error code: 1010`)*
    - `Authorization: Bearer <token>` *(for `GET` / `PATCH` / `DELETE` on `/v0/reg/{id}`)*

- **Initial Registration (`POST https://api.cloudflareclient.com/v0/reg`):**
  - **WireGuard (`curve25519`):** Send `{"key": "<32B-X25519-pub-b64>", "tos": "<UTC-ISO8601>", "type": "Linux", "model": "PC", "locale": "en_US"}`.
    - Returns `200 OK` with `id`, `token`, `account`, `config.interface.addresses` (`172.16.0.2`, `2606:4700:110:...`), `policy`, and `config.peers[0]`:
      - `public_key`: `bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=`
      - `endpoint.v4` / `v6`: rotated Anycast IP in `162.159.192.x:0` / `[2606:4700:d0::a29f:c00x]:0`
      - `endpoint.host`: `engage.cloudflareclient.com:2408`
      - `endpoint.ports`: `[2408, 500, 1701, 4500]`
  - **MASQUE (`secp256r1`):** Generate an ECDSA P-256 (`prime256v1`) keypair, encode the **DER SubjectPublicKeyInfo (SPKI)** public key as Base64, and send `"key_type": "secp256r1"`, `"tunnel_type": "masque"` alongside `key`, `tos`, `type`, `model`, `locale`.
    - Returns `200 OK` with `config.peers[0]`:
      - `public_key`: PEM ECDSA P-256 server key (`-----BEGIN PUBLIC KEY-----...`)
      - `endpoint.v4`: `162.159.198.2:0`, `endpoint.v6`: `[2606:4700:103::2]:0`
      - `endpoint.host`: `engage.cloudflareclient.com:2408`
      - `endpoint.ports`: `[443, 500, 1701, 4500, 4443, 8443, 8095]`

- **Config Refresh, Key Rotation & Cleanup:**
  - `GET /v0/reg/{id}` (`Authorization: Bearer <token>`) -> `200 OK` (refreshes `config`, `peers`, and `policy`).
  - `PATCH /v0/reg/{id}` (`Authorization: Bearer <token>`) -> `200 OK` (`RotateKeys`; must keep the same `key_type` — switching `curve25519` to `secp256r1` via `PATCH` fails with `401 code 1001: Invalid public key`).
  - `DELETE /v0/reg/{id}` (`Authorization: Bearer <token>`) -> `204 No Content`.

- **Endpoint Discovery Behavior (`warp_edge::happy_eyeballs`):**
  - `warp-svc` contains **no hardcoded endpoint IP list** and **no hidden multi-endpoint API** (`warp_api_client::addresses::fetch_api_ips` only resolves API hosts). `HappyEyeballs::race_endpoint_pair` simply races the single `v4`/`v6` pair (and `engage.cloudflareclient.com`) returned by `/v0/reg` across the returned port list. Alternative endpoints must be discovered client-side by probing Cloudflare Anycast CIDRs (e.g. `162.159.198.0/24`, `162.159.192.0/24`, `188.114.96.0/22`, `2606:4700:103::/48`, `2606:4700:d0::/48`, `2606:4700:d1::/48`).

---

## ⚙️ Architecture: How `warp-ram-router` Works (Comparison with `warp-migration-engine`)

`warp-ram-router` enables **Cloudflare WARP** (`MASQUE` and `WireGuard` protocols, in both `Full Tunnel` and `SOCKS5 Proxy` modes) to bootstrap through an in-memory userspace WireGuard tunnel (`boringtun`) and then **migrate cleanly to a direct connection** (`DirectLockedTeardown`)—without requiring a personal VPS relay.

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
