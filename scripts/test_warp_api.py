#!/usr/bin/env python3
"""
Test script for Cloudflare WARP Registration, Config/Endpoint Fetch, and Key Rotation API
against https://api.cloudflareclient.com/v0/reg (TCP/HTTPS).

Supports both:
  - masque    (secp256r1 / ECDSA P-256 DER SPKI public key)
  - wireguard (curve25519 / X25519 32-byte raw public key)
"""

import argparse
import base64
import json
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone

API_BASE = "https://api.cloudflareclient.com/v0/reg"
DEFAULT_HEADERS = {
    "Content-Type": "application/json; charset=UTF-8",
    "CF-Client-Version": "linux-2026.9.3927.0",
    "User-Agent": "okhttp/3.12.1",
}


def gen_p256_spki_b64() -> tuple[str, str]:
    """Generate an ECDSA P-256 keypair via openssl; return (priv_pem, pub_spki_der_b64)."""
    priv_pem = subprocess.check_output(
        ["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout"],
        stderr=subprocess.DEVNULL,
    )
    pub_der = subprocess.check_output(
        ["openssl", "ec", "-pubout", "-outform", "DER"],
        input=priv_pem,
        stderr=subprocess.DEVNULL,
    )
    return priv_pem.decode(), base64.b64encode(pub_der).decode()


def gen_x25519_b64() -> tuple[str, str]:
    """Generate an X25519 keypair via openssl; return (priv_raw_b64, pub_raw_b64)."""
    priv_der = subprocess.check_output(
        ["openssl", "genpkey", "-algorithm", "X25519", "-outform", "DER"],
        stderr=subprocess.DEVNULL,
    )
    pub_der = subprocess.check_output(
        ["openssl", "pkey", "-inform", "DER", "-pubout", "-outform", "DER"],
        input=priv_der,
        stderr=subprocess.DEVNULL,
    )
    # PKCS#8 X25519 private key ends with 32-byte raw key; X.509 SPKI ends with 32-byte raw key
    return base64.b64encode(priv_der[-32:]).decode(), base64.b64encode(pub_der[-32:]).decode()


def http_json(method: str, url: str, headers: dict, body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode().strip()
            return resp.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as exc:
        err_text = exc.read().decode(errors="replace")
        raise RuntimeError(f"{method} {url} failed ({exc.code}): {err_text}") from exc


def test_flow(mode: str, keep: bool) -> None:
    print(f"\n=== Testing WARP API flow: {mode.upper()} ===")
    if mode == "masque":
        _, pub1 = gen_p256_spki_b64()
        _, pub2 = gen_p256_spki_b64()
        reg_body = {
            "key": pub1,
            "key_type": "secp256r1",
            "tunnel_type": "masque",
        }
        rot_body = {
            "key": pub2,
            "key_type": "secp256r1",
            "tunnel_type": "masque",
        }
    elif mode == "wireguard":
        _, pub1 = gen_x25519_b64()
        _, pub2 = gen_x25519_b64()
        reg_body = {"key": pub1}
        rot_body = {"key": pub2}
    else:
        raise ValueError(f"Unsupported mode: {mode}")

    reg_body.update(
        {
            "tos": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "type": "Linux",
            "model": "PC",
            "locale": "en_US",
        }
    )

    # 1. POST /v0/reg (Register)
    status, data = http_json("POST", API_BASE, DEFAULT_HEADERS, reg_body)
    res = data["result"]
    reg_id = res["id"]
    token = res["token"]
    peer = res["config"]["peers"][0]
    addrs = res["config"]["interface"]["addresses"]
    policy = res.get("policy", {})

    print(f"[1/4] POST /v0/reg -> HTTP {status}")
    print(f"      id={reg_id}  token={token}")
    print(f"      account_type={res['account']['account_type']}  license={res['account']['license']}")
    print(f"      interface: v4={addrs['v4']}  v6={addrs['v6']}")
    print(f"      endpoint:  v4={peer['endpoint']['v4']}  v6={peer['endpoint']['v6']}")
    print(f"                 host={peer['endpoint']['host']}  ports={peer['endpoint']['ports']}")
    print(f"      peer_pub:  {peer['public_key'].strip().splitlines()[0]}...")
    print(f"      policy:    tunnel_protocol={policy.get('tunnel_protocol')}  post_quantum={policy.get('post_quantum')}")

    auth_headers = {**DEFAULT_HEADERS, "Authorization": f"Bearer {token}"}

    # 2. GET /v0/reg/{id} (Refresh config & endpoints)
    status_get, data_get = http_json("GET", f"{API_BASE}/{reg_id}", auth_headers)
    print(f"[2/4] GET /v0/reg/{reg_id} -> HTTP {status_get} (key_present={bool(data_get['result'].get('key'))})")

    # 3. PATCH /v0/reg/{id} (RotateKeys)
    status_patch, data_patch = http_json("PATCH", f"{API_BASE}/{reg_id}", auth_headers, rot_body)
    rotated_ok = data_patch["result"].get("key") == pub2
    print(f"[3/4] PATCH /v0/reg/{reg_id} (RotateKeys) -> HTTP {status_patch} (new_key_match={rotated_ok})")
    if not rotated_ok:
        raise RuntimeError("Key rotation response did not match the new public key!")

    # 4. DELETE /v0/reg/{id} (Cleanup unless --keep)
    if keep:
        print(f"[4/4] Kept registration {reg_id} (--keep set)")
    else:
        status_del, _ = http_json("DELETE", f"{API_BASE}/{reg_id}", auth_headers)
        print(f"[4/4] DELETE /v0/reg/{reg_id} -> HTTP {status_del} (cleaned up)")


def main() -> int:
    parser = argparse.ArgumentParser(description="Test Cloudflare WARP registration & key rotation API.")
    parser.add_argument(
        "--mode",
        choices=["masque", "wireguard", "all"],
        default="all",
        help="Tunnel registration mode to test (default: all)",
    )
    parser.add_argument(
        "--keep",
        action="store_true",
        help="Keep created test registrations instead of deleting them at the end",
    )
    args = parser.parse_args()

    modes = ["wireguard", "masque"] if args.mode == "all" else [args.mode]
    for m in modes:
        test_flow(m, args.keep)
    print("\nAll requested WARP API checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
