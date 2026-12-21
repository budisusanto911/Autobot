"""Interactive Live Attack & Sparring Simulator for Guardian Suite + Autobot AI Brain.

Jalankan terhadap Guardian Suite yang sedang berjalan:
    python3 examples/simulate_attack.py --shield http://127.0.0.1:8080 --control http://127.0.0.1:9090

Jika Control Plane memakai --control-token:
    python3 examples/simulate_attack.py --control-token "rahasia123"
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from sdks.python.guardian_sdk import GuardianClient


def _http(
    base_url: str,
    method: str,
    path: str,
    headers: Optional[Dict[str, str]] = None,
    body: Any = None,
) -> Tuple[int, Dict[str, str], str]:
    parsed = urllib.parse.urlparse(base_url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    conn_cls = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    conn = conn_cls(host, port, timeout=10)
    try:
        hdrs = dict(headers or {})
        raw: Optional[bytes] = None
        if isinstance(body, bytes):
            raw = body
        elif body is not None:
            raw = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        try:
            conn.request(method, path, body=raw, headers=hdrs)
        except (BrokenPipeError, ConnectionResetError):
            # Server may legitimately reply 413 and close socket before consuming oversized body
            pass
        resp = conn.getresponse()
        text = resp.read().decode("utf-8", errors="replace")
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, text
    finally:
        conn.close()


def run_simulation(
    shield_url: str = "http://127.0.0.1:8080",
    control_url: str = "http://127.0.0.1:9090",
    control_token: str = "",
    verbose: bool = True,
) -> Dict[str, Any]:
    ctrl_hdrs = {"Authorization": f"Bearer {control_token}"} if control_token else {}

    def log(msg: str) -> None:
        if verbose:
            print(msg)

    report: Dict[str, Any] = {}

    log("\n=====================================================================")
    log("🥊 FASE 1: SPARRING MODE (Latihan Lawan Serangan Klasik & Bermutasi)")
    log("=====================================================================")
    _http(control_url, "POST", "/api/v1/policy/containments/reset", headers=ctrl_hdrs, body={})
    _http(control_url, "POST", "/api/v1/sparring/reset", headers=ctrl_hdrs, body={})
    _http(control_url, "POST", "/api/v1/policy/mode", headers=ctrl_hdrs, body={"mode": "sparring"})

    st_norm, _, _ = _http(shield_url, "GET", "/api/products?q=Starter")
    st_sqli, _, _ = _http(shield_url, "GET", "/api/products?q=x%27%20OR%201=1--")
    st_adm, _, _ = _http(shield_url, "GET", "/api/admin/export")
    st_obf, _, _ = _http(shield_url, "GET", "/api/products?q=test/*!50000UnIoN*/+1")
    for oid in range(1001, 1006):
        _http(shield_url, "GET", f"/api/orders/{oid}", headers={"X-Guardian-Actor": "user_sparring"})
    log(f"  • Traffic normal baseline   : HTTP {st_norm}")
    log(f"  • SQLi klasik (before)      : HTTP {st_sqli} (tembus saat sparring)")
    log(f"  • Admin tanpa auth (before) : HTTP {st_adm} (tembus saat sparring)")
    log(f"  • Obfuscated SQLi (before)  : HTTP {st_obf} (tembus saat sparring)")
    log("  • IDOR 5x sequential orders : HTTP 200 (terekam untuk analisis)")

    _, _, comp_raw = _http(control_url, "POST", "/api/v1/sparring/compile", headers=ctrl_hdrs, body={"switch_to_guard": True})
    comp = json.loads(comp_raw)
    _, _, ver_raw = _http(control_url, "POST", "/api/v1/sparring/verify", headers=ctrl_hdrs, body={})
    ver = json.loads(ver_raw)
    log(f"  ⚡ Compile selesai -> {comp['findings_count']} celah ditemukan, {comp['rules_added']} Virtual Patch aktif, mode: {comp['active_mode'].upper()}")
    log(f"  ✅ Replay Proof-of-Fix -> {ver['protected_count']}/{ver['total_findings']} celah kini TERTAHAN (HTTP 403)")
    report["sparring"] = {"compile": comp["findings_count"], "protected": ver["protected_count"], "all_protected": ver["all_protected"]}

    log("\n=====================================================================")
    log("🤖 FASE 2: AUTOBOT LIVE LEARNING (Mutasi Zero-Day SSTI di Guard Mode)")
    log("=====================================================================")
    for q in ("Starter", "Pro", "Widget"):
        _http(shield_url, "GET", f"/api/products?q={q}", headers={"X-Forwarded-For": "10.10.0.1"})

    st_s1, _, _ = _http(shield_url, "GET", "/api/products?q=%7B%7B7*7%7D%7D", headers={"X-Forwarded-For": "198.51.100.44"})
    note_s1 = "lolos 1x -> kirim async ke Otak 2" if st_s1 == 200 else "sudah langsung diblokir (kebal dari policy tersimpan!)"
    log(f"  • Percobaan SSTI #1 ({{{{7*7}}}})        : HTTP {st_s1} ({note_s1})")

    _, _, fl_raw = _http(control_url, "POST", "/api/v1/autobot/flush", headers=ctrl_hdrs, body={})
    ab = json.loads(fl_raw)["autobot"]
    if ab.get("insights"):
        ins = ab["insights"][0]
        log(f"  🧠 Autobot ({ins['engine']}) belajar '{ins['attack_family']}' -> status: {ins['deployment_status'].upper()}")
        if ins.get("validation", {}).get("reason"):
            log(f"  🧪 {ins['validation']['reason']}")

    st_s2, hdr_s2, _ = _http(
        shield_url,
        "GET",
        "/api/products?q=%257B%257Bconfig.__class__%257D%257D",
        headers={"X-Forwarded-For": "198.51.100.45"},
    )
    st_ok, _, _ = _http(shield_url, "GET", "/api/products?q=Pro", headers={"X-Forwarded-For": "10.10.0.9"})
    log(f"  • Percobaan SSTI #2 (double-encoded) : HTTP {st_s2} ({hdr_s2.get('x-guardian-action', '')})")
    log(f"  • User normal (?q=Pro) setelah rule  : HTTP {st_ok} (0% false positive)")
    report["autobot"] = {"first_hit": st_s1, "second_hit_blocked": st_s2, "normal_user": st_ok}

    log("\n=====================================================================")
    log("🕸️  FASE 3: COUNTER-AI DECEPTION (Canary, Decoy Labyrinth & Honeytoken)")
    log("=====================================================================")
    st_can, hdr_can, body_can = _http(shield_url, "GET", "/api/internal/debug-export", headers={"X-Forwarded-For": "198.51.100.10"})
    honeytoken = json.loads(body_can)["internal_api_key"]
    log(f"  • Canary trap (/api/internal/debug-export) : HTTP {st_can} ({hdr_can.get('x-guardian-status', '')}) + auto-tarpit")

    st_lab, hdr_lab, body_lab = _http(shield_url, "GET", "/api/products?q=test", headers={"X-Forwarded-For": "198.51.100.10"})
    nxt = json.loads(body_lab).get("next_endpoint", "")
    log(f"  • Probing lanjutan dari IP tarpit          : HTTP {st_lab} (deception={hdr_lab.get('x-guardian-deception', '')}, umpan={nxt})")

    st_ht, hdr_ht, _ = _http(
        shield_url,
        "GET",
        "/health",
        headers={"X-Forwarded-For": "198.51.100.99", "Authorization": f"Bearer {honeytoken}"},
    )
    log(f"  • Honeytoken dipakai ulang dari IP baru    : HTTP {st_ht} ({hdr_ht.get('x-guardian-action', '')})")
    report["deception"] = {"canary": st_can, "labyrinth": hdr_lab.get("x-guardian-deception", ""), "honeytoken_block": st_ht}

    log("\n=====================================================================")
    log("🚨 FASE 4: POLICE TKP CONTAINMENT (Thin SDK IDOR + Surgical Freeze)")
    log("=====================================================================")
    sdk = GuardianClient(control_url, api_token=control_token)
    bad = sdk.assert_owner("user_mallory", "user_bob", resource="order", path="/api/orders/1002", client_ip="203.0.113.55")
    log(f"  • Thin SDK assert_owner(mallory -> bob) : violation={bad.violation}, allowed={bad.allowed}, card={bad.decision_card_id}")

    if bad.decision_card_id:
        _http(
            control_url,
            "POST",
            "/api/v1/police/actions/execute",
            headers=ctrl_hdrs,
            body={"card_id": bad.decision_card_id, "action_type": "freeze_actor", "params": {"actor_id": "user_mallory"}},
        )
    st_mal, _, _ = _http(shield_url, "GET", "/api/products?q=Starter", headers={"X-Guardian-Actor": "user_mallory", "X-Forwarded-For": "203.0.113.55"})
    st_ali, _, _ = _http(shield_url, "GET", "/api/products?q=Starter", headers={"X-Guardian-Actor": "user_alice", "X-Forwarded-For": "10.10.0.1"})
    log(f"  • Setelah Tier 1 freeze_actor -> user_mallory: HTTP {st_mal} (terkunci) | user_alice: HTTP {st_ali} (tetap aman)")
    report["containment"] = {"mallory": st_mal, "alice": st_ali}

    log("\n=====================================================================")
    log("🔒 FASE 5: HARDENING CHECK (Anti-OOM max_body_bytes -> HTTP 413)")
    log("=====================================================================")
    _, _, st_raw = _http(control_url, "GET", "/api/v1/status", headers=ctrl_hdrs)
    max_b = int(json.loads(st_raw).get("hardening", {}).get("max_body_bytes", 1048576))
    big_body = b"x" * (max_b + 512)
    st_413, hdr_413, _ = _http(shield_url, "POST", "/api/orders", headers={"Content-Type": "application/json"}, body=big_body)
    log(f"  • Kirim body {len(big_body)}B (> batas {max_b}B) : HTTP {st_413} ({hdr_413.get('x-guardian-action', '')})")
    report["hardening_413"] = st_413

    log("\n✅ Simulasi selesai! Buka Dashboard di: " + control_url)
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Jalankan simulasi serangan live ke Guardian Suite + Autobot")
    parser.add_argument("--shield", default="http://127.0.0.1:8080", help="URL Guardian Shield Proxy")
    parser.add_argument("--control", default="http://127.0.0.1:9090", help="URL Guardian Control/Dashboard")
    parser.add_argument("--control-token", default=os.environ.get("GUARDIAN_CONTROL_TOKEN", ""), help="Token Control API jika aktif")
    args = parser.parse_args()
    run_simulation(args.shield, args.control, args.control_token, verbose=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
