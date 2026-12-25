"""Unit & Live HTTP E2E Tests for Guardian Suite Production Hardening:
1. trusted_proxies & right-most X-Forwarded-For anti-spoofing (CIDR + exact IP)
2. Anti-spoof X-Guardian-Actor / X-User-Id stripping + deterministic SHA-256 token fingerprinting
3. Control Plane & Dashboard (:9090) constant-time authentication (Bearer, X-Guardian-Token, Basic Auth) + SDK token
4. max_body_bytes (413 Payload Too Large) enforcement for Content-Length & chunked bodies on Shield and Control
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tests._upstream_fixture import start_test_upstream
from guardian_core.policy import PolicyStore
from guardian_core.server import GuardianRuntime
from guardian_core.shield import ShieldEngine
from sdks.python.guardian_sdk import GuardianClient


def raw_http(
    port: int,
    method: str,
    path: str,
    headers: dict | None = None,
    body: bytes | None = None,
) -> tuple[int, dict, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        hdrs = dict(headers or {})
        conn.request(method, path, body=body, headers=hdrs)
        resp = conn.getresponse()
        text = resp.read().decode("utf-8", errors="replace")
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, text
    finally:
        conn.close()


class InspectingUpstreamShield(ShieldEngine):
    """Records headers that actually reach upstream so we can verify spoofed headers are stripped."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.last_forwarded_headers: dict[str, str] = {}

    def _forward_upstream(self, method, raw_path, headers, body):
        self.last_forwarded_headers = dict(headers)
        return 200, {"Content-Type": "application/json"}, b'{"ok":true}'


class HardeningUnitTest(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = PolicyStore()
        self.policy.trusted_proxies = ["127.0.0.1", "10.0.0.0/8"]
        self.policy.max_body_bytes = 2048
        self.shield = InspectingUpstreamShield("http://mock-upstream", self.policy)

    def test_1_trusted_proxies_and_rightmost_xff_anti_spoofing(self) -> None:
        # 1. Direct untrusted attacker spoofing X-Forwarded-For -> IGNORED!
        ip, trusted = self.policy.resolve_client_ip(
            "203.0.113.50", {"X-Forwarded-For": "1.1.1.1"}
        )
        self.assertEqual(ip, "203.0.113.50")
        self.assertFalse(trusted)

        # 2. Request via trusted Nginx proxy (10.0.1.5 in 10.0.0.0/8) where attacker prepended fake 9.9.9.9
        #    Nginx appended real client IP 198.51.100.77 -> right-most untrusted IP MUST be picked!
        ip2, trusted2 = self.policy.resolve_client_ip(
            "10.0.1.5", {"X-Forwarded-For": "9.9.9.9, 198.51.100.77, 10.0.1.2"}
        )
        self.assertEqual(ip2, "198.51.100.77")
        self.assertTrue(trusted2)

        # 3. Empty trusted_proxies trusts NOBODY (even 127.0.0.1)
        self.policy.trusted_proxies = []
        ip3, trusted3 = self.policy.resolve_client_ip("127.0.0.1", {"X-Forwarded-For": "8.8.8.8"})
        self.assertEqual(ip3, "127.0.0.1")
        self.assertFalse(trusted3)

    def test_2_anti_spoof_actor_stripping_and_sha256_fingerprint(self) -> None:
        # Deterministic SHA-256 token fingerprint
        secret_jwt = "eyJhbGciOiJIUzI1NiJ9.payload.signature"
        expected_actor = f"tok_{hashlib.sha256(secret_jwt.encode('utf-8')).hexdigest()[:12]}"
        got = self.shield.extract_actor({"Authorization": f"Bearer {secret_jwt}"}, "203.0.113.5", from_trusted_proxy=False)
        self.assertEqual(got, expected_actor)

        # Untrusted client tries spoofing X-Guardian-Actor and X-User-Id -> ignored AND stripped before upstream!
        st, _, _ = self.shield.handle_request(
            "GET",
            "/api/products",
            {
                "X-Guardian-Actor": "admin_spoofed",
                "X-User-Id": "root_spoofed",
                "Authorization": f"Bearer {secret_jwt}",
            },
            b"",
            client_ip="203.0.113.5",
            from_trusted_proxy=False,
        )
        self.assertEqual(st, 200)
        fwd_lower = {k.lower() for k in self.shield.last_forwarded_headers}
        self.assertNotIn("x-guardian-actor", fwd_lower)
        self.assertNotIn("x-user-id", fwd_lower)
        self.assertEqual(self.shield.stats["spoof_headers_stripped"], 1)

        # Freezing the real SHA-256 actor blocks attacker even if they spoof X-Guardian-Actor!
        self.policy.freeze_actor(expected_actor, "Compromised token")
        st2, _, _ = self.shield.handle_request(
            "GET",
            "/api/products",
            {"X-Guardian-Actor": "innocent_user", "Authorization": f"Bearer {secret_jwt}"},
            b"",
            client_ip="203.0.113.5",
            from_trusted_proxy=False,
        )
        self.assertEqual(st2, 403)

    def test_3_in_process_max_body_bytes_guardrail(self) -> None:
        oversized = b"A" * 3000
        st, hdrs, _ = self.shield.handle_request("POST", "/api/orders", {}, oversized, "10.0.0.1")
        self.assertEqual(st, 413)
        self.assertEqual(hdrs.get("X-Guardian-Action"), "payload_too_large")


class HardeningRuntimeE2ETest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.policy_path = os.path.join(self._tmpdir.name, "policy.json")
        self.demo_srv, self.demo_port = start_test_upstream("127.0.0.1", 0)
        threading.Thread(target=self.demo_srv.serve_forever, daemon=True).start()

        self.secret_token = "grd-super-secret-control-token-99"
        self.runtime = GuardianRuntime(
            upstream_url=f"http://127.0.0.1:{self.demo_port}",
            policy_path=self.policy_path,
            shield_host="127.0.0.1",
            shield_port=0,
            control_host="127.0.0.1",
            control_port=0,
            mode="guard",
            autonomy="guarded",
            trusted_proxies=[],  # Trust NOBODY so localhost direct calls simulate untrusted external clients
            max_body_bytes=2048,
            control_token=self.secret_token,
        )
        self.shield_port, self.control_port = self.runtime.start(blocking=False)

    def tearDown(self) -> None:
        self.runtime.stop()
        self.demo_srv.shutdown()
        self.demo_srv.server_close()
        self._tmpdir.cleanup()

    def test_1_control_plane_auth_bearer_header_basic_and_sdk(self) -> None:
        # /health remains open for orchestrator probes
        st_h, _, _ = raw_http(self.control_port, "GET", "/health")
        self.assertEqual(st_h, 200)

        # Dashboard without auth -> 401 + Basic Auth challenge
        st_ui, hdrs_ui, _ = raw_http(self.control_port, "GET", "/")
        self.assertEqual(st_ui, 401)
        self.assertIn("Basic", hdrs_ui.get("www-authenticate", ""))

        # API without auth or wrong token -> 401
        st_no, _, _ = raw_http(self.control_port, "GET", "/api/v1/status")
        self.assertEqual(st_no, 401)
        st_bad, _, _ = raw_http(self.control_port, "POST", "/api/v1/policy/containments/reset", headers={"Authorization": "Bearer wrong"}, body=b"{}")
        self.assertEqual(st_bad, 401)

        # Valid Bearer token -> 200 and exposes hardening metadata (without leaking token!)
        st_ok, _, raw_ok = raw_http(self.control_port, "GET", "/api/v1/status", headers={"Authorization": f"Bearer {self.secret_token}"})
        self.assertEqual(st_ok, 200)
        parsed = json.loads(raw_ok)
        self.assertTrue(parsed["hardening"]["control_auth_enabled"])
        self.assertEqual(parsed["hardening"]["max_body_bytes"], 2048)
        self.assertNotIn(self.secret_token, raw_ok)

        # Valid X-Guardian-Token -> 200
        st_xt, _, _ = raw_http(self.control_port, "GET", "/api/v1/policy", headers={"X-Guardian-Token": self.secret_token})
        self.assertEqual(st_xt, 200)

        # Valid Basic Auth (browser login) -> 200 HTML
        b64 = base64.b64encode(f"operator:{self.secret_token}".encode("utf-8")).decode("ascii")
        st_basic, _, html = raw_http(self.control_port, "GET", "/", headers={"Authorization": f"Basic {b64}"})
        self.assertEqual(st_basic, 200)
        self.assertIn("Guardian Suite", html)

        # Python Thin SDK with valid token catches IDOR; wrong token fails open safely
        sdk_ok = GuardianClient(f"http://127.0.0.1:{self.control_port}", api_token=self.secret_token)
        res_bad = sdk_ok.assert_owner("user_mallory", "user_bob", resource="order", path="/api/orders/1002")
        self.assertTrue(res_bad.checked)
        self.assertTrue(res_bad.violation)
        self.assertFalse(res_bad.allowed)

        sdk_wrong = GuardianClient(f"http://127.0.0.1:{self.control_port}", api_token="wrong-token")
        res_fo = sdk_wrong.assert_owner("user_mallory", "user_bob", resource="order", path="/api/orders/1002")
        self.assertFalse(res_fo.checked)
        self.assertTrue(res_fo.allowed)  # Strictly fail-open!

    def test_2_untrusted_client_cannot_spoof_xff_or_actor_live(self) -> None:
        # Block real peer IP 127.0.0.1 -> attacker tries spoofing X-Forwarded-For -> STILL BLOCKED 403!
        self.runtime.policy.block_ip("127.0.0.1", "Blocked direct attacker")
        st_blk, _, _ = raw_http(
            self.shield_port, "GET", "/api/products?q=Starter", headers={"X-Forwarded-For": "198.51.100.77"}
        )
        self.assertEqual(st_blk, 403)
        self.runtime.policy.unblock_ip("127.0.0.1")

        # Freeze attacker's Bearer token SHA-256 fingerprint -> spoofing X-Guardian-Actor fails -> 403!
        raw_tok = "live-session-secret-xyz"
        tok_actor = f"tok_{hashlib.sha256(raw_tok.encode('utf-8')).hexdigest()[:12]}"
        self.runtime.policy.freeze_actor(tok_actor, "Frozen compromised JWT")
        st_frz, _, _ = raw_http(
            self.shield_port,
            "GET",
            "/api/products?q=Starter",
            headers={"Authorization": f"Bearer {raw_tok}", "X-Guardian-Actor": "user_alice"},
        )
        self.assertEqual(st_frz, 403)

    def test_3_max_body_bytes_413_content_length_and_chunked(self) -> None:
        # Small valid body passes (<= 2048 bytes)
        st_ok, _, _ = raw_http(
            self.shield_port,
            "POST",
            "/api/orders",
            headers={"Content-Type": "application/json"},
            body=b'{"item":"ok"}',
        )
        self.assertEqual(st_ok, 201)

        # Oversized Content-Length body (> 2048 bytes) -> 413 Payload Too Large!
        big = b'{"pad":"' + (b"x" * 3000) + b'"}'
        st_413, hdrs_413, _ = raw_http(
            self.shield_port,
            "POST",
            "/api/orders",
            headers={"Content-Type": "application/json"},
            body=big,
        )
        self.assertEqual(st_413, 413)
        self.assertEqual(hdrs_413.get("x-guardian-action"), "payload_too_large")

        # Oversized Transfer-Encoding: chunked body -> 413 Payload Too Large!
        chunk_data = b"y" * 2500
        chunked_wire = f"{len(chunk_data):x}\r\n".encode("ascii") + chunk_data + b"\r\n0\r\n\r\n"
        st_ch, _, _ = raw_http(
            self.shield_port,
            "POST",
            "/api/orders",
            headers={"Transfer-Encoding": "chunked", "Content-Type": "application/octet-stream"},
            body=chunked_wire,
        )
        self.assertEqual(st_ch, 413)

        # Oversized Control API POST -> 413!
        st_c413, _, _ = raw_http(
            self.control_port,
            "POST",
            "/api/v1/autobot/config",
            headers={"Authorization": f"Bearer {self.secret_token}", "Content-Type": "application/json"},
            body=big,
        )
        self.assertEqual(st_c413, 413)


if __name__ == "__main__":
    unittest.main(verbosity=2)
