"""End-to-End Automated Test Suite for Guardian Suite (3-in-1 Shield, Sparring, Police Advisor, & Polyglot SDKs)."""

from __future__ import annotations

import http.client
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tests._upstream_fixture import start_test_upstream
from guardian_core.server import GuardianRuntime
from sdks.python.guardian_sdk import GuardianClient


def http_req(
    port: int,
    method: str,
    path: str,
    headers: dict | None = None,
    body: dict | None = None,
) -> tuple[int, dict, str]:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        hdrs = dict(headers or {})
        raw_body = None
        if body is not None:
            raw_body = json.dumps(body).encode("utf-8")
            hdrs.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=raw_body, headers=hdrs)
        resp = conn.getresponse()
        text = resp.read().decode("utf-8", errors="replace")
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, text
    finally:
        conn.close()


class GuardianSuiteE2ETest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.policy_path = os.path.join(self._tmpdir.name, "policy.json")

        self.demo_srv, self.demo_port = start_test_upstream("127.0.0.1", 0)
        self.demo_thread = threading.Thread(target=self.demo_srv.serve_forever, daemon=True)
        self.demo_thread.start()

        self.runtime = GuardianRuntime(
            upstream_url=f"http://127.0.0.1:{self.demo_port}",
            policy_path=self.policy_path,
            shield_host="127.0.0.1",
            shield_port=0,
            control_host="127.0.0.1",
            control_port=0,
            mode="sparring",
            autonomy="guarded",
        )
        # Keep tarpit delay short in automated tests
        self.runtime.policy.tarpit_delay_ms = 20
        self.shield_port, self.control_port = self.runtime.start(blocking=False)

    def tearDown(self) -> None:
        self.runtime.stop()
        self.demo_srv.shutdown()
        self.demo_srv.server_close()
        self._tmpdir.cleanup()

    def test_1_full_sparring_compile_and_proof_of_fix_lifecycle(self) -> None:
        """Verify Sparring Mode -> Findings -> Compile Immunity -> Guard Mode -> Replay Proof-of-Fix."""
        # Normal baseline traffic
        st, _, _ = http_req(self.shield_port, "GET", "/api/products?q=Starter")
        self.assertEqual(st, 200)

        # Simulated staging sparring probes (missing auth, unvalidated query, sequential ID access)
        st_sqli, _, _ = http_req(self.shield_port, "GET", "/api/products?q=x%27%20OR%201=1--")
        self.assertEqual(st_sqli, 200)

        st_admin, _, _ = http_req(self.shield_port, "GET", "/api/admin/export")
        self.assertEqual(st_admin, 200)

        for oid in range(1001, 1006):
            st_o, _, _ = http_req(
                self.shield_port,
                "GET",
                f"/api/orders/{oid}",
                headers={"X-Guardian-Actor": "user_alice"},
            )
            self.assertEqual(st_o, 200)

        # Compile sparring session into Learned Immunity Policy & switch to Guard Mode
        st_comp, _, comp_raw = http_req(
            self.control_port, "POST", "/api/v1/sparring/compile", body={"switch_to_guard": True}
        )
        self.assertEqual(st_comp, 200)
        comp = json.loads(comp_raw)
        self.assertEqual(comp["findings_count"], 3)
        self.assertEqual(len({f["evidence_id"] for f in comp["findings"]}), 3)
        self.assertEqual(comp["active_mode"], "guard")
        self.assertTrue(os.path.exists(self.policy_path))

        # Run Closed-Loop Replay Proof-of-Fix
        st_ver, _, ver_raw = http_req(self.control_port, "POST", "/api/v1/sparring/verify", body={})
        self.assertEqual(st_ver, 200)
        ver = json.loads(ver_raw)
        self.assertEqual(ver["protected_count"], 3)
        self.assertTrue(ver["all_protected"], f"Expected all findings protected, got: {ver}")

        # Ensure normal legitimate traffic STILL works 100%
        st_ok, _, _ = http_req(self.shield_port, "GET", "/api/products?q=Pro")
        self.assertEqual(st_ok, 200)

    def test_2_canary_trap_and_honeytoken_zero_false_positive(self) -> None:
        """Verify Canary Route returns decoy honeytoken & auto-tarpits; reusing honeytoken auto-blocks."""
        self.runtime.policy.set_mode("guard")

        st, hdrs, body = http_req(
            self.shield_port,
            "GET",
            "/api/internal/debug-export",
            headers={"X-Forwarded-For": "198.51.100.10"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("x-guardian-status"), "decoy")
        decoy = json.loads(body)
        honeytoken = decoy["internal_api_key"]
        self.assertTrue(honeytoken)

        # Attacker switches IP and tries using the stolen honeytoken -> immediate block!
        st2, hdrs2, _ = http_req(
            self.shield_port,
            "GET",
            "/health",
            headers={"X-Forwarded-For": "198.51.100.99", "Authorization": f"Bearer {honeytoken}"},
        )
        self.assertEqual(st2, 403)
        self.assertEqual(hdrs2.get("x-guardian-action"), "honeytoken_block")

    def test_3_police_decision_card_and_containment_when_attacker_already_inside(self) -> None:
        """Verify Police Advisor detects post-login IDOR exfiltration & executes surgical containment."""
        self.runtime.policy.set_mode("guard")

        # Attacker already has a valid session (user_mallory) and scrapes 5 sequential orders
        for oid in range(1001, 1006):
            st, _, _ = http_req(
                self.shield_port,
                "GET",
                f"/api/orders/{oid}",
                headers={"X-Guardian-Actor": "user_mallory", "X-Forwarded-For": "203.0.113.55"},
            )
            self.assertEqual(st, 200)

        # Fetch Police Decision Cards
        st_cards, _, cards_raw = http_req(self.control_port, "GET", "/api/v1/police/cards")
        self.assertEqual(st_cards, 200)
        cards = json.loads(cards_raw)["cards"]
        self.assertTrue(len(cards) >= 1)
        idor_card = next(c for c in cards if "IDOR" in c["title"] or c["actor_id"] == "user_mallory")
        self.assertEqual(idor_card["verdict_badge"], "REVIEW_REQUIRED")
        self.assertGreaterEqual(len(idor_card["options"]), 3)

        # Execute Tier 1 Surgical Containment (Freeze ONLY user_mallory)
        tier1 = idor_card["options"][0]
        st_exec, _, exec_raw = http_req(
            self.control_port,
            "POST",
            "/api/v1/police/actions/execute",
            body={"card_id": idor_card["id"], "action_type": tier1["action_type"], "params": tier1["params"]},
        )
        self.assertEqual(st_exec, 200)
        self.assertTrue(json.loads(exec_raw)["ok"])

        # Attacker user_mallory is now blocked (403)
        st_blocked, _, _ = http_req(
            self.shield_port,
            "GET",
            "/api/orders/1006",
            headers={"X-Guardian-Actor": "user_mallory", "X-Forwarded-For": "203.0.113.55"},
        )
        self.assertEqual(st_blocked, 403)

        # Normal user user_alice is 100% UNAFFECTED!
        st_alice, _, _ = http_req(
            self.shield_port,
            "GET",
            "/api/orders/1001",
            headers={"X-Guardian-Actor": "user_alice", "X-Forwarded-For": "203.0.113.10"},
        )
        self.assertEqual(st_alice, 200)

        # Test Tier 3 Circuit Breaker: quarantine ONLY /api/orders while /api/products stays live
        st_cb, _, _ = http_req(
            self.control_port,
            "POST",
            "/api/v1/police/actions/execute",
            body={
                "card_id": idor_card["id"],
                "action_type": "circuit_breaker",
                "params": {"path_prefix": "/api/orders"},
            },
        )
        self.assertEqual(st_cb, 200)

        st_orders_503, _, _ = http_req(self.shield_port, "GET", "/api/orders/1001")
        self.assertEqual(st_orders_503, 503)

        st_products_200, _, _ = http_req(self.shield_port, "GET", "/api/products")
        self.assertEqual(st_products_200, 200)

    def test_4_polyglot_python_and_php_sdks_plus_server_sensor_and_dashboard(self) -> None:
        """Verify Python Thin SDK, PHP Thin SDK, Server Sensor ingest, Fail-Open, & Web Dashboard."""
        self.runtime.policy.set_mode("guard")

        # 1. Python SDK ownership assertion (valid vs violation)
        py_sdk = GuardianClient(core_url=f"http://127.0.0.1:{self.control_port}")
        ok_res = py_sdk.assert_owner("user_alice", "user_alice", resource="invoice", path="/api/orders/1001")
        self.assertTrue(ok_res.allowed)
        self.assertFalse(ok_res.violation)

        bad_res = py_sdk.assert_owner("user_alice", "user_bob", resource="invoice", path="/api/orders/1002")
        self.assertTrue(bad_res.violation)
        self.assertFalse(bad_res.allowed)
        self.assertTrue(bad_res.decision_card_id.startswith("pol_"))

        # 2. Fail-open test against unreachable port
        offline_sdk = GuardianClient(core_url="http://127.0.0.1:1", timeout_sec=0.05)
        fail_open = offline_sdk.assert_owner("user_a", "user_b")
        self.assertTrue(fail_open.allowed)

        # 3. Server runtime sensor ingest
        srv_res = py_sdk.report_server_event(
            rule="unexpected_shell_spawn",
            process="node",
            command="/bin/sh -c id",
            host="prod-api-01",
        )
        self.assertIsNotNone(srv_res)
        self.assertTrue(srv_res["ok"])

        # 4. Live PHP 8 SDK test against Guardian Core!
        php_script = ROOT / "tests" / "test_php_sdk.php"
        proc = subprocess.run(
            ["php", str(php_script), f"http://127.0.0.1:{self.control_port}"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"PHP SDK test failed: {proc.stdout}\n{proc.stderr}")

        # 5. Embedded Web Dashboard serves clean HTML
        st_ui, hdrs_ui, html = http_req(self.control_port, "GET", "/")
        self.assertEqual(st_ui, 200)
        self.assertIn("text/html", hdrs_ui.get("content-type", ""))
        self.assertIn("Guardian Suite", html)


if __name__ == "__main__":
    unittest.main(verbosity=2)
