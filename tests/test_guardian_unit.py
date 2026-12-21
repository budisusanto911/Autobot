"""In-process unit tests for Guardian Suite (zero sockets required)."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from guardian_core.dashboard import DASHBOARD_HTML
from guardian_core.police import PoliceAdvisor
from guardian_core.policy import PolicyStore
from guardian_core.shield import ShieldEngine
from guardian_core.sparring import SparringEngine


class FakeUpstreamShield(ShieldEngine):
    """Subclass overriding _forward_upstream to simulate an upstream app purely in memory."""

    def _forward_upstream(self, method, raw_path, headers, body):
        if raw_path.startswith("/api/products"):
            if "1=1" in raw_path or "1%3D1" in raw_path:
                return 200, {"Content-Type": "application/json"}, json.dumps(
                    {"count": 4, "records": [{"role": "admin", "name": "secret_row"}] * 4}
                ).encode("utf-8")
            return 200, {"Content-Type": "application/json"}, json.dumps(
                {"count": 1, "records": [{"name": "Starter"}]}
            ).encode("utf-8")
        if raw_path.startswith("/api/admin/export"):
            return 200, {"Content-Type": "application/json"}, json.dumps(
                {"exported_records": 50, "orders": [1, 2, 3]}
            ).encode("utf-8")
        if raw_path.startswith("/api/orders/"):
            return 200, {"Content-Type": "application/json"}, json.dumps(
                {"id": raw_path.split("/")[-1], "owner_id": "user_other"}
            ).encode("utf-8")
        return 404, {"Content-Type": "application/json"}, b'{"error":"not found"}'


class GuardianUnitTest(unittest.TestCase):
    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory()
        self.policy_path = os.path.join(self._tmpdir.name, "policy.json")
        self.policy = PolicyStore(policy_path=self.policy_path)
        self.policy.tarpit_delay_ms = 1
        self.sparring = SparringEngine(self.policy)
        self.police = PoliceAdvisor(self.policy)
        self.shield = FakeUpstreamShield(
            upstream_url="http://mock-upstream",
            policy_store=self.policy,
            on_event=self.police.ingest_event,
            on_sparring_capture=self.sparring.record_capture,
        )

    def tearDown(self) -> None:
        self._tmpdir.cleanup()

    def test_sparring_compiles_learned_immunity(self) -> None:
        self.policy.set_mode("sparring")

        # Baseline + synthetic staging sparring requests
        self.shield.handle_request("GET", "/api/products?q=Starter", {}, b"", "10.0.0.1")
        self.shield.handle_request("GET", "/api/products?q=x%27%20OR%201=1--", {}, b"", "10.0.0.1")
        self.shield.handle_request("GET", "/api/admin/export", {}, b"", "10.0.0.1")
        for oid in range(1001, 1006):
            self.shield.handle_request("GET", f"/api/orders/{oid}", {"X-Guardian-Actor": "user_alice"}, b"", "10.0.0.1")

        summary = self.sparring.compile_immunity_policy(switch_to_guard=True)
        self.assertGreaterEqual(summary["findings_count"], 3)
        self.assertEqual(self.policy.mode, "guard")
        self.assertTrue(os.path.exists(self.policy_path))

        # Re-send the same payloads under Guard Mode -> now blocked!
        st_sqli, hdrs_sqli, _ = self.shield.handle_request("GET", "/api/products?q=x%27%20OR%201=1--", {}, b"", "10.0.0.9")
        self.assertEqual(st_sqli, 403)
        self.assertEqual(hdrs_sqli.get("X-Guardian-Action"), "virtual_patch_blocked")

        st_admin, _, _ = self.shield.handle_request("GET", "/api/admin/export", {}, b"", "10.0.0.9")
        self.assertEqual(st_admin, 403)

        # Normal traffic still passes
        st_ok, _, _ = self.shield.handle_request("GET", "/api/products?q=Starter", {}, b"", "10.0.0.2")
        self.assertEqual(st_ok, 200)

    def test_police_containment_when_attacker_inside(self) -> None:
        self.policy.set_mode("guard")
        for oid in range(1001, 1006):
            st, _, _ = self.shield.handle_request(
                "GET", f"/api/orders/{oid}", {"X-Guardian-Actor": "user_mallory"}, b"", "203.0.113.5"
            )
            self.assertEqual(st, 200)

        cards = self.police.list_cards()
        self.assertTrue(len(cards) >= 1)
        card = cards[0]
        self.assertEqual(card["verdict_badge"], "CONFIRMED_INTRUSION")

        # Execute Tier 1 freeze_actor -> blocks ONLY user_mallory
        res = self.police.execute_action(card["id"], "freeze_actor", {"actor_id": "user_mallory"})
        self.assertTrue(res["ok"])

        st_m, _, _ = self.shield.handle_request("GET", "/api/orders/1006", {"X-Guardian-Actor": "user_mallory"}, b"", "203.0.113.5")
        self.assertEqual(st_m, 403)
        st_a, _, _ = self.shield.handle_request("GET", "/api/orders/1001", {"X-Guardian-Actor": "user_alice"}, b"", "203.0.113.9")
        self.assertEqual(st_a, 200)

        # Execute Tier 3 circuit_breaker -> isolates ONLY /api/orders
        self.police.execute_action(card["id"], "circuit_breaker", {"path_prefix": "/api/orders"})
        st_cb, _, _ = self.shield.handle_request("GET", "/api/orders/1001", {"X-Guardian-Actor": "user_alice"}, b"", "203.0.113.9")
        self.assertEqual(st_cb, 503)
        st_prod, _, _ = self.shield.handle_request("GET", "/api/products?q=Starter", {}, b"", "203.0.113.9")
        self.assertEqual(st_prod, 200)

    def test_canary_honeytoken_and_sdk_ingest(self) -> None:
        self.policy.set_mode("guard")
        st, hdrs, body = self.shield.handle_request("GET", "/api/internal/debug-export", {}, b"", "198.51.100.7")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("X-Guardian-Status"), "decoy")
        token = json.loads(body.decode("utf-8"))["internal_api_key"]

        st2, hdrs2, _ = self.shield.handle_request("GET", "/api/products", {"Authorization": f"Bearer {token}"}, b"", "198.51.100.88")
        self.assertEqual(st2, 403)
        self.assertEqual(hdrs2.get("X-Guardian-Action"), "honeytoken_block")

        sdk_res = self.police.ingest_sdk_assertion(
            {"actor_id": "u1", "owner_id": "u2", "resource": "invoice", "path": "/api/orders/1002"}
        )
        self.assertTrue(sdk_res["violation"])
        self.assertFalse(sdk_res["allowed"])
        self.assertIn("Guardian Suite", DASHBOARD_HTML)


if __name__ == "__main__":
    unittest.main(verbosity=2)
