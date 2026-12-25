"""Check what Guardian can actually infer from incomplete or ambiguous signals."""
import io
import unittest
from contextlib import redirect_stdout
from unittest.mock import patch

from guardian_core.cli import main
from guardian_core.models import EvidenceCapture
from guardian_core.server import GuardianRuntime
from sdks.python.guardian_sdk import GuardianClient


class ReportingTests(unittest.TestCase):
    def setUp(self):
        self.runtime = GuardianRuntime("http://localhost", policy_path=None)
        self.engine = self.runtime.sparring

    def compile_sample(self):
        self.engine.record_capture(EvidenceCapture(
            id="sample", timestamp=0, client_ip="127.0.0.1", actor_id="alice",
            method="GET", path="/api/admin/export", query="", request_headers={},
            request_body="", status_code=200, response_headers={},
            response_body_preview="example response for testing", latency_ms=1, verdict="sparring_recorded",
        ))
        report = self.engine.compile_immunity_policy()
        self.assertEqual(report["findings_count"], 1)
        self.assertFalse(report["findings"][0]["confirmed"])
        return report["rules"][0]["id"]

    @patch("guardian_core.sparring.http.client.HTTPConnection")
    def test_replay_needs_matching_rule(self, connection):
        rule = self.compile_sample()
        response = connection.return_value.getresponse.return_value
        for status, action, observed, expected in [
            (401, "", "", False), (403, "", "", False), (429, "", "", False),
            (503, "", "", False), (200, "virtual_patch_tarpit", rule, False),
            (403, "virtual_patch_blocked", "other", False),
            (403, "virtual_patch_blocked", rule, True),
        ]:
            with self.subTest(status=status, observed=observed):
                response.status = status
                response.getheader.side_effect = {"X-Guardian-Action": action, "X-Guardian-Rule-Id": observed}.get
                report = self.engine.replay_verify("http://localhost")
                self.assertEqual(report["all_protected"], expected)
                self.assertEqual(report["unverified_count"], int(not expected))

    @patch("guardian_core.sparring.http.client.HTTPConnection")
    def test_replay_error_and_recompile(self, connection):
        self.compile_sample()
        connection.return_value.request.side_effect = TimeoutError()
        report = self.engine.replay_verify("http://localhost")
        self.assertFalse(report["all_protected"])
        self.assertEqual(report["results"][0]["outcome"], "replay_error")
        summary = self.engine.compile_immunity_policy()
        self.assertEqual((summary["rules_added"], summary["rules_reused"]), (0, 1))
        self.assertEqual(self.engine.last_verify_report, {})

    def test_sdk_fail_open_is_not_a_check(self):
        client = GuardianClient()
        for data in (None, [], {}, {"allowed": "false", "violation": False}):
            with patch.object(client, "_post", return_value=data):
                result = client.assert_owner("alice", "bob")
                self.assertTrue(result.allowed)
                self.assertFalse(result.checked)

    def test_owner_mismatch_is_not_proof_of_intrusion(self):
        police = self.runtime.police
        with self.assertRaises(ValueError):
            police.ingest_sdk_assertion({"actor_id": "alice"})
        result = police.ingest_sdk_assertion({"actor_id": "alice", "owner_id": "bob"})
        self.assertTrue(result["violation"])
        self.assertEqual(police.list_cards()[0]["verdict_badge"], "OWNER_MISMATCH")

    def test_worker_and_flush_timeout(self):
        brain = self.runtime.autobot
        self.assertFalse(brain.status_snapshot()["worker_running"])
        brain._queue.put({})
        try:
            self.assertFalse(brain.flush(timeout=0.01))
        finally:
            brain._queue.get_nowait()
            brain._queue.task_done()
        self.assertTrue(brain.flush())

    @patch("guardian_core.cli._get_json", return_value={})
    def test_doctor_invalid_control_response(self, get_json):
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["doctor"]), 1)
            self.assertIn("Invalid Guardian status", output.getvalue())
