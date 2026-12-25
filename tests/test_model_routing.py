"""Deterministic model routing checks. No external API calls."""
import json
import os
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from guardian_core.autobot import AutobotBrain
from guardian_core.cli import main
from guardian_core.models import SecurityEvent
from guardian_core.policy import PolicyStore
from guardian_core.server import GuardianRuntime
from tests.test_autobot import http_req


def signal(score=60):
    return SecurityEvent("sample", 0, "shield", "anomaly", "high", score, "", "",
                         "127.0.0.1", "fixture", "GET", "/fixture-marker", "Synthetic fixture",
                         details={"anomaly_score": score})


def prediction():
    return json.dumps({"verdict": "malicious", "confidence": 90, "attack_family": "fixture",
                       "recommended_action": "virtual_patch", "candidate_regex": "fixture-marker"})


class RoutingTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.options = dict(llm_provider="openai_compatible", llm_url="http://localhost/test",
                            llm_model="fast", llm_models=["deep", "backup", "review"], llm_api_key="private-fixture")
        self.brain = AutobotBrain(PolicyStore(), **self.options)

    def test_retry_and_metrics(self):
        self.brain.configure_models({"reasoning": "deep", "fallback": "backup", "reviewer": "review"})
        with patch.object(self.brain, "_invoke_llm_backend",
                          side_effect=[TimeoutError(), prediction(), '{"approve":true}']) as call:
            result = self.brain.analyze_job_sync({"event": signal(85)})
        self.assertEqual([c.args[2] for c in call.call_args_list], ["deep", "backup", "review"])
        self.assertEqual(result.engine, "llm:openai_compatible/backup")
        self.assertEqual(result.deployment_status, "active")
        status = self.brain.status_snapshot()
        self.assertEqual(status["routing"]["metrics"]["deep"]["errors"], 1)
        self.assertEqual(status["latency_ms"]["samples"], 1)
        self.assertNotIn("private-fixture", json.dumps(status))

    def test_reviewer_rejection_or_unavailable(self):
        self.brain.configure_models({"reviewer": "review"})
        for review in ('{"approve":false}', '{"approve":"yes"}', TimeoutError()):
            with patch.object(self.brain, "_invoke_llm_backend", side_effect=[prediction(), review]):
                result = self.brain.analyze_job_sync({"event": signal()})
            self.assertEqual(result.deployment_status, "rejected")
            with self.assertRaises(ValueError):
                self.brain.promote_insight(result.id)
        self.assertFalse(self.brain.policy.virtual_patches)

    def test_offline_and_local_fallback(self):
        self.brain.configure_models({"fallback": "backup"})
        with patch.object(self.brain, "_invoke_llm_backend", return_value="bad json") as calls:
            with patch.object(self.brain, "_statistical_synthesize", return_value=json.loads(prediction())) as local:
                self.assertEqual(self.brain.analyze_job_sync({"event": signal()}).engine, "statistical_learner")
                self.brain.configure_models({"offline": True})
                self.brain.analyze_job_sync({"event": signal()})
                self.assertEqual(calls.call_count, 2)
                self.assertEqual(local.call_count, 2)
        self.assertEqual(self.brain.stats["llm_fallbacks"], 1)

    def test_persistent_feedback(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "policy.json")
            brain = AutobotBrain(PolicyStore(path), **self.options)
            with patch.object(brain, "_invoke_llm_backend", return_value=prediction()):
                result = brain.analyze_job_sync({"event": signal()})
            self.assertTrue(brain.feedback(result.id, "false_positive")["moved_to_shadow"])
            self.assertTrue(brain.policy.virtual_patches[0].shadow)
            with self.assertRaises(ValueError):
                brain.promote_insight(result.id)
            reloaded = AutobotBrain(PolicyStore(path), **self.options)
            reloaded.configure_models({"reasoning": "deep"})
            with patch.object(reloaded, "_invoke_llm_backend", return_value=prediction()) as call:
                repeat = reloaded.analyze_job_sync({"event": signal()})
            self.assertEqual(call.call_args.args[2], "deep")
            self.assertEqual(repeat.deployment_status, "rejected")
            self.assertTrue(reloaded.policy.virtual_patches[0].shadow)

    def test_control_auth_and_switch(self):
        rt = GuardianRuntime("http://localhost", shield_port=0, control_port=0, control_token="fixture", **self.options)
        _, port = rt.start()
        self.addCleanup(rt.stop)
        path = "/api/v1/autobot/models"
        auth = {"Authorization": "Bearer fixture"}
        self.assertEqual(http_req(port, "POST", path, body={"primary": "deep"})[0], 401)
        for invalid in ({"primary": "unregistered"}, {"reviewer": "fast"}, {"url": "other"}, {"threshold": True}):
            self.assertEqual(http_req(port, "POST", path, auth, invalid)[0], 400)
        self.assertEqual(rt.autobot.router.routes.primary, "fast")
        self.assertEqual(http_req(port, "POST", path, auth, {"primary": "deep"})[0], 200)
        self.assertEqual(rt.autobot.engine_label(), "llm:openai_compatible/deep")

    def test_two_workers_and_inflight_switch(self):
        brain = AutobotBrain(PolicyStore(), workers=2, **self.options)
        barrier = threading.Barrier(3)
        release = threading.Event()

        def wait_model(*args):
            barrier.wait(4)
            release.wait(4)
            return prediction()

        with patch.object(brain, "_invoke_llm_backend", side_effect=wait_model):
            brain.start()
            self.addCleanup(brain.stop)
            for _ in range(2):
                brain.submit_anomaly(signal(), None, [], [])
            barrier.wait(4)
            brain.configure_models({"primary": "deep"})
            release.set()
            self.assertTrue(brain.flush())
            self.assertEqual(len(brain.insights), 2)
            self.assertFalse(brain.policy.virtual_patches)

    @patch("builtins.print")
    @patch("guardian_core.cli.GuardianRuntime")
    def test_cli_wires_model_settings(self, runtime, output):
        runtime.return_value.start.return_value = (8080, 9090)
        main(["serve", "--llm-models", "deep,review", "--ai-workers", "3", "--llm-timeout", "2"])
        self.assertEqual(runtime.call_args.kwargs["llm_models"], ["deep", "review"])
        self.assertEqual(runtime.call_args.kwargs["ai_workers"], 3)
        self.assertEqual(runtime.call_args.kwargs["llm_timeout"], 2)

    def test_gemini_model_and_key_isolation(self):
        with patch.dict(os.environ, {"GUARDIAN_GEMINI_API_KEY": "gemini-fixture"}):
            other = AutobotBrain(PolicyStore(), llm_url="http://localhost/test")
            self.assertFalse(other.llm_api_key)
            brain = AutobotBrain(PolicyStore(), llm_provider="gemini", llm_models=["alternative"])
            brain.configure_models({"primary": "alternative"})
            with patch("guardian_core.autobot.urllib.request.urlopen") as urlopen:
                response = urlopen.return_value.__enter__.return_value
                response.read.return_value = json.dumps(
                    {"candidates": [{"content": {"parts": [{"text": prediction()}]}}]}
                ).encode()
                result = brain.analyze_job_sync({"event": signal()})
                self.assertIn("/models/alternative:", urlopen.call_args.args[0].full_url)
                self.assertEqual(result.engine, "llm:gemini/alternative")

    def test_failed_model_cooldown(self):
        self.brain.configure_models({"fallback": "backup"})
        def invoke(system, prompt, model):
            if model == "fast":
                raise TimeoutError()
            return prediction()

        with patch.object(self.brain, "_invoke_llm_backend", side_effect=invoke) as call:
            for _ in range(3):
                self.brain.analyze_job_sync({"event": signal()})
            self.assertEqual([c.args[2] for c in call.call_args_list], ["fast", "backup", "fast", "backup", "backup"])
            info = self.brain.router.snapshot()["metrics"]["fast"]
            self.assertEqual(info["skipped"], 1)
            self.assertGreater(info["retry_in_sec"], 0)
            with patch("guardian_core.routing.time.monotonic", return_value=self.brain.router.retry_at["fast"] + 1):
                self.assertTrue(self.brain.router.ready("fast"))

    def test_provider_payload(self):
        self.brain.configure_models({"primary": "deep"})
        with patch("guardian_core.autobot.urllib.request.urlopen") as urlopen:
            response = urlopen.return_value.__enter__.return_value
            response.read.return_value = json.dumps({"choices": [{"message": {"content": prediction()}}]}).encode()
            self.brain.analyze_job_sync({"event": signal()})
            self.assertEqual(json.loads(urlopen.call_args.args[0].data)["model"], "deep")
