"""Bounded radar, authenticated telemetry, live stream, and read-only AI integration."""
import http.client
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from guardian_core.cli import main
from guardian_core.radar import Radar
from guardian_core.server import GuardianRuntime
from tests.test_autobot import http_req


def login(a, b, user="sample-account"):
    return {"src": a, "dst": b, "kind": "login_success", "sensor": "auth-log", "account": user}


class RadarTests(unittest.TestCase):
    def test_ring_reconnect_and_redaction(self):
        radar = Radar(capacity=2)
        for i in range(3):
            radar.request("192.0.2.1", f"/catalog/{i}?key=hidden", "GET", 403, {})
        batch = radar.snapshot(0, radar.session)
        self.assertTrue(batch["reset"])
        self.assertEqual(len(batch["events"]), 2)
        self.assertNotIn("hidden", json.dumps(batch))
        self.assertEqual(batch["events"][0]["category"], "warning")
        self.assertEqual(len(radar.snapshot(2, radar.session)["events"]), 1)
        with self.assertRaises(ValueError):
            radar.context(1, radar.session)
        with self.assertRaises(ValueError):
            radar.context(3, "stale")

    def test_geo_longest_prefix_and_missing(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "geo.csv"
            path.write_text("cidr,lat,lon,label\n10.0.0.0/8,1,2,A\n10.0.0.2/32,3,4,B\nfd00::/8,5,6,C\n")
            radar = Radar(geo_csv=path)
            self.assertEqual(radar.geo.get("10.0.0.2"), [3, 4, "B"])
            self.assertEqual(radar.geo.get("10.0.0.1"), [1, 2, "A"])
            self.assertEqual(radar.geo.get("fd00::2"), [5, 6, "C"])
            self.assertIsNone(radar.geo.get("192.0.2.55"))

    def test_network_requires_same_account_and_internal_addresses(self):
        radar = Radar()
        radar.network(login("10.0.0.1", "10.0.0.2"))
        for item in [login("10.0.0.2", "10.0.0.3", "other"),
                     login("10.0.0.2", "10.0.0.1"), login("10.0.0.2", "192.0.2.1")]:
            self.assertIsNone(radar.network(item)[1])
        self.assertNotIn("sample-account", json.dumps(radar.snapshot()))
        with self.assertRaises(ValueError):
            radar.network(dict(login("10.0.0.2", "10.0.0.3"), password="not-accepted"))

    def test_window_expiry(self):
        radar = Radar()
        with patch("guardian_core.radar.time.monotonic", side_effect=[0, 301]):
            radar.network(login("10.0.0.1", "10.0.0.2"))
            self.assertIsNone(radar.network(login("10.0.0.2", "10.0.0.3"))[1])

    def test_llm_receives_only_counts(self):
        prompts = []
        def mock_model(system, prompt):
            prompts.append(prompt)
            return '{"verdict":"benign","reasoning_id":"Cek log."}'
        rt = GuardianRuntime("http://localhost", llm_fn=mock_model)
        row = rt.radar.request("192.0.2.1", "/private", "GET", 200, {})
        report = rt.autobot.assess_radar(rt.radar.context(row["seq"], rt.radar.session))
        self.assertEqual(report["suggestion"], "Cek log.")
        self.assertNotIn("/private", prompts[0])
        self.assertNotIn("192.0.2.1", prompts[0])
        self.assertEqual(rt.policy.virtual_patches, [])

    def test_engine_failure_is_visible(self):
        rt = GuardianRuntime("http://localhost", llm_fn=lambda *_: "invalid")
        self.assertFalse(rt.autobot.test_engine()["ok"])
        row = rt.radar.request("192.0.2.1", "/catalog", "GET", 200, {})
        report = rt.autobot.assess_radar(rt.radar.context(row["seq"], rt.radar.session))
        self.assertTrue(report["fallback"])
        self.assertEqual(report["engine"], "local_rules")


class LiveRadarTests(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {"GUARDIAN_SENSOR_TOKEN": "network-fixture"}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        self.rt = GuardianRuntime("http://localhost", shield_port=0, control_port=0, control_token="ctrl-fixture")
        self.shield, self.control = self.rt.start()
        self.addCleanup(self.rt.stop)
        self.auth = {"Authorization": "Bearer ctrl-fixture"}
        self.sensor = {"Authorization": "Bearer network-fixture"}

    def test_stream_and_ai(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.control, timeout=3)
        self.addCleanup(conn.close)
        conn.request("GET", "/api/v1/radar/stream", headers=self.auth)
        stream = conn.getresponse()
        self.addCleanup(stream.close)
        self.assertEqual(stream.status, 200)
        def read():
            self.assertTrue(stream.readline().startswith(b"id: "))
            batch = json.loads(stream.readline().removeprefix(b"data: "))
            self.assertEqual(stream.readline(), b"\n")
            return batch
        self.assertTrue(read()["reset"])
        http_req(self.shield, "GET", "/.env?secret=private")
        batch = read()
        self.assertNotIn("secret=", json.dumps(batch))
        self.assertIn("signal", {e["source"] for e in batch["events"]})
        body = {"seq": batch["cursor"], "session": batch["session"]}
        status, _, raw = http_req(self.control, "POST", "/api/v1/radar/analyze", self.auth, body)
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(raw)["engine"], "local_rules")
        self.assertEqual(http_req(self.control, "GET", "/api/v1/radar/land", self.auth)[0], 200)

    def test_sensor_permissions_and_correlation(self):
        for path in ("/api/v1/radar", "/api/v1/radar/stream", "/api/v1/status"):
            self.assertEqual(http_req(self.control, "GET", path, self.sensor)[0], 401)
        data = [login("10.0.0.1", "10.0.0.2"), login("10.0.0.2", "10.0.0.3")]
        for i, record in enumerate(data + data[1:]):
            status, _, body = http_req(self.control, "POST", "/api/v1/ingest/network", self.sensor, record)
            self.assertEqual(status, 200)
            self.assertEqual(bool(json.loads(body)["card_id"]), i == 1)
        card = self.rt.police.list_cards()[0]
        self.assertEqual(card["verdict_badge"], "REVIEW_REQUIRED")
        self.assertFalse(card["options"])
        self.assertFalse(self.rt.policy.blocked_ips)

    def test_cli_and_readonly_probe(self):
        url = f"http://127.0.0.1:{self.control}"
        with patch("sys.stdin", io.StringIO(json.dumps(login("10.0.0.1", "10.0.0.2")))), redirect_stdout(io.StringIO()):
            self.assertEqual(main(["sensor", "--control", url]), 0)
            self.assertEqual(main(["autobot", "--test", "--control", url, "--control-token", "ctrl-fixture"]), 0)
        self.assertEqual(self.rt.radar.totals["network"], 1)
        self.assertFalse(self.rt.policy.virtual_patches)
        self.assertFalse(self.rt.autobot.insights)

    def test_cross_site_and_auth(self):
        path = "/api/v1/autobot/test"
        self.assertEqual(http_req(self.control, "POST", path, body={})[0], 401)
        headers = {**self.auth, "Sec-Fetch-Site": "cross-site"}
        self.assertEqual(http_req(self.control, "POST", path, headers, {})[0], 403)
        token = "user_secret_credential"
        self.assertNotIn(token, self.rt.shield.extract_actor({"Authorization": f"Bearer {token}"}, "127.0.0.1"))
