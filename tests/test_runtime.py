"""Regression checks for HTTP body handling, startup recovery and CLI diagnostics."""

import io
import socket
import unittest
from contextlib import redirect_stdout
from http.client import HTTPMessage
from unittest.mock import patch

from guardian_core.cli import main
from guardian_core.server import GuardianRuntime, _read_bounded_body


class BodyTests(unittest.TestCase):
    def test_fixed_length(self):
        for length in ("", "3", "-1", "1_0"):
            with self.subTest(length=length):
                self.assertEqual(
                    _read_bounded_body(io.BytesIO(b"ok"), {"Content-Length": length}, 10),
                    (None, "invalid_content_length"),
                )
        self.assertEqual(_read_bounded_body(io.BytesIO(b"ok"), {"Content-Length": "2"}, 2), (b"ok", None))

    def test_ambiguous_headers(self):
        for extra in ("Content-Length", "Transfer-Encoding"):
            headers = HTTPMessage()
            headers["Content-Length"] = "0"
            headers[extra] = "0" if extra == "Content-Length" else "chunked"
            self.assertEqual(_read_bounded_body(io.BytesIO(), headers, 10), (None, "invalid_content_length"))

    def test_chunked(self):
        headers = {"Transfer-Encoding": "chunked"}
        valid = b"1;ext=yes\r\no\r\n1\r\nk\r\n0\r\nExample: trailer\r\n\r\n"
        self.assertEqual(_read_bounded_body(io.BytesIO(valid), headers, 2), (b"ok", None))
        self.assertEqual(_read_bounded_body(io.BytesIO(valid), headers, 1), (None, "payload_too_large"))
        for partial in (b"", b"2\r\no", b"2\r\nok\r\n", b"1\r\noXX0\r\n\r\n", b"0\r\n"):
            with self.subTest(partial=partial):
                self.assertEqual(_read_bounded_body(io.BytesIO(partial), headers, 2), (None, "invalid_content_length"))


class RuntimeTests(unittest.TestCase):
    def test_control_bind_failure_and_retry(self):
        with socket.create_server(("127.0.0.1", 0)) as occupied:
            runtime = GuardianRuntime("http://127.0.0.1", shield_port=0, control_port=occupied.getsockname()[1])
            with self.assertRaises(OSError):
                runtime.start()
            self.assertIsNone(runtime._shield_server)
            self.assertIsNone(runtime.autobot._worker)
        runtime.control_port = 0
        runtime.start()
        self.addCleanup(runtime.stop)
        with self.assertRaisesRegex(RuntimeError, "already running"):
            runtime.start()
        self.assertTrue(runtime.autobot._worker.is_alive())

    @patch("guardian_core.cli._get_json", return_value={"upstream": "http://localhost", "shield_stats": {}, "hardening": {}, "autobot": {}})
    @patch("guardian_core.cli.http.client.HTTPConnection")
    def test_doctor_status_and_query(self, connection, get_json):
        conn = connection.return_value
        for status, expected in ((200, 0), (302, 0), (404, 1), (503, 1)):
            conn.getresponse.return_value.__enter__.return_value.status = status
            with self.subTest(status=status), redirect_stdout(io.StringIO()) as output:
                self.assertEqual(main(["doctor", "--upstream", "http://localhost/health?ready=1"]), expected)
                self.assertIn(f"HTTP {status}", output.getvalue())
                conn.request.assert_called_with("GET", "/health?ready=1")
                conn.close.assert_called()

    @patch("guardian_core.cli._get_json", return_value={"upstream": "http://localhost", "shield_stats": {}, "hardening": {}, "autobot": {}})
    def test_doctor_invalid_url(self, get_json):
        with redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["doctor", "--upstream", "http://localhost:invalid"]), 1)
            self.assertIn("Upstream probe failed", output.getvalue())
