"""PoC & Automated Tests for Browser-Native DOM Enforcement, RFC 6455 WebSocket Guard, & Cross-IP Defense.

Validates:
1. Browser-Native DOM Defense (MDN / W3C specs):
   - Trusted Types CSP, Reporting-Endpoints, COOP/CORP/nosniff header injection on HTML documents.
   - Real browser CSP/Trusted-Types violation report ingestion (legacy `application/csp-report` & Reporting API v1 `application/reports+json`).
   - W3C Fetch Metadata (`Sec-Fetch-Site: cross-site`) blocking CSRF/XS-Leaks while allowing safe top-level navigations.
2. RFC 6455 WebSocket Guard (Live TCP sockets):
   - Cross-Site WebSocket Hijacking (CSWSH) blocked on untrusted Origin before 101 upgrade.
   - Real bidirectional RFC 6455 WebSocket tunnel: safe frames pass & echo; malicious SQLi/SSTI frames closed with RFC 6455 status 1008 before reaching upstream.
3. Cross-IP / Distributed Attack Defense:
   - Rotating IP (1 request = 1 brand-new IP) distributed IDOR enumeration detected across distinct IPs.
   - Automatic cross-IP fingerprint block + Web Crypto SHA-256 Proof-of-Work challenge on the targeted route.
   - Legitimate client solving SHA-256 PoW passes cleanly even from a brand-new IP.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import struct
import threading
import time
import unittest
from typing import Any, Dict, List, Optional, Tuple

from guardian_core.policy import PolicyStore
from guardian_core.server import GuardianRuntime
from guardian_core.shield import ShieldEngine
from guardian_core.websocket_guard import OP_CLOSE, OP_TEXT, read_ws_frame


WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def _build_client_ws_frame(text: str, opcode: int = OP_TEXT) -> bytes:
    """Build a properly masked RFC 6455 client-to-server WebSocket frame."""
    payload = text.encode("utf-8")
    mask_key = os.urandom(4)
    header = bytearray([0x80 | opcode])
    length = len(payload)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    header.extend(mask_key)
    masked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
    return bytes(header) + masked


def _build_server_ws_frame(text: str, opcode: int = OP_TEXT) -> bytes:
    payload = text.encode("utf-8")
    header = bytearray([0x80 | opcode])
    length = len(payload)
    if length < 126:
        header.append(length)
    else:
        header.append(126)
        header.extend(struct.pack("!H", length))
    return bytes(header) + payload


class _MockWebSocketUpstream:
    """Minimal real RFC 6455 WebSocket + HTML/JSON upstream server using stdlib sockets."""

    def __init__(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(16)
        self._stop = threading.Event()
        self.received_ws_messages: List[str] = []
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        self._sock.settimeout(0.2)
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle_conn, args=(conn,), daemon=True).start()

    def _handle_conn(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(5.0)
            raw = b""
            while b"\r\n\r\n" not in raw:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                raw += chunk
            head = raw.split(b"\r\n\r\n", 1)[0].decode("latin-1", errors="replace")
            lines = head.split("\r\n")
            req_line = lines[0]
            parts = req_line.split(" ")
            path = parts[1] if len(parts) > 1 else "/"
            hdrs: Dict[str, str] = {}
            for ln in lines[1:]:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    hdrs[k.strip().lower()] = v.strip()

            if hdrs.get("upgrade", "").lower() == "websocket":
                key = hdrs.get("sec-websocket-key", "")
                accept = base64.b64encode(hashlib.sha1((key + WS_GUID).encode("utf-8")).digest()).decode("ascii")
                handshake = (
                    "HTTP/1.1 101 Switching Protocols\r\n"
                    "Upgrade: websocket\r\n"
                    "Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
                ).encode("utf-8")
                conn.sendall(handshake)
                while not self._stop.is_set():
                    frame, err = read_ws_frame(conn, max_frame_bytes=65536)
                    if err is not None or frame is None:
                        break
                    if frame["opcode"] == OP_CLOSE:
                        break
                    if frame["opcode"] == OP_TEXT:
                        msg = frame["payload"].decode("utf-8", errors="replace")
                        self.received_ws_messages.append(msg)
                        conn.sendall(_build_server_ws_frame(f"echo:{msg}"))
                return

            if path.startswith("/page"):
                body = b"<!doctype html><html><body><div id='app'>Hello DOM</div></body></html>"
                resp = (
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: text/html; charset=utf-8\r\n"
                    f"Content-Length: {len(body)}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("utf-8") + body
                conn.sendall(resp)
                return

            body = json.dumps({"ok": True, "path": path}).encode("utf-8")
            resp = (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("utf-8") + body
            conn.sendall(resp)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def stop(self) -> None:
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass


class BrowserDomAndCrossIPUnitTest(unittest.TestCase):
    """In-process unit tests (no TCP sockets needed) for Browser DOM, Fetch Metadata, and Cross-IP defense."""

    def _make_shield(self, upstream_fn: Any) -> Tuple[ShieldEngine, PolicyStore, List[Any]]:
        policy = PolicyStore()
        policy.mode = "guard"
        policy.autonomy = "guarded"
        events: List[Any] = []
        shield = ShieldEngine(
            upstream_url="http://127.0.0.1:9",
            policy_store=policy,
            on_event=lambda ev, cap: events.append(ev),
        )
        shield._forward_upstream = upstream_fn  # type: ignore[method-assign]
        return shield, policy, events

    def test_1_browser_dom_headers_and_csp_trusted_types_reports(self) -> None:
        """HTML documents receive Trusted Types CSP + Reporting API + COOP/CORP, and browser reports are ingested."""
        shield, _, events = self._make_shield(
            lambda m, p, h, b: (200, {"Content-Type": "text/html; charset=utf-8"}, b"<html><body>OK</body></html>")
        )

        # 1. HTML document gets native browser DOM enforcement headers
        status, hdrs, _ = shield.handle_request("GET", "/app", {"User-Agent": "Mozilla/5.0"}, b"", "203.0.113.10")
        self.assertEqual(status, 200)
        csp = hdrs.get("Content-Security-Policy", "")
        self.assertIn("require-trusted-types-for 'script'", csp)
        self.assertIn("object-src 'none'", csp)
        self.assertIn("report-to guardian-csp", csp)
        self.assertEqual(hdrs.get("Cross-Origin-Opener-Policy"), "same-origin")
        self.assertEqual(hdrs.get("Cross-Origin-Resource-Policy"), "same-origin")
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertIn("/__guardian/csp-report", hdrs.get("Reporting-Endpoints", ""))

        # 2. Browser reports a Trusted Types DOM sink violation (W3C Reporting API v1)
        report_v1 = json.dumps(
            [
                {
                    "type": "csp-violation",
                    "url": "https://app.example/dashboard#xss",
                    "body": {
                        "effectiveDirective": "require-trusted-types-for",
                        "blockedURL": "trusted-types-sink",
                        "documentURL": "https://app.example/dashboard",
                        "sample": "Element innerHTML|<img src=x onerror=alert(1)>",
                    },
                }
            ]
        ).encode("utf-8")
        st_rep, rep_hdrs, _ = shield.handle_request(
            "POST",
            "/__guardian/csp-report",
            {"Content-Type": "application/reports+json"},
            report_v1,
            "203.0.113.10",
        )
        self.assertEqual(st_rep, 204)
        self.assertEqual(rep_hdrs.get("X-Guardian-Action"), "csp_report_received")
        self.assertEqual(shield.stats["dom_csp_reports"], 1)
        dom_events = [e for e in events if e.event_type == "browser_dom_violation"]
        self.assertEqual(len(dom_events), 1)
        self.assertTrue(dom_events[0].details.get("trusted_types_sink"))

    def test_2_w3c_fetch_metadata_blocks_csrf_allows_navigation(self) -> None:
        """W3C Fetch Metadata blocks cross-site POST/XHR while allowing safe top-level GET navigation."""
        shield, _, events = self._make_shield(
            lambda m, p, h, b: (200, {"Content-Type": "application/json"}, b'{"ok":true}')
        )

        # Cross-site state-changing request -> BLOCKED 403
        st_csrf, h_csrf, _ = shield.handle_request(
            "POST",
            "/api/transfer",
            {
                "Sec-Fetch-Site": "cross-site",
                "Sec-Fetch-Mode": "cors",
                "Sec-Fetch-Dest": "empty",
                "Content-Type": "application/json",
            },
            b'{"to":"attacker","amount":500}',
            "198.51.100.77",
        )
        self.assertEqual(st_csrf, 403)
        self.assertEqual(h_csrf.get("X-Guardian-Action"), "fetch_metadata_blocked")
        self.assertTrue(any(e.event_type == "fetch_metadata_csrf_blocked" for e in events))

        # Cross-site safe top-level navigation (clicking link from search engine) -> ALLOWED 200
        st_nav, _, _ = shield.handle_request(
            "GET",
            "/landing",
            {
                "Sec-Fetch-Site": "cross-site",
                "Sec-Fetch-Mode": "navigate",
                "Sec-Fetch-Dest": "document",
            },
            b"",
            "198.51.100.78",
        )
        self.assertEqual(st_nav, 200)

        # Same-origin POST -> ALLOWED 200
        st_same, _, _ = shield.handle_request(
            "POST",
            "/api/transfer",
            {"Sec-Fetch-Site": "same-origin", "Sec-Fetch-Mode": "cors", "Sec-Fetch-Dest": "empty"},
            b'{"to":"friend","amount":10}',
            "198.51.100.79",
        )
        self.assertEqual(st_same, 200)

    def test_3_cross_ip_distributed_idor_triggers_fingerprint_block_and_pow_challenge(self) -> None:
        """1 request = 1 brand-new IP distributed IDOR triggers Cross-IP Fingerprint Block & SHA-256 PoW Challenge."""
        shield, policy, events = self._make_shield(
            lambda m, p, h, b: (200, {"Content-Type": "application/json"}, b'{"order":"secret"}')
        )
        policy.cross_ip_unique_ips_threshold = 5
        policy.cross_ip_enum_unique_ids_threshold = 6
        policy.cross_ip_challenge_difficulty = 2  # fast deterministic PoW for unit test

        bot_headers = {
            "User-Agent": "RotatingScraperBot/2.1",
            "Accept": "*/*",
            "Accept-Encoding": "gzip",
        }

        # 6 requests from 6 COMPLETELY DIFFERENT IPs scraping /api/orders/1001..1006
        rotating_ips = [
            "198.51.100.1",
            "203.0.113.2",
            "192.0.2.3",
            "100.64.0.4",
            "198.18.0.5",
            "203.0.113.6",
        ]
        for idx, ip in enumerate(rotating_ips, start=1):
            st, _, _ = shield.handle_request("GET", f"/api/orders/{1000 + idx}", bot_headers, b"", ip)
            self.assertEqual(st, 200)

        # Single-IP IDOR never fired (each IP only hit 1 ID), but Cross-IP detector DID fire!
        cross_events = [e for e in events if e.event_type == "cross_ip_distributed_idor"]
        self.assertGreaterEqual(len(cross_events), 1)
        self.assertIn("/api/orders", policy.challenge_routes)
        bot_fp = shield.compute_client_fingerprint(bot_headers)
        self.assertIn(bot_fp, policy.blocked_fingerprints)

        # 7th request from a BRAND-NEW IP with same bot fingerprint -> BLOCKED 403 fingerprint_blocked!
        st_fp, h_fp, _ = shield.handle_request("GET", "/api/orders/1007", bot_headers, b"", "198.51.100.250")
        self.assertEqual(st_fp, 403)
        self.assertEqual(h_fp.get("X-Guardian-Action"), "fingerprint_blocked")

        # Request from ANOTHER brand-new IP with a DIFFERENT browser fingerprint (no challenge token) -> 429 Challenge!
        browser_headers = {
            "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/130.0",
            "Accept-Language": "id-ID,id;q=0.9",
            "Accept": "application/json",
        }
        st_ch, h_ch, _ = shield.handle_request("GET", "/api/orders/1008", browser_headers, b"", "198.51.100.251")
        self.assertEqual(st_ch, 429)
        self.assertEqual(h_ch.get("X-Guardian-Action"), "cross_ip_challenge_required")
        nonce = h_ch["X-Guardian-Challenge-Nonce"]
        diff = int(h_ch["X-Guardian-Challenge-Difficulty"])

        # Legitimate browser solves Web Crypto SHA-256 PoW and retries from YET ANOTHER new IP -> ALLOWED 200!
        solution = ShieldEngine.solve_challenge_token(nonce, diff)
        solved_headers = dict(browser_headers)
        solved_headers["X-Guardian-Challenge"] = solution
        st_ok, _, _ = shield.handle_request("GET", "/api/orders/1008", solved_headers, b"", "198.51.100.252")
        self.assertEqual(st_ok, 200)


class WebSocketGuardLiveE2ETest(unittest.TestCase):
    """Live TCP socket E2E tests for RFC 6455 WebSocket Proxy, CSWSH Origin Guard, and Frame Inspector."""

    def setUp(self) -> None:
        self.upstream = _MockWebSocketUpstream()
        self.runtime = GuardianRuntime(
            upstream_url=f"http://127.0.0.1:{self.upstream.port}",
            shield_port=0,
            control_port=0,
            mode="guard",
            autonomy="guarded",
        )
        self.shield_port, self.control_port = self.runtime.start(blocking=False)

    def tearDown(self) -> None:
        self.runtime.stop()
        self.upstream.stop()

    def _raw_ws_handshake(self, origin: str) -> Tuple[socket.socket, str]:
        s = socket.create_connection(("127.0.0.1", self.shield_port), timeout=5.0)
        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            "GET /ws/chat HTTP/1.1\r\n"
            f"Host: 127.0.0.1:{self.shield_port}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Origin: {origin}\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("utf-8")
        s.sendall(req)
        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = s.recv(4096)
            if not chunk:
                break
            resp += chunk
        return s, resp.decode("latin-1", errors="replace")

    def test_1_cswsh_untrusted_origin_blocked_before_upgrade(self) -> None:
        """Cross-Site WebSocket Hijacking (evil Origin) is rejected with HTTP 403 before 101 upgrade."""
        sock, resp = self._raw_ws_handshake(origin="https://evil-attacker.example")
        try:
            self.assertIn("403 Forbidden", resp)
            self.assertIn("X-Guardian-Action: cswsh_blocked", resp)
            self.assertEqual(self.runtime.shield.stats["ws_cswsh_blocked"], 1)
        finally:
            sock.close()

    def test_2_live_websocket_safe_frame_echoed_and_malicious_frame_closed_1008(self) -> None:
        """Valid WebSocket upgrades to 101; normal frame echoes; SQLi/SSTI frame is killed with Close 1008 before upstream."""
        sock, resp = self._raw_ws_handshake(origin=f"http://127.0.0.1:{self.shield_port}")
        try:
            self.assertIn("101 Switching Protocols", resp)

            # 1. Safe text frame passes through and is echoed by upstream
            sock.sendall(_build_client_ws_frame('{"msg":"halo bro"}'))
            echo_frame, err = read_ws_frame(sock, max_frame_bytes=65536)
            self.assertIsNone(err)
            assert echo_frame is not None
            self.assertEqual(echo_frame["opcode"], OP_TEXT)
            self.assertEqual(echo_frame["payload"].decode("utf-8"), 'echo:{"msg":"halo bro"}')

            # 2. Malicious SSTI/SQLi frame is intercepted BEFORE reaching upstream -> RFC 6455 Close 1008!
            sock.sendall(_build_client_ws_frame('{"q":"{{7*7}}"}'))
            close_frame, err2 = read_ws_frame(sock, max_frame_bytes=65536)
            self.assertIsNone(err2)
            assert close_frame is not None
            self.assertEqual(close_frame["opcode"], OP_CLOSE)
            status_code = struct.unpack("!H", close_frame["payload"][:2])[0]
            self.assertEqual(status_code, 1008)

            # Verify the malicious payload NEVER reached the upstream WebSocket server!
            self.assertEqual(self.upstream.received_ws_messages, ['{"msg":"halo bro"}'])
            self.assertEqual(self.runtime.shield.stats["ws_frames_blocked"], 1)
        finally:
            sock.close()


if __name__ == "__main__":
    unittest.main()
