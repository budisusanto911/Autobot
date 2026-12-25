"""HTTP Servers for Guardian Suite:
1. Shield Reverse Proxy Server (e.g. :8080) — sits in front of ANY language/framework app.
2. Control & Dashboard Server (e.g. :9090) — Web UI, Sparring API, Police Decision API, & Thin SDK / Server Ingest.
"""

from __future__ import annotations

import base64
import hmac
import ipaddress
import json
import os
import re
import threading
import time
from pathlib import Path
from http.client import HTTPMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, List, Optional, Tuple

from .autobot import AutobotBrain
from .dashboard import DASHBOARD_HTML
from .models import VirtualPatchRule, new_id
from .police import PoliceAdvisor
from .policy import PolicyStore
from .radar import Radar
from .shield import ATTACK_SIGNATURES, ShieldEngine
from .sparring import SparringEngine
from .websocket_guard import is_websocket_upgrade, proxy_websocket_connection


def _read_bounded_body(
    rfile: Any,
    headers: HTTPMessage | Dict[str, str],
    max_bytes: int,
) -> Tuple[Optional[bytes], Optional[str]]:
    """Validate framing before converting the original HTTP headers to a dict."""
    invalid = (None, "invalid_content_length")
    framing = [
        (k.lower(), v.strip(" \t").lower())
        for k, v in headers.items()
        if k.lower() in ("content-length", "transfer-encoding")
    ]
    if not framing:
        return b"", None
    if len(framing) != 1:
        return invalid

    name, value = framing[0]
    if name == "content-length":
        if not re.fullmatch(r"[0-9]+", value):
            return invalid
        digits = value.lstrip("0") or "0"
        if len(digits) > len(str(max_bytes)) or int(digits) > max_bytes:
            return None, "payload_too_large"
        length = int(digits)
        body = rfile.read(length)
        return (body, None) if len(body) == length else invalid

    if value != "chunked":
        return invalid
    chunks = bytearray()
    while True:
        line = rfile.readline(8192)
        if not line.endswith(b"\r\n"):
            return invalid
        size_hex = line[:-2].split(b";", 1)[0].rstrip(b" \t")
        if not re.fullmatch(rb"[0-9a-fA-F]+", size_hex):
            return invalid
        size = int(size_hex, 16)
        if size == 0:
            # Ignore trailers, but bound their total size and require the final CRLF.
            remaining = 8192
            while remaining:
                trailer = rfile.readline(remaining)
                if trailer == b"\r\n":
                    return bytes(chunks), None
                if not trailer.endswith(b"\r\n") or b":" not in trailer:
                    return invalid
                remaining -= len(trailer)
            return invalid
        if size > max_bytes - len(chunks):
            return None, "payload_too_large"
        data = rfile.read(size)
        if len(data) != size or rfile.read(2) != b"\r\n":
            return invalid
        chunks.extend(data)


def _check_control_auth(headers: Dict[str, str], expected_token: str) -> bool:
    """Constant-time verification of Bearer, X-Guardian-Token, or Basic Auth password against expected_token."""
    if not expected_token:
        return True
    token_hdr = ""
    auth_hdr = ""
    for k, v in headers.items():
        kl = k.lower()
        if kl == "x-guardian-token":
            token_hdr = v.strip()
        elif kl == "authorization":
            auth_hdr = v.strip()

    if token_hdr and hmac.compare_digest(token_hdr.encode(), expected_token.encode()):
        return True

    if auth_hdr.lower().startswith("bearer "):
        supplied = auth_hdr[7:].strip()
        return hmac.compare_digest(supplied.encode(), expected_token.encode())

    if auth_hdr.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth_hdr[6:].strip()).decode("utf-8", errors="replace")
            if ":" in decoded:
                _, pwd = decoded.split(":", 1)
                return hmac.compare_digest(pwd.encode(), expected_token.encode())
        except Exception:
            return False

    return False


class GuardianRuntime:
    """Wires Shield, Sparring, PolicyStore, PoliceAdvisor, and AutobotBrain into one runnable 4-in-1 node."""

    def __init__(
        self,
        upstream_url: str,
        policy_path: Optional[str] = None,
        shield_host: str = "127.0.0.1",
        shield_port: int = 8080,
        control_host: str = "127.0.0.1",
        control_port: int = 9090,
        mode: str = "guard",
        autonomy: str = "guarded",
        llm_provider: Optional[str] = None,
        llm_url: Optional[str] = None,
        llm_model: Optional[str] = None,
        llm_api_key: Optional[str] = None,
        llm_fn: Optional[Callable[[str, str], str]] = None,
        autobot_shadow_mode: Optional[bool] = None,
        trusted_proxies: Optional[List[str]] = None,
        max_body_bytes: Optional[int] = None,
        control_token: Optional[str] = None,
        llm_models: Optional[List[str]] = None,
        ai_workers: Optional[int] = None,
        llm_timeout: Optional[float] = None,
    ) -> None:
        self.policy = PolicyStore(policy_path=policy_path)
        if not (policy_path and self.policy.policy_path and self.policy.policy_path.exists()):
            self.policy.mode = mode
            self.policy.autonomy = autonomy
        if autobot_shadow_mode is not None:
            self.policy.autobot_shadow_mode = bool(autobot_shadow_mode)

        # Hardening config: explicit args override env vars / policy defaults
        if trusted_proxies is not None:
            self.policy.trusted_proxies = [p.strip() for p in trusted_proxies if p.strip()]
        elif "GUARDIAN_TRUSTED_PROXIES" in os.environ:
            raw_tp = os.environ.get("GUARDIAN_TRUSTED_PROXIES", "")
            self.policy.trusted_proxies = [p.strip() for p in raw_tp.split(",") if p.strip()]

        if max_body_bytes is not None:
            self.policy.max_body_bytes = max(1024, int(max_body_bytes))
        elif os.environ.get("GUARDIAN_MAX_BODY_BYTES"):
            self.policy.max_body_bytes = max(1024, int(os.environ["GUARDIAN_MAX_BODY_BYTES"]))

        self.control_token: str = (
            control_token if control_token is not None else os.environ.get("GUARDIAN_CONTROL_TOKEN", "")
        ).strip()

        self.sensor_token = os.environ.get("GUARDIAN_SENSOR_TOKEN", "").strip()
        if self.sensor_token and self.sensor_token == self.control_token:
            raise ValueError("Use different sensor and control tokens")
        self.radar = Radar()
        self._analysis_slot = threading.BoundedSemaphore(2)
        self.police = PoliceAdvisor(self.policy, on_event=self.radar.event)

        def record_insight(insight):
            self.radar.insight(insight)
            self.police.enrich_card_with_autobot(insight)

        self.autobot = AutobotBrain(
            self.policy,
            on_insight=record_insight,
            llm_fn=llm_fn,
            llm_provider=llm_provider,
            llm_url=llm_url,
            llm_model=llm_model,
            llm_api_key=llm_api_key,
            llm_models=llm_models,
            workers=ai_workers,
            llm_timeout=llm_timeout,
        )
        self.sparring = SparringEngine(self.policy, autobot=self.autobot)

        self._last_card_by_event: Dict[str, str] = {}
        self._event_lock = threading.Lock()

        def _on_shield_event(ev: Any, evidence: Any) -> None:
            card = self.police.ingest_event(ev, evidence)
            with self._event_lock:
                self._last_card_by_event[ev.id] = card.id
                if len(self._last_card_by_event) > 200:
                    oldest = next(iter(self._last_card_by_event))
                    self._last_card_by_event.pop(oldest, None)

        def _on_autobot_anomaly(ev: Any, evidence: Any, seq: list, normal_samples: list) -> None:
            with self._event_lock:
                card_id = self._last_card_by_event.pop(ev.id, "")
            self.autobot.submit_anomaly(ev, evidence, seq, normal_samples, card_id=card_id)

        self.shield = ShieldEngine(
            upstream_url=upstream_url,
            policy_store=self.policy,
            on_event=_on_shield_event,
            on_sparring_capture=self.sparring.record_capture,
            on_autobot_anomaly=_on_autobot_anomaly,
        )

        self.shield_host = shield_host
        self.shield_port = shield_port
        self.control_host = control_host
        self.control_port = control_port

        self._shield_server: Optional[ThreadingHTTPServer] = None
        self._control_server: Optional[ThreadingHTTPServer] = None
        self._threads: list[threading.Thread] = []

    def start(self, blocking: bool = False) -> Tuple[int, int]:
        """Start both Shield Proxy and Control/Dashboard servers. Returns bound (shield_port, control_port)."""
        if self._shield_server or self._control_server:
            raise RuntimeError("Guardian is already running")
        runtime = self
        self.radar.stopped = False

        class ShieldHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 30

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def _proxy(self) -> None:
                headers = {k: v for k, v in self.headers.items()}
                peer_ip = self.client_address[0]
                client_ip, from_trusted = runtime.policy.resolve_client_ip(peer_ip, headers)

                # RFC 6455 WebSocket upgrade interception (CSWSH + real-time frame inspection)
                if self.command == "GET" and is_websocket_upgrade(headers):
                    actor_id = runtime.shield.extract_actor(headers, client_ip, from_trusted_proxy=from_trusted)
                    proxy_websocket_connection(
                        self.connection,
                        self.path,
                        headers,
                        client_ip,
                        actor_id,
                        from_trusted,
                        runtime.shield,
                        ATTACK_SIGNATURES,
                    )
                    self.close_connection = True
                    return

                body, err = _read_bounded_body(self.rfile, self.headers, runtime.policy.max_body_bytes)
                if err is not None:
                    runtime.radar.request(client_ip, self.path, self.command, 413 if err == "payload_too_large" else 400,
                                          {"X-Guardian-Action": err})
                    if err == "payload_too_large":
                        with runtime.shield._lock:
                            runtime.shield.stats["total_requests"] += 1
                            runtime.shield.stats["payload_too_large"] += 1
                            runtime.shield.stats["blocked"] += 1
                        resp_body = json.dumps(
                            {
                                "error": "Request body exceeds Guardian max_body_bytes limit",
                                "code": "PAYLOAD_TOO_LARGE",
                                "max_body_bytes": runtime.policy.max_body_bytes,
                            }
                        ).encode("utf-8")
                        self.send_response(413)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("X-Guardian-Action", "payload_too_large")
                        self.send_header("Content-Length", str(len(resp_body)))
                        self.send_header("Connection", "close")
                        self.end_headers()
                        self.wfile.write(resp_body)
                        return
                    resp_body = json.dumps({"error": "Invalid or incomplete HTTP request body", "code": "BAD_REQUEST"}).encode("utf-8")
                    self.send_response(400)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(resp_body)))
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.wfile.write(resp_body)
                    return

                status, resp_headers, resp_body = runtime.shield.handle_request(
                    self.command, self.path, headers, body or b"", client_ip, from_trusted_proxy=from_trusted
                )
                runtime.radar.request(client_ip, self.path, self.command, status, resp_headers)
                self.send_response(status)
                for k, v in resp_headers.items():
                    if k.lower() in ("content-length", "transfer-encoding", "connection"):
                        continue
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(resp_body)))
                self.send_header("Connection", "close")
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(resp_body)

            do_GET = _proxy
            do_POST = _proxy
            do_PUT = _proxy
            do_PATCH = _proxy
            do_DELETE = _proxy
            do_OPTIONS = _proxy
            do_HEAD = _proxy

        class ControlHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 30

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def end_headers(self) -> None:
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "no-referrer")
                super().end_headers()

            def _stream_radar(self):
                if not runtime.radar.slots.acquire(blocking=False):
                    self._send_json(429, {"error": "Radar subscriber limit reached"})
                    return
                try:
                    previous = self.headers.get("Last-Event-ID", "").split(":")
                    session, cursor = None, None
                    if len(previous) == 2 and re.fullmatch(r"[0-9]{1,18}", previous[1]):
                        session, cursor = previous[0], int(previous[1])
                    self.send_response(200)
                    self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    self.send_header("X-Accel-Buffering", "no")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    deadline = time.monotonic() + 300
                    while not runtime.radar.stopped and time.monotonic() < deadline:
                        batch = runtime.radar.snapshot(cursor, session, wait=10)
                        session, cursor = batch["session"], batch["cursor"]
                        frame = f"id: {session}:{cursor}\ndata: {json.dumps(batch, separators=(',', ':'))}\n\n"
                        self.wfile.write(frame.encode())
                        self.wfile.flush()
                        time.sleep(0.25)
                except OSError:
                    pass
                finally:
                    runtime.radar.slots.release()

            def _require_auth(self, is_browser_page: bool = False) -> bool:
                if not runtime.control_token:
                    if ipaddress.ip_address(self.client_address[0]).is_loopback:
                        return True
                    self._send_json(403, {"error": "Set GUARDIAN_CONTROL_TOKEN for remote Control access"})
                    return False
                headers = {k: v for k, v in self.headers.items()}
                if _check_control_auth(headers, runtime.control_token):
                    return True
                payload = json.dumps(
                    {"error": "Control Plane authentication required", "code": "CONTROL_AUTH_REQUIRED"}
                ).encode("utf-8")
                self.send_response(401)
                if is_browser_page:
                    self.send_header("WWW-Authenticate", 'Basic realm="Guardian Control Plane"')
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(payload)
                return False

            def _read_json(self) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
                max_ctrl = min(runtime.policy.max_body_bytes, 1_048_576)
                raw_bytes, err = _read_bounded_body(self.rfile, self.headers, max_ctrl)
                if err is not None:
                    return None, err
                if not raw_bytes:
                    return {}, None
                raw = raw_bytes.decode("utf-8", errors="replace")
                return (json.loads(raw) if raw.strip() else {}), None

            def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
                data = json.dumps(payload, indent=2).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)

            def _send_html(self, code: int, html: str) -> None:
                data = html.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:
                path = self.path.split("?", 1)[0]
                if self.headers.get("Sec-Fetch-Site") == "cross-site" and path.startswith("/api/"):
                    self._send_json(403, {"error": "Expected same-origin control request"})
                    return
                if path == "/health":
                    self._send_json(200, {"ok": True, "mode": runtime.policy.mode, "autonomy": runtime.policy.autonomy})
                    return
                if path in ("/", "/dashboard"):
                    if not self._require_auth(is_browser_page=True):
                        return
                    self._send_html(200, DASHBOARD_HTML)
                    return
                if not self._require_auth(is_browser_page=False):
                    return
                if path == "/api/v1/radar/stream":
                    self._stream_radar()
                    return
                if path == "/api/v1/radar":
                    self._send_json(200, runtime.radar.snapshot())
                    return
                if path == "/api/v1/radar/land":
                    self._send_json(200, {"rings": json.loads(Path(__file__).with_name("land.json").read_text())})
                    return
                if path == "/api/v1/status":
                    self._send_json(
                        200,
                        {
                            "upstream": runtime.shield.upstream_url,
                            "shield_port": runtime.shield_port,
                            "control_port": runtime.control_port,
                            "shield_stats": dict(runtime.shield.stats),
                            "policy": runtime.policy.snapshot(),
                            "cards_count": len(runtime.police.cards),
                            "events_count": len(runtime.police.events),
                            "autobot": runtime.autobot.status_snapshot(),
                            "hardening": {
                                "trusted_proxies": list(runtime.policy.trusted_proxies),
                                "max_body_bytes": runtime.policy.max_body_bytes,
                                "control_auth_enabled": bool(runtime.control_token),
                            },
                        },
                    )
                    return
                if path == "/api/v1/autobot/status":
                    self._send_json(200, runtime.autobot.status_snapshot())
                    return
                if path == "/api/v1/policy":
                    self._send_json(200, runtime.policy.snapshot())
                    return
                if path == "/api/v1/police/cards":
                    self._send_json(200, {"cards": runtime.police.list_cards()})
                    return
                if path == "/api/v1/police/events":
                    self._send_json(200, {"events": runtime.police.list_events()})
                    return
                if path == "/api/v1/evidence":
                    self._send_json(200, {"evidence": runtime.shield.recent_evidence()})
                    return
                if path == "/api/v1/sparring/status":
                    self._send_json(
                        200,
                        {
                            "mode": runtime.policy.mode,
                            "captures_count": len(runtime.sparring.captures),
                            "findings": [f.to_dict() for f in runtime.sparring.findings],
                            "last_compile": runtime.sparring.last_compile_summary,
                            "last_verify": runtime.sparring.last_verify_report,
                        },
                    )
                    return
                self._send_json(404, {"error": "Not found"})

            def do_POST(self) -> None:
                path = self.path.split("?", 1)[0]
                sensor_auth = (path == "/api/v1/ingest/network" and runtime.sensor_token
                               and _check_control_auth(dict(self.headers.items()), runtime.sensor_token))
                if not sensor_auth and not self._require_auth(is_browser_page=False):
                    return
                if self.headers.get("Sec-Fetch-Site", "") in ("cross-site", "same-site"):
                    self._send_json(403, {"error": "Expected same-origin control request"})
                    return
                try:
                    data, err = self._read_json()
                    if err == "payload_too_large":
                        self._send_json(413, {"error": "Control API body too large", "code": "PAYLOAD_TOO_LARGE"})
                        return
                    if err is not None or data is None:
                        self._send_json(400, {"error": "Invalid or incomplete HTTP request body", "code": "BAD_REQUEST"})
                        return

                    if not isinstance(data, dict):
                        self._send_json(400, {"error": "Expected a JSON object"})
                        return
                    if path == "/api/v1/ingest/network":
                        if not runtime.control_token and not sensor_auth:
                            self._send_json(403, {"error": "Configure a token before using network sensors"})
                            return
                        row, signal = runtime.radar.network(data)
                        card = runtime.police.ingest_event(signal) if signal else None
                        self._send_json(200, {"ok": True, "seq": row["seq"], "card_id": card.id if card else None})
                        return
                    if path in ("/api/v1/autobot/test", "/api/v1/radar/analyze"):
                        if not self.headers.get("Content-Type", "").lower().startswith("application/json"):
                            self._send_json(415, {"error": "Expected application/json"})
                            return
                        if not runtime._analysis_slot.acquire(blocking=False):
                            self._send_json(429, {"error": "Analysis busy"})
                            return
                        try:
                            if path.endswith("/test"):
                                report = runtime.autobot.test_engine(data.get("model"))
                            else:
                                counts = runtime.radar.context(data.get("seq"), data.get("session"))
                                report = runtime.autobot.assess_radar(counts)
                            self._send_json(200, report)
                        finally:
                            runtime._analysis_slot.release()
                        return

                    # --- Policy & Mode controls ---
                    if path == "/api/v1/policy/mode":
                        runtime.policy.set_mode(data["mode"])
                        self._send_json(200, {"ok": True, "mode": runtime.policy.mode})
                        return
                    if path == "/api/v1/policy/autonomy":
                        runtime.policy.set_autonomy(data["autonomy"])
                        self._send_json(200, {"ok": True, "autonomy": runtime.policy.autonomy})
                        return
                    if path == "/api/v1/policy/virtual-patch":
                        rule = VirtualPatchRule(
                            id=new_id("vp"),
                            name=data.get("name", "manual-vp"),
                            path_pattern=data["path_pattern"],
                            methods=data.get("methods", ["GET", "POST", "PUT", "DELETE"]),
                            block_regex=data.get("block_regex", ""),
                            require_header=data.get("require_header", ""),
                            max_requests_per_min=int(data.get("max_requests_per_min", 0)),
                            action=data.get("action", "block"),
                            reason=data.get("reason", "Manual virtual patch"),
                            source=data.get("source", "manual"),
                        )
                        saved = runtime.policy.add_virtual_patch(rule)
                        self._send_json(200, {"ok": True, "rule": saved.to_dict()})
                        return
                    if path == "/api/v1/policy/containments/reset":
                        runtime.policy.reset_containments()
                        self._send_json(200, {"ok": True})
                        return

                    # --- Sparring controls ---
                    if path == "/api/v1/sparring/reset":
                        runtime.sparring.reset_session()
                        self._send_json(200, {"ok": True})
                        return
                    if path == "/api/v1/sparring/analyze":
                        findings = runtime.sparring.analyze_session()
                        self._send_json(200, {"findings": [f.to_dict() for f in findings]})
                        return
                    if path == "/api/v1/sparring/compile":
                        switch = bool(data.get("switch_to_guard", True))
                        summary = runtime.sparring.compile_immunity_policy(switch_to_guard=switch)
                        self._send_json(200, summary)
                        return
                    if path == "/api/v1/sparring/verify":
                        target = data.get("shield_url") or f"http://{runtime.shield_host}:{runtime.shield_port}"
                        report = runtime.sparring.replay_verify(target)
                        self._send_json(200, report)
                        return

                    # --- Police Decision Actions ---
                    if path == "/api/v1/police/actions/execute":
                        res = runtime.police.execute_action(
                            data["card_id"], data["action_type"], data.get("params", {})
                        )
                        self._send_json(200, res)
                        return

                    # --- Autobot AI Brain Controls ---
                    if path == "/api/v1/autobot/models":
                        routes = runtime.autobot.configure_models(data)
                        self._send_json(200, {"ok": True, "routing": routes})
                        return
                    if path == "/api/v1/autobot/feedback":
                        self._send_json(200, runtime.autobot.feedback(data["insight_id"], data["label"]))
                        return
                    if path == "/api/v1/autobot/config":
                        cfg = runtime.policy.set_autobot_config(
                            enabled=data.get("enabled"),
                            shadow_mode=data.get("shadow_mode"),
                            decoy_labyrinth=data.get("decoy_labyrinth"),
                            anomaly_threshold=data.get("anomaly_threshold"),
                        )
                        self._send_json(200, {"ok": True, **cfg})
                        return
                    if path == "/api/v1/autobot/insights/promote":
                        res = runtime.autobot.promote_insight(
                            data["insight_id"], action=data.get("action", "block")
                        )
                        self._send_json(200, res)
                        return
                    if path == "/api/v1/autobot/insights/rollback":
                        res = runtime.autobot.rollback_insight(data["insight_id"])
                        self._send_json(200, res)
                        return
                    if path == "/api/v1/autobot/flush":
                        drained = runtime.autobot.flush(timeout=float(data.get("timeout", 5.0)))
                        self._send_json(200, {"ok": drained, "timed_out": not drained, "autobot": runtime.autobot.status_snapshot()})
                        return

                    # --- Polyglot Thin SDK & Server Sensor Ingest ---
                    if path == "/api/v1/ingest/sdk/assert-owner":
                        res = runtime.police.ingest_sdk_assertion(data)
                        self._send_json(200, res)
                        return
                    if path == "/api/v1/ingest/server":
                        card = runtime.police.ingest_server_sensor(data)
                        self._send_json(200, {"ok": True, "decision_card": card.to_dict()})
                        return

                    self._send_json(404, {"error": "Not found"})
                except Exception as exc:
                    self._send_json(400, {"error": str(exc)})

        # Bind both sockets before starting any background workers.
        try:
            self._shield_server = ThreadingHTTPServer((self.shield_host, self.shield_port), ShieldHandler)
            self._control_server = ThreadingHTTPServer((self.control_host, self.control_port), ControlHandler)
            self.autobot.start()
            for server, name in ((self._shield_server, "guardian-shield"),
                                 (self._control_server, "guardian-control")):
                thread = threading.Thread(target=server.serve_forever, daemon=True, name=name)
                thread.start()
                self._threads.append(thread)
        except BaseException:
            self.stop()
            raise
        self.shield_port = self._shield_server.server_address[1]
        self.control_port = self._control_server.server_address[1]

        if blocking:
            try:
                for thread in self._threads:
                    thread.join()
            except KeyboardInterrupt:
                self.stop()

        return self.shield_port, self.control_port

    def stop(self) -> None:
        self.radar.stop()
        # shutdown() waits forever on a server that never entered serve_forever().
        for index, server in enumerate((self._shield_server, self._control_server)):
            if server is not None:
                if index < len(self._threads):
                    server.shutdown()
                server.server_close()
        self._threads.clear()
        self._shield_server = self._control_server = None
        self.autobot.stop()
