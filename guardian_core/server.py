"""HTTP Servers for Guardian Suite:
1. Shield Reverse Proxy Server (e.g. :8080) — sits in front of ANY language/framework app.
2. Control & Dashboard Server (e.g. :9090) — Web UI, Sparring API, Police Decision API, & Thin SDK / Server Ingest.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Dict, Optional, Tuple

from .autobot import AutobotBrain
from .dashboard import DASHBOARD_HTML
from .models import VirtualPatchRule, new_id
from .police import PoliceAdvisor
from .policy import PolicyStore
from .shield import ShieldEngine
from .sparring import SparringEngine


class GuardianRuntime:
    """Wires Shield, Sparring, PolicyStore, and PoliceAdvisor into one runnable 3-in-1 node."""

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
    ) -> None:
        self.policy = PolicyStore(policy_path=policy_path)
        if not (policy_path and self.policy.policy_path and self.policy.policy_path.exists()):
            self.policy.mode = mode
            self.policy.autonomy = autonomy
        if autobot_shadow_mode is not None:
            self.policy.autobot_shadow_mode = bool(autobot_shadow_mode)

        self.police = PoliceAdvisor(self.policy)
        self.autobot = AutobotBrain(
            self.policy,
            on_insight=self.police.enrich_card_with_autobot,
            llm_fn=llm_fn,
            llm_provider=llm_provider,
            llm_url=llm_url,
            llm_model=llm_model,
            llm_api_key=llm_api_key,
        )
        self.sparring = SparringEngine(self.policy, autobot=self.autobot)

        self._last_card_by_event: Dict[str, str] = {}

        def _on_shield_event(ev: Any, evidence: Any) -> None:
            card = self.police.ingest_event(ev, evidence)
            self._last_card_by_event[ev.id] = card.id
            if len(self._last_card_by_event) > 200:
                oldest = next(iter(self._last_card_by_event))
                self._last_card_by_event.pop(oldest, None)

        def _on_autobot_anomaly(ev: Any, evidence: Any, seq: list, normal_samples: list) -> None:
            card_id = self._last_card_by_event.get(ev.id, "")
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
        runtime = self

        class ShieldHandler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def _proxy(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or "0")
                body = self.rfile.read(length) if length > 0 else b""
                headers = {k: v for k, v in self.headers.items()}
                client_ip = headers.get("X-Forwarded-For", "").split(",")[0].strip() or self.client_address[0]
                status, resp_headers, resp_body = runtime.shield.handle_request(
                    self.command, self.path, headers, body, client_ip
                )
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

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def _read_json(self) -> Dict[str, Any]:
                length = int(self.headers.get("Content-Length", "0") or "0")
                if length <= 0:
                    return {}
                raw = self.rfile.read(length).decode("utf-8", errors="replace")
                return json.loads(raw) if raw.strip() else {}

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
                if path in ("/", "/dashboard"):
                    self._send_html(200, DASHBOARD_HTML)
                    return
                if path == "/health":
                    self._send_json(200, {"ok": True, "mode": runtime.policy.mode, "autonomy": runtime.policy.autonomy})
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
                try:
                    data = self._read_json()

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
                        runtime.autobot.flush(timeout=float(data.get("timeout", 5.0)))
                        self._send_json(200, {"ok": True, "autobot": runtime.autobot.status_snapshot()})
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

        self.autobot.start()
        self._shield_server = ThreadingHTTPServer((self.shield_host, self.shield_port), ShieldHandler)
        self._control_server = ThreadingHTTPServer((self.control_host, self.control_port), ControlHandler)
        self.shield_port = self._shield_server.server_address[1]
        self.control_port = self._control_server.server_address[1]

        t1 = threading.Thread(target=self._shield_server.serve_forever, daemon=True, name="guardian-shield")
        t2 = threading.Thread(target=self._control_server.serve_forever, daemon=True, name="guardian-control")
        t1.start()
        t2.start()
        self._threads = [t1, t2]

        if blocking:
            try:
                t1.join()
                t2.join()
            except KeyboardInterrupt:
                self.stop()

        return self.shield_port, self.control_port

    def stop(self) -> None:
        self.autobot.stop()
        if self._shield_server:
            self._shield_server.shutdown()
            self._shield_server.server_close()
            self._shield_server = None
        if self._control_server:
            self._control_server.shutdown()
            self._control_server.server_close()
            self._control_server = None
