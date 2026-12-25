"""Guardian Suite — Ultra-Thin Fail-Open Python SDK (FastAPI / Django / Flask / WSGI)."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Dict, Optional


@dataclass
class GuardResult:
    allowed: bool
    violation: bool
    decision_card_id: str = ""
    reason: str = ""
    checked: bool = False


class GuardianClient:
    """Zero-dependency, fail-open client connecting any Python app to Guardian Core."""

    def __init__(
        self,
        core_url: str = "http://127.0.0.1:9090",
        timeout_sec: float = 0.25,
        api_token: str = "",
    ) -> None:
        self.core_url = core_url.rstrip("/")
        self.timeout_sec = timeout_sec
        self.api_token = api_token

    def _post(self, path: str, payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        try:
            body = json.dumps(payload).encode("utf-8")
            headers = {"Content-Type": "application/json"}
            if self.api_token:
                headers["Authorization"] = f"Bearer {self.api_token}"
            req = urllib.request.Request(
                f"{self.core_url}{path}",
                data=body,
                headers=headers,
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            try:
                exc.close()
            except Exception:
                pass
            return None
        except Exception:
            # Strict Fail-Open: never break host application if Guardian Core is unavailable
            return None

    def assert_owner(
        self,
        actor_id: str,
        owner_id: str,
        resource: str = "object",
        path: str = "/",
        method: str = "GET",
        client_ip: str = "127.0.0.1",
    ) -> GuardResult:
        """Verify resource ownership and immediately alert Police Advisor on IDOR violation."""
        if actor_id is None or owner_id is None:
            return GuardResult(True, False, reason="invalid_identity")
        res = self._post(
            "/api/v1/ingest/sdk/assert-owner",
            {
                "actor_id": str(actor_id),
                "owner_id": str(owner_id),
                "resource": resource,
                "path": path,
                "method": method,
                "client_ip": client_ip,
            },
        )
        if not isinstance(res, dict) or not all(isinstance(res.get(k), bool) for k in ("allowed", "violation")):
            return GuardResult(allowed=True, violation=False, reason="guardian_unavailable_or_invalid")
        return GuardResult(
            checked=True,
            allowed=res["allowed"],
            violation=bool(res.get("violation", False)),
            decision_card_id=str(res.get("decision_card_id", "")),
            reason=str(res.get("reason", "")),
        )

    def report_server_event(
        self,
        rule: str,
        process: str,
        command: str = "",
        host: str = "localhost",
        client_ip: str = "127.0.0.1",
    ) -> Optional[Dict[str, Any]]:
        """Forward host/runtime intrusion telemetry (e.g. suspicious child process) to Police Advisor."""
        return self._post(
            "/api/v1/ingest/server",
            {
                "rule": rule,
                "process": process,
                "command": command,
                "host": host,
                "client_ip": client_ip,
            },
        )
