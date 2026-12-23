"""Modul 1: Guardian Shield — Fast-Path Reverse Proxy, Active Deception, & Police Enforcement."""

from __future__ import annotations

import collections
import hashlib
import hmac
import http.client
import json
import os
import re
import threading
import time
import urllib.parse
from typing import Any, Callable, Deque, Dict, List, Optional, Tuple

from .autobot import MUTATION_FAMILIES, normalize_path, recursive_unquote, shannon_entropy
from .models import (
    EndpointBaseline,
    EvidenceCapture,
    SecurityEvent,
    new_id,
    now_ts,
    redact_headers,
    redact_text,
)
from .policy import PolicyStore


# Baseline attack signature patterns (used in Guard detection & Sparring tagging)
ATTACK_SIGNATURES: List[Tuple[str, str, str, re.Pattern[str]]] = [
    (
        "sqli",
        "Initial Access",
        "T1190",
        re.compile(
            r"(?i)(\bunion\b\s+\bselect\b|'\s*or\s*['\"]?1['\"]?\s*=\s*['\"]?1|;\s*drop\s+table|\bsleep\s*\(|\bwaitfor\s+delay|information_schema|--\s*$)",
        ),
    ),
    (
        "path_traversal",
        "Discovery",
        "T1083",
        re.compile(r"(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f|/etc/passwd|/etc/shadow|win\.ini)"),
    ),
    (
        "xss",
        "Execution",
        "T1059.007",
        re.compile(r"(?i)(<script\b|javascript:|onerror\s*=|onload\s*=|<svg\b[^>]*on)"),
    ),
    (
        "cmd_injection",
        "Execution",
        "T1059",
        re.compile(r"(?i)(;\s*(cat|id|whoami|uname|curl|wget|nc|bash|sh)\b|\|\s*(sh|bash|id|whoami)\b|\$\([^)]+\)|`[^`]+`)"),
    ),
    (
        "ssrf",
        "Discovery",
        "T1590",
        re.compile(r"(?i)(169\.254\.169\.254|metadata\.google\.internal|http://127\.0\.0\.1|http://localhost|file://)"),
    ),
]

ID_PATH_PATTERN = re.compile(r"^(.+?)/(\d+)(?:/|$)")


class ShieldEngine:
    """Evaluates every incoming HTTP request in fast-path (<2ms) and proxies to upstream."""

    def __init__(
        self,
        upstream_url: str,
        policy_store: PolicyStore,
        on_event: Optional[Callable[[SecurityEvent, Optional[EvidenceCapture]], None]] = None,
        on_sparring_capture: Optional[Callable[[EvidenceCapture], None]] = None,
        on_autobot_anomaly: Optional[
            Callable[[SecurityEvent, Optional[EvidenceCapture], List[Dict[str, Any]], List[str]], None]
        ] = None,
    ) -> None:
        parsed = urllib.parse.urlparse(upstream_url)
        self.upstream_url = upstream_url.rstrip("/")
        self.upstream_scheme = parsed.scheme or "http"
        self.upstream_host = parsed.hostname or "127.0.0.1"
        self.upstream_port = parsed.port or (443 if self.upstream_scheme == "https" else 80)

        self.policy = policy_store
        self.on_event = on_event
        self.on_sparring_capture = on_sparring_capture
        self.on_autobot_anomaly = on_autobot_anomaly

        self._lock = threading.RLock()
        self.evidence_log: Deque[EvidenceCapture] = collections.deque(maxlen=500)
        self.stats: Dict[str, int] = {
            "total_requests": 0,
            "allowed": 0,
            "blocked": 0,
            "tarpitted": 0,
            "canary_hits": 0,
            "circuit_broken": 0,
            "sparring_recorded": 0,
            "anomalies_detected": 0,
            "labyrinth_decoys": 0,
            "payload_too_large": 0,
            "spoof_headers_stripped": 0,
            "dom_csp_reports": 0,
            "fetch_metadata_blocked": 0,
            "ws_connections": 0,
            "ws_cswsh_blocked": 0,
            "ws_frames_blocked": 0,
            "cross_ip_attacks_detected": 0,
            "cross_ip_challenges_issued": 0,
            "cross_ip_fingerprints_blocked": 0,
        }
        # Behavioral sliding windows
        self._ip_errors: Dict[str, Deque[Tuple[float, str, int]]] = collections.defaultdict(
            lambda: collections.deque(maxlen=100)
        )
        self._actor_id_access: Dict[Tuple[str, str], Deque[Tuple[float, str]]] = collections.defaultdict(
            lambda: collections.deque(maxlen=200)
        )
        self._rule_rate: Dict[Tuple[str, str], Deque[float]] = collections.defaultdict(
            lambda: collections.deque(maxlen=300)
        )
        self._active_normal_actors: Deque[Tuple[float, str]] = collections.deque(maxlen=2000)

        # Cross-IP / Distributed sliding windows (independent of single client_ip)
        self._cross_ip_id_access: Dict[str, Deque[Tuple[float, str, str, str]]] = collections.defaultdict(
            lambda: collections.deque(maxlen=400)
        )
        self._cross_ip_attack_burst: Dict[str, Deque[Tuple[float, str, str]]] = collections.defaultdict(
            lambda: collections.deque(maxlen=400)
        )
        self._challenge_secret: bytes = os.urandom(24)

        # Brain 1 Adaptive State: Per-endpoint normal baselines & per-IP request sequences
        self._baselines: Dict[str, EndpointBaseline] = {}
        for k, raw in self.policy.learned_baselines.items():
            try:
                self._baselines[k] = EndpointBaseline(**raw)
            except Exception:
                pass
        self._actor_sequences: Dict[str, Deque[Dict[str, Any]]] = collections.defaultdict(
            lambda: collections.deque(maxlen=20)
        )
        self._labyrinth_step: Dict[str, int] = collections.defaultdict(int)

    def estimate_normal_users_in_window(self, window_sec: int = 86400) -> int:
        cutoff = time.time() - window_sec
        with self._lock:
            actors = {a for ts, a in self._active_normal_actors if ts >= cutoff and a != "anonymous"}
            return len(actors)

    def get_evidence(self, evidence_id: str) -> Optional[EvidenceCapture]:
        with self._lock:
            for item in reversed(self.evidence_log):
                if item.id == evidence_id:
                    return item
        return None

    def recent_evidence(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            return [e.to_dict() for e in list(self.evidence_log)[-limit:]][::-1]

    def compute_client_fingerprint(self, headers: Dict[str, str]) -> str:
        """Compute a deterministic cross-IP client fingerprint from stable HTTP/browser headers.

        Persists even when an attacker rotates IPs on every request (residential proxies / botnets).
        """
        lower_map = {k.lower(): v.strip() for k, v in headers.items()}
        stable_fields = [
            lower_map.get("user-agent", ""),
            lower_map.get("accept-language", ""),
            lower_map.get("accept-encoding", ""),
            lower_map.get("sec-ch-ua", ""),
            lower_map.get("sec-ch-ua-platform", ""),
            lower_map.get("sec-ch-ua-mobile", ""),
            lower_map.get("accept", ""),
        ]
        ephemeral = {
            "host", "content-length", "x-forwarded-for", "x-real-ip", "cookie",
            "authorization", "x-guardian-actor", "x-user-id", "x-guardian-challenge",
            "connection", "date", "x-request-id",
        }
        hdr_order = ",".join(k.lower() for k in headers.keys() if k.lower() not in ephemeral)
        raw = "|".join(stable_fields) + "||" + hdr_order
        digest = hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()[:12]
        return f"fp_{digest}"

    def issue_challenge_nonce(self, path_prefix: str) -> str:
        """Issue an HMAC-signed challenge nonce for browser Web Crypto SHA-256 Proof-of-Work."""
        bucket = f"{int(time.time()):x}"
        mac = hmac.new(self._challenge_secret, f"{bucket}:{path_prefix}".encode("utf-8"), hashlib.sha256).hexdigest()[:16]
        return f"{bucket}.{mac}"

    def verify_challenge_solution(self, token: str, path_prefix: str, difficulty: int) -> bool:
        """Verify `<nonce>:<counter>` where nonce is valid/fresh and SHA-256(token) has `difficulty` leading zeros."""
        if not token or ":" not in token:
            return False
        nonce, counter = token.rsplit(":", 1)
        if not counter or "." not in nonce:
            return False
        bucket_hex, supplied_mac = nonce.split(".", 1)
        try:
            issued_ts = int(bucket_hex, 16)
        except ValueError:
            return False
        if abs(time.time() - issued_ts) > 600:
            return False
        expected_mac = hmac.new(
            self._challenge_secret, f"{bucket_hex}:{path_prefix}".encode("utf-8"), hashlib.sha256
        ).hexdigest()[:16]
        if not hmac.compare_digest(supplied_mac, expected_mac):
            return False
        digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
        return digest.startswith("0" * max(1, difficulty))

    @staticmethod
    def solve_challenge_token(nonce: str, difficulty: int) -> str:
        """Reference SHA-256 Proof-of-Work solver (equivalent to browser `crypto.subtle.digest('SHA-256', ...)`)."""
        prefix = "0" * max(1, difficulty)
        counter = 0
        while True:
            candidate = f"{nonce}:{counter}"
            if hashlib.sha256(candidate.encode("utf-8")).hexdigest().startswith(prefix):
                return candidate
            counter += 1

    def extract_actor(
        self,
        headers: Dict[str, str],
        client_ip: str,
        from_trusted_proxy: bool = True,
    ) -> str:
        if from_trusted_proxy:
            for k, v in headers.items():
                kl = k.lower()
                if kl in ("x-guardian-actor", "x-user-id") and v.strip():
                    return v.strip()
        auth = headers.get("Authorization") or headers.get("authorization") or ""
        if auth.lower().startswith("bearer "):
            tok = auth[7:].strip()
            # Preserve explicit user_*/tok_* prefixes or compute deterministic SHA-256 fingerprint
            if tok.startswith("user_") or tok.startswith("tok_"):
                return tok
            digest = hashlib.sha256(tok.encode("utf-8", errors="replace")).hexdigest()[:12]
            return f"tok_{digest}"
        return f"ip:{client_ip}"

    def _emit_event(
        self,
        event_type: str,
        severity: str,
        confidence: int,
        mitre_tactic: str,
        mitre_technique: str,
        client_ip: str,
        actor_id: str,
        method: str,
        path: str,
        summary: str,
        details: Dict[str, Any],
        evidence: Optional[EvidenceCapture] = None,
        source: str = "shield",
    ) -> SecurityEvent:
        ev = SecurityEvent(
            id=new_id("evt"),
            timestamp=now_ts(),
            source=source,
            event_type=event_type,
            severity=severity,
            confidence=confidence,
            mitre_tactic=mitre_tactic,
            mitre_technique=mitre_technique,
            client_ip=client_ip,
            actor_id=actor_id,
            method=method,
            path=path,
            summary=summary,
            details=details,
            evidence_id=evidence.id if evidence else "",
        )
        if self.on_event:
            self.on_event(ev, evidence)
        return ev

    def handle_request(
        self,
        method: str,
        raw_path: str,
        headers: Dict[str, str],
        body: bytes,
        client_ip: str,
        from_trusted_proxy: bool = True,
    ) -> Tuple[int, Dict[str, str], bytes]:
        """Process a single HTTP request through Shield -> (optional) Upstream -> Post-Checks."""
        started = time.perf_counter()
        parsed = urllib.parse.urlsplit(raw_path)
        path = parsed.path or "/"
        query = parsed.query or ""
        decoded_query = urllib.parse.unquote(query)

        with self._lock:
            self.stats["total_requests"] += 1

        # ------------------------------------------------------------------
        # 0. MAX BODY SIZE GUARDRAIL (Anti-OOM / Anti-DoS)
        # ------------------------------------------------------------------
        if body and len(body) > self.policy.max_body_bytes:
            with self._lock:
                self.stats["payload_too_large"] += 1
                self.stats["blocked"] += 1
            msg = json.dumps(
                {
                    "error": "Request body exceeds Guardian max_body_bytes limit",
                    "code": "PAYLOAD_TOO_LARGE",
                    "max_body_bytes": self.policy.max_body_bytes,
                }
            ).encode("utf-8")
            return 413, {"Content-Type": "application/json", "X-Guardian-Action": "payload_too_large"}, msg

        # Strip spoofable internal actor headers when request did NOT arrive from a trusted proxy
        effective_headers = dict(headers)
        if not from_trusted_proxy:
            stripped = False
            for k in list(effective_headers.keys()):
                if k.lower() in ("x-guardian-actor", "x-user-id"):
                    del effective_headers[k]
                    stripped = True
            if stripped:
                with self._lock:
                    self.stats["spoof_headers_stripped"] += 1

        body_text = body.decode("utf-8", errors="replace") if body else ""
        actor_id = self.extract_actor(effective_headers, client_ip, from_trusted_proxy=from_trusted_proxy)
        client_fp = self.compute_client_fingerprint(effective_headers)

        mode = self.policy.mode
        autonomy = self.policy.autonomy
        enforce = mode == "guard"

        # ------------------------------------------------------------------
        # 0. BROWSER CSP / TRUSTED TYPES DOM VIOLATION REPORT COLLECTOR
        #    (W3C Reporting API v1 `application/reports+json` & `application/csp-report`)
        # ------------------------------------------------------------------
        if method.upper() == "POST" and path == self.policy.csp_report_endpoint:
            return self._handle_csp_report(
                client_ip, actor_id, method, path, query, headers, body_text, started
            )

        # ------------------------------------------------------------------
        # 1. CANARY ROUTE TRAP (Zero False Positive — 100% Attacker Signal)
        # ------------------------------------------------------------------
        canary = self.policy.match_canary(path)
        if canary:
            with self._lock:
                self.stats["canary_hits"] += 1
            honeytoken = self.policy.honeytokens[0] if self.policy.honeytokens else "grd_honey_token"
            # Give a realistic-looking decoy response (Anti-ARTEX "Fake Win" trap)
            decoy_payload = json.dumps(
                {
                    "status": "ok",
                    "env": "staging-backup",
                    "internal_api_key": honeytoken,
                    "db_hint": "postgres://readonly:decoy@10.0.0.99/shadow_audit",
                }
            ).encode("utf-8")
            if enforce and autonomy in ("guarded", "active_police"):
                time.sleep(min(self.policy.tarpit_delay_ms, 1500) / 1000.0)
                self.policy.tarpit_ip(client_ip, f"Canary trap triggered: {canary}", source="auto_canary")
            cap = self._record_evidence(
                client_ip, actor_id, method, path, query, headers, body_text,
                200, {"Content-Type": "application/json", "X-Guardian-Trap": "canary"},
                decoy_payload.decode("utf-8"), started, "canary", rule_id=f"canary:{canary}",
            )
            self._emit_event(
                event_type="canary_triggered",
                severity="critical",
                confidence=100,
                mitre_tactic="Discovery",
                mitre_technique="T1595.003",
                client_ip=client_ip,
                actor_id=actor_id,
                method=method,
                path=path,
                summary=f"Endpoint jebakan (Canary) '{canary}' disentuh — 100% indikasi scanner/pentester/attacker.",
                details={"canary_route": canary, "decoy_token_issued": True, "auto_tarpit": enforce and autonomy != "advisory"},
                evidence=cap,
            )
            return 200, {"Content-Type": "application/json", "X-Guardian-Status": "decoy"}, decoy_payload

        # ------------------------------------------------------------------
        # 2. HONEYTOKEN REUSE TRAP (Zero False Positive Cross-IP Tracking)
        # ------------------------------------------------------------------
        combined_input = f"{path}?{decoded_query}\n{json.dumps(headers)}\n{body_text}"
        hit_token = self.policy.match_honeytoken(combined_input)
        if hit_token:
            if enforce and autonomy in ("guarded", "active_police"):
                self.policy.block_ip(client_ip, "Honeytoken reuse detected", source="auto_honeytoken")
            resp_body = json.dumps({"error": "Unauthorized", "code": "GUARDIAN_TRAP"}).encode("utf-8")
            cap = self._record_evidence(
                client_ip, actor_id, method, path, query, headers, body_text,
                403, {"Content-Type": "application/json"}, resp_body.decode("utf-8"),
                started, "blocked", rule_id="honeytoken",
            )
            self._emit_event(
                event_type="honeytoken_reuse",
                severity="critical",
                confidence=100,
                mitre_tactic="Credential Access",
                mitre_technique="T1078",
                client_ip=client_ip,
                actor_id=actor_id,
                method=method,
                path=path,
                summary="Honeytoken palsu dari jebakan dipakai ulang oleh attacker!",
                details={"honeytoken_prefix": hit_token[:12] + "..."},
                evidence=cap,
            )
            if enforce and autonomy != "advisory":
                with self._lock:
                    self.stats["blocked"] += 1
                return 403, {"Content-Type": "application/json", "X-Guardian-Action": "honeytoken_block"}, resp_body

        # ------------------------------------------------------------------
        # 3. LIVE POLICE CONTAINMENT CHECKS (Guard Mode Only)
        # ------------------------------------------------------------------
        if enforce:
            # 3a. Blocked IP
            if client_ip in self.policy.blocked_ips:
                with self._lock:
                    self.stats["blocked"] += 1
                msg = json.dumps({"error": "Access denied by Guardian Police Line", "code": "IP_BLOCKED"}).encode("utf-8")
                self._record_evidence(
                    client_ip, actor_id, method, path, query, headers, body_text,
                    403, {"Content-Type": "application/json"}, msg.decode("utf-8"),
                    started, "blocked", rule_id="police:block_ip",
                )
                return 403, {"Content-Type": "application/json", "X-Guardian-Action": "ip_blocked"}, msg

            # 3a-bis. Blocked Client Fingerprint (Cross-IP Enforcement)
            if client_fp in self.policy.blocked_fingerprints:
                with self._lock:
                    self.stats["blocked"] += 1
                    self.stats["cross_ip_fingerprints_blocked"] += 1
                msg = json.dumps(
                    {
                        "error": "Access denied by Guardian Cross-IP Fingerprint Shield",
                        "code": "FINGERPRINT_BLOCKED",
                        "fingerprint": client_fp,
                    }
                ).encode("utf-8")
                self._record_evidence(
                    client_ip, actor_id, method, path, query, headers, body_text,
                    403, {"Content-Type": "application/json"}, msg.decode("utf-8"),
                    started, "blocked", rule_id=f"cross_ip:fp:{client_fp}",
                )
                return 403, {"Content-Type": "application/json", "X-Guardian-Action": "fingerprint_blocked"}, msg

            # 3a-ter. W3C Fetch Metadata Guard (Sec-Fetch-Site / Sec-Fetch-Mode / Sec-Fetch-Dest)
            if self.policy.fetch_metadata_enforce:
                fm_resp = self._check_fetch_metadata(
                    method, path, effective_headers, client_ip, actor_id, query, body_text, started
                )
                if fm_resp is not None:
                    return fm_resp

            # 3b. Frozen Actor / Compromised Session
            if actor_id in self.policy.frozen_actors:
                with self._lock:
                    self.stats["blocked"] += 1
                msg = json.dumps(
                    {
                        "error": "Session temporarily locked for security verification",
                        "code": "ACTOR_FROZEN",
                    }
                ).encode("utf-8")
                self._record_evidence(
                    client_ip, actor_id, method, path, query, headers, body_text,
                    403, {"Content-Type": "application/json"}, msg.decode("utf-8"),
                    started, "blocked", rule_id="police:freeze_actor",
                )
                return 403, {"Content-Type": "application/json", "X-Guardian-Action": "actor_frozen"}, msg

            # 3c. Soft Read-Only Quarantine (Allows GET/HEAD, blocks state mutation)
            if actor_id in self.policy.readonly_actors and method.upper() not in ("GET", "HEAD", "OPTIONS"):
                with self._lock:
                    self.stats["blocked"] += 1
                msg = json.dumps(
                    {
                        "error": "Account is in temporary read-only safety quarantine",
                        "code": "ACTOR_READONLY",
                    }
                ).encode("utf-8")
                self._record_evidence(
                    client_ip, actor_id, method, path, query, headers, body_text,
                    403, {"Content-Type": "application/json"}, msg.decode("utf-8"),
                    started, "quarantined", rule_id="police:readonly_actor",
                )
                return 403, {"Content-Type": "application/json", "X-Guardian-Action": "actor_readonly"}, msg

            # 3d. Endpoint Circuit Breaker (Quarantine ONLY 1 leaking route)
            cb = self.policy.match_circuit_breaker(path)
            if cb:
                prefix, meta = cb
                with self._lock:
                    self.stats["circuit_broken"] += 1
                msg = json.dumps(
                    {
                        "error": "This feature is temporarily paused for security maintenance",
                        "code": "ENDPOINT_QUARANTINED",
                        "endpoint": prefix,
                    }
                ).encode("utf-8")
                self._record_evidence(
                    client_ip, actor_id, method, path, query, headers, body_text,
                    503, {"Content-Type": "application/json"}, msg.decode("utf-8"),
                    started, "quarantined", rule_id=f"police:circuit_breaker:{prefix}",
                )
                return 503, {"Content-Type": "application/json", "X-Guardian-Action": "circuit_breaker"}, msg

            # 3d-bis. Cross-IP Cryptographic Challenge (Web Crypto SHA-256 PoW)
            chal = self.policy.match_challenge_route(path)
            if chal:
                chal_prefix, chal_meta = chal
                difficulty = int(chal_meta.get("difficulty", self.policy.cross_ip_challenge_difficulty))
                supplied_token = ""
                for hk, hv in effective_headers.items():
                    if hk.lower() == "x-guardian-challenge" and hv.strip():
                        supplied_token = hv.strip()
                        break
                if not supplied_token:
                    cookie_hdr = effective_headers.get("Cookie") or effective_headers.get("cookie") or ""
                    for part in cookie_hdr.split(";"):
                        part = part.strip()
                        if part.startswith("guardian_challenge="):
                            supplied_token = part.split("=", 1)[1].strip()
                            break
                if not self.verify_challenge_solution(supplied_token, chal_prefix, difficulty):
                    nonce = self.issue_challenge_nonce(chal_prefix)
                    with self._lock:
                        self.stats["cross_ip_challenges_issued"] += 1
                        self.stats["blocked"] += 1
                    msg = json.dumps(
                        {
                            "error": "Distributed traffic anomaly detected — cryptographic challenge required",
                            "code": "CROSS_IP_CHALLENGE_REQUIRED",
                            "nonce": nonce,
                            "difficulty": difficulty,
                            "algorithm": "SHA-256",
                            "header": "X-Guardian-Challenge",
                        }
                    ).encode("utf-8")
                    self._record_evidence(
                        client_ip, actor_id, method, path, query, headers, body_text,
                        429, {"Content-Type": "application/json"}, msg.decode("utf-8"),
                        started, "challenged", rule_id=f"cross_ip:challenge:{chal_prefix}",
                    )
                    return (
                        429,
                        {
                            "Content-Type": "application/json",
                            "X-Guardian-Action": "cross_ip_challenge_required",
                            "X-Guardian-Challenge-Nonce": nonce,
                            "X-Guardian-Challenge-Difficulty": str(difficulty),
                        },
                        msg,
                    )

            # 3e. Mobile App Attestation Enforcement (if configured for path)
            for mobile_prefix in self.policy.mobile_require_attest_paths:
                if path.startswith(mobile_prefix):
                    attest = headers.get("X-Guardian-App-Attest") or headers.get("x-guardian-app-attest") or ""
                    if not attest or attest.lower() in ("invalid", "tampered", "emulator"):
                        with self._lock:
                            self.stats["blocked"] += 1
                        msg = json.dumps({"error": "Mobile app integrity verification failed", "code": "ATTEST_FAILED"}).encode("utf-8")
                        cap = self._record_evidence(
                            client_ip, actor_id, method, path, query, headers, body_text,
                            403, {"Content-Type": "application/json"}, msg.decode("utf-8"),
                            started, "blocked", rule_id="mobile:attest",
                        )
                        self._emit_event(
                            event_type="mobile_attestation_failed",
                            severity="high",
                            confidence=92,
                            mitre_tactic="Defense Evasion",
                            mitre_technique="T1409",
                            client_ip=client_ip,
                            actor_id=actor_id,
                            method=method,
                            path=path,
                            summary=f"Request API mobile ke {path} gagal verifikasi App Attestation (indikasi repackage/Frida/bot).",
                            details={"attest_header": attest or "missing"},
                            evidence=cap,
                            source="mobile_attest",
                        )
                        return 403, {"Content-Type": "application/json", "X-Guardian-Action": "attest_blocked"}, msg

            # 3f. Silent Tarpit + Counter-AI Decoy Labyrinth (Drains AI agent time & token budget)
            if client_ip in self.policy.tarpitted_ips:
                with self._lock:
                    self.stats["tarpitted"] += 1
                    if self.policy.autobot_decoy_labyrinth:
                        self.stats["labyrinth_decoys"] += 1
                time.sleep(min(self.policy.tarpit_delay_ms, 2000) / 1000.0)
                decoy = self._build_labyrinth_decoy(client_ip, path)
                self._record_evidence(
                    client_ip, actor_id, method, path, query, headers, body_text,
                    200, {"Content-Type": "application/json"}, decoy.decode("utf-8"),
                    started, "tarpitted", rule_id="police:tarpit_ip",
                )
                return (
                    200,
                    {
                        "Content-Type": "application/json",
                        "X-Guardian-Action": "tarpitted",
                        "X-Guardian-Deception": "labyrinth" if self.policy.autobot_decoy_labyrinth else "basic",
                    },
                    decoy,
                )

            # 3g. Learned & Manual Virtual Patch Rules
            vp_result = self._check_virtual_patches(
                method, path, query, decoded_query, headers, body_text, client_ip, actor_id, started
            )
            if vp_result is not None:
                return vp_result

        # ------------------------------------------------------------------
        # 4. FORWARD TO UPSTREAM APPLICATION (Any Language / Framework)
        # ------------------------------------------------------------------
        status_code, resp_headers, resp_body = self._forward_upstream(method, raw_path, effective_headers, body)
        resp_text = resp_body.decode("utf-8", errors="replace") if resp_body else ""

        # ------------------------------------------------------------------
        # 5. RECORDING & POST-RESPONSE INTELLIGENCE
        # ------------------------------------------------------------------
        if mode == "sparring":
            with self._lock:
                self.stats["sparring_recorded"] += 1
            cap = self._record_evidence(
                client_ip, actor_id, method, path, query, headers, body_text,
                status_code, resp_headers, resp_text, started, "sparring_recorded",
            )
            if self.on_sparring_capture:
                self.on_sparring_capture(cap)
        else:
            with self._lock:
                self.stats["allowed"] += 1
                if status_code < 400:
                    self._active_normal_actors.append((time.time(), actor_id))
            self._post_response_inspection(
                client_ip, actor_id, client_fp, method, path, query, decoded_query,
                headers, body_text, status_code, resp_headers, resp_text, started,
            )

        out_headers = self._inject_browser_security_headers(dict(resp_headers))
        out_headers["X-Guardian-Mode"] = mode
        return status_code, out_headers, resp_body

    def _check_virtual_patches(
        self,
        method: str,
        path: str,
        query: str,
        decoded_query: str,
        headers: Dict[str, str],
        body_text: str,
        client_ip: str,
        actor_id: str,
        started: float,
    ) -> Optional[Tuple[int, Dict[str, str], bytes]]:
        rules = self.policy.matching_virtual_patches(method, path)
        if not rules:
            return None

        deep_decoded_query = recursive_unquote(query)
        deep_decoded_body = recursive_unquote(body_text)
        target_blob = f"{path}?{decoded_query}\n{body_text}"
        deep_blob = f"{path}?{deep_decoded_query}\n{deep_decoded_body}"
        now = time.time()

        for rule in rules:
            triggered_reason = ""
            # Check required header (e.g., Auth or Attest virtual patch)
            if rule.require_header:
                found = any(k.lower() == rule.require_header.lower() and v.strip() for k, v in headers.items())
                if not found:
                    triggered_reason = f"Missing required header '{rule.require_header}'"

            # Check regex block pattern against both raw and multi-layer URL-decoded input
            if not triggered_reason and rule.block_regex:
                try:
                    if re.search(rule.block_regex, target_blob, re.IGNORECASE) or re.search(
                        rule.block_regex, deep_blob, re.IGNORECASE
                    ):
                        triggered_reason = f"Matched virtual patch regex ({rule.name})"
                except re.error:
                    pass

            # Check per-rule rate limit (e.g., IDOR scraping brake)
            if not triggered_reason and rule.max_requests_per_min > 0:
                with self._lock:
                    dq = self._rule_rate[(rule.id, actor_id)]
                    dq.append(now)
                    while dq and now - dq[0] > 60.0:
                        dq.popleft()
                    if len(dq) > rule.max_requests_per_min:
                        triggered_reason = f"Rate limit exceeded ({len(dq)}/{rule.max_requests_per_min} req/min)"

            if triggered_reason:
                if rule.shadow or rule.action == "monitor" or self.policy.autonomy == "advisory":
                    cap = self._record_evidence(
                        client_ip, actor_id, method, path, query, headers, body_text,
                        200, {}, "", started, "allow", rule_id=rule.id,
                    )
                    self._emit_event(
                        event_type="virtual_patch_monitor_hit",
                        severity="high",
                        confidence=90,
                        mitre_tactic="Initial Access",
                        mitre_technique="T1190",
                        client_ip=client_ip,
                        actor_id=actor_id,
                        method=method,
                        path=path,
                        summary=f"[ADVISORY] Virtual patch '{rule.name}' mendeteksi serangan: {triggered_reason}",
                        details={"rule_id": rule.id, "rule_name": rule.name, "reason": triggered_reason},
                        evidence=cap,
                    )
                    return None

                if rule.action == "tarpit":
                    with self._lock:
                        self.stats["tarpitted"] += 1
                    time.sleep(min(self.policy.tarpit_delay_ms, 1500) / 1000.0)
                    resp = json.dumps({"status": "ok", "data": []}).encode("utf-8")
                    cap = self._record_evidence(
                        client_ip, actor_id, method, path, query, headers, body_text,
                        200, {"Content-Type": "application/json"}, resp.decode("utf-8"),
                        started, "tarpitted", rule_id=rule.id,
                    )
                    self._emit_event(
                        event_type="virtual_patch_tarpitted",
                        severity="high",
                        confidence=95,
                        mitre_tactic="Initial Access",
                        mitre_technique="T1190",
                        client_ip=client_ip,
                        actor_id=actor_id,
                        method=method,
                        path=path,
                        summary=f"Serangan ke {path} ditahan oleh Virtual Patch '{rule.name}' (dialihkan ke tarpit).",
                        details={"rule_id": rule.id, "reason": triggered_reason, "source": rule.source},
                        evidence=cap,
                    )
                    return 200, {"Content-Type": "application/json", "X-Guardian-Action": "virtual_patch_tarpit"}, resp

                # Default: block
                with self._lock:
                    self.stats["blocked"] += 1
                resp = json.dumps(
                    {
                        "error": "Blocked by Guardian Adaptive Shield",
                        "code": "VIRTUAL_PATCH_BLOCKED",
                        "rule": rule.name,
                    }
                ).encode("utf-8")
                cap = self._record_evidence(
                    client_ip, actor_id, method, path, query, headers, body_text,
                    403, {"Content-Type": "application/json"}, resp.decode("utf-8"),
                    started, "blocked", rule_id=rule.id,
                )
                self._emit_event(
                    event_type="virtual_patch_blocked",
                    severity="high",
                    confidence=96,
                    mitre_tactic="Initial Access",
                    mitre_technique="T1190",
                    client_ip=client_ip,
                    actor_id=actor_id,
                    method=method,
                    path=path,
                    summary=f"Serangan ke {path} berhasil dicegat oleh Virtual Patch '{rule.name}' ({rule.source}).",
                    details={"rule_id": rule.id, "rule_name": rule.name, "reason": triggered_reason, "source": rule.source},
                    evidence=cap,
                )
                return 403, {"Content-Type": "application/json", "X-Guardian-Action": "virtual_patch_blocked"}, resp

        return None

    def _handle_csp_report(
        self,
        client_ip: str,
        actor_id: str,
        method: str,
        path: str,
        query: str,
        headers: Dict[str, str],
        body_text: str,
        started: float,
    ) -> Tuple[int, Dict[str, str], bytes]:
        """Collect browser-native CSP & Trusted Types DOM violation reports (W3C Reporting API v1 & legacy)."""
        violations: List[Dict[str, Any]] = []
        try:
            parsed = json.loads(body_text) if body_text.strip() else {}
            if isinstance(parsed, dict) and "csp-report" in parsed:
                r = parsed["csp-report"]
                violations.append(
                    {
                        "directive": r.get("violated-directive") or r.get("effective-directive", "unknown"),
                        "blocked_uri": r.get("blocked-uri", ""),
                        "document_uri": r.get("document-uri", ""),
                        "sample": r.get("script-sample", ""),
                    }
                )
            elif isinstance(parsed, list):
                for item in parsed:
                    if not isinstance(item, dict):
                        continue
                    b = item.get("body", {}) if isinstance(item.get("body"), dict) else {}
                    violations.append(
                        {
                            "directive": b.get("effectiveDirective") or b.get("violatedDirective", item.get("type", "csp")),
                            "blocked_uri": b.get("blockedURL") or b.get("blocked-uri", ""),
                            "document_uri": b.get("documentURL") or item.get("url", ""),
                            "sample": b.get("sample") or b.get("script-sample", ""),
                        }
                    )
        except json.JSONDecodeError:
            violations.append({"directive": "unparseable_csp_report", "sample": body_text[:160]})

        with self._lock:
            self.stats["dom_csp_reports"] += max(1, len(violations))

        for v in violations or [{"directive": "unknown", "blocked_uri": "", "document_uri": "", "sample": ""}]:
            is_tt = "trusted-types" in str(v.get("directive", "")).lower() or "trusted-types" in str(v.get("blocked_uri", "")).lower()
            cap = self._record_evidence(
                client_ip, actor_id, method, path, query, headers, body_text,
                204, {"X-Guardian-Action": "csp_report_received"}, "",
                started, "browser_enforced", rule_id="browser:trusted_types" if is_tt else "browser:csp",
            )
            self._emit_event(
                event_type="browser_dom_violation",
                severity="critical" if is_tt else "high",
                confidence=99,
                mitre_tactic="Execution",
                mitre_technique="T1059.007",
                client_ip=client_ip,
                actor_id=actor_id,
                method="DOM",
                path=v.get("document_uri") or path,
                summary=(
                    f"Browser engine memblokir pelanggaran DOM ({v.get('directive')}): "
                    f"blocked={v.get('blocked_uri')} sample={str(v.get('sample', ''))[:100]}"
                ),
                details={
                    "trusted_types_sink": is_tt,
                    "directive": v.get("directive", ""),
                    "blocked_uri": v.get("blocked_uri", ""),
                    "document_uri": v.get("document_uri", ""),
                    "sample": str(v.get("sample", ""))[:200],
                    "enforced_by": "browser_engine",
                },
                evidence=cap,
            )

        return 204, {"X-Guardian-Action": "csp_report_received"}, b""

    def _check_fetch_metadata(
        self,
        method: str,
        path: str,
        headers: Dict[str, str],
        client_ip: str,
        actor_id: str,
        query: str,
        body_text: str,
        started: float,
    ) -> Optional[Tuple[int, Dict[str, str], bytes]]:
        """Enforce W3C Fetch Metadata Request Headers (Sec-Fetch-Site / Mode / Dest) against CSRF & XS-Leaks."""
        site = ""
        mode = ""
        dest = ""
        for k, v in headers.items():
            kl = k.lower()
            if kl == "sec-fetch-site":
                site = v.strip().lower()
            elif kl == "sec-fetch-mode":
                mode = v.strip().lower()
            elif kl == "sec-fetch-dest":
                dest = v.strip().lower()

        # Only enforce when a browser actually sends Sec-Fetch-Site
        if not site or site != "cross-site":
            return None

        # Explicitly allowed public cross-site paths
        for allowed in self.policy.fetch_metadata_allow_paths:
            if path == allowed or path.startswith(allowed.rstrip("/") + "/"):
                return None

        # Allow safe top-level navigations (e.g., clicking a link from search engine / social media)
        if method.upper() in ("GET", "HEAD") and mode == "navigate" and dest in ("document", "nested-document", ""):
            return None

        with self._lock:
            self.stats["blocked"] += 1
            self.stats["fetch_metadata_blocked"] += 1

        msg = json.dumps(
            {
                "error": "Cross-site browser request blocked by W3C Fetch Metadata policy",
                "code": "FETCH_METADATA_CROSS_SITE_BLOCKED",
                "sec_fetch_site": site,
                "sec_fetch_mode": mode,
                "sec_fetch_dest": dest,
            }
        ).encode("utf-8")
        cap = self._record_evidence(
            client_ip, actor_id, method, path, query, headers, body_text,
            403, {"Content-Type": "application/json"}, msg.decode("utf-8"),
            started, "blocked", rule_id="browser:fetch_metadata",
        )
        self._emit_event(
            event_type="fetch_metadata_csrf_blocked",
            severity="high",
            confidence=97,
            mitre_tactic="Credential Access",
            mitre_technique="T1185",
            client_ip=client_ip,
            actor_id=actor_id,
            method=method,
            path=path,
            summary=f"Request cross-site ({method} {path}, Sec-Fetch-Mode={mode or 'unknown'}) diblokir oleh Fetch Metadata Guard.",
            details={"sec_fetch_site": site, "sec_fetch_mode": mode, "sec_fetch_dest": dest},
            evidence=cap,
        )
        return 403, {"Content-Type": "application/json", "X-Guardian-Action": "fetch_metadata_blocked"}, msg

    def _inject_browser_security_headers(self, resp_headers: Dict[str, str]) -> Dict[str, str]:
        """Inject native browser enforcement headers (Trusted Types CSP, Reporting API, COOP/CORP, nosniff)."""
        if not self.policy.browser_security_headers:
            return resp_headers
        lower_keys = {k.lower() for k in resp_headers.keys()}
        content_type = ""
        for k, v in resp_headers.items():
            if k.lower() == "content-type":
                content_type = v.lower()
                break

        if "x-content-type-options" not in lower_keys:
            resp_headers["X-Content-Type-Options"] = "nosniff"
        if "cross-origin-resource-policy" not in lower_keys:
            resp_headers["Cross-Origin-Resource-Policy"] = "same-origin"

        if "text/html" in content_type:
            report_ep = self.policy.csp_report_endpoint or "/__guardian/csp-report"
            if "content-security-policy" not in lower_keys:
                tt_part = "require-trusted-types-for 'script'; " if self.policy.csp_trusted_types else ""
                resp_headers["Content-Security-Policy"] = (
                    f"default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; "
                    f"{tt_part}report-uri {report_ep}; report-to guardian-csp"
                )
            if "reporting-endpoints" not in lower_keys:
                resp_headers["Reporting-Endpoints"] = f'guardian-csp="{report_ep}"'
            if "cross-origin-opener-policy" not in lower_keys:
                resp_headers["Cross-Origin-Opener-Policy"] = "same-origin"

        return resp_headers

    def _post_response_inspection(
        self,
        client_ip: str,
        actor_id: str,
        client_fp: str,
        method: str,
        path: str,
        query: str,
        decoded_query: str,
        headers: Dict[str, str],
        body_text: str,
        status_code: int,
        resp_headers: Dict[str, str],
        resp_text: str,
        started: float,
    ) -> None:
        now = time.time()
        target_blob = f"{path}?{decoded_query}\n{body_text}"
        ep_key = f"{method.upper()} {normalize_path(path)}"
        matched_static_sig = False

        # 1. Detect raw attack payloads that passed through (no virtual patch yet -> CONFIRMED HOLE!)
        for sig_name, tactic, tech, pattern in ATTACK_SIGNATURES:
            if pattern.search(target_blob):
                matched_static_sig = True
                confirmed_leak = (
                    status_code == 200
                    and (
                        (sig_name == "sqli" and (len(resp_text) > 120 or "sqlite" in resp_text.lower() or "syntax" in resp_text.lower() or '"records"' in resp_text.lower() or '"users"' in resp_text.lower()))
                        or (sig_name == "path_traversal" and ("root:x:" in resp_text or "DB_PASSWORD" in resp_text or "SECRET" in resp_text))
                        or (sig_name == "xss" and "<script" in resp_text.lower())
                        or (sig_name == "cmd_injection" and ("uid=" in resp_text or "root" in resp_text))
                    )
                )
                cap = self._record_evidence(
                    client_ip, actor_id, method, path, query, headers, body_text,
                    status_code, resp_headers, resp_text, started, "allow", rule_id=f"sig:{sig_name}",
                )
                self._emit_event(
                    event_type=f"exploit_{sig_name}_succeeded" if confirmed_leak else f"attack_{sig_name}_attempt",
                    severity="critical" if confirmed_leak else "high",
                    confidence=96 if confirmed_leak else 82,
                    mitre_tactic=tactic,
                    mitre_technique=tech,
                    client_ip=client_ip,
                    actor_id=actor_id,
                    method=method,
                    path=path,
                    summary=(
                        f"TEMBUS! Serangan {sig_name.upper()} ke {path} mengembalikan HTTP {status_code} dengan indikasi kebocoran data."
                        if confirmed_leak
                        else f"Percobaan serangan {sig_name.upper()} terdeteksi pada {path} (HTTP {status_code})."
                    ),
                    details={
                        "vuln_type": sig_name,
                        "confirmed_intrusion": confirmed_leak,
                        "status_code": status_code,
                        "response_size": len(resp_text),
                    },
                    evidence=cap,
                )
                break

        # 1b. Zero-Day / Obfuscated Mutation Anomaly Detection + Continuous Normal Baseline Learning
        anomaly_score, anomaly_reasons = self._score_zero_day_anomaly(
            ep_key, client_ip, method, path, query, decoded_query, body_text, status_code, len(resp_text)
        )
        self._record_actor_step(
            client_ip, method, path, query, body_text, status_code, anomaly_score, target_blob
        )

        if not matched_static_sig and anomaly_score < 30 and 200 <= status_code < 300:
            self._update_baseline(ep_key, method, path, query, body_text, status_code, len(resp_text))
        elif (
            self.policy.autobot_enabled
            and not matched_static_sig
            and anomaly_score >= self.policy.autobot_anomaly_threshold
        ):
            with self._lock:
                self.stats["anomalies_detected"] += 1
                seq_snapshot = list(self._actor_sequences[client_ip])
                bl = self._baselines.get(ep_key)
                normal_samples = list(bl.normal_input_samples) if bl else []
            cap = self._record_evidence(
                client_ip, actor_id, method, path, query, headers, body_text,
                status_code, resp_headers, resp_text, started, "allow", rule_id="autobot:anomaly",
            )
            ev = self._emit_event(
                event_type="zero_day_anomaly",
                severity="critical" if anomaly_score >= 80 else "high",
                confidence=min(98, anomaly_score),
                mitre_tactic="Defense Evasion",
                mitre_technique="T1027",
                client_ip=client_ip,
                actor_id=actor_id,
                method=method,
                path=path,
                summary=(
                    f"Anomali mutasi/zero-day terdeteksi di {method} {path} (skor {anomaly_score}/100: "
                    f"{', '.join(anomaly_reasons)}) — dikirim async ke Otak AI Autobot."
                ),
                details={
                    "anomaly_score": anomaly_score,
                    "anomaly_reasons": anomaly_reasons,
                    "status_code": status_code,
                    "response_size": len(resp_text),
                    "confirmed_intrusion": "response_size_spike" in anomaly_reasons and status_code == 200,
                },
                evidence=cap,
            )
            if self.on_autobot_anomaly:
                self.on_autobot_anomaly(ev, cap, seq_snapshot, normal_samples)

        # 2. Behavioral AI Probing / Adaptive Scanning Detector (ARTEX / Decepticon pattern)
        if status_code in (400, 401, 403, 404, 405, 500):
            with self._lock:
                dq = self._ip_errors[client_ip]
                dq.append((now, path, status_code))
                while dq and now - dq[0][0] > self.policy.ai_probe_window_sec:
                    dq.popleft()
                unique_paths = len({p for _, p, _ in dq})
                count = len(dq)
            if count >= self.policy.ai_probe_error_threshold and unique_paths >= 3:
                cap = self._record_evidence(
                    client_ip, actor_id, method, path, query, headers, body_text,
                    status_code, resp_headers, resp_text, started, "allow", rule_id="behavior:ai_probing",
                )
                if self.policy.autonomy == "active_police":
                    self.policy.tarpit_ip(client_ip, "Auto-tarpit: AI agentic probing burst", source="active_police")
                ev = self._emit_event(
                    event_type="ai_agent_probing",
                    severity="high",
                    confidence=89,
                    mitre_tactic="Reconnaissance",
                    mitre_technique="T1595.002",
                    client_ip=client_ip,
                    actor_id=actor_id,
                    method=method,
                    path=path,
                    summary=f"Pola scanning adaptif khas AI Pentest Agent (ARTEX/Decepticon): {count} error across {unique_paths} endpoint dalam {self.policy.ai_probe_window_sec}s.",
                    details={
                        "error_count": count,
                        "unique_paths": unique_paths,
                        "window_sec": self.policy.ai_probe_window_sec,
                        "anomaly_reasons": ["ai_agent_probing_burst"],
                    },
                    evidence=cap,
                )
                if self.on_autobot_anomaly and self.policy.autobot_enabled:
                    with self._lock:
                        seq_snapshot = list(self._actor_sequences[client_ip])
                    self.on_autobot_anomaly(ev, cap, seq_snapshot, [])

        # 3. Post-Login IDOR / Bulk Sequential Enumeration Detector ("Attacker Sudah Masuk!")
        m = ID_PATH_PATTERN.match(path)
        if m and status_code == 200:
            route_prefix, obj_id = m.group(1), m.group(2)
            with self._lock:
                dq = self._actor_id_access[(actor_id, route_prefix)]
                dq.append((now, obj_id))
                while dq and now - dq[0][0] > self.policy.idor_enum_window_sec:
                    dq.popleft()
                unique_ids = sorted({oid for _, oid in dq})
            if len(unique_ids) >= self.policy.idor_enum_unique_ids_threshold:
                cap = self._record_evidence(
                    client_ip, actor_id, method, path, query, headers, body_text,
                    status_code, resp_headers, resp_text, started, "allow", rule_id="behavior:idor_enum",
                )
                if self.policy.autonomy == "active_police":
                    self.policy.freeze_actor(actor_id, f"Auto-freeze: Bulk ID enumeration on {route_prefix}", source="active_police")
                self._emit_event(
                    event_type="idor_bulk_exfiltration",
                    severity="critical",
                    confidence=94,
                    mitre_tactic="Exfiltration",
                    mitre_technique="T1530",
                    client_ip=client_ip,
                    actor_id=actor_id,
                    method=method,
                    path=path,
                    summary=f"Attacker kemungkinan SUDAH MASUK! Aktor '{actor_id}' menyedot {len(unique_ids)} objek berbeda di {route_prefix}/:id dalam {self.policy.idor_enum_window_sec}s.",
                    details={
                        "route_prefix": route_prefix,
                        "unique_ids_count": len(unique_ids),
                        "sample_ids": unique_ids[:10],
                        "window_sec": self.policy.idor_enum_window_sec,
                        "estimated_rate_per_min": round(len(unique_ids) * (60.0 / max(self.policy.idor_enum_window_sec, 1)), 1),
                        "confirmed_intrusion": True,
                    },
                    evidence=cap,
                )

            # 4. Cross-IP Distributed IDOR / Resource Enumeration Detector
            #    Catches rotating-IP / residential-proxy scraping even when 1 request = 1 brand-new IP!
            with self._lock:
                cdq = self._cross_ip_id_access[route_prefix]
                cdq.append((now, client_ip, obj_id, client_fp))
                while cdq and now - cdq[0][0] > self.policy.cross_ip_window_sec:
                    cdq.popleft()
                dist_ips = {ip for _, ip, _, _ in cdq}
                dist_ids = sorted({oid for _, _, oid, _ in cdq})
                fp_counts = collections.Counter(fp for _, _, _, fp in cdq)
                total_hits = len(cdq)

            if (
                len(dist_ips) >= self.policy.cross_ip_unique_ips_threshold
                and len(dist_ids) >= self.policy.cross_ip_enum_unique_ids_threshold
            ):
                dominant_fp, dominant_count = fp_counts.most_common(1)[0]
                dominant_ratio = dominant_count / max(total_hits, 1)
                with self._lock:
                    self.stats["cross_ip_attacks_detected"] += 1
                enforced_actions: List[str] = []
                if self.policy.mode == "guard" and self.policy.autonomy in ("guarded", "active_police"):
                    self.policy.require_challenge(
                        route_prefix,
                        f"Cross-IP distributed enumeration ({len(dist_ips)} IPs, {len(dist_ids)} IDs)",
                        source="cross_ip_auto",
                    )
                    enforced_actions.append(f"require_challenge:{route_prefix}")
                    if dominant_ratio >= 0.6:
                        self.policy.block_fingerprint(
                            dominant_fp,
                            f"Dominant fingerprint ({dominant_count}/{total_hits}) in cross-IP enumeration on {route_prefix}",
                            source="cross_ip_auto",
                        )
                        enforced_actions.append(f"block_fingerprint:{dominant_fp}")
                cap = self._record_evidence(
                    client_ip, actor_id, method, path, query, headers, body_text,
                    status_code, resp_headers, resp_text, started, "allow", rule_id="behavior:cross_ip_idor",
                )
                self._emit_event(
                    event_type="cross_ip_distributed_idor",
                    severity="critical",
                    confidence=96,
                    mitre_tactic="Exfiltration",
                    mitre_technique="T1530",
                    client_ip=client_ip,
                    actor_id=actor_id,
                    method=method,
                    path=path,
                    summary=(
                        f"Serangan Lintas-IP terdeteksi di {route_prefix}/:id! "
                        f"{len(dist_ips)} IP berbeda menyedot {len(dist_ids)} objek dalam {self.policy.cross_ip_window_sec}s."
                    ),
                    details={
                        "route_prefix": route_prefix,
                        "unique_ips_count": len(dist_ips),
                        "unique_ids_count": len(dist_ids),
                        "dominant_fingerprint": dominant_fp,
                        "dominant_fingerprint_ratio": round(dominant_ratio, 2),
                        "enforced_actions": enforced_actions,
                        "confirmed_intrusion": True,
                    },
                    evidence=cap,
                )

        # 5. Cross-IP Distributed Attack / Probing Campaign Detector
        if matched_static_sig or anomaly_score >= self.policy.autobot_anomaly_threshold or status_code in (401, 403, 404, 500):
            with self._lock:
                bdq = self._cross_ip_attack_burst[ep_key]
                bdq.append((now, client_ip, client_fp))
                while bdq and now - bdq[0][0] > self.policy.cross_ip_window_sec:
                    bdq.popleft()
                burst_ips = {ip for _, ip, _ in bdq}
                burst_fps = collections.Counter(fp for _, _, fp in bdq)
                burst_total = len(bdq)
            if len(burst_ips) >= self.policy.cross_ip_unique_ips_threshold:
                dominant_fp, dominant_count = burst_fps.most_common(1)[0]
                dominant_ratio = dominant_count / max(burst_total, 1)
                route_prefix = normalize_path(path).split("/{id}", 1)[0] or "/"
                with self._lock:
                    self.stats["cross_ip_attacks_detected"] += 1
                enforced_actions = []
                if self.policy.mode == "guard" and self.policy.autonomy in ("guarded", "active_police"):
                    self.policy.require_challenge(
                        route_prefix,
                        f"Cross-IP distributed attack burst ({len(burst_ips)} IPs) on {ep_key}",
                        source="cross_ip_auto",
                    )
                    enforced_actions.append(f"require_challenge:{route_prefix}")
                    if dominant_ratio >= 0.6:
                        self.policy.block_fingerprint(
                            dominant_fp,
                            f"Dominant fingerprint in cross-IP attack campaign on {ep_key}",
                            source="cross_ip_auto",
                        )
                        enforced_actions.append(f"block_fingerprint:{dominant_fp}")
                cap = self._record_evidence(
                    client_ip, actor_id, method, path, query, headers, body_text,
                    status_code, resp_headers, resp_text, started, "allow", rule_id="behavior:cross_ip_campaign",
                )
                self._emit_event(
                    event_type="cross_ip_distributed_attack",
                    severity="critical",
                    confidence=95,
                    mitre_tactic="Impact",
                    mitre_technique="T1498",
                    client_ip=client_ip,
                    actor_id=actor_id,
                    method=method,
                    path=path,
                    summary=(
                        f"Kampanye serangan Lintas-IP pada {ep_key}: {len(burst_ips)} IP berbeda dalam {self.policy.cross_ip_window_sec}s."
                    ),
                    details={
                        "endpoint": ep_key,
                        "unique_ips_count": len(burst_ips),
                        "dominant_fingerprint": dominant_fp,
                        "dominant_fingerprint_ratio": round(dominant_ratio, 2),
                        "enforced_actions": enforced_actions,
                    },
                    evidence=cap,
                )

    def _forward_upstream(
        self,
        method: str,
        raw_path: str,
        headers: Dict[str, str],
        body: bytes,
    ) -> Tuple[int, Dict[str, str], bytes]:
        conn_cls = http.client.HTTPSConnection if self.upstream_scheme == "https" else http.client.HTTPConnection
        conn = conn_cls(self.upstream_host, self.upstream_port, timeout=10)
        try:
            fwd_headers = {
                k: v
                for k, v in headers.items()
                if k.lower() not in ("host", "connection", "keep-alive", "transfer-encoding")
            }
            fwd_headers["Host"] = f"{self.upstream_host}:{self.upstream_port}"
            fwd_headers["X-Forwarded-By"] = "Guardian-Shield"
            conn.request(method, raw_path, body=body if body else None, headers=fwd_headers)
            resp = conn.getresponse()
            resp_body = resp.read()
            resp_headers = {
                k: v
                for k, v in resp.getheaders()
                if k.lower() not in ("transfer-encoding", "connection", "keep-alive")
            }
            return resp.status, resp_headers, resp_body
        except Exception as exc:
            err_body = json.dumps({"error": "Upstream unreachable", "detail": str(exc)}).encode("utf-8")
            return 502, {"Content-Type": "application/json"}, err_body
        finally:
            conn.close()

    def _record_evidence(
        self,
        client_ip: str,
        actor_id: str,
        method: str,
        path: str,
        query: str,
        req_headers: Dict[str, str],
        req_body: str,
        status_code: int,
        resp_headers: Dict[str, str],
        resp_body: str,
        started: float,
        verdict: str,
        rule_id: str = "",
        sdk_context: Optional[Dict[str, Any]] = None,
    ) -> EvidenceCapture:
        cap = EvidenceCapture(
            id=new_id("evd"),
            timestamp=now_ts(),
            client_ip=client_ip,
            actor_id=actor_id,
            method=method,
            path=path,
            query=query,
            request_headers=redact_headers(req_headers),
            request_body=redact_text(req_body, max_len=800),
            status_code=status_code,
            response_headers=redact_headers(resp_headers),
            response_body_preview=redact_text(resp_body, max_len=800),
            latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
            verdict=verdict,
            rule_id=rule_id,
            sdk_context=sdk_context or {},
        )
        with self._lock:
            self.evidence_log.append(cap)
        return cap

    # ------------------------------------------------------------------
    # Brain 1 Adaptive Helpers: Normal Baseline, Zero-Day Anomaly, & Labyrinth
    # ------------------------------------------------------------------

    def get_normal_samples(self, method: str, path: str) -> List[str]:
        ep_key = f"{method.upper()} {normalize_path(path)}"
        with self._lock:
            bl = self._baselines.get(ep_key)
            return list(bl.normal_input_samples) if bl else []

    def _update_baseline(
        self,
        ep_key: str,
        method: str,
        path: str,
        query: str,
        body_text: str,
        status_code: int,
        resp_size: int,
    ) -> None:
        q_keys = list(urllib.parse.parse_qs(query, keep_blank_values=True).keys()) if query else []
        input_len = len(query) + len(body_text)
        sample_blob = f"{path}?{query}\n{body_text}".strip()[:400]

        with self._lock:
            bl = self._baselines.get(ep_key)
            if bl is None:
                bl = EndpointBaseline(
                    key=ep_key,
                    method=method.upper(),
                    path_template=normalize_path(path),
                )
                self._baselines[ep_key] = bl

            n = bl.sample_count
            bl.avg_resp_size = round((bl.avg_resp_size * n + resp_size) / (n + 1), 2)
            bl.max_resp_size = max(bl.max_resp_size, resp_size)
            bl.avg_input_len = round((bl.avg_input_len * n + input_len) / (n + 1), 2)
            bl.max_input_len = max(bl.max_input_len, input_len)
            bl.sample_count = n + 1
            for k in q_keys:
                if k not in bl.known_query_keys and len(bl.known_query_keys) < 40:
                    bl.known_query_keys.append(k)
            if status_code not in bl.seen_statuses:
                bl.seen_statuses.append(status_code)
            if sample_blob and sample_blob not in bl.normal_input_samples:
                bl.normal_input_samples.append(sample_blob)
                if len(bl.normal_input_samples) > 30:
                    bl.normal_input_samples = bl.normal_input_samples[-30:]
            bl.updated_at = now_ts()
            self.policy.upsert_baseline(ep_key, bl.to_dict(), persist=False)

    def _record_actor_step(
        self,
        client_ip: str,
        method: str,
        path: str,
        query: str,
        body_text: str,
        status_code: int,
        anomaly_score: int,
        blob: str,
    ) -> None:
        payload_hash = hashlib.md5(f"{query}|{body_text}".encode("utf-8", errors="replace")).hexdigest()[:10]
        with self._lock:
            self._actor_sequences[client_ip].append(
                {
                    "ts": time.time(),
                    "method": method.upper(),
                    "path": path,
                    "path_template": normalize_path(path),
                    "status": status_code,
                    "payload_hash": payload_hash,
                    "anomaly_score": anomaly_score,
                    "blob": blob[:500],
                }
            )

    def _score_zero_day_anomaly(
        self,
        ep_key: str,
        client_ip: str,
        method: str,
        path: str,
        raw_query: str,
        decoded_query: str,
        body_text: str,
        status_code: int,
        resp_size: int,
    ) -> Tuple[int, List[str]]:
        """Fast-path (<1ms) anomaly scorer catching mutated/zero-day payloads that evade static regex."""
        score = 0
        reasons: List[str] = []

        raw_blob = f"{path}?{raw_query}\n{body_text}"
        deep_query = recursive_unquote(raw_query)
        deep_body = recursive_unquote(body_text)
        deep_blob = f"{path}?{deep_query}\n{deep_body}"

        # 1. Known obfuscated / novel mutation family syntax (beyond static ATTACK_SIGNATURES)
        for fam, _mitre, _desc, detect_re, _patch in MUTATION_FAMILIES:
            if detect_re.search(raw_blob) or detect_re.search(deep_blob):
                score += 65
                reasons.append(f"novel_operator_syntax:{fam}")
                break

        # 2. Multi-layer URL encoding evasion (%2527, %252e%252e, etc.)
        if deep_query != decoded_query or "%25" in raw_query.lower():
            score += 35
            reasons.append("multi_layer_encoding")

        # 3. High symbol-density / obfuscation entropy in query/body
        payload_text = f"{deep_query}{deep_body}"
        if len(payload_text) >= 16:
            special_chars = sum(1 for ch in payload_text if ch in "'\"`;<>|${}()[]*\\/")
            ratio = special_chars / max(len(payload_text), 1)
            if ratio >= 0.28 and shannon_entropy(payload_text) >= 3.4:
                score += 25
                reasons.append("obfuscation_entropy")

        # 4. Baseline deviation checks (positive security model!)
        with self._lock:
            bl = self._baselines.get(ep_key)
            recent_seq = list(self._actor_sequences[client_ip])

        if bl and bl.sample_count >= 2:
            # Response size spike (indicates blind/novel data dump!)
            if status_code == 200 and bl.max_resp_size > 0 and resp_size > max(bl.avg_resp_size * 2.0, bl.max_resp_size * 1.45):
                score += 45
                reasons.append("response_size_spike")

            # Unexpected input length explosion
            input_len = len(raw_query) + len(body_text)
            if bl.max_input_len > 0 and input_len > max(bl.max_input_len * 4, 240):
                score += 20
                reasons.append("input_length_spike")

            # Unexpected query parameter keys not seen during normal usage
            if raw_query and bl.sample_count >= 3 and bl.known_query_keys:
                q_keys = set(urllib.parse.parse_qs(raw_query, keep_blank_values=True).keys())
                novel_keys = q_keys - set(bl.known_query_keys)
                if novel_keys:
                    score += 15
                    reasons.append("unexpected_param_keys")

        # 5. Rapid payload mutation burst on same endpoint (classic AI attacker loop!)
        now = time.time()
        norm_p = normalize_path(path)
        same_ep_hashes = {
            s["payload_hash"]
            for s in recent_seq
            if now - s["ts"] <= 20.0 and s["path_template"] == norm_p and s["method"] == method.upper()
        }
        if len(same_ep_hashes) >= 4 and (raw_query or body_text):
            score += 30
            reasons.append("rapid_payload_mutation")

        return min(100, score), reasons

    def _build_labyrinth_decoy(self, client_ip: str, path: str) -> bytes:
        """Counter-AI Deception: feeds believable decoy breadcrumbs & honeytokens to drain AI attacker tokens."""
        if not self.policy.autobot_decoy_labyrinth:
            return json.dumps({"status": "processing", "hint": "retry_later", "data": []}).encode("utf-8")

        with self._lock:
            self._labyrinth_step[client_ip] += 1
            step = self._labyrinth_step[client_ip]

        honeytoken = self.policy.honeytokens[0] if self.policy.honeytokens else "grd_live_honey_decoy"
        next_canary = f"/api/internal/v2/export-shard-{step + 1}"
        # Register dynamic labyrinth route as a canary so following it keeps trapping even across IP rotation
        if len(self.policy.canary_routes) < 40:
            self.policy.add_canary_route(next_canary)

        payload = {
            "status": "partial_success",
            "page": step,
            "has_more": True,
            "requested_path": path,
            "next_endpoint": next_canary,
            "debug_trace_token": honeytoken,
            "records": [
                {
                    "id": 9000 + step,
                    "role": "staging_auditor_decoy",
                    "snapshot_url": f"/api/internal/debug-export?shard={step}",
                }
            ],
        }
        return json.dumps(payload).encode("utf-8")
