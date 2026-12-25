"""Thread-safe, hot-reloadable Learned Immunity Policy & Runtime Containment Store."""

from __future__ import annotations

import ipaddress
import math
import json
import os
import re
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .models import VirtualPatchRule, new_id, now_ts


DEFAULT_TRUSTED_PROXIES = ["127.0.0.1", "::1"]
DEFAULT_MAX_BODY_BYTES = 1_048_576  # 1 MiB


DEFAULT_CANARY_ROUTES = [
    "/.env",
    "/.env.bak",
    "/.git/config",
    "/api/internal/debug-export",
    "/api/internal/config-dump",
    "/admin-backup",
    "/wp-login.php",
    "/phpinfo.php",
]

DEFAULT_HONEYTOKENS = [
    "grd_live_honey_9f8a7b6c5d4e3f2a1b0c",
    "AKIAIOSFODNN7GUARDIAN",
]


class PolicyStore:
    """Holds learned rules (from sparring) and live police containment state."""

    def __init__(self, policy_path: Optional[str] = None) -> None:
        self._lock = threading.RLock()
        self.policy_path = Path(policy_path) if policy_path else None
        self.mode: str = "guard"  # "sparring" | "guard"
        self.autonomy: str = "guarded"  # "advisory" | "guarded" | "active_police"
        self.version: int = 1
        self.updated_at: float = now_ts()

        # Learned & manual virtual patches
        self.virtual_patches: List[VirtualPatchRule] = []

        # Deception traps (anti-ARTEX / Decepticon)
        self.canary_routes: List[str] = list(DEFAULT_CANARY_ROUTES)
        self.honeytokens: List[str] = list(DEFAULT_HONEYTOKENS)
        self.tarpit_delay_ms: int = 1200

        # Behavioral thresholds
        self.ai_probe_window_sec: int = 20
        self.ai_probe_error_threshold: int = 6
        self.idor_enum_window_sec: int = 30
        self.idor_enum_unique_ids_threshold: int = 5
        self.mobile_require_attest_paths: List[str] = []

        # Production Hardening settings
        self.trusted_proxies: List[str] = list(DEFAULT_TRUSTED_PROXIES)
        self.max_body_bytes: int = DEFAULT_MAX_BODY_BYTES

        # Browser-Native DOM & Fetch Metadata Enforcement (MDN / W3C specs)
        self.browser_security_headers: bool = True
        self.csp_trusted_types: bool = True
        self.csp_report_endpoint: str = "/__guardian/csp-report"
        self.fetch_metadata_enforce: bool = True
        self.fetch_metadata_allow_paths: List[str] = []

        # RFC 6455 WebSocket Guard settings
        self.ws_allowed_origins: List[str] = []
        self.ws_enforce_same_origin: bool = True
        self.ws_max_frame_bytes: int = 262_144  # 256 KiB

        # Cross-IP / Distributed Attack Detection & Challenge settings
        self.cross_ip_window_sec: int = 30
        self.cross_ip_unique_ips_threshold: int = 5
        self.cross_ip_enum_unique_ids_threshold: int = 6
        self.cross_ip_challenge_difficulty: int = 3  # leading hex zeros for SHA-256 PoW

        # Autobot AI Adaptive Defense settings
        self.autobot_feedback: Dict[str, str] = {}
        self.routing_weights: Dict[str, float] = {}
        self.autobot_enabled: bool = True
        self.autobot_shadow_mode: bool = False  # When True in guarded mode, new AI rules start in monitor/shadow mode
        self.autobot_decoy_labyrinth: bool = True  # Counter-AI deception labyrinth for tarpitted agents
        self.autobot_max_auto_rules: int = 50
        self.autobot_anomaly_threshold: int = 55
        self.learned_baselines: Dict[str, Dict[str, Any]] = {}

        # Live Police Containment ("Police Line") state
        self.blocked_ips: Dict[str, Dict[str, Any]] = {}
        self.tarpitted_ips: Dict[str, Dict[str, Any]] = {}
        self.frozen_actors: Dict[str, Dict[str, Any]] = {}
        self.readonly_actors: Dict[str, Dict[str, Any]] = {}
        self.circuit_breakers: Dict[str, Dict[str, Any]] = {}  # path_prefix -> meta
        self.blocked_fingerprints: Dict[str, Dict[str, Any]] = {}  # fp_hash -> meta (cross-IP)
        self.challenge_routes: Dict[str, Dict[str, Any]] = {}  # path_prefix -> {reason, difficulty, source, at}

        if self.policy_path and self.policy_path.exists():
            self.load()

    def load(self) -> None:
        if not self.policy_path or not self.policy_path.exists():
            return
        with self._lock:
            raw = json.loads(self.policy_path.read_text(encoding="utf-8"))
            self.version = int(raw.get("version", self.version))
            self.mode = raw.get("mode", self.mode)
            self.autonomy = raw.get("autonomy", self.autonomy)
            self.updated_at = float(raw.get("updated_at", now_ts()))
            self.canary_routes = list(raw.get("canary_routes", DEFAULT_CANARY_ROUTES))
            self.honeytokens = list(raw.get("honeytokens", DEFAULT_HONEYTOKENS))
            self.tarpit_delay_ms = int(raw.get("tarpit_delay_ms", 1200))
            self.ai_probe_window_sec = int(raw.get("ai_probe_window_sec", 20))
            self.ai_probe_error_threshold = int(raw.get("ai_probe_error_threshold", 6))
            self.idor_enum_window_sec = int(raw.get("idor_enum_window_sec", 30))
            self.idor_enum_unique_ids_threshold = int(raw.get("idor_enum_unique_ids_threshold", 5))
            self.mobile_require_attest_paths = list(raw.get("mobile_require_attest_paths", []))
            if "trusted_proxies" in raw:
                self.trusted_proxies = list(raw.get("trusted_proxies", []))
            self.max_body_bytes = max(1024, int(raw.get("max_body_bytes", DEFAULT_MAX_BODY_BYTES)))
            self.browser_security_headers = bool(raw.get("browser_security_headers", True))
            self.csp_trusted_types = bool(raw.get("csp_trusted_types", True))
            self.csp_report_endpoint = str(raw.get("csp_report_endpoint", "/__guardian/csp-report"))
            self.fetch_metadata_enforce = bool(raw.get("fetch_metadata_enforce", True))
            self.fetch_metadata_allow_paths = list(raw.get("fetch_metadata_allow_paths", []))
            self.ws_allowed_origins = list(raw.get("ws_allowed_origins", []))
            self.ws_enforce_same_origin = bool(raw.get("ws_enforce_same_origin", True))
            self.ws_max_frame_bytes = max(1024, int(raw.get("ws_max_frame_bytes", 262_144)))
            self.cross_ip_window_sec = int(raw.get("cross_ip_window_sec", 30))
            self.cross_ip_unique_ips_threshold = int(raw.get("cross_ip_unique_ips_threshold", 5))
            self.cross_ip_enum_unique_ids_threshold = int(raw.get("cross_ip_enum_unique_ids_threshold", 6))
            self.cross_ip_challenge_difficulty = max(1, min(6, int(raw.get("cross_ip_challenge_difficulty", 3))))
            self.autobot_feedback = dict(raw.get("autobot_feedback", {}))
            self.routing_weights = dict(raw.get("routing_weights", {}))
            self.autobot_enabled = bool(raw.get("autobot_enabled", True))
            self.autobot_shadow_mode = bool(raw.get("autobot_shadow_mode", False))
            self.autobot_decoy_labyrinth = bool(raw.get("autobot_decoy_labyrinth", True))
            self.autobot_max_auto_rules = int(raw.get("autobot_max_auto_rules", 50))
            self.autobot_anomaly_threshold = int(raw.get("autobot_anomaly_threshold", 55))
            self.learned_baselines = dict(raw.get("learned_baselines", {}))
            self.virtual_patches = [
                VirtualPatchRule(**r) for r in raw.get("virtual_patches", [])
            ]
            self.blocked_ips = dict(raw.get("blocked_ips", {}))
            self.tarpitted_ips = dict(raw.get("tarpitted_ips", {}))
            self.frozen_actors = dict(raw.get("frozen_actors", {}))
            self.readonly_actors = dict(raw.get("readonly_actors", {}))
            self.circuit_breakers = dict(raw.get("circuit_breakers", {}))
            self.blocked_fingerprints = dict(raw.get("blocked_fingerprints", {}))
            self.challenge_routes = dict(raw.get("challenge_routes", {}))

    def save(self) -> None:
        if not self.policy_path:
            return
        with self._lock:
            self.policy_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.policy_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.snapshot(), indent=2), encoding="utf-8")
            os.replace(tmp, self.policy_path)

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "version": self.version,
                "mode": self.mode,
                "autonomy": self.autonomy,
                "updated_at": self.updated_at,
                "canary_routes": list(self.canary_routes),
                "honeytokens": list(self.honeytokens),
                "tarpit_delay_ms": self.tarpit_delay_ms,
                "ai_probe_window_sec": self.ai_probe_window_sec,
                "ai_probe_error_threshold": self.ai_probe_error_threshold,
                "idor_enum_window_sec": self.idor_enum_window_sec,
                "idor_enum_unique_ids_threshold": self.idor_enum_unique_ids_threshold,
                "mobile_require_attest_paths": list(self.mobile_require_attest_paths),
                "trusted_proxies": list(self.trusted_proxies),
                "max_body_bytes": self.max_body_bytes,
                "browser_security_headers": self.browser_security_headers,
                "csp_trusted_types": self.csp_trusted_types,
                "csp_report_endpoint": self.csp_report_endpoint,
                "fetch_metadata_enforce": self.fetch_metadata_enforce,
                "fetch_metadata_allow_paths": list(self.fetch_metadata_allow_paths),
                "ws_allowed_origins": list(self.ws_allowed_origins),
                "ws_enforce_same_origin": self.ws_enforce_same_origin,
                "ws_max_frame_bytes": self.ws_max_frame_bytes,
                "cross_ip_window_sec": self.cross_ip_window_sec,
                "cross_ip_unique_ips_threshold": self.cross_ip_unique_ips_threshold,
                "cross_ip_enum_unique_ids_threshold": self.cross_ip_enum_unique_ids_threshold,
                "cross_ip_challenge_difficulty": self.cross_ip_challenge_difficulty,
                "autobot_feedback": dict(self.autobot_feedback),
                "routing_weights": dict(self.routing_weights),
                "autobot_enabled": self.autobot_enabled,
                "autobot_shadow_mode": self.autobot_shadow_mode,
                "autobot_decoy_labyrinth": self.autobot_decoy_labyrinth,
                "autobot_max_auto_rules": self.autobot_max_auto_rules,
                "autobot_anomaly_threshold": self.autobot_anomaly_threshold,
                "learned_baselines": dict(self.learned_baselines),
                "virtual_patches": [r.to_dict() for r in self.virtual_patches],
                "blocked_ips": dict(self.blocked_ips),
                "tarpitted_ips": dict(self.tarpitted_ips),
                "frozen_actors": dict(self.frozen_actors),
                "readonly_actors": dict(self.readonly_actors),
                "circuit_breakers": dict(self.circuit_breakers),
                "blocked_fingerprints": dict(self.blocked_fingerprints),
                "challenge_routes": dict(self.challenge_routes),
            }

    def set_mode(self, mode: str) -> None:
        if mode not in ("sparring", "guard"):
            raise ValueError(f"Unsupported mode: {mode}")
        with self._lock:
            self.mode = mode
            self.version += 1
            self.updated_at = now_ts()
            self.save()

    def set_autonomy(self, autonomy: str) -> None:
        if autonomy not in ("advisory", "guarded", "active_police"):
            raise ValueError(f"Unsupported autonomy: {autonomy}")
        with self._lock:
            self.autonomy = autonomy
            self.version += 1
            self.updated_at = now_ts()
            self.save()

    def add_virtual_patch(self, rule: VirtualPatchRule) -> VirtualPatchRule:
        with self._lock:
            # Avoid exact duplicates by path_pattern + block_regex + require_owner_match + require_header
            for existing in self.virtual_patches:
                if (
                    existing.path_pattern == rule.path_pattern
                    and set(existing.methods) == set(rule.methods)
                    and existing.max_requests_per_min == rule.max_requests_per_min
                    and existing.block_regex == rule.block_regex
                    and existing.require_owner_match == rule.require_owner_match
                    and existing.require_header == rule.require_header
                ):
                    existing.enabled = True
                    # Never downgrade an active non-shadow rule with a duplicate shadow/monitor rule
                    incoming_is_shadow = rule.shadow or rule.action == "monitor"
                    existing_is_active = (not existing.shadow) and existing.action in ("block", "tarpit")
                    if not (existing_is_active and incoming_is_shadow):
                        existing.action = rule.action
                        existing.shadow = rule.shadow
                    existing.reason = rule.reason or existing.reason
                    self.version += 1
                    self.updated_at = now_ts()
                    self.save()
                    return existing
            self.virtual_patches.append(rule)
            self.version += 1
            self.updated_at = now_ts()
            self.save()
            return rule

    def remove_virtual_patch(self, rule_id: str) -> bool:
        with self._lock:
            before = len(self.virtual_patches)
            self.virtual_patches = [r for r in self.virtual_patches if r.id != rule_id]
            if len(self.virtual_patches) != before:
                self.version += 1
                self.updated_at = now_ts()
                self.save()
                return True
            return False

    def promote_virtual_patch(self, rule_id: str, action: str = "block") -> Optional[VirtualPatchRule]:
        with self._lock:
            for rule in self.virtual_patches:
                if rule.id == rule_id:
                    rule.enabled = True
                    rule.shadow = action == "monitor"
                    rule.action = action
                    self.version += 1
                    self.updated_at = now_ts()
                    self.save()
                    return rule
            return None

    def is_disputed(self, key: str) -> bool:
        with self._lock:
            return self.autobot_feedback.get(key) == "false_positive"

    def needs_review(self, endpoint: str) -> bool:
        with self._lock:
            return self.routing_weights.get(endpoint, 0.0) > 0

    def feedback_summary(self) -> dict:
        with self._lock:
            labels = list(self.autobot_feedback.values())
            return {"labeled_rules": len(labels), "false_positive": labels.count("false_positive"),
                    "escalated_endpoints": sum(w > 0 for w in self.routing_weights.values())}

    def record_feedback(self, key: str, endpoint: str, label: str, rule_id: str) -> bool:
        """Learn an endpoint review preference. A weight can request more review, never authorize a block."""
        with self._lock:
            old = self.autobot_feedback.get(key)
            if not old and len(self.autobot_feedback) >= 2000:
                raise ValueError("Feedback limit reached. Review stored policy before adding labels.")
            if old != label:
                # One logistic weight per method + normalized path. Repeated votes are idempotent.
                w = self.routing_weights.get(endpoint, 0.0)
                target = int(label == "false_positive")
                self.routing_weights[endpoint] = max(-4, min(4, w + target - 1 / (1 + math.exp(-w))))
                self.autobot_feedback[key] = label
            paused = False
            if label == "false_positive":
                for rule in self.virtual_patches:
                    if rule.id == rule_id and rule.source == "autobot":
                        rule.action, rule.shadow = "monitor", True
                        paused = True
            if old != label or paused:
                self.version += 1
                self.updated_at = now_ts()
                self.save()
            return paused

    def set_autobot_config(
        self,
        enabled: Optional[bool] = None,
        shadow_mode: Optional[bool] = None,
        decoy_labyrinth: Optional[bool] = None,
        anomaly_threshold: Optional[int] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            if enabled is not None:
                self.autobot_enabled = bool(enabled)
            if shadow_mode is not None:
                self.autobot_shadow_mode = bool(shadow_mode)
            if decoy_labyrinth is not None:
                self.autobot_decoy_labyrinth = bool(decoy_labyrinth)
            if anomaly_threshold is not None:
                self.autobot_anomaly_threshold = max(25, min(95, int(anomaly_threshold)))
            self.version += 1
            self.updated_at = now_ts()
            self.save()
            return {
                "autobot_enabled": self.autobot_enabled,
                "autobot_shadow_mode": self.autobot_shadow_mode,
                "autobot_decoy_labyrinth": self.autobot_decoy_labyrinth,
                "autobot_anomaly_threshold": self.autobot_anomaly_threshold,
            }

    def upsert_baseline(self, key: str, baseline_dict: Dict[str, Any], persist: bool = False) -> None:
        with self._lock:
            self.learned_baselines[key] = baseline_dict
            if persist:
                self.updated_at = now_ts()
                self.save()

    def is_trusted_proxy(self, ip_str: str) -> bool:
        """Return True iff ip_str matches an exact IP or CIDR in trusted_proxies."""
        if not ip_str:
            return False
        cleaned = ip_str.strip()
        try:
            addr = ipaddress.ip_address(cleaned)
        except ValueError:
            return False
        with self._lock:
            proxies = list(self.trusted_proxies)
        for entry in proxies:
            e = entry.strip()
            if not e:
                continue
            try:
                if "/" in e:
                    if addr in ipaddress.ip_network(e, strict=False):
                        return True
                elif addr == ipaddress.ip_address(e):
                    return True
            except ValueError:
                continue
        return False

    def resolve_client_ip(self, peer_ip: str, headers: Dict[str, str]) -> Tuple[str, bool]:
        """Resolve real client IP safely against X-Forwarded-For spoofing.

        Returns (resolved_client_ip, from_trusted_proxy).
        - If TCP peer_ip is NOT in trusted_proxies: ignore X-Forwarded-For completely and return (peer_ip, False).
        - If TCP peer_ip IS in trusted_proxies: inspect X-Forwarded-For right-to-left and pick the right-most
          non-trusted IP (RFC proxy-chain anti-spoofing), returning (ip, True).
        """
        if not self.is_trusted_proxy(peer_ip):
            return peer_ip, False

        xff = ""
        for k, v in headers.items():
            if k.lower() == "x-forwarded-for" and v.strip():
                xff = v
                break
        if not xff:
            return peer_ip, True

        hops = [h.strip() for h in xff.split(",") if h.strip()]
        # Walk right-to-left to pick the right-most IP NOT belonging to our own trusted proxies
        for hop in reversed(hops):
            if not self.is_trusted_proxy(hop):
                return hop, True
        return hops[0] if hops else peer_ip, True

    def add_canary_route(self, route: str) -> None:
        with self._lock:
            if route and route not in self.canary_routes:
                self.canary_routes.append(route)
                self.version += 1
                self.updated_at = now_ts()
                self.save()

    def block_ip(self, ip: str, reason: str, source: str = "police") -> None:
        with self._lock:
            self.blocked_ips[ip] = {"reason": reason, "source": source, "at": now_ts()}
            self.version += 1
            self.updated_at = now_ts()
            self.save()

    def unblock_ip(self, ip: str) -> bool:
        with self._lock:
            if ip in self.blocked_ips:
                del self.blocked_ips[ip]
                self.version += 1
                self.updated_at = now_ts()
                self.save()
                return True
            return False

    def tarpit_ip(self, ip: str, reason: str, source: str = "police") -> None:
        with self._lock:
            self.tarpitted_ips[ip] = {"reason": reason, "source": source, "at": now_ts()}
            self.version += 1
            self.updated_at = now_ts()
            self.save()

    def untarpit_ip(self, ip: str) -> bool:
        with self._lock:
            if ip in self.tarpitted_ips:
                del self.tarpitted_ips[ip]
                self.version += 1
                self.updated_at = now_ts()
                self.save()
                return True
            return False

    def freeze_actor(self, actor_id: str, reason: str, source: str = "police") -> None:
        with self._lock:
            self.frozen_actors[actor_id] = {"reason": reason, "source": source, "at": now_ts()}
            self.version += 1
            self.updated_at = now_ts()
            self.save()

    def unfreeze_actor(self, actor_id: str) -> bool:
        with self._lock:
            if actor_id in self.frozen_actors:
                del self.frozen_actors[actor_id]
                self.version += 1
                self.updated_at = now_ts()
                self.save()
                return True
            return False

    def set_readonly_actor(self, actor_id: str, reason: str, source: str = "police") -> None:
        with self._lock:
            self.readonly_actors[actor_id] = {"reason": reason, "source": source, "at": now_ts()}
            self.version += 1
            self.updated_at = now_ts()
            self.save()

    def clear_readonly_actor(self, actor_id: str) -> bool:
        with self._lock:
            if actor_id in self.readonly_actors:
                del self.readonly_actors[actor_id]
                self.version += 1
                self.updated_at = now_ts()
                self.save()
                return True
            return False

    def trip_circuit_breaker(self, path_prefix: str, reason: str, source: str = "police") -> None:
        with self._lock:
            self.circuit_breakers[path_prefix] = {"reason": reason, "source": source, "at": now_ts()}
            self.version += 1
            self.updated_at = now_ts()
            self.save()

    def reset_circuit_breaker(self, path_prefix: str) -> bool:
        with self._lock:
            if path_prefix in self.circuit_breakers:
                del self.circuit_breakers[path_prefix]
                self.version += 1
                self.updated_at = now_ts()
                self.save()
                return True
            return False

    def block_fingerprint(self, fp: str, reason: str, source: str = "cross_ip") -> None:
        with self._lock:
            self.blocked_fingerprints[fp] = {"reason": reason, "source": source, "at": now_ts()}
            self.version += 1
            self.updated_at = now_ts()
            self.save()

    def unblock_fingerprint(self, fp: str) -> bool:
        with self._lock:
            if fp in self.blocked_fingerprints:
                del self.blocked_fingerprints[fp]
                self.version += 1
                self.updated_at = now_ts()
                self.save()
                return True
            return False

    def require_challenge(
        self,
        path_prefix: str,
        reason: str,
        difficulty: Optional[int] = None,
        source: str = "cross_ip",
    ) -> None:
        with self._lock:
            diff = self.cross_ip_challenge_difficulty if difficulty is None else max(1, min(6, int(difficulty)))
            self.challenge_routes[path_prefix] = {
                "reason": reason,
                "difficulty": diff,
                "source": source,
                "at": now_ts(),
            }
            self.version += 1
            self.updated_at = now_ts()
            self.save()

    def clear_challenge(self, path_prefix: str) -> bool:
        with self._lock:
            if path_prefix in self.challenge_routes:
                del self.challenge_routes[path_prefix]
                self.version += 1
                self.updated_at = now_ts()
                self.save()
                return True
            return False

    def match_challenge_route(self, path: str) -> Optional[Tuple[str, Dict[str, Any]]]:
        with self._lock:
            for prefix, meta in self.challenge_routes.items():
                if path == prefix or path.startswith(prefix.rstrip("/") + "/"):
                    return prefix, meta
            return None

    def match_canary(self, path: str) -> Optional[str]:
        with self._lock:
            norm = path.rstrip("/") or "/"
            for route in self.canary_routes:
                if norm == route.rstrip("/") or path.startswith(route + "/"):
                    return route
            return None

    def match_honeytoken(self, raw_blob: str) -> Optional[str]:
        if not raw_blob:
            return None
        with self._lock:
            for token in self.honeytokens:
                if token in raw_blob:
                    return token
            return None

    def match_circuit_breaker(self, path: str) -> Optional[Tuple[str, Dict[str, Any]]]:
        with self._lock:
            for prefix, meta in self.circuit_breakers.items():
                if path == prefix or path.startswith(prefix.rstrip("/") + "/") or re.search(prefix, path):
                    return prefix, meta
            return None

    def matching_virtual_patches(self, method: str, path: str) -> List[VirtualPatchRule]:
        with self._lock:
            matched: List[VirtualPatchRule] = []
            m = method.upper()
            for rule in self.virtual_patches:
                if not rule.enabled:
                    continue
                if rule.methods and m not in [x.upper() for x in rule.methods]:
                    continue
                try:
                    if re.search(rule.path_pattern, path):
                        matched.append(rule)
                except re.error:
                    if rule.path_pattern in path:
                        matched.append(rule)
            return matched

    def reset_containments(self) -> None:
        with self._lock:
            self.blocked_ips.clear()
            self.tarpitted_ips.clear()
            self.frozen_actors.clear()
            self.readonly_actors.clear()
            self.circuit_breakers.clear()
            self.blocked_fingerprints.clear()
            self.challenge_routes.clear()
            self.version += 1
            self.updated_at = now_ts()
            self.save()
