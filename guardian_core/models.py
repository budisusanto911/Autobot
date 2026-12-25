"""Core data models, threat signatures, and safe redaction utilities for Guardian Suite."""

from __future__ import annotations

import hashlib
import re
import time
import uuid
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


SECRET_HEADER_KEYS = {
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-guardian-token",
    "x-auth-token",
    "proxy-authorization",
}

SECRET_BODY_PATTERNS = [
    (re.compile(r'("?(?:password|passwd|secret|token|api_key|access_token|refresh_token)"?\s*[:=]\s*"?)([^"&,\s}]+)', re.IGNORECASE), r"\1[REDACTED]"),
    (re.compile(r"(Bearer\s+)[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE), r"\1[REDACTED_TOKEN]"),
]


def now_ts() -> float:
    return round(time.time(), 3)


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:10]}"


def redact_headers(headers: Dict[str, str]) -> Dict[str, str]:
    cleaned: Dict[str, str] = {}
    for k, v in headers.items():
        if k.lower() in SECRET_HEADER_KEYS:
            if len(v) > 12:
                cleaned[k] = f"{v[:6]}...[REDACTED:{hashlib.sha256(v.encode()).hexdigest()[:6]}]"
            else:
                cleaned[k] = "[REDACTED]"
        else:
            cleaned[k] = v
    return cleaned


def redact_text(text: str, max_len: int = 1200) -> str:
    if not text:
        return ""
    out = text[:max_len]
    for pattern, repl in SECRET_BODY_PATTERNS:
        out = pattern.sub(repl, out)
    if len(text) > max_len:
        out += f"... [truncated {len(text) - max_len} chars]"
    return out


@dataclass
class VirtualPatchRule:
    id: str
    name: str
    path_pattern: str
    methods: List[str] = field(default_factory=lambda: ["GET", "POST", "PUT", "PATCH", "DELETE"])
    block_regex: str = ""
    require_header: str = ""
    require_owner_match: bool = False
    max_requests_per_min: int = 0
    action: str = "block"  # "block" | "tarpit" | "monitor"
    reason: str = ""
    source: str = "manual"  # "sparring" | "police" | "autobot" | "manual"
    enabled: bool = True
    shadow: bool = False
    created_at: float = field(default_factory=now_ts)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class EvidenceCapture:
    id: str
    timestamp: float
    client_ip: str
    actor_id: str
    method: str
    path: str
    query: str
    request_headers: Dict[str, str]
    request_body: str
    status_code: int
    response_headers: Dict[str, str]
    response_body_preview: str
    latency_ms: float
    verdict: str  # "allow" | "blocked" | "tarpitted" | "canary" | "quarantined" | "sparring_recorded"
    rule_id: str = ""
    sdk_context: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SecurityEvent:
    id: str
    timestamp: float
    source: str  # "shield" | "sdk" | "server_sensor" | "mobile_attest" | "sparring"
    event_type: str
    severity: str  # "low" | "medium" | "high" | "critical"
    confidence: int  # 0..100
    mitre_tactic: str
    mitre_technique: str
    client_ip: str
    actor_id: str
    method: str
    path: str
    summary: str
    details: Dict[str, Any] = field(default_factory=dict)
    evidence_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ContainmentOption:
    tier: int  # 1=Surgical, 2=Virtual Shield, 3=Emergency Quarantine
    action_type: str  # "freeze_actor" | "readonly_actor" | "tarpit_ip" | "virtual_patch" | "circuit_breaker" | "block_ip"
    title: str
    description_id: str
    normal_user_impact: str
    params: Dict[str, Any] = field(default_factory=dict)
    recommended: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PoliceDecisionCard:
    id: str
    created_at: float
    updated_at: float
    status: str  # "open" | "contained" | "action_recorded" | "resolved"
    verdict_badge: str  # "REVIEW_REQUIRED" | "OWNER_MISMATCH" | "RULE_MATCH_BLOCKED"
    severity: str
    confidence: int
    title: str
    location: str
    actor_id: str
    client_ip: str
    executive_summary: str
    business_risk_10m: str
    technical_summary: str
    mitre_chain: List[Dict[str, str]]
    timeline: List[Dict[str, Any]]
    evidence_samples: List[Dict[str, Any]]
    negative_control: str
    blast_radius: Dict[str, Any]
    options: List[ContainmentOption]
    permanent_fix: Dict[str, Any]
    executed_actions: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        return d


@dataclass
class SparringFinding:
    id: str
    vuln_type: str
    severity: str
    confidence: int
    endpoint: str
    method: str
    parameter: str
    mitre_technique: str
    confirmed: bool
    summary: str
    negative_control: str
    evidence_id: str
    replay_request: Dict[str, Any]
    recommended_virtual_patch: Dict[str, Any]
    permanent_fix: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class EndpointBaseline:
    """Continuously learned normal contract for a single (method, normalized_path) endpoint."""

    key: str  # e.g. "GET /api/products"
    method: str
    path_template: str
    sample_count: int = 0
    avg_resp_size: float = 0.0
    max_resp_size: int = 0
    avg_input_len: float = 0.0
    max_input_len: int = 0
    known_query_keys: List[str] = field(default_factory=list)
    seen_statuses: List[int] = field(default_factory=list)
    normal_input_samples: List[str] = field(default_factory=list)
    updated_at: float = field(default_factory=now_ts)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AutobotInsight:
    """Record of an AI/Statistical Autobot learning cycle, validation test, and deployment outcome."""

    id: str
    created_at: float
    trigger_event_type: str
    engine: str  # "llm:<provider>" | "statistical_learner"
    client_ip: str
    actor_id: str
    endpoint: str
    method: str
    attack_family: str
    confidence: int
    anomaly_reasons: List[str]
    kill_chain_summary: str
    reasoning_id: str
    recommended_action: str  # "virtual_patch" | "tarpit_ip" | "freeze_actor" | "advisory_only"
    candidate_rule: Dict[str, Any] = field(default_factory=dict)
    validation: Dict[str, Any] = field(default_factory=dict)  # {passed, fp_count, normal_tested, attack_caught, reason}
    deployment_status: str = "proposed"  # "proposed" | "shadow" | "active" | "rejected" | "rolled_back"
    deployed_rule_id: str = ""
    card_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)
