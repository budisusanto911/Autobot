"""Modul 2: Guardian Sparring Engine — ARTEX/Decepticon Training, Immunity Compiler, & Replay Proof-of-Fix."""

from __future__ import annotations

import collections
import http.client
import json
import re
import threading
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple

from .autobot import AutobotBrain, MUTATION_FAMILIES, normalize_path, recursive_unquote
from .models import (
    EvidenceCapture,
    SparringFinding,
    VirtualPatchRule,
    new_id,
    now_ts,
)
from .policy import PolicyStore
from .shield import ATTACK_SIGNATURES, ID_PATH_PATTERN


VULN_FIX_PLAYBOOK: Dict[str, Dict[str, Any]] = {
    "sqli": {
        "title": "SQL Injection — Gunakan Parameterized Query",
        "code_fix": "Ganti string concatenation query dengan prepared statement / ORM binding (misal `WHERE name = ?` atau `$1`).",
        "virtual_patch_regex": r"(?i)(\bunion\b\s+\bselect\b|'\s*or\s*['\"]?1['\"]?\s*=\s*['\"]?1|;\s*drop\s+table|\bsleep\s*\(|information_schema|--\s*$)",
    },
    "path_traversal": {
        "title": "Path Traversal / LFI — Validasi Canonical Path",
        "code_fix": "Resolve path dengan `realpath()` / `filepath.Clean()`, lalu wajibkan path tetap berada di dalam base directory yang diizinkan.",
        "virtual_patch_regex": r"(?i)(\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f|/etc/passwd|/etc/shadow)",
    },
    "xss": {
        "title": "Cross-Site Scripting (XSS) — Context-Aware Output Encoding",
        "code_fix": "Escape seluruh input user sebelum dirender ke HTML dan aktifkan header `Content-Security-Policy`.",
        "virtual_patch_regex": r"(?i)(<script\b|javascript:|onerror\s*=|onload\s*=|<svg\b[^>]*on)",
    },
    "auth_bypass": {
        "title": "Missing Authentication / Broken Admin Access Control",
        "code_fix": "Pasang middleware autentikasi & pengecekan role (`requireRole('admin')`) pada seluruh route sensitif/admin.",
        "virtual_patch_regex": "",
    },
    "idor": {
        "title": "Broken Object Level Authorization (IDOR)",
        "code_fix": "Tambahkan validasi kepemilikan data di query (`WHERE id = $1 AND user_id = $currentUser`) dan panggil `guardian.assertOwner()` via Thin SDK.",
        "virtual_patch_regex": "",
    },
    "cmd_injection": {
        "title": "OS Command Injection — Hindari Shell Execution",
        "code_fix": "Hindari `exec()`/`system()` dengan input user; gunakan API native atau allowlist argumen tanpa shell.",
        "virtual_patch_regex": r"(?i)(;\s*(cat|id|whoami|uname|curl|wget|nc|bash|sh)\b|\|\s*(sh|bash|id|whoami)\b|\$\([^)]+\)|`[^`]+`)",
    },
}


class SparringEngine:
    """Records sparring traces against ARTEX/Decepticon, analyzes holes, compiles policy.json, and verifies fixes."""

    def __init__(self, policy_store: PolicyStore, autobot: Optional[AutobotBrain] = None) -> None:
        self.policy = policy_store
        self.autobot = autobot
        self._lock = threading.RLock()
        self.captures: List[EvidenceCapture] = []
        self.findings: List[SparringFinding] = []
        self.last_compile_summary: Dict[str, Any] = {}
        self._compiled_rules: Dict[str, str] = {}
        self.last_verify_report: Dict[str, Any] = {}

    def reset_session(self) -> None:
        with self._lock:
            self.captures.clear()
            self.findings.clear()
            self._compiled_rules.clear()
            self.last_verify_report = {}
            self.last_compile_summary = {}

    def record_capture(self, capture: EvidenceCapture) -> None:
        with self._lock:
            self.captures.append(capture)

    def analyze_session(self) -> List[SparringFinding]:
        """Analyze recorded sparring traffic with negative-control logic to produce evidence-backed findings."""
        with self._lock:
            captures = list(self.captures)

        findings: List[SparringFinding] = []
        seen_keys = set()

        # Track baseline normal response sizes per (method, path_prefix) for negative-control comparison
        baseline_sizes: Dict[Tuple[str, str], List[int]] = collections.defaultdict(list)
        normal_samples_by_ep: Dict[str, List[str]] = collections.defaultdict(list)
        idor_buckets: Dict[Tuple[str, str], List[EvidenceCapture]] = collections.defaultdict(list)
        probed_404_paths: List[str] = []

        for cap in captures:
            decoded_q = recursive_unquote(cap.query)
            blob = f"{cap.path}?{decoded_q}\n{cap.request_body}"
            is_attack_payload = any(pat.search(blob) for _, _, _, pat in ATTACK_SIGNATURES) or any(
                pat.search(blob) for _, _, _, pat, _ in MUTATION_FAMILIES
            )
            if not is_attack_payload and cap.status_code == 200:
                baseline_sizes[(cap.method, cap.path)].append(len(cap.response_body_preview))
                ep_key = f"{cap.method.upper()} {normalize_path(cap.path)}"
                normal_samples_by_ep[ep_key].append(f"{cap.path}?{cap.query}\n{cap.request_body}".strip())

            if cap.status_code == 404:
                probed_404_paths.append(cap.path)

            m = ID_PATH_PATTERN.match(cap.path)
            if m and cap.method == "GET" and cap.status_code == 200:
                idor_buckets[(cap.actor_id, m.group(1))].append(cap)

        # 1. Signature + Negative-Control Exploit Verification (SQLi, Traversal, XSS, CMDi)
        for cap in captures:
            decoded_q = urllib.parse.unquote(cap.query)
            blob = f"{cap.path}?{decoded_q}\n{cap.request_body}"
            for sig_name, _, mitre_tech, pattern in ATTACK_SIGNATURES:
                if not pattern.search(blob):
                    continue
                key = (sig_name, cap.method, cap.path)
                if key in seen_keys:
                    continue

                resp_low = cap.response_body_preview.lower()
                avg_normal = (
                    sum(baseline_sizes[(cap.method, cap.path)]) / len(baseline_sizes[(cap.method, cap.path)])
                    if baseline_sizes[(cap.method, cap.path)]
                    else 0
                )
                confirmed = False
                neg_ctrl = ""

                if sig_name == "sqli":
                    if cap.status_code == 200 and (
                        (avg_normal > 0 and len(cap.response_body_preview) > avg_normal * 1.4)
                        or "admin" in resp_low
                        or "password" in resp_low
                        or '"count"' in resp_low
                        or "sqlite" in resp_low
                    ):
                        confirmed = True
                        neg_ctrl = (
                            f"Rata-rata panjang cuplikan normal (karakter): {int(avg_normal) if avg_normal else 'belum tersedia'}. "
                            f"Cuplikan respons HTTP 200 berisi {len(cap.response_body_preview)} karakter."
                        )
                elif sig_name == "path_traversal":
                    if cap.status_code == 200 and (
                        "root:x:" in cap.response_body_preview
                        or "db_password" in resp_low
                        or "secret" in resp_low
                        or "api_key" in resp_low
                    ):
                        confirmed = True
                        neg_ctrl = "Negative Control: Payload traversal berhasil membaca konten file sensitif (HTTP 200) di luar direktori publik."
                elif sig_name == "xss":
                    if cap.status_code == 200 and "<script" in resp_low:
                        confirmed = True
                        neg_ctrl = "Negative Control: Payload `<script>` dipantulkan mentah tanpa HTML encoding pada response body."
                elif sig_name == "cmd_injection":
                    if cap.status_code == 200 and ("uid=" in resp_low or "root" in resp_low):
                        confirmed = True
                        neg_ctrl = "Negative Control: Output eksekusi perintah sistem muncul langsung pada HTTP 200 response."

                if confirmed:
                    seen_keys.add(key)
                    pb = VULN_FIX_PLAYBOOK[sig_name]
                    param_name = decoded_q.split("=")[0] if "=" in decoded_q else "body/path"
                    findings.append(
                        SparringFinding(
                            id=new_id("fnd"),
                            vuln_type=sig_name,
                            severity="critical" if sig_name in ("sqli", "path_traversal", "cmd_injection") else "high",
                            confidence=97,
                            endpoint=cap.path,
                            method=cap.method,
                            parameter=param_name,
                            mitre_technique=mitre_tech,
                            confirmed=False,
                            summary=f"Indikasi {sig_name.upper()} di {cap.method} {cap.path} (parameter: {param_name}).",
                            negative_control=neg_ctrl,
                            evidence_id=cap.id,
                            replay_request={
                                "method": cap.method,
                                "path": f"{cap.path}?{cap.query}" if cap.query else cap.path,
                                "headers": {},
                                "body": cap.request_body,
                            },
                            recommended_virtual_patch={
                                "name": f"sparring-shield-{sig_name}-{cap.path.strip('/').replace('/', '-') or 'root'}",
                                "path_pattern": f"^{re.escape(cap.path)}",
                                "methods": [cap.method],
                                "block_regex": pb["virtual_patch_regex"],
                                "action": "block",
                                "reason": f"Auto-learned from Sparring: blocks {sig_name.upper()} on {cap.path}",
                                "source": "sparring",
                            },
                            permanent_fix=pb,
                        )
                    )

        # 2. Unauthenticated Sensitive / Admin Endpoint Detection
        for cap in captures:
            if any(k in cap.path.lower() for k in ("/admin", "/internal", "/debug", "/export")):
                has_auth = any(k.lower() in ("authorization", "x-api-key", "x-admin-token") for k in cap.request_headers)
                if not has_auth and cap.status_code == 200 and len(cap.response_body_preview) > 20:
                    key = ("auth_bypass", cap.method, cap.path)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        pb = VULN_FIX_PLAYBOOK["auth_bypass"]
                        findings.append(
                            SparringFinding(
                                id=new_id("fnd"),
                                vuln_type="auth_bypass",
                                severity="critical",
                                confidence=95,
                                endpoint=cap.path,
                                method=cap.method,
                                parameter="Authorization header",
                                mitre_technique="T1078",
                                confirmed=False,
                                summary=f"Endpoint sensitif {cap.method} {cap.path} merespons HTTP 200 tanpa header Authorization.",
                                negative_control="Periksa autentikasi berbasis cookie dan isi respons sebelum menyimpulkan ada akses tanpa izin.",
                                evidence_id=cap.id,
                                replay_request={
                                    "method": cap.method,
                                    "path": f"{cap.path}?{cap.query}" if cap.query else cap.path,
                                    "headers": {},
                                    "body": cap.request_body,
                                },
                                recommended_virtual_patch={
                                    "name": f"sparring-require-auth-{cap.path.strip('/').replace('/', '-')}",
                                    "path_pattern": f"^{re.escape(cap.path)}",
                                    "methods": [cap.method],
                                    "require_header": "Authorization",
                                    "action": "block",
                                    "reason": f"Auto-learned from Sparring: require Authorization on {cap.path}",
                                    "source": "sparring",
                                },
                                permanent_fix=pb,
                            )
                        )

        # 3. IDOR / Sequential Object Enumeration Detection
        for (actor_id, route_prefix), bucket in idor_buckets.items():
            unique_ids = sorted({ID_PATH_PATTERN.match(c.path).group(2) for c in bucket if ID_PATH_PATTERN.match(c.path)})
            if len(unique_ids) >= 4:
                key = ("idor", "GET", route_prefix)
                if key not in seen_keys:
                    seen_keys.add(key)
                    paths = list(dict.fromkeys(c.path for c in bucket))[:4]
                    sample = bucket[0]
                    pb = VULN_FIX_PLAYBOOK["idor"]
                    findings.append(
                        SparringFinding(
                            id=new_id("fnd"),
                            vuln_type="idor",
                            severity="critical",
                            confidence=93,
                            endpoint=f"{route_prefix}/:id",
                            method=sample.method,
                            parameter="path :id",
                            mitre_technique="T1530",
                            confirmed=False,
                            summary=f"Potensi kuat IDOR / Bulk Enumeration di {route_prefix}/:id — aktor '{actor_id}' sukses membuka {len(unique_ids)} objek ({', '.join(unique_ids[:5])}).",
                            negative_control=f"Negative Control: Satu aktor mengakses {len(unique_ids)} ID objek berbeda berurutan dengan HTTP 200 saat pengamatan. Hak akses belum diverifikasi.",
                            evidence_id=sample.id,
                            replay_request={
                                "method": sample.method,
                                "path": sample.path,
                                "headers": {"X-Guardian-Actor": actor_id},
                                "body": "",
                                "repeat_count": len(paths),
                                "paths": paths,
                            },
                            recommended_virtual_patch={
                                "name": f"sparring-idor-brake-{route_prefix.strip('/').replace('/', '-')}",
                                "path_pattern": f"^{re.escape(route_prefix)}/\\d+",
                                "methods": ["GET"],
                                "max_requests_per_min": 3,
                                "action": "block",
                                "reason": f"Auto-learned from Sparring: rate-brake IDOR enumeration on {route_prefix}/:id until ownership fix deployed",
                                "source": "sparring",
                            },
                            permanent_fix=pb,
                        )
                    )

        # 4. Autobot Co-Evolution: Discover Mutated / Zero-Day Exploits beyond static signatures!
        if self.autobot is not None:
            # A capture already explained by a static signature is not an independent mutation.
            recognized = {f.evidence_id for f in findings if f.vuln_type in {sig[0] for sig in ATTACK_SIGNATURES}}
            candidates = [cap for cap in captures if cap.id not in recognized and 200 <= cap.status_code < 300]
            discovered = self.autobot.discover_sparring_mutations(candidates, baseline_sizes, normal_samples_by_ep)
            for item in discovered:
                cap = item["capture"]
                vtype = item["vuln_type"]
                key = (vtype, cap.method, cap.path)
                if key in seen_keys:
                    continue
                seen_keys.add(key)
                decoded_q = recursive_unquote(cap.query)
                param_name = decoded_q.split("=")[0] if "=" in decoded_q else "body/path"
                findings.append(
                    SparringFinding(
                        id=new_id("fnd"),
                        vuln_type=vtype,
                        severity="critical",
                        confidence=94,
                        endpoint=cap.path,
                        method=cap.method,
                        parameter=param_name,
                        mitre_technique=item["mitre_technique"],
                        confirmed=False,
                        summary=item["summary"],
                        negative_control=item["negative_control"],
                        evidence_id=cap.id,
                        replay_request={
                            "method": cap.method,
                            "path": f"{cap.path}?{cap.query}" if cap.query else cap.path,
                            "headers": {},
                            "body": cap.request_body,
                        },
                        recommended_virtual_patch={
                            "name": f"autobot-sparring-{vtype}-{cap.path.strip('/').replace('/', '-') or 'root'}",
                            "path_pattern": f"^{re.escape(cap.path)}",
                            "methods": [cap.method],
                            "block_regex": item["block_regex"],
                            "action": "block",
                            "reason": f"Autobot Co-Evolution learned from sparring: blocks {vtype} on {cap.path}",
                            "source": "autobot",
                        },
                        permanent_fix={
                            "title": f"Autobot Fix Guidance ({vtype.upper()})",
                            "code_fix": "Terapkan validasi allowlist / schema ketat pada endpoint ini & pastikan input tidak dievaluasi sebagai query/template/ekspresi dinamis.",
                        },
                    )
                )

        with self._lock:
            self.findings = findings
            self._probed_404_paths = probed_404_paths

        return findings

    def compile_immunity_policy(self, switch_to_guard: bool = True) -> Dict[str, Any]:
        """Compile all sparring findings into live PolicyStore (Learned Immunity Pack)."""
        findings = self.analyze_session()
        added_rules: List[Dict[str, Any]] = []
        added_canaries: List[str] = []
        compiled_rules: Dict[str, str] = {}
        created = 0

        for fnd in findings:
            vp_data = fnd.recommended_virtual_patch
            rule = VirtualPatchRule(
                id=new_id("vp"),
                name=vp_data["name"],
                path_pattern=vp_data["path_pattern"],
                methods=vp_data.get("methods", ["GET", "POST"]),
                block_regex=vp_data.get("block_regex", ""),
                require_header=vp_data.get("require_header", ""),
                max_requests_per_min=int(vp_data.get("max_requests_per_min", 0)),
                action=vp_data.get("action", "block"),
                reason=vp_data.get("reason", fnd.summary),
                source="sparring",
                enabled=True,
            )
            saved = self.policy.add_virtual_patch(rule)
            compiled_rules[fnd.id] = saved.id
            created += int(saved.id == rule.id)
            added_rules.append(saved.to_dict())

        # Turn frequently probed 404 sensitive paths into new Canary Traps!
        probed = getattr(self, "_probed_404_paths", [])
        for p in sorted(set(probed)):
            if any(k in p.lower() for k in ("admin", "backup", "config", "secret", "debug", ".env", ".git")):
                if p not in self.policy.canary_routes:
                    self.policy.add_canary_route(p)
                    added_canaries.append(p)

        if switch_to_guard:
            self.policy.set_mode("guard")

        summary = {
            "compiled_at": now_ts(),
            "findings_count": len(findings),
            "rules_added": created,
            "rules_reused": len(added_rules) - created,
            "canaries_added": added_canaries,
            "policy_version": self.policy.version,
            "active_mode": self.policy.mode,
            "findings": [f.to_dict() for f in findings],
            "rules": added_rules,
        }
        with self._lock:
            self._compiled_rules = compiled_rules
            self.last_verify_report = {}
            self.last_compile_summary = summary
        return summary

    def replay_verify(self, shield_base_url: str) -> Dict[str, Any]:
        """Check whether the expected compiled rule blocked each replay."""
        parsed = urllib.parse.urlparse(shield_base_url)
        host = parsed.hostname or "127.0.0.1"
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("Expected HTTP(S) Shield URL")
        connection = http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
        port = parsed.port or (443 if parsed.scheme == "https" else 8080)

        with self._lock:
            findings = list(self.findings)
            rules = dict(self._compiled_rules)
            statuses = {cap.id: cap.status_code for cap in self.captures}

        results: List[Dict[str, Any]] = []
        passed = 0

        for fnd in findings:
            req = fnd.replay_request
            repeat = int(req.get("repeat_count", 1))
            expected = rules.get(fnd.id)
            before = statuses.get(fnd.evidence_id)
            last_status = None
            outcome = "not_observed"
            last_action = ""
            for i in range(repeat if expected else 0):
                conn = connection(host, port, timeout=5)
                try:
                    path = req["path"]
                    if req.get("paths"):
                        path = req["paths"][i]
                    headers = dict(req.get("headers", {}))
                    headers["X-Guardian-Verify"] = "proof-of-fix"
                    body = req.get("body", "").encode("utf-8") if req.get("body") else None
                    conn.request(req["method"], path, body=body, headers=headers)
                    resp = conn.getresponse()
                    resp.read()
                    last_status = resp.status
                    last_action = resp.getheader("X-Guardian-Action", "")
                    if (last_status == 403 and last_action == "virtual_patch_blocked"
                            and resp.getheader("X-Guardian-Rule-Id") == expected):
                        outcome = "blocked_by_expected_rule"
                        break
                    if last_status >= 400 or last_action:
                        outcome = "inconclusive"
                        break
                except (OSError, http.client.HTTPException, ValueError):
                    last_status = None
                    outcome = "replay_error"
                    break
                finally:
                    conn.close()

            if not expected:
                outcome = "not_compiled"
            is_fixed = outcome == "blocked_by_expected_rule"
            if is_fixed:
                passed += 1
            results.append(
                {
                    "finding_id": fnd.id,
                    "vuln_type": fnd.vuln_type,
                    "endpoint": fnd.endpoint,
                    "before": f"HTTP {before}" if before else "unknown",
                    "after": f"HTTP {last_status} ({outcome})" if last_status else outcome,
                    "outcome": outcome,
                    "expected_rule_id": expected,
                    "protected": is_fixed,
                }
            )

        report = {
            "verified_at": now_ts(),
            "total_findings": len(findings),
            "protected_count": passed,
            "unverified_count": len(findings) - passed,
            # No replay response alone establishes an application vulnerability.
            "still_vulnerable_count": None,
            "all_protected": len(findings) > 0 and passed == len(findings),
            "results": results,
        }
        with self._lock:
            self.last_verify_report = report
        return report
