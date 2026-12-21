"""Modul 3: Guardian Police Advisor — Async Correlator, Blast-Radius Containment, & Dual-Language Decision Cards."""

from __future__ import annotations

import collections
import json
import os
import re
import threading
import urllib.request
from typing import Any, Deque, Dict, List, Optional

from .models import (
    AutobotInsight,
    ContainmentOption,
    EvidenceCapture,
    PoliceDecisionCard,
    SecurityEvent,
    VirtualPatchRule,
    new_id,
    now_ts,
)
from .policy import PolicyStore
from .sparring import VULN_FIX_PLAYBOOK


class PoliceAdvisor:
    """Turns raw security signals into human-understandable Decision Cards with 1-click containment."""

    def __init__(self, policy_store: PolicyStore) -> None:
        self.policy = policy_store
        self._lock = threading.RLock()
        self.events: Deque[SecurityEvent] = collections.deque(maxlen=500)
        self.cards: Dict[str, PoliceDecisionCard] = {}
        # Group incidents by (actor_id or client_ip, category) to prevent alert fatigue
        self._incident_index: Dict[str, str] = {}
        self.webhook_url: str = os.environ.get("GUARDIAN_WEBHOOK_URL", "")
        self.llm_url: str = os.environ.get("GUARDIAN_LLM_URL", "")
        self.llm_model: str = os.environ.get("GUARDIAN_LLM_MODEL", "")
        self.llm_api_key: str = os.environ.get("GUARDIAN_LLM_API_KEY", "")

    def ingest_event(self, event: SecurityEvent, evidence: Optional[EvidenceCapture] = None) -> PoliceDecisionCard:
        """Correlate an incoming event from Shield, Thin SDK, Mobile Attest, or Server Sensor."""
        with self._lock:
            self.events.append(event)

        # Correlate by actor + incident family
        family = self._classify_family(event.event_type)
        corr_key = f"{event.actor_id}|{event.client_ip}|{family}"

        with self._lock:
            existing_id = self._incident_index.get(corr_key)
            if existing_id and existing_id in self.cards:
                card = self._update_card(self.cards[existing_id], event, evidence)
            else:
                card = self._create_card(event, evidence, family)
                self.cards[card.id] = card
                self._incident_index[corr_key] = card.id

        # Optional async webhook / LLM enrichment (strictly fail-open)
        if self.webhook_url:
            threading.Thread(target=self._send_webhook, args=(card,), daemon=True).start()

        return card

    def ingest_sdk_assertion(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Receive deep app-level context from Thin Polyglot SDKs (Node, Python, PHP, Go)."""
        actor_id = str(payload.get("actor_id", "unknown"))
        owner_id = str(payload.get("owner_id", ""))
        resource = str(payload.get("resource", "object"))
        path = str(payload.get("path", "/unknown"))
        client_ip = str(payload.get("client_ip", "127.0.0.1"))
        method = str(payload.get("method", "GET"))

        if owner_id and actor_id != owner_id:
            if self.policy.autonomy == "active_police":
                self.policy.freeze_actor(actor_id, f"SDK IDOR violation on {resource}", source="sdk_active_police")
            ev = SecurityEvent(
                id=new_id("evt"),
                timestamp=now_ts(),
                source="sdk",
                event_type="sdk_idor_violation",
                severity="critical",
                confidence=100,
                mitre_tactic="Collection",
                mitre_technique="T1530",
                client_ip=client_ip,
                actor_id=actor_id,
                method=method,
                path=path,
                summary=f"PELANGGARAN KEPEMILIKAN DATA (IDOR 100% PASTI): Aktor '{actor_id}' mengakses {resource} milik '{owner_id}' di {path}.",
                details={
                    "resource": resource,
                    "actor_id": actor_id,
                    "owner_id": owner_id,
                    "confirmed_intrusion": True,
                },
            )
            card = self.ingest_event(ev, None)
            return {
                "allowed": self.policy.autonomy == "advisory",
                "violation": True,
                "decision_card_id": card.id,
                "reason": ev.summary,
            }

        return {"allowed": True, "violation": False}

    def ingest_server_sensor(self, payload: Dict[str, Any]) -> PoliceDecisionCard:
        """Receive host/server-level signals (e.g., Falco, auditd, reverse shell, /etc/shadow read)."""
        rule = str(payload.get("rule", "suspicious_process"))
        host = str(payload.get("host", "server-01"))
        proc = str(payload.get("process", "unknown"))
        cmd = str(payload.get("command", ""))
        client_ip = str(payload.get("client_ip", host))

        ev = SecurityEvent(
            id=new_id("evt"),
            timestamp=now_ts(),
            source="server_sensor",
            event_type="server_runtime_intrusion",
            severity="critical",
            confidence=96,
            mitre_tactic="Execution",
            mitre_technique="T1059",
            client_ip=client_ip,
            actor_id=f"host:{host}:{proc}",
            method="SYSCALL",
            path=f"host://{host}/{proc}",
            summary=f"Sensor Server ({host}) mendeteksi aktivitas berbahaya '{rule}': proses `{proc}` menjalankan `{cmd}`.",
            details={"host": host, "process": proc, "command": cmd, "rule": rule, "confirmed_intrusion": True},
        )
        return self.ingest_event(ev, None)

    def execute_action(self, card_id: str, action_type: str, params: Dict[str, Any]) -> Dict[str, Any]:
        """Execute a 1-click Police containment action and update Shield live."""
        with self._lock:
            card = self.cards.get(card_id)
            if not card:
                raise KeyError(f"Decision card not found: {card_id}")

        result_msg = ""
        if action_type == "freeze_actor":
            actor = params.get("actor_id", card.actor_id)
            self.policy.freeze_actor(actor, f"Contained via Police Card {card_id}", source="police_decision")
            result_msg = f"Sesi/aktor '{actor}' berhasil dibekukan (HTTP 403)."
        elif action_type == "readonly_actor":
            actor = params.get("actor_id", card.actor_id)
            self.policy.set_readonly_actor(actor, f"Soft Read-Only via Police Card {card_id}", source="police_decision")
            result_msg = f"Aktor '{actor}' diturunkan ke mode Read-Only (mutasi/hapus diblokir)."
        elif action_type == "tarpit_ip":
            ip = params.get("client_ip", card.client_ip)
            self.policy.tarpit_ip(ip, f"Silent Tarpit via Police Card {card_id}", source="police_decision")
            result_msg = f"IP '{ip}' dialihkan ke Silent Tarpit (diperlambat + diberi decoy)."
        elif action_type == "block_ip":
            ip = params.get("client_ip", card.client_ip)
            self.policy.block_ip(ip, f"Blocked via Police Card {card_id}", source="police_decision")
            result_msg = f"IP '{ip}' diblokir penuh oleh Guardian Shield."
        elif action_type == "virtual_patch":
            rule = VirtualPatchRule(
                id=new_id("vp"),
                name=params.get("name", f"police-vp-{card_id}"),
                path_pattern=params.get("path_pattern", f"^{re.escape(card.location.split(' ')[-1])}"),
                methods=params.get("methods", ["GET", "POST", "PUT", "DELETE"]),
                block_regex=params.get("block_regex", ""),
                require_header=params.get("require_header", ""),
                max_requests_per_min=int(params.get("max_requests_per_min", 0)),
                action=params.get("action", "block"),
                reason=f"Virtual patch deployed via Police Card {card_id}",
                source="police",
                enabled=True,
            )
            saved = self.policy.add_virtual_patch(rule)
            result_msg = f"Virtual Patch '{saved.name}' aktif secara instan tanpa restart aplikasi."
        elif action_type == "circuit_breaker":
            prefix = params.get("path_prefix", card.location.split(" ")[-1])
            self.policy.trip_circuit_breaker(prefix, f"Quarantined via Police Card {card_id}", source="police_decision")
            result_msg = f"Endpoint '{prefix}' dikarantina ke mode 503 Maintenance; fitur website lain tetap berjalan normal."
        else:
            raise ValueError(f"Unsupported containment action: {action_type}")

        record = {
            "action_type": action_type,
            "params": params,
            "message": result_msg,
            "executed_at": now_ts(),
        }
        with self._lock:
            card.executed_actions.append(record)
            card.status = "contained"
            card.updated_at = now_ts()

        return {"ok": True, "card_id": card_id, "status": card.status, "action": record}

    def list_cards(self) -> List[Dict[str, Any]]:
        with self._lock:
            items = sorted(self.cards.values(), key=lambda c: c.updated_at, reverse=True)
            return [c.to_dict() for c in items]

    def list_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock:
            return [e.to_dict() for e in list(self.events)[-limit:]][::-1]

    def enrich_card_with_autobot(self, insight: AutobotInsight) -> Optional[PoliceDecisionCard]:
        """Enrich an existing Police Decision Card (or attach AI findings) after Brain 2 completes async learning."""
        with self._lock:
            card = self.cards.get(insight.card_id) if insight.card_id else None
            if card is None:
                # Fallback: match latest card for same client_ip + endpoint
                for c in sorted(self.cards.values(), key=lambda x: x.updated_at, reverse=True):
                    if c.client_ip == insight.client_ip and insight.endpoint in c.location:
                        card = c
                        break
            if card is None:
                return None

            card.updated_at = now_ts()
            card.confidence = max(card.confidence, insight.confidence)
            val_msg = insight.validation.get("reason", "")
            ai_note = (
                f" [Autobot {insight.engine}]: {insight.reasoning_id}"
                + (f" ({val_msg})" if val_msg else "")
            )
            if ai_note not in card.executive_summary:
                card.executive_summary = f"{card.executive_summary}{ai_note}"
            card.technical_summary = f"{insight.kill_chain_summary} | Engine: {insight.engine}"
            card.timeline.append(
                {
                    "timestamp": insight.created_at,
                    "event_type": f"autobot_{insight.deployment_status}",
                    "path": insight.endpoint,
                    "summary": f"Autobot ({insight.engine}) -> {insight.attack_family} [{insight.deployment_status.upper()}]: {val_msg or insight.reasoning_id}",
                    "mitre": "Defense Evasion / Adaptive Learning",
                }
            )
            if insight.deployment_status == "active":
                card.status = "contained"
                card.executed_actions.append(
                    {
                        "action_type": "autobot_auto_shield",
                        "params": {"rule_id": insight.deployed_rule_id, "attack_family": insight.attack_family},
                        "message": f"Autobot ({insight.engine}) otomatis memasang perlindungan teruji untuk {insight.attack_family}.",
                        "executed_at": now_ts(),
                    }
                )
            elif insight.candidate_rule and insight.validation.get("passed"):
                # Prepend 1-click Virtual Patch option synthesized by Autobot
                if not any(o.params.get("block_regex") == insight.candidate_rule.get("block_regex") for o in card.options):
                    card.options.insert(
                        0,
                        ContainmentOption(
                            tier=1,
                            action_type="virtual_patch",
                            title=f"🤖 Aktifkan Rule AI Autobot ({insight.attack_family})",
                            description_id=f"{insight.reasoning_id} — {val_msg}",
                            normal_user_impact="0% (sudah lolos uji mandiri anti-false-positive terhadap traffic normal).",
                            params=dict(insight.candidate_rule),
                            recommended=True,
                        ),
                    )
            return card

    def _classify_family(self, event_type: str) -> str:
        if "zero_day" in event_type:
            return "autobot_zero_day"
        if "canary" in event_type or "honeytoken" in event_type or "ai_agent" in event_type:
            return "deception_or_ai_recon"
        if "idor" in event_type:
            return "idor_exfiltration"
        if "server_runtime" in event_type:
            return "server_intrusion"
        if "mobile" in event_type:
            return "mobile_abuse"
        if "virtual_patch" in event_type:
            return "shield_blocked"
        return event_type

    def _create_card(
        self,
        event: SecurityEvent,
        evidence: Optional[EvidenceCapture],
        family: str,
    ) -> PoliceDecisionCard:
        confirmed = bool(event.details.get("confirmed_intrusion")) or event.event_type in (
            "sdk_idor_violation",
            "idor_bulk_exfiltration",
            "server_runtime_intrusion",
        )
        blocked_already = event.event_type in ("virtual_patch_blocked", "virtual_patch_tarpitted", "honeytoken_reuse")

        if confirmed:
            verdict = "CONFIRMED_INTRUSION"
        elif blocked_already or event.event_type == "canary_triggered":
            verdict = "ACTIVE_ATTACK_BLOCKED"
        else:
            verdict = "PROACTIVE_VULNERABILITY"

        title, exec_summary, biz_risk, neg_ctrl, fix_info, options = self._build_guidance(event, family)

        card = PoliceDecisionCard(
            id=new_id("pol"),
            created_at=event.timestamp,
            updated_at=event.timestamp,
            status="contained" if blocked_already else "open",
            verdict_badge=verdict,
            severity=event.severity,
            confidence=event.confidence,
            title=title,
            location=f"{event.method} {event.path}",
            actor_id=event.actor_id,
            client_ip=event.client_ip,
            executive_summary=exec_summary,
            business_risk_10m=biz_risk,
            technical_summary=event.summary,
            mitre_chain=[{"tactic": event.mitre_tactic, "technique": event.mitre_technique, "event": event.event_type}],
            timeline=[
                {
                    "timestamp": event.timestamp,
                    "event_type": event.event_type,
                    "path": event.path,
                    "summary": event.summary,
                    "mitre": f"{event.mitre_tactic} ({event.mitre_technique})",
                }
            ],
            evidence_samples=[evidence.to_dict()] if evidence else [],
            negative_control=neg_ctrl,
            blast_radius=self._compute_blast_radius(event, family),
            options=options,
            permanent_fix=fix_info,
        )
        return card

    def _update_card(
        self,
        card: PoliceDecisionCard,
        event: SecurityEvent,
        evidence: Optional[EvidenceCapture],
    ) -> PoliceDecisionCard:
        card.updated_at = event.timestamp
        card.confidence = max(card.confidence, event.confidence)
        if event.severity == "critical":
            card.severity = "critical"
        if event.details.get("confirmed_intrusion"):
            card.verdict_badge = "CONFIRMED_INTRUSION"
        if not any(m["technique"] == event.mitre_technique and m["event"] == event.event_type for m in card.mitre_chain):
            card.mitre_chain.append({"tactic": event.mitre_tactic, "technique": event.mitre_technique, "event": event.event_type})
        card.timeline.append(
            {
                "timestamp": event.timestamp,
                "event_type": event.event_type,
                "path": event.path,
                "summary": event.summary,
                "mitre": f"{event.mitre_tactic} ({event.mitre_technique})",
            }
        )
        if len(card.timeline) > 25:
            card.timeline = card.timeline[-25:]
        if evidence and len(card.evidence_samples) < 5:
            card.evidence_samples.append(evidence.to_dict())
        card.blast_radius["events_correlated"] = len(card.timeline)
        return card

    def _compute_blast_radius(self, event: SecurityEvent, family: str) -> Dict[str, Any]:
        rate = float(event.details.get("estimated_rate_per_min", 0))
        return {
            "affected_endpoint": event.path,
            "actor_scope": event.actor_id,
            "ip_scope": event.client_ip,
            "events_correlated": 1,
            "estimated_exfil_rate_per_min": rate,
            "projected_10m_records": int(rate * 10) if rate else 0,
            "other_services_impacted": family == "server_intrusion",
        }

    def _build_guidance(self, event: SecurityEvent, family: str):
        path = event.path
        route_prefix = event.details.get("route_prefix") or (
            re.sub(r"/\d+$", "", path) if re.search(r"/\d+$", path) else path
        )

        if family == "idor_exfiltration":
            count = event.details.get("unique_ids_count", 1)
            rate = event.details.get("estimated_rate_per_min", 10)
            title = f"Kebocoran Data Aktif (IDOR) pada {route_prefix}/:id"
            exec_summary = (
                f"Attacker SUDAH MASUK memakai sesi '{event.actor_id}' (IP {event.client_ip}). "
                f"Analoginya: tamu hotel yang punya kunci kamar 101 sedang membuka kamar tamu lain satu per satu "
                f"({count} data diakses tidak wajar)."
            )
            biz_risk = (
                f"Jika didiamkan 10 menit ke depan pada kecepatan ~{rate} objek/menit, "
                f"sekitar ~{int(rate * 10)} data pelanggan berisiko tersedot keluar."
            )
            neg_ctrl = "Negative Control: User normal hanya mengakses 1-2 data miliknya sendiri; aktor ini mengakses banyak ID berbeda secara cepat/lintas kepemilikan."
            fix_info = VULN_FIX_PLAYBOOK["idor"]
            options = [
                ContainmentOption(
                    tier=1,
                    action_type="freeze_actor",
                    title="Kunci Sesi Pelaku Saja (Surgical)",
                    description_id=f"Cabut akses aktor '{event.actor_id}' seketika untuk menghentikan sedotan data.",
                    normal_user_impact="0% user normal terdampak (hanya 1 akun pelaku dikunci).",
                    params={"actor_id": event.actor_id},
                    recommended=True,
                ),
                ContainmentOption(
                    tier=2,
                    action_type="virtual_patch",
                    title="Aktifkan Virtual Brake di Middleware",
                    description_id=f"Pasang batas ketat (maks 3 req/menit per aktor) di {route_prefix}/:id sambil menunggu developer deploy fix ownership.",
                    normal_user_impact="Rendah — user normal jarang membuka >3 detail objek per menit.",
                    params={
                        "name": f"police-idor-brake-{route_prefix.strip('/').replace('/', '-')}",
                        "path_pattern": f"^{re.escape(route_prefix)}/\\d+",
                        "methods": ["GET"],
                        "max_requests_per_min": 3,
                        "action": "block",
                    },
                ),
                ContainmentOption(
                    tier=3,
                    action_type="circuit_breaker",
                    title="Karantina Endpoint Ini Saja (Mode Maintenance)",
                    description_id=f"Putus sementara hanya {route_prefix} (HTTP 503); fitur login, katalog, dan transaksi lain tetap 100% hidup.",
                    normal_user_impact="Terlokalisasi hanya pada fitur detail ini.",
                    params={"path_prefix": route_prefix},
                ),
            ]
            return title, exec_summary, biz_risk, neg_ctrl, fix_info, options

        if family == "autobot_zero_day":
            reasons = ", ".join(event.details.get("anomaly_reasons", [])) or "pola mutasi tidak dikenal"
            score = event.details.get("anomaly_score", event.confidence)
            title = f"🤖 Mutasi / Zero-Day Anomali di {path} (Skor {score}/100)"
            exec_summary = (
                f"Penyerang dari IP {event.client_ip} mengirim payload bermutasi yang melewati signature statis pada {path} "
                f"(indikator: {reasons}). Otak AI Autobot sedang menganalisis & menguji aturan pertahanan baru secara asinkron."
            )
            biz_risk = (
                "AI attacker seperti ARTEX/Decepticon sering memutasi encoding/syntax untuk melewati WAF biasa; "
                "tanpa adaptive rule atau tarpit, eksploitasi bisa tembus dalam beberapa menit."
            )
            neg_ctrl = f"Baseline Control: Request menyimpang jauh dari kontrak normal {path} ({reasons})."
            fix_info = {
                "title": "Validasi Input Ketat (Allowlist) + Pertahankan Autobot Adaptive Rule",
                "code_fix": "Terapkan validasi tipe/schema ketat pada parameter input, hindari evaluasi ekspresi dinamis, dan review rule hasil sintesis Autobot.",
            }
            options = [
                ContainmentOption(
                    tier=1,
                    action_type="tarpit_ip",
                    title="Aktifkan Counter-AI Decoy Labyrinth (Tarpit)",
                    description_id=f"Jebak IP {event.client_ip} ke labirin umpan palsu agar AI attacker habis waktu & token tanpa sadar diblokir.",
                    normal_user_impact="0% user normal terdampak.",
                    params={"client_ip": event.client_ip},
                    recommended=True,
                ),
                ContainmentOption(
                    tier=2,
                    action_type="block_ip",
                    title="Blokir Penuh IP Penyerang",
                    description_id=f"Tolak semua request lanjutan dari {event.client_ip} dengan HTTP 403.",
                    normal_user_impact="0% user normal terdampak.",
                    params={"client_ip": event.client_ip},
                ),
                ContainmentOption(
                    tier=3,
                    action_type="circuit_breaker",
                    title=f"Karantina Sementara {path}",
                    description_id=f"Alihkan {path} ke 503 Maintenance jika indikasi kebocoran berlanjut.",
                    normal_user_impact="Hanya endpoint ini yang sementara nonaktif.",
                    params={"path_prefix": path},
                ),
            ]
            return title, exec_summary, biz_risk, neg_ctrl, fix_info, options

        if family == "deception_or_ai_recon":
            title = f"Terdeteksi Pentester / AI Agent (Gaya ARTEX/Decepticon) dari {event.client_ip}"
            exec_summary = (
                f"Pengunjung dari IP {event.client_ip} memicu jebakan/pola scanning adaptif khas AI pentest agent. "
                "User manusia biasa tidak mungkin menyentuh endpoint jebakan atau melakukan probing secepat ini."
            )
            biz_risk = "Dalam 5-10 menit ke depan, agent otomatis akan memetakan seluruh API dan mencoba merangkai exploit (SQLi/IDOR/Auth Bypass)."
            neg_ctrl = "Negative Control: Endpoint jebakan (Canary) tidak pernah dipanggil oleh kode frontend/mobile resmi (Zero False Positive)."
            fix_info = {
                "title": "Pertahankan Canary Trap & Pastikan Policy Hasil Sparring Aktif",
                "code_fix": "Review log endpoint yang baru saja di-probe attacker lalu pastikan semua route sensitif memiliki auth & validasi ketat.",
            }
            options = [
                ContainmentOption(
                    tier=1,
                    action_type="tarpit_ip",
                    title="Aktifkan Silent Tarpit (Kuras Waktu & Token AI)",
                    description_id=f"Alihkan IP {event.client_ip} ke respons lambat + data umpan palsu agar AI penyerang macet tanpa sadar diblokir.",
                    normal_user_impact="0% user normal terdampak.",
                    params={"client_ip": event.client_ip},
                    recommended=True,
                ),
                ContainmentOption(
                    tier=2,
                    action_type="block_ip",
                    title="Blokir Penuh IP Penyerang",
                    description_id=f"Tolak semua koneksi dari {event.client_ip} dengan HTTP 403.",
                    normal_user_impact="0% user normal terdampak (kecuali di balik NAT kantor yang sama).",
                    params={"client_ip": event.client_ip},
                ),
            ]
            return title, exec_summary, biz_risk, neg_ctrl, fix_info, options

        if family == "server_intrusion":
            title = f"INTRUSI SERVER RUNTIME: {event.details.get('rule', 'Suspicious Process')}"
            exec_summary = (
                f"Sensor server menangkap proses berbahaya `{event.details.get('process')}` pada host `{event.details.get('host')}`. "
                "Ini indikasi penyerang sudah berhasil mengeksekusi perintah di dalam server (RCE / Reverse Shell)."
            )
            biz_risk = "Risiko sangat tinggi dalam < 5 menit: pencurian kredensial `.env`/database, eskalasi ke root, dan penyebaran ke server lain."
            neg_ctrl = "Negative Control: Proses aplikasi web normal tidak pernah men-spawn shell interaktif atau membaca file rahasia sistem."
            fix_info = VULN_FIX_PLAYBOOK["cmd_injection"]
            options = [
                ContainmentOption(
                    tier=1,
                    action_type="readonly_actor",
                    title="Kunci Aktor & Putus Egress",
                    description_id="Bekukan seluruh sesi terkait & rotasi segera kredensial `.env` / DB / Cloud Token pada host terdampak.",
                    normal_user_impact="Hanya sesi/host terkait yang diisolasi.",
                    params={"actor_id": event.actor_id},
                    recommended=True,
                ),
                ContainmentOption(
                    tier=3,
                    action_type="circuit_breaker",
                    title="Karantina Jalur Masuk API Terkait",
                    description_id="Putus jalur masuk HTTP sementara untuk mencegah perintah C2 tambahan masuk melalui web app.",
                    normal_user_impact="Endpoint target sementara maintenance (503).",
                    params={"path_prefix": "/api"},
                ),
            ]
            return title, exec_summary, biz_risk, neg_ctrl, fix_info, options

        # Generic exploit attempt or succeeded (SQLi, Traversal, XSS, Mobile, Shield Blocked)
        vuln_type = event.details.get("vuln_type")
        if not vuln_type:
            rule_name = str(event.details.get("rule_name", "")).lower()
            for candidate in ("ssti", "nosql", "xxe", "obfuscated_sqli", "sqli", "xss", "path_traversal", "cmd_injection", "idor", "auth"):
                if candidate in rule_name:
                    vuln_type = candidate
                    break
            else:
                vuln_type = "virtual_patch" if "virtual_patch" in event.event_type else "anomaly"
        pb = VULN_FIX_PLAYBOOK.get(vuln_type, VULN_FIX_PLAYBOOK["sqli"])
        is_confirmed = bool(event.details.get("confirmed_intrusion"))
        if event.event_type in ("virtual_patch_blocked", "virtual_patch_tarpitted"):
            rule_label = event.details.get("rule_name", vuln_type)
            title = f"Serangan Dicegat Virtual Patch ({vuln_type.upper()}) di {path}"
            exec_summary = (
                f"Serangan bertipe {vuln_type.upper()} pada {path} dari {event.client_ip} berhasil dicegat langsung oleh "
                f"Virtual Patch `{rule_label}` sebelum menyentuh aplikasi."
            )
        else:
            title = (
                f"CELAH TEMBUS ({vuln_type.upper()}) di {path}"
                if is_confirmed
                else f"Aktivitas Serangan ({event.event_type}) pada {path}"
            )
            exec_summary = (
                f"Terdeteksi serangan {vuln_type.upper()} pada {path} dari {event.client_ip}. "
                + (
                    "PERINGATAN: Respons server menunjukkan celah ini BELUM tertutup dan berhasil mengembalikan data!"
                    if is_confirmed
                    else "Guardian telah mencatat bukti lengkap untuk evaluasi & pencegahan."
                )
            )
        biz_risk = (
            "Dalam hitungan menit, attacker bisa menyedot seluruh isi database atau membaca file rahasia server (.env/config)."
            if is_confirmed
            else "Jika ada variasi payload yang lolos, risiko kebocoran data meningkat."
        )
        neg_ctrl = f"Negative Control: Payload berbahaya pada {path} memicu HTTP {event.details.get('status_code', 'N/A')} dengan pola output menyimpang dari request normal."
        options = [
            ContainmentOption(
                tier=1,
                action_type="virtual_patch",
                title=f"Pasang Virtual Patch {vuln_type.upper()} Instan",
                description_id=f"Blokir pola payload {vuln_type.upper()} di middleware pada {path} tanpa perlu ubah kode/restart server.",
                normal_user_impact="0% — hanya payload eksploitasi yang diblokir.",
                params={
                    "name": f"police-vp-{vuln_type}-{path.strip('/').replace('/', '-') or 'root'}",
                    "path_pattern": f"^{re.escape(path)}",
                    "methods": [event.method],
                    "block_regex": pb.get("virtual_patch_regex", ""),
                    "action": "block",
                },
                recommended=True,
            ),
            ContainmentOption(
                tier=2,
                action_type="tarpit_ip",
                title="Alihkan Penyerang ke Silent Tarpit",
                description_id=f"Perlambat dan jebak IP {event.client_ip} agar tidak sempat mencoba celah lain.",
                normal_user_impact="0% user normal terdampak.",
                params={"client_ip": event.client_ip},
            ),
            ContainmentOption(
                tier=3,
                action_type="circuit_breaker",
                title=f"Karantina Endpoint {path}",
                description_id=f"Ubah {path} ke mode 503 Maintenance sampai patch kode permanen selesai di-deploy.",
                normal_user_impact="Hanya endpoint ini yang sementara nonaktif.",
                params={"path_prefix": path},
            ),
        ]
        return title, exec_summary, biz_risk, neg_ctrl, pb, options

    def _send_webhook(self, card: PoliceDecisionCard) -> None:
        try:
            data = json.dumps(
                {
                    "text": f"[Guardian Police] {card.verdict_badge}: {card.title} ({card.location})",
                    "card": card.to_dict(),
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                self.webhook_url,
                data=data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            urllib.request.urlopen(req, timeout=3)
        except Exception:
            pass
