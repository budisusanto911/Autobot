"""Bounded in-process telemetry. Never performs network or IP lookups."""
from __future__ import annotations

from collections import Counter, deque
import csv
import hashlib
import ipaddress
import os
import re
import secrets
import threading
import time

from .models import SecurityEvent, new_id


PRIVATE_NETWORKS = tuple(ipaddress.ip_network(prefix) for prefix in
                         ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7"))


class Locations:
    """Optional offline prefix table. Prefer the most specific configured prefix."""

    def __init__(self, filename):
        self.tables = {4: {}, 6: {}}
        if filename:
            with open(filename, encoding="utf-8-sig", newline="") as csvfile:
                rows = csv.DictReader(csvfile)
                if not {"cidr", "lat", "lon", "label"}.issubset(rows.fieldnames or ()):
                    raise ValueError("GUARDIAN_GEO_CSV needs cidr,lat,lon,label")
                for row in rows:
                    network = ipaddress.ip_network(row["cidr"])
                    lat, lon = float(row["lat"]), float(row["lon"])
                    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
                        raise ValueError("Invalid coordinates in GUARDIAN_GEO_CSV")
                    table = self.tables[network.version].setdefault(network.prefixlen, {})
                    table[int(network.network_address)] = [lat, lon, row["label"][:60]]
        self.prefixes = {v: sorted(table, reverse=True) for v, table in self.tables.items()}

    def get(self, ip):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for size in self.prefixes[addr.version]:
            shift = addr.max_prefixlen - size
            location = self.tables[addr.version][size].get(int(addr) >> shift << shift)
            if location:
                return location
        return None


class Radar:
    def __init__(self, capacity=1000, geo_csv=None):
        self.buffer = deque(maxlen=capacity)
        self.changed = threading.Condition()
        self.slots = threading.BoundedSemaphore(8)
        self.stopped = False
        self.sequence = 0
        self.session = secrets.token_hex(6)
        self.secret = secrets.token_bytes(16)
        self.geo = Locations(geo_csv or os.getenv("GUARDIAN_GEO_CSV"))
        self.logins = deque(maxlen=2000)
        self.seen_chains = deque(maxlen=500)
        self.totals = Counter()

    def alias(self, value):
        return hashlib.blake2s(str(value).encode(), key=self.secret, digest_size=8).hexdigest()

    def record(self, source, ip, path, category, action, **details):
        path = str(path).partition("?")[0].partition("#")[0][:180]
        ip = str(ip)[:80]
        row = dict(source=source, ip=ip, path=path, category=category, action=str(action)[:90],
                   geo=self.geo.get(ip), **details)
        with self.changed:
            self.sequence += 1
            row.update(seq=self.sequence, at=time.time())
            self.totals[source] += 1
            self.buffer.append(row)
            self.changed.notify_all()
        return row

    def request(self, ip, path, method, status, headers):
        action = headers.get("X-Guardian-Action") or headers.get("X-Guardian-Status")
        if action and status >= 400:
            category = "blocked"
        elif action in ("decoy", "tarpitted", "virtual_patch_tarpit"):
            category = "automation"
        elif status >= 400:
            category = "warning"
        else:
            category = "traffic"
        return self.record("http", ip, path, category, action or "response", method=method, status=status)

    def event(self, event, card):
        kind = event.event_type
        category = "critical" if event.severity == "critical" else "alert"
        if kind.startswith("ai_agent") or kind == "canary_triggered":
            category = "automation"
        elif kind in ("virtual_patch_blocked", "websocket_cswsh_blocked", "websocket_frame_blocked"):
            category = "blocked"
        self.record("signal", event.client_ip, event.path, category, kind, method=event.method,
                    actor=self.alias(event.actor_id), card=card.id, score=event.confidence,
                    origin=event.source, evidence=event.evidence_id, event_id=event.id)

    def insight(self, insight):
        self.record("autobot", insight.client_ip, insight.endpoint, "alert", insight.deployment_status,
                    engine=insight.engine, family=insight.attack_family, card=insight.card_id,
                    actor=self.alias(insight.actor_id), score=insight.confidence)

    def network(self, data):
        """Correlate explicit successful internal logins from an authorized sensor."""
        if not isinstance(data, dict) or data.keys() - {"src", "dst", "kind", "sensor", "account", "port"}:
            raise ValueError("Expected network metadata only")
        kind, sensor = data.get("kind"), data.get("sensor")
        if kind not in ("connection", "denied", "login_success", "login_failed"):
            raise ValueError("Unknown sensor event kind")
        if not isinstance(sensor, str) or not re.fullmatch(r"[a-zA-Z0-9._-]{1,64}", sensor):
            raise ValueError("Invalid sensor name")
        if not all(isinstance(data.get(k), str) and "%" not in data[k] for k in ("src", "dst")):
            raise ValueError("Expected src and dst IP addresses")
        src, dst = (ipaddress.ip_address(data[k]) for k in ("src", "dst"))
        if src == dst or any(a.is_multicast or a.is_unspecified for a in (src, dst)):
            raise ValueError("Expected distinct unicast addresses")
        port = data.get("port")
        if port is not None and (type(port) is not int or not 1 <= port <= 65535):
            raise ValueError("Invalid port")
        account = data.get("account", "")
        if not isinstance(account, str) or len(account) > 128 or (kind == "login_success" and not account.strip()):
            raise ValueError("Expected a short account reference for successful login")
        actor = self.alias(account) if account else ""
        category = "warning" if kind in ("denied", "login_failed") else "traffic"
        with self.changed:
            row = self.record("network", src, dst, category, kind, sensor=sensor, actor=actor, port=port)
            internal = all(any(a in network for network in PRIVATE_NETWORKS) for a in (src, dst))
            if kind != "login_success" or not internal:
                return row, None
            now = time.monotonic()
            for history in (self.logins, self.seen_chains):
                while history and now - history[0][0] > 300:
                    history.popleft()
            previous = next((a for _, a, b, identity in reversed(self.logins)
                             if b == src and a != dst and identity == actor), None)
            self.logins.append((now, src, dst, actor))
            if previous is None:
                return row, None
            chain = (str(previous), str(src), str(dst))
            if any(key == (chain, actor) for _, key in self.seen_chains):
                return row, None
            self.seen_chains.append((now, (chain, actor)))
        event = SecurityEvent(
            id=new_id("evt"), timestamp=time.time(), source="network_sensor",
            event_type="possible_lateral_movement", severity="high", confidence=65,
            mitre_tactic="Lateral Movement", mitre_technique="T1021",
            client_ip=str(previous), actor_id="network:" + actor, method="LOGIN",
            path=" → ".join(chain),
            summary="Dua login internal berurutan untuk akun yang sama dalam 5 menit. Periksa izin dan log host.",
            details={"hosts": list(chain), "window_seconds": 300, "confirmed_intrusion": False},
        )
        return row, event

    def snapshot(self, after=None, session=None, wait=0):
        with self.changed:
            if wait and after == self.sequence and session == self.session:
                self.changed.wait_for(lambda: self.sequence != after or self.stopped, timeout=wait)
            first = self.buffer[0]["seq"] if self.buffer else 1
            reset = (session != self.session or after is None or not first - 1 <= after <= self.sequence)
            rows = list(self.buffer)[-300:] if reset else [e for e in self.buffer if e["seq"] > after]
            return dict(session=self.session, cursor=self.sequence, reset=reset,
                        totals=dict(self.totals), events=rows, capacity=self.buffer.maxlen)

    def stop(self):
        with self.changed:
            self.stopped = True
            self.changed.notify_all()

    def context(self, seq, session):
        """Only aggregate counters leave this boundary for optional model assistance."""
        with self.changed:
            selected = next((e for e in self.buffer if type(seq) is int and e["seq"] == seq), None)
            if session != self.session or not selected:
                raise ValueError("Event no longer available")
            rows = [e for e in self.buffer if e["ip"] == selected["ip"]
                    and 0 <= selected["at"] - e["at"] <= 300 and e["seq"] <= seq]
        counts = Counter(e["category"] for e in rows)
        http = [e for e in rows if e["source"] == "http"]
        return {"http_count": len(http), "unique_paths": len({e["path"] for e in http}),
                "blocked_http": sum(e["category"] == "blocked" for e in http),
                "failed_logins": sum(e["action"] == "login_failed" for e in rows),
                "lateral_signal": any(e["action"] == "possible_lateral_movement" for e in rows),
                "critical_signals": counts["critical"], "alerts": counts["alert"],
                "automation_signals": counts["automation"]}
