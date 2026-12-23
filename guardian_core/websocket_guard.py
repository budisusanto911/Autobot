"""RFC 6455 WebSocket Reverse Proxy, CSWSH Origin Guard, and Real-Time Frame Inspector.

Implements deterministic socket-level inspection for WebSocket connections (RFC 6455):
1. Handshake validation:
   - Blocks Cross-Site WebSocket Hijacking (CSWSH) via strict Origin validation.
   - Enforces active Police Containments (blocked IPs, frozen actors, blocked fingerprints, circuit breakers).
2. Real-time RFC 6455 frame parsing on the live bidirectional TCP tunnel:
   - Parses FIN, opcode, MASK bit, extended payload lengths (16-bit / 64-bit), and unmasks client frames.
   - Enforces max_ws_frame_bytes (closes with RFC 6455 status 1009 Message Too Big).
   - Inspects text/continuation frames against ATTACK_SIGNATURES, MUTATION_FAMILIES, active VirtualPatchRules,
     and honeytokens BEFORE forwarding bytes to the upstream socket.
   - On violation, immediately sends RFC 6455 Close frame (1008 Policy Violation) and tears down both sockets.
"""

from __future__ import annotations

import json
import re
import socket
import ssl
import struct
import threading
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Tuple

from .autobot import MUTATION_FAMILIES, recursive_unquote


# RFC 6455 opcodes
OP_CONT = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA


def is_websocket_upgrade(headers: Dict[str, str]) -> bool:
    """Return True if HTTP headers request an RFC 6455 WebSocket upgrade."""
    upgrade = ""
    connection = ""
    for k, v in headers.items():
        kl = k.lower()
        if kl == "upgrade":
            upgrade = v.strip().lower()
        elif kl == "connection":
            connection = v.strip().lower()
    return upgrade == "websocket" and "upgrade" in connection


def validate_ws_origin(
    headers: Dict[str, str],
    allowed_origins: List[str],
    enforce_same_origin: bool = True,
) -> Tuple[bool, str]:
    """Validate the Origin header to prevent Cross-Site WebSocket Hijacking (CSWSH).

    Per RFC 6455 §10.2 & MDN WebSockets security guidance: browsers always send an Origin
    header on WebSocket upgrades, and servers MUST verify it against trusted origins.
    """
    origin = ""
    host = ""
    for k, v in headers.items():
        kl = k.lower()
        if kl == "origin":
            origin = v.strip()
        elif kl == "host":
            host = v.strip()

    if not origin:
        # Non-browser clients (CLI, server-to-server) may omit Origin.
        return True, ""

    if allowed_origins:
        normalized_origin = origin.rstrip("/").lower()
        for allowed in allowed_origins:
            if allowed.strip().rstrip("/").lower() == normalized_origin:
                return True, ""
        return False, f"Origin '{origin}' is not in ws_allowed_origins"

    if enforce_same_origin and host:
        parsed_origin = urllib.parse.urlparse(origin)
        origin_netloc = (parsed_origin.netloc or "").lower()
        expected_host = host.lower()
        if origin_netloc != expected_host:
            # Also compare hostname-only when default ports (80/443) are implicit
            origin_host = (parsed_origin.hostname or "").lower()
            host_only = expected_host.split(":", 1)[0]
            origin_port = parsed_origin.port or (443 if parsed_origin.scheme == "https" else 80)
            if ":" in expected_host:
                try:
                    expected_port = int(expected_host.split(":", 1)[1])
                except ValueError:
                    expected_port = -1
            else:
                expected_port = 443 if parsed_origin.scheme == "https" else 80
            if not (origin_host == host_only and origin_port == expected_port):
                return False, f"Cross-site WebSocket Origin '{origin}' does not match Host '{host}'"

    return True, ""


def build_ws_close_frame(status_code: int = 1008, reason: str = "Policy violation") -> bytes:
    """Build an unmasked server-to-client RFC 6455 Close frame."""
    reason_bytes = reason.encode("utf-8")[:120]
    payload = struct.pack("!H", status_code) + reason_bytes
    header = bytes([0x80 | OP_CLOSE, len(payload)])
    return header + payload


def _recv_exact(sock: socket.socket, n: int) -> Optional[bytes]:
    buf = bytearray()
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except (OSError, socket.timeout):
            return None
        if not chunk:
            return None
        buf.extend(chunk)
    return bytes(buf)


def read_ws_frame(sock: socket.socket, max_frame_bytes: int) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Read and parse a single RFC 6455 WebSocket frame from `sock`.

    Returns (frame_dict, error_code) where frame_dict has:
      fin, opcode, masked, payload (unmasked bytes), raw (original wire bytes).
    error_code is None on success, "eof" on clean close, or "frame_too_large" / "protocol_error".
    """
    head = _recv_exact(sock, 2)
    if head is None:
        return None, "eof"

    b1, b2 = head[0], head[1]
    fin = bool(b1 & 0x80)
    opcode = b1 & 0x0F
    masked = bool(b2 & 0x80)
    length = b2 & 0x7F

    raw_parts = [head]

    if length == 126:
        ext = _recv_exact(sock, 2)
        if ext is None:
            return None, "eof"
        raw_parts.append(ext)
        length = struct.unpack("!H", ext)[0]
    elif length == 127:
        ext = _recv_exact(sock, 8)
        if ext is None:
            return None, "eof"
        raw_parts.append(ext)
        length = struct.unpack("!Q", ext)[0]

    if length > max_frame_bytes:
        return None, "frame_too_large"

    mask_key = b""
    if masked:
        mk = _recv_exact(sock, 4)
        if mk is None:
            return None, "eof"
        raw_parts.append(mk)
        mask_key = mk

    payload_raw = _recv_exact(sock, length) if length > 0 else b""
    if payload_raw is None:
        return None, "eof"
    raw_parts.append(payload_raw)

    if masked and payload_raw:
        unmasked = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload_raw))
    else:
        unmasked = payload_raw

    return {
        "fin": fin,
        "opcode": opcode,
        "masked": masked,
        "payload": unmasked,
        "raw": b"".join(raw_parts),
    }, None


def inspect_ws_payload(
    text: str,
    path: str,
    attack_signatures: List[Tuple[str, str, str, re.Pattern[str]]],
    policy: Any,
) -> Optional[Tuple[str, str, str, str]]:
    """Inspect a decoded WebSocket text frame payload.

    Returns (reason_code, detail, mitre_tactic, mitre_technique) if malicious, else None.
    """
    if not text:
        return None

    # 1. Honeytoken reuse over WebSocket
    hit_token = policy.match_honeytoken(text)
    if hit_token:
        return ("honeytoken_reuse", f"Honeytoken '{hit_token[:12]}...' reused inside WebSocket frame", "Credential Access", "T1078")

    decoded = recursive_unquote(text, max_depth=3)

    # 2. Active Virtual Patch Rules targeting this WebSocket path
    for rule in list(policy.virtual_patches):
        if not rule.enabled or rule.shadow or rule.action == "monitor":
            continue
        if rule.block_regex:
            try:
                path_ok = bool(re.search(rule.path_pattern, path))
            except re.error:
                path_ok = rule.path_pattern in path
            if path_ok:
                try:
                    if re.search(rule.block_regex, decoded) or re.search(rule.block_regex, text):
                        return ("virtual_patch_ws", f"Matched Virtual Patch '{rule.name}'", "Initial Access", "T1190")
                except re.error:
                    pass

    # 3. Baseline attack signatures (SQLi, XSS, CMDi, Path Traversal, SSRF)
    for sig_name, tactic, tech, pattern in attack_signatures:
        if pattern.search(decoded) or pattern.search(text):
            return (f"ws_{sig_name}", f"Detected {sig_name.upper()} payload in WebSocket frame", tactic, tech)

    # 4. Mutated payload families (SSTI, NoSQL, Prototype Pollution, Obfuscated SQLi, XXE)
    for fam_key, fam_tech, _fam_desc, fam_pat, _patch_re in MUTATION_FAMILIES:
        if fam_pat.search(decoded) or fam_pat.search(text):
            return (
                f"ws_{fam_key}",
                f"Detected {fam_key.upper()} mutated payload in WebSocket frame",
                "Execution",
                fam_tech,
            )

    return None


def _read_http_response_head(sock: socket.socket, max_bytes: int = 16384) -> Tuple[bytes, bytes]:
    """Read raw HTTP response headers up to \\r\\n\\r\\n; return (head_bytes, leftover_bytes)."""
    buf = bytearray()
    while len(buf) < max_bytes:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
        idx = buf.find(b"\r\n\r\n")
        if idx != -1:
            end = idx + 4
            return bytes(buf[:end]), bytes(buf[end:])
    return bytes(buf), b""


def proxy_websocket_connection(
    client_sock: socket.socket,
    path: str,
    headers: Dict[str, str],
    client_ip: str,
    actor_id: str,
    from_trusted_proxy: bool,
    shield: Any,
    attack_signatures: List[Tuple[str, str, str, re.Pattern[str]]],
) -> None:
    """Perform WebSocket handshake enforcement and live bidirectional RFC 6455 frame inspection."""
    policy = shield.policy
    enforce = policy.mode == "guard"
    max_frame_bytes = int(getattr(policy, "ws_max_frame_bytes", 262_144))

    def _send_http_error(status: int, reason_phrase: str, action: str, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        resp = (
            f"HTTP/1.1 {status} {reason_phrase}\r\n"
            f"Content-Type: application/json\r\n"
            f"X-Guardian-Action: {action}\r\n"
            f"Content-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n"
        ).encode("utf-8") + body
        try:
            client_sock.sendall(resp)
        except OSError:
            pass

    # 1. Active Containment checks before upgrade
    if enforce:
        fp = shield.compute_client_fingerprint(headers)
        if client_ip in policy.blocked_ips or actor_id in policy.frozen_actors or fp in policy.blocked_fingerprints:
            with shield._lock:
                shield.stats["total_requests"] += 1
                shield.stats["blocked"] += 1
            _send_http_error(
                403,
                "Forbidden",
                "ws_containment_blocked",
                {"error": "WebSocket upgrade denied by Guardian containment", "code": "WS_CONTAINMENT_BLOCKED"},
            )
            return

        cb = policy.match_circuit_breaker(path.split("?", 1)[0])
        if cb:
            with shield._lock:
                shield.stats["total_requests"] += 1
                shield.stats["circuit_broken"] += 1
            _send_http_error(
                503,
                "Service Unavailable",
                "circuit_breaker",
                {"error": "WebSocket endpoint temporarily quarantined", "code": "ENDPOINT_QUARANTINED"},
            )
            return

    # 2. RFC 6455 CSWSH Origin validation
    origin_ok, origin_err = validate_ws_origin(
        headers,
        allowed_origins=list(getattr(policy, "ws_allowed_origins", [])),
        enforce_same_origin=bool(getattr(policy, "ws_enforce_same_origin", True)),
    )
    if not origin_ok:
        with shield._lock:
            shield.stats["total_requests"] += 1
            shield.stats["ws_cswsh_blocked"] = shield.stats.get("ws_cswsh_blocked", 0) + 1
            if enforce:
                shield.stats["blocked"] += 1
        shield._emit_event(
            event_type="websocket_cswsh_blocked",
            severity="critical",
            confidence=98,
            mitre_tactic="Credential Access",
            mitre_technique="T1185",
            client_ip=client_ip,
            actor_id=actor_id,
            method="GET",
            path=path.split("?", 1)[0],
            summary=f"Cross-Site WebSocket Hijacking (CSWSH) dicegat pada {path}: {origin_err}",
            details={"origin": headers.get("Origin") or headers.get("origin", ""), "reason": origin_err},
            evidence=None,
        )
        if enforce:
            _send_http_error(
                403,
                "Forbidden",
                "cswsh_blocked",
                {"error": "Cross-Site WebSocket Hijacking (CSWSH) blocked", "code": "WS_CSWSH_BLOCKED", "detail": origin_err},
            )
            return

    # 3. Connect to upstream TCP socket and forward WebSocket upgrade handshake
    try:
        upstream_sock = socket.create_connection((shield.upstream_host, shield.upstream_port), timeout=10.0)
        if shield.upstream_scheme == "https":
            ctx = ssl.create_default_context()
            upstream_sock = ctx.wrap_socket(upstream_sock, server_hostname=shield.upstream_host)
    except OSError as exc:
        _send_http_error(502, "Bad Gateway", "ws_upstream_unreachable", {"error": f"WebSocket upstream error: {exc}"})
        return

    try:
        req_lines = [f"GET {path} HTTP/1.1"]
        for k, v in headers.items():
            kl = k.lower()
            if not from_trusted_proxy and kl in ("x-guardian-actor", "x-user-id"):
                continue
            req_lines.append(f"{k}: {v}")
        req_lines.append(f"X-Forwarded-For: {client_ip}")
        req_lines.append("\r\n")
        upstream_sock.sendall("\r\n".join(req_lines[:-1]).encode("utf-8") + b"\r\n\r\n")

        resp_head, leftover = _read_http_response_head(upstream_sock)
        if not resp_head:
            _send_http_error(502, "Bad Gateway", "ws_bad_handshake", {"error": "Empty WebSocket handshake response"})
            return

        client_sock.sendall(resp_head)
        if leftover:
            client_sock.sendall(leftover)

        # If upstream did not return 101 Switching Protocols, stop here
        first_line = resp_head.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        if " 101 " not in first_line:
            return

        with shield._lock:
            shield.stats["total_requests"] += 1
            shield.stats["allowed"] += 1
            shield.stats["ws_connections"] = shield.stats.get("ws_connections", 0) + 1

        # 4. Bidirectional tunnel: server->client raw relay + client->server RFC 6455 frame inspection
        stop_event = threading.Event()
        client_sock.settimeout(30.0)
        upstream_sock.settimeout(30.0)

        def _relay_upstream_to_client() -> None:
            try:
                while not stop_event.is_set():
                    try:
                        data = upstream_sock.recv(8192)
                    except socket.timeout:
                        continue
                    if not data:
                        break
                    client_sock.sendall(data)
            except OSError:
                pass
            finally:
                stop_event.set()
                try:
                    client_sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass

        t = threading.Thread(target=_relay_upstream_to_client, daemon=True)
        t.start()

        clean_path = path.split("?", 1)[0]
        while not stop_event.is_set():
            frame, err = read_ws_frame(client_sock, max_frame_bytes=max_frame_bytes)
            if err == "frame_too_large":
                with shield._lock:
                    shield.stats["ws_frames_blocked"] = shield.stats.get("ws_frames_blocked", 0) + 1
                    shield.stats["blocked"] += 1
                try:
                    client_sock.sendall(build_ws_close_frame(1009, "WebSocket frame exceeds Guardian limit"))
                except OSError:
                    pass
                break
            if err is not None or frame is None:
                break

            opcode = frame["opcode"]
            if opcode in (OP_TEXT, OP_CONT):
                text = frame["payload"].decode("utf-8", errors="replace")
                hit = inspect_ws_payload(text, clean_path, attack_signatures, policy)
                if hit:
                    reason_code, detail, tactic, tech = hit
                    with shield._lock:
                        shield.stats["ws_frames_blocked"] = shield.stats.get("ws_frames_blocked", 0) + 1
                        if enforce:
                            shield.stats["blocked"] += 1
                    shield._emit_event(
                        event_type="websocket_frame_blocked",
                        severity="critical",
                        confidence=96,
                        mitre_tactic=tactic,
                        mitre_technique=tech,
                        client_ip=client_ip,
                        actor_id=actor_id,
                        method="WS",
                        path=clean_path,
                        summary=f"Frame WebSocket berbahaya diblokir real-time di {clean_path}: {detail}",
                        details={"reason_code": reason_code, "detail": detail, "sample": text[:200]},
                        evidence=None,
                    )
                    if enforce:
                        try:
                            client_sock.sendall(build_ws_close_frame(1008, f"Blocked: {reason_code}"))
                        except OSError:
                            pass
                        break

            try:
                upstream_sock.sendall(frame["raw"])
            except OSError:
                break

            if opcode == OP_CLOSE:
                break

        stop_event.set()
        t.join(timeout=1.0)
    finally:
        try:
            upstream_sock.close()
        except OSError:
            pass
