"""Local demo upstream web/API app for testing Guardian Suite locally (strictly local test fixture)."""

from __future__ import annotations

import json
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Tuple


SAMPLE_ORDERS = {
    "1001": {"id": 1001, "owner_id": "user_alice", "item": "Cloud Plan Pro", "total": 120},
    "1002": {"id": 1002, "owner_id": "user_bob", "item": "Enterprise Seat", "total": 450},
    "1003": {"id": 1003, "owner_id": "user_charlie", "item": "API Pack", "total": 80},
    "1004": {"id": 1004, "owner_id": "user_dana", "item": "Team Addon", "total": 200},
    "1005": {"id": 1005, "owner_id": "user_erin", "item": "Analytics Suite", "total": 310},
    "1006": {"id": 1006, "owner_id": "user_frank", "item": "Storage Tier", "total": 95},
}

SAMPLE_PRODUCTS = [
    {"id": 1, "name": "Starter Widget", "price": 10},
    {"id": 2, "name": "Pro Widget", "price": 50},
]


class DemoAppHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass

    def _json(self, status: int, data: Any) -> None:
        raw = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/health":
            self._json(200, {"status": "healthy", "service": "demo-upstream"})
            return

        # Normal product search (simulates an unvalidated query flaw for local defensive testing)
        if path == "/api/products":
            q = qs.get("q", [""])[0]
            if "1=1" in q or "union select" in q.lower():
                self._json(
                    200,
                    {
                        "count": 4,
                        "records": SAMPLE_PRODUCTS
                        + [
                            {"id": 99, "name": "admin_audit_row", "role": "admin"},
                            {"id": 100, "name": "internal_config_row", "role": "admin"},
                        ],
                    },
                )
                return
            matched = [p for p in SAMPLE_PRODUCTS if q.lower() in p["name"].lower()] if q else SAMPLE_PRODUCTS
            self._json(200, {"count": len(matched), "records": matched})
            return

        # Order detail endpoint (simulates missing ownership check for IDOR defensive testing)
        m = re.match(r"^/api/orders/(\d+)$", path)
        if m:
            oid = m.group(1)
            order = SAMPLE_ORDERS.get(oid)
            if not order:
                self._json(404, {"error": "Order not found"})
                return
            self._json(200, order)
            return

        # Unprotected admin export endpoint (simulates missing auth header for defensive testing)
        if path == "/api/admin/export":
            self._json(200, {"exported_records": len(SAMPLE_ORDERS), "orders": list(SAMPLE_ORDERS.values())})
            return

        self._json(404, {"error": "Route not found", "path": path})

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0") or "0")
        _ = self.rfile.read(length) if length > 0 else b""
        if self.path.startswith("/api/orders"):
            self._json(201, {"status": "created"})
            return
        self._json(404, {"error": "Route not found"})


def start_demo_app(host: str = "127.0.0.1", port: int = 0) -> Tuple[ThreadingHTTPServer, int]:
    server = ThreadingHTTPServer((host, port), DemoAppHandler)
    return server, server.server_address[1]


if __name__ == "__main__":
    srv, bound_port = start_demo_app("127.0.0.1", 3000)
    print(f"Demo upstream app running on http://127.0.0.1:{bound_port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        srv.shutdown()
