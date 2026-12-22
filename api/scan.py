"""Vercel Python function: POST /api/scan {"url": "...", "consent": true}

Public, so it is defensive: only public IPs and web ports (SSRF guard in
websec_audit.net, applied on every redirect hop), consent required, small
per-instance rate limit, and the scan itself is passive.
"""

from __future__ import annotations

import json
import os
import sys
import time
from collections import defaultdict, deque
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from websec_audit.net import BlockedTarget, FetchError  # noqa: E402
from websec_audit.report import render  # noqa: E402
from websec_audit.scanner import normalize_url, scan  # noqa: E402

WINDOW_S = 600
MAX_PER_WINDOW = 8
_hits: dict[str, deque] = defaultdict(deque)


def _limited(ip: str) -> bool:
    now = time.time()
    q = _hits[ip]
    while q and now - q[0] > WINDOW_S:
        q.popleft()
    if len(q) >= MAX_PER_WINDOW:
        return True
    q.append(now)
    return False


class handler(BaseHTTPRequestHandler):
    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        self._send(405, {"error": "Use POST with JSON {\"url\": ..., \"consent\": true}."})

    def do_POST(self) -> None:
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 4096)
            data = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, json.JSONDecodeError):
            return self._send(400, {"error": "Body must be JSON."})
        if not isinstance(data, dict) or data.get("consent") is not True:
            return self._send(400, {"error": "Please confirm you own this website or have permission to test it."})
        try:
            url = normalize_url(str(data.get("url", ""))[:300])
        except ValueError as exc:
            return self._send(400, {"error": str(exc)})

        ip = (self.headers.get("x-forwarded-for") or self.client_address[0] or "?").split(",")[0].strip()
        if _limited(ip):
            return self._send(429, {"error": "Too many scans from your address. Please wait a few minutes."})

        try:
            rep = scan(url, timeout=7.0)
        except BlockedTarget as exc:
            return self._send(400, {"error": f"Blocked: {exc}. Only public websites can be scanned."})
        except FetchError as exc:
            return self._send(502, {"error": f"Could not reach the site: {exc}"})
        except Exception:  # noqa: BLE001 - never leak a stack trace to the browser
            return self._send(500, {"error": "The scan failed unexpectedly. Please try again."})
        return self._send(200, {"report": rep.to_dict(), "report_html": render(rep)})
