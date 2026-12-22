"""A tiny configurable HTTP server so every check is tested against real
HTTP traffic, without touching the internet."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest


class Site:
    def __init__(self) -> None:
        # path -> (status, headers, body)
        self.routes: dict[str, tuple[int, dict[str, str], bytes]] = {}
        self.default = (404, {"Content-Type": "text/html"}, b"<html><body>Not found</body></html>")
        self.reflect_origin = False
        self.base = ""

    def add(self, path: str, body: str | bytes = "", status: int = 200, **headers: str) -> None:
        if isinstance(body, str):
            body = body.encode()
        hdrs = {k.replace("_", "-"): v for k, v in headers.items()}
        hdrs.setdefault("Content-Type", "text/html")
        self.routes[path] = (status, hdrs, body)


@pytest.fixture
def site():
    s = Site()

    class Handler(BaseHTTPRequestHandler):
        def _serve(self):
            status, headers, body = s.routes.get(self.path.split("?")[0], s.default)
            self.send_response(status)
            for k, v in headers.items():
                for item in (v if isinstance(v, list) else [v]):
                    self.send_header(k, item)
            origin = self.headers.get("Origin")
            if s.reflect_origin and origin:
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        do_GET = do_POST = do_HEAD = _serve

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    s.base = f"http://127.0.0.1:{server.server_address[1]}"
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    yield s
    server.shutdown()
