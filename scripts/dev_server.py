"""Local preview: serves public/ and /api/scan like Vercel does.
python scripts/dev_server.py [port]"""
import os, sys
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "api"))
from scan import handler as ApiHandler  # noqa: E402

ROOT = os.path.join(os.path.dirname(__file__), "..", "public")


class Dev(SimpleHTTPRequestHandler, ApiHandler):
    def __init__(self, *a, **k):
        super().__init__(*a, directory=ROOT, **k)

    def do_POST(self):
        if self.path.startswith("/api/scan"):
            return ApiHandler.do_POST(self)
        self.send_error(404)

    def do_GET(self):
        if self.path in ("/pentest",):
            self.path = "/pentest.html"
        return super().do_GET()


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    print(f"http://127.0.0.1:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), Dev).serve_forever()
