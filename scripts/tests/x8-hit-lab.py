#!/usr/bin/env python3
"""Local x8 hit-lab (127.0.0.1 only) — fixture for validating param-x8.sh / x8 detection.

Usage: python3 scripts/tests/x8-hit-lab.py [port]     (default 8932)

Endpoints:
  /search?q=...   reflects querystring; response changes when `secret`, `debug`, or
                  `admin` params are present (drives x8 diff detection + custom-params)
  /admin          403 (still a probeable hit)
  anything else   404

No external traffic: binds 127.0.0.1 only.
"""
import sys
import urllib.parse as up
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class H(BaseHTTPRequestHandler):
    server_version = "x8-hit-lab/1"

    def do_GET(self):
        u = up.urlparse(self.path)
        qs = up.parse_qs(u.query)
        if u.path == "/search":
            body = "<html><body><h1>search</h1>"
            body += "<p>q=%s</p>" % (qs.get("q", [""])[0][:100],)
            if "secret" in qs:
                body += "<p>FOUND-SECRET-CONTENT-1234567890</p>"
            if "debug" in qs:
                body += "<p>debug-mode-enabled</p>"
            if "admin" in qs:
                body += "<p>admin-flag-on</p>"
            body += "</body></html>"
            self._send(200, body)
        elif u.path == "/admin":
            self._send(403, "<html><body>forbidden</body></html>")
        else:
            self._send(404, "<html><body>not found</body></html>")

    def _send(self, code, body):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8932
    print(f"x8 hit-lab on http://127.0.0.1:{port}/search", flush=True)
    ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
