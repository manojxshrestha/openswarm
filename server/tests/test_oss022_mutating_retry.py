"""Regression test for OSS-022: validate_poc auto_retry on mutating commands.

Ensures that auto_retry > 1 is refused for commands that appear to perform
state-changing operations (e.g., curl with POST/PUT/DELETE) unless
allow_mutating_retry=True is explicitly set.
"""

import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from findings_db import FindingsDB  # noqa: E402


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence
        pass

    def _handle(self):
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        request_body = self.rfile.read(length) if length else b""
        with self.server.hits_lock:
            self.server.hits[path] = self.server.hits.get(path, 0) + 1

    def do_GET(self):
        self._handle()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"OK")

    def do_POST(self):
        self._handle()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"OK")

    def do_PUT(self):
        self._handle()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"OK")

    def do_DELETE(self):
        self._handle()
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"OK")


@pytest.fixture
def srv(monkeypatch, tmp_path):
    import server as srv_module

    monkeypatch.setattr(srv_module, "SCOPE_DIR", tmp_path / "scope")
    monkeypatch.setattr(srv_module, "ENGAGEMENTS_DIR", tmp_path / "engagements")
    monkeypatch.setattr(srv_module, "EVENTS_DIR", tmp_path / "events")
    srv_module.ENGAGEMENTS_DIR.mkdir(parents=True, exist_ok=True)

    db = FindingsDB(str(tmp_path / "findings.db"))
    monkeypatch.setattr(srv_module, "_fdb", db)
    try:
        yield srv_module
    finally:
        db.close()


def _underlying(fn):
    """Unwrap a FastMCP-decorated tool to its plain callable."""
    return getattr(fn, "fn", getattr(fn, "__wrapped__", fn))


def _register(srv, engagement_id, domain):
    return _underlying(srv.register_scope)(
        engagement_id, domain, domain_type="app", eligibility="eligible"
    )


def _validate(srv, command, **kwargs):
    return _underlying(srv.validate_poc)("test-eid", command, **kwargs)


def test_auto_retry_blocked_for_curl_post(srv):
    """auto_retry > 1 should be blocked for curl POST."""
    _register(srv, "test-eid", "127.0.0.1")
    result = _validate(srv, "curl -X POST http://127.0.0.1/api", auto_retry=3)
    assert "BLOCKED" in result
    assert "state-changing" in result or "mutating" in result


def test_auto_retry_allowed_for_curl_get(srv):
    """auto_retry > 1 should NOT be blocked for curl GET (read-only)."""
    _register(srv, "test-eid", "127.0.0.1")
    result = _validate(srv, "curl -s http://127.0.0.1/api", auto_retry=3)
    # Should either pass or fail for other reasons, but NOT be blocked for mutating
    assert "state-changing" not in result and "mutating" not in result


def test_auto_retry_allowed_for_curl_post_with_flag(srv):
    """auto_retry > 1 should be allowed for curl POST when allow_mutating_retry=True."""
    _register(srv, "test-eid", "127.0.0.1")
    result = _validate(srv, "curl -X POST http://127.0.0.1/api", auto_retry=3, allow_mutating_retry=True)
    # Should NOT be blocked for mutating
    assert "state-changing" not in result and "mutating" not in result


def test_auto_retry_blocked_for_curl_put(srv):
    _register(srv, "test-eid", "127.0.0.1")
    result = _validate(srv, "curl -X PUT http://127.0.0.1/api", auto_retry=3)
    assert "BLOCKED" in result


def test_auto_retry_blocked_for_curl_delete(srv):
    _register(srv, "test-eid", "127.0.0.1")
    result = _validate(srv, "curl -X DELETE http://127.0.0.1/api", auto_retry=3)
    assert "BLOCKED" in result


def test_auto_retry_blocked_for_curl_patch(srv):
    _register(srv, "test-eid", "127.0.0.1")
    result = _validate(srv, "curl -X PATCH http://127.0.0.1/api", auto_retry=3)
    assert "BLOCKED" in result


def test_auto_retry_blocked_for_curl_data(srv):
    _register(srv, "test-eid", "127.0.0.1")
    result = _validate(srv, "curl -d 'foo=bar' http://127.0.0.1/api", auto_retry=3)
    assert "BLOCKED" in result


def test_auto_retry_blocked_for_sqlmap(srv):
    _register(srv, "test-eid", "127.0.0.1")
    result = _validate(srv, "sqlmap -u 'http://127.0.0.1?id=1' --batch", auto_retry=3)
    assert "BLOCKED" in result