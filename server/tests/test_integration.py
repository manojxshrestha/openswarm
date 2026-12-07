"""Integration tests for OSS-050: phase→MCP→report loop and scope enforcement.

These tests exercise end-to-end flows with a local mock HTTP server and
temporary directories — no external network calls.
"""

import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

# Ensure we use the local server module
import sys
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


@pytest.fixture
def mock_http():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    server.hits = {}
    server.hits_lock = threading.Lock()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _base(server) -> str:
    return f"http://127.0.0.1:{server.server_address[1]}"


def _hits(server, path: str) -> int:
    with server.hits_lock:
        return server.hits.get(path, 0)


@pytest.fixture
def srv(monkeypatch, tmp_path):
    import server as srv_module

    # Use the real paths but with tmp_path as base
    monkeypatch.setattr(srv_module, "SCOPE_DIR", tmp_path / "scope")
    monkeypatch.setattr(srv_module, "ENGAGEMENTS_DIR", tmp_path / "engagements")
    monkeypatch.setattr(srv_module, "EVENTS_DIR", tmp_path / "events")
    srv_module.ENGAGEMENTS_DIR.mkdir(parents=True, exist_ok=True)

    # Use a temp findings DB for isolation
    db = FindingsDB(str(tmp_path / "findings.db"))
    monkeypatch.setattr(srv_module, "_fdb", db)
    # Also patch the default DB path used by generate_bug_bounty_reports
    import findings_db
    monkeypatch.setattr(findings_db, "get_default_db_path", lambda: str(tmp_path / "findings.db"))
    try:
        yield srv_module
    finally:
        # Cleanup
        pass


def _underlying(fn):
    """Unwrap a FastMCP-decorated tool to its plain callable."""
    return getattr(fn, "fn", getattr(fn, "__wrapped__", fn))


def _register(srv, engagement_id, domain):
    return _underlying(srv.register_scope)(
        engagement_id, domain, domain_type="app", eligibility="eligible"
    )


def _validate(srv, command, **kwargs):
    return _underlying(srv.validate_poc)("test-eid", command, **kwargs)


def test_scope_enforcement_refuses_out_of_scope(srv, mock_http):
    """validate_poc should refuse commands targeting hosts outside registered scope."""
    # Register scope for example.com only (NOT the mock server's host 127.0.0.1)
    _register(srv, "test-eid", "example.com")

    # Target the mock server (127.0.0.1) which is NOT in scope
    url = f"{_base(mock_http)}/api"

    # This command targets the mock server which is NOT in scope (scope is example.com)
    # The scope check should reject it
    result = _validate(srv, f"curl -s {url}", expected_status="200")

    # Should be BLOCKED due to scope violation
    assert "BLOCKED" in result or "scope" in result.lower() or "out-of-scope" in result.lower()

    # No request should have been made
    assert _hits(mock_http, "/api") == 0


def test_phase_to_report_flow(srv, tmp_path):
    """End-to-end: add finding -> generate report -> verify report created."""
    import server as srv_module

    eid = "test-eid"

    # Register scope
    _register(srv, eid, "example.com")

    # Add a finding
    db = srv_module._fdb
    db.add_vuln(
        engagement_id=eid,
        title="Test XSS Finding",
        severity="High",
        cvss=7.5,
        affected_url="https://example.com/search?q=test",
        affected_parameter="q",
        description="Reflected XSS in search parameter",
        evidence="<script>alert(1)</script> reflected in response",
        poc_output="curl -s 'https://example.com/search?q=<script>alert(1)</script>' | grep alert",
        confidence="version_based",
        response_body="<html>...<script>alert(1)</script>...</html>",
    )

    # Generate bug bounty report
    result = _underlying(srv.generate_bug_bounty_reports)(eid, output_subdir="bug-reports")

    # Should succeed and mention the report
    assert "SAVED" in result or "report" in result.lower()

    # Verify report file exists
    report_dir = tmp_path / "engagements" / eid / "bug-reports"
    assert report_dir.exists()
    report_files = list(report_dir.glob("*.md"))
    assert len(report_files) >= 1

    # Verify report content
    content = report_files[0].read_text(encoding="utf-8")
    assert "Test XSS Finding" in content
    assert "High" in content or "7.5" in content
