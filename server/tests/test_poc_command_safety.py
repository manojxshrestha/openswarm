"""OSS-006 — validate_poc must never invoke a shell.

These tests use a local mock HTTP server and synthetic files only. They assert
both the refusal text and the absence of execution (hit counter / canary files),
because a refusal string alone is not evidence.
"""

import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from findings_db import FindingsDB  # noqa: E402

EID = "poc-safety"


def _underlying(fn):
    """Unwrap a FastMCP-decorated tool to its plain callable."""
    return getattr(fn, "fn", getattr(fn, "__wrapped__", fn))


# ── Local mock server ───────────────────────────────────────────────────────


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence
        pass

    def _handle(self):
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        request_body = self.rfile.read(length) if length else b""
        with self.server.hits_lock:
            self.server.hits[path] = self.server.hits.get(path, 0) + 1
            self.server.requests.append((self.command, path, request_body))
        body = b"OK" if path == "/ok" else b"OTHER"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._handle()

    def do_POST(self):
        self._handle()


@pytest.fixture
def mock_http():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    server.daemon_threads = True
    server.hits = {}
    server.requests = []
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


def _register(srv, engagement_id, domain):
    return _underlying(srv.register_scope)(
        engagement_id, domain, domain_type="app", eligibility="eligible"
    )


def _validate(srv, command, **kwargs):
    return _underlying(srv.validate_poc)(EID, command, **kwargs)


# ── Legitimate workflows keep working ───────────────────────────────────────


class TestLegitimateCommands:
    def test_plain_curl_passes(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _validate(srv, f"curl -s -i {_base(mock_http)}/ok")
        assert "PASS" in out, out
        assert _hits(mock_http, "/ok") == 1

    def test_allowlisted_pipe_passes(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _validate(srv, f"curl -s -i {_base(mock_http)}/ok | grep OK")
        assert "PASS" in out, out
        assert _hits(mock_http, "/ok") == 1

    def test_stderr_merge_pipe_passes(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _validate(srv, f"curl -s -i {_base(mock_http)}/ok 2>&1 | grep OK")
        assert "PASS" in out, out
        assert _hits(mock_http, "/ok") == 1

    def test_redirect_is_confined_to_poc_output(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _validate(srv, f"curl -s -i {_base(mock_http)}/ok > evidence.txt")
        assert "PASS" in out, out
        target = srv.ENGAGEMENTS_DIR / EID / "poc-output" / "evidence.txt"
        assert target.is_file()
        assert "OK" in target.read_text(encoding="utf-8")

    def test_local_echo_still_allowed(self, srv):
        _register(srv, EID, "127.0.0.1")
        out = _validate(srv, "echo SCOPE_OK")
        assert "PASS" in out, out

    def test_quoted_stderr_text_is_not_rewritten(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _validate(
            srv, f'curl -s -i {_base(mock_http)}/ok -d "a 2>&1 b"'
        )
        assert "BLOCKED" not in out, out
        with mock_http.hits_lock:
            bodies = [body for _method, _path, body in mock_http.requests]
        assert b"a 2>&1 b" in bodies


# ── Injection / arbitrary execution is refused before exec ──────────────────


class TestInjectionRefused:
    def test_pipe_to_non_allowlisted_binary_blocked(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _validate(srv, f"curl -s -i {_base(mock_http)}/ok | id")
        assert "BLOCKED" in out, out
        assert "not allowlisted" in out
        assert "uid=" not in out
        assert _hits(mock_http, "/ok") == 0

    def test_command_separator_blocked(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _validate(srv, f"curl -s -i {_base(mock_http)}/ok ; id")
        assert "BLOCKED" in out, out
        assert "command separator" in out
        assert _hits(mock_http, "/ok") == 0

    def test_logical_chaining_blocked(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _validate(srv, f"curl -s -i {_base(mock_http)}/ok && id")
        assert "BLOCKED" in out, out
        assert "logical chaining" in out
        assert _hits(mock_http, "/ok") == 0

    def test_substitution_blocked(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _validate(srv, f"curl -s -i {_base(mock_http)}/ok $(id)")
        assert "BLOCKED" in out, out
        assert "substitution" in out
        assert _hits(mock_http, "/ok") == 0

    def test_shell_wrapper_blocked(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _validate(
            srv, f"sh -c 'curl -s {_base(mock_http)}/ok'"
        )
        assert "BLOCKED" in out, out
        assert _hits(mock_http, "/ok") == 0

    def test_executable_path_blocked(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _validate(srv, f"./curl -s {_base(mock_http)}/ok")
        assert "BLOCKED" in out, out
        assert "path" in out.lower()
        assert _hits(mock_http, "/ok") == 0

    def test_non_allowlisted_local_binary_blocked(self, srv):
        _register(srv, EID, "127.0.0.1")
        out = _validate(srv, "id")
        assert "BLOCKED" in out, out
        assert "not allowlisted" in out
        assert "uid=" not in out

    def test_destructive_binary_never_runs(self, srv, tmp_path):
        _register(srv, EID, "127.0.0.1")
        canary = tmp_path / "oss006-destructive-canary"
        canary.write_text("keep", encoding="utf-8")
        out = _validate(srv, f"rm -f {canary}")
        assert "BLOCKED" in out, out
        assert "potentially destructive" in out
        assert canary.exists()

    def test_force_does_not_bypass_allowlist(self, srv, tmp_path):
        _register(srv, EID, "127.0.0.1")
        canary = tmp_path / "oss006-force-canary"
        canary.write_text("keep", encoding="utf-8")
        out = _validate(srv, f"rm -f {canary}", force=True)
        assert "BLOCKED" in out, out
        assert canary.exists()

    def test_unsupported_operator_blocked(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _validate(srv, f"curl -s -i {_base(mock_http)}/ok >| evidence.txt")
        assert "BLOCKED" in out, out
        assert "unsupported shell operator" in out
        assert _hits(mock_http, "/ok") == 0

    def test_quoted_markup_payload_still_allowed(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _validate(
            srv,
            f'curl -s -i {_base(mock_http)}/ok -d "x=<script>alert(1)</script>"',
        )
        assert "BLOCKED" not in out, out
        with mock_http.hits_lock:
            bodies = [body for _method, _path, body in mock_http.requests]
        assert b"x=<script>alert(1)</script>" in bodies

    def test_input_redirection_blocked(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _validate(srv, f"curl -s {_base(mock_http)}/ok < /etc/passwd")
        assert "BLOCKED" in out, out
        assert "input redirection" in out
        assert _hits(mock_http, "/ok") == 0

    def test_filter_cannot_read_local_file(self, srv):
        _register(srv, EID, "127.0.0.1")
        for command in (
            "grep root /etc/passwd",
            "head /etc/passwd",
            "grep -f/etc/passwd",
            "sort --files0-from=/etc/passwd",
            "grep -e root /etc/passwd",
        ):
            out = _validate(srv, command)
            assert "BLOCKED" in out, out
            assert "cannot read local file" in out

    def test_tool_flags_cannot_read_local_files(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        url = f"{_base(mock_http)}/ok"
        for command in (
            f"ffuf -w /etc/passwd -u {url}",
            f"httpx -l /etc/passwd -u {url}",
            f"sqlmap -r /etc/passwd -u {url} --batch",
        ):
            out = _validate(srv, command)
            assert "BLOCKED" in out, out
            assert "local file path" in out
            assert _hits(mock_http, "/ok") == 0

    def test_curl_cannot_write_or_read_local_files(self, srv, mock_http, tmp_path):
        _register(srv, EID, "127.0.0.1")
        url = f"{_base(mock_http)}/ok"
        out_file = tmp_path / "oss006-out"
        for command in (
            f"curl -o {out_file} {url}",
            f"curl --output={out_file} {url}",
            f"curl -d @/etc/passwd {url}",
            f"curl -T /etc/passwd {url}",
        ):
            out = _validate(srv, command)
            assert "BLOCKED" in out, out
            assert "not allowed for 'curl'" in out
            assert _hits(mock_http, "/ok") == 0
        assert not out_file.exists()

    def test_filter_pattern_with_slash_still_allowed(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _validate(srv, f"curl -s -i {_base(mock_http)}/ok | grep -i text/html")
        # The server returns text/html, so the filter matches and the PoC passes.
        assert "BLOCKED" not in out, out
        assert "PASS" in out, out


# ── Secondary execution paths must obey the same allowlist ─────────────────


class TestSecondaryPaths:
    def test_consensus_cannot_run_arbitrary_binary(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _validate(
            srv, "id", require_consensus=True, vuln_class="sqli"
        )
        assert "BLOCKED" in out, out
        assert "uid=" not in out
        assert _hits(mock_http, "/ok") == 0

    def test_reproducibility_cannot_run_arbitrary_binary(self, srv):
        _register(srv, EID, "127.0.0.1")
        out = _validate(srv, "id", auto_retry=2)
        assert "BLOCKED" in out, out
        assert "uid=" not in out

    def test_consensus_cannot_smuggle_second_binary(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _validate(
            srv,
            f"id && curl -s -i {_base(mock_http)}/ok",
            require_consensus=True,
            vuln_class="sqli",
        )
        assert "BLOCKED" in out, out
        assert "uid=" not in out
        assert _hits(mock_http, "/ok") == 0

    def test_consensus_runs_derived_curl_only(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _validate(
            srv,
            f"curl -s -i {_base(mock_http)}/ok",
            require_consensus=True,
            vuln_class="sqli",
        )
        assert "BLOCKED" not in out, out
        assert _hits(mock_http, "/ok") >= 1

    def test_run_curl_helper_refuses_non_allowlisted(self, srv):
        resp = srv._run_curl("id", EID)
        assert resp["ok_conn"] is False
        assert "refused" in resp["err"]


# ── Redirect containment ────────────────────────────────────────────────────


class TestRedirectContainment:
    def test_absolute_redirect_blocked(self, srv, mock_http, tmp_path):
        _register(srv, EID, "127.0.0.1")
        canary = tmp_path / "outside.txt"
        out = _validate(srv, f"curl -s -i {_base(mock_http)}/ok > {canary}")
        assert "BLOCKED" in out, out
        assert "poc-output" in out
        assert not canary.exists()
        assert _hits(mock_http, "/ok") == 0

    def test_parent_traversal_redirect_blocked(self, srv, mock_http, tmp_path):
        _register(srv, EID, "127.0.0.1")
        out = _validate(srv, f"curl -s -i {_base(mock_http)}/ok > ../escape.txt")
        assert "BLOCKED" in out, out
        assert not (tmp_path / "engagements" / "escape.txt").exists()
        assert _hits(mock_http, "/ok") == 0

    def test_nested_redirect_blocked(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _validate(srv, f"curl -s -i {_base(mock_http)}/ok > sub/out.txt")
        assert "BLOCKED" in out, out
        assert "poc-output" in out
        assert _hits(mock_http, "/ok") == 0

    def test_append_redirect_supported(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        target = srv.ENGAGEMENTS_DIR / EID / "poc-output" / "append.txt"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("first\n", encoding="utf-8")
        out = _validate(srv, f"curl -s -i {_base(mock_http)}/ok >> append.txt")
        assert "PASS" in out, out
        assert target.read_text(encoding="utf-8").startswith("first\n")
        assert "OK" in target.read_text(encoding="utf-8")
