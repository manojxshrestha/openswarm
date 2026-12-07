"""Regression tests for centralized engagement-scope enforcement (OSS-001).

Every network-capable MCP path must refuse out-of-scope destinations before a
request is emitted.  These tests use a local mock HTTP server and assert both
the refusal *and* the absence of the request (hit counter stays at zero) — a
refusal string alone is not evidence.

Covered paths: validate_poc, validate_finding_poc, burp_send_request,
collect_baseline (including redirect hops), diff_response.
"""

import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from findings_db import FindingsDB  # noqa: E402
from scope_enforcement import (  # noqa: E402
    assert_command_in_scope,
    host_in_scope,
    load_scope_patterns,
    resolve_engagements_for_url,
)

EID = "scope-test"


def _underlying(fn):
    """Unwrap a FastMCP-decorated tool to its plain callable."""
    return getattr(fn, "fn", getattr(fn, "__wrapped__", fn))


# ── Local mock server ───────────────────────────────────────────────────────


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # silence
        pass

    def _send(self, code, body=b"OK"):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        with self.server.hits_lock:
            self.server.hits[path] = self.server.hits.get(path, 0) + 1

        port = self.server.server_address[1]
        if path == "/ok":
            self._send(200, b"OK")
        elif path == "/final":
            self._send(200, b"FINAL")
        elif path == "/redirect-in":
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{port}/final")
            self.end_headers()
        elif path == "/redirect-out":
            self.send_response(302)
            self.send_header("Location", f"http://localhost:{port}/final")
            self.end_headers()
        else:
            self._send(200, b"OK")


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


# ── Isolated server globals ─────────────────────────────────────────────────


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


def _register(srv, engagement_id, domain, eligibility="eligible"):
    return _underlying(srv.register_scope)(
        engagement_id, domain, domain_type="app", eligibility=eligibility
    )


def _hits(server, path):
    with server.hits_lock:
        return server.hits.get(path, 0)


# ── Matching semantics ──────────────────────────────────────────────────────


class TestMatching:
    def test_apex_and_subdomain(self):
        patterns = ["example.test"]
        assert host_in_scope("example.test", patterns)
        assert host_in_scope("app.example.test", patterns)
        assert host_in_scope("a.b.example.test", patterns)

    def test_lookalike_hosts_rejected(self):
        patterns = ["example.test"]
        assert not host_in_scope("example.test.attacker.test", patterns)
        assert not host_in_scope("notexample.test", patterns)
        assert not host_in_scope("example.test.evil", patterns)

    def test_wildcard_includes_apex(self):
        patterns = ["*.example.test"]
        assert host_in_scope("example.test", patterns)
        assert host_in_scope("deep.app.example.test", patterns)
        assert not host_in_scope("example.test.evil", patterns)

    def test_empty_scope_fails_closed(self):
        assert not host_in_scope("example.test", [])

    def test_ineligible_entries_not_in_scope(self, srv):
        assert "ineligible" in _register(srv, EID, "example.test", eligibility="ineligible")
        assert load_scope_patterns(srv.SCOPE_DIR, EID) == []

    def test_ambiguous_engagement_inference(self, srv):
        _register(srv, "eng-a", "127.0.0.1")
        _register(srv, "eng-b", "127.0.0.1")
        with pytest.raises(Exception, match="multiple engagement scopes"):
            resolve_engagements_for_url(srv.SCOPE_DIR, "http://127.0.0.1/")


# ── validate_poc ────────────────────────────────────────────────────────────


class TestValidatePoc:
    def test_in_scope_request_allowed(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _underlying(srv.validate_poc)(
            EID, f"curl -s -i {_base(mock_http)}/ok"
        )
        assert "PASS" in out, out
        assert _hits(mock_http, "/ok") >= 1

    def test_out_of_scope_rejected_before_request(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _underlying(srv.validate_poc)(
            EID, f"curl -s -i http://localhost:{mock_http.server_address[1]}/blocked"
        )
        assert "BLOCKED" in out, out
        assert "out-of-scope" in out
        assert _hits(mock_http, "/blocked") == 0

    def test_no_scope_registered_fails_closed(self, srv, mock_http):
        (srv.ENGAGEMENTS_DIR / EID).mkdir(parents=True, exist_ok=True)
        out = _underlying(srv.validate_poc)(
            EID, f"curl -s -i {_base(mock_http)}/blocked"
        )
        assert "BLOCKED" in out, out
        assert "no scope registered" in out.lower()
        assert _hits(mock_http, "/blocked") == 0

    def test_unknown_engagement_rejected(self, srv, mock_http):
        out = _underlying(srv.validate_poc)(
            "does-not-exist", f"curl -s -i {_base(mock_http)}/blocked"
        )
        assert "BLOCKED" in out, out
        assert "unknown engagement" in out.lower()
        assert _hits(mock_http, "/blocked") == 0

    def test_empty_scope_rejected(self, srv, mock_http):
        srv.SCOPE_DIR.mkdir(parents=True, exist_ok=True)
        (srv.SCOPE_DIR / f"{EID}.json").write_text("[]", encoding="utf-8")
        out = _underlying(srv.validate_poc)(
            EID, f"curl -s -i {_base(mock_http)}/blocked"
        )
        assert "BLOCKED" in out, out
        assert "empty" in out.lower()
        assert _hits(mock_http, "/blocked") == 0

    def test_lookalike_host_rejected(self, srv, mock_http):
        _register(srv, EID, "example.test")
        out = _underlying(srv.validate_poc)(
            EID, "curl -s -i http://example.test.attacker.test/blocked"
        )
        assert "BLOCKED" in out, out
        assert _hits(mock_http, "/blocked") == 0

    def test_command_cannot_bypass_via_shell_wrapper(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _underlying(srv.validate_poc)(
            EID,
            f"sh -c 'curl -s http://localhost:{mock_http.server_address[1]}/blocked'",
        )
        assert "BLOCKED" in out, out
        assert _hits(mock_http, "/blocked") == 0

    def test_second_out_of_scope_url_blocks_whole_command(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _underlying(srv.validate_poc)(
            EID,
            f"curl -s {_base(mock_http)}/ok http://localhost:{mock_http.server_address[1]}/blocked",
        )
        assert "BLOCKED" in out, out
        assert _hits(mock_http, "/ok") == 0
        assert _hits(mock_http, "/blocked") == 0

    def test_proxy_option_rejected(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _underlying(srv.validate_poc)(
            EID, f"curl -s -x localhost:9 {_base(mock_http)}/blocked"
        )
        assert "BLOCKED" in out, out
        assert "-x" in out and "redirect traffic" in out
        assert _hits(mock_http, "/blocked") == 0

    def test_redirect_following_option_rejected(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _underlying(srv.validate_poc)(
            EID, f"curl -s -L {_base(mock_http)}/redirect-out"
        )
        assert "BLOCKED" in out, out
        assert "redirect" in out.lower()
        assert _hits(mock_http, "/redirect-out") == 0
        assert _hits(mock_http, "/final") == 0

    def test_non_http_scheme_rejected(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _underlying(srv.validate_poc)(EID, "curl -s file:///etc/passwd")
        assert "BLOCKED" in out, out
        assert "scheme" in out.lower()

    def test_undeterminable_network_command_rejected(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _underlying(srv.validate_poc)(EID, "nmap example.test")
        assert "BLOCKED" in out, out
        assert "no http(s) url" in out.lower()

    def test_opaque_interpreter_rejected_even_with_in_scope_url(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _underlying(srv.validate_poc)(
            EID, f"python3 exploit.py {_base(mock_http)}/ok"
        )
        assert "BLOCKED" in out, out
        assert "cannot be determined" in out.lower()
        assert _hits(mock_http, "/ok") == 0

    def test_local_non_network_command_still_allowed(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _underlying(srv.validate_poc)(EID, "echo SCOPE_OK")
        assert "PASS" in out, out
        assert _hits(mock_http, "/blocked") == 0

    def test_block_is_audited(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        _underlying(srv.validate_poc)(
            EID, f"curl -s http://localhost:{mock_http.server_address[1]}/blocked"
        )
        event_files = list(srv.EVENTS_DIR.glob("*.jsonl"))
        assert event_files, "scope refusal was not audited"
        blob = "\n".join(p.read_text(encoding="utf-8") for p in event_files)
        assert "BLOCKED" in blob
        assert "scope" in blob.lower()


# ── collect_baseline (redirects) ────────────────────────────────────────────


class TestCollectBaseline:
    def test_in_scope_baseline_allowed(self, srv, mock_http):
        srv._fdb.init_engagement(EID, client="t")
        _register(srv, EID, "127.0.0.1")
        out = _underlying(srv.collect_baseline)(
            EID, f"{_base(mock_http)}/ok", samples=1
        )
        assert "Baseline Collected" in out, out
        assert _hits(mock_http, "/ok") >= 1

    def test_out_of_scope_initial_url_rejected(self, srv, mock_http):
        srv._fdb.init_engagement(EID, client="t")
        _register(srv, EID, "127.0.0.1")
        out = _underlying(srv.collect_baseline)(
            EID, f"http://localhost:{mock_http.server_address[1]}/blocked", samples=1
        )
        assert "BLOCKED" in out, out
        assert _hits(mock_http, "/blocked") == 0

    def test_out_of_scope_redirect_never_followed(self, srv, mock_http):
        srv._fdb.init_engagement(EID, client="t")
        _register(srv, EID, "127.0.0.1")
        out = _underlying(srv.collect_baseline)(
            EID, f"{_base(mock_http)}/redirect-out", samples=1
        )
        assert "BLOCKED" in out, out
        assert _hits(mock_http, "/redirect-out") == 1
        assert _hits(mock_http, "/final") == 0

    def test_in_scope_redirect_followed(self, srv, mock_http):
        srv._fdb.init_engagement(EID, client="t")
        _register(srv, EID, "127.0.0.1")
        out = _underlying(srv.collect_baseline)(
            EID, f"{_base(mock_http)}/redirect-in", samples=1
        )
        assert "Baseline Collected" in out, out
        assert _hits(mock_http, "/final") >= 1


# ── diff_response ───────────────────────────────────────────────────────────


class TestDiffResponse:
    def _baseline_id(self, srv, mock_http) -> str:
        srv._fdb.init_engagement(EID, client="t")
        _register(srv, EID, "127.0.0.1")
        out = _underlying(srv.collect_baseline)(
            EID, f"{_base(mock_http)}/ok", samples=1
        )
        marker = "**Baseline ID**: `"
        start = out.index(marker) + len(marker)
        return out[start : out.index("`", start)]

    def test_out_of_scope_attack_rejected(self, srv, mock_http):
        baseline_id = self._baseline_id(srv, mock_http)
        before = _hits(mock_http, "/blocked")
        out = _underlying(srv.diff_response)(
            EID,
            baseline_id,
            f"curl -s http://localhost:{mock_http.server_address[1]}/blocked",
        )
        assert "BLOCKED" in out, out
        assert _hits(mock_http, "/blocked") == before

    def test_redirect_following_attack_rejected(self, srv, mock_http):
        baseline_id = self._baseline_id(srv, mock_http)
        before = _hits(mock_http, "/redirect-out")
        out = _underlying(srv.diff_response)(
            EID, baseline_id, f"curl -s -L {_base(mock_http)}/redirect-out"
        )
        assert "BLOCKED" in out, out
        assert _hits(mock_http, "/redirect-out") == before
        assert _hits(mock_http, "/final") == 0

    def test_in_scope_attack_still_works(self, srv, mock_http):
        baseline_id = self._baseline_id(srv, mock_http)
        before = _hits(mock_http, "/ok")
        out = _underlying(srv.diff_response)(
            EID, baseline_id, f"curl -s {_base(mock_http)}/ok"
        )
        assert "BLOCKED" not in out, out
        assert _hits(mock_http, "/ok") > before


# ── burp_send_request ───────────────────────────────────────────────────────


class TestBurpSendRequest:
    def test_infer_engagement_from_scope(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _underlying(srv.burp_send_request)(f"{_base(mock_http)}/ok")
        assert "burp_send_request: OK" in out, out
        assert _hits(mock_http, "/ok") >= 1

    def test_out_of_scope_rejected(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _underlying(srv.burp_send_request)(
            f"http://localhost:{mock_http.server_address[1]}/blocked"
        )
        assert "BLOCKED" in out, out
        assert _hits(mock_http, "/blocked") == 0

    def test_explicit_engagement_still_enforced(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        (srv.ENGAGEMENTS_DIR / EID).mkdir(parents=True, exist_ok=True)
        out = _underlying(srv.burp_send_request)(
            f"http://localhost:{mock_http.server_address[1]}/blocked",
            engagement_id=EID,
        )
        assert "BLOCKED" in out, out
        assert _hits(mock_http, "/blocked") == 0

    def test_ambiguous_inference_requires_explicit_id(self, srv, mock_http):
        _register(srv, "eng-a", "127.0.0.1")
        _register(srv, "eng-b", "127.0.0.1")
        out = _underlying(srv.burp_send_request)(f"{_base(mock_http)}/ok")
        assert "BLOCKED" in out, out
        assert "multiple engagement scopes" in out
        assert _hits(mock_http, "/ok") == 0

    def test_redirect_escape_blocked(self, srv, mock_http):
        _register(srv, EID, "127.0.0.1")
        out = _underlying(srv.burp_send_request)(
            f"{_base(mock_http)}/redirect-out", engagement_id=EID
        )
        assert "BLOCKED" in out, out
        assert _hits(mock_http, "/final") == 0


# ── validate_finding_poc (delegates to validate_poc) ────────────────────────


class TestValidateFindingPoc:
    def test_stored_out_of_scope_poc_rejected(self, srv, mock_http, tmp_path, monkeypatch):
        db_path = tmp_path / "finding-poc.db"
        db = FindingsDB(str(db_path))
        db.init_engagement(EID, client="t")
        vuln = db.add_vuln(
            EID,
            title="Scope regression",
            severity="Medium",
            affected_url=f"http://localhost:{mock_http.server_address[1]}/blocked",
            evidence="placeholder evidence for scope test",
            poc_output=(
                f"curl -s http://localhost:{mock_http.server_address[1]}/blocked"
            ),
            confidence="version_based",
        )
        vuln_id = vuln["id"]
        db.close()

        monkeypatch.setattr(srv, "_fdb_path", lambda: str(db_path))
        _register(srv, EID, "127.0.0.1")

        out = _underlying(srv.validate_finding_poc)(EID, vuln_id)
        assert "BLOCKED" in out, out
        assert _hits(mock_http, "/blocked") == 0


# ── command policy unit tests ───────────────────────────────────────────────


class TestCommandPolicy:
    PATTERNS = ["example.test"]

    def test_in_scope_url_accepted(self):
        assert assert_command_in_scope(
            "curl -s https://app.example.test/x", self.PATTERNS, EID
        ) == ["app.example.test"]

    def test_out_of_scope_url_rejected(self):
        with pytest.raises(Exception, match="out-of-scope"):
            assert_command_in_scope("curl -s https://evil.test/x", self.PATTERNS, EID)

    def test_second_url_out_of_scope_rejected(self):
        with pytest.raises(Exception, match="out-of-scope"):
            assert_command_in_scope(
                "curl https://example.test/a https://evil.test/b", self.PATTERNS, EID
            )

    def test_unparseable_command_rejected(self):
        with pytest.raises(Exception, match="cannot parse"):
            assert_command_in_scope("curl 'https://example.test", self.PATTERNS, EID)

    def test_network_tool_without_url_rejected(self):
        with pytest.raises(Exception, match="no http\\(s\\) URL"):
            assert_command_in_scope("nmap example.test", self.PATTERNS, EID)

    def test_non_network_command_allowed(self):
        assert assert_command_in_scope("echo hello", self.PATTERNS, EID) == []

    def test_pipe_to_parser_allowed(self):
        assert assert_command_in_scope(
            "curl -s https://example.test/x | grep -i ok", self.PATTERNS, EID
        ) == ["example.test"]

    @pytest.mark.parametrize(
        "command",
        [
            "sh -c 'curl https://example.test/x'",
            "python3 -c \"print(1)\" https://example.test/x",
            "awk 'BEGIN{system(\"curl https://example.test/x\")}'",
            "eval 'curl https://example.test/x'",
        ],
    )
    def test_opaque_executors_rejected(self, command):
        with pytest.raises(Exception, match="cannot be determined"):
            assert_command_in_scope(command, self.PATTERNS, EID)

    def test_process_substitution_rejected(self):
        with pytest.raises(Exception, match="process substitution"):
            assert_command_in_scope(
                "curl https://example.test/x -d @<(curl https://example.test/y)",
                self.PATTERNS,
                EID,
            )

    @pytest.mark.parametrize(
        "command",
        [
            "curl --config /tmp/evil.curl https://example.test/x",
            "curl -K/tmp/evil.curl https://example.test/x",
        ],
    )
    def test_curl_config_file_rejected(self, command):
        with pytest.raises(Exception, match="config file"):
            assert_command_in_scope(command, self.PATTERNS, EID)

    def test_wget_input_file_rejected(self):
        with pytest.raises(Exception, match="input-file|reads target URLs"):
            assert_command_in_scope(
                "wget -i /tmp/urls.txt https://example.test/x", self.PATTERNS, EID
            )
