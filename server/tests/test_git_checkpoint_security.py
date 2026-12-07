"""OSS-005 — git_checkpoint must stage only policy-approved engagement files.

The checkpoint repository lives inside ``engagements/<eid>``. These tests use
temporary repositories and synthetic files only; no real credentials are used.
Every assertion inspects the actual commit contents, not just the return value.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
from pathlib import Path

import pytest


# ── Helpers ─────────────────────────────────────────────────────────────


def _tool(name: str):
    """Unwrap a FastMCP-decorated tool to its plain callable."""
    import server

    fn = getattr(server, name)
    return getattr(fn, "fn", getattr(fn, "__wrapped__", fn))


def _checkpoint(engagement_id: str, description: str = "checkpoint") -> str:
    return _tool("git_checkpoint")(engagement_id, description)


def _rollback(engagement_id: str, reason: str = "test") -> str:
    return _tool("git_rollback")(engagement_id, reason)


def _write(base: Path, rel: str, content: str = "synthetic") -> Path:
    path = base / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=False,
    )


def _head_files(engagement_dir: Path) -> set[str]:
    result = _git(engagement_dir, "ls-tree", "-r", "--name-only", "-z", "HEAD")
    assert result.returncode == 0, result.stderr
    return {p for p in result.stdout.split("\0") if p}


def _has_head(engagement_dir: Path) -> bool:
    return _git(engagement_dir, "rev-parse", "--verify", "HEAD").returncode == 0


@pytest.fixture
def eng_root(monkeypatch, tmp_path):
    """Point the server's data/engagement roots at an isolated temp tree."""
    import server

    data = tmp_path / "data"
    (data / "events").mkdir(parents=True)
    monkeypatch.setattr(server, "DATA_DIR", data)
    monkeypatch.setattr(server, "EVENTS_DIR", data / "events")

    root = tmp_path / "engagements"
    root.mkdir()
    monkeypatch.setattr(server, "ENGAGEMENTS_DIR", root)
    return root


# ── Tests ──────────────────────────────────────────────────────────────


class TestCheckpointPolicy:
    def test_normal_engagement_files_are_checkpointed(self, eng_root):
        eng = eng_root / "eng1"
        eng.mkdir()
        wanted = {
            "report.md",
            "findings.md",
            "params/urls.txt",
            "hunt/plan.md",
            "agent-notes/auth-agent.md",
        }
        for rel in wanted:
            _write(eng, rel)

        out = _checkpoint("eng1", "phase 1")
        assert out.startswith("Git checkpoint created: "), out
        assert _head_files(eng) == wanted

    def test_cookies_and_session_files_are_excluded(self, eng_root):
        eng = eng_root / "eng1"
        eng.mkdir()
        _write(eng, "notes.md", "safe")
        for rel in (
            "cookies.txt",
            "cookies-auth-agent.txt",
            "session.json",
            "storage-state.json",
            "auth.json",
            "auth/session.json",
            "auth.txt",
        ):
            _write(eng, rel)

        _checkpoint("eng1")
        assert _head_files(eng) == {"notes.md"}

    def test_secrets_tokens_and_keys_are_excluded(self, eng_root):
        eng = eng_root / "eng1"
        eng.mkdir()
        _write(eng, "notes.md", "safe")
        for rel in (
            "api_keys.txt",
            "api-key.txt",
            "token.json",
            "secrets.md",
            "credentials.json",
            "service-account.json",
            "private.pem",
            "id_rsa",
            ".env",
            ".env.local",
            "client.key",
        ):
            _write(eng, rel)

        _checkpoint("eng1")
        assert _head_files(eng) == {"notes.md"}

    def test_browser_profiles_and_temp_files_are_excluded(self, eng_root):
        eng = eng_root / "eng1"
        eng.mkdir()
        _write(eng, "notes.md", "safe")
        for rel in (
            "browser-profiles/auth-agent/Cookies",
            "profiles/p1/state.bin",
            "tmp/scratch.txt",
            ".cache/blob.bin",
            "__pycache__/module.cpython-314.pyc",
            "notes.swp",
            "download.tmp",
            ".DS_Store",
        ):
            _write(eng, rel)

        _checkpoint("eng1")
        assert _head_files(eng) == {"notes.md"}

    def test_generated_evidence_and_deliverables_are_excluded(self, eng_root):
        eng = eng_root / "eng1"
        eng.mkdir()
        _write(eng, "report.md", "safe")
        _write(eng, "resume-prompt.md", "password: synthetic")
        _write(eng, "logs.txt", "full args/results")
        _write(eng, "evidence/toolcheck.json", "{}")
        _write(eng, "deliverables/report.txt", "private")
        _write(eng, "bug-reports/BUG-001.txt", "private")

        _checkpoint("eng1")
        assert _head_files(eng) == {"report.md"}

    def test_nested_directories_are_preserved(self, eng_root):
        eng = eng_root / "eng1"
        eng.mkdir()
        _write(eng, "a/b/c/deep.txt", "deep")

        _checkpoint("eng1")
        assert _head_files(eng) == {"a/b/c/deep.txt"}

    def test_ignored_files_are_not_included(self, eng_root):
        eng = eng_root / "eng1"
        eng.mkdir()
        _write(eng, ".gitignore", "ignored.txt\n")
        _write(eng, "ignored.txt", "should stay out")
        _write(eng, "notes.md", "safe")

        _checkpoint("eng1")
        assert _head_files(eng) == {".gitignore", "notes.md"}


class TestCheckpointContainment:
    def test_files_outside_engagement_are_never_committed(self, eng_root):
        outside_file = eng_root.parent / "outside.txt"
        outside_file.write_text("outside", encoding="utf-8")
        other = eng_root / "other"
        other.mkdir()
        _write(other, "other.md", "other")

        eng = eng_root / "eng1"
        eng.mkdir()
        _write(eng, "notes.md", "safe")

        _checkpoint("eng1")
        assert _head_files(eng) == {"notes.md"}
        # The sibling engagement was not initialized or committed.
        assert not (other / ".git").exists()

    def test_path_traversal_ids_are_rejected(self, eng_root):
        out = _checkpoint("../escape", "x")
        assert "Refusing to checkpoint" in out
        assert not (eng_root.parent / "escape").exists()

        out = _checkpoint("..", "x")
        assert "Invalid engagement identifier" in out or "Refusing to checkpoint" in out

    def test_symlinks_are_never_staged(self, eng_root, tmp_path):
        outside_secret = tmp_path / "outside-secret.txt"
        outside_secret.write_text("synthetic", encoding="utf-8")
        outside_dir = tmp_path / "outside-dir"
        outside_dir.mkdir()
        (outside_dir / "leak.md").write_text("synthetic", encoding="utf-8")

        eng = eng_root / "eng1"
        eng.mkdir()
        _write(eng, "notes.md", "safe")
        os.symlink(outside_secret, eng / "link.txt")
        os.symlink(outside_dir, eng / "extdir")

        _checkpoint("eng1")
        assert _head_files(eng) == {"notes.md"}

    def test_symlinked_engagement_dir_is_rejected(self, eng_root, tmp_path):
        real = tmp_path / "real-engagement"
        real.mkdir()
        _write(real, "notes.md", "safe")
        os.symlink(real, eng_root / "linked")

        out = _checkpoint("linked")
        assert "symlink" in out
        assert not (eng_root / "linked" / ".git").exists()

    def test_pre_existing_staged_changes_in_outer_repo_are_untouched(
        self, eng_root, tmp_path
    ):
        # Outer repository that also contains the engagements tree.
        assert _git(tmp_path, "init", "-q").returncode == 0
        outer = tmp_path / "outer.txt"
        outer.write_text("outer", encoding="utf-8")
        assert _git(tmp_path, "add", "outer.txt").returncode == 0

        outer_index = tmp_path / ".git" / "index"
        before_hash = hashlib.sha256(outer_index.read_bytes()).hexdigest()

        eng = eng_root / "eng1"
        eng.mkdir()
        _write(eng, "notes.md", "safe")
        _checkpoint("eng1")

        after_hash = hashlib.sha256(outer_index.read_bytes()).hexdigest()
        assert before_hash == after_hash
        staged = _git(tmp_path, "diff", "--cached", "--name-only")
        assert staged.stdout.splitlines() == ["outer.txt"]
        assert not _has_head(tmp_path)

        # The checkpoint commit only contains the engagement file.
        assert _head_files(eng) == {"notes.md"}
        assert _git(eng, "ls-tree", "-r", "--name-only", "HEAD").stdout.strip() == "notes.md"

    def test_engagement_repo_staged_changes_do_not_leak_in(self, eng_root):
        eng = eng_root / "eng1"
        eng.mkdir()
        assert _git(eng, "init", "-q").returncode == 0
        _write(eng, "secrets-staged.txt", "do not commit")
        assert _git(eng, "add", "secrets-staged.txt").returncode == 0

        _write(eng, "notes.md", "safe")
        _checkpoint("eng1")

        # The isolated index is built fresh from policy candidates, so a
        # manually staged sensitive file is never swept into the commit.
        assert "secrets-staged.txt" not in _head_files(eng)
        # The user's real index was not reset or overwritten: the sensitive
        # file remains staged there.
        staged = _git(eng, "diff", "--cached", "--name-only").stdout.splitlines()
        assert "secrets-staged.txt" in staged


class TestCheckpointBehaviour:
    def test_empty_engagement_fails_safely(self, eng_root):
        eng = eng_root / "eng1"
        eng.mkdir()

        out = _checkpoint("eng1")
        assert "No checkpointable files" in out
        assert not _has_head(eng)

    def test_previous_secret_commit_is_dropped_from_next_checkpoint(self, eng_root):
        eng = eng_root / "eng1"
        eng.mkdir()
        # Simulate a historical checkpoint that committed a cookie jar.
        assert _git(eng, "init", "-q").returncode == 0
        _git(eng, "config", "user.name", "test")
        _git(eng, "config", "user.email", "test@example.invalid")
        _write(eng, "cookies.txt", "session=synthetic")
        _write(eng, "report.md", "report")
        assert _git(eng, "add", "-A").returncode == 0
        assert _git(eng, "commit", "-q", "-m", "legacy").returncode == 0
        assert "cookies.txt" in _head_files(eng)

        _checkpoint("eng1", "clean")
        assert _head_files(eng) == {"report.md"}

    def test_checkpoint_and_rollback_recover_content(self, eng_root):
        eng = eng_root / "eng1"
        eng.mkdir()
        target = _write(eng, "report.md", "version-one")

        first = _checkpoint("eng1", "v1")
        assert first.startswith("Git checkpoint created: ")

        target.write_text("version-two", encoding="utf-8")
        second = _checkpoint("eng1", "v2")
        assert second.startswith("Git checkpoint created: ")
        assert target.read_text(encoding="utf-8") == "version-two"

        _rollback("eng1", "restore")
        assert target.read_text(encoding="utf-8") == "version-one"
