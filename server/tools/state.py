"""Shared state and utilities for openswarm server tools."""

import json
import logging
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Re-export from scope_enforcement where available
from scope_enforcement import (
    ScopeViolationError as ScopeViolation,
)
from scope_enforcement import (
    assert_command_in_scope,
    assert_url_in_scope,
    host_in_scope,
    load_scope_patterns,
    normalize_host,
)

# ── Module-Level Constants ────────────────────────────────────────────

_write_lock = threading.Lock()

# Paths are initialized by configure()
DATA_DIR: Path | None = None
TRACKING_DIR: Path | None = None
TOOL_TRACKING_DIR: Path | None = None
GATE_TRACKING_DIR: Path | None = None
SCOPE_DIR: Path | None = None
JUDGE_TRACKING_DIR: Path | None = None
EVENTS_DIR: Path | None = None
CODE_ANALYSIS_DIR: Path | None = None
CHECKPOINTS_DIR: Path | None = None
EXPLOITATION_QUEUE_DIR: Path | None = None
CONFIG_DIR: Path | None = None
DELIVERABLES_DIR: Path | None = None
TASK_TREE_DIR: Path | None = None
PRIORITY_QUEUE_DIR: Path | None = None
WAF_DATA_DIR: Path | None = None
GRAPH_DIR: Path | None = None
QA_TRACKING_DIR: Path | None = None
ACCESS_CONTROL_DIR: Path | None = None

# Configured by server.py
_append_event: Any = None
_fdb: Any = None

# ── Logging ──────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger("openswarm-server")


# ── Configuration ────────────────────────────────────────────────────


def configure(
    data_dir: Path,
    atomic_write_fn,
    append_event_fn,
    fdb_instance,
) -> None:
    """Configure module with shared infrastructure."""
    global DATA_DIR, TRACKING_DIR, TOOL_TRACKING_DIR, GATE_TRACKING_DIR
    global SCOPE_DIR, JUDGE_TRACKING_DIR, EVENTS_DIR, CODE_ANALYSIS_DIR
    global CHECKPOINTS_DIR, EXPLOITATION_QUEUE_DIR, CONFIG_DIR, DELIVERABLES_DIR
    global TASK_TREE_DIR, PRIORITY_QUEUE_DIR, WAF_DATA_DIR, GRAPH_DIR, QA_TRACKING_DIR
    global ACCESS_CONTROL_DIR, _append_event, _fdb

    DATA_DIR = data_dir
    TRACKING_DIR = DATA_DIR / "tracking"
    TOOL_TRACKING_DIR = DATA_DIR / "tool-tracking"
    GATE_TRACKING_DIR = DATA_DIR / "gate-tracking"
    SCOPE_DIR = DATA_DIR / "scope"
    JUDGE_TRACKING_DIR = DATA_DIR / "judge-tracking"
    EVENTS_DIR = DATA_DIR / "events"
    CODE_ANALYSIS_DIR = DATA_DIR / "code-analysis"
    CHECKPOINTS_DIR = DATA_DIR / "checkpoints"
    EXPLOITATION_QUEUE_DIR = DATA_DIR / "exploitation-queues"
    CONFIG_DIR = DATA_DIR / "configs"
    DELIVERABLES_DIR = DATA_DIR / "deliverables"
    TASK_TREE_DIR = DATA_DIR / "task-trees"
    PRIORITY_QUEUE_DIR = DATA_DIR / "priority-queues"
    WAF_DATA_DIR = DATA_DIR / "waf-data"
    GRAPH_DIR = DATA_DIR / "knowledge-graphs"
    QA_TRACKING_DIR = DATA_DIR / "qa-tracking"
    ACCESS_CONTROL_DIR = DATA_DIR / "access-control"

    _append_event = append_event_fn
    _fdb = fdb_instance

    # Create directories
    for d in (
        TRACKING_DIR,
        TOOL_TRACKING_DIR,
        GATE_TRACKING_DIR,
        SCOPE_DIR,
        JUDGE_TRACKING_DIR,
        EVENTS_DIR,
        CODE_ANALYSIS_DIR,
        CHECKPOINTS_DIR,
        EXPLOITATION_QUEUE_DIR,
        CONFIG_DIR,
        DELIVERABLES_DIR,
        TASK_TREE_DIR,
        PRIORITY_QUEUE_DIR,
        WAF_DATA_DIR,
        GRAPH_DIR,
        QA_TRACKING_DIR,
        ACCESS_CONTROL_DIR,
    ):
        d.mkdir(parents=True, exist_ok=True)


# ── Path Helpers ─────────────────────────────────────────────────────


def _engagement_path(engagement_id: str) -> Path:
    """Get the engagement root directory."""
    safe = "".join(c for c in engagement_id if c.isalnum() or c in "._-").rstrip(".")[:100]
    if not safe:
        raise ValueError(f"Invalid engagement_id: {engagement_id!r}")
    return Path("/home/pwn/openswarm/engagements") / safe


# ── Atomic File Operations ───────────────────────────────────────────


def _atomic_write_json(filepath: Path, data: Any) -> None:
    """Atomically write JSON to a file using a temporary file + rename."""
    with _write_lock:
        tmp = filepath.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        tmp.replace(filepath)


def _atomic_write_str(filepath: Path, content: str) -> None:
    """Atomically write a string to a file using a temporary file + rename."""
    with _write_lock:
        tmp = filepath.with_suffix(".tmp")
        tmp.write_text(content, encoding="utf-8")
        tmp.replace(filepath)


def _safe_read_json(filepath: Path, default: Any = None) -> Any:
    """Safely read JSON from a file, returning default on failure."""
    try:
        return json.loads(filepath.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return default


# ── Event Logging ────────────────────────────────────────────────────


def _append_live_log(
    engagement_id: str,
    tool_name: str,
    args: dict,
    result: str,
    duration_ms: int,
    is_error: bool,
) -> None:
    """Append a live log entry to the engagement's log file."""
    if _append_event is None:
        return
    try:
        _append_event(
            engagement_id,
            {
                "tool": tool_name,
                "args": args,
                "result": result,
                "duration_ms": duration_ms,
                "is_error": is_error,
            },
        )
    except Exception:
        logger.debug("Logging failed (non-critical)", exc_info=True)


def _append_event_fallback(engagement_id: str, event: dict) -> None:
    """Append-only event logging fallback. Each call adds one JSON line to the event log."""
    if EVENTS_DIR is None:
        return
    EVENTS_DIR.mkdir(parents=True, exist_ok=True)
    event_file = EVENTS_DIR / f"{engagement_id}.jsonl"
    with _write_lock:
        with event_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")


# ── String/ID Utilities ──────────────────────────────────────────────


def _now_iso() -> str:
    """Return current UTC time in ISO 8601 format."""
    return datetime.now(timezone.utc).isoformat()


def _sanitize_id(raw: str, max_len: int = 100) -> str:
    """Sanitize an engagement ID for filesystem use."""
    safe = "".join(c for c in raw if c.isalnum() or c in "._-").rstrip(".")[:max_len]
    if not safe:
        raise ValueError(f"Invalid id: {raw!r}")
    return safe


def _slugify(text: str, max_len: int = 40) -> str:
    """Create a filesystem-safe slug from text."""
    import re

    slug = re.sub(r"[^a-zA-Z0-9]+", "-", text.strip().lower()).strip("-")
    return slug[:max_len]


# ── Formatting Helpers ───────────────────────────────────────────────


def _fmt_severity_counts(counts: dict[str, int]) -> str:
    order = ["Critical", "High", "Medium", "Low", "Informational"]
    parts = [f"{sev}: {counts.get(sev, 0)}" for sev in order if counts.get(sev, 0) > 0]
    return ", ".join(parts) if parts else "none"


def _safe_code_fence(text: str) -> tuple[str, str]:
    """Wrap text in a code fence, detecting language if possible."""
    return "```\n", "\n```"


# ── Progress/Finding Log Helpers ─────────────────────────────────────


def _append_finding_markdown(engagement_id: str, finding: dict) -> None:
    """Append a finding summary to the engagement's findings.md log."""
    if EVENTS_DIR is None:
        return
    log_file = EVENTS_DIR / f"{engagement_id}_findings.md"
    lines = [
        f"## {finding.get('finding_ref', 'NEW')}",
        f"- **Severity**: {finding.get('severity', 'Unknown')}",
        f"- **Title**: {finding.get('title', 'N/A')}",
        f"- **URL**: {finding.get('affected_url', 'N/A')}",
        f"- **Confidence**: {finding.get('confidence', 'version_based')}",
        f"- **Timestamp**: {datetime.now(timezone.utc).isoformat()}",
        "",
    ]
    with _write_lock:
        with log_file.open("a", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n\n")


def _append_progress_log(engagement_id: str, entry: str) -> None:
    """Append a progress entry to the engagement's progress.log."""
    if EVENTS_DIR is None:
        return
    log_file = EVENTS_DIR / f"{engagement_id}_progress.log"
    line = f"[{datetime.now(timezone.utc).isoformat()}] {entry}\n"
    with _write_lock:
        with log_file.open("a", encoding="utf-8") as f:
            f.write(line)


# ── Findings DB Helpers ─────────────────────────────────────────────


def _get_findings_from_sqlite(engagement_id: str) -> list[dict]:
    """Load findings from SQLite via findings_db, normalized for this module."""
    if _fdb is None:
        return []
    try:
        rows = _fdb.list_vulns(engagement_id=engagement_id)
        result = []
        for r in rows:
            result.append(
                {
                    "id": r.get("finding_ref", f"#{r.get('id', '?')}"),
                    "title": r.get("title", "Untitled"),
                    "severity": r.get("severity", "Medium"),
                    "cvss": r.get("cvss", 0.0),
                    "status": r.get("status", "open"),
                    "confidence": r.get("confidence", "version_based"),
                    "affected_url": r.get("affected_url", ""),
                    "description": r.get("description", ""),
                    "evidence": r.get("evidence", ""),
                    "poc_output": r.get("poc_output", ""),
                    "domain": r.get("domain", ""),
                    "test_id": r.get("test_id", ""),
                    "tool_used": r.get("tool_used", ""),
                    "created_at": r.get("created_at", ""),
                }
            )
        return result
    except Exception:
        return []


# ── Scope Enforcement (thin wrappers) ────────────────────────────────

# Export commonly used items
__all__ = [
    # Configuration
    "configure",
    # Paths
    "DATA_DIR",
    "TRACKING_DIR",
    "TOOL_TRACKING_DIR",
    "GATE_TRACKING_DIR",
    "SCOPE_DIR",
    "JUDGE_TRACKING_DIR",
    "EVENTS_DIR",
    "CODE_ANALYSIS_DIR",
    "CHECKPOINTS_DIR",
    "EXPLOITATION_QUEUE_DIR",
    "CONFIG_DIR",
    "DELIVERABLES_DIR",
    "TASK_TREE_DIR",
    "PRIORITY_QUEUE_DIR",
    "WAF_DATA_DIR",
    "GRAPH_DIR",
    "QA_TRACKING_DIR",
    "ACCESS_CONTROL_DIR",
    # Locks/State
    "_write_lock",
    # Path helpers
    "_engagement_path",
    # Atomic writes
    "_atomic_write_json",
    "_atomic_write_str",
    "_safe_read_json",
    # Logging
    "_append_live_log",
    "_append_event",
    "_append_finding_markdown",
    "_append_progress_log",
    # Utilities
    "_sanitize_id",
    "_slugify",
    "_fmt_severity_counts",
    "_safe_code_fence",
    # Findings
    "_get_findings_from_sqlite",
    # Scope (local implementations)
    "ScopeViolation",
    "assert_command_in_scope",
    "assert_url_in_scope",
    "host_in_scope",
    "load_scope_patterns",
    "_scope_patterns_or_raise",
    "_scope_blocked",
    "normalize_host",
]


# ── Scope Enforcement (moved from server.py for OSS-061) ─────────────


def _scope_patterns_or_raise(engagement_id: str) -> list[str]:
    """Return the engagement's in-scope patterns, or raise (fail closed)."""
    try:
        eid = _sanitize_id(engagement_id)
    except ValueError as exc:
        raise ScopeViolation(str(exc)) from None

    patterns = load_scope_patterns(SCOPE_DIR, eid)
    if patterns is None:
        if _engagement_path(eid).exists():
            raise ScopeViolation(f"no scope registered for engagement '{engagement_id}' — network-capable " "tools fail closed. Call register_scope() before sending requests.")
        raise ScopeViolation(f"unknown engagement '{engagement_id}' (no engagement directory and no " "registered scope) — network-capable tools fail closed.")
    if not patterns:
        raise ScopeViolation(f"engagement '{engagement_id}' has an empty or fully ineligible scope — " "network-capable tools fail closed.")
    return patterns


def _scope_blocked(tool_name: str, engagement_id: str, reason: str) -> str:
    """Record a scope refusal and render it in the tool's markdown contract."""
    try:
        eid = _sanitize_id(engagement_id) if engagement_id else "unresolved"
    except ValueError:
        eid = "invalid"

    if _append_event is not None:
        _append_event(
            engagement_id,
            {
                "tool": tool_name,
                "args": {"engagement_id": engagement_id},
                "result": f"BLOCKED: {reason}",
                "is_error": True,
            },
        )
    else:
        _append_event_fallback(
            engagement_id,
            {
                "tool": tool_name,
                "args": {"engagement_id": engagement_id},
                "result": f"BLOCKED: {reason}",
                "is_error": True,
            },
        )
    return (
        f"## {tool_name}: BLOCKED 🛑\n\n"
        f"**Reason**: {reason}\n\n"
        f"**Engagement**: {eid}\n\n"
        f"Scope enforcement is fail-closed. Register the target domain with "
        f"`register_scope()` or ensure the command only targets in-scope hosts."
    )
