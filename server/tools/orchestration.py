"""Orchestration module for openswarm server.

Unifies the pipeline.sh (bash) and autopilot.md (AI) orchestration authorities.
Provides a single source of truth for phase definitions, execution, and gates.
"""

import logging
import subprocess
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import TypedDict

# Import from state module
from tools.state import (
    _append_progress_log,
    _sanitize_id,
)

logger = logging.getLogger("openswarm-server.orchestration")

# ── Canonical Phase Definitions (OSS-062) ───────────────────────────
# Single source of truth for all phases - used by both bash pipeline and AI autopilot


class PhaseDef(TypedDict):
    num: int
    name: str
    short: str
    script: str
    ai_agent: str


PHASE_DEFINITIONS: list[PhaseDef] = [
    {"num": 0, "name": "ORCHESTRATOR", "short": "Orchestrator — scope config, AI autopilot, interactive init", "script": "phase-orchestrator.sh", "ai_agent": "bug-bounty"},
    {"num": 1, "name": "SCOPE", "short": "Scope — register domains, load config, create task tree", "script": "phase-scope.sh", "ai_agent": "scope"},
    {"num": 2, "name": "AUTH", "short": "Auth — test credentials, detect WAF, save auth deliverable", "script": "phase-auth.sh", "ai_agent": "auth"},
    {"num": 3, "name": "INTEL", "short": "Intel — passive OSINT: WHOIS, M365, cloud, spoof check", "script": "phase-osint.sh", "ai_agent": "osint"},
    {"num": 4, "name": "RECON", "short": "Recon — subdomain enum, crawl, params, secrets", "script": "phase-recon.sh", "ai_agent": "recon"},
    {"num": 5, "name": "SURFACE", "short": "Surface — attack surface analysis & endpoint prioritization", "script": "phase-surface.sh", "ai_agent": "surface"},
    {"num": 6, "name": "HUNT", "short": "Hunt — test all bug classes via 75 hunt-* agents", "script": "phase-hunt.sh", "ai_agent": "hunt"},
    {"num": 7, "name": "DEEPTHINK", "short": "Deepthink — (conditional) first-principles gap analysis", "script": "phase-deepthink.sh", "ai_agent": "deepthink"},
    {"num": 8, "name": "EXPLOIT", "short": "Exploit — deepen findings, chain, escalate impact", "script": "phase-exploit.sh", "ai_agent": "exploit"},
    {"num": 9, "name": "SEARCH", "short": "Search — (conditional) payload/CVE research", "script": "phase-search.sh", "ai_agent": "search"},
    {"num": 10, "name": "CAPTURE", "short": "Capture — evidence collection, screenshots, redaction", "script": "phase-capture.sh", "ai_agent": "capture"},
    {"num": 11, "name": "VALIDATE", "short": "Validate — re-validate PoCs, 11-Question Gate", "script": "phase-validate.sh", "ai_agent": "validate"},
    {"num": 12, "name": "REPORT", "short": "Report — coverage check, generate final report", "script": "phase-report.sh", "ai_agent": "report"},
]

# Phase dependencies (each phase depends on previous)
PHASE_DEPENDENCIES = {p["num"]: [p["num"] - 1] if p["num"] > 0 else [] for p in PHASE_DEFINITIONS}

# Conditional phases
CONDITIONAL_PHASES = {7, 9}  # DEEPTHINK, SEARCH


@dataclass
class PhaseState:
    """Runtime state of a phase."""

    num: int
    name: str
    status: str = "pending"  # pending, running, completed, failed, skipped
    started_at: str | None = None
    completed_at: str | None = None
    error: str | None = None
    output_path: str | None = None


@dataclass
class EngagementOrchestration:
    """Orchestration state for an engagement."""

    engagement_id: str
    phases: dict[int, PhaseState] = field(default_factory=dict)
    current_phase: int = 0
    mode: str = "autopilot"  # autopilot, pipeline, manual
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def __post_init__(self):
        for p in PHASE_DEFINITIONS:
            self.phases[p["num"]] = PhaseState(num=p["num"], name=p["name"])


class OrchestrationEngine:
    """Unified orchestration engine for both bash pipeline and AI autopilot."""

    def __init__(self, engagement_id: str):
        self.engagement_id = _sanitize_id(engagement_id)
        self.state = EngagementOrchestration(engagement_id=self.engagement_id)
        self._lock = threading.Lock()

    def get_phase_info(self, phase_num: int) -> PhaseDef | dict:
        """Get canonical phase information."""
        for p in PHASE_DEFINITIONS:
            if p["num"] == phase_num:
                return p
        return {}

    def can_start_phase(self, phase_num: int) -> tuple[bool, str]:
        """Check if a phase can be started."""
        if phase_num not in self.state.phases:
            return False, f"Unknown phase: {phase_num}"

        phase_state = self.state.phases[phase_num]
        if phase_state.status == "completed":
            return False, f"Phase {phase_num} already completed"

        if phase_state.status == "running":
            return False, f"Phase {phase_num} already running"

        # Check dependencies
        for dep in PHASE_DEPENDENCIES.get(phase_num, []):
            dep_state = self.state.phases.get(dep)
            if not dep_state or dep_state.status != "completed":
                return False, f"Phase {dep} must complete first"

        # Check conditional phases
        if phase_num in CONDITIONAL_PHASES:
            return False, f"Phase {phase_num} is conditional — requires explicit trigger"

        return True, "OK"

    def start_phase(self, phase_num: int, output_dir: Path | None = None) -> dict:
        """Start a phase execution."""
        can_start, reason = self.can_start_phase(phase_num)
        if not can_start:
            return {"success": False, "error": reason}

        with self._lock:
            phase_state = self.state.phases[phase_num]
            phase_state.status = "running"
            phase_state.started_at = datetime.now(timezone.utc).isoformat()
            if output_dir:
                phase_state.output_path = str(output_dir)

        _append_progress_log(self.engagement_id, f"Phase {phase_num} ({PHASE_DEFINITIONS[phase_num]['name']}) started")

        return {
            "success": True,
            "phase": phase_num,
            "name": PHASE_DEFINITIONS[phase_num]["name"],
            "script": PHASE_DEFINITIONS[phase_num]["script"],
            "ai_agent": PHASE_DEFINITIONS[phase_num]["ai_agent"],
        }

    def complete_phase(self, phase_num: int, success: bool = True, error: str | None = None) -> dict:
        """Mark a phase as completed or failed."""
        with self._lock:
            if phase_num not in self.state.phases:
                return {"success": False, "error": f"Unknown phase: {phase_num}"}

            phase_state = self.state.phases[phase_num]
            if success:
                phase_state.status = "completed"
                _append_progress_log(self.engagement_id, f"Phase {phase_num} completed successfully")
            else:
                phase_state.status = "failed"
                phase_state.error = error
                _append_progress_log(self.engagement_id, f"Phase {phase_num} failed: {error}")

            phase_state.completed_at = datetime.now(timezone.utc).isoformat()
            self.state.updated_at = datetime.now(timezone.utc).isoformat()

        return {"success": True, "phase": phase_num, "status": phase_state.status}

    def run_phase_script(self, phase_num: int, target: str, output_dir: Path) -> dict:
        """Execute a phase script (bash pipeline mode)."""
        phase_info = self.get_phase_info(phase_num)
        if not phase_info:
            return {"success": False, "error": f"Unknown phase: {phase_num}"}

        script_name = phase_info["script"]
        if not script_name:
            return {"success": False, "error": f"No script for phase {phase_num}"}

        script_path = Path("/home/pwn/openswarm/scripts/tools") / script_name
        if not script_path.exists():
            return {"success": False, "error": f"Script not found: {script_path}"}

        # Start phase
        start_result = self.start_phase(phase_num, output_dir)
        if not start_result["success"]:
            return start_result

        try:
            # Run the phase script
            result = subprocess.run(  # nosec B603, B607 - argv list, no shell; bash resolved from PATH by design, script_path is a repo-owned phase script
                ["bash", str(script_path), target, str(output_dir)],
                capture_output=True,
                text=True,
                timeout=3600,  # 1 hour timeout
            )

            success = result.returncode == 0
            error = result.stderr if not success else None

            self.complete_phase(phase_num, success, error)

            return {
                "success": success,
                "phase": phase_num,
                "stdout": result.stdout,
                "stderr": result.stderr,
                "returncode": result.returncode,
            }

        except subprocess.TimeoutExpired:
            self.complete_phase(phase_num, False, "Timeout")
            return {"success": False, "error": "Phase timeout"}
        except Exception as e:
            self.complete_phase(phase_num, False, str(e))
            return {"success": False, "error": str(e)}

    def get_status(self) -> dict:
        """Get overall orchestration status."""
        with self._lock:
            return {
                "engagement_id": self.engagement_id,
                "mode": self.state.mode,
                "current_phase": self.state.current_phase,
                "phases": {
                    str(num): {
                        "name": state.name,
                        "status": state.status,
                        "started_at": state.started_at,
                        "completed_at": state.completed_at,
                        "error": state.error,
                    }
                    for num, state in self.state.phases.items()
                },
            }

    def advance_to_next_phase(self) -> int | None:
        """Advance to the next pending phase."""
        with self._lock:
            for p in PHASE_DEFINITIONS:
                if p["num"] in CONDITIONAL_PHASES:
                    continue
                state = self.state.phases.get(p["num"])
                if state and state.status == "pending":
                    return p["num"]
            return None


# ── High-level orchestration functions ──────────────────────────────


def run_pipeline(engagement_id: str, target: str, start_phase: int = 0, end_phase: int = 12) -> dict:
    """Run the full pipeline from start_phase to end_phase."""
    engine = OrchestrationEngine(engagement_id)
    engine.state.mode = "pipeline"

    output_base = Path("/home/pwn/openswarm/engagements/recon") / target
    output_base.mkdir(parents=True, exist_ok=True)

    results = []
    for phase_num in range(start_phase, end_phase + 1):
        if phase_num in CONDITIONAL_PHASES:
            continue

        result = engine.run_phase_script(phase_num, target, Path("/home/pwn/openswarm/engagements/recon") / target)
        results.append(result)

        if not result["success"]:
            return {"success": False, "results": results, "error": f"Phase {phase_num} failed"}

    return {"success": True, "results": results}


def run_autopilot(engagement_id: str, target: str) -> dict:
    """Run the AI-driven autopilot orchestration."""
    engine = OrchestrationEngine(engagement_id)
    engine.state.mode = "autopilot"

    # This would be called by the AI agent (bug-bounty)
    # The AI agent calls orchestration tools to progress through phases

    return {
        "success": True,
        "message": "Autopilot mode initialized. AI agent should call orchestration tools to progress.",
        "engine": engine.get_status(),
    }


def get_orchestration_status(engagement_id: str) -> dict:
    """Get the current orchestration status."""
    engine = OrchestrationEngine(engagement_id)
    return engine.get_status()


def advance_phase(engagement_id: str) -> dict:
    """Advance to the next phase (used by AI agent)."""
    engine = OrchestrationEngine(engagement_id)
    next_phase = engine.advance_to_next_phase()
    if next_phase is None:
        return {"success": False, "error": "No pending phases (or only conditional phases remain)"}
    return {"success": True, "next_phase": next_phase}


# ── Export ───────────────────────────────────────────────────────────

__all__ = [
    "PHASE_DEFINITIONS",
    "PHASE_DEPENDENCIES",
    "CONDITIONAL_PHASES",
    "PhaseState",
    "EngagementOrchestration",
    "OrchestrationEngine",
    "run_pipeline",
    "run_autopilot",
    "get_orchestration_status",
    "advance_phase",
]
