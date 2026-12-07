"""Reporting module for openswarm server.

Handles bug bounty report generation, CVSS scoring, and report templates.
"""

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Import from state module
from tools.state import (
    DATA_DIR,
    EVENTS_DIR,
    _write_lock,
    _atomic_write_json,
    _append_event,
    _engagement_path,
    _sanitize_id,
    _now_iso,
    _append_progress_log,
    _fdb,
)

logger = logging.getLogger("openswarm-server.reporting")

# ── CVSS Helpers ─────────────────────────────────────────────────────


def parse_cvss_vector(vector: str) -> dict[str, str]:
    """Parse a CVSS vector string into a dictionary."""
    parts = vector.split("/")
    result = {}
    for part in parts:
        if ":" in part:
            k, v = part.split(":", 1)
            result[k] = v
    return result


def get_cvss_breakdown(vector: str) -> list[str]:
    """Get human-readable breakdown of CVSS vector components."""
    parsed = parse_cvss_vector(vector)
    mapping = {
        "AV": "Attack Vector",
        "AC": "Attack Complexity",
        "PR": "Privileges Required",
        "UI": "User Interaction",
        "S": "Scope",
        "C": "Confidentiality Impact",
        "I": "Integrity Impact",
        "A": "Availability Impact",
    }
    return [f"{mapping.get(k, k)}: {v}" for k, v in parsed.items() if k in mapping]


def cvss_to_severity(cvss: float) -> str:
    """Convert CVSS score to severity rating."""
    if cvss >= 9.0:
        return "Critical"
    elif cvss >= 7.0:
        return "High"
    elif cvss >= 4.0:
        return "Medium"
    elif cvss > 0.0:
        return "Low"
    return "Informational"


# ── Bug Bounty Report Generation ─────────────────────────────────────


def generate_bug_report(finding: dict[str, Any], bug_number: int) -> str:
    """Generate a single bug bounty report in Markdown format."""
    title = finding.get("title", "Untitled")
    severity = finding.get("severity", "Medium")
    cvss = finding.get("cvss", 0.0)
    url = finding.get("affected_url", "")
    param = finding.get("affected_parameter", "")
    description = finding.get("description", "")
    evidence = finding.get("evidence", "")
    poc_output = finding.get("poc_output", "")
    remediation = finding.get("remediation", "")
    confidence = finding.get("confidence", "version_based")
    poc_token = finding.get("poc_token", "")
    cve = finding.get("cve", "")
    mitre = finding.get("mitre_id", "")

    lines = [
        f"# Bug Bounty Report #{bug_number}",
        "",
        f"**Title**: {title}",
        f"**Severity**: {severity} (CVSS {cvss})",
        f"**Confidence**: {confidence}",
        f"**Date**: {datetime.now(timezone.utc).strftime('%Y-%m-%d')}",
        "",
    ]

    if cve:
        lines.append(f"**CVE**: {cve}")
    if mitre:
        lines.append(f"**MITRE**: {mitre}")
    lines.append("")

    lines.append("## Description")
    lines.append(description if description else "N/A")
    lines.append("")

    if url:
        lines.append("## Affected URL")
        lines.append(f"`{url}`")
        if param:
            lines.append(f"**Parameter**: `{param}`")
        lines.append("")

    if evidence:
        lines.append("## Evidence")
        lines.append("```")
        lines.append(evidence[:2000])
        lines.append("```")
        lines.append("")

    if poc_output:
        lines.append("## Proof of Concept")
        lines.append("```bash")
        lines.append(poc_output[:2000])
        lines.append("```")
        lines.append("")

    if poc_token:
        lines.append("## PoC Token")
        lines.append(f"`{poc_token}`")
        lines.append("")

    if remediation:
        lines.append("## Remediation")
        lines.append(remediation)
        lines.append("")

    return "\n".join(lines)


def generate_index(engagement_id: str, findings: list[dict], output_dir: Path) -> str:
    """Generate an index file for all bug bounty reports."""
    output_dir.mkdir(parents=True, exist_ok=True)
    index_path = output_dir / "README.md"

    lines = [
        f"# Bug Bounty Reports Index — {engagement_id}",
        "",
        f"Generated: {datetime.now(timezone.utc).isoformat()}",
        f"Total Findings: {len(findings)}",
        "",
        "## Reports",
        "",
    ]

    for i, finding in enumerate(findings, 1):
        title = finding.get("title", "Untitled")
        severity = finding.get("severity", "Medium")
        cvss = finding.get("cvss", 0.0)
        ref = finding.get("finding_ref", f"FINDING-{i:03d}")
        lines.append(f"{i}. [{ref}] **{title}** — {severity} (CVSS {cvss})")

    output_dir.joinpath("README.md").write_text("\n".join(lines), encoding="utf-8")
    return str(index_path)


def generate_bug_bounty_reports(
    engagement_id: str,
    output_subdir: str = "bug-reports",
    min_severity: str = "Informational",
    confidence_filter: str = "all",
) -> str:
    """Generate individual bug bounty PoC reports for each finding."""
    safe_id = _sanitize_id(engagement_id)

    if _fdb is None:
        return f"Findings DB not configured for engagement '{engagement_id}'"

    findings = _fdb.list_vulns(engagement_id=engagement_id)

    if not findings:
        return f"No findings found for engagement '{engagement_id}'"

    # Filter by severity
    severity_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}
    min_rank = severity_rank.get(min_severity, 4)

    filtered = []
    for f in findings:
        f_sev = f.get("severity", "Medium")
        f_rank = severity_rank.get(f_sev, 2)
        if f_rank <= min_rank:
            conf = f.get("confidence", "version_based")
            if confidence_filter == "all" or conf == confidence_filter:
                filtered.append(f)

    if not filtered:
        return "No findings match the filter criteria"

    # Sort by severity
    filtered.sort(key=lambda x: severity_rank.get(x.get("severity", "Medium"), 2))

    # Create output directory
    engagement_dir = _engagement_path(safe_id)
    output_dir = engagement_dir / output_subdir
    output_dir.mkdir(parents=True, exist_ok=True)

    # Generate individual reports
    generated = []
    for i, finding in enumerate(filtered, 1):
        report = generate_bug_report(finding, i)

        # Sanitize filename
        ref = finding.get("finding_ref", f"FINDING-{i:03d}")
        safe_ref = "".join(c for c in ref if c.isalnum() or c in "._-")
        filename = f"{i:03d}_{safe_ref}.md"
        filepath = output_dir / filename
        filepath.write_text(report, encoding="utf-8")

        generated.append({
            "file": filename,
            "ref": ref,
            "title": finding.get("title", "Untitled"),
            "severity": finding.get("severity", "Medium"),
        })

    # Generate index
    generate_index(safe_id, filtered, output_dir)

    lines = [
        f"## Bug Bounty Reports Generated: {len(generated)}",
        f"**Engagement**: {engagement_id}",
        f"**Output**: `{output_dir}`",
        "",
        "### Reports",
    ]
    for g in generated:
        lines.append(f"- `{g['file']}` — {g['ref']} — {g['severity']} — {g['title']}")

    return "\n".join(lines)


# ── CVSS Scoring ─────────────────────────────────────────────────────


def compute_cvss(vector: str) -> float:
    """Compute CVSS 3.1 base score from vector string.
    Simplified implementation - for full compliance use a proper CVSS library.
    """
    parsed = parse_cvss_vector(vector)

    # CVSS 3.1 base metrics weights
    weights = {
        "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
        "AC": {"L": 0.77, "H": 0.44},
        "PR": {"N": 0.85, "L": 0.62, "H": 0.27},  # assuming Scope Unchanged
        "UI": {"N": 0.85, "R": 0.62},
        "S": {"U": 1.0, "C": 1.08},
        "C": {"N": 0.0, "L": 0.22, "H": 0.56},
        "I": {"N": 0.0, "L": 0.22, "H": 0.56},
        "A": {"N": 0.0, "L": 0.22, "H": 0.56},
    }

    score = 1.0
    for metric, value in parsed.items():
        if metric in weights and value in weights[metric]:
            score *= weights[metric][value]

    # Simplified base score calculation
    impact = 1 - ((1 - weights["C"].get(parsed.get("C", "N"), 0)) *
                  (1 - weights["I"].get(parsed.get("I", "N"), 0)) *
                  (1 - weights["A"].get(parsed.get("A", "N"), 0)))

    if parsed.get("S") == "C":
        impact = 7.52 * (impact - 0.029) - 3.25 * (impact - 0.02) ** 15
    else:
        impact = 6.42 * impact

    exploitability = 8.22 * weights["AV"].get(parsed.get("AV", "N"), 0.85) * \
                     weights["AC"].get(parsed.get("AC", "L"), 0.77) * \
                     weights["PR"].get(parsed.get("PR", "N"), 0.85) * \
                     weights["UI"].get(parsed.get("UI", "N"), 0.85)

    if impact <= 0:
        return 0.0

    if parsed.get("S") == "C":
        base = min(10.0, 7.52 * (impact - 0.029) - 3.25 * (impact * 0.9731 - 0.02) ** 13 + exploitability)
    else:
        base = min(10.0, impact + exploitability)

    return round(base, 1)


# ── Export ───────────────────────────────────────────────────────────

__all__ = [
    "parse_cvss_vector",
    "get_cvss_breakdown",
    "cvss_to_severity",
    "generate_bug_report",
    "generate_index",
    "generate_bug_bounty_reports",
    "compute_cvss",
]