"""Findings operations module for openswarm server.

Consolidates findings_init, add_vuln, log_finding, update_finding, and related operations.
"""

import json
import logging
from datetime import datetime, timezone
from typing import Any
from pathlib import Path

# Import from state module
from tools.state import (
    DATA_DIR,
    EVENTS_DIR,
    _write_lock,
    _atomic_write_json,
    _append_event,
    _append_finding_markdown,
    _get_findings_from_sqlite,
    _engagement_path,
    _sanitize_id,
    _now_iso,
    _fdb,
    _append_progress_log,
)

# Import scope enforcement
from tools.state import (
    ScopeViolation,
    assert_command_in_scope,
    load_scope_patterns,
    _scope_patterns_or_raise,
)

logger = logging.getLogger("openswarm-server.findings")

# ── Findings DB Initialization ───────────────────────────────────────


def findings_init(
    engagement_id: str,
    client: str = "",
    etype: str = "web",
    scope: str = "",
) -> str:
    """Initialize a new engagement in the findings database.

    Args:
        engagement_id: Unique identifier for the engagement
        client: Client name
        etype: Engagement type (web, mobile, api, etc.)
        scope: Scope description
    """
    safe_id = _sanitize_id(engagement_id)
    eid = safe_id if safe_id else engagement_id

    if _fdb is None:
        return f"Findings DB not configured for engagement '{engagement_id}'"

    try:
        result = _fdb.init_engagement(
            engagement_id=eid,
            client=client or "unknown",
            etype=etype,
            scope=scope,
        )
        _append_event(eid, {
            "tool": "findings_init",
            "args": {"engagement_id": eid, "client": client, "etype": etype},
            "result": f"Engagement initialized: {eid}",
        })
        return f"Engagement initialized: {eid}"
    except Exception as e:
        logger.error(f"findings_init failed: {e}")
        return f"Failed to initialize engagement: {e}"


def findings_add_host(
    engagement_id: str,
    hostname: str,
    role: str = "target",
    ip: str = "",
    os: str = "",
    ports: str = "",
) -> str:
    """Add a host to the engagement."""
    safe_id = _sanitize_id(engagement_id)
    if _fdb is None:
        return f"Findings DB not configured for engagement '{engagement_id}'"

    try:
        result = _fdb.add_host(
            engagement_id=safe_id,
            hostname=hostname,
            role=role,
            ip=ip,
            os=os,
            ports=ports,
        )
        _append_event(safe_id, {
            "tool": "findings_add_host",
            "args": {"hostname": hostname, "role": role},
            "result": f"Host added: {hostname}",
        })
        return f"Host added: {hostname} (engagement: {safe_id})"
    except Exception as e:
        logger.error(f"findings_add_host failed: {e}")
        return f"Failed to add host: {e}"


def findings_add_service(
    engagement_id: str,
    host_ip: str,
    port: int,
    protocol: str = "tcp",
    service: str = "",
    version: str = "",
) -> str:
    """Add a service to a host."""
    safe_id = _sanitize_id(engagement_id)
    if _fdb is None:
        return f"Findings DB not configured for engagement '{engagement_id}'"

    try:
        result = _fdb.add_service(
            engagement_id=safe_id,
            host_ip=host_ip,
            port=port,
            protocol=protocol,
            service=service,
            version=version,
        )
        _append_event(safe_id, {
            "tool": "findings_add_service",
            "args": {"host_ip": host_ip, "port": port, "service": service},
            "result": f"Service added: {host_ip}:{port}",
        })
        return f"Service added: {host_ip}:{port} ({service})"
    except Exception as e:
        logger.error(f"findings_add_service failed: {e}")
        return f"Failed to add service: {e}"


def findings_add_vuln(
    engagement_id: str,
    title: str,
    severity: str = "Medium",
    cvss: float = 0.0,
    cve: str = "",
    mitre_id: str = "",
    test_id: str = "",
    tool_used: str = "",
    affected_url: str = "",
    affected_parameter: str = "",
    description: str = "",
    evidence: str = "",
    poc_output: str = "",
    remediation: str = "",
    domain: str = "",
    host_id: int = 0,
    finding_ref: str = "",
    confidence: str = "version_based",
    poc_token: str = "",
    consensus_passed: bool = False,
    reproduced: bool = False,
    baseline_anomaly: bool = False,
    independent_engine: bool = False,
    response_body: str = "",
    response_headers: dict | None = None,
    program_outcome: str | None = None,
    triage_verdict: str | None = None,
    cvss_override_reason: str | None = None,
) -> str:
    """Add a vulnerability finding to the engagement."""
    safe_id = _sanitize_id(engagement_id)
    if _fdb is None:
        return f"Findings DB not configured for engagement '{engagement_id}'"

    try:
        result = _fdb.add_vuln(
            engagement_id=safe_id,
            title=title,
            severity=severity,
            cvss=cvss,
            cve=cve,
            mitre_id=mitre_id,
            test_id=test_id,
            tool_used=tool_used,
            affected_url=affected_url,
            affected_parameter=affected_parameter,
            description=description,
            evidence=evidence,
            poc_output=poc_output,
            remediation=remediation,
            domain=domain,
            host_id=host_id,
            finding_ref=finding_ref,
            confidence=confidence,
            poc_token=poc_token,
            consensus_passed=consensus_passed,
            reproduced=reproduced,
            baseline_anomaly=baseline_anomaly,
            independent_engine=independent_engine,
            response_body=response_body,
            response_headers=response_headers,
            program_outcome=program_outcome,
            triage_verdict=triage_verdict,
            cvss_override_reason=cvss_override_reason,
        )
        _append_finding_markdown(safe_id, result)
        _append_event(safe_id, {
            "tool": "findings_add_vuln",
            "args": {"title": title, "severity": severity, "url": affected_url},
            "result": f"Finding added: {result.get('finding_ref', 'NEW')}",
        })
        return f"Finding added: {result.get('finding_ref', 'NEW')}"
    except Exception as e:
        logger.error(f"findings_add_vuln failed: {e}")
        return f"Failed to add vulnerability: {e}"


def log_finding(
    engagement_id: str,
    title: str,
    severity: str = "Medium",
    cvss: float = 0.0,
    affected_url: str = "",
    affected_parameter: str = "",
    description: str = "",
    evidence: str = "",
    poc_output: str = "",
    remediation: str = "",
    confidence: str = "version_based",
    poc_token: str = "",
    consensus_passed: bool = False,
    reproduced: bool = False,
    baseline_anomaly: bool = False,
    tool_used: str = "",
    test_id: str = "",
    cve: str = "",
    mitre_id: str = "",
    cvss_override_reason: str | None = None,
) -> str:
    """Log a finding — alias for findings_add_vuln with simplified params."""
    return findings_add_vuln(
        engagement_id=engagement_id,
        title=title,
        severity=severity,
        cvss=cvss,
        affected_url=affected_url,
        affected_parameter=affected_parameter,
        description=description,
        evidence=evidence,
        poc_output=poc_output,
        remediation=remediation,
        confidence=confidence,
        poc_token=poc_token,
        consensus_passed=consensus_passed,
        reproduced=reproduced,
        baseline_anomaly=baseline_anomaly,
        tool_used=tool_used,
        test_id=test_id,
        cve=cve,
        mitre_id=mitre_id,
    )


def update_finding(
    engagement_id: str,
    finding_ref: str,
    **updates,
) -> str:
    """Update an existing finding's fields."""
    safe_id = _sanitize_id(engagement_id)
    if _fdb is None:
        return f"Findings DB not configured for engagement '{engagement_id}'"

    try:
        result = _fdb.update_finding(safe_id, finding_ref, **updates)
        _append_event(safe_id, {
            "tool": "update_finding",
            "args": {"finding_ref": finding_ref, "updates": list(updates.keys())},
            "result": f"Finding updated: {finding_ref}",
        })
        return f"Finding updated: {finding_ref}"
    except Exception as e:
        logger.error(f"update_finding failed: {e}")
        return f"Failed to update finding: {e}"


def findings_list_vulns(engagement_id: str) -> str:
    """List all vulnerabilities for an engagement."""
    safe_id = _sanitize_id(engagement_id)
    if _fdb is None:
        return f"Findings DB not configured for engagement '{engagement_id}'"

    try:
        vulns = _fdb.list_vulns(engagement_id=safe_id)
        if not vulns:
            return f"No findings for engagement '{engagement_id}'"

        lines = [f"## Findings for {engagement_id}", ""]
        for v in vulns:
            ref = v.get("finding_ref", f"#{v.get('id', '?')}")
            sev = v.get("severity", "Unknown")
            title = v.get("title", "Untitled")
            url = v.get("affected_url", "")
            lines.append(f"- **{ref}** [{sev}] {title}")
            if url:
                lines.append(f"  URL: {url}")
        return "\n".join(lines)
    except Exception as e:
        logger.error(f"findings_list_vulns failed: {e}")
        return f"Failed to list vulnerabilities: {e}"


def findings_add_credential(
    engagement_id: str,
    username: str,
    secret: str,
    type: str = "password",
) -> str:
    """Add a credential to the engagement."""
    safe_id = _sanitize_id(engagement_id)
    if _fdb is None:
        return f"Findings DB not configured for engagement '{engagement_id}'"

    try:
        result = _fdb.add_credential(
            engagement_id=safe_id,
            username=username,
            secret=secret,
            type=type,
        )
        _append_event(safe_id, {
            "tool": "findings_add_credential",
            "args": {"username": username, "type": type},
            "result": f"Credential added for {username}",
        })
        return f"Credential added: {username}"
    except Exception as e:
        logger.error(f"findings_add_credential failed: {e}")
        return f"Failed to add credential: {e}"


def findings_add_chain(
    engagement_id: str,
    name: str,
    score: float = 0.0,
    mitre: str = "",
) -> str:
    """Add an attack chain to the engagement."""
    safe_id = _sanitize_id(engagement_id)
    if _fdb is None:
        return f"Findings DB not configured for engagement '{engagement_id}'"

    try:
        result = _fdb.add_chain(
            engagement_id=safe_id,
            name=name,
            score=score,
            mitre=mitre,
        )
        _append_event(safe_id, {
            "tool": "findings_add_chain",
            "args": {"name": name, "score": score},
            "result": f"Chain added: {name}",
        })
        return f"Chain added: {name}"
    except Exception as e:
        logger.error(f"findings_add_chain failed: {e}")
        return f"Failed to add chain: {e}"


def findings_log_action(
    engagement_id: str,
    agent: str,
    action: str,
    summary: str,
) -> str:
    """Log an action in the engagement's audit log."""
    safe_id = _sanitize_id(engagement_id)
    if _fdb is None:
        return f"Findings DB not configured for engagement '{engagement_id}'"

    try:
        result = _fdb.log_action(
            engagement_id=safe_id,
            agent=agent,
            action=action,
            summary=summary,
        )
        _append_event(safe_id, {
            "tool": "findings_log_action",
            "args": {"agent": agent, "action": action, "summary": summary},
            "result": f"Action logged: {action}",
        })
        return f"Action logged: {action}"
    except Exception as e:
        logger.error(f"findings_log_action failed: {e}")
        return f"Failed to log action: {e}"


def findings_stats(engagement_id: str) -> str:
    """Get statistics for an engagement."""
    safe_id = _sanitize_id(engagement_id)
    if _fdb is None:
        return f"Findings DB not configured for engagement '{engagement_id}'"

    try:
        result = _fdb.stats(safe_id)
        return json.dumps(result, indent=2)
    except Exception as e:
        logger.error(f"findings_stats failed: {e}")
        return f"Failed to get stats: {e}"


def findings_export(engagement_id: str) -> str:
    """Export all engagement data as JSON."""
    safe_id = _sanitize_id(engagement_id)
    if _fdb is None:
        return f"Findings DB not configured for engagement '{engagement_id}'"

    try:
        result = _fdb.export(safe_id)
        return json.dumps(result, indent=2)
    except Exception as e:
        logger.error(f"findings_export failed: {e}")
        return f"Failed to export engagement: {e}"


def findings_handoff(engagement_id: str) -> str:
    """Generate handoff package for engagement."""
    safe_id = _sanitize_id(engagement_id)
    if _fdb is None:
        return f"Findings DB not configured for engagement '{engagement_id}'"

    try:
        result = _fdb.handoff(safe_id)
        return json.dumps(result, indent=2)
    except Exception as e:
        logger.error(f"findings_handoff failed: {e}")
        return f"Failed to generate handoff: {e}"


# Re-export
__all__ = [
    "findings_init",
    "findings_add_host",
    "findings_add_service",
    "findings_add_vuln",
    "log_finding",
    "update_finding",
    "findings_list_vulns",
    "findings_add_credential",
    "findings_add_chain",
    "findings_log_action",
    "findings_stats",
    "findings_export",
    "findings_handoff",
]

import json