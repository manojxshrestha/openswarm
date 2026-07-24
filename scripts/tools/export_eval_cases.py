#!/usr/bin/env python3
"""
Export labeled eval cases from the findings database.

Reads vulns from closed engagements where program_outcome or triage_verdict
are set, and writes eval_cases/<domain>/<finding_ref>.json files for the
eval harness to consume.

Mapping:
  program_outcome='accepted'           → true_positive
  triage_verdict IN ('KILL-Q1','KILL-Q4') → true_negative (Q1 = not real,
                                           Q4 = privileged-only, clear
                                           invalidity signals)
  program_outcome='rejected' with NO
    Q1/Q4 triage_verdict               → SKIPPED (may be real but
                                           policy/scope-killed; would
                                           pollute the confusion matrix)

Usage:
    python3 export_eval_cases.py --db /path/to/findings.db --out eval_cases/
"""

import argparse
import json
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

POSITIVE_VERDICTS = {"KILL-Q1", "KILL-Q4"}
OUTCOME_TP = {"accepted"}
OUTCOME_TN = {"rejected"}


def connect_db(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def infer_vuln_class(row: sqlite3.Row) -> str:
    test_id = row["test_id"] or ""
    if test_id.startswith("WSTG-INPV"):
        return {"01": "sqli", "02": "xss", "03": "ssti", "04": "cmdi", "05": "ssrf", "06": "lfi", "07": "xxe", "08": "nosqli"}.get(test_id[-2:], test_id)
    if test_id.startswith("WSTG-ATHN"):
        return "auth-bypass"
    if test_id.startswith("WSTG-SESS"):
        return "session"
    if test_id.startswith("WSTG-IDOR"):
        return "idor"
    tool = (row["tool_used"] or "").lower()
    if tool:
        if "xss" in tool:
            return "hunt-xss"
        if "sqli" in tool or "sql" in tool:
            return "hunt-sqli"
        if "ssrf" in tool:
            return "hunt-ssrf"
        if "idor" in tool:
            return "hunt-idor"
        if "ssti" in tool:
            return "hunt-ssti"
        if "cmdi" in tool or "command" in tool:
            return "hunt-cmdi"
    return "hunt-misc"


def export_cases(db_path: str, out_dir: Path) -> dict:
    conn = connect_db(db_path)
    cur = conn.execute("""
        SELECT v.*, e.client, e.status AS eng_status
        FROM vulns v
        JOIN engagements e ON e.id = v.engagement_id
        WHERE (v.program_outcome IS NOT NULL AND v.program_outcome != '')
           OR (v.triage_verdict IS NOT NULL AND v.triage_verdict != '')
        ORDER BY v.engagement_id, v.finding_ref
    """)
    rows = cur.fetchall()

    exported = 0
    skipped = 0
    by_label: dict[str, int] = {}
    by_reason: dict[str, int] = {}

    for row in rows:
        finding_ref = row["finding_ref"] or f"FINDING-{row['id']:03d}"
        domain = row["domain"] or row["client"] or row["engagement_id"]
        program_outcome = (row["program_outcome"] or "").strip().lower()
        triage_verdict = (row["triage_verdict"] or "").strip()

        raw_evidence = {
            "url": row["affected_url"] or "",
            "request": "",
            "response": "",
            "payload": "",
        }
        if row["evidence"]:
            raw_evidence["request"] = row["evidence"][:5000]
        if row["poc_output"]:
            raw_evidence["response"] = row["poc_output"][:5000]
        if row["affected_parameter"]:
            raw_evidence["payload"] = row["affected_parameter"]

        case = {
            "finding_id": finding_ref,
            "program": domain,
            "vuln_class": infer_vuln_class(row),
            "raw_evidence": raw_evidence,
            "gate0_answers": {},
            "label": None,
            "label_source": "",
            "notes": row["description"][:500] if row["description"] else "",
        }

        # true_positive: program accepted the finding
        if program_outcome in OUTCOME_TP:
            case["label"] = "true_positive"
            case["label_source"] = "program_accepted"
            by_label["true_positive"] = by_label.get("true_positive", 0) + 1
            by_reason["program_outcome=accepted"] = by_reason.get("program_outcome=accepted", 0) + 1

        # true_negative: Q1 or Q4 kill (clearly invalid)
        elif triage_verdict in POSITIVE_VERDICTS:
            case["label"] = "true_negative"
            case["label_source"] = f"triage_{triage_verdict}"
            by_label["true_negative"] = by_label.get("true_negative", 0) + 1
            by_reason[f"triage_verdict={triage_verdict}"] = by_reason.get(f"triage_verdict={triage_verdict}", 0) + 1

        # rejected but not Q1/Q4 — skip (scope/policy kill, not invalidity)
        elif program_outcome in OUTCOME_TN and triage_verdict and triage_verdict not in POSITIVE_VERDICTS:
            skipped += 1
            by_reason["skipped-rejected-non-q1q4"] = by_reason.get("skipped-rejected-non-q1q4", 0) + 1
            continue

        # rejected with no triage_verdict — skip (can't determine why)
        elif program_outcome in OUTCOME_TN and not triage_verdict:
            skipped += 1
            by_reason["skipped-rejected-no-verdict"] = by_reason.get("skipped-rejected-no-verdict", 0) + 1
            continue

        # Any other combination — skip
        else:
            skipped += 1
            by_reason[f"skipped-other-outcome={program_outcome}-verdict={triage_verdict}"] = (
                by_reason.get(f"skipped-other-outcome={program_outcome}-verdict={triage_verdict}", 0) + 1
            )
            continue

        case_dir = out_dir / domain
        case_dir.mkdir(parents=True, exist_ok=True)
        (case_dir / f"{finding_ref}.json").write_text(
            json.dumps(case, indent=2, default=str)
        )
        exported += 1

    conn.close()

    summary = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "db_path": db_path,
        "out_dir": str(out_dir),
        "exported": exported,
        "skipped": skipped,
        "total": exported + skipped,
        "by_label": by_label,
        "by_reason": by_reason,
    }
    return summary


def main():
    ap = argparse.ArgumentParser(
        description="Export labeled eval cases from findings DB"
    )
    ap.add_argument(
        "--db", type=str,
        default="server/data/findings.db",
        help="Path to findings SQLite database (default: server/data/findings.db)",
    )
    ap.add_argument(
        "--out", type=Path,
        default=Path("eval_cases"),
        help="Output directory for eval case files (default: eval_cases/)",
    )
    ap.add_argument(
        "--summary", type=Path,
        default=None,
        help="Write export summary JSON to this path",
    )
    args = ap.parse_args()

    # Resolve db path relative to repo root (script lives in scripts/tools/)
    db_path = args.db
    if not Path(db_path).exists():
        # Try relative to script location
        script_dir = Path(__file__).resolve().parent.parent.parent
        candidate = script_dir / db_path
        if candidate.exists():
            db_path = str(candidate)
        else:
            print(f"Database not found at {args.db} or {candidate}", file=sys.stderr)
            sys.exit(1)

    summary = export_cases(db_path, args.out)

    print(f"\nExported {summary['exported']} cases to {args.out}/")
    print(f"Skipped {summary['skipped']} cases")
    print(f"\nBy label:")
    for label, count in sorted(summary["by_label"].items()):
        print(f"  {label}: {count}")
    print(f"\nBy reason:")
    for reason, count in sorted(summary["by_reason"].items()):
        print(f"  {reason}: {count}")

    if args.summary:
        args.summary.parent.mkdir(parents=True, exist_ok=True)
        args.summary.write_text(json.dumps(summary, indent=2))
        print(f"\nSummary written to {args.summary}")


if __name__ == "__main__":
    main()
