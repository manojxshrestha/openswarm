#!/usr/bin/env python3
"""
Eval harness for the judge/reflection loop.

Loads labeled cases from eval_cases/<program>/<finding_id>.json, runs each
one through a judge function, and reports precision/recall/confusion matrix
plus a per-vuln-class breakdown so regressions in a single class don't hide
behind a good headline number.

Usage:
    python3 eval_harness.py --cases eval_cases/ --out results/run_001.json

Wire your real judge into `run_judge()`. Everything else is judge-agnostic.
"""

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

LABELS = ("true_positive", "true_negative", "downgrade")
VERDICTS = ("PASS", "KILL", "DOWNGRADE", "CHAIN_REQUIRED")

# Verdict considered "equivalent to a pass" for precision/recall purposes.
POSITIVE_VERDICTS = {"PASS", "CHAIN_REQUIRED"}
POSITIVE_LABELS = {"true_positive"}


def load_cases(cases_dir: Path):
    cases = []
    for path in sorted(cases_dir.glob("*/*.json")):
        try:
            data = json.loads(path.read_text())
        except json.JSONDecodeError as e:
            print(f"WARN: skipping malformed case {path}: {e}", file=sys.stderr)
            continue
        if data.get("label") not in LABELS:
            print(f"WARN: skipping {path}, unknown label {data.get('label')!r}", file=sys.stderr)
            continue
        data["_path"] = str(path)
        cases.append(data)
    return cases


def run_judge(case: dict, judge_fn) -> str:
    """
    Calls the judge under test with only the raw evidence (never the label,
    never gate0_answers pre-filled by the original hunting agent -- the
    judge should form its own view, that's the whole point).
    """
    evidence = case["raw_evidence"]
    verdict = judge_fn(evidence)
    assert verdict in VERDICTS, f"judge returned unknown verdict: {verdict!r}"
    return verdict


def stub_judge_fn(evidence: dict) -> str:
    """
    Placeholder judge so this script runs standalone before the real judge
    exists. Replace with a call to your actual judge (model call, gate
    logic, whatever it ends up being). Always returns PASS -- deliberately
    useless, just proves the harness plumbing works end to end.
    """
    return "PASS"


def score(cases, judge_fn):
    confusion = defaultdict(lambda: defaultdict(int))  # label -> verdict -> count
    per_class = defaultdict(lambda: {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
    results = []

    for case in cases:
        verdict = run_judge(case, judge_fn)
        label = case["label"]
        vclass = case.get("vuln_class", "unknown")

        confusion[label][verdict] += 1

        predicted_positive = verdict in POSITIVE_VERDICTS
        actual_positive = label in POSITIVE_LABELS

        if predicted_positive and actual_positive:
            per_class[vclass]["tp"] += 1
        elif predicted_positive and not actual_positive:
            per_class[vclass]["fp"] += 1
        elif not predicted_positive and actual_positive:
            per_class[vclass]["fn"] += 1
        else:
            per_class[vclass]["tn"] += 1

        results.append({
            "finding_id": case.get("finding_id"),
            "vuln_class": vclass,
            "label": label,
            "verdict": verdict,
            "correct": predicted_positive == actual_positive,
        })

    return confusion, per_class, results


def summarize(confusion, per_class):
    total_tp = sum(c["tp"] for c in per_class.values())
    total_fp = sum(c["fp"] for c in per_class.values())
    total_fn = sum(c["fn"] for c in per_class.values())
    total_tn = sum(c["tn"] for c in per_class.values())

    precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) else float("nan")
    recall = total_tp / (total_tp + total_fn) if (total_tp + total_fn) else float("nan")

    print("\n=== Overall ===")
    print(f"Precision: {precision:.3f}  (of judge PASS calls, fraction actually real)")
    print(f"Recall:    {recall:.3f}  (of real findings, fraction judge PASSed)")
    print(f"TP={total_tp} FP={total_fp} FN={total_fn} TN={total_tn}")

    print("\n=== Confusion matrix (label -> verdict counts) ===")
    for label in LABELS:
        row = confusion.get(label, {})
        print(f"  {label:16s} " + " ".join(f"{v}={row.get(v, 0)}" for v in VERDICTS))

    print("\n=== Per vuln-class ===")
    for vclass, c in sorted(per_class.items()):
        p = c["tp"] / (c["tp"] + c["fp"]) if (c["tp"] + c["fp"]) else float("nan")
        r = c["tp"] / (c["tp"] + c["fn"]) if (c["tp"] + c["fn"]) else float("nan")
        flag = "  <-- recall below 0.5" if r < 0.5 else ""
        print(f"  {vclass:20s} precision={p:.2f} recall={r:.2f} n={sum(c.values())}{flag}")

    return {
        "precision": precision,
        "recall": recall,
        "totals": {"tp": total_tp, "fp": total_fp, "fn": total_fn, "tn": total_tn},
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", type=Path, default=Path("eval_cases"),
                     help="Directory of eval_cases/<program>/<finding_id>.json")
    ap.add_argument("--out", type=Path, default=None,
                     help="Where to write the JSON results (default: stdout only)")
    ap.add_argument("--judge-version", default="stub-v0",
                     help="Tag this run with a judge/prompt version for tracking over time")
    args = ap.parse_args()

    if not args.cases.exists():
        print(f"No cases dir at {args.cases} -- create eval_cases/<program>/<id>.json first.",
              file=sys.stderr)
        sys.exit(1)

    cases = load_cases(args.cases)
    if not cases:
        print("No valid cases loaded.", file=sys.stderr)
        sys.exit(1)

    print(f"Loaded {len(cases)} cases across {len(set(c.get('vuln_class') for c in cases))} classes")

    # --- Replace stub_judge_fn with your real judge call ---
    confusion, per_class, results = score(cases, judge_fn=stub_judge_fn)
    summary = summarize(confusion, per_class)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "judge_version": args.judge_version,
            "n_cases": len(cases),
            "summary": summary,
            "results": results,
        }
        args.out.write_text(json.dumps(payload, indent=2))
        print(f"\nWrote results to {args.out}")


if __name__ == "__main__":
    main()
