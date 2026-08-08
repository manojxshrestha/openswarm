#!/usr/bin/env python3
"""
Eval harness for the judge/reflection loop.

Loads labeled cases from eval_cases/<program>/<finding_id>.json, runs each
one through a judge function, and reports precision/recall/confusion matrix
plus a per-vuln-class breakdown so regressions in a single class don't hide
behind a good headline number.

The always-PASS baseline runs alongside the real judge on every invocation.
This measures the eval set's base rate (precision = true_positive prevalence)
so the judge's metrics can be compared directly against "what if we just
submitted everything?"

Usage:
    python3 eval-harness.py --cases eval_cases/ --out results/run_001.json

Wire your real judge into run_judge(). Everything else is judge-agnostic.
"""

import argparse
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

LABELS = ("true_positive", "true_negative", "downgrade")
VERDICTS = ("PASS", "KILL", "DOWNGRADE", "CHAIN_REQUIRED")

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


def always_pass_judge(evidence: dict) -> str:
    """Baseline judge that passes every case. Measures the eval set's
    true_positive base rate — any real judge must beat this precision."""
    return "PASS"


def real_judge_stub(evidence: dict) -> str:
    """Placeholder for the real judge. Replace this function with a call to
    your actual judge (model call, gate logic, etc.). Always returns PASS
    by default — just proves the harness plumbing works."""
    return "PASS"


def run_judge(case: dict, judge_fn) -> str:
    evidence = case["raw_evidence"]
    verdict = judge_fn(evidence)
    assert verdict in VERDICTS, f"judge returned unknown verdict: {verdict!r}"
    return verdict


def score(cases, judge_fn):
    confusion = defaultdict(lambda: defaultdict(int))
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


def compute_summary(confusion, per_class):
    total_tp = sum(c["tp"] for c in per_class.values())
    total_fp = sum(c["fp"] for c in per_class.values())
    total_fn = sum(c["fn"] for c in per_class.values())
    total_tn = sum(c["tn"] for c in per_class.values())

    precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) else float("nan")
    recall = total_tp / (total_tp + total_fn) if (total_tp + total_fn) else float("nan")

    return {
        "precision": precision,
        "recall": recall,
        "totals": {"tp": total_tp, "fp": total_fp, "fn": total_fn, "tn": total_tn},
        "per_class": dict(per_class),
    }


def print_summary(summary, label=""):
    p = summary["precision"]
    r = summary["recall"]
    t = summary["totals"]
    print(f"\n=== Overall {label}===")
    print(f"Precision: {p:.3f}  (of PASS calls, fraction actually real)")
    print(f"Recall:    {r:.3f}  (of real findings, fraction passed)")
    print(f"TP={t['tp']} FP={t['fp']} FN={t['fn']} TN={t['tn']}")

    if summary.get("confusion"):
        print(f"\n  Confusion matrix (label -> verdict counts):")
        for label_name in LABELS:
            row = summary["confusion"].get(label_name, {})
            print(f"    {label_name:16s} " + " ".join(f"{v}={row.get(v, 0)}" for v in VERDICTS))

    print(f"\n  Per vuln-class:")
    for vclass, c in sorted(summary["per_class"].items()):
        p_cls = c["tp"] / (c["tp"] + c["fp"]) if (c["tp"] + c["fp"]) else float("nan")
        r_cls = c["tp"] / (c["tp"] + c["fn"]) if (c["tp"] + c["fn"]) else float("nan")
        flag = "  <-- recall below 0.5" if r_cls < 0.5 else ""
        print(f"    {vclass:20s} precision={p_cls:.2f} recall={r_cls:.2f} n={sum(c.values())}{flag}")


def build_result_payload(n_cases, confusion, summary, verdict_results, judge_version, baseline_summary=None):
    payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "judge_version": judge_version,
        "n_cases": n_cases,
        "judge": {
            "summary": summary,
            "results": verdict_results,
        },
    }
    if baseline_summary is not None:
        payload["baseline"] = baseline_summary
    return payload


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cases", type=Path, default=Path("eval_cases"),
                     help="Directory of eval_cases/<program>/<finding_id>.json")
    ap.add_argument("--out", type=Path, default=None,
                     help="Where to write the JSON results (default: stdout only)")
    ap.add_argument("--judge-version", default="stub-v0",
                     help="Tag this run with a judge/prompt version for tracking over time")
    ap.add_argument("--baseline", action="store_true",
                     help="Run the always-PASS baseline alongside the judge and compare")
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

    # --- Run baseline (always-PASS) first ---
    baseline_summary = None
    if args.baseline:
        print("\n════════════════════════════════════════════")
        print("  BASELINE: always-PASS judge")
        print("════════════════════════════════════════════")
        b_confusion, b_per_class, b_results = score(cases, judge_fn=always_pass_judge)
        b_summary = compute_summary(b_confusion, b_per_class)
        b_summary["confusion"] = dict(b_confusion)
        print_summary(b_summary, label="[always-PASS baseline]")
        baseline_summary = {
            "name": "always-PASS",
            "summary": b_summary,
        }

    # --- Run real judge ---
    print("\n════════════════════════════════════════════")
    print(f"  JUDGE: {args.judge_version}")
    print("════════════════════════════════════════════")
    confusion, per_class, results = score(cases, judge_fn=real_judge_stub)
    summary = compute_summary(confusion, per_class)
    summary["confusion"] = dict(confusion)
    print_summary(summary, label=f"[{args.judge_version}]")

    # --- Comparison block ---
    if args.baseline and baseline_summary is not None:
        b = baseline_summary["summary"]
        j = summary
        prec_delta = j["precision"] - b["precision"]
        rec_delta = j["recall"] - b["recall"]
        print("\n════════════════════════════════════════════")
        print("  COMPARISON: judge vs always-PASS baseline")
        print("════════════════════════════════════════════")
        print(f"  {'':>20s}  {'Baseline':>10s}  {'Judge':>10s}  {'Delta':>10s}")
        print(f"  {'Precision':>20s}  {b['precision']:>10.3f}  {j['precision']:>10.3f}  {prec_delta:+>+10.3f}")
        print(f"  {'Recall':>20s}  {b['recall']:>10.3f}  {j['recall']:>10.3f}  {rec_delta:+>+10.3f}")
        print(f"  {'TP':>20s}  {b['totals']['tp']:>10d}  {j['totals']['tp']:>10d}")
        print(f"  {'FP':>20s}  {b['totals']['fp']:>10d}  {j['totals']['fp']:>10d}")
        print(f"  {'FN':>20s}  {b['totals']['fn']:>10d}  {j['totals']['fn']:>10d}")
        print(f"  {'TN':>20s}  {b['totals']['tn']:>10d}  {j['totals']['tn']:>10d}")

        target_precision = b["precision"]
        if j["precision"] >= target_precision:
            print(f"\n  ✓ Judge precision ({j['precision']:.3f}) meets baseline ({target_precision:.3f})")
        else:
            print(f"\n  ✗ Judge precision ({j['precision']:.3f}) below baseline ({target_precision:.3f})")

    # --- Write results ---
    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        payload = build_result_payload(
            n_cases=len(cases),
            confusion=summary.get("confusion"),
            summary={k: v for k, v in summary.items() if k != "confusion"},
            verdict_results=results,
            judge_version=args.judge_version,
            baseline_summary=baseline_summary,
        )
        args.out.write_text(json.dumps(payload, indent=2))
        print(f"\nWrote results to {args.out}")


if __name__ == "__main__":
    main()
