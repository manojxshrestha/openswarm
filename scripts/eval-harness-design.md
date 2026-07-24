# Eval Harness — Design Sketch

## Why this comes first

The judge/reflection loop is only trustworthy if you can measure whether it's
actually cutting noise versus just adding a second confident-sounding opinion.
This harness exists to answer one question, repeatably, every time you change
a prompt, a gate, or a model: **did this change make judgment better or worse?**

Without it, "the judge loop helped" is a guess — exactly the failure mode you
flagged eval as fixing for skill/prompt iteration generally. Build this first,
even in minimal form, then build the judge loop against it.

## Data source — you likely already have this

Your `findings_db.py` (7-table SQLite) plus closed-engagement history already
contains labeled ground truth:

- Findings that were reported and accepted by the program → **true positive**
- Findings that hit `KILL` in `triage-validation` (7-Question Gate) → **true negative**
- Findings marked `DOWNGRADE` → a third class, treat separately (see below)
- Findings you *didn't* catch but a program later disclosed independently →
  **false negative** (harder to source — lower priority, skip for v1)

If `findings_export` / `findings_stats` already surface `confidence`,
`status`, and final disposition per finding, you may not need new
instrumentation to build the first labeled set — just an export query.

## Minimal schema (v1)

```
eval_cases/
  <program>/<finding_id>.json
```

```json
{
  "finding_id": "acme-2024-0142",
  "program": "acme",
  "vuln_class": "hunt-xss",
  "raw_evidence": {
    "url": "...",
    "request": "...",
    "response": "...",
    "payload": "..."
  },
  "gate0_answers": {
    "attacker_action": "...",
    "victim_loss": "...",
    "reproducible": true
  },
  "label": "true_positive",   // true_positive | true_negative | downgrade
  "label_source": "program_accepted",  // or "triage_kill", "manual_review"
  "notes": "H1 report #1424094, paid $2,400"
}
```

Start with 30-50 cases spread across your highest-volume classes (xss, sqli,
idor, ssrf) rather than trying to cover all 56 — this is a floor to catch
regressions, not a comprehensive benchmark.

## Harness mechanics

1. For each case, feed `raw_evidence` (never the label) to the judge under
   test.
2. Record the judge's verdict: `PASS | KILL | DOWNGRADE | CHAIN_REQUIRED`.
3. Compare against `label`.
4. Compute:
   - **Precision** — of cases the judge said PASS, how many were actually
     `true_positive`? (This is the number that matters most — false PASS
     is what burns validity ratio and human trust.)
   - **Recall** — of actual `true_positive` cases, how many did the judge
     PASS? (Catches an over-conservative judge that kills real findings.)
   - **Confusion matrix** — full breakdown, not just the two headline
     numbers. A judge that's 90% accurate but systematically KILLs one
     vuln class is a real bug the headline number hides.
5. Store run results with a timestamp + judge-prompt version, so you can
   track the metric over time as you iterate — this is the "hill climbing"
   capability, and it falls out of the harness for free once it exists.

## What "good enough to ship" looks like

Don't wait for perfection. A reasonable v1 bar:

- Judge precision ≥ current self-assessment precision (i.e., it should beat
  the agent grading its own Gate 0 answers — if it doesn't beat that
  baseline, it's not adding value yet)
- No single vuln class with recall below ~50% (catches a judge that's
  blind to a whole category)
- Re-run on every judge-prompt change before it goes live on real
  engagements, not just when you remember to

## Script skeleton

See `eval_harness.py` — a runnable skeleton that loads `eval_cases/`, calls a
pluggable `judge_fn`, and prints the confusion matrix + precision/recall.
Wire your actual judge call into `run_judge()` once it exists; the harness
itself has no dependency on what the judge is.

## Explicit non-goals for v1

- Not trying to eval the *hunting* agents themselves (finding things) — only
  the *judgment* layer (deciding if a found thing is real). Keep these
  separate; conflating them makes failures hard to attribute.
- Not building a UI. CLI output + a results JSON per run is enough to start.
- Not covering all 56 classes. Expand coverage after the judge loop is live
  and you have a reason to trust the pattern generalizes.
