# Eval Harness

The eval harness measures the judge/reflection loop's accuracy by running it
against a labeled set of past findings. It answers one question, repeatably,
every time a prompt, a gate, or a model changes: **did this change make
judgment better or worse?**

## Data source

Labeled cases are exported from the findings SQLite database via
`scripts/tools/export_eval_cases.py`. Two label sources are supported:

| Label | Source | Meaning |
|---|---|---|
| `true_positive` | `program_outcome = 'accepted'` | Program accepted the finding |
| `true_negative` | `triage_verdict IN ('KILL-Q1', 'KILL-Q4')` | Finding was killed for clear invalidity (not real / privileged-only) |

Findings killed on Q2 (out-of-scope), Q3 (wrong asset), Q5 (known/duplicate),
or Q7 (never-submit class) are **skipped** — those are scope/policy kills, not
invalidity signals, and would pollute the confusion matrix.

## Case format

Each case is a JSON file at `eval_cases/<program>/<finding_ref>.json`:

```json
{
  "finding_id": "FINDING-042",
  "program": "target-app",
  "vuln_class": "hunt-xss",
  "raw_evidence": {
    "url": "https://target.com/page?q=payload",
    "request": "GET /page?...",
    "response": "HTTP/1.1 200 OK...",
    "payload": "q"
  },
  "gate0_answers": {},
  "label": "true_positive",
  "label_source": "program_accepted",
  "notes": "H1 report #1424094, paid $2,400"
}
```

Start with 30-50 cases across the highest-volume classes (xss, sqli, idor,
ssrf) rather than covering all classes. This is a regression floor, not a
comprehensive benchmark.

## How the harness works

1. For each case, the harness feeds `raw_evidence` (never the label) to the
   judge under test.
2. The judge returns a verdict: `PASS | KILL | DOWNGRADE | CHAIN_REQUIRED`.
3. The verdict is compared against the case's `label`.
4. Results are aggregated into:

   - **Precision** — of cases the judge passed, what fraction was actually
     `true_positive`? (False PASS burns validity ratio and human trust.)
   - **Recall** — of actual `true_positive` cases, what fraction did the
     judge pass? (Catches an over-conservative judge.)
   - **Confusion matrix** — full breakdown by label vs verdict. A judge that
     is 90% accurate but systematically kills one vuln class hides behind the
     headline number.
   - **Per-class breakdown** — precision and recall per vuln class, with a
     flag if recall drops below 50%.

5. Results are stored with a timestamp and judge-prompt version string,
   enabling tracking over time ("hill climbing").

## Usage

```bash
# Export labeled cases from the findings database
python3 scripts/tools/export_eval_cases.py --out eval_cases/

# Run the harness against a judge
python3 scripts/eval_harness.py --cases eval_cases/ --out results/run_001.json --judge-version v1
```

The stub judge in `eval_harness.py` always returns `PASS` — replace
`stub_judge_fn` with a call to the actual judge (model call, gate logic, etc.)
once implemented.

## Success criteria

A judge is ready for live engagements when:

- **Precision ≥ current self-assessment precision** — it must beat the agent
  grading its own Gate 0 answers. If it doesn't beat that baseline, it isn't
  adding value.
- **No single vuln class with recall below ~50%** — catches a judge that is
  blind to an entire category.
- **Re-run on every judge-prompt change** before going live, not just when
  remembered.

## Explicit non-goals

- The harness does **not** evaluate hunting agents (finding things). It
  evaluates only the judgment layer (deciding if a found thing is real).
  Conflating the two makes failures hard to attribute.
- No UI. CLI output + a results JSON per run is sufficient.
- Not covering all classes from day one. Expand coverage after the judge loop
  is live and there is reason to trust the pattern generalizes.
