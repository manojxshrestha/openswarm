# Eval Harness

The eval harness measures the judge/reflection loop's accuracy by running it
against a labeled set of past findings. It answers one question, repeatably,
every time a prompt, a gate, or a model changes: **did this change make
judgment better or worse?**

## Data source

Labeled cases are exported from the findings SQLite database via
`scripts/tools/export_eval_cases.py`. Two columns on the `vulns` table drive
the labeling:

| Column | Type | Values | Set by |
|---|---|---|---|
| `program_outcome` | TEXT (nullable) | `'accepted'`, `'rejected'`, `'pending'`, `'n/a'` | Manually via `update_finding()` or at creation via `findings_add_vuln()` |
| `triage_verdict` | TEXT (nullable) | `'PASS'`, `'KILL-Q1'`, `'KILL-Q4'`, `'DOWNGRADE'`, `'CHAIN_REQUIRED'` | Manually via `update_finding()` |

Both columns are nullable and empty by default. The `triage-validation` subagent
does **not** yet persist its verdict to the database automatically — verdicts
must be set manually via the MCP tool or a script until the subagent prompt is
updated to call `update_finding()` on kill.

The export script maps:

| Condition | Exported label | Meaning |
|---|---|---|
| `program_outcome = 'accepted'` | `true_positive` | Program confirmed the finding |
| `triage_verdict IN ('KILL-Q1', 'KILL-Q4')` | `true_negative` | Finding killed for clear invalidity |
| `program_outcome = 'rejected'` with non-Q1/Q4 verdict | **skipped** | Scope/policy kill, not invalidity |
| No label column set | **skipped** | No ground truth available |

The first batch of ~30-50 cases should be labeled manually via
`update_finding(engagement_id, finding_id, program_outcome='accepted')` for
known-accepted findings from closed engagements.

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

# Run the harness against a judge with baseline comparison
python3 scripts/eval_harness.py --baseline --cases eval_cases/ \
    --out results/run_001.json --judge-version v1
```

The `--baseline` flag runs an always-PASS judge alongside the real judge and
prints a comparison block. The baseline precision equals the eval set's
true_positive prevalence — it answers "what if we submitted everything?" A
real judge must beat this precision to be worth integrating.

The stub judge in `eval_harness.py` always returns `PASS` — replace
`real_judge_stub` with a call to the actual judge (model call, gate logic,
etc.) once implemented.

## Success criteria

A judge is ready for live engagements when:

- **Precision ≥ baseline precision** — measured by running with `--baseline`.
  The "always-PASS" baseline answers "what if we submitted every finding?" The
  judge must match or exceed that precision to be worth integrating.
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
