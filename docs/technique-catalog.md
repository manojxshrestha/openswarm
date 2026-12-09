# Technique Catalog — `Techniques.md`

> Detailed reference for the Phase 5b technique catalog. For the short version and install/usage
> overview see the [README](../README.md). Catalog source of truth: [`Techniques.md`](../Techniques.md).

`Techniques.md` is not a knowledge base and not a checklist. It is a **title-driven routing
catalog**: one `##` section per vulnerability class, and every row is a specific, *named*
technique with an observable trigger.

| Column | Meaning |
|---|---|
| **Technique** | the named technique — `N-slash padding ///`, not "open redirect" |
| **Applies-when** | the observation that makes the technique worth trying |
| **Hunt file → section** | where the mechanics live, e.g. `hunt-ssrf.md → Blocklist bypasses` |
| **IDs** | HackerOne reports where that exact technique paid |

74 class sections; 2,672 technique rows; 1,557 of them carry at least one HackerOne report ID
(1,484 distinct reports), 511 carry CVE references, and 777 carry no anchor at all.

**Generic class testing gets no row.** "I tested for redirects" satisfies nothing here — the
named techniques inside the class do. That distinction is the point: an agent told "go test
SSRF" produces generic probes, while an agent given the 84 named SSRF techniques produces a
coverage claim you can audit row by row.

## Pipeline position — Phase 5b

Between surface analysis (Phase 5) and hunting (Phase 6):

    surface endpoint map + gf hits
          │
          ├─ catalog-match.sh candidates   → every catalog row for the agents in play,
          │                                  each with its live line range in the hunt file
          │
          ├─ orchestrator judges Applies-when against the Phase 5 evidence
          │     └─ surface/technique-matches.md    ← only rows the evidence supports
          │
          ├─ catalog-match.sh checklist    → matched rows + ALL remaining class rows
          │     └─ hunt/technique_checklist.json
          │
          ├─ catalog-match.sh ledger       → same rows, now with per-row state
          │     └─ hunt/technique_ledger.csv
          │
          └─ catalog-reports.sh pull/brief → the HackerOne reports behind each row
                └─ hunt/reports/<id>.md + INDEX.md

The judged artifact says which rows carry evidence. The generated checklist keeps every
remaining class row, so nothing is silently dropped. The ledger records what has actually
been *finished* — the difference between a plan and progress.

## Commands

`scripts/catalog-match.sh`

| Command | Does |
|---|---|
| `candidates <domain>` | every catalog row for the agents in play, with live line ranges → `surface/catalog-candidates.md` |
| `checklist <domain>` | matched rows + all remaining class rows → `hunt/technique_checklist.json` |
| `ledger <domain>` | seed/merge `hunt/technique_ledger.csv` (one row per technique, resumable; existing verdicts preserved) |
| `next <domain> [n] [agent]` | the work queue: matched rows first, then rows carrying the most HackerOne IDs |
| `ids <domain> [agent] [n]` | the report IDs behind each open row |
| `set <domain> --agent A --technique T --verdict V --evidence "..."` | close a row |
| `progress <domain>` | per-agent resolved counts + thin-range warnings |
| `gate <domain> [threshold]` | fail while matched rows are open |

`scripts/catalog-reports.sh`

| Command | Does |
|---|---|
| `pull <domain> --agent A --limit N` | cache report bodies → `hunt/reports/<id>.md` + `INDEX.md` |
| `brief <domain> --agent A --limit N` | technique + why-matched + live range + report summary + PoC excerpt |
| `status <domain>` | cached report count |

## Ledger verdicts

| Verdict | Meaning | Evidence required |
|---|---|---|
| `untested` | not looked at | no |
| `matched-untested` | Phase 5 evidence points here; must be worked first | no |
| `tried` | payloads sent, no vulnerability | **yes** |
| `blocked` | a control stopped every attempt | **yes**, naming the control |
| `n/a` | structurally impossible | **yes**, naming the absent surface |
| `confirmed` | reproduced | **yes**, PoC reference |
| `chain` | only exploitable combined with another finding | **yes** |

The `n/a` bar is deliberately hostile: "ran out of budget" and "did not get to it" are
rejected as incomplete work and the row stays in the queue. A false `n/a` is how a class gets
closed without being tested — the same failure as generic class testing, just quieter.

## Read the report before testing the technique

A row's IDs are the empirical anchor: they show what the trigger looked like on a real
program and what the request sequence was. `brief` renders that into the dispatch prompt:

    ## Alternate host/region subdomain skips enforcement
    - methodology: Bypass Techniques (L323-L340) in hunt-api-misconfig.md
    - H1 anchors: 284963
      ### H1 #284963 — ... query the semrush API without specifying an API key
      Apply: replicate this on <target> ...

The instruction is narrow on purpose: same parameters, same request order, same trust
assumption — adapt only host, path and IDs. If the trust assumption is absent on the target
the row is `n/a` with that reason; if a control blocks it, `blocked` with the control named.

## Live line ranges

Every row resolves its `Hunt file → section` to a line range at generation time, so the
pointer cannot drift when the agent file is edited. Two defects were found and fixed while
building this:

- **Path sections resolve to the child.** `Disclosed Report Citations / BOLA` must resolve to
  the `### BOLA` heading, not the parent. Bidirectional prefix matching let the parent swallow
  three distinct techniques onto one 2-line range.
- **Heading detection is fence-aware.** A shell comment inside a code block (`# AWS IMDSv1 …`)
  matches a naive `^#{1,4}` and truncated ranges at the first comment line. After both fixes,
  `/_next/image` SSRF resolves to `L233-L242` and blocklist bypasses to `L758-L836`.

Rows that still resolve to ≤2 lines are catalog defects, not coverage — `progress` warns about
them instead of sending an agent to a heading with no technique under it.

## Gates

| Gate | Fails when |
|---|---|
| `dispatch-hunt.sh` (evidence mode) | `surface/technique-matches.md` is missing → exit 2 |
| `phase-gate.sh 6` | the artifact is missing, any matched ledger row is open, or technique coverage is below `TECHNIQUE_GATE_THRESHOLD` (default 80%) |
| `catalog-match.sh gate [threshold]` | ledger empty, matched rows unresolved, or coverage below the threshold |

Agent-level "complete" no longer stands in for technique coverage. An agent can be marked
complete after testing one sink; the ledger still shows the rows behind it as `untested`, and
the gate scores every seeded row — it no longer filters by coverage-matrix status, so marking
an agent `complete` or `skipped` cannot remove its unworked rows from the denominator.

Note on thresholds: `gate 0` used to be the phase-6 call, which passed a `0/0` scope (all
rows filtered out) and a ledger with a single agent. The phase gate now defaults to 80% and
can be lowered only explicitly (`TECHNIQUE_GATE_THRESHOLD=40`), with the reason recorded.
An empty or single-agent ledger fails at any threshold.

Judged rows are canonicalized against the catalog (exact-normalized, then fuzzy ≥0.80) so a
hand-written title with backticks or a typo cannot seed a duplicate row; a judged row with no
catalog counterpart is reported and excluded, and the real catalog row stays in `unmatched`.

## Honest limits

- **Not every row has an anchor.** 1,557 of 2,672 carry a HackerOne ID; a matched row without one
  says `H1 anchors: none` rather than inventing a citation.
- **Disclosed reports only.** An undisclosed ID returns nothing; the script logs `FAILED` and
  continues.
- **Matching is by title, then by a normalized two-word key**, because judged titles are
  paraphrases of catalog titles. Where the key is ambiguous the ID may be wrong — spot-check
  the report before trusting the attribution.

---

## See also

- [`docs/phases/hunt.md`](phases/hunt.md#technique-catalog--dispatch-new) — hunt-phase dispatch flow
- [`docs/adding-new-agents.md`](adding-new-agents.md#3-add-technique-catalog-entry-in-techniquesmd) — adding a catalog row
- [`docs/hunt-dispatch-templates.md`](hunt-dispatch-templates.md) — dispatch prompt shapes
