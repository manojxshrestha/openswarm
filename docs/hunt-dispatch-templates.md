---
title: Hunt Dispatch Templates — preamble vs v2
nav_order: 100
description: How the two hunt dispatch templates work together — prompts/hunt-dispatch-preamble.md (script path) and prompts/hunt-dispatch-v2.md (manual dispatch path) — shared byte-identical activation core + PRE-RESOLVED block; the preamble additionally carries TECHNIQUE CHECKLIST, URL RANKING, and EXTENDED PAYLOAD LIBRARY.
---

# Hunt Dispatch Templates — preamble vs v2

Two files wrap every hunt subagent's `task()` prompt. They share the same
activation core (see `hunt-agent-activation.md`) but serve different
dispatch paths:

| File | Path | Role |
|---|---|---|
| `prompts/hunt-dispatch-preamble.md` | Script/batch dispatch (`scripts/dispatch-hunt.sh`) | canonical dispatch template: activation core + PRE-RESOLVED RESOURCES + TECHNIQUE CHECKLIST + URL RANKING + EXTENDED PAYLOAD LIBRARY |
| `prompts/hunt-dispatch-v2.md` | Manual `task()` dispatch (main agent) | activation core + **PRE-RESOLVED RESOURCES** block + target-context section (no checklist/ranking/payload-library sections — the manual dispatcher supplies those) |

The two files share a **byte-identical activation core** (everything before
`## PRE-RESOLVED RESOURCES`, L1-L94) and a byte-identical PRE-RESOLVED block +
trailing `Context for THIS dispatch` header. They exist as separate paths
because the script flow and the manual `task()` flow read different filenames.
**Sync rule:** any edit to the shared core must be applied to both files
(check: `diff prompts/hunt-dispatch-preamble.md prompts/hunt-dispatch-v2.md` —
diffs confined to the three preamble-only sections below are expected).

## Shared activation core (both files)

The shared activation core (everything in each file before the `---` that
introduces the `## PRE-RESOLVED RESOURCES` section) is byte-identical in both
files. It enforces:

1. **Activate your brain** — the agent file (`.opencode/agents/hunt-<id>.md`)
   is already the full system prompt; the dispatch message only adds context.
2. **ATTENTION CHECK** — before any testing, the agent must cite the sections
   of its own methodology it is about to apply. If it can't cite them, it must
   re-read its context.
3. **INTEGRITY CHECK** — the agent must confirm its context ends with
   `<!-- END-OF-SKILL ... -->`. If the marker is absent it is running on a
   partial brain: STOP and report an initialization error, never test.
4. **Bounded rescue** — recover only missing sections via read/grep with
   offset/limit, never a full file re-read (a re-read duplicates the inline
   system prompt and can itself be truncated).
5. **RULES** — never-submit list, Gate 0 bar, baseline-first, WAF bypass
   ladder, explicit limitation reporting.
6. **HackerOne by cited ID** — when a cited `#ID` is relevant to the surface,
   run `scripts/tools/fetch-h1-report.py <id>` (direct fetch from HackerOne);
   undisclosed → exit 1 → fall back to the distilled teaching in the agent
   file; never fabricate report content.

## Preamble-only sections (NOT in v2)

The script-path preamble carries three extra sections the manual `v2` template
does not contain (as of this writing; diffs limited to these are expected):

1. **`## TECHNIQUE CHECKLIST`** (L125) — teaches consumption of the
   `technique_checklist=` parameter from the Phase 5b catalog match.
2. **`## URL RANKING`** (L162) — test high-value targets first: reads
   `params/ranked-<class>.probed.txt` (fallback `gf-<class>.txt`), P1 ≥70 /
   P2 45-69 / P3 bands, budget rule (P1 first, never P3, do NOT re-probe —
   the ≤35-request budget is for payload testing only).
3. **`## EXTENDED PAYLOAD LIBRARY`** (L202) — fallback when inline payloads
   aren't enough.

**Manual dispatchers** using `hunt-dispatch-v2.md` must supply the equivalents
themselves: pass `technique_checklist=`, instruct the agent to start from
`ranked-<class>.probed.txt`, and keep the ≤35-request budget rule.

## Technique Checklist (Phase 5b Catalog Match Injection)

The preamble's `## TECHNIQUE CHECKLIST` section (v2 has none — see
"Preamble-only sections" above) teaches the agent how to consume the `technique_checklist=` parameter:

- **Work title-by-title:** Go through each technique in the checklist before completing your full skeleton
- **Hypothesis, not mandate:** The checklist tells you what to try, not what to confirm
- **Brain stays whole:** Your full methodology still applies — the checklist focuses your initial testing
- **Fallback:** If checklist is absent or empty, fall back to your full skeleton
- **Budget:** ≤35 requests per hunt agent (checklist techniques are prioritized)

The dispatcher reads `technique-matches.md` from `$RECON_BASE/<domain>/surface/` (Phase 5b catalog match output) and builds the `technique_checklist=` parameter with matched technique titles + live line ranges for each hunt agent.

## What the PRE-RESOLVED block adds over the shared core

The `## PRE-RESOLVED RESOURCES` block (present in BOTH templates) is the belt-and-
suspenders fix for the dispatch failure mode observed before it existed:
subagents were dispatched with the preamble but did not fetch the MCP
resources their agent files reference (`wstg://agent/<id>`,
`sink://agent/<id>`, `payloads://agent/<id>`, `_hunt_workflow.md`).

The dispatcher resolves and **inline**s those resources into the
prompt before dispatch:

```
## PRE-RESOLVED RESOURCES (inlined by dispatcher — verify, then use)

### WSTG test IDs (wstg://agent/<id>)
<WSTG_TESTS_JSON>

### Sink contexts (sink://agent/<id>)
<SINK_JSON>

### Payload categories (payloads://agent/<id>)
<PAYLOAD_JSON>
```

The subagent is told to verify each block is present; if any is missing it
fetches it itself via `read_mcp_resource(server="wstg", uri="...")` or
`get_wstg_test()`. The block also inlines the browser decision tree
(`_hunt_workflow.md` Step 4) for DOM/client-side classes.

The final section (`Context for THIS dispatch`) is the target-specific block:
engagement id, scope boundary, test accounts, rate-limit discipline, the
prioritized surface list, and recon candidate files.

## Dispatcher responsibilities

Whoever dispatches a hunt subagent with either template must pre-load the resources the
agent's mapping in `server/server.py` defines:

| Resource | Dispatcher action |
|---|---|
| `wstg://agent/<id>` | read the mapped test IDs, then `get_wstg_test()` each |
| `sink://agent/<id>` | read the mapped sink contexts, then `get_witness_payloads()` each |
| `payloads://agent/<id>` | read the mapped category slug (e.g. `xss-injection`) |
| `_hunt_workflow.md` | read for the browser decision tree |

Resolved content is inlined into the dispatch prompt so the subagent gets it
even if it skips fetching.

## Reference implementation

- `scripts/dispatch-hunt.sh:176` — reads `hunt-dispatch-preamble.md` and
  requires its full text in every batch-dispatch prompt.
- Manual dispatch — main agent reads `hunt-dispatch-v2.md`, fills the three
  pre-resolved placeholders, appends target context, calls
  `task(subagent_type="hunt-<id>", prompt="<v2 content>")`.

## Files

| File | Role |
|---|---|
| `prompts/hunt-dispatch-preamble.md` | canonical dispatch template, used by the dispatch script (shared core in sync with v2; carries the three preamble-only sections) |
| `prompts/hunt-dispatch-v2.md` | manual-dispatch template = shared activation core + pre-resolved resources + target context |
| `server/server.py` | `AGENT_TO_WSTG`, `AGENT_TO_SINK`, `AGENT_TO_PAYLOAD_SLUG` mappings backing the `wstg://`/`sink://`/`payloads://` resources |
| `docs/hunt-agent-activation.md` | the underlying activation + integrity-check rationale |

## Evidence-First Dispatch Mode (Default)

`dispatch-hunt.sh` runs in evidence-first mode by default. It reads `params/gf-*.txt`
hit counts, classifies each pattern (STRONG / WEAK / INSUFFICIENT / ZERO-DISCRIMINATION),
and auto-selects the ROI top-3 hunt agents for dispatch. Remaining agents are BENCHed
or SKIPped with recorded reasons.

### Output files
| File | Content |
|------|---------|
| `hunt/dispatch_list.json` | Per-agent evidence verdict + reason |
| `hunt/hunt_plan.md` | Human-readable DISPATCH/BENCH/SKIP table |
| `hunt/coverage-matrix.csv` | Initial statuses: dispatch/bench/skip |

### Flags
| Flag | Effect |
|------|--------|
| *(default)* | Evidence-first: top-3 selected from gf patterns |
| `--full` | Legacy: dispatch ALL registered agents |

### Fail-closed behavior
When no gf evidence exists, the script exits with a clear message instead of
producing empty results. Run `param-extract.sh <target>` first to generate evidence.
