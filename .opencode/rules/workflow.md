# Workflow Rules

These rules are always active.

---

## 1. COMMAND HANDOFF — the human runs, the assistant analyzes

In consult/interactive engagements the assistant **never executes phase or module
scripts itself**. Compose the exact command, show it in a fenced code block, state
what it does and how long it takes, then **wait** for the user to run it and paste
the output.

- **Hand off to the user** — everything under `scripts/` that scans, queries,
  brute-forces, fuzzes, or sends traffic to a target: `phase-*.sh`, `pipeline.sh`,
  `subdomain-enum.sh`, `github-dork.sh`, `s3-buckets.sh`, content-discovery/scanners,
  Burp-driven testing against remote targets, etc.
- **Exempt** (assistant may run directly) — quick, read-only, local inspection:
  `ls`, `grep`, `wc`, reading saved artifacts, `git status/diff`, `jq` on local files.
- **Always user-run** — anything that (a) sends traffic to a remote target,
  (b) consumes API rate limits, (c) mutates state, or (d) takes longer than ~10s.
- If the user explicitly says "run it", the assistant may run **that specific
  command**; the handoff default resumes afterwards.
- Never re-run a user-executed command "to be sure" — ask for the output or read
  the saved artifact instead.
- When handing over, include: the exact command, expected duration, where output
  lands, and what a failure looks like.

## 2. ABORTS AND FAILURES

- A user abort = **stop that task immediately**. Do not relaunch it in another
  form without asking first.
- A phase script exit code != 0 = stop and investigate before any AI dispatch —
  never skip ahead.
- After a failure: diagnose from what's available, then propose a fix or a
  corrected command. No silent retries.

## 3. PHASE 4 ENTRYPOINT (permanent exception)

- Phase 4 (RECON) has no phase script: run the steps in
  `prompts/phase4-ai-playbook.md` individually (heavy blocks → user runs;
  verify from the result files on disk).
- `scripts/tools/phase-recon.sh` is an intentionally disabled stub (prints a
  tombstone, exits 1). Never recreate or re-enable it; its disabled state is
  not drift. Original kept as `phase-recon.sh.disabled`.
