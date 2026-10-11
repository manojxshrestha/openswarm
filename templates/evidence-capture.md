# Evidence Capture & Packaging Rules

Pick the attachment medium that fits the bug class: screenshot/video for UI and client-side
bugs, request-response text or HAR for API bugs, terminal captures for CLI/self-hosted flows.
The rules below cover text captures and report↔attachment consistency — they apply whenever
you attach text files; other media follow the same "one source of truth" rule in section 2.

Distilled from real submissions — two recurring failure modes: (a) report↔attachment id
mismatches that triage cannot reconcile, and (b) AI tells in both prose and capture files.

## 1. Terminal-capture style (evidence .txt files)

Evidence files must read like a real terminal session, not a script dump.

- Format A (full session): prompt line `┌──(user@host)-[~/project]`, then `└─$ <command>`,
  then raw output; blank line between exchanges; a dangling trailing prompt at EOF is fine.
- Format B (simpler files): `$ <command>` + output, with short `# comment` lines between blocks
  (e.g. `# after the login request, before the profile update`).
- DO NOT use: `=== HEADER ===`, `--- section ---`, `STEP N REQUEST` / `STEP N RESPONSE`
  delimiters, `V1:`-style labels, `# Command:` echoes, `# Captured:` timestamps,
  `--- output ---` / `--- end ---`, `FINDING-00X` bookkeeping labels, emoji, or banner metadata
  headers (commit/date dumps). All of these read as tool-generated.
- curl flags must match the report's steps exactly (`-v` traces vs `-s -w` status lines are
  different shapes — pick one per file). No `&&` one-liners. No `../` paths.
- When reformatting a script-generated dump into a terminal capture, keep every output byte
  (json bodies, ids, status lines) and the ids EXACTLY as captured — only change the framing
  (banners → prompts/commands).

## 2. Ids, tokens, and the one-source-of-truth rule

- Per-run identifiers (session ids, request ids, nonces, X-Request-ID) change every run; they never repeat.
- The ATTACHED FILES are the source of truth. The report's Request IDs section and every step
  citation must quote them verbatim.
- Re-running after packaging mints ids that match nothing. Either don't re-run, or do all three:
  (1) re-capture the files, (2) re-sync every id in the report, (3) re-check or drop token claims.
- If you swap an id string inside a captured response, keep the same character length or any
  Content-Length shown in the trace becomes wrong.
- Tokens (SHA-256 PoC markers): if the derivation inputs were not archived, they cannot be
  recomputed — never claim tokens for responses you no longer hold. Keep a ledger mapping
  token → step → artifact when tokens are used at all.

## 3. Process/background prefaces

Rarely needed — SaaS targets skip this. If reproduction needs local services (cache, DB, app
server), the report must state, before step 1: start order (dependencies first), one command
per terminal, which port serves which steps, the exact crash symptom when a dependency is
missing, and that curl `HTTP 000` means nothing is listening.

## 4. Backup discipline

Never overwrite the only copy of a packaged evidence file. Copy originals to a backup directory
before any re-capture or reformat. Any report citing "recorded" ids must be recoverable from
those originals until the submission is accepted.

## 5. Prose hygiene (report body)

- No LLM filler: notably, furthermore, additionally, moreover, it's worth noting, delve,
  leverage, robust, comprehensive, in conclusion.
- Keep 1–3 first-person moments per report ("I reproduced…", "I confirmed…"); a fully
  third-person report reads as generated.
- Vary sentence length; avoid starting more than ~25% of sentences with "The".
- Do not add a "Summary of vulnerable line references" table when per-section line references
  already exist — it is redundant and reads as padding.
