# cleanup-swarm.sh — cross-platform hunt-data reset

**Location:** `scripts/setup/cleanup-swarm.sh` (+ helper `cleanup-scan.py`)
**Purpose:** wipe bug-bounty hunting residue from openswarm so you can switch platforms with zero data bleed. You **name** the platforms to delete — everything unnamed survives.

---

## Quick start

```bash
bash scripts/setup/cleanup-swarm.sh
```

### Walkthrough

```
  Show me hunted files & tables first? (s): s     ← Step 0: see everything

━━ STEP 1 — Hunted data ━━━━━━━━━━━━━━
  <every target with its DB tables + file paths + sizes>

━━ STEP 2 — Which hunted platform(s)? ━━
  Detected hunted platforms (14):
    1) c3-queue-probe
    2) canva-bc-2026-08   [most recent — protected unless you name it]
    3) canva.com
    …
  Type platform NAME(s) or LIST NUMBER(s), comma-separated. Partial names OK.
  Press Enter alone to cancel — what you don't name SURVIVES.
  > pinterest, justeat

  ✗ pinterest-bc-2026   (41 db rows | 19 files/dirs)
  ✗ justeattakeaway     (15 db rows | 14 files/dirs)
  🛡️ kept: 12 other target(s)

  Also wipe SHARED layers? (browser jar + /tmp/opencode + strays) [y/N]:

━━ STEP 3 — Final check ━━━━━━━━━━━━━━
  Type DELETE to confirm (anything else cancels): DELETE
```

## Selection rules

| Input | Matches |
|---|---|
| `pinterest` | every target containing "pinterest" (case-insensitive substring) |
| `13` | list number from the menu |
| `13, pinterest` | mixed, deduplicated |
| *(empty)* | safe cancel |

**Most-recent guard:** if your input catches your newest hunt (auto-detected via DB timestamps), you must retype its FULL name to include it — typos keep it protected.

## What gets deleted per target

- `engagements/recon/<domain>/` — phase scaffolds (scope/intel/recon/auth/crawl/secrets/screenshots/evidence)
- `engagements/<id>/runtime/` — checkpoints, resume prompts, evidence dumps
- `server/data/{configs,events,checkpoints,scope,task-trees,…}/<id>*` — 15 record types
- findings DB rows — surgical `DELETE … WHERE engagement_id=…` (shared SQLite file itself preserved)

**Shared layers** (optional, one y/N): automation Chromium jar (`~/.config/google-chrome-for-testing`), `/tmp/opencode`, stray `/tmp` tool files (`ffuf-*`, `katana*`, `httpx*`…).

## Safety rails

- `safe_rm()` refuses any path outside an allowlist of sanctioned prefixes
- Hard-deny patterns: `encryption.key`, `findings.db` (file), `scripts/`, `prompts/`, `knowledge/`, `docs/`, `wordlists/`, `templates/`, `agents/`, `tools/`, `.git`
- Post-run verification: purged ids report 0 DB rows; **kept targets are re-checked intact**
- Never touches your Firefox, personal Chrome, or Burp Suite

## Flags

| Flag | Behavior |
|---|---|
| *(none)* | interactive wizard |
| `--check` | scan-only residue report (touches nothing) |
| `--purge -e <id> [-e id2…]` | scripted removal, skips prompts |
| `--ask` | force prompts even without a TTY |

## Requirements

- bash 4+, python3 (sqlite3 stdlib), `numfmt` optional (coreutils)
- Helper resolution: `cleanup-scan.py` is picked up from the script's own directory first, then `~/.cleanup-scan.py`
