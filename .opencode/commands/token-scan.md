---
name: token-scan
description: Scan for hardcoded secrets — API keys, tokens, credentials in source, git history, JS bundles
---

# /token-scan

Find leaked credentials and hardcoded tokens before an attacker does.

## What This Does

Chooses the right scanner for the input:

1. **Git history** — `scripts/tools/secrets-hunter.sh --git <repo-path-or-url>` (wraps trufflehog / noseyparker / gitleaks — whichever is installed)
2. **Filesystem / source tree** — `scripts/tools/secrets-hunter.sh --filesystem <dir>`
3. **JS bundles from recon** — `scripts/tools/secrets-hunter.sh --js-bundle recon/<target>/js/`
4. **URLs from cariddi** — `scripts/tools/auto-secrets.sh <domain>` verifies exposed `.env`, `.git`, config paths and classifies responses

For methodology on extracting secrets from JS bundles, stack traces, and caches, consult the `hunt-source-leak` skill.

## Usage

```
/token-scan <path|url|recon-dir>
```

## Output

- `[SECRET]` hits with file:line and secret type
- Verified-live vs stale where the scanner supports verification
- Confirmed exposed paths (status + classification) from `auto-secrets.sh`

## Rules

- A hit is a candidate, not a finding — prove which service the key works against and whether that service is in scope
- Redact secret values in notes and reports; record type + location only
- Not the same tool as `token-scanner.py` (that one audits blockchain token contracts for rug-pull patterns)
