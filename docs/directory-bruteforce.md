---
title: Directory Bruteforce (content-discovery)
nav_order: 6
description: AI-driven directory bruteforcing — intent-based ffuf with decision-making, not auto-scanning.
---

# Directory Bruteforce — `content-discovery`

## Overview

content-discovery is an **AI-driven directory bruteforcing system**, NOT an auto-scanner. The AI decides which hosts to scan, which intent to use, what profile, and when to stop. Pipeline scripts never invoke it automatically.

**Key principles:**
- AI decides host-by-host, one at a time
- No parallel bruteforcing
- No recursion, no mega-wordlists
- Tech-matched intents instead of blanket scanning
- Structured evidence output for downstream agents

---

## Pipeline Position

| Phase | Role | Trigger |
|-------|------|---------|
| **Phase 4 — Recon** | **Primary** | After live host discovery + tech fingerprint. For each host with unknown surface, AI decides whether to run content-discovery. |
| **Phase 5 — Surface** | **Secondary** | High-priority host with thin endpoint map. Rerun with deeper profile + extension targeting. |
| **Phase 6 — Hunt** | **On-demand** | A specific hunter needs path discovery. `task(subagent_type="content-discovery")`. |

---

## How It Works

```
Phase 4:
  1. Subdomain enum → live host discovery → tech fingerprint (httpx)
  2. AI iterates hosts:
     a. Check: web server? already scanned? surface known? rate-limited?
     b. Match tech → intent (IIS→iis, WordPress→wordpress, etc.)
     c. Assess criticality → profile (light/standard/deep)
     d. Write scan_plan.json
     e. Dry-run to confirm budget
     f. Execute: bash dir-bruteforce.sh --plan <file>
     g. Read critical-exposure.txt + interesting-surface.txt
     h. Add paths to endpoint map
     i. Critical finds? → log finding, consider deep scan

Phase 5:
  3. If endpoint map thin on high-priority host → rerun deeper

Phase 6:
  4. task(subagent_type="content-discovery") → targeted path discovery
```

Results feed into the endpoint map for Phase 6 hunters and into findings for critical exposures (`.git`, `.env`, `backup.zip`, etc.).

---

## Components

| Component | Path | Purpose |
|-----------|------|---------|
| **Script** | `scripts/tools/dir-bruteforce.sh` | ffuf wrapper — scan plan execution, evidence, reports |
| **Agent** | `.opencode/agents/content-discovery.md` | Subagent — methodology inlined; produces scan plans, instructs main agent |
| **Wordlists** | `wordlists/dirbrute/` (23 files) | Curated wordlists per tech stack |
| **Registry** | `agents/registry.yaml` | Registered for Phase 6 dispatch |

---

## Intents

| Intent | Tech | Wordlists |
|--------|------|-----------|
| `default` | Unknown/generic | common, admin-panels, sensitive, backup |
| `api` | REST/GraphQL | default + api-endpoints, graphql, swagger |
| `wordpress` | WordPress | default + wp-fuzz |
| `java` | Java/Tomcat/Spring | default + Apache-Tomcat |
| `oauth` | OAuth/SSO | default + oauth |
| `iis` | IIS/ASP.NET | default + cgi-bin |
| `full` | High-value/multi-tech | ALL wordlists |
| `custom` | Explicit --wordlist flags | Whatever you specify |

## Profiles

| Profile | Budget | When |
|---------|--------|------|
| `light` | 5,000 reqs | Quick check, low-value host |
| `standard` | 50,000 reqs | Normal host with attack surface |
| `deep` | 150,000 reqs + ext scan | Critical host, before exploitation |

---

## Output

All output under `${RECON_BASE}/<domain>/directories/`:

| File | What it contains |
|------|-----------------|
| `critical-exposure.txt` | `.git/`, `.env`, `heapdump`, `backup.zip`, config leaks |
| `interesting-surface.txt` | `/admin`, `/graphql`, `/api/`, `/actuator`, etc. |
| `results-summary.md` | Human-readable overview |
| `evidence/<domain>/results.json` | All hits as JSON |
| `evidence/<domain>/scan-meta.json` | Run metadata (requests, `stopped_reason`, `waf_suspected`) |
| `evidence/<domain>/robots.txt` | robots.txt + sitemap |
| `evidence/<domain>/ffuf-<wordlist>.json` | Raw ffuf output per wordlist |
| `evidence/<domain>/<status>/entries.json` | JSONL hits grouped by HTTP status |

**`--target <domain>`** additionally aggregates reports into `RECON_BASE/<domain>/directories/` with `# source: <host>` separators so multiple scanned hosts merge into one surface file.

---

## Reference

```bash
# Scan plan mode (preferred)
bash $HOME/openswarm/scripts/tools/dir-bruteforce.sh --plan /tmp/scan_plan.json

# Single host mode
bash $HOME/openswarm/scripts/tools/dir-bruteforce.sh --url http://target.com --intent api --profile standard

# Always dry-run first
bash $HOME/openswarm/scripts/tools/dir-bruteforce.sh --plan /tmp/scan_plan.json --dry-run

# Regenerate reports from existing evidence (no rescan — recovers interrupted scans)
bash $HOME/openswarm/scripts/tools/dir-bruteforce.sh --url http://target.com --report-only

# Re-scan a host, wiping prior evidence first
bash $HOME/openswarm/scripts/tools/dir-bruteforce.sh --url http://target.com --force
```

## Pre-flight & WAF Handling

Every scan runs a **pre-flight check** before spending budget:

1. **DNS resolution** — hosts that don't resolve (NXDOMAIN, dead scope entries) are skipped immediately with a warning.
2. **Reachability probe** — a HEAD request confirms the host responds before any ffuf run.
3. **WAF fingerprint** — the root response body is probed for challenge/block engines (DataDome `captcha-delivery.com`, Cloudflare `cf-chl`/challenge-platform, Akamai `_abck`, AWS WAF).

If a WAF is detected **and** 2+ consecutive wordlists return zero hits (with no rate-limiting), the scan aborts early and records `stopped_reason: waf_blocked` in `scan-meta.json` — it won't grind a 50K budget into a challenge wall. Check `scan-meta.json` → `waf_suspected` for the verdict.

## Evidence Recovery

If a scan is interrupted before finishing, per-status `entries.json` files may be missing. Run with `--report-only` to regenerate reports — it falls back to parsing the raw `ffuf-*.json` result arrays, so nothing is lost.

## Anti-Patterns

- **No raft-large wordlists** — 100K+ lines exhaust budgets immediately
- **No recursive depth scanning** — combinatorial explosion
- **No blanket extension fuzzing** — use `--ext-profile` (deep only)
- **No scan every subdomain** — pick hosts with attack surface
- **No parallel scanning** — one host at a time
- **No auto-invocation** — AI decides explicitly


## False Positive Elimination

Two false-positive mechanisms produce bogus "critical exposure" entries on SPA and WAF-protected hosts:

| Mechanism | What happens | How FP-kill handles it |
|-----------|-------------|----------------------|
| **SPA soft-shell** | App serves identical HTML for ANY path (incl `.git/*`) | Random-path control probe per host; hits matching control status+length within ±2% are dropped |
| **WAF block page** | Uniform 403 page repeated across flagged paths | Identical-signature clustering: ≥5 paths sharing exact status+words+lines+length are treated as shell/blockpage |

Additional hardening:
- Quantized length buckets (`length // 100000` for responses >50KB) prevent nonce-variance from breaking clustering
- `--fresh-aggregate` flag truncates target aggregate files once per batch (prevents stale accumulation)
- Evidence-first mode fails closed when no target data exists (no silent empty dispatches)

