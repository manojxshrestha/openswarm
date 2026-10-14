# Adding New Hunt Agents — Complete Guide

This document explains the exact process to add new hunting agents,
their inlined methodology, payloads, and server mappings to the openswarm
system.

> **Inlined-methodology model (current):** the full methodology is **inlined**
> directly into each agent's system prompt in `.opencode/agents/hunt-<name>.md`.
> No external skill files — the agent file IS the self-contained source.

---

## Overview: The Four Components

Every hunt agent needs entries in **four** places:

```
1. Agent file        → .opencode/agents/hunt-<name>.md    (agent definition + inlined methodology)
2. Server mappings   → server/server.py                   (WSTG, sinks, payloads, WAF)
3. GF pattern map    → docs/gf-pattern-agent-matrix.md    (which gf patterns to consume)
4. Technique catalog → techniques.md                      (Phase 5b catalog match routing)
```

(The old `agents/registry.yaml` dispatch registry is retained where it exists,
but the commissioned dispatch path uses the agent frontmatter `description`
+ `scripts/dispatch-hunt.sh`.)

---

## Step-by-Step: Adding a New Agent

### 1. Create the Agent File with Inlined Methodology

Create `.opencode/agents/hunt-<name>.md` with the full methodology inlined:

```markdown
---
description: <description>
mode: subagent
permission:
  read: allow
  bash: allow
  edit: deny
  grep: allow
  glob: allow
---

## Identity & Mission

You are a bug bounty hunter for hunt-<name>.

## Prompt Injection Protection
## Structured Reasoning
## Burp Availability Check

## Consuming gf Pattern Outputs

The `param-extract.sh` script (run during recon) generates per-pattern candidate files:
```
engagements/runtime/<engagement_id>/recon/<domain>/params/gf-<class>.txt
```

(The runtime path is a symlink created by `bridge-runtime-params.sh` → the
RECON_BASE truth directory; both paths resolve to the same files.)

**Ranked-first:** recon also ranks and probes these candidates
(`url-rank.sh` → `url-probe.sh` → `params-rank.sh`). Start from the merged
output, fall back to gf only when it's missing:

```bash
# Primary — probe-merged, P1/P2/P3 bands (test P1 first)
cat engagements/runtime/$ENGAGEMENT_ID/recon/$DOMAIN/params/ranked-<class>.probed.txt

# Fallback — static gf candidates when no ranked file exists
cat engagements/runtime/$ENGAGEMENT_ID/recon/$DOMAIN/params/gf-<pattern1>.txt
cat engagements/runtime/$ENGAGEMENT_ID/recon/$DOMAIN/params/gf-<pattern2>.txt
```

Each file contains one `URL?param=value` per line. Feed these directly into Burp Intruder or custom curl loops.

Replace `$ENGAGEMENT_ID` and `$DOMAIN` from your engagement context (available via `get_engagement_config()` or the invoking workflow).

The dispatch preamble §URL RANKING enforces this consumption order — your new agent inherits it automatically (no per-agent wiring needed).

## Workflow Integration with openswarm

## Scope Notice
```

Then add the full methodology sections (Crown Jewel Targets, Attack Surface Signals, Step-by-Step Hunting Methodology, Payload & Detection Patterns, Common Root Causes, Bypass Techniques, Gate 0 Validation, Real Impact Examples, Disclosed Report Citations, Validation Subagent, Related Skills & Chains) following the `hunt-sqli.md` template.

### 2. Add GF Pattern Mapping

Add the agent to `docs/gf-pattern-agent-matrix.md` with its primary and secondary gf patterns.

### 3. Add Technique Catalog Entry in `techniques.md`

Add a class table to `techniques.md` (the 74-class technique routing catalog). Each table routes Phase 5 surface output to your new hunt agent via the Phase 5b catalog match.

**Format (per technique row):**

```markdown
## <Bug Class> (<count> techniques)

| Technique | Applies-when | Hunt file → section | IDs |
|-----------|--------------|---------------------|-----|
| <technique_name> | <trigger_condition> | hunt-<name> → <section_name> | <CVE/GHSA/ZDI/WT/H1 IDs> |
```

**Rules:**
- **No dates** — keep CVE/GHSA/ZDI/WT/H1 IDs, version strings, RFC numbers
- **Routes, doesn't teach** — catalog is thin; mechanics live in the hunt agent file
- **Section names are the stable address** — line numbers are computed at match time
- **Only specific techniques** with distinct `Applies-when` triggers get rows
- **Verify pointer resolves** — ensure the `Hunt file → section` pointer points to a real section in your agent file

This catalog is consumed by Phase 5b (Catalog Match) to inject `technique_checklist=` into hunt agent dispatch prompts.

### 4. Add Server Mappings in `server/server.py`

You need entries in **four** dicts:

**a) AGENT_TO_WSTG — WSTG test IDs:**

```python
# ~line 8350 in server.py
AGENT_TO_WSTG: dict[str, list[str]] = {
    "hunt-xss": ["WSTG-INPV-01", "WSTG-INPV-02", "WSTG-CLNT-01"],
    "hunt-<name>": ["WSTG-INPV-XX"],
    ...
}
```

Pick the relevant WSTG test from the 12 categories (INFO, CONFIG, ATHN,
SESS, ATHZ, INPV, ERRH, CRYP, BUSL, CLNT, APIT, IDNT). Use empty list
`[]` if no direct WSTG test applies.

**b) AGENT_TO_SINK — Sink contexts for witness payloads:**

```python
# ~line 8640 in server.py
AGENT_TO_SINK: dict[str, list[str]] = {
    "hunt-xss": ["html_body", "html_attribute", "javascript_string"],
    "hunt-<name>": ["<sink_context>"],
    ...
}
```

Available sink contexts:
- `command_shell` — Shell execution (RCE, cmdi)
- `sql_string`, `sql_numeric` — SQL injection
- `html_body`, `html_attribute`, `javascript_string` — XSS
- `javascript_template` — JS template literal injection
- `ssti_template` — Template injection
- `ssrf_url` — Server-side request forgery
- `path_traversal` — File path operations
- `url_param` — URL parameter manipulation
- `css_value` — CSS injection
- `xml_body` — XML/SOAP injection
- `ldap_query` — LDAP injection
- `xpath_query` — XPath injection
- `blob_url` — Blob URL handling

Use empty list `[]` if the vulnerability class doesn't map to a specific
sink (e.g., rate limiting, CORS, clickjacking, TLS).

**c) AGENT_TO_PAYLOAD_SLUG — Primary payload category:**

```python
# ~line 8340 in server.py
AGENT_TO_PAYLOAD_SLUG: dict[str, str] = {
    "hunt-xss": "xss-injection",
    "hunt-<name>": "<payload-category>",
    ...
}
```

Available payload categories listed in `knowledge/payloads/` (e.g.,
`command-injection`, `sql-injection`, `server-side-template-injection`,
`xxe-injection`, `file-inclusion`, etc.).

**d) HUNT_WAF_MAPPING — Default WAF vendor:**

```python
# ~line 8680 in server.py
HUNT_WAF_MAPPING: dict[str, str] = {
    "hunt-xss": "cloudflare",
    "hunt-<name>": "cloudflare",  # or appropriate vendor
    ...
}
```

---

## Adding Payloads to Knowledge Base

Create a payload category in `knowledge/payloads/<Category>/`:

```bash
mkdir -p knowledge/payloads/<Category>/
```

Add a `README.md` with methodology and payloads. No additional registration
needed — the directory is auto-discovered.

---

## Complete Checklist for a New Agent

```bash
# 1. Create agent file with inlined methodology
#    — MUST end with: <!-- END-OF-SKILL: hunt-<name> -->
vim .opencode/agents/hunt-<name>.md

# 2. Add to GF pattern matrix
vim docs/gf-pattern-agent-matrix.md

# 3. Add technique catalog entry (techniques.md) + registry id (agents/registry.yaml)
vim techniques.md
vim agents/registry.yaml

# 4. Update server.py mappings (4 dicts)
vim server/server.py
#   - AGENT_TO_WSTG
#   - AGENT_TO_SINK
#   - AGENT_TO_PAYLOAD_SLUG
#   - HUNT_WAF_MAPPING

# 5. Validate
python3 scripts/tools/agent-tools.py --validate

# 6. Run lint
ruff check server/server.py
```

---

## Quick Reference: Key Files

| Purpose | File |
|---------|------|
| Agent definition + inlined methodology | `.opencode/agents/hunt-<name>.md` |
| Technique catalog entry | `techniques.md` |
| Registry id | `agents/registry.yaml` |
| GF pattern mapping | `docs/gf-pattern-agent-matrix.md` |
| WSTG test mapping | `server/server.py` → `AGENT_TO_WSTG` |
| Sink context mapping | `server/server.py` → `AGENT_TO_SINK` |
| Payload slug mapping | `server/server.py` → `AGENT_TO_PAYLOAD_SLUG` |
| WAF vendor mapping | `server/server.py` → `HUNT_WAF_MAPPING` |
| Agent validation | `scripts/tools/agent-tools.py --validate` |
| Workflow reference | `.opencode/agents/_hunt_workflow.md` |
