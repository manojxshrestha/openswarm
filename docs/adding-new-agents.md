# Adding New Hunt Agents — Complete Guide

This document explains the exact process to add new hunting agents,
their skills, payloads, and server mappings to the openswarm system.

---

## Overview: The Four Components

Every hunt agent needs entries in **four** places:

```
1. SKILL.md          → skills/hunt-<name>/SKILL.md        (methodology)
2. Agent file        → .opencode/agents/hunt-<name>.md    (agent definition)
3. Registry          → agents/registry.yaml               (dispatch priority)
4. Server mappings   → server/server.py                   (WSTG, sinks, payloads, WAF)
```

---

## Step-by-Step: Adding a New Agent

### 1. Create the Skill Directory & SKILL.md

```bash
mkdir -p skills/hunt-<name>/
```

Create `skills/hunt-<name>/SKILL.md`:

```markdown
---
name: hunt-<name>
description: Short description for registry
sources: hackerone_public, github
---

## Crown Jewel Targets

Highest-value findings for this vulnerability class.

## Attack Surface Signals

Where to look. Endpoints, headers, parameters.

## Step-by-Step Hunting Methodology

1. Step one
2. Step two

## Payload & Detection Patterns

Specific payloads for this class.

## Bypass Techniques

WAF/filter bypass techniques specific to this class.

## Common Root Causes

Why this vulnerability happens.

## Chains & Compositions

How this class chains with others for higher impact.
```

### 2. Create the Agent File

Create `.opencode/agents/hunt-<name>.md`:

```yaml
---
description: Description for the agent
mode: subagent
permission:
  read: allow
  bash: allow
  edit: deny
  grep: allow
  glob: allow
---

## Step 0 — Load Methodology

```
read skills/hunt-<name>/SKILL.md
```

## Step 1 — Execute Testing Workflow

Follow the standard workflow in `_hunt_workflow.md`.

## WSTG Test IDs

Referenced from server.py AGENT_TO_WSTG mapping.

## Payload References

Referenced from server.py AGENT_TO_PAYLOAD_SLUG mapping.
```

The `_hunt_workflow.md` handles: SKILL.md loading → Burp health check →
WSTG methodology → payload banks → witness payloads → browser testing →
payload testing → WAF bypass → logging.

### 3. Register in `agents/registry.yaml`

```yaml
agents:
  - id: hunt-<name>
    category: <input-validation|server-side|auth-session|api-web|client-side|business-logic|infra-cloud|specialized|framework>
    priority: <mandatory|tech-stack-match|recommended>
    description: Description
    tech_stack: [<tech1>, <tech2>]
```

**Priority Rules:**
- `mandatory` — Always dispatched for any target
- `tech-stack-match` — Only if target tech matches `tech_stack`
- `recommended` — Dispatched after mandatory if resources permit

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

## Complete Checklist for New Agent

```bash
# 1. Create skill
mkdir -p skills/hunt-<name>/
vim skills/hunt-<name>/SKILL.md

# 2. Create agent file
vim .opencode/agents/hunt-<name>.md

# 3. Update registry.yaml
vim agents/registry.yaml

# 4. Update server.py mappings (4 dicts)
vim server/server.py
#   - AGENT_TO_WSTG
#   - AGENT_TO_SINK
#   - AGENT_TO_PAYLOAD_SLUG
#   - HUNT_WAF_MAPPING

# 5. Validate
python3 scripts/tools/agent_tools.py --validate

# 6. Run lint
ruff check server/server.py
```

---

## Quick Reference: Key Files

| Purpose | File |
|---------|------|
| Skill methodology | `skills/hunt-<name>/SKILL.md` |
| Agent file | `.opencode/agents/hunt-<name>.md` |
| Agent registry (dispatch) | `agents/registry.yaml` |
| WSTG test mapping | `server/server.py` → `AGENT_TO_WSTG` |
| Sink context mapping | `server/server.py` → `AGENT_TO_SINK` |
| Payload slug mapping | `server/server.py` → `AGENT_TO_PAYLOAD_SLUG` |
| WAF vendor mapping | `server/server.py` → `HUNT_WAF_MAPPING` |
| Agent validation | `scripts/tools/agent_tools.py --validate` |
| Workflow reference | `.opencode/agents/_hunt_workflow.md` |
