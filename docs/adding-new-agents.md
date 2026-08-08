# Adding New Hunt Agents — Complete Guide

This document explains the exact process to add new hunting agents,
their inlined methodology, payloads, and server mappings to the openswarm
system.

> **Inlined-methodology model (current):** raw skill methodology is **inlined**
> into each agent's system prompt via `scripts/inline_skills.py`. The agent file
> is the self-contained, always-loaded copy. The editable skill source
> (`skills/hunt-<name>/SKILL.md`) is resolved via `$OPENSWARM_SKILLS`;

---

## Overview: The Three Components

Every hunt agent needs entries in **three** places:

```
1. Skill methodology → inlined into the agent file (editable source lives outside the repo, resolved via $OPENSWARM_SKILLS)
2. Agent file        → .opencode/agents/hunt-<name>.md    (agent definition + inlined methodology)
3. Server mappings   → server/server.py                   (WSTG, sinks, payloads, WAF)
```

(The old `agents/registry.yaml` dispatch registry described below is
retained where it exists, but the commissioned dispatch path uses the agent
frontmatter `description` + `scripts/dispatch_hunt.sh`.)

---

## Step-by-Step: Adding a New Agent

### 1. Author the Skill Methodology (editable source)

Create `skills/hunt-<name>/SKILL.md` in the checkout that `$OPENSWARM_SKILLS`
points at:

```markdown
---
name: hunt-<name>
description: Short, trigger-rich description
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

<!-- END-OF-SKILL v1.0 -->
```

### 2. Inline the Skill into the Agent File

Create `.opencode/agents/hunt-<name>.md`, then inline the skill body.

Minimal agent file (frontmatter + identity + structural sections):

```yaml
---
description: <description>                    # should match skill description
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
## Workflow Integration with openswarm
## Scope Notice
```

Then, with `$OPENSWARM_SKILLS` set:

```bash
python3 scripts/inline_skills.py hunt-<name>
```

This appends `## Skill Methodology (Inlined from skills/hunt-<name>/SKILL.md)`
with the full skill body + `END-OF-SKILL` marker so the methodology is part of
the system prompt — no runtime file read, no truncation gate.

The `_hunt_workflow.md` handles: inlined methodology confirmation → Burp
health check → WSTG methodology → payload banks → witness payloads → browser
testing → payload testing → WAF bypass → logging.

### 3. Add Server Mappings in `server/server.py`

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
# 1. Author the skill methodology (editable source)
#    skills/hunt-<name>/SKILL.md in the checkout $OPENSWARM_SKILLS points to
#    vim skills/hunt-<name>/SKILL.md

# 2. Create agent file (frontmatter + identity + structural sections)
vim .opencode/agents/hunt-<name>.md

# 3. Inline the skill into the agent
python3 scripts/inline_skills.py hunt-<name>   # uses $OPENSWARM_SKILLS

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
| Skill methodology (editable source) | `skills/hunt-<name>/SKILL.md` in the `$OPENSWARM_SKILLS` checkout |
| Inlined methodology (self-contained agent) | `.opencode/agents/hunt-<name>.md` (under `## Skill Methodology`) |
| Skill↔agent inlining tool | `scripts/inline_skills.py` |
| Skills path resolver | `scripts/lib_skills.py` (env `$OPENSWARM_SKILLS`) |
| WSTG test mapping | `server/server.py` → `AGENT_TO_WSTG` |
| Sink context mapping | `server/server.py` → `AGENT_TO_SINK` |
| Payload slug mapping | `server/server.py` → `AGENT_TO_PAYLOAD_SLUG` |
| WAF vendor mapping | `server/server.py` → `HUNT_WAF_MAPPING` |
| Agent validation | `scripts/tools/agent_tools.py --validate` |
| Workflow reference | `.opencode/agents/_hunt_workflow.md` |
