# Adding New Agents, Skills & Payloads — Complete Guide

This document explains the **exact process** to add new hunting agents, their skills, and payloads to the openswarm system.

---

## Overview: The Three Layers

```
AGENT (in .opencode/agents/)
-> Contains: methodology + payload loader reference
-> Auto-generated from skills/ + convert_skills.py

       ^
       | convert_skills.py

SKILL (in skills/)
-> Contains: methodology, phases, chains, validation
-> One directory per skill with SKILL.md

       ^
       | load_payloads.py

KNOWLEDGE BASE (in knowledge/)
-> payloads/           -> 45+ vuln class payloads
-> waf/waf-knowledge-base/
    ├── 04-known-bypasses/  -> 23 WAF vendor bypasses
    └── 06-tech-specific-bypasses/ -> 6 framework bypasses
```

---

## Step-by-Step: Adding a New Agent

### 1. Create the Skill Directory & SKILL.md

```bash
mkdir -p $HOME/openswarm/skills/hunt-<name>/
```

Create `$HOME/openswarm/skills/hunt-<name>/SKILL.md`:

```markdown
---
name: hunt-<name>
description: Short description for registry
sources: hackerone_public, github
---

# HUNT-<NAME> — <Display Name>

## Crown Jewel Targets

Highest-value findings for this vulnerability class.

## Attack Surface Signals

```
Where to look for this vulnerability
Specific endpoints, headers, parameters
```

## Step-by-Step Hunting Methodology

### Phase 1 — <Phase Name>
```bash
# Exact commands to run
curl -X POST https://$TARGET/endpoint \
  -H "Header: value" \
  -d "param=payload"
```

### Phase 2 — <Phase Name>
...

## Chain Table

| Finding | Chain to | Impact |
|---------|----------|--------|

## Validate with headed browser

Commands for browser validation.

## Validation

- Criteria 1
- Criteria 2

**Severity:** High/Critical/Low
```

### 2. Register in `convert_skills.py`

Edit `$HOME/openswarm/scripts/convert_skills.py`:

```python
# Add to appropriate phase (PHASE_1 through PHASE_6)
PHASE_1 = {
    # ... existing ...
    "hunt-<name>": {
        "agent": "<name>-hunter",
        "description": "Description for registry",
        "wstg": "WSTG-INPV-XX",  # or empty
        "swarm_prompt": "input-validation.md",
    },
}
```

**Agent naming convention:**
- `hunt-xss` -> `xss-hunter`
- `hunt-sqli` -> `sqli-hunter`
- `hunt-<name>` -> `<name>-hunter`

### 3. Add WSTG Test Mapping (if applicable)

In same file, add to `WSTG_TESTS`:

```python
WSTG_TESTS = {
    # ... existing ...
    "<name>-hunter": "WSTG-INPV-XX",
}
```

### 4. Add BH to SWARM Reference Mapping (if cross-referenced)

```python
BH_TO_SWARM = {
    # ... existing ...
    "hunt-<name>": "<name>-hunter",
}
```

### 5. Regenerate All Agents

```bash
cd $HOME/openswarm
python3 scripts/convert_skills.py all
```

This creates `$HOME/openswarm/.opencode/agents/hunt-<name>.md` with methodology inlined.

---

## Step-by-Step: Adding Payloads to Knowledge Base

### Option A: Add Vulnerability Class Payloads

```bash
mkdir -p $HOME/openswarm/knowledge/payloads/<Vuln Class>/
```

Add files:
```
$HOME/openswarm/knowledge/payloads/<Vuln Class>/
|-- README.md           # Methodology, common payloads
|-- common-payloads.txt # One per line
|-- intruder/           # Intruder wordlists
|   |-- xss.txt
|   |-- sqli.txt
|   `-- bypasses.txt
|-- files/              # Binary files, polyglots
|   |-- xss.svg
|   `-- shell.php.jpg
`-- images/             # Screenshots, diagrams
```

Then update `CLASS_MAP` in `load_payloads.py`:

```python
CLASS_MAP = {
    # ... existing ...
    "<vuln-class-lower>": "<Vuln Class>",
}
```

### Option B: Add WAF Vendor Bypass

Create `$HOME/openswarm/knowledge/waf/waf-knowledge-base/04-known-bypasses/bypass-<vendor>.md`:

```markdown
---
id: WAF-BYPASS-XXX
title: <Vendor> WAF Bypass Payloads
category: Known Bypasses
severity_range: Medium-Critical
---

# <Vendor> WAF Bypass Payloads

## XSS Bypasses
1. `<payload>`
2. `<payload>`

## SQLi Bypasses
1. `' OR 1=1--`

## Technique Notes
- Specific behavior
```

Then update `WAF_MAP` in `load_payloads.py`:

```python
WAF_MAP = {
    # ... existing ...
    "<vendor-lower>": "bypass-<vendor>.md",
}
```

### Option C: Add Technology-Specific Bypass

Create `$HOME/openswarm/knowledge/waf/waf-knowledge-base/06-tech-specific-bypasses/<framework>-bypasses.md`:

```markdown
---
id: WAF-TECH-XXX
title: <Framework> WAF Bypass Payloads
category: Technology-Specific Bypasses
target_framework: <Framework>
framework_versions: "x.x - y.y"
severity_range: Medium-Critical
---

# <Framework> WAF Bypass Payloads

## Framework-Specific Attack Surface

## 1. <Feature> Bypasses
```bash
# Payloads
```

## Verification Checklist
| Test | Payload | Expected Bypass |

## Configuration Hardening
```

Then update `TECH_MAP` in `load_payloads.py`:

```python
TECH_MAP = {
    # ... existing ...
    "<framework-lower>": "<framework>-bypasses.md",
}
```

---

## Step-by-Step: Register Agent in Registry

Edit `$HOME/openswarm/agents/registry.yaml`:

```yaml
agents:
  # Add to appropriate category
  - id: hunt-<name>
    category: <input-validation|server-side|auth-session|api-web|client-side|business-logic|infra-cloud|specialized|framework>
    priority: <mandatory|tech-stack-match|recommended>
    description: Description
    tech_stack: [<tech1>, <tech2>]  # Only if tech-stack-match
```

**Priority Rules:**
- `mandatory` -> Always dispatched
- `tech-stack-match` -> Only if `--tech` matches
- `recommended` -> Dispatched after mandatory

---

## Complete Checklist for New Agent

```bash
# 1. Create skill
mkdir -p skills/hunt-<name>/
vim skills/hunt-<name>/SKILL.md

# 2. Update convert_skills.py (registry, WSTG, BH_TO_SWARM)
vim scripts/convert_skills.py

# 3. Update registry.yaml
vim agents/registry.yaml

# 4. (Optional) Add payloads to knowledge/
mkdir -p knowledge/payloads/<Class>/
# Add files...

# 5. (Optional) Add WAF bypass
vim knowledge/waf/waf-knowledge-base/04-known-bypasses/bypass-<vendor>.md

# 6. (Optional) Add tech-specific bypass
vim knowledge/waf/waf-knowledge-base/06-tech-specific-bypasses/<framework>-bypasses.md

# 7. Update load_payloads.py mappings
vim scripts/tools/load_payloads.py

# 8. Regenerate agents
python3 scripts/convert_skills.py all

# 9. Test dispatch
bash scripts/dispatch_hunt.sh example.com --tech <tech>
```

---

## Testing Your New Agent

```bash
# 1. Check agent was created
ls -la .opencode/agents/hunt-<name>.md

# 2. Verify skill inlined
grep -c "Phase 1|Crown Jewel" .opencode/agents/hunt-<name>.md

# 3. Test payload loader
python3 scripts/tools/load_payloads.py --class <class> --tech <tech> --vendor <vendor>

# 4. Test dispatch
bash scripts/dispatch_hunt.sh example.com --tech <tech>

# 5. Check dispatch list includes your agent
cat $HOME/openswarm/engagements/recon/example.com/hunt/dispatch_list.json
```

---

## Quick Reference: Key Files to Modify

| Purpose | File |
|---------|------|
| Skill methodology | `skills/hunt-<name>/SKILL.md` |
| Agent registration | `agents/registry.yaml` |
| Conversion config | `scripts/convert_skills.py` |
| Payload loader mappings | `scripts/tools/load_payloads.py` |
| Vuln class payloads | `knowledge/payloads/<Class>/` |
| WAF vendor bypasses | `knowledge/waf/waf-knowledge-base/04-known-bypasses/` |
| Tech-specific bypasses | `knowledge/waf/waf-knowledge-base/06-tech-specific-bypasses/` |

---

## Example: Adding `hunt-graphql` Agent

```bash
# 1. Skill
mkdir -p skills/hunt-graphql/
cat > skills/hunt-graphql/SKILL.md << 'EOF'
---
name: hunt-graphql
description: GraphQL API hunter. Introspection, batching, alias abuse, depth DoS, auth bypass.
sources: hackerone_public, github
---
# HUNT-GRAPHQL — GraphQL Testing

## Crown Jewel Targets
...
EOF

# 2. Convert config
vim scripts/convert_skills.py
# Add to PHASE_1:
# "hunt-graphql": { "agent": "graphql-hunter", "description": "...", "wstg": "WSTG-APIT-01", "swarm_prompt": "api-testing.md" }

# 3. Registry
vim agents/registry.yaml
# - id: hunt-graphql
#   category: api-web
#   priority: mandatory
#   description: GraphQL API hunter

# 4. Regenerate
python3 scripts/convert_skills.py all

# 5. Test
python3 scripts/tools/load_payloads.py --class graphql
bash scripts/dispatch_hunt.sh example.com
```

---

## Pro Tips

1. **Keep SKILL.md focused** — methodology, not every payload (payloads go in knowledge/)
2. **Use exact bash commands** in skills — agents execute them
3. **Add chain tables** — shows impact for triage
4. **Test payload loader** after adding payloads
5. **Run `convert_skills.py all`** after any skill/registry change
6. **Check line count** — agents should be 200-1000 lines (methodology inlined)
