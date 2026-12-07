# OmniRoute Integration with openswarm

OmniRoute is a free AI gateway that provides 340+ providers (90+ free tiers) through a single OpenAI-compatible endpoint. This document covers wiring it into openswarm for bug hunting / pentesting workflows.

## Quick Start

```bash
# 1. Install OmniRoute CLI
npm i -g @omniroute/cli

# 2. Start the gateway (runs on localhost:20128)
omniroute serve

# 3. Export your OmniRoute API key and generate the config format
export OMNIROUTE_API_KEY="<your-omniroute-key>"
omniroute config opencode --base-url http://localhost:20128 --api-key "$OMNIROUTE_API_KEY"

# 4. Run openswarm setup (generates MCP config, overwrites opencode.json)
bash scripts/setup/setup.sh

# 5. Add OmniRoute provider block to ~/.config/opencode/opencode.json (see config section below)
# 6. Verify
curl http://localhost:20128/v1/models
opencode
```

## OpenCode Config (`~/.config/opencode/opencode.json`)

The `scripts/setup/setup.sh` generates the MCP + permissions sections **and overwrites** the file on every run. It does **not** include a provider section. After running setup.sh (or if you already have a config), **add the OmniRoute provider block** to your existing config:

```json
  "provider": {
    "omniroute": {
      "name": "OmniRoute",
      "npm": "@ai-sdk/openai-compatible",
      "options": {
        "baseURL": "http://localhost:20128/v1",
        "apiKey": "{env:OMNIROUTE_API_KEY}"
      },
      "models": {
        "auto/best-coding": { "name": "auto/best-coding", "limit": { "context": 1048576, "output": 384000, "input": 1048576 } },
        "auto/best-reasoning": { "name": "auto/best-reasoning", "limit": { "context": 1048576, "output": 384000, "input": 1048576 } },
        "auto/best-fast": { "name": "auto/best-fast", "limit": { "context": 1048576, "output": 384000, "input": 1048576 } },
        "auto/cheap": { "name": "auto/cheap", "limit": { "context": 1048576, "output": 384000, "input": 1048576 } },
        "auto/free": { "name": "auto/free", "limit": { "context": 1048576, "output": 384000, "input": 1048576 } },
        "auto/coding:free": { "name": "auto/coding:free", "limit": { "context": 1048576, "output": 384000, "input": 1048576 } },
        "auto/best-free": { "name": "auto/best-free", "limit": { "context": 1048576, "output": 384000, "input": 1048576 } },
        "oc/nemotron-3-ultra-free": { "name": "oc/nemotron-3-ultra-free", "limit": { "context": 200000, "output": 8192, "input": 200000 } },
        "oc/deepseek-v4-flash-free": { "name": "oc/deepseek-v4-flash-free", "limit": { "context": 1000000, "output": 384000, "input": 1000000 } },
        "oc/mimo-v2.5-free": { "name": "oc/mimo-v2.5-free", "limit": { "context": 1048576, "output": 131072, "input": 1048576 } },
        "oc/hy3-free": { "name": "oc/hy3-free", "limit": { "context": 200000, "output": 8192, "input": 200000 } },
        "oc/north-mini-code-free": { "name": "oc/north-mini-code-free", "limit": { "context": 200000, "output": 8192, "input": 200000 } },
        "oc/big-pickle": { "name": "oc/big-pickle", "limit": { "context": 200000, "output": 8192, "input": 200000 } }
      }
    }
  },
  "mcp": {
    "wstg": { "type": "local", "prompt": "...", "command": [...] },
    "burp": { "type": "local", "command": [...] }
  },
  "permission": { ... }
}
```

**Insert the `"provider": { ... }` block above the `"mcp": {` line** in your existing `~/.config/opencode/opencode.json` (after running `bash scripts/setup/setup.sh`).

The `apiKey` uses OpenCode's `{env:OMNIROUTE_API_KEY}` substitution, so the key is read from your environment when OpenCode loads the config and never stored in the file. Export it in the shell that starts OpenCode (or source a local, untracked env file):

```bash
export OMNIROUTE_API_KEY="<your-omniroute-key>"
opencode
```

**Key points:**
- Each model MUST have complete `limit: {context, output, input}` — OpenCode rejects incomplete entries
- Never paste a real key into this tracked file or commit one; `scripts/tests/test-doc-secrets.sh` fails if a credential-shaped value is assigned in tracked files
- The `mcp` and `permission` sections are managed by `setup.sh` — don't edit them manually
- Only add the `provider.omniroute` block shown above
- All free models from OmniRoute are included (13 models)

> ⚠️ **Do NOT use the full OmniRoute-generated config** (`omniroute config opencode`) — it produces 100+ models with incomplete limits that OpenCode rejects. Use the minimal model list above.

## Model Selection for openswarm Phases

| Phase | Recommended Model | Why |
|-------|-------------------|-----|
| **Recon / Scope** | `auto/best-fast` | Quick triage, low cost |
| **Surface Analysis** | `auto/best-reasoning` | Complex attack surface mapping |
| **Hunt (per-class)** | `auto/best-coding` | Payload crafting, bypass logic |
| **DeepThink** | `auto/pro-reasoning` | First-principles gap analysis |
| **Exploit / PoC** | `auto/best-coding` | Precise exploit construction |
| **Report** | `auto/best-chat` | Clear technical writing |

**Free tiers** (no API key needed beyond OmniRoute):
- `auto/best-free` — OmniRoute auto-router for best free model
- `auto/coding:free` — Auto-router optimized for coding (free tier)
- `oc/nemotron-3-ultra-free` — NVIDIA Nemotron 3 Ultra
- `oc/deepseek-v4-flash-free` — DeepSeek V4 Flash
- `oc/mimo-v2.5-free` — Mimo v2.5
- `oc/hy3-free` — Hy3
- `oc/north-mini-code-free` — North Mini Code
- `oc/big-pickle` — Big Pickle
- `felo/felo-chat` — Felo chat (enable in OmniRoute dashboard)

## MCP Server Access

openswarm's WSTG + Burp MCP servers are already in the config above. They run locally via `uv` (set `$OPENSWARM_ROOT` to your openswarm checkout):

```bash
# WSTG server (port from server.py)
cd $OPENSWARM_ROOT/server && uv run server.py

# Burp MCP bridge
cd $OPENSWARM_ROOT && uv run scripts/burp-mcp-bridge.py
```

## Burp Suite Integration

1. **Start Burp** (Professional/Community) with MCP extension loaded
2. **Proxy config**: OpenCode → OmniRoute (20128) → Burp (8080) → Target
   - Or run Burp MCP bridge separately for direct tool access
3. **In OpenCode**: `@burp` tool calls route through the bridge

## Troubleshooting

| Symptom | Fix |
|---------|-----|
| `Missing key provider.omniroute.models.*.limit.output` | Use minimal config above; don't use full OmniRoute-generated catalog |
| `401 Invalid API key` | Export `OMNIROUTE_API_KEY` in the shell that starts OpenCode; check `REQUIRE_API_KEY` in OmniRoute `.env` (local dev = `false`) |
| `404 /v1/v1/...` | Stale config — re-run `omniroute config opencode` then re-run `bash scripts/setup/setup.sh` and re-add provider block |
| Model list empty in OpenCode UI | Enable models in OmniRoute Dashboard → Providers → Visibility |
| Gateway not responding | `omniroute serve` — check port 20128 free |

## Useful OmniRoute Commands

```bash
omniroute serve                    # Start gateway
omniroute config opencode          # Regenerate OpenCode config
omniroute run opencode --model auto/best-coding -- run "task"
omniroute configure opencode       # Interactive picker
omniroute dashboard                # Open web UI (localhost:20128/dashboard)
```

## Links

- [OmniRoute GitHub](https://github.com/diegosouzapw/OmniRoute)
- [OpenCode Integration Docs](https://github.com/diegosouzapw/OmniRoute/blob/release/v3.8.50/docs/frameworks/OPENCODE.md)
- [Auto-Combo Routing](https://github.com/diegosouzapw/OmniRoute/blob/release/v3.8.50/docs/routing/AUTO-COMBO.md)
- [CLI Tools Reference](https://github.com/diegosouzapw/OmniRoute/blob/release/v3.8.50/docs/reference/CLI-TOOLS.md)
