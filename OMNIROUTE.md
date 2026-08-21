# OmniRoute Integration with openswarm

OmniRoute is a free AI gateway that provides 340+ providers (90+ free tiers) through a single OpenAI-compatible endpoint. This document covers wiring it into openswarm for bug hunting / pentesting workflows.

## Quick Start

```bash
# 1. Install OmniRoute CLI
npm i -g @omniroute/cli

# 2. Start the gateway (runs on localhost:20128)
omniroute serve

# 3. Generate OpenCode config with your API key (single line)
omniroute config opencode --base-url http://localhost:20128 --api-key "sk-YOUR-OMNIROUTE-KEY"

# 4. Verify
curl http://localhost:20128/v1/models
opencode
```

> ⚠️ **Do NOT use the full OmniRoute-generated config as-is** — it produces incomplete model limits (missing `output`/`input` fields) that OpenCode rejects. Instead, copy the **minimal working config** below and replace `~/.config/opencode/opencode.json` with it. The generator is useful for getting the base URL + API key format, but the model catalog must be trimmed.

## OpenCode Config (`~/.config/opencode/opencode.json`)

The OmniRoute generator creates a large model catalog. **Known issue**: many entries miss `limit.output` / `limit.input` which OpenCode requires. Use this minimal working config instead (replace `sk-YOUR-OMNIROUTE-KEY` with your key):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "provider": {
    "omniroute": {
      "name": "OmniRoute",
      "npm": "@ai-sdk/openai-compatible",
      "options": {
        "baseURL": "http://localhost:20128/v1",
        "apiKey": "sk-339faed65eac0e1d-faaf03-2ab004be"
      },
      "models": {
        "auto/best-coding": { "name": "auto/best-coding", "limit": { "context": 1048576, "output": 384000, "input": 1048576 } },
        "auto/best-reasoning": { "name": "auto/best-reasoning", "limit": { "context": 1048576, "output": 384000, "input": 1048576 } },
        "auto/best-fast": { "name": "auto/best-fast", "limit": { "context": 1048576, "output": 384000, "input": 1048576 } },
        "auto/cheap": { "name": "auto/cheap", "limit": { "context": 1048576, "output": 384000, "input": 1048576 } },
        "auto/free": { "name": "auto/free", "limit": { "context": 1048576, "output": 384000, "input": 1048576 } },
        "oc/nemotron-3-ultra-free": { "name": "oc/nemotron-3-ultra-free", "limit": { "context": 200000, "output": 8192, "input": 200000 } },
        "oc/deepseek-v4-flash-free": { "name": "oc/deepseek-v4-flash-free", "limit": { "context": 1000000, "output": 384000, "input": 1000000 } }
      }
    }
  },
  "mcp": {
    "wstg": {
      "type": "local",
      "prompt": "You are the openswarm WSTG MCP server: a full OWASP Web Security Testing Guide (WSTG) penetration-testing methodology and findings-tracking engine. You expose 100+ tools covering the complete test lifecycle — scope and engagement config, WSTG test methodology and payloads, Burp-driven request execution, exploitation queues across the full vulnerability taxonomy, PoC validation and false-positive reduction, WAF fingerprinting and bypass, knowledge-graph chaining, task trees, checkpoints, and report generation. Discovery is done manually by hunt-* agents; automated scanners (sqlmap, dalfox, etc.) are used only as independent confirmation engines via check_tool_output(). Your toolset is cross-session persistent (SQLite findings DB) and designed to be driven by hunt-* agents during authorized engagements.",
      "command": ["bash", "-c", "cd $OPENSWARM_ROOT/server && UV_PROJECT_ENVIRONMENT=venv exec uv run server.py"]
    },
    "burp": {
      "type": "local",
      "command": ["bash", "-c", "cd $OPENSWARM_ROOT && UV_PROJECT_ENVIRONMENT=venv exec uv run scripts/burp-mcp-bridge.py"]
    }
  },
  "permission": {
    "burp_send_http1_request": "allow",
    "burp_repeater_read": "allow",
    "burp_repeater_send": "allow"
  }
}
```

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
- `oc/nemotron-3-ultra-free` — NVIDIA Nemotron 3 Ultra
- `oc/deepseek-v4-flash-free` — DeepSeek V4 Flash
- `oc/mimo-v2.5-free` — Mimo v2.5
- `felo/felo-chat` — Felo chat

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
| `401 Invalid API key` | Check `REQUIRE_API_KEY` in OmniRoute `.env`; local dev = `false` |
| `404 /v1/v1/...` | Stale config — re-run `omniroute config opencode` |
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