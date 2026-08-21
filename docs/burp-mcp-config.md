# Burp MCP Extension — Server Configuration Settings

> This document describes the Burp MCP Extension (Unrestricted fork) server configuration settings. Reference this when setting up the extension in Burp Suite. The per-phase workflow is in `docs/burp-flow.md`.

---

## Accessing the Settings

In Burp Suite: **MCP+** tab → **Server Configuration**

---

## Settings Reference

| Setting | Purpose | Recommended for openswarm |
|---------|---------|---------------------------|
| **Enable tools that can edit your config** | Allows MCP tools like `burp_set_project_options()`, `burp_set_user_options()`, `burp_set_task_execution_engine_state()` to modify Burp's project/user configuration | **Enable** — required for config management tools |
| **Require approval for HTTP requests** | Prompts for confirmation before each HTTP request sent via MCP tools (Repeater, Intruder, Scanner, etc.) | **Disable** — openswarm agents drive testing autonomously; per-request approval breaks the workflow |
| **Require approval for project data access** | Prompts for confirmation before reading proxy history, site map, organizer, scanner issues, etc. | **Disable** — agents need to read history/maps without interruption |
| **Always allow HTTP history access** | Bypasses the project-data-access approval for proxy HTTP history specifically | **Enable** (if approval enabled) — ensures `burp_get_proxy_http_history_latest()` works |
| **Always allow WebSocket history access** | Bypasses approval for WebSocket history | **Enable** (if approval enabled) |
| **Always allow Organizer access** | Bypasses approval for Organizer items | **Enable** (if approval enabled) |
| **Filter config credentials** | Hides sensitive data (Platform Authentication, SOCKS proxy credentials, etc.) from config output tools | **Enable** — prevents accidental credential leakage in `burp_output_project_options()` / `burp_output_user_options()` |

---

## Recommended openswarm Configuration

```
☑ Enable tools that can edit your config
☐ Require approval for HTTP requests
☐ Require approval for project data access
☑ Always allow HTTP history access
☑ Always allow WebSocket history access
☑ Always allow Organizer access
☑ Filter config credentials
```

**Rationale:**
- **No approval dialogs** = agents run autonomously
- **Filter credentials** = prevents leaking platform auth / proxy creds in config dumps
- **Enable config-edit tools** = needed for `burp_set_project_options()` etc.

---

## Related Files

- `docs/burp-flow.md` — Per-phase Burp workflow (what agents read)
- `docs/burp-troubleshoot.md` — Common issues and fixes
- `scripts/burp-mcp-bridge.py` — Bridge script connecting OpenCode to Burp MCP