// OSS-003 — execution-boundary scope enforcement for agent shell commands.
//
// OpenCode agents carry `permission.bash: allow` in their frontmatter. That
// permission authorizes the Bash tool but not a destination, so before this
// plugin an agent could run `curl https://out-of-scope.example` and never touch
// the OSS-002 `_scope_guard` helpers inside the phase scripts.
//
// A `permission.hook("evaluate")` runs for `allow` and `ask` decisions, before
// the action executes, and may set `effect = "deny"`. This plugin delegates the
// policy to `server/shell_scope.py`, which reuses the OSS-001 scope store
// (`server/data/scope/*.json`) and matching semantics. It never upgrades an
// `ask` to `allow`; it only refuses.
//
// Fail closed: if the checker is missing, times out, crashes, returns invalid
// JSON, or the project directory is unknown, the shell command is denied.

import { spawnSync } from "node:child_process"
import { existsSync } from "node:fs"
import { join } from "node:path"

const TIMEOUT_MS = 20_000

function pythonFor(project) {
  const venv = join(project, "server", "venv", "bin", "python")
  if (existsSync(venv)) return venv
  return process.env.SCOPE_GUARD_PYTHON || "python3"
}

function deny(event, message) {
  event.effect = "deny"
  event.message = `scope-guard: ${message}`
}

export default {
  id: "scope-guard",
  async setup(ctx) {
    const project = ctx.location?.directory || ctx.location?.project?.directory || ""
    const checker = project ? join(project, "server", "shell_scope.py") : ""
    const python = project ? pythonFor(project) : ""

    await ctx.permission.hook("evaluate", async (event) => {
      if (event.action !== "shell") return
      if (event.effect === "deny") return

      if (!project || !checker) {
        deny(event, "cannot locate the project directory — refusing to run a shell command")
        return
      }
      if (!existsSync(checker)) {
        deny(event, `scope checker missing at ${checker} — refusing to run a shell command`)
        return
      }
      if (!Array.isArray(event.resources) || event.resources.length === 0) {
        deny(event, "no shell resource to validate — refusing to run")
        return
      }

      let payload
      try {
        payload = JSON.stringify({ project, commands: event.resources })
      } catch (error) {
        deny(event, `cannot serialize the shell command: ${error.message}`)
        return
      }

      const result = spawnSync(python, [checker, "--check"], {
        input: payload,
        encoding: "utf8",
        timeout: TIMEOUT_MS,
        maxBuffer: 1024 * 1024,
        env: process.env,
      })

      let verdict = null
      try {
        verdict = JSON.parse(result.stdout || "")
      } catch {
        verdict = null
      }

      if (result.error) {
        deny(event, `scope checker could not run (${result.error.message}) — refusing to run`)
        return
      }
      if (result.status === 0 && verdict && verdict.allow === true) {
        return
      }
      const reason =
        (verdict && typeof verdict.reason === "string" && verdict.reason) ||
        (result.stderr || "").trim() ||
        `scope checker exited ${result.status}`
      deny(event, reason)
    })
  },
}
