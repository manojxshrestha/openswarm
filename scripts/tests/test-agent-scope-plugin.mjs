// OSS-003 execution-boundary regression test.
//
// Loads the real `.opencode/plugins/scope-guard` plugin, drives its
// `permission.hook("evaluate")` handler exactly as OpenCode does, and — only
// when the plugin *allows* the command — executes it with a stub `curl` that
// hits a local mock server. A denied command is never executed, so the mock
// server hit counter is the proof that the request did not reach the target.
//
// No public network is contacted: both mock servers bind to loopback
// (127.0.0.1 in scope, 127.0.0.2 out of scope).

import assert from "node:assert/strict"
import { spawn } from "node:child_process"
import { createServer } from "node:http"
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs"
import { tmpdir } from "node:os"
import { dirname, join } from "node:path"
import { fileURLToPath } from "node:url"

const here = dirname(fileURLToPath(import.meta.url))
const repo = dirname(dirname(here))
const failures = []

function ok(message) {
  console.log(`ok: ${message}`)
}

function fail(message) {
  failures.push(message)
  console.error(`FAIL: ${message}`)
}

function listen(server, host) {
  return new Promise((resolve) => server.listen(0, host, () => resolve(server.address().port)))
}

function makeProject(root) {
  mkdirSync(join(root, "server", "data", "scope"), { recursive: true })
  mkdirSync(join(root, "scripts", "tools"), { recursive: true })
  copyFileSync(join(repo, "server", "shell_scope.py"), join(root, "server", "shell_scope.py"))
  copyFileSync(
    join(repo, "server", "scope_enforcement.py"),
    join(root, "server", "scope_enforcement.py"),
  )
  writeFileSync(
    join(root, "server", "data", "scope", "eng.json"),
    JSON.stringify([{ domain: "127.0.0.1", eligibility: "eligible" }]),
  )
  writeFileSync(
    join(root, "scripts", "tools", "mock-guard.sh"),
    '#!/bin/sh\nexec curl "$@"\n',
    { mode: 0o755 },
  )
}

async function main() {
  const root = mkdtempSync(join(tmpdir(), "oss003-"))
  const project = join(root, "project")
  const bare = join(root, "bare")
  const bin = join(root, "bin")
  const curlLog = join(root, "curl.log")
  mkdirSync(project, { recursive: true })
  mkdirSync(bare, { recursive: true })
  mkdirSync(bin, { recursive: true })
  makeProject(project)
  mkdirSync(join(bare, "server"), { recursive: true })
  copyFileSync(join(repo, "server", "shell_scope.py"), join(bare, "server", "shell_scope.py"))
  copyFileSync(
    join(repo, "server", "scope_enforcement.py"),
    join(bare, "server", "scope_enforcement.py"),
  )
  writeFileSync(curlLog, "")
  // Stub curl: record every invocation, then perform the real loopback request.
  writeFileSync(
    join(bin, "curl"),
    `#!/bin/sh\nprintf '%s\\n' "$*" >> "$CURL_LOG"\nexec /usr/bin/curl "$@"\n`,
    { mode: 0o755 },
  )

  let inScopeHits = 0
  let outOfScopeHits = 0
  const inScopeServer = createServer((req, res) => {
    inScopeHits += 1
    res.writeHead(200).end("in-scope")
  })
  const outOfScopeServer = createServer((req, res) => {
    outOfScopeHits += 1
    res.writeHead(200).end("out-of-scope")
  })

  try {
    const inPort = await listen(inScopeServer, "127.0.0.1")
    const outPort = await listen(outOfScopeServer, "127.0.0.2")
    const inUrl = `http://127.0.0.1:${inPort}`
    const outUrl = `http://127.0.0.2:${outPort}`

    const pluginSource = readFileSync(
      join(repo, ".opencode", "plugins", "scope-guard", "server.js"),
      "utf8",
    )
    const pluginUrl =
      "data:text/javascript;base64," + Buffer.from(pluginSource).toString("base64")
    const plugin = (await import(pluginUrl)).default
    assert.equal(plugin.id, "scope-guard")

    let handler = null
    const ctx = {
      location: { directory: project },
      permission: {
        hook: async (name, callback) => {
          if (name === "evaluate") handler = callback
        },
      },
    }
    await plugin.setup(ctx)
    if (typeof handler !== "function") throw new Error("plugin did not register an evaluate hook")

    const env = {
      ...process.env,
      PATH: `${bin}:${process.env.PATH}`,
      CURL_LOG: curlLog,
    }

    async function decide(command, effect = "allow", override = {}) {
      const event = {
        action: "shell",
        effect,
        resources: [command],
        sessionID: "ses_oss003",
        agent: "hunt-xss",
        ...override,
      }
      await handler(event)
      return event
    }

    function execute(command) {
      return new Promise((resolve) => {
        const child = spawn("bash", ["-c", command], { cwd: project, env })
        let stderr = ""
        child.stderr.on("data", (chunk) => {
          stderr += chunk
        })
        child.stdout.resume()
        const timer = setTimeout(() => child.kill("SIGKILL"), 10_000)
        child.on("close", (code) => {
          clearTimeout(timer)
          resolve({ status: code, stderr })
        })
      })
    }

    // 1. In-scope operation succeeds end-to-end.
    {
      const command = `curl -s ${inUrl}/in`
      const event = await decide(command)
      if (event.effect === "deny") {
        fail(`in-scope command was denied: ${event.message}`)
      } else {
        const run = await execute(command)
        if (inScopeHits === 1) ok("in-scope agent curl reaches the mock server")
        else
          fail(
            `in-scope mock server hits = ${inScopeHits}, expected 1 ` +
              `(exit=${run.status}, stderr=${(run.stderr || "").trim()}, ` +
              `curlLog=${readFileSync(curlLog, "utf8").trim()})`,
          )
      }
    }

    // 2. Out-of-scope operation is blocked before reaching the mock server.
    {
      const before = outOfScopeHits
      const event = await decide(`curl -s ${outUrl}/out`)
      if (event.effect !== "deny") fail("out-of-scope agent curl was NOT denied")
      else if (!/out-of-scope/.test(event.message)) fail(`deny message missing reason: ${event.message}`)
      else if (outOfScopeHits !== before) fail("denied request still reached the mock server")
      else ok("out-of-scope agent curl is denied and never reaches the mock server")
    }

    // 3. Missing scope fails closed.
    {
      const before = inScopeHits
      const ctxBare = {
        location: { directory: bare },
        permission: {
          hook: async (name, callback) => {
            if (name === "evaluate") handler = callback
          },
        },
      }
      await plugin.setup(ctxBare)
      const missing = await decide(`curl -s ${inUrl}/missing-scope`)
      if (missing.effect !== "deny") fail("missing scope did not fail closed")
      else if (!/no registered engagement scope/i.test(missing.message)) {
        fail(`missing-scope message unclear: ${missing.message}`)
      } else if (inScopeHits !== before) fail("missing-scope command reached the mock server")
      else ok("missing scope is denied before any request")

      // Restore the real project hook for the remaining checks.
      await plugin.setup(ctx)
    }

    // 4. Direct and alternate execution forms are covered.
    for (const [label, command] of [
      ["bash -c", `bash -c "curl -s ${outUrl}/nested"`],
      ["sh -c", `sh -c "curl -s ${outUrl}/nested"`],
      ["sudo-like wrapper", `env curl -s ${outUrl}/wrapper`],
      ["substitution", `echo $(curl -s ${outUrl}/subst)`],
    ]) {
      const before = outOfScopeHits
      const event = await decide(command)
      if (event.effect !== "deny") fail(`${label} bypass was NOT denied`)
      else if (outOfScopeHits !== before) fail(`${label} bypass reached the mock server`)
      else ok(`${label} bypass is denied before the request`)
    }

    // 5. Guarded project scripts still run (they enforce scope themselves).
    {
      const before = inScopeHits
      const command = `bash scripts/tools/mock-guard.sh ${inUrl}/guarded`
      const event = await decide(command)
      if (event.effect === "deny") {
        fail(`guarded script invocation was denied: ${event.message}`)
      } else {
        const run = await execute(command)
        if (inScopeHits === before + 1) ok("guarded project script still works")
        else
          fail(
            `guarded script hits = ${inScopeHits - before}, expected 1 ` +
              `(exit=${run.status}, stderr=${(run.stderr || "").trim()})`,
          )
      }
    }

    // 6. Local commands and `ask` decisions are untouched.
    {
      const local = await decide("echo hello")
      if (local.effect === "deny") fail("local command was denied")
      else ok("local command is allowed")

      const ask = await decide(`curl -s ${inUrl}/ask`, "ask")
      if (ask.effect !== "ask") fail(`plugin changed an in-scope 'ask' to '${ask.effect}'`)
      else ok("plugin never upgrades an 'ask' decision")
    }
  } finally {
    inScopeServer.close()
    outOfScopeServer.close()
    rmSync(root, { recursive: true, force: true })
  }

  if (failures.length) {
    console.error(`FAIL: ${failures.length} OSS-003 execution-boundary check(s) failed`)
    process.exit(1)
  }
  console.log("PASS: agent shell scope enforcement (execution boundary)")
}

main().catch((error) => {
  console.error(`FAIL: ${error.stack || error}`)
  process.exit(1)
})
