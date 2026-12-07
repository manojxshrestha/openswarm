#!/usr/bin/env bash
# OSS-003 regression suite.
#
# 1. Frontmatter invariants: every agent keeps `read: allow` / `edit: deny`, and
#    the Bash-capable agents are not silently stripped of Bash (the fix is an
#    execution-boundary plugin, not a capability removal).
# 2. Execution-boundary test: the real scope-guard plugin is driven through its
#    permission-evaluate hook; denied commands are never executed, so local mock
#    servers (127.0.0.1 in scope, 127.0.0.2 out of scope) stay untouched.
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT" || exit 1

fails=0
ok() { echo "ok: $1"; }
bad() { echo "FAIL: $1"; fails=$((fails + 1)); }

agents_dir=".opencode/agents"
[ -d "$agents_dir" ] || { echo "FAIL: $agents_dir missing"; exit 1; }

total=$(find "$agents_dir" -maxdepth 1 -type f -name '*.md' | wc -l | tr -d ' ')
bash_allow=$(grep -rlE '^[[:space:]]*bash:[[:space:]]*allow' "$agents_dir"/*.md | wc -l | tr -d ' ')
bash_deny=$(grep -rlE '^[[:space:]]*bash:[[:space:]]*deny' "$agents_dir"/*.md | wc -l | tr -d ' ')
read_allow=$(grep -rlE '^[[:space:]]*read:[[:space:]]*allow' "$agents_dir"/*.md | wc -l | tr -d ' ')
edit_deny=$(grep -rlE '^[[:space:]]*edit:[[:space:]]*deny' "$agents_dir"/*.md | wc -l | tr -d ' ')

[ "$total" -eq 146 ] && ok "146 agents inspected" || bad "agent count is $total (expected 146)"
[ "$bash_allow" -eq 92 ] && ok "92 agents keep bash: allow" || bad "bash: allow count is $bash_allow (expected 92)"
[ "$bash_deny" -eq 54 ] && ok "54 agents keep bash: deny" || bad "bash: deny count is $bash_deny (expected 54)"
[ "$read_allow" -eq "$total" ] && ok "read: allow preserved for every agent" || bad "read: allow missing on some agents"
[ "$edit_deny" -eq "$total" ] && ok "edit: deny preserved for every agent" || bad "edit: deny missing on some agents"

[ -f ".opencode/plugins/scope-guard/server.js" ] \
  && ok "scope-guard plugin present" || bad "scope-guard plugin missing"
[ -f "server/shell_scope.py" ] \
  && ok "shell_scope policy module present" || bad "shell_scope policy module missing"

if command -v node >/dev/null 2>&1; then
  if node scripts/tests/test-agent-scope-plugin.mjs; then
    ok "execution-boundary scope enforcement"
  else
    bad "execution-boundary scope enforcement"
  fi
else
  bad "node is required for the execution-boundary test"
fi

if [ "$fails" -ne 0 ]; then
  echo "FAIL: $fails OSS-003 check(s) failed"
  exit 1
fi
echo "PASS: OSS-003 agent scope enforcement"
