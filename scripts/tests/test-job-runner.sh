#!/usr/bin/env bash
# =============================================================================
# Regression test: job.sh — bounded command runner for AI-driven execution
#
# Covers: success / failure / start_failed classification, separate stdout and
# stderr capture, bounded completion summary, tail / logs helpers, duplicate
# name refusal, process-group termination, wrapper signal forwarding,
# orphaned and stale job detection, and jobs-root resolution.
#
# All jobs are local (bash / sleep / seq only). No network. Exit 0 = pass.
# =============================================================================
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
JOB="$REPO_ROOT/scripts/tools/job.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK" 2>/dev/null || true' EXIT

export RECON_BASE="$WORK/recon"
export JOBS_DIR="$WORK/jobs"
mkdir -p "$RECON_BASE" "$JOBS_DIR"

fail=0
pass() { echo "ok: $*"; }
bad()  { echo "FAIL: $*"; fail=1; }

# Find the newest job directory whose meta.json .name equals $1.
job_dir_by_name() {
    local name="$1" d
    for d in $(ls -1d "$JOBS_DIR"/jb-*/ 2>/dev/null | sort -r); do
        [ -f "$d/meta.json" ] || continue
        if [ "$(jq -r '.name // empty' "$d/meta.json" 2>/dev/null)" = "$name" ]; then
            printf '%s\n' "${d%/}"
            return 0
        fi
    done
    return 1
}

wait_meta_field() { # dir jq-filter expected [tries]
    local d="$1" f="$2" exp="$3" n="${4:-100}" i=0 v
    while [ "$i" -lt "$n" ]; do
        v="$(jq -r "$f" "$d/meta.json" 2>/dev/null || true)"
        [ "$v" = "$exp" ] && return 0
        sleep 0.05
        i=$((i + 1))
    done
    return 1
}

wait_pgid() { # dir [tries]
    local d="$1" n="${2:-100}" i=0
    while [ "$i" -lt "$n" ]; do
        [ -n "$(jq -r '.pgid // empty' "$d/meta.json" 2>/dev/null || true)" ] && return 0
        sleep 0.05
        i=$((i + 1))
    done
    return 1
}

wait_named_dir() { # name [tries] -> prints dir
    local name="$1" n="${2:-100}" i=0 d
    while [ "$i" -lt "$n" ]; do
        d="$(job_dir_by_name "$name" 2>/dev/null || true)"
        if [ -n "$d" ] && wait_pgid "$d" 5; then
            printf '%s\n' "$d"
            return 0
        fi
        sleep 0.05
        i=$((i + 1))
    done
    return 1
}

# ── 1. success: separate streams, exit 0, summary facts ────────────────────
sum_out="$(bash "$JOB" run --name t-ok -- bash -c 'echo stdout-line; echo stderr-line >&2' 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && pass "run success exits 0" || bad "run success exit=$rc"
d="$(job_dir_by_name t-ok)"
[ -n "$d" ] && pass "success job dir created" || bad "success job dir missing"
[ "$(jq -r '.status' "$d/meta.json")" = "completed" ] && pass "success status=completed" || bad "success status=$(jq -r '.status' "$d/meta.json")"
[ "$(jq -r '.exit_code' "$d/meta.json")" = "0" ] && pass "success exit_code=0" || bad "success exit_code wrong"
grep -qx 'stdout-line' "$d/stdout.log" && ! grep -q 'stderr-line' "$d/stdout.log" && pass "stdout separate from stderr" || bad "stdout stream polluted"
grep -qx 'stderr-line' "$d/stderr.log" && ! grep -q 'stdout-line' "$d/stderr.log" && pass "stderr separate from stdout" || bad "stderr stream polluted"
case "$sum_out" in *"state=completed exit=0"*) pass "summary carries state and exit" ;; *) bad "summary missing state/exit: $sum_out" ;; esac
case "$sum_out" in *"[job] stdout: 12B/1L  stderr: 12B/1L"*) pass "summary carries sizes" ;; *) bad "summary size line wrong" ;; esac
[ "$(jq -r '.pid' "$d/meta.json")" = "$(jq -r '.pgid' "$d/meta.json")" ] && pass "child pid == pgid (own group)" || bad "child not group leader"

# ── 2. failure: non-zero exit propagated and classified ─────────────────────
sum_out="$(bash "$JOB" run --name t-fail -- bash -c 'echo boom >&2; exit 7' 2>&1)"; rc=$?
[ "$rc" -eq 7 ] && pass "failed run propagates exit 7" || bad "failed run exit=$rc"
d="$(job_dir_by_name t-fail)"
[ "$(jq -r '.status' "$d/meta.json")" = "failed" ] && pass "failure status=failed" || bad "failure status wrong"
[ "$(jq -r '.exit_code' "$d/meta.json")" = "7" ] && pass "failure exit_code=7" || bad "failure exit_code wrong"
case "$sum_out" in *"state=failed exit=7"*) pass "summary carries failure" ;; *) bad "failure summary wrong" ;; esac
grep -q 'boom' "$d/stderr.log" && pass "failure stderr captured" || bad "failure stderr missing"

# ── 3. start_failed: unresolvable command ───────────────────────────────────
sum_out="$(bash "$JOB" run --name t-startfail -- /nonexistent/definitely-not-a-cmd 2>&1)"; rc=$?
[ "$rc" -eq 127 ] && pass "start_failed exits 127" || bad "start_failed exit=$rc"
d="$(job_dir_by_name t-startfail)"
[ "$(jq -r '.status' "$d/meta.json")" = "start_failed" ] && pass "start_failed status recorded" || bad "start_failed status wrong"
case "$(jq -r '.error' "$d/meta.json")" in *"command not found"*) pass "start_failed error names the command" ;; *) bad "start_failed error missing" ;; esac
case "$sum_out" in *"state=start_failed"*) pass "start_failed summary" ;; *) bad "start_failed summary wrong" ;; esac

# ── 4. --shell and --cwd ────────────────────────────────────────────────────
mkdir -p "$WORK/cwd"
sum_out="$(bash "$JOB" run --name t-shell --cwd "$WORK/cwd" --shell -- 'pwd; echo err-line >&2' 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && pass "shell-mode run exits 0" || bad "shell-mode exit=$rc"
d="$(job_dir_by_name t-shell)"
expected="$(cd "$WORK/cwd" && pwd)"
[ "$(cat "$d/stdout.log")" = "$expected" ] && pass "--cwd applied" || bad "--cwd wrong: $(cat "$d/stdout.log")"
grep -qx 'err-line' "$d/stderr.log" && pass "--shell parses redirection" || bad "--shell stderr missing"
[ "$(jq -r '.cwd' "$d/meta.json")" = "$expected" ] && pass "meta cwd recorded" || bad "meta cwd wrong"

# ── 5. duplicate name refusal + stop kills the process group ───────────────
bash "$JOB" run --name t-long -- bash -c 'sleep 30 & echo child=$!; wait' > "$WORK/long.out" 2>&1 &
wpid=$!
d="$(wait_named_dir t-long)" || bad "long job did not start"
[ -n "$d" ] && pass "long job running (pgid recorded)" || true
dup_out="$(bash "$JOB" run --name t-long -- true 2>&1)"; drc=$?
[ "$drc" -eq 75 ] && pass "duplicate --name refused with 75" || bad "duplicate exit=$drc"
case "$dup_out" in *"refusing duplicate"*) pass "duplicate message explains refusal" ;; *) bad "duplicate message missing" ;; esac
jid="$(basename "$d")"
run_list="$(bash "$JOB" list --running 2>&1)"
case "$run_list" in *"t-long"*"running"*) pass "list --running shows active job" ;; *) bad "list --running missed job" ;; esac
bash "$JOB" stop "$jid" > "$WORK/stop.out" 2>&1; src=$?
[ "$src" -eq 0 ] && pass "stop exits 0" || bad "stop exit=$src"
wait "$wpid"; wrc=$?
[ "$wrc" -ne 0 ] && pass "cancelled wrapper exits non-zero ($wrc)" || bad "cancelled wrapper exited 0"
[ "$(jq -r '.status' "$d/meta.json")" = "cancelled" ] && pass "stop marks cancelled" || bad "stop status=$(jq -r '.status' "$d/meta.json")"
[ "$(jq -r '.cancelled_by' "$d/meta.json")" = "user" ] && pass "cancelled_by=user recorded" || bad "cancelled_by wrong"
PG="$(jq -r '.pgid' "$d/meta.json")"
if kill -0 -- "-$PG" 2>/dev/null; then bad "process group $PG survived stop"; else pass "process group killed (children included)"; fi
grep -q 'state=cancelled' "$WORK/long.out" && pass "cancelled summary delivered" || bad "cancelled summary missing"
grep -q 'child=' "$d/stdout.log" && pass "grandchild stdout captured" || bad "grandchild stdout missing"

# ── 6. stop --signal KILL ───────────────────────────────────────────────────
bash "$JOB" run --name t-kill -- bash -c 'sleep 30' > "$WORK/kill.out" 2>&1 &
wpid=$!
d="$(wait_named_dir t-kill)" || bad "kill-test job did not start"
jid="$(basename "$d")"
bash "$JOB" stop "$jid" --signal KILL > "$WORK/stopkill.out" 2>&1
wait "$wpid"; wrc=$?
[ "$wrc" -ne 0 ] && pass "KILL stop exits non-zero" || bad "KILL stop wrapper exited 0"
[ "$(jq -r '.status' "$d/meta.json")" = "cancelled" ] && pass "KILL stop marks cancelled" || bad "KILL stop status wrong"
[ "$(jq -r '.signal' "$d/meta.json")" = "SIGKILL" ] && pass "KILL stop records SIGKILL" || bad "KILL stop signal=$(jq -r '.signal' "$d/meta.json")"
PG="$(jq -r '.pgid' "$d/meta.json")"
kill -0 -- "-$PG" 2>/dev/null && bad "group survived SIGKILL" || pass "group gone after SIGKILL"

# ── 7. wrapper TERM forwarding ──────────────────────────────────────────────
bash "$JOB" run --name t-sig -- bash -c 'sleep 30' > "$WORK/sig.out" 2>&1 &
wpid=$!
d="$(wait_named_dir t-sig)" || bad "signal-test job did not start"
kill -TERM "$wpid" 2>/dev/null || true
wait "$wpid"; wrc=$?
[ "$wrc" -ne 0 ] && pass "TERM to wrapper ends job" || bad "TERM wrapper exit 0"
[ "$(jq -r '.status' "$d/meta.json")" = "cancelled" ] && pass "wrapper TERM marks cancelled" || bad "wrapper TERM status=$(jq -r '.status' "$d/meta.json")"
[ "$(jq -r '.cancelled_by' "$d/meta.json")" = "signal" ] && pass "cancelled_by=signal" || bad "cancelled_by wrong: $(jq -r '.cancelled_by' "$d/meta.json")"
PG="$(jq -r '.pgid' "$d/meta.json")"
kill -0 -- "-$PG" 2>/dev/null && bad "group survived wrapper TERM" || pass "wrapper TERM cleaned the group"

# ── 8. large output stays out of context; bounded summary ───────────────────
sum_out="$(bash "$JOB" run --name t-big -- bash -c 'seq 1 2500; echo -n MID; echo DLE_SENTINEL_ZZZ; seq 1 2500; seq 1 200 >&2' 2>&1)"; rc=$?
[ "$rc" -eq 0 ] && pass "large-output run exits 0" || bad "large-output exit=$rc"
d="$(job_dir_by_name t-big)"
jbytes="$(printf '%s' "$sum_out" | wc -c | tr -d ' ')"
[ "$jbytes" -le 4096 ] && pass "summary bounded (${jbytes}B <= 4096B)" || bad "summary too large (${jbytes}B)"
sbytes="$(wc -c < "$d/summary.txt" | tr -d ' ')"
[ "$sbytes" -le 4096 ] && pass "saved summary bounded (${sbytes}B)" || bad "saved summary too large (${sbytes}B)"
case "$sum_out" in *MIDDLE_SENTINEL_ZZZ*) bad "middle output leaked into summary" ;; *) pass "middle output absent from summary" ;; esac
grep -q 'MIDDLE_SENTINEL_ZZZ' "$d/stdout.log" && pass "full stdout saved to file" || bad "middle output missing from file"
[ "$(wc -l < "$d/stdout.log" | tr -d ' ')" = "5001" ] && pass "stdout.log has all 5001 lines" || bad "stdout.log line count wrong"
[ "$(wc -l < "$d/stderr.log" | tr -d ' ')" = "200" ] && pass "stderr.log has all 200 lines" || bad "stderr.log line count wrong"
[ "$(jq -r '.stdout_lines' "$d/meta.json")" = "5001" ] && pass "meta stdout_lines=5001" || bad "meta stdout_lines wrong"
[ "$(jq -r '.stderr_lines' "$d/meta.json")" = "200" ] && pass "meta stderr_lines=200" || bad "meta stderr_lines wrong"
jid="$(basename "$d")"
tail_out="$(bash "$JOB" tail "$jid" -n 3)"
[ "$tail_out" = "$(printf '2498\n2499\n2500')" ] && pass "tail -n 3 returns last stdout lines" || bad "tail stdout wrong: $tail_out"
tail_err="$(bash "$JOB" tail "$jid" --err -n 2)"
[ "$tail_err" = "$(printf '199\n200')" ] && pass "tail --err -n 2 returns last stderr lines" || bad "tail stderr wrong: $tail_err"
logs_out="$(bash "$JOB" logs "$jid")"
case "$logs_out" in *"$d/stdout.log"*"$d/stderr.log"*) pass "logs prints paths" ;; *) bad "logs output wrong" ;; esac
case "$logs_out" in *DLE_SENTINEL_ZZZ*) bad "logs leaked content" ;; *) pass "logs does not print content" ;; esac
bigsum="$(bash "$JOB" tail "$jid" -n 500 --bytes 60)"
case "$bigsum" in *"truncated at 60 bytes"*) pass "tail --bytes caps output" ;; *) bad "tail --bytes not capped: $bigsum" ;; esac

# ── 9. stale job detection (no live wrapper, no live process) ───────────────
sd="$JOBS_DIR/jb-20270101-000000-stale-0000"
mkdir -p "$sd"
jq -n --arg o "$sd/stdout.log" --arg e "$sd/stderr.log" --arg s "$sd/summary.txt" \
  '{job_id:"jb-20270101-000000-stale-0000", name:"t-stale", label:"", command:["true"], command_string:"true", cwd:"/", stdout:$o, stderr:$e, summary:$s, status:"running", wrapper_pid:2147483000, pid:2147483000, pgid:2147483000, started_at:"2027-01-01T00:00:00Z", started_epoch:0, exit_code:null, signal:""}' > "$sd/meta.json"
stale_out="$(bash "$JOB" status jb-20270101-000000-stale-0000 2>&1)"
case "$stale_out" in *"state:   stale"*) pass "stale job detected" ;; *) bad "stale job not detected: $stale_out" ;; esac
run_list="$(bash "$JOB" list --running 2>&1)"
case "$run_list" in *t-stale*) bad "stale job listed as running" ;; *) pass "stale job excluded from list --running" ;; esac

# ── 10. orphaned job (wrapper gone, process group alive) + stop recovery ────
setsid sleep 60 &
spid=$!
pgid="$(ps -o pgid= -p "$spid" 2>/dev/null | tr -d ' ')"
[ -n "$pgid" ] || pgid="$spid"
od="$JOBS_DIR/jb-20270101-000001-orphan-0001"
mkdir -p "$od"
jq -n --arg o "$od/stdout.log" --arg e "$od/stderr.log" --arg s "$od/summary.txt" --argjson pg "$pgid" \
  '{job_id:"jb-20270101-000001-orphan-0001", name:"t-orphan", label:"", command:["sleep","60"], command_string:"sleep 60", cwd:"/", stdout:$o, stderr:$e, summary:$s, status:"running", wrapper_pid:2147483000, pid:$pg, pgid:$pg, started_at:"2027-01-01T00:00:00Z", started_epoch:0, exit_code:null, signal:""}' > "$od/meta.json"
orph_out="$(bash "$JOB" status jb-20270101-000001-orphan-0001 2>&1)"
case "$orph_out" in *"state:   orphaned"*) pass "orphaned job detected" ;; *) bad "orphaned job not detected: $orph_out" ;; esac
bash "$JOB" stop jb-20270101-000001-orphan-0001 > "$WORK/orphstop.out" 2>&1
[ "$(jq -r '.status' "$od/meta.json")" = "cancelled" ] && pass "orphaned job stop marks cancelled" || bad "orphan stop status=$(jq -r '.status' "$od/meta.json")"
if kill -0 -- "-$pgid" 2>/dev/null; then bad "orphaned process group survived stop"; else pass "orphaned process group killed"; fi
[ "$(jq -r '.cancelled_by' "$od/meta.json")" = "user" ] && pass "orphan stop records cancelled_by=user" || bad "orphan cancelled_by wrong"

# ── 11. jobs-root resolution: --domain and --jobs-dir precedence ────────────
( unset JOBS_DIR; bash "$JOB" run --domain dom.test --name t-dom -- true >/dev/null 2>&1 )
if ls "$RECON_BASE"/dom.test/jobs/jb-*/meta.json >/dev/null 2>&1; then
    pass "--domain stores under RECON_BASE/dom.test/jobs"
else
    bad "--domain path wrong"
fi
( unset JOBS_DIR; bash "$JOB" run --domain dom.test --jobs-dir "$WORK/custom-jobs" --name t-dir -- true >/dev/null 2>&1 )
if ls "$WORK"/custom-jobs/jb-*/meta.json >/dev/null 2>&1; then
    pass "--jobs-dir overrides --domain"
else
    bad "--jobs-dir override failed"
fi

# ── 12. status --all and usage errors ───────────────────────────────────────
all_out="$(bash "$JOB" status --all 2>&1)"
case "$all_out" in *"JOB_ID"*"t-ok"*) pass "status --all lists jobs" ;; *) bad "status --all wrong" ;; esac
bash "$JOB" run --name t-bad -- 2>/dev/null; urc=$?
[ "$urc" -eq 64 ] && pass "missing command exits 64" || bad "usage exit=$urc"
bash "$JOB" status jb-does-not-exist >/dev/null 2>&1; nrc=$?
[ "$nrc" -eq 65 ] && pass "unknown job exits 65" || bad "missing job exit=$nrc"

# ── cleanup any stragglers from failed subtests ─────────────────────────────
pkill -f 'sleep 60' 2>/dev/null || true

echo
if [ "$fail" -eq 0 ]; then
    echo "PASS: all job-runner checks passed"
    exit 0
else
    echo "FAIL: one or more job-runner checks failed"
    exit 1
fi
