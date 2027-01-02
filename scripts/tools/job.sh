#!/usr/bin/env bash
# =============================================================================
# job.sh — bounded, token-efficient wrapper for AI-driven command execution
#
# Wraps a command so that the AI can launch it through the shell tool's
# background execution and receive a small, deterministic completion summary
# instead of raw output. Full stdout and stderr are kept in separate files.
#
# Reuses (does not replace) the host shell's native background execution,
# completion notification and automatic AI continuation:
#   - launch:   shell tool with background=true (or foreground for short work)
#   - notify:   the host returns the summary and resumes the AI on completion
#   - cancel:   host cancel id / `job.sh stop <id>`
#
# Usage:
#   job.sh run [opts] -- <command> [args...]
#   job.sh status [<job-id> | --all]
#   job.sh list [--running]
#   job.sh tail <job-id> [--err] [-n LINES] [--bytes N]
#   job.sh logs <job-id>
#   job.sh stop <job-id> [--signal TERM|KILL|INT] [--grace SECONDS]
#
# Run options:
#   --name NAME       logical name; enforces single active instance (exit 75)
#   --label TEXT      free-form label for humans
#   --cwd DIR         working directory (default: invocation directory)
#   --shell           treat the single argument after -- as a shell string
#   --tail N          stdout tail lines in completion summary (default 10; 0 off)
#   --tail-err N      stderr tail lines in completion summary (default 5; 0 off)
#
# Shared options (any subcommand):
#   --domain DOMAIN   store jobs under $RECON_BASE/<domain>/jobs
#   --jobs-dir DIR    explicit jobs root (wins over every other rule)
#   JOBS_DIR env      default jobs root
#   default           $RECON_BASE/_jobs
#
# Exit codes:
#   run:        the child's exit status (0 = success), 127 = command not found
#   duplicate:  75 (named job already active)
#   usage:      64
#   not found:  65
#   status/list/logs/tail/stop: 0 on success
# =============================================================================
set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CALLER_PWD="$PWD"
# shellcheck source=/dev/null
source "$SCRIPT_DIR/_env.sh"

G_DOMAIN=""
G_JOBS_DIR=""
MAX_TAIL_BYTES="${JOB_MAX_TAIL_BYTES:-32768}"
SUMMARY_STDOUT_CAP=1200
SUMMARY_STDERR_CAP=800

usage() {
    cat <<'EOF'
job.sh — bounded wrapper for AI-driven command execution

Subcommands:
  run [opts] -- <cmd> [args...]   launch detached, capture logs, print bounded summary
  status [<id> | --all]           show one job (default: newest) or table of all
  list [--running]                table of jobs (optionally active only)
  tail <id> [--err] [-n N]        bounded tail of stdout (default) or stderr
  logs <id>                       print log file paths and sizes (never content)
  stop <id> [--signal TERM|KILL] [--grace S]   stop the process group

run options:
  --name NAME      logical name; refuses a second active job with the same name (exit 75)
  --label TEXT     human label
  --cwd DIR        working directory (default: current directory)
  --shell          the single argument after -- is a shell string (bash -c)
  --tail N         stdout tail lines in the summary (default 10; 0 disables)
  --tail-err N     stderr tail lines in the summary (default 5; 0 disables)

shared options (any subcommand):
  --domain DOMAIN  store under $RECON_BASE/<domain>/jobs
  --jobs-dir DIR   explicit jobs root
  JOBS_DIR env     default jobs root (else $RECON_BASE/_jobs)

typical use from the shell tool:
  background=true, command:
    scripts/tools/job.sh run --name <name> -- <command...>

  the tool returns a shell id immediately; on completion it delivers the summary
  below and resumes the assistant:

    [job] jb-... name=<name> state=completed exit=0 duration=12s
    [job] cmd: <command...>
    [job] stdout: 123B/4L  stderr: 0B/0L
    [job] logs: stdout=<path> stderr=<path>
    [job] next: job.sh status <id> | job.sh tail <id> [-n N] [--err] | job.sh stop <id>

job states:
  running     wrapper alive; command executing
  completed   exit code 0
  failed      non-zero exit code (exit_code recorded)
  signalled   terminated by a signal (signal recorded, e.g. SIGTERM)
  cancelled   stopped via `job.sh stop` or wrapper signal (STOPPED marker present)
  start_failed  command could not be started (e.g. not found); exit 127
  orphaned*   wrapper gone but process group still alive (visible in status)
  stale*      no live wrapper and no live process, completion record missing

exit codes:
  run        child status (0 success; 127 start_failed)
  queries    0
  duplicate  75
  usage      64
  missing    65
EOF
}

fail() { local code="$1"; shift; printf 'job.sh: error: %s\n' "$*" >&2; exit "$code"; }
die_usage() { fail 64 "$@"; }
die_data() { fail 65 "$@"; }

slugify() {
    local s
    s="$(printf '%s' "${1:-}" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9_-]+/-/g; s/^-+//; s/-+$//' | cut -c1-24)"
    printf '%s' "${s:-cmd}"
}

fmt_dur() {
    local s="${1:-0}"
    case "$s" in ''|*[!0-9]*) printf '%s' "${s}"; return;; esac
    if [ "$s" -lt 60 ]; then
        printf '%ss' "$s"
    else
        printf '%sm%ss' "$((s / 60))" "$((s % 60))"
    fi
}

resolve_jobs_root() {
    if [ -n "${G_JOBS_DIR}" ]; then printf '%s\n' "$G_JOBS_DIR"; return; fi
    if [ -n "${JOBS_DIR:-}" ]; then printf '%s\n' "$JOBS_DIR"; return; fi
    if [ -n "${G_DOMAIN}" ]; then printf '%s\n' "$RECON_BASE/$G_DOMAIN/jobs"; return; fi
    printf '%s\n' "$RECON_BASE/_jobs"
}

json_str_or_null() {
    if [ -n "${1:-}" ]; then jq -n --arg v "$1" '$v'; else printf 'null\n'; fi
}

meta_update() { # <job-dir> <jq-filter> [jq options...]
    local dir="$1" filter="$2"
    shift 2
    local tmp="$dir/.meta.json.$$"
    if jq "$@" "$filter" "$dir/meta.json" > "$tmp" 2>/dev/null; then
        mv -f "$tmp" "$dir/meta.json"
    else
        rm -f "$tmp"
        return 1
    fi
}

pid_alive() { [ -n "${1:-}" ] && [ "${1:-}" != "null" ] && kill -0 "$1" 2>/dev/null; }
pg_alive() { [ -n "${1:-}" ] && [ "${1:-}" != "null" ] && kill -0 -- "-$1" 2>/dev/null; }

effective_state() { # <job-dir> — prints persisted state or running/orphaned/stale
    local dir="$1" st
    [ -f "$dir/meta.json" ] || return 1
    st="$(jq -r '.status // empty' "$dir/meta.json" 2>/dev/null)" || return 1
    if [ "$st" != "running" ]; then printf '%s\n' "$st"; return 0; fi
    local wpid cpid cpgid
    wpid="$(jq -r '.wrapper_pid // empty' "$dir/meta.json")"
    cpid="$(jq -r '.pid // empty' "$dir/meta.json")"
    cpgid="$(jq -r '.pgid // empty' "$dir/meta.json")"
    if pid_alive "$wpid"; then printf 'running\n'; return 0; fi
    if pg_alive "$cpgid" || pid_alive "$cpid"; then printf 'orphaned\n'; return 0; fi
    printf 'stale\n'
}

find_job_dir() { # <jobs-root> <job-id>
    local root="$1" id="$2"
    [ -n "$id" ] || die_data "job id required"
    case "$id" in
        */*|..|.) die_data "invalid job id: $id" ;;
    esac
    if [ -f "$root/$id/meta.json" ]; then printf '%s\n' "$root/$id"; return 0; fi
    die_data "job not found: $id (jobs root: $root)"
}

latest_job_dir() { # <jobs-root>
    local root="$1" d latest="" latest_m=-1 m
    for d in "$root"/jb-*/; do
        [ -f "$d/meta.json" ] || continue
        m="$(stat -c %Y "$d/meta.json" 2>/dev/null || stat -f %m "$d/meta.json" 2>/dev/null || printf '0')"
        if [ "$m" -ge "$latest_m" ]; then latest_m="$m"; latest="${d%/}"; fi
    done
    [ -n "$latest" ] || return 1
    printf '%s\n' "$latest"
}

tail_bounded() { # <file> <lines> <cap-bytes>
    local f="$1" n="$2" cap="$3" out total
    total="$(tail -n "$n" -- "$f" 2>/dev/null | wc -c | tr -d ' ')"
    out="$(tail -n "$n" -- "$f" 2>/dev/null | head -c "$cap")"
    printf '%s' "$out"
    if [ "${total:-0}" -gt "$cap" ]; then
        printf '\n[... output capped at %s bytes — read the log file for more]\n' "$cap"
    else
        printf '\n'
    fi
}

emit_summary() { # <job-dir> <stdout-tail-lines> <stderr-tail-lines>
    local dir="$1" tail_out="$2" tail_err="$3"
    local row jid jname jst jec jsig jdur jout jerr jsum jcmd ob ol eb el
    row="$(jq -r '[.job_id, (.name // ""), .status, ((.exit_code // "")|tostring), (.signal // ""), ((.duration_sec // 0)|tostring), .stdout, .stderr, .summary, .command_string, ((.stdout_bytes // 0)|tostring), ((.stdout_lines // 0)|tostring), ((.stderr_bytes // 0)|tostring), ((.stderr_lines // 0)|tostring)] | map(tostring) | join("\u001f")' "$dir/meta.json")"
    IFS=$'\x1f' read -r jid jname jst jec jsig jdur jout jerr jsum jcmd ob ol eb el <<<"$row"
    [ "$jec" = "null" ] && jec=""
    local hdr="[job] $jid"
    [ -n "$jname" ] && hdr="$hdr name=$jname"
    hdr="$hdr state=$jst"
    [ -n "$jec" ] && hdr="$hdr exit=$jec"
    [ -n "$jsig" ] && hdr="$hdr signal=$jsig"
    hdr="$hdr duration=$(fmt_dur "$jdur")"
    printf '%s\n' "$hdr"
    printf '[job] cmd: %s\n' "$jcmd"
    printf '[job] stdout: %sB/%sL  stderr: %sB/%sL\n' "${ob:-0}" "${ol:-0}" "${eb:-0}" "${el:-0}"
    printf '[job] logs: stdout=%s stderr=%s\n' "$jout" "$jerr"
    printf '[job] next: job.sh status %s | job.sh tail %s [-n N] [--err] | job.sh logs %s\n' "$jid" "$jid" "$jid"
    if [ "$tail_out" -gt 0 ] 2>/dev/null && [ -s "$jout" ]; then
        printf -- '--- stdout tail (last %s line(s) of %s) ---\n' "$tail_out" "${ol:-0}"
        tail_bounded "$jout" "$tail_out" "$SUMMARY_STDOUT_CAP"
    fi
    if [ "$tail_err" -gt 0 ] 2>/dev/null && [ -s "$jerr" ]; then
        printf -- '--- stderr tail (last %s line(s) of %s) ---\n' "$tail_err" "${el:-0}"
        tail_bounded "$jerr" "$tail_err" "$SUMMARY_STDERR_CAP"
    fi
}

cmd_run() {
    local name="" label="" cwd="$CALLER_PWD"
    local tail_out="${JOB_TAIL_OUT:-10}" tail_err="${JOB_TAIL_ERR:-5}"
    local shell_mode=false
    local -a CMD=()

    while [ $# -gt 0 ]; do
        case "$1" in
            --name) [ $# -ge 2 ] || die_usage "--name needs a value"; name="$2"; shift 2 ;;
            --label) [ $# -ge 2 ] || die_usage "--label needs a value"; label="$2"; shift 2 ;;
            --cwd) [ $# -ge 2 ] || die_usage "--cwd needs a value"; cwd="$2"; shift 2 ;;
            --domain) [ $# -ge 2 ] || die_usage "--domain needs a value"; G_DOMAIN="$2"; shift 2 ;;
            --jobs-dir) [ $# -ge 2 ] || die_usage "--jobs-dir needs a value"; G_JOBS_DIR="$2"; shift 2 ;;
            --tail) [ $# -ge 2 ] || die_usage "--tail needs a value"; tail_out="$2"; shift 2 ;;
            --tail-err) [ $# -ge 2 ] || die_usage "--tail-err needs a value"; tail_err="$2"; shift 2 ;;
            --shell) shell_mode=true; shift ;;
            --) shift; CMD=("$@"); break ;;
            -*) die_usage "unknown run option: $1" ;;
            *) die_usage "unexpected argument '$1' — put the command after '--'" ;;
        esac
    done

    case "$tail_out" in ''|*[!0-9]*) die_usage "--tail must be a non-negative integer" ;; esac
    case "$tail_err" in ''|*[!0-9]*) die_usage "--tail-err must be a non-negative integer" ;; esac

    if $shell_mode; then
        [ "${#CMD[@]}" -eq 1 ] || die_usage "--shell expects exactly one command string after '--'"
        CMD=(bash -c "${CMD[0]}")
    fi
    [ "${#CMD[@]}" -gt 0 ] || die_usage "run requires a command after '--'"
    [ -d "$cwd" ] || die_usage "cwd does not exist: $cwd"
    cwd="$(cd "$cwd" && pwd)" || die_usage "cannot resolve cwd: $cwd"

    local jobs_root
    jobs_root="$(resolve_jobs_root)"
    mkdir -p "$jobs_root/.locks" || fail 73 "cannot create jobs root: $jobs_root"
    jobs_root="$(cd "$jobs_root" && pwd)" || fail 73 "cannot resolve jobs root: $jobs_root"

    # ── named-job lock + active duplicate scan ─────────────────────────────
    local lock_fd="" lock_file="" lock_owner=""
    if [ -n "$name" ]; then
        local nslug existing_id="" d st em
        nslug="$(slugify "$name")"
        lock_file="$jobs_root/.locks/$nslug.lock"
        lock_owner="$lock_file.owner"
        for d in "$jobs_root"/jb-*/; do
            [ -f "$d/meta.json" ] || continue
            em="$(jq -r '.name // empty' "$d/meta.json" 2>/dev/null)"
            [ "$em" = "$name" ] || continue
            st="$(effective_state "${d%/}" 2>/dev/null || printf 'unknown')"
            case "$st" in
                running|orphaned) existing_id="$(basename "${d%/}")"; break ;;
            esac
        done
        if [ -n "$existing_id" ]; then
            fail 75 "job name '$name' is already active as $existing_id — refusing duplicate (use a new --name or stop that job)"
        fi
        exec {lock_fd}>"$lock_file" || fail 73 "cannot open lock file: $lock_file"
        if ! flock -n "$lock_fd"; then
            local owner=""
            [ -f "$lock_owner" ] && owner="$(cat "$lock_owner" 2>/dev/null || true)"
            fail 75 "job name '$name' is busy (lock held${owner:+ by $owner}) — refusing duplicate"
        fi
    fi

    # ── job identity + directory ───────────────────────────────────────────
    local ts slug rand id J
    ts="$(date -u +%Y%m%d-%H%M%S)"
    if [ -n "$name" ]; then
        slug="$(slugify "$name")"
    else
        slug="$(slugify "$(basename -- "${CMD[0]}")")"
    fi
    rand="$(printf '%04x' $((RANDOM % 65536)))"
    id="jb-$ts-$slug-$rand"
    J="$jobs_root/$id"
    while ! mkdir "$J" 2>/dev/null; do
        rand="$(printf '%04x' $((RANDOM % 65536)))"
        id="jb-$ts-$slug-$rand"
        J="$jobs_root/$id"
    done
    if [ -n "$lock_fd" ]; then
        printf '%s\n' "$id" > "$lock_owner" 2>/dev/null || true
    fi

    local cmd_json cmd_str host started_epoch started_iso tmpmeta
    cmd_json="$(jq -nc --args '$ARGS.positional' -- "${CMD[@]}")"
    cmd_str="$(printf '%q ' "${CMD[@]}")"
    cmd_str="${cmd_str% }"
    host="$(hostname 2>/dev/null || printf '%s' "${HOSTNAME:-unknown}")"
    started_epoch="$(date -u +%s)"
    started_iso="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

    tmpmeta="$J/.meta.json.init"
    jq -n \
        --arg job_id "$id" --arg name "$name" --arg label "$label" \
        --argjson command "$cmd_json" --arg command_string "$cmd_str" \
        --arg cwd "$cwd" --arg host "$host" \
        --arg started_at "$started_iso" --argjson started_epoch "$started_epoch" \
        --argjson wrapper_pid "$$" \
        --arg stdout "$J/stdout.log" --arg stderr "$J/stderr.log" \
        --arg summary "$J/summary.txt" --arg state_marker "$J/.child.state" \
        '{schema:1, job_id:$job_id, name:$name, label:$label,
          command:$command, command_string:$command_string, cwd:$cwd, host:$host,
          started_at:$started_at, started_epoch:$started_epoch,
          ended_at:null, ended_epoch:null, duration_sec:null,
          wrapper_pid:$wrapper_pid, pid:null, pgid:null,
          status:"running", exit_code:null, signal:null, signal_num:null,
          stdout:$stdout, stderr:$stderr, summary:$summary, state_marker:$state_marker,
          stdout_bytes:null, stdout_lines:null, stderr_bytes:null, stderr_lines:null,
          cancelled_by:null, error:null}' > "$tmpmeta" || fail 73 "cannot write meta for $id"
    mv -f "$tmpmeta" "$J/meta.json"

    # child inherits the wrapper cwd — switch to the requested directory now
    cd "$cwd" || fail 73 "cannot enter cwd: $cwd"

    # ── start failure (command not resolvable) ──────────────────────────────
    local start_err=""
    if [ "${CMD[0]}" != "bash" ] || [ "${CMD[1]:-}" != "-c" ]; then
        if ! command -v "${CMD[0]}" >/dev/null 2>&1; then
            start_err="command not found: ${CMD[0]}"
        fi
    fi
    if [ -n "$start_err" ]; then
        : > "$J/stdout.log"
        printf '%s\n' "$start_err" > "$J/stderr.log"
        local ea_ep ea_iso
        ea_ep="$(date -u +%s)"
        ea_iso="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        meta_update "$J" \
            '.status="start_failed" | .error=$err | .ended_at=$ea | .ended_epoch=$ee | .duration_sec=0 | .stdout_bytes=0 | .stdout_lines=0 | .stderr_bytes=($err|length)+1 | .stderr_lines=1' \
            --arg err "$start_err" --arg ea "$ea_iso" --argjson ee "$ea_ep" || true
        emit_summary "$J" 0 0 > "$J/summary.txt" 2>/dev/null || true
        cat "$J/summary.txt" 2>/dev/null || true
        [ -n "$lock_fd" ] && rm -f "$lock_owner" 2>/dev/null || true
        exit 127
    fi

    # ── launch + traps ──────────────────────────────────────────────────────
    local J_ref="$J"
    local child_pid="" child_pgid="" setsid_pid="" got_signal=""
    on_signal() {
        local sig="$1"
        got_signal="$sig"
        : > "$J_ref/STOPPED" 2>/dev/null || true
        if [ -n "$child_pgid" ]; then
            kill -s "$sig" -- "-$child_pgid" 2>/dev/null || kill -s "$sig" "$child_pid" 2>/dev/null || true
        elif [ -n "$setsid_pid" ]; then
            kill -s "$sig" "$setsid_pid" 2>/dev/null || true
        fi
    }
    trap 'on_signal TERM' TERM
    trap 'on_signal INT' INT

    local state_file="$J/.child.state"
    rm -f "$state_file"

    setsid -w bash -c '
        state="$1"; shift
        pid="$$"
        pg="$(ps -o pgid= -p "$pid" 2>/dev/null | tr -d " ")"
        [ -n "$pg" ] || pg="$pid"
        { printf "%s %s\n" "$pid" "$pg" > "$state.tmp" && mv -f "$state.tmp" "$state"; } 2>/dev/null || printf "%s %s\n" "$pid" "$pg" > "$state"
        exec "$@"
    ' _ "$state_file" "${CMD[@]}" >"$J/stdout.log" 2>"$J/stderr.log" &
    setsid_pid=$!

    local waited=0 cpid="" cpgid=""
    while [ ! -s "$state_file" ] && [ "$waited" -lt 100 ]; do
        sleep 0.05
        waited=$((waited + 1))
    done
    if [ -s "$state_file" ]; then
        read -r cpid cpgid < "$state_file" || true
    fi
    [ -n "$cpid" ] || cpid="$setsid_pid"
    [ -n "$cpgid" ] || cpgid="$cpid"
    child_pid="$cpid"
    child_pgid="$cpgid"
    meta_update "$J" '.pid=$pid | .pgid=$pgid' --argjson pid "$cpid" --argjson pgid "$cpgid" || true

    # ── wait for completion (event-driven by the host; loop only absorbs an interrupted wait) ──
    local rc=0 tries=0
    while :; do
        wait "$setsid_pid" 2>/dev/null
        rc=$?
        if ! kill -0 "$setsid_pid" 2>/dev/null; then break; fi
        tries=$((tries + 1))
        if [ "$tries" -gt 40 ]; then break; fi
        sleep 0.05
    done

    # ── finalize metadata ───────────────────────────────────────────────────
    local ended_epoch ended_iso dur out_bytes out_lines err_bytes err_lines
    ended_epoch="$(date -u +%s)"
    ended_iso="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    dur=$((ended_epoch - started_epoch))
    [ "$dur" -lt 0 ] && dur=0
    out_bytes="$(wc -c < "$J/stdout.log" 2>/dev/null | tr -d ' ')"; out_bytes="${out_bytes:-0}"
    out_lines="$(wc -l < "$J/stdout.log" 2>/dev/null | tr -d ' ')"; out_lines="${out_lines:-0}"
    err_bytes="$(wc -c < "$J/stderr.log" 2>/dev/null | tr -d ' ')"; err_bytes="${err_bytes:-0}"
    err_lines="$(wc -l < "$J/stderr.log" 2>/dev/null | tr -d ' ')"; err_lines="${err_lines:-0}"

    local status exit_json="null" signal_name="" signal_num_json="null" sn
    if [ "$rc" -eq 0 ]; then
        status="completed"
        exit_json="0"
    elif [ -f "$J/STOPPED" ] || [ -n "$got_signal" ]; then
        status="cancelled"
        if [ "$rc" -gt 128 ] && [ "$rc" -le 192 ]; then
            sn=$((rc - 128))
            signal_num_json="$sn"
            signal_name="SIG$(kill -l "$sn" 2>/dev/null || printf '%s' "$sn")"
        fi
    elif [ "$rc" -gt 128 ] && [ "$rc" -le 192 ]; then
        status="signalled"
        sn=$((rc - 128))
        signal_num_json="$sn"
        signal_name="SIG$(kill -l "$sn" 2>/dev/null || printf '%s' "$sn")"
    else
        status="failed"
        exit_json="$rc"
    fi
    local sig_json cancelled_by="" cb_json
    sig_json="$(json_str_or_null "$signal_name")"
    if [ "$status" = "cancelled" ]; then
        if [ -n "$got_signal" ]; then cancelled_by="signal"; else cancelled_by="user"; fi
    fi
    cb_json="$(json_str_or_null "$cancelled_by")"
    meta_update "$J" \
        '.status=$st | .exit_code=$ec | .signal=$sg | .signal_num=$sn | .cancelled_by=$cb | .ended_at=$ea | .ended_epoch=$ee | .duration_sec=$du | .stdout_bytes=$ob | .stdout_lines=$ol | .stderr_bytes=$eb | .stderr_lines=$el' \
        --arg st "$status" --argjson ec "$exit_json" --argjson sg "$sig_json" --argjson sn "$signal_num_json" --argjson cb "$cb_json" \
        --arg ea "$ended_iso" --argjson ee "$ended_epoch" --argjson du "$dur" \
        --argjson ob "$out_bytes" --argjson ol "$out_lines" --argjson eb "$err_bytes" --argjson el "$err_lines" || true

    emit_summary "$J" "$tail_out" "$tail_err" > "$J/summary.txt" 2>/dev/null || true
    cat "$J/summary.txt" 2>/dev/null || true

    if [ -n "$lock_fd" ]; then rm -f "$lock_owner" 2>/dev/null || true; fi
    exit "$rc"
}

status_one() { # <job-dir>
    local dir="$1"
    local row jid jname jlabel jcmd jcwd jec jsig jdur jwpid jpid jpgid
    local jout jerr jsum job jol jeb jel jstart jend jerrmsg est suffix
    row="$(jq -r '[.job_id, (.name // ""), (.label // ""), .command_string, .cwd, ((.exit_code // "")|tostring), (.signal // ""), ((.duration_sec // "")|tostring), ((.wrapper_pid // "")|tostring), ((.pid // "")|tostring), ((.pgid // "")|tostring), .stdout, .stderr, .summary, ((.stdout_bytes // "")|tostring), ((.stdout_lines // "")|tostring), ((.stderr_bytes // "")|tostring), ((.stderr_lines // "")|tostring), (.started_at // ""), (.ended_at // ""), (.error // "")] | map(tostring) | join("\u001f")' "$dir/meta.json")"
    IFS=$'\x1f' read -r jid jname jlabel jcmd jcwd jec jsig jdur jwpid jpid jpgid jout jerr jsum job jol jeb jel jstart jend jerrmsg <<<"$row"
    est="$(effective_state "$dir" 2>/dev/null || printf 'unknown')"
    suffix=""
    case "$est" in
        orphaned) suffix="  (wrapper gone; process group still alive — stop with: job.sh stop $jid)" ;;
        stale) suffix="  (no live wrapper or process; completion record missing)" ;;
    esac
    printf 'job:     %s\n' "$jid"
    [ -n "$jname" ] && printf 'name:    %s\n' "$jname"
    [ -n "$jlabel" ] && printf 'label:   %s\n' "$jlabel"
    printf 'state:   %s%s\n' "$est" "$suffix"
    printf 'command: %s\n' "$jcmd"
    printf 'cwd:     %s\n' "$jcwd"
    printf 'started: %s\n' "$jstart"
    [ -n "$jend" ] && printf 'ended:   %s\n' "$jend"
    [ -n "$jdur" ] && printf 'duration: %s\n' "$(fmt_dur "$jdur")"
    printf 'pid:     %s  pgid: %s  wrapper_pid: %s\n' "${jpid:-?}" "${jpgid:-?}" "${jwpid:-?}"
    [ -n "$jec" ] && [ "$jec" != "null" ] && printf 'exit:    %s\n' "$jec"
    [ -n "$jsig" ] && printf 'signal:  %s\n' "$jsig"
    printf 'stdout:  %s (%sB/%sL)\n' "$jout" "${job:-0}" "${jol:-0}"
    printf 'stderr:  %s (%sB/%sL)\n' "$jerr" "${jeb:-0}" "${jel:-0}"
    printf 'summary: %s\n' "$jsum"
    [ -n "$jerrmsg" ] && printf 'error:   %s\n' "$jerrmsg"
    return 0
}

list_jobs() { # <jobs-root> <running-only:true|false>
    local root="$1" running_only="${2:-false}"
    local -a dirs=()
    local d est jid jname jcmd jec jdur found=0
    while IFS= read -r d; do
        [ -n "$d" ] && dirs+=("$d")
    done < <(ls -1d "$root"/jb-*/ 2>/dev/null | sort -r)
    printf '%-36s %-10s %-6s %-8s %-16s %s\n' "JOB_ID" "STATE" "EXIT" "DUR" "NAME" "COMMAND"
    for d in "${dirs[@]}"; do
        d="${d%/}"
        [ -f "$d/meta.json" ] || continue
        est="$(effective_state "$d" 2>/dev/null || printf 'unknown')"
        if [ "$running_only" = "true" ]; then
            case "$est" in
                running|orphaned) ;;
                *) continue ;;
            esac
        fi
        found=1
        jid="$(jq -r '.job_id // ""' "$d/meta.json" 2>/dev/null)"
        jname="$(jq -r '.name // ""' "$d/meta.json" 2>/dev/null)"
        jcmd="$(jq -r '.command_string // ""' "$d/meta.json" 2>/dev/null | cut -c1-60)"
        jec="$(jq -r '(.exit_code // "") | tostring' "$d/meta.json" 2>/dev/null)"
        jdur="$(jq -r '(.duration_sec // "") | tostring' "$d/meta.json" 2>/dev/null)"
        [ -n "$jdur" ] && jdur="$(fmt_dur "$jdur")"
        printf '%-36s %-10s %-6s %-8s %-16s %s\n' "$jid" "$est" "$jec" "$jdur" "$jname" "$jcmd"
    done
    [ "$found" -eq 1 ] || printf '(no jobs)\n'
}

cmd_status() {
    local all=false id=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --domain) [ $# -ge 2 ] || die_usage "--domain needs a value"; G_DOMAIN="$2"; shift 2 ;;
            --jobs-dir) [ $# -ge 2 ] || die_usage "--jobs-dir needs a value"; G_JOBS_DIR="$2"; shift 2 ;;
            --all) all=true; shift ;;
            -*) die_usage "unknown status option: $1" ;;
            *) [ -z "$id" ] || die_usage "unexpected argument: $1"; id="$1"; shift ;;
        esac
    done
    local root
    root="$(resolve_jobs_root)"
    if $all; then
        list_jobs "$root" false
        return 0
    fi
    if [ -z "$id" ]; then
        local d
        d="$(latest_job_dir "$root")" || die_data "no jobs found in $root"
        status_one "$d"
        return 0
    fi
    local jd
    jd="$(find_job_dir "$root" "$id")" || exit $?
    status_one "$jd"
}

cmd_list() {
    local running_only=false
    while [ $# -gt 0 ]; do
        case "$1" in
            --domain) [ $# -ge 2 ] || die_usage "--domain needs a value"; G_DOMAIN="$2"; shift 2 ;;
            --jobs-dir) [ $# -ge 2 ] || die_usage "--jobs-dir needs a value"; G_JOBS_DIR="$2"; shift 2 ;;
            --running) running_only=true; shift ;;
            -*) die_usage "unknown list option: $1" ;;
            *) die_usage "unexpected argument: $1" ;;
        esac
    done
    list_jobs "$(resolve_jobs_root)" "$running_only"
}

cmd_tail() {
    local id="" want_err=false n=20 bytes="$MAX_TAIL_BYTES"
    while [ $# -gt 0 ]; do
        case "$1" in
            --domain) [ $# -ge 2 ] || die_usage "--domain needs a value"; G_DOMAIN="$2"; shift 2 ;;
            --jobs-dir) [ $# -ge 2 ] || die_usage "--jobs-dir needs a value"; G_JOBS_DIR="$2"; shift 2 ;;
            --err|--stderr) want_err=true; shift ;;
            -n) [ $# -ge 2 ] || die_usage "-n needs a value"; n="$2"; shift 2 ;;
            --bytes) [ $# -ge 2 ] || die_usage "--bytes needs a value"; bytes="$2"; shift 2 ;;
            -*) die_usage "unknown tail option: $1" ;;
            *) [ -z "$id" ] || die_usage "unexpected argument: $1"; id="$1"; shift ;;
        esac
    done
    case "$n" in ''|*[!0-9]*) die_usage "-n must be a non-negative integer" ;; esac
    case "$bytes" in ''|*[!0-9]*) die_usage "--bytes must be a non-negative integer" ;; esac
    [ "$n" -le 500 ] 2>/dev/null || n=500
    [ "$bytes" -le 65536 ] 2>/dev/null || bytes=65536
    local dir f out total
    dir="$(find_job_dir "$(resolve_jobs_root)" "$id")" || exit $?
    if $want_err; then
        f="$(jq -r '.stderr' "$dir/meta.json")"
    else
        f="$(jq -r '.stdout' "$dir/meta.json")"
    fi
    [ -f "$f" ] || die_data "log file missing: $f"
    total="$(tail -n "$n" -- "$f" 2>/dev/null | wc -c | tr -d ' ')"
    out="$(tail -n "$n" -- "$f" 2>/dev/null | head -c "$bytes")"
    printf '%s' "$out"
    if [ "${total:-0}" -gt "$bytes" ]; then
        printf '\n[job.sh] output truncated at %s bytes — narrow with -n or read %s directly\n' "$bytes" "$f"
    else
        printf '\n'
    fi
}

cmd_logs() {
    local id=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --domain) [ $# -ge 2 ] || die_usage "--domain needs a value"; G_DOMAIN="$2"; shift 2 ;;
            --jobs-dir) [ $# -ge 2 ] || die_usage "--jobs-dir needs a value"; G_JOBS_DIR="$2"; shift 2 ;;
            -*) die_usage "unknown logs option: $1" ;;
            *) [ -z "$id" ] || die_usage "unexpected argument: $1"; id="$1"; shift ;;
        esac
    done
    local dir fout ferr fsum ob eb ol el
    dir="$(find_job_dir "$(resolve_jobs_root)" "$id")" || exit $?
    fout="$(jq -r '.stdout' "$dir/meta.json")"
    ferr="$(jq -r '.stderr' "$dir/meta.json")"
    fsum="$(jq -r '.summary' "$dir/meta.json")"
    ob="$(wc -c < "$fout" 2>/dev/null | tr -d ' ' || printf 0)"; ol="$(wc -l < "$fout" 2>/dev/null | tr -d ' ' || printf 0)"
    eb="$(wc -c < "$ferr" 2>/dev/null | tr -d ' ' || printf 0)"; el="$(wc -l < "$ferr" 2>/dev/null | tr -d ' ' || printf 0)"
    printf 'stdout:  %s (%sB/%sL)\n' "$fout" "${ob:-0}" "${ol:-0}"
    printf 'stderr:  %s (%sB/%sL)\n' "$ferr" "${eb:-0}" "${el:-0}"
    printf 'summary: %s\n' "$fsum"
    printf 'meta:    %s/meta.json\n' "$dir"
}

cmd_stop() {
    local id="" sig="TERM" grace=5
    while [ $# -gt 0 ]; do
        case "$1" in
            --domain) [ $# -ge 2 ] || die_usage "--domain needs a value"; G_DOMAIN="$2"; shift 2 ;;
            --jobs-dir) [ $# -ge 2 ] || die_usage "--jobs-dir needs a value"; G_JOBS_DIR="$2"; shift 2 ;;
            --signal|-s) [ $# -ge 2 ] || die_usage "--signal needs a value"; sig="$2"; shift 2 ;;
            --grace) [ $# -ge 2 ] || die_usage "--grace needs a value"; grace="$2"; shift 2 ;;
            -*) die_usage "unknown stop option: $1" ;;
            *) [ -z "$id" ] || die_usage "unexpected argument: $1"; id="$1"; shift ;;
        esac
    done
    case "$sig" in TERM|KILL|INT) ;; *) die_usage "--signal must be TERM, KILL or INT" ;; esac
    case "$grace" in ''|*[!0-9]*) die_usage "--grace must be a non-negative integer" ;; esac

    local dir st
    dir="$(find_job_dir "$(resolve_jobs_root)" "$id")" || exit $?
    st="$(effective_state "$dir")"
    case "$st" in
        completed|failed|signalled|cancelled|start_failed)
            printf '[job] %s already %s — nothing to stop\n' "$id" "$st"
            return 0 ;;
    esac

    local wpid cpid cpgid
    wpid="$(jq -r '.wrapper_pid // empty' "$dir/meta.json")"
    cpid="$(jq -r '.pid // empty' "$dir/meta.json")"
    cpgid="$(jq -r '.pgid // empty' "$dir/meta.json")"
    : > "$dir/STOPPED"

    if pg_alive "$cpgid"; then
        kill -s "$sig" -- "-$cpgid" 2>/dev/null || true
        printf '[job] sent SIG%s to process group %s\n' "$sig" "$cpgid"
    elif pid_alive "$cpid"; then
        kill -s "$sig" "$cpid" 2>/dev/null || true
        printf '[job] sent SIG%s to pid %s\n' "$sig" "$cpid"
    elif pid_alive "$wpid"; then
        kill -s "$sig" "$wpid" 2>/dev/null || true
        printf '[job] sent SIG%s to wrapper pid %s\n' "$sig" "$wpid"
    else
        printf '[job] no live process found for %s\n' "$id"
    fi

    if [ "$sig" != "KILL" ]; then
        local i=0
        while [ "$i" -lt $((grace * 10)) ]; do
            if ! pg_alive "$cpgid" && ! pid_alive "$cpid" && ! pid_alive "$wpid"; then break; fi
            sleep 0.1
            i=$((i + 1))
        done
        if pg_alive "$cpgid" || pid_alive "$cpid"; then
            kill -KILL -- "-$cpgid" 2>/dev/null || kill -KILL "$cpid" 2>/dev/null || true
            kill -KILL "$wpid" 2>/dev/null || true
            printf '[job] escalated to SIGKILL after %ss\n' "$grace"
        fi
    fi

    local tries=0
    while [ "$tries" -lt 20 ]; do
        st="$(jq -r '.status // ""' "$dir/meta.json" 2>/dev/null || true)"
        [ "$st" != "running" ] && break
        if ! pid_alive "$wpid" && ! pg_alive "$cpgid" && ! pid_alive "$cpid"; then break; fi
        sleep 0.1
        tries=$((tries + 1))
    done
    if [ "$(jq -r '.status // ""' "$dir/meta.json" 2>/dev/null)" = "running" ]; then
        local now_iso now_epoch started_epoch dur sig_num
        now_epoch="$(date -u +%s)"
        now_iso="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
        started_epoch="$(jq -r '.started_epoch // 0' "$dir/meta.json")"
        dur=$((now_epoch - started_epoch))
        [ "$dur" -lt 0 ] && dur=0
        sig_num=15
        [ "$sig" = "KILL" ] && sig_num=9
        [ "$sig" = "INT" ] && sig_num=2
        meta_update "$dir" \
            '.status="cancelled" | .cancelled_by="user" | .signal=$sg | .signal_num=$sn | .ended_at=$ea | .ended_epoch=$ee | .duration_sec=$du' \
            --arg sg "SIG$sig" --argjson sn "$sig_num" --arg ea "$now_iso" --argjson ee "$now_epoch" --argjson du "$dur" || true
    fi
    st="$(effective_state "$dir")"
    printf '[job] %s state=%s\n' "$id" "$st"
}

main() {
    [ $# -ge 1 ] || { usage; exit 64; }
    local sub="$1"
    shift
    case "$sub" in
        run) cmd_run "$@" ;;
        status) cmd_status "$@" ;;
        list) cmd_list "$@" ;;
        tail) cmd_tail "$@" ;;
        logs) cmd_logs "$@" ;;
        stop) cmd_stop "$@" ;;
        -h|--help|help) usage ;;
        *) die_usage "unknown subcommand: $sub (try: job.sh --help)" ;;
    esac
}

main "$@"
