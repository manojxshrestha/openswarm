# Job runner — token-efficient command execution (`scripts/tools/job.sh`)

`job.sh` is a thin wrapper that lets the AI launch long-running or noisy commands
without flooding its context with their output. It does **not** implement a process
manager or supervisor — it reuses the host shell tool's existing background
execution, completion notification and automatic AI continuation.

## How it fits the existing architecture

| Requirement | Provided by |
|---|---|
| Command runs independently of the model turn | shell tool with `background: true` |
| Process tracking / completion detection | host shell job tracking (`shellID` / PID) |
| Completion triggers the next AI turn | host background completion notification |
| Cancel a running command | host cancel by shell ID, or `job.sh stop <id>` |
| Separate stdout / stderr files | `job.sh` (`stdout.log`, `stderr.log`) |
| Persistent job metadata + query commands | `job.sh` (`meta.json`, `status`/`list`/`tail`/`logs`) |
| Bounded completion summary | `job.sh` (summary capped, ~<= 2.5 KB by default) |
| Process-group termination, duplicate guard, stale detection | `job.sh` |

The wrapper's own output (the summary) is what the completion notification
carries, so the notification size is deterministic and small regardless of how
much the command printed.

## When to use what

- **Foreground shell** — file reads, greps, `git`, small computations, single
  commands whose result is needed immediately (typically < a few seconds, small
  output).
- **Background `job.sh`** — scanners, brute-force, pipeline phases, anything that
  may run longer than ~30 s or print a lot, and any workflow that lets you continue
  working while it runs.

Launch pattern (AI-driven):

```
shell(command="bash scripts/tools/job.sh run --name <slug> -- <command...>",
      background=true)
```

The shell tool returns a `shellID` immediately and ends the turn; when the command
exits, the host delivers the summary below and resumes the AI to decide the next
step.

## Completion summary (what the notification carries)

```
[job] jb-20260102-104445-scan-a1b2 name=scan state=completed exit=0 duration=41s
[job] cmd: bash scripts/tools/scan.sh example.test
[job] stdout: 4120B/88L  stderr: 0B/0L
[job] logs: stdout=<job-dir>/stdout.log stderr=<job-dir>/stderr.log
[job] next: job.sh status <id> | job.sh tail <id> [-n N] [--err] | job.sh logs <id>
--- stdout tail (last 10 line(s) of 88) ---
...
```

Defaults: last 10 stdout lines and last 5 stderr lines (`--tail` / `--tail-err`
change or disable them; `--tail 0 --tail-err 0` gives only the header). Each tail
is byte-capped (1200 B stdout, 800 B stderr) with an explicit cap marker. The
complete output is always in the two log files.

## CLI reference

```
job.sh run [opts] -- <command> [args...]
job.sh status [<job-id> | --all]
job.sh list [--running]
job.sh tail <job-id> [--err] [-n LINES] [--bytes N]
job.sh logs <job-id>
job.sh stop <job-id> [--signal TERM|KILL|INT] [--grace SECONDS]
```

`run` options: `--name NAME` (single-active-instance guard, exit 75 on duplicate),
`--label TEXT`, `--cwd DIR` (default: invocation directory), `--shell` (the single
argument after `--` is a shell string run through `bash -c`), `--tail N`,
`--tail-err N`.

Shared options (any subcommand): `--domain DOMAIN` (→
`$RECON_BASE/<domain>/jobs`), `--jobs-dir DIR` (highest precedence), or the
`JOBS_DIR` environment variable. Default: `$RECON_BASE/_jobs`. Per-engagement use:

```bash
# manual engagement: keep jobs inside the target tree
JOBS_DIR="$TGT/jobs" bash scripts/tools/job.sh run --name recon -- ...
# or per domain under RECON_BASE
bash scripts/tools/job.sh run --domain example.test --name recon -- ...
```

Exit codes: `run` propagates the child status (`0` success, child non-zero on
failure, `127` when the command cannot be started); queries return `0`; duplicate
name `75`; usage `64`; unknown job `65`.

## On-disk layout

```
<jobs-root>/<job-id>/
  meta.json     job ledger record (atomic updates)
  stdout.log    separate stdout stream (complete)
  stderr.log    separate stderr stream (complete)
  summary.txt   the delivered summary
  .child.state  inner launcher pid/pgid record
  STOPPED       marker written by `job.sh stop` / wrapper signal
<jobs-root>/.locks/<name>.lock (+ .owner)   flock guard for --name
```

`meta.json` fields: `schema, job_id, name, label, command (argv array),
command_string, cwd, host, started_at, started_epoch, ended_at, ended_epoch,
duration_sec, wrapper_pid, pid, pgid, status, exit_code, signal, signal_num,
stdout, stderr, summary, state_marker, stdout_bytes, stdout_lines, stderr_bytes,
stderr_lines, cancelled_by, error`.

## Job states

| State | Meaning |
|---|---|
| `running` | wrapper alive, command executing |
| `completed` | exit code 0 |
| `failed` | non-zero exit code (`exit_code` recorded) |
| `signalled` | terminated by a signal (`signal` recorded, e.g. `SIGTERM`) |
| `cancelled` | stopped via `job.sh stop` (`cancelled_by=user`) or the wrapper received TERM/INT (`cancelled_by=signal`) |
| `start_failed` | command could not be started (`error` recorded, exit 127) |
| `orphaned` (derived) | `meta.json` says running, wrapper is gone, but the process group is alive — `job.sh stop <id>` still works |
| `stale` (derived) | `meta.json` says running, but neither wrapper nor process group is alive — reported by `status`, excluded from `list --running` |

## Process management details

- The command is started through `setsid -w` inside a tiny launcher that records
  its own `pid`/`pgid` before `exec`ing the command, so the recorded `pgid` is the
  command's own process group (children/grandchildren included).
- `job.sh stop` sends the signal to the whole group (`kill -<sig> -- -<pgid>`),
  waits `--grace` seconds (default 5), then escalates to `SIGKILL`. A `STOPPED`
  marker is written first, so the wrapper classifies the outcome as `cancelled`
  rather than `signalled`.
- Wrapper TERM/INT traps forward the signal to the process group and mark the job
  cancelled (`cancelled_by=signal`).
- Named jobs: an optional `flock` plus an active-job scan refuses a second active
  run with the same `--name` (exit 75) and prints the existing job id.
- A signal exit is reported as `signalled` with the signal name when the child
  status is in the 129–192 range (standard shell convention); a command that
  deliberately exits with a code in that range looks the same — noted limitation.

## Typical lifecycle

```text
AI: shell(job.sh run --name param-extract -- bash scripts/tools/param-extract.sh example.test,
          background=true)
    → shellID returned; AI ends its turn
    → job runs detached; logs stream to <job-dir>/stdout.log and stderr.log
    → job exits; wrapper writes meta.json, summary.txt, prints bounded summary
    → host notification delivers summary + resumes AI
AI: reads summary / status / tail as needed → decides next command
```

## Limitations

- Signal vs high exit-code collision in 129–192 (shell convention) as above.
- `status`/`list` are read-only: they report `stale`/`orphaned` but do not rewrite
  those jobs; `stop` on an orphaned job writes the corrected `cancelled` record.
- A `SIGKILL` sent directly to the wrapper (not via `job.sh stop`) leaves the
  command group running; the job then shows `orphaned` and can still be stopped.
- Summary tails are byte-capped by design; for full detail use `tail`, `grep` on
  the log file, or read a specific slice.
- The wrapper does not parse or filter log content — it only bounds what is
  returned in the completion notification.
