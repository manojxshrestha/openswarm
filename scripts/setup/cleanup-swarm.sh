#!/usr/bin/env bash
# ══════════════════════════════════════════════════════════════════
#  cleanup-swarm.sh — you NAME the platforms, nothing else dies
#
#   ./cleanup-swarm.sh
#     1) asks to show every hunted target's files & tables   (s)
#     2) asks WHICH platform(s) to delete — partial names OK:
#            <partial-name>   → kills EVERY target containing that text
#            name1, name2     → several at once
#        Enter alone = cancel. What you don't name, SURVIVES.
#     3) optional wipe of SHARED layers (browser jar / scratch / strays)
#     4) final gate: type DELETE to execute
#
#   Flags: --check | --purge -e <id>… | --ask
#   Never touches: codebase, encryption.key, Firefox, Burp.
# ══════════════════════════════════════════════════════════════════
set -euo pipefail
G="\033[0;32m"; Y="\033[0;33m"; R="\033[0;31m"; B="\033[1;36m"; D="\033[2m"; N="\033[0m"
SW="${OPENSWARM_HOME:-$HOME/openswarm}"
PURGE=0; FORCE_ASK=0; CHECK_ONLY=0; ENGAGES=()
while [ $# -gt 0 ]; do
  case "$1" in
    --check) CHECK_ONLY=1 ;;
    --purge|-y) PURGE=1 ;;
    --ask) FORCE_ASK=1 ;;
    -e|--engagement) ENGAGES+=("${2:?missing id}"); shift ;;
    *) echo -e "${R}unknown arg: $1${N}"; exit 1 ;;
  esac; shift
done
[ -d "$SW/engagements" ] || { echo -e "${R}[!] openswarm not at $SW${N}"; exit 1; }
# resolve helper dir BEFORE cd (BASH_SOURCE may be relative)
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SW"
DATA="server/data"
hr(){ numfmt --to=iec "${1:-0}" 2>/dev/null || echo "${1:-0}B"; }
size_of(){ du -sk "$1" 2>/dev/null | awk '{print $1*1024}' || echo 0; }
banner(){ echo -e "\n${B}━━ $1 ━━${N}"; }

ALLOWED_PREFIXES=(
  "$SW/engagements/"
  "$SW/server/data/configs/" "$SW/server/data/events/" "$SW/server/data/checkpoints/"
  "$SW/server/data/deliverables/" "$SW/server/data/exploitation-queues/"
  "$SW/server/data/gate-tracking/" "$SW/server/data/judge-tracking/"
  "$SW/server/data/priority-queues/" "$SW/server/data/qa-tracking/"
  "$SW/server/data/scope/" "$SW/server/data/task-trees/"
  "$SW/server/data/tool-tracking/" "$SW/server/data/tracking/"
  "$SW/server/data/baselines/"
  "$HOME/.config/google-chrome-for-testing"
  "/tmp/opencode/"
)
DENY_PATTERNS=( "encryption.key" "findings.db" "/scripts/" "/prompts/" "/knowledge/" "/docs/" "/wordlists/" "/templates/" "/agents/" "/tools/" "/configs/config-schema" "/.git/" )
safe_rm(){
  local p="$1" rp pref allowed=0 d
  rp=$(realpath -m "$p")
  for pref in "${ALLOWED_PREFIXES[@]}"; do
    case "$rp/" in "$pref"*) allowed=1; break ;; esac
    [ "$rp" = "${pref%/}" ] && { allowed=1; break; }
  done
  case "$rp" in /tmp/*) allowed=1 ;; esac
  [ $allowed = 0 ] && { echo -e "  ${R}[REFUSED outside allowlist]${N} $p"; return 1; }
  for d in "${DENY_PATTERNS[@]}"; do
    [[ "$rp" == *"$d"* ]] && { echo -e "  ${R}[REFUSED protected '$d']${N} $p"; return 1; }
  done
  rm -rf --one-file-system "$rp" && { echo -e "  ${G}[✓]${N} $p"; return 0; }
  echo -e "  ${R}[✗] failed${N} $p"; return 1
}
paths_for(){
  local e="$1" p SUB
  for p in "engagements/recon/$e" "engagements/$e"; do [ -e "$p" ] && echo "$p"; done
  while IFS= read -r d; do echo "$d"; done < <(find engagements -maxdepth 4 -type d -name "$e" -path "*/runtime/*" 2>/dev/null)
  for SUB in configs events checkpoints deliverables exploitation-queues gate-tracking judge-tracking priority-queues qa-tracking scope task-trees tool-tracking tracking baselines; do
    while IFS= read -r f; do echo "$f"; done < <(find "$DATA/$SUB" -maxdepth 1 -name "*$e*" 2>/dev/null)
  done
}
detail_one(){
  local e="$1" p
  echo -e "  ${B}$e${N}"
  python3 - "$DATA/findings.db" "$e" << 'PY'
import sqlite3,sys
c=sqlite3.connect(sys.argv[1]); eid=sys.argv[2]
for t in [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")]:
    cols=[r[1] for r in c.execute("PRAGMA table_info(%s)"%t)]
    if 'engagement_id' in cols:
        n=c.execute("SELECT COUNT(*) FROM %s WHERE engagement_id=?"%t,(eid,)).fetchone()[0]
        if n: print("      db: %-22s %d rows"%(t,n))
PY
  while IFS= read -r p; do
    [ -n "$p" ] && echo "      fs: $(hr $(size_of "$p"))  $p"
  done < <(paths_for "$e")
}
TMP_TOOL_RE='^(ffuf-|httpx[0-9]|katana[0-9]|naabu|subfinder|nuclei-|dalfox-|dirsearch_|gau-)'
strays(){ find /tmp -maxdepth 1 -type f 2>/dev/null | sed 's|.*/||' | grep -E "$TMP_TOOL_RE" || true; }
ASKING=0; { [ -t 0 ] || [ $FORCE_ASK = 1 ]; } && ASKING=1

# ── inventory ─────────────────────────────────────────────────────────────────
declare -A ROWS LAST
if [ -f "$SCRIPT_DIR/cleanup-scan.py" ]; then SCAN="$SCRIPT_DIR/cleanup-scan.py"
elif [ -f "$HOME/.cleanup-scan.py" ]; then SCAN="$HOME/.cleanup-scan.py"
else echo -e "${R}[!] required helper not found: cleanup-scan.py (keep beside script or at ~/.cleanup-scan.py)${N}"; exit 1
fi
mapfile -t SCANLINES < <(python3 "$SCAN" "$SW" | tail -n +2)
for ln in "${SCANLINES[@]}"; do
  IFS=$'\t' read -r eid nrows ts <<< "$ln"
  ROWS["$eid"]="${nrows:-0}"; LAST["$eid"]="$ts"
done
IDS=(); while IFS= read -r i; do IDS+=("$i"); done < <(printf '%s\n' "${!ROWS[@]}" | sort)
NEWEST=$(python3 - "$DATA/findings.db" << 'PY'
import sqlite3,sys
c=sqlite3.connect(sys.argv[1]); best=("","")
for t in [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")]:
    cols=[r[1] for r in c.execute("PRAGMA table_info(%s)"%t)]
    if 'engagement_id' in cols and 'created_at' in cols:
        for eid,ts in c.execute(f"SELECT engagement_id,MAX(created_at) FROM {t} GROUP BY engagement_id"):
            if ts and str(ts)>best[1]: best=(eid,str(ts))
print(best[0])
PY
)

if [ $CHECK_ONLY = 1 ]; then
  banner "RESIDUE CHECK (scan-only)"
  for e in "${IDS[@]}"; do detail_one "$e"; done
  echo "--- browser jar:"; [ -d "$HOME/.config/google-chrome-for-testing" ] && echo "  PRESENT" || echo "  absent ✓"
  echo "--- scratch:"; [ -d /tmp/opencode ] && echo "  PRESENT" || echo "  absent ✓"
  echo "--- stray tmp:"; strays | sed 's/^/  /'
  exit 0
fi

# ══ STEP 0 ════════════════════════════════════════════════════════════════════
echo ""
printf "${Y}  Show me hunted files & tables?${N} ${D}(Enter = show / q = quit):${N} "
if [ $ASKING = 1 ]; then read -r showans </dev/tty 2>/dev/null || showans="s"; else showans="s"; fi
case "${showans:-s}" in q|Q|n|N) echo -e "${G}✋ Bye — nothing touched.${N}"; exit 0 ;; esac

banner "STEP 1 — Hunted data"
CNT=0
for e in "${IDS[@]}"; do detail_one "$e"; CNT=$((CNT+1)); done
echo -e "\n  ${B}$CNT hunted target(s) found.${N}"
[ ${#IDS[@]} = 0 ] && { echo -e "${G}Spotless.${N}"; exit 0; }

# ══ STEP 2: NAME THE PLATFORMS TO DELETE ══════════════════════════════════════
banner "STEP 2 — Which hunted platform(s) do you want to DELETE?"
echo -e "${B}  Detected hunted platforms (${#IDS[@]}):${N}"
IDX=0
for e in "${IDS[@]}"; do
  IDX=$((IDX+1))
  MARK=""
  [ "$e" = "$NEWEST" ] && MARK="  ${G}[most recent — protected unless you name it]${N}"
  echo -e "    ${B}$IDX)${N} $e$MARK"
done
echo -e "${D}  Type platform NAME(s) or LIST NUMBER(s), comma-separated. Partial names OK."
echo -e "  Press Enter alone to cancel — what you don't name SURVIVES.${N}"
DELETE_LIST=()
if [ $ASKING = 0 ]; then
  DELETE_LIST=("${ENGAGES[@]}")
else
  TRY=0
  while :; do
    printf "${Y}  >${N} "
    read -r rawin </dev/tty 2>/dev/null || rawin=""
    [ -z "${rawin// }" ] && { echo -e "${G}✋ Cancelled — nothing deleted.${N}"; exit 0; }
    declare -A SEEN=(); DELETE_LIST=()
    IFS=',' read -ra PATS <<< "$(echo "$rawin" | tr ' ' ',')"
    for pat in "${PATS[@]}"; do
      pat="${pat//[[:space:]]/}"
      [ -z "$pat" ] && continue
      if [[ "$pat" =~ ^[0-9]+$ ]] && [ "$pat" -ge 1 ] && [ "$pat" -le ${#IDS[@]} ]; then
        _t="${IDS[$((pat-1))]}"
        [ -z "${SEEN[$_t]:-}" ] && { DELETE_LIST+=("$_t"); SEEN[$_t]=1; }
        continue
      fi
      _lp="${pat,,}"
      for e in "${IDS[@]}"; do
        el="${e,,}"
        if [[ "$el" == *"$_lp"* ]]; then
          [ -z "${SEEN[$e]:-}" ] && { DELETE_LIST+=("$e"); SEEN[$e]=1; }
        fi
      done
    done
    if [ ${#DELETE_LIST[@]} = 0 ]; then
      TRY=$((TRY+1))
      if [ $TRY -ge 2 ]; then echo -e "${G}No matches twice — exiting safely.${N}"; exit 0; fi
      echo -e "${Y}  No targets matched '${rawin}'. Try again (Enter cancels).${N}"
      continue
    fi
    break
  done
fi

# most-recent accidental-catch guard
IN_NEWEST=0
for e in "${DELETE_LIST[@]}"; do [ "$e" = "$NEWEST" ] && IN_NEWEST=1; done
if [ $IN_NEWEST = 1 ]; then
  echo -e "\n  ${R}⚠️  Your selection includes the MOST RECENT hunt: '$NEWEST'.${N}"
  printf "${Y}  Type its FULL name to really include it (anything else keeps it safe):${N} "
  read -r conf </dev/tty 2>/dev/null || conf=""
  if [ "$conf" != "$NEWEST" ]; then
    declare -a TMP_L=()
    for e in "${DELETE_LIST[@]}"; do [ "$e" != "$NEWEST" ] && TMP_L+=("$e"); done
    DELETE_LIST=("${TMP_L[@]}")
    echo -e "  ${G}🛡️ kept:${N} $NEWEST"
    [ ${#DELETE_LIST[@]} = 0 ] && { echo -e "${G}Nothing left to delete.${N}"; exit 0; }
  fi
fi

# matched preview
banner "Matched target(s)"
for E in "${DELETE_LIST[@]}"; do
  NF=0; SZ=0
  while IFS= read -r p; do [ -n "$p" ] && { NF=$((NF+1)); SZ=$((SZ+$(size_of "$p"))); }; done < <(paths_for "$E")
  echo -e "  ${R}✗${N} $E  ${D}(db:${ROWS[$E]:-0} rows | $NF files/dirs | $(hr $SZ))${N}"
done
KEPT_N=$(( ${#IDS[@]} - ${#DELETE_LIST[@]} ))
echo -e "  ${G}🛡️ kept:${N} $KEPT_N other target(s) — everything you didn't name"

# shared layers
WIPE_BROWSER=0; WIPE_STRAYS=0; STRAYS=$(strays)
if [ $ASKING = 1 ]; then
  echo ""
  printf "${Y}  Also wipe SHARED layers?${N} ${D}(automation browser jar + /tmp/opencode + stray tmp tool files)${N} [y/N]: "
  read -r sb </dev/tty 2>/dev/null || sb=""
  case "${sb:-n}" in y|Y) WIPE_BROWSER=1; WIPE_STRAYS=1 ;; esac
else
  WIPE_BROWSER=1; WIPE_STRAYS=1
fi

# ══ STEP 3: GATE ══════════════════════════════════════════════════════════════
banner "STEP 3 — Final check"
echo -e "  ${R}PERMANENTLY deleting:${N}"
printf "    ✗ %s\n" "${DELETE_LIST[@]}"
[ "${WIPE_BROWSER:-0}" = 1 ] && echo -e "    • automation browser jar (/chrome-for-testing)"
[ "${WIPE_BROWSER:-0}" = 1 ] && echo -e "    • /tmp/opencode scratch"
[ "${WIPE_STRAYS:-0}" = 1 ] && { [ -n "$STRAYS" ] && printf "    • stray tmp: %s\n" "$STRAYS" | head -5; }
echo -e "  ${G}🛡️ KEPT:${N} $KEPT_N other target(s)"
if [ $ASKING = 1 ]; then
  printf "${Y}  Type ${R}DELETE${Y} to confirm (anything else cancels):${N} "
  read -r gate </dev/tty 2>/dev/null || gate=""
  [ "$gate" = "DELETE" ] || { echo -e "${G}✋ Cancelled — nothing deleted.${N}"; exit 0; }
fi

FAILS=0
banner "Deleting"
for E in "${DELETE_LIST[@]}"; do
  while IFS= read -r p; do [ -n "$p" ] && { safe_rm "$p" || FAILS=$((FAILS+1)); }; done < <(paths_for "$E")
done
[ "${WIPE_BROWSER:-0}" = 1 ] && { safe_rm "$HOME/.config/google-chrome-for-testing" || FAILS=$((FAILS+1)); safe_rm /tmp/opencode || FAILS=$((FAILS+1)); }
if [ "${WIPE_STRAYS:-0}" = 1 ]; then
  while IFS= read -r f; do [ -n "$f" ] && { safe_rm "/tmp/$f" || FAILS=$((FAILS+1)); }; done <<< "$STRAYS"
fi
if [ ${#DELETE_LIST[@]} -gt 0 ]; then
  python3 - "$DATA/findings.db" "${DELETE_LIST[@]}" << 'PY' || FAILS=$((FAILS+1))
import sqlite3,sys
c=sqlite3.connect(sys.argv[1]); tg=sys.argv[2:]; tot=0
for t in [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")]:
    cols=[r[1] for r in c.execute("PRAGMA table_info(%s)"%t)]
    if 'engagement_id' in cols:
        tot+=c.execute("DELETE FROM %s WHERE engagement_id IN (%s)"%(t,','.join('?'*len(tg))),tg).rowcount
c.commit(); print(f"  db rows removed: {tot}")
PY
fi

banner "Verification"
LD=$(find engagements -name "storage-*.json" 2>/dev/null | wc -l)
[ "$LD" = "0" ] && echo -e "  ${G}[✓] no residue dumps${N}" || { echo -e "  ${R}[✗] dumps remain${N}"; FAILS=$((FAILS+1)); }
for E in "${DELETE_LIST[@]}"; do
  R=$(python3 - "$DATA/findings.db" "$E" << 'PY'
import sqlite3,sys
c=sqlite3.connect(sys.argv[1]); e=sys.argv[2]; n=0
for t in [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")]:
    cols=[r[1] for r in c.execute("PRAGMA table_info(%s)"%t)]
    if 'engagement_id' in cols: n+=c.execute("SELECT COUNT(*) FROM %s WHERE engagement_id=?"%t,(e,)).fetchone()[0]
print(n)
PY
)
  [ "$R" = "0" ] && echo -e "  ${G}[✓] $E purged${N}" || { echo -e "  ${R}[✗] $E has $R rows left${N}"; FAILS=$((FAILS+1)); }
done
for E in "${IDS[@]}"; do
  SKIP=0; for d in "${DELETE_LIST[@]}"; do [ "$E" = "$d" ] && SKIP=1; done
  [ $SKIP = 1 ] && continue
  R=$(python3 - "$DATA/findings.db" "$E" "${ROWS[$E]:-0}" << 'PY'
import sqlite3,sys
c=sqlite3.connect(sys.argv[1]); e=sys.argv[2]
want=int(sys.argv[3]) if len(sys.argv)>3 else None
n=0
for t in [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")]:
    cols=[r[1] for r in c.execute("PRAGMA table_info(%s)"%t)]
    if 'engagement_id' in cols: n+=c.execute("SELECT COUNT(*) FROM %s WHERE engagement_id=?"%t,(e,)).fetchone()[0]
print("OK" if want is None or n==want else f"MISMATCH want={want} got={n}")
PY
)
  [ "$R" = "OK" ] || { echo -e "  ${R}[✗] kept target $E damaged ($R)${N}"; FAILS=$((FAILS+1)); }
done
KOK=$(( ${#IDS[@]} - ${#DELETE_LIST[@]} ))
[ "$KOK" -gt 0 ] && echo -e "  ${G}[✓] kept target(s) intact ($KOK)${N}"
echo ""
[ $FAILS = 0 ] && echo -e "${G}✅ DONE.${N}" || { echo -e "${R}❌ $FAILS failure(s).${N}"; exit 1; }
