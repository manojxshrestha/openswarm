#!/usr/bin/env bash
# =============================================================================
# bridge-runtime-params.sh — make agents' engagement-scoped params path resolve
#
# Hunt agent files read params at:
#   engagements/runtime/<engagement_id>/recon/<domain>/params/   (agent convention)
# but param-extract.sh / params-rank.sh write to:
#   engagements/recon/<domain>/params/                           (RECON_BASE truth)
#
# This script bridges the two with a symlink so agents' path auto-resolves
# to the real files (gf-*.txt, ranked-*.probed.txt, probe.tsv, ...).
# Idempotent, never clobbers a non-empty real directory.
#
# Usage:
#   bash bridge-runtime-params.sh <domain> [engagement_id]
#
# Links created for:
#   - <engagement_id> arg, if given (else $ENGAGEMENT_ID env, if set)
#   - default-engagement (the fallback agents use)
#   - every existing engagements/runtime/*/recon/<domain>/ dir (past runs)
# =============================================================================

set -euo pipefail

source "$(dirname "$0")/_env.sh"

DOMAIN="${1:?Usage: $0 <domain> [engagement_id]}"
EID_ARG="${2:-${ENGAGEMENT_ID:-}}"

PARAMS_DIR="${RECON_BASE}/$DOMAIN/params"
[ -d "$PARAMS_DIR" ] || exit 0     # no params yet — nothing to bridge

_bridge_one() {
    local eid="$1"
    local rbase="$OPENSWARM_ROOT/engagements/runtime/$eid/recon/$DOMAIN"

    if [ -e "$rbase/params" ] && [ ! -L "$rbase/params" ]; then
        if [ -z "$(ls -A "$rbase/params" 2>/dev/null)" ]; then
            rmdir "$rbase/params" 2>/dev/null || true
        else
            log_warn "bridge: $rbase/params is a non-empty real dir — left untouched"
            return 0
        fi
    fi
    mkdir -p "$rbase"
    ln -sfn "$PARAMS_DIR" "$rbase/params"
}

# 1. Explicit engagement id (arg or env)
[ -n "$EID_ARG" ] && _bridge_one "$EID_ARG"

# 2. The default fallback every agent falls back to
_bridge_one "default-engagement"

# 3. Every pre-existing engagement/runtime dir for this domain
for rdir in "$OPENSWARM_ROOT"/engagements/runtime/*/recon/"$DOMAIN"; do
    [ -d "$rdir" ] || continue
    eid=$(basename "$(dirname "$(dirname "$rdir")")")
    _bridge_one "$eid"
done

exit 0
