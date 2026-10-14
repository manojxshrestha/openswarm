#!/usr/bin/env bash
# =============================================================================
# wstg-track-from-agent.sh — Bridge hunt agent completion to WSTG track_test()
#
# Reads configs/wstg-mapping.json to find WSTG tests covered by a given hunt
# agent, then calls wstg_track_test() for each mapped test.
#
# Usage:
#   bash scripts/wstg-track-from-agent.sh <engagement_id> <domain> <agent_id> <status>
#
# Status: completed, skipped, not_applicable
#
# Example:
#   bash scripts/wstg-track-from-agent.sh intercom target.com hunt-xss completed
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OPENSWARM_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

ENGAGEMENT_ID="${1:?Usage: $0 <engagement_id> <domain> <agent_id> <status>}"
DOMAIN="${2:?}"
AGENT_ID="${3:?}"
STATUS="${4:?}"

MAPPING="$OPENSWARM_ROOT/configs/wstg-mapping.json"
HUNT_DIR="$OPENSWARM_ROOT/engagements/runtime/${ENGAGEMENT_ID:-default-engagement}/recon/$DOMAIN/hunt"
mkdir -p "$HUNT_DIR"
# Make sure the agents' engagement-scoped params path resolves before we exit
bash "$SCRIPT_DIR/tools/bridge-runtime-params.sh" "$DOMAIN" "$ENGAGEMENT_ID" 2>/dev/null || true
BATCH_FILE="$HUNT_DIR/wstg_tracking_batch.json"

if [ ! -f "$MAPPING" ]; then
  echo "[!] wstg-track-from-agent: $MAPPING not found, skipping"
  exit 0
fi

MAPPING="$MAPPING" ENGAGEMENT_ID="$ENGAGEMENT_ID" AGENT_ID="$AGENT_ID" STATUS="$STATUS" BATCH_FILE="$BATCH_FILE" \
python3 << 'PYEOF'
import json
import os
import sys

mapping_path = os.environ.get("MAPPING", "")
engagement_id = os.environ.get("ENGAGEMENT_ID", "")
agent_id = os.environ.get("AGENT_ID", "")
status = os.environ.get("STATUS", "")
batch_file = os.environ.get("BATCH_FILE", "")

with open(mapping_path) as f:
    mapping = json.load(f)

if agent_id not in mapping:
    sys.exit(0)

tests = mapping[agent_id]
if not tests:
    sys.exit(0)

for test_id in tests:
    notes = f"Covered by {agent_id} agent"
    entry = {
        "engagement_id": engagement_id,
        "test_id": test_id,
        "status": status,
        "notes": notes
    }
    with open(batch_file, "a") as batch:
        batch.write(json.dumps(entry) + "\n")
    print(f"[+] wstg_track_test({engagement_id}, {test_id}, {status}) — {notes}")

print(f"[+] Tracked {len(tests)} WSTG tests for {agent_id}")
PYEOF
