#!/usr/bin/env bash
# ⛔ PHASE 4 STUB — automation intentionally disabled. NOT drift; do NOT re-enable.
#
#   Why     : monolithic runs (~1h) blocked AI agent sessions; module calls were
#             also broken (underscore vs hyphen names). This stub exists as a
#             signpost so no session mistakes the disable for a missing file.
#   Use     : prompts/phase4-ai-playbook.md — run its steps individually.
#   History : scripts/tools/phase-recon.sh.disabled (original, kept for reference).
#   Docs    : docs/fixes-and-workarounds.md §14; .opencode/rules/workflow.md §3.
set -euo pipefail
cat >&2 <<'MSG'
⛔ phase-recon.sh is DISABLED BY DESIGN (not a bug, not a missing file).

   Phase 4 = prompts/phase4-ai-playbook.md — run the steps individually:
     subdomain-enum.sh → dns-bruteforce.sh → crawlers → extracturls.sh →
     cariddi-scan.sh / vhost-fuzz.sh / zone-transfer.sh / github-dork.sh / s3-buckets.sh →
     param-extract.sh

   Original script kept for history: scripts/tools/phase-recon.sh.disabled
   See: docs/fixes-and-workarounds.md §14
MSG
exit 1
