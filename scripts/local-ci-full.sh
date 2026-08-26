#!/bin/bash
# FULL regression tier: FAST checks + live-network sections (6, 8, 11).
# Run manually before releases — NOT wired into pre-push.
export LOCAL_CI_FAST=0
exec bash "$(dirname "$0")/local-ci.sh" "$@"
