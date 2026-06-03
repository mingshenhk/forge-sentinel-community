#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
forge-sentinel scan --path examples/vulnerable-nodejs --no-llm --ruleset community-full --formats md,json,sarif
