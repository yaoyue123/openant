#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
export OPENANT_API_KEY="${OPENANT_API_KEY:-sk-paddypbnqhhdqjwljmcqmyzwgckunwczecuznxnyvpglmcgl}"

cd "$SCRIPT_DIR"
exec npx pi "$@"
