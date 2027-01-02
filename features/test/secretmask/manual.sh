#!/usr/bin/env bash
set -euo pipefail
bash runtime.sh "${1:-managed}"
secretmask-preview start
secretmask-preview status
test -s "$HOME/.local/share/secretmask-preview/provider.toml"
test ! -e "${CODEX_HOME:-$HOME/.codex}/config.toml"
if result=$(secretmask-gateway copilot 2>&1); then exit 1; fi
[[ "$result" == *"Set apiClients to true"* ]]
