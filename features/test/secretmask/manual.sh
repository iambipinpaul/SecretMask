#!/usr/bin/env bash
set -euo pipefail
bash runtime.sh "${1:-managed}"
secretmask-preview start
secretmask-preview status
test -s "$HOME/.local/share/secretmask-preview/provider.toml"
test ! -e "${CODEX_HOME:-$HOME/.codex}/config.toml"
