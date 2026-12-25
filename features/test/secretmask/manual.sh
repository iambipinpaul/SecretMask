#!/usr/bin/env bash
set -euo pipefail
secretmask-preview start
secretmask-preview status
test -s "$HOME/.local/share/secretmask-preview/provider.toml"
test ! -e "${CODEX_HOME:-$HOME/.codex}/config.toml"
