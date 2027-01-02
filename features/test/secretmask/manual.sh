#!/usr/bin/env bash
set -euo pipefail
bash runtime.sh "${1:-managed}"
secretmask-preview start
secretmask-preview status
test -s "$HOME/.local/share/secretmask-preview/provider.toml"
grep -qx 'forced_login_method = "chatgpt"' "$HOME/.local/share/secretmask-preview/provider.toml"
test ! -e "${CODEX_HOME:-$HOME/.codex}/config.toml"
test ! -e /usr/local/share/secretmask/client.sh
for command in claude copilot codealta grok; do
    if result=$(secretmask-gateway "$command" 2>&1); then exit 1; fi
    grep -q 'Only Codex with ChatGPT sign-in' <<<"$result"
done
echo "PASS  manual configuration requires ChatGPT and removed launchers cannot run"
