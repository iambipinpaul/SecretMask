#!/usr/bin/env bash
# Only run in a disposable test container. No Codex account or provider call.
set -euo pipefail
bash runtime.sh "${1:-managed}"
umask 077
bash ssh-env.sh
grep -q '^model_provider = "secretmask-chatgpt"$' "${CODEX_HOME:-$HOME/.codex}/config.toml"
blocked() {
    local message
    if message=$(secretmask-gateway status 2>&1); then exit 1; fi
    grep -q 'Live forwarding blocked' <<<"$message"
}
blocked
if secretmask-preview start; then exit 1; fi
mkdir -p "$HOME/.microsoft/usersecrets" "$HOME/.aspire/secrets"
dotnet=$(mktemp -d "$HOME/.microsoft/usersecrets/sm-test-XXXXXXXX")
aspire=$(mktemp -d "$HOME/.aspire/secrets/sm-test-XXXXXXXX")
printf '%s\n' '{"Demo":"synthetic-dotnet-4286"}' > "$dotnet/secrets.json"
secretmask-gateway status | grep -q 'live healthy'
printf '%s\n' '{"Other":"synthetic-aspire-5137"}' > "$aspire/Development.json"
secretmask-gateway start
rm "$aspire/Development.json"
blocked
echo 'PASS  Live mode waits for secrets, detects both stores and blocks if a source disappears'
