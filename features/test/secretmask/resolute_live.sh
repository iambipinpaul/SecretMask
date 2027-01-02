#!/usr/bin/env bash
# Only run in a disposable test container. No Codex account or provider call.
set -euo pipefail
bash runtime.sh "${1:-managed}"
umask 077
bash ssh-env.sh
grep -q '^model_provider = "secretmask-chatgpt"$' "${CODEX_HOME:-$HOME/.codex}/config.toml"
grep -qx 'forced_login_method = "chatgpt"' "${CODEX_HOME:-$HOME/.codex}/config.toml"
blocked() {
    local message
    if message=$(secretmask-gateway status 2>&1); then exit 1; fi
    grep -q 'Live forwarding blocked' <<<"$message"
}
empty_policy=${2:-allow}
removal_policy=${3:-allow}
if [[ $empty_policy == wait ]]; then
    blocked
else
    status=$(secretmask-gateway status 2>&1)
    grep -q 'live healthy' <<<"$status"
    grep -q 'No active secret values' <<<"$status"
fi
if secretmask-preview start; then exit 1; fi
mkdir -p "$HOME/.microsoft/usersecrets" "$HOME/.aspire/secrets"
dotnet=$(mktemp -d "$HOME/.microsoft/usersecrets/sm-test-XXXXXXXX")
aspire=$(mktemp -d "$HOME/.aspire/secrets/sm-test-XXXXXXXX")
printf '%s\n' '{' > "$dotnet/secrets.json"
blocked
printf '%s\n' '{"Demo":"synthetic-dotnet-4286"}' > "$dotnet/secrets.json"
status=$(secretmask-gateway status 2>&1)
[[ "$status" == *'live healthy'* && "$status" != *'No active secret values'* ]]
copy="$HOME/.microsoft/usersecrets/d3cdd918-d877-4066-a8f5-49a6c7082269"
mkdir "$copy"
cp "$dotnet/secrets.json" "$copy/secrets.json"
secretmask-gateway status
printf '%s\n' '{"Demo":"synthetic-rotated-5031"}' > "$dotnet/secrets.json"
secretmask-gateway status
rm "$copy/secrets.json"
rmdir "$copy"
secretmask-gateway status
printf '%s\n' '{"Other":"synthetic-aspire-5137"}' > "$aspire/Development.json"
secretmask-gateway start
rm "$aspire/Development.json"
if [[ $removal_policy == require ]]; then
    blocked
else
    secretmask-gateway status
fi
rm "$dotnet/secrets.json"
if [[ $removal_policy == require || $empty_policy == wait ]]; then
    blocked
else
    status=$(secretmask-gateway status 2>&1)
    [[ "$status" == *'live healthy'* && "$status" == *'No active secret values'* ]]
fi
printf '%s\n' '{"Other":"synthetic-aspire-1253"}' > "$aspire/Development.json"
printf '%s\n' '{' > "$dotnet/secrets.json"
blocked
printf '%s\n' '{"Demo":"synthetic-new-9358"}' > "$dotnet/secrets.json"
secretmask-gateway status
echo 'PASS  Live empty and removed file policies, rotation, isolated cleanup and recovery'
