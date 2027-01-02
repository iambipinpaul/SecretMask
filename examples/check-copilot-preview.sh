#!/usr/bin/env bash
# Run as the configured remoteUser in a disposable SecretMask preview Dev Container.
# This checks Copilot CLI only. It never edits IDE settings.
set -euo pipefail
umask 077

stop() {
    printf '%s\n' "$1" >&2
    exit 1
}

(( $# == 0 )) || stop 'Run without arguments. This check uses two fixed test prompts.'
for tool in secretmask-gateway copilot timeout; do
    command -v "$tool" >/dev/null || stop "Missing $tool in the container."
done

status=$(secretmask-gateway status) || stop 'The SecretMask gateway is unavailable for this user.'
grep -Fqx 'SecretMask preview healthy on 127.0.0.1:5279' <<<"$status" ||
    stop 'Stopped before sending a prompt. Use a healthy preview container.'
grep -Fqx 'API clients enabled at https://127.0.0.1:5279/api' <<<"$status" ||
    stop 'Stopped before sending a prompt. Enable apiClients and rebuild the container.'
printf '%s\n' "$status"

# Keep the test away from project files and local instructions.
scratch=$(mktemp -d /tmp/secretmask-cli-check.XXXXXXXX)
trap 'rm -rf -- "$scratch"' EXIT
cd "$scratch"
export COPILOT_HOME="$scratch/copilot"
unset SECRETMASK_MODEL
check_prompt() {
    local prompt=$1 decision=$2 count=$3 reply expected
    expected="SecretMask local preview. Decision: $decision. Matches: $count. No request sent to a provider."
    reply=$(timeout --kill-after=5s 60s secretmask-gateway copilot --sync-session=off --silent \
        --no-auto-update --no-custom-instructions --disable-builtin-mcps \
        --disable-client-telemetry --no-color -p "$prompt") ||
        stop 'Copilot CLI did not finish successfully. Check its version and the gateway status.'
    [[ "$reply" == "$expected" ]] ||
        stop 'Unexpected reply. This check could not verify the local preview.'
    printf '%s\n' "$reply"
}

check_prompt 'Test a plain sentence.' allow 0
check_prompt 'Test pear-demo-4827 and sample-local-only-7298' mask 2
printf '%s\n' 'PASS for Copilot CLI only. This does not cover IDE chat or inline suggestions.'
