#!/bin/bash
set -euo pipefail
umask 077
app=/usr/local/bin/secretmask
assets=/usr/local/share/secretmask
# Retain the 0.1.x paths referenced by existing Codex credential helpers.
base="$HOME/.local/share/secretmask-preview"
state="$base/state"
config="${CODEX_HOME:-$HOME/.codex}/config.toml"
ca="$assets/ca.crt"
fail() { printf 'SecretMask: %s\n' "$*" >&2; exit 1; }
[[ $EUID != 0 && "$HOME" == "$(cat "$assets/home")" && -O "$HOME" ]] || fail 'Run as the configured non-root remoteUser.'
[[ ! -L "$base" && ! -L "$state" ]] || fail 'Refusing symlinked state.'
mode=$(cat "$assets/mode")
allow_empty=false
configure=$(cat "$assets/configure")
case "$mode" in
  preview) preview=true; options=(--preview --file "$assets/demo.json") ;;
  live)
    [[ ${0##*/} != secretmask-preview ]] || fail 'This container uses live mode. Use secretmask-gateway.'
    preview=false
    options=(--discover --wait-for-secrets)
    allow_empty=$(cat "$assets/allow-empty-secrets")
    case "$allow_empty" in
      true) options+=(--allow-empty-secrets) ;;
      false) ;;
      *) fail 'Unknown empty-store policy. Rebuild the container.' ;;
    esac
    case "$(cat "$assets/allow-removed-secret-files")" in
      true) options+=(--allow-removed-secret-files) ;;
      false) ;;
      *) fail 'Unknown file removal policy. Rebuild the container.' ;;
    esac
    ;;
  *) fail 'Unknown gateway mode. Rebuild the container.' ;;
esac
api_clients=$(cat "$assets/api-clients")
case "$api_clients:$(cat "$assets/mask-anthropic")" in
    false:false) ;;
    true:false) options+=(--api-clients) ;;
    true:true) options+=(--api-clients --mask-anthropic) ;;
    *) fail 'Unknown API client policy. Rebuild the container.' ;;
esac
if [[ -s "$assets/agent-namespace" ]]; then
    agent_namespace=$(cat "$assets/agent-namespace")
    if [[ -n "$agent_namespace" ]]; then options+=(--agent-namespace "$agent_namespace"); fi
fi
smart_keys=$(cat "$assets/smart-keys")
if [[ -n "$smart_keys" ]]; then
    options+=(--smart-keys "$smart_keys")
    if [[ "$mode" == preview ]]; then
        options+=(--file "$assets/smart-demo.json")
    fi
fi
waiting=false
empty=false
warning='No active secret values found. Live requests can reach the provider. Previously loaded values stay masked until shutdown. Check any expected mounts before sending sensitive text.'
blocked='Live forwarding blocked. Check required files, permissions and JSON in the .NET and Aspire stores.'
if [[ "$allow_empty" == false ]]; then blocked+=' At least one usable value is required.'; fi
health() {
    local response
    waiting=false
    empty=false
    response=$(curl -qs --max-time 2 --noproxy '*' --cacert "$ca" -w '%{http_code}' https://127.0.0.1:5279/health) || return 1
    if [[ "$mode" == live && "$response" == '{"service":"SecretMask","preview":false,"ready":false}503' ]]; then
        waiting=true
        return 0
    fi
    if [[ "$allow_empty" == true && "$response" == '{"service":"SecretMask","preview":false,"empty_stores":true}200' ]]; then
        empty=true
        return 0
    fi
    [[ "$response" == '{"service":"SecretMask","preview":'"$preview"'}200' ]]
}
case "${1:-status}" in
  status|claude|copilot|codealta|grok)
    health || fail "Expected $mode gateway on 127.0.0.1:5279. Check startup and secret sources."
    [[ "$waiting" == false ]] || fail "$blocked"
    if [[ "$empty" == true ]]; then echo "Warning: $warning" >&2; fi
    if [[ "${1:-status}" != status ]]; then
        [[ "$api_clients" == true ]] || fail 'Set apiClients to true and rebuild the container.'
        # Scope the CA and credentials to this one client process.
        source "$assets/client.sh"
        launch_client "$@"
        exit $?
    fi
    echo "SecretMask $mode healthy on 127.0.0.1:5279"
    if [[ "$api_clients" == true ]]; then echo "API clients enabled at https://127.0.0.1:5279/api"; fi
    exit 0 ;;
  start) ;;
  *) fail 'Usage: secretmask-gateway start|status|claude|copilot|codealta|grok [arguments...]' ;;
esac
mkdir -p "$base"
[[ -O "$base" ]] || fail 'Gateway state must be owned by the current user.'
chmod 700 "$base"
cd "$base"
exec 9>"$base/start.lock"
flock -w 30 9 || fail 'Another startup is still in progress.'
"$app" init --state-dir "$state"
"$app" codex-config --state-dir "$state" --port 5279 > "$base/provider.tmp"
mv -f "$base/provider.tmp" "$base/provider.toml"
if [[ "$configure" == true ]]; then
    [[ ! -L "$config" && ! -L "${config%/*}" ]] || fail 'Refusing symlinked Codex settings.'
    # Pin a fresh profile to loopback even when live discovery cannot start.
    # Otherwise Codex could silently use its default provider without masking.
    if [[ ! -e "$config" ]]; then
        mkdir -p "${config%/*}"
        (set -o noclobber; cat "$base/provider.toml" > "$config")
    fi
    python3 -I "$assets/verify.py" "$config" "$base/provider.toml"
    [[ "${CODEX_CA_CERTIFICATE:-}" == "$ca" ]] || fail 'Check the CODEX_CA_CERTIFICATE container environment variable.'
fi
# Hand the lifetime lock to the detached supervisor, never the startup lock.
exec 8>>"$base/supervisor.lock"
if flock -w 0.2 8; then
    nohup setsid "$assets/supervise.sh" "$app" --chatgpt --state-dir "$state" --port 5279 "${options[@]}" \
        </dev/null >/dev/null 2>&1 9>&- &
fi
exec 8>&-
if ! health; then
    for _ in {1..60}; do
        sleep 0.2
        if health; then break; fi
    done
    health || fail "The $mode gateway did not become ready. Check port 5279 and the private state directory."
fi
if [[ "$waiting" == true ]]; then
    echo "SecretMask: $blocked" >&2
elif [[ "$configure" == true ]]; then
    echo "SecretMask $mode provider ready. Use a new container-local Codex session."
else
    echo "SecretMask $mode gateway ready. Codex settings unchanged. See ~/.local/share/secretmask-preview/provider.toml."
fi
if [[ "$empty" == true ]]; then echo "Warning: $warning" >&2; fi
