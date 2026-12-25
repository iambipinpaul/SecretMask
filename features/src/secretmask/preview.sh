#!/bin/bash
set -euo pipefail
umask 077
app=/usr/local/bin/secretmask
assets=/usr/local/share/secretmask
base="$HOME/.local/share/secretmask-preview"
state="$base/state"
config="${CODEX_HOME:-$HOME/.codex}/config.toml"
ca="$assets/ca.crt"
fail() { printf 'SecretMask: %s\n' "$*" >&2; exit 1; }
[[ $EUID != 0 && "$HOME" == "$(cat "$assets/home")" && -O "$HOME" ]] || fail 'Run as the configured non-root remoteUser.'
[[ ! -L "$base" && ! -L "$state" ]] || fail 'Refusing symlinked state.'
health() {
    local response
    response=$(curl -qfs --max-time 2 --noproxy '*' --cacert "$ca" https://127.0.0.1:5279/health) || return 1
    [[ "$response" == '{"service":"SecretMask","preview":true}' ]]
}
case "${1:-status}" in
  status) health || fail 'Local preview is unavailable.'; echo 'SecretMask preview healthy on 127.0.0.1:5279'; exit 0 ;;
  start) ;;
  *) fail 'Usage: secretmask-preview start|status' ;;
esac
mkdir -p "$base"
[[ -O "$base" ]] || fail 'Preview state must be owned by the current user.'
chmod 700 "$base"
cd "$base"
exec 9>"$base/start.lock"
flock -w 30 9 || fail 'Another startup is still in progress.'
"$app" init --state-dir "$state"
"$app" codex-config --state-dir "$state" --port 5279 > "$base/provider.tmp"
mv -f "$base/provider.tmp" "$base/provider.toml"
if [[ $(cat "$assets/configure") == true ]]; then
    [[ ! -L "$config" && ! -L "${config%/*}" ]] || fail 'Refusing symlinked Codex settings.'
    if [[ -e "$config" ]]; then
        python3 -I "$assets/verify.py" "$config" "$base/provider.toml"
    fi
fi
if ! health; then
    nohup "$app" --chatgpt --state-dir "$state" --port 5279 --preview --file "$assets/demo.json" \
        </dev/null >/dev/null 2>&1 9>&- &
    child=$!
    for step in {1..60}; do
        kill -0 "$child" 2>/dev/null || fail 'Preview exited. Check port 5279 and the private state directory.'
        if health; then break; fi
        sleep 0.2
    done
    health || fail 'Preview did not become ready.'
fi
if [[ $(cat "$assets/configure") == true ]]; then
    [[ "${CODEX_CA_CERTIFICATE:-}" == "$ca" ]] || fail 'Check the CODEX_CA_CERTIFICATE container environment variable.'
    if [[ ! -e "$config" ]]; then
        mkdir -p "${config%/*}"
        (set -o noclobber; cat "$base/provider.toml" > "$config")
    fi
    python3 -I "$assets/verify.py" "$config" "$base/provider.toml"
    echo 'SecretMask preview provider ready. Use a new container-local Codex session.'
else
    echo 'Codex settings unchanged. See ~/.local/share/secretmask-preview/provider.toml.'
fi
