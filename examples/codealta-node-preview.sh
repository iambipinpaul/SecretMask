#!/usr/bin/env bash
# Preview CodeAlta Desktop against a private, temporary node in a Dev Container.
# Only use a disposable container and pair a computer you trust.
set +x
set -euo pipefail
umask 077

fail() { echo "$1" >&2; exit 1; }
[[ $# == 0 ]] || fail 'This preview takes no arguments.'
command -v altanode >/dev/null || fail 'Install CodeAlta.Node in the Dev Container first.'
status=$(secretmask-gateway status)
grep -Fxq 'SecretMask preview healthy on 127.0.0.1:5279' <<<"$status" ||
    fail 'Use a healthy SecretMask gateway in preview mode.'
grep -Fxq 'API clients enabled at https://127.0.0.1:5279/api' <<<"$status" ||
    fail 'Enable apiClients and rebuild the Dev Container.'

# CodeAlta 5.5 treats upper- and lowercase proxy names as duplicates.
for upper in HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY; do
    lower=${upper,,}
    if [[ -v "$upper" && -v "$lower" ]]; then
        [[ "${!upper}" == "${!lower}" ]] || fail "Resolve conflicting $upper and $lower settings."
        export -n "${upper?}"
    fi
done

base="$HOME/.local/share/secretmask-preview"
state="$base/state"
profile=$(mktemp -d "$base/alta-preview.XXXXXXXX")
trap 'rm -rf -- "$profile"' EXIT
# CodeAlta Node reads a provider file. Keep the local header in this private
# profile only. The regular CodeAlta profile and any provider keys stay separate.
key=$(secretmask gateway-key --state-dir "$state")
cat > "$profile/config.toml" <<TOML
[chat]
default_provider = "secretmask"

[providers.secretmask]
type = "anthropic"
display_name = "SecretMask preview"
model = "claude-sonnet-4-6"
single_model_id = "claude-sonnet-4-6"
api_url = "https://127.0.0.1:5279/api"
api_key_env = "SECRETMASK_PREVIEW_KEY"

[providers.secretmask.request.headers]
X-SecretMask-Key = "Bearer $key"
TOML
unset key CODEALTA_CONFIG_CONTENT
export SECRETMASK_PREVIEW_KEY=sk-ant-local-preview SSL_CERT_FILE="$state/ca.crt"

echo 'Temporary CodeAlta preview. Closing this node removes its demo profile and history.'
echo 'After startup, run this in another terminal in the same container to pair your desktop.'
printf 'altanode pair --data-root %q\n' "$profile"
altanode run --data-root "$profile" --name SecretMaskPreview --offline --no-plugins \
    --bind 127.0.0.1 --port 2585
