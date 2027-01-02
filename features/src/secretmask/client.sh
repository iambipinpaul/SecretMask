# shellcheck shell=bash
# Sourced by secretmask-gateway only after checking the configured mode and TLS
# listener. Do not put keys in command arguments, profiles or container settings.
# The gateway provides ca, preview, base, app and state.
# shellcheck disable=SC2154
launch_client() (
    set +x
    local client=$1 url=https://127.0.0.1:5279/api model
    local header key trust="$ca" extra=${NODE_EXTRA_CA_CERTS:-} scratch
    local -a args=()
    shift

    if [[ "$client" == claude ]]; then
        [[ -z "${CLAUDE_CODE_USE_BEDROCK:-}${CLAUDE_CODE_USE_VERTEX:-}${CLAUDE_CODE_USE_FOUNDRY:-}" ]] ||
            fail 'Use the Anthropic API directly with this launcher.'
        if [[ "$preview" == true ]]; then
            export ANTHROPIC_API_KEY=sk-ant-secretmask-preview CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
            args+=(--bare)
        fi
        [[ -n "${ANTHROPIC_API_KEY:-}" ]] || fail 'Live Claude Code needs ANTHROPIC_API_KEY.'
        unset ANTHROPIC_AUTH_TOKEN CLAUDE_CODE_OAUTH_TOKEN
    elif [[ "$client" == grok ]]; then
        local profile=${GROK_HOME:-$HOME/.grok}
        [[ ! -e "$profile/requirements.toml" && ! -e "$profile/managed_config.toml" ]] ||
            fail 'Grok has managed user settings. A temporary profile would skip them.'
        if [[ "$preview" == true ]]; then export XAI_API_KEY=xai-secretmask-preview; fi
        [[ -n "${XAI_API_KEY:-}" ]] || fail 'Live Grok Build needs XAI_API_KEY.'
        model=${SECRETMASK_MODEL:-grok-4.7}
    else
        if [[ "$preview" == true ]]; then export OPENAI_API_KEY=sk-secretmask-preview; fi
        [[ -n "${OPENAI_API_KEY:-}" ]] || fail 'Live OpenAI requests need OPENAI_API_KEY.'
        model=${SECRETMASK_MODEL:-gpt-5.4}
    fi
    if [[ "$client" != claude ]]; then
        [[ "$model" =~ ^[A-Za-z0-9][A-Za-z0-9._:-]*$ ]] || fail 'Invalid SECRETMASK_MODEL.'
    fi
    if [[ "$client" == codealta || "$client" == grok ]]; then
        extra=${SSL_CERT_FILE:-/etc/ssl/certs/ca-certificates.crt}
    fi

    if [[ "$client" == grok || ( -n "$extra" && "$extra" != "$ca" ) ]]; then
        scratch=$(mktemp -d "$base/client.XXXXXXXX")
        trap 'rm -rf -- "$scratch"' EXIT
    fi
    # Keep any existing trust bundle. Only public certificates go in this file.
    if [[ -n "$extra" && "$extra" != "$ca" ]]; then
        [[ -f "$extra" && -r "$extra" ]] || fail 'Cannot read the existing certificate bundle.'
        trust="$scratch/ca.pem"
        { cat "$extra"; echo; cat "$ca"; } > "$trust"
    fi
    key=$("$app" gateway-key --state-dir "$state")
    header="X-SecretMask-Key: Bearer $key"
    case "$client" in
        claude)
            export ANTHROPIC_BASE_URL="$url" ANTHROPIC_CUSTOM_HEADERS="$header" NODE_EXTRA_CA_CERTS="$trust"
            claude "${args[@]}" "$@" ;;
        copilot)
            # A providers file or key command would take precedence over these settings.
            unset COPILOT_PROVIDERS_CONFIG COPILOT_PROVIDER_API_KEY_COMMAND COPILOT_PROVIDER_BEARER_TOKEN
            unset COPILOT_PROVIDER_MODEL_ID COPILOT_PROVIDER_WIRE_MODEL
            export COPILOT_PROVIDER_TYPE=openai COPILOT_PROVIDER_WIRE_API=responses COPILOT_PROVIDER_TRANSPORT=http
            export COPILOT_PROVIDER_API_KEY="$OPENAI_API_KEY" COPILOT_PROVIDER_BASE_URL="$url/v1" COPILOT_MODEL="$model"
            export COPILOT_PROVIDER_HEADERS="$header" COPILOT_PROVIDER_VISION=false NODE_EXTRA_CA_CERTS="$trust"
            if [[ "$preview" == true ]]; then export COPILOT_OFFLINE=true; fi
            copilot "$@" ;;
        grok)
            # The unified CLI reads custom model headers from config.toml.
            # Keep the local gateway key in a private, per-run home only.
            unset GROK_MODELS_BASE_URL GROK_MODELS_LIST_URL
            export GROK_HOME="$scratch" SSL_CERT_FILE="$trust" GROK_DISABLE_AUTOUPDATER=1
            export GROK_XAI_API_BASE_URL="$url/grok/v1" GROK_DEFAULT_MODEL=secretmask GROK_PROMPT_SUGGESTIONS=0
            cat > "$scratch/config.toml" <<TOML
[models]
default = "secretmask"
session_summary = "secretmask"
allowed_models = ["secretmask"]
[model.secretmask]
model = "$model"
base_url = "$url/grok/v1"
env_key = "XAI_API_KEY"
api_backend = "responses"
extra_headers = { "X-SecretMask-Key" = "Bearer $key" }
TOML
            if [[ "$preview" == true ]]; then
                args+=(--disable-web-search --no-memory --no-subagents --max-turns 1 --tools '')
            fi
            grok -m secretmask "${args[@]}" "$@" ;;
        codealta)
            # Docker can set both spellings. CodeAlta 5.5 builds a case-insensitive
            # dictionary. Keep the same proxy settings in the child, once each.
            local upper lower
            for upper in HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY; do
                lower=${upper,,}
                if [[ -v "$upper" && -v "$lower" ]]; then
                    [[ "${!upper}" == "${!lower}" ]] || fail "CodeAlta needs matching $upper and $lower settings."
                    export -n "${upper?}"
                fi
            done
            export SSL_CERT_FILE="$trust"
            export CODEALTA_CONFIG_CONTENT="[providers.secretmask]
type = \"openai-responses\"
api_key_env = \"OPENAI_API_KEY\"
api_url = \"$url/v1\"
single_model_id = \"$model\"
[providers.secretmask.request.headers]
X-SecretMask-Key = \"Bearer $key\""
            if [[ "$preview" == true ]]; then
                args+=(--ephemeral --ignore-user-config --no-mcp --no-plugins --no-skills --no-sub-sessions --disable-tools '*')
            fi
            altacli run -m "secretmask:$model" "${args[@]}" "$@" ;;
    esac
)
