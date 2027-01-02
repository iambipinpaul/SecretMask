#!/usr/bin/env bash
# Only run in a disposable container. These client doubles make no requests.
set -euo pipefail
unset ANTHROPIC_API_KEY OPENAI_API_KEY XAI_API_KEY
tools=$(mktemp -d)
mkdir -p "$HOME/.microsoft/usersecrets"
store=$(mktemp -d "$HOME/.microsoft/usersecrets/api-test-XXXXXXXX")
trap 'rm -rf "$tools" "$store"' EXIT
cat > "$tools/check" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
case "${0##*/}" in
    claude)
        [[ "$1" == --fixture && "$ANTHROPIC_API_KEY" == sk-ant-live-fixture ]]
        [[ -z "${ANTHROPIC_AUTH_TOKEN:-}${CLAUDE_CODE_OAUTH_TOKEN:-}" ]] ;;
    copilot)
        [[ "$COPILOT_MODEL" == example-model && "$COPILOT_PROVIDER_API_KEY" == sk-live-fixture ]] ;;
    altacli)
        [[ "$OPENAI_API_KEY" == sk-live-fixture && "$*" == "run -m secretmask:example-model --fixture" ]] ;;
    grok)
        [[ "$XAI_API_KEY" == xai-live-fixture && "$*" == "-m secretmask --fixture" ]]
        grep -Fxq 'model = "example-model"' "$GROK_HOME/config.toml"
        ! grep -Fq "$XAI_API_KEY" "$GROK_HOME/config.toml" || exit 1 ;;
    *) exit 1 ;;
esac
echo "PASS  ${0##*/} live settings"
SH
chmod +x "$tools/check"
for command in claude copilot altacli grok; do ln -s check "$tools/$command"; done
export PATH="$tools:$PATH"
for client in copilot codealta claude grok; do
    if result=$(secretmask-gateway "$client" --fixture 2>&1); then exit 1; fi
    [[ "$result" == *"Live forwarding blocked"* ]]
done
echo '{"Test":"demo-live-4931"}' > "$store/secrets.json"
secretmask-gateway status | grep -F 'SecretMask live healthy'
for client in copilot codealta claude grok; do
    if result=$(secretmask-gateway "$client" --fixture 2>&1); then exit 1; fi
    [[ "$result" == *"_API_KEY."* ]]
done
export OPENAI_API_KEY=sk-live-fixture ANTHROPIC_API_KEY=sk-ant-live-fixture SECRETMASK_MODEL=example-model
export XAI_API_KEY=xai-live-fixture
export ANTHROPIC_AUTH_TOKEN=unrelated CLAUDE_CODE_OAUTH_TOKEN=unrelated
for client in copilot codealta claude grok; do secretmask-gateway "$client" --fixture; done
[[ "$ANTHROPIC_AUTH_TOKEN" == unrelated && "$CLAUDE_CODE_OAUTH_TOKEN" == unrelated ]]
