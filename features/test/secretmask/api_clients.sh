#!/usr/bin/env bash
# Exercise the installed launchers through the real HTTPS listener. Tiny test
# clients make CI independent of any CLI downloads, login or provider.
set -euo pipefail
bash runtime.sh "${1:-managed}"
# The builder writes these options as root. The SSH user needs read access only.
for option in api-clients mask-anthropic mode configure home account smart-keys agent-namespace allow-empty-secrets allow-removed-secret-files; do
    file="/usr/local/share/secretmask/$option"
    [[ -r "$file" && ! -w "$file" ]]
done
secretmask-gateway start
secretmask-gateway status | grep -F 'SecretMask preview healthy'
secretmask-gateway status | grep -F 'API clients enabled'
profile="${CODEX_HOME:-$HOME/.codex}/config.toml"
if [[ ${1:-managed} == aot ]]; then
    test -s "$profile"
    export EXPECT_CLAUDE=mask
else
    test ! -e "$profile"
    export EXPECT_CLAUDE=block
fi
tools=$(mktemp -d)
trap 'rm -rf "$tools"' EXIT
cat > "$tools/check" <<'PY'
#!/usr/bin/python3 -I
import http.client
import json
import os
from pathlib import Path
import ssl
import sys
import tomllib

env = os.environ
client = Path(sys.argv[0]).name
assert sys.argv[-1] == "two arguments preserved"
if client == "claude":
    assert "--bare" in sys.argv
    assert env["ANTHROPIC_BASE_URL"] == "https://127.0.0.1:5279/api"
    assert env["ANTHROPIC_API_KEY"] == "sk-ant-secretmask-preview"
    assert "ANTHROPIC_AUTH_TOKEN" not in env
    header = env["ANTHROPIC_CUSTOM_HEADERS"]
    path = "/api/v1/messages?beta=true"
    body = {"messages": [{"role": "user", "content": "pear-demo-4827"}]}
else:
    path = "/api/v1/responses"
    body = {"input": "pear-demo-4827"}
    url = "https://127.0.0.1:5279/api/v1"
    if client == "copilot":
        assert env["COPILOT_PROVIDER_BASE_URL"] == url and env["COPILOT_OFFLINE"] == "true"
        assert env["COPILOT_PROVIDER_TYPE"] == "openai" and env["COPILOT_PROVIDER_WIRE_API"] == "responses"
        assert env["COPILOT_PROVIDER_API_KEY"] == "sk-secretmask-preview"
        assert "COPILOT_PROVIDERS_CONFIG" not in env and "COPILOT_PROVIDER_BEARER_TOKEN" not in env
        header = env["COPILOT_PROVIDER_HEADERS"]
    elif client == "grok":
        path = "/api/grok/v1/responses"
        home = Path(env["GROK_HOME"])
        assert home.stat().st_mode & 0o077 == 0
        config = home / "config.toml"
        assert config.stat().st_mode & 0o077 == 0
        assert env["XAI_API_KEY"] == "xai-secretmask-preview" and env["XAI_API_KEY"] not in config.read_text()
        assert sys.argv[1:3] == ["-m", "secretmask"] and "--disable-web-search" in sys.argv
        assert sys.argv[sys.argv.index("--tools") + 1] == ""
        assert "GROK_MODELS_BASE_URL" not in env and "GROK_MODELS_LIST_URL" not in env
        settings = tomllib.loads(config.read_text())
        assert settings["models"]["allowed_models"] == ["secretmask"]
        model = settings["model"]["secretmask"]
        assert model["model"] == "grok-4.7" and model["env_key"] == "XAI_API_KEY"
        assert model["base_url"] == env["GROK_XAI_API_BASE_URL"] == "https://127.0.0.1:5279/api/grok/v1"
        assert model["api_backend"] == "responses"
        header = "X-SecretMask-Key: " + model["extra_headers"]["X-SecretMask-Key"]
    else:
        assert client == "altacli" and sys.argv[1:4] == ["run", "-m", "secretmask:gpt-5.4"]
        assert "--ephemeral" in sys.argv and "--ignore-user-config" in sys.argv
        config = tomllib.loads(env["CODEALTA_CONFIG_CONTENT"])["providers"]["secretmask"]
        assert config["api_url"] == url and config["type"] == "openai-responses"
        assert env[config["api_key_env"]] == "sk-secretmask-preview"
        assert config["single_model_id"] == "gpt-5.4"
        header = "X-SecretMask-Key: " + config["request"]["headers"]["X-SecretMask-Key"]

name, value = header.split(": ", 1)
assert name == "X-SecretMask-Key" and value.startswith("Bearer ") and value[7:] not in " ".join(sys.argv)
ca = env["SSL_CERT_FILE" if client in ("altacli", "grok") else "NODE_EXTRA_CA_CERTS"]
tls = ssl.create_default_context(cafile=ca)
conn = http.client.HTTPSConnection("127.0.0.1", 5279, context=tls, timeout=10)
conn.request("POST", path, json.dumps(body), {"Content-Type": "application/json", name: value})
response = conn.getresponse()
data = response.read().decode()
conn.close()
assert response.status == 200 and value[7:] not in data and "pear-demo-4827" not in data
result = json.loads(data)
assert result["preview"] is True and result["forwarded"] is False and result["matches"] == 1
assert result["decision"] == (env["EXPECT_CLAUDE"] if client == "claude" else "mask")
print("PASS", client, "launcher and offline decision")
PY
chmod +x "$tools/check"
for command in claude copilot altacli grok; do ln -s check "$tools/$command"; done
export PATH="$tools:$PATH" ANTHROPIC_AUTH_TOKEN=unrelated COPILOT_PROVIDER_BEARER_TOKEN=unrelated
export NODE_EXTRA_CA_CERTS=/etc/ssl/certs/ca-certificates.crt COPILOT_PROVIDERS_CONFIG="$tools/unused"
export GROK_HOME="$tools/profile" XAI_API_KEY=unrelated GROK_MODELS_LIST_URL=unused GROK_MODELS_BASE_URL=unused
mkdir "$GROK_HOME"
echo unchanged > "$GROK_HOME/config.toml"
for command in claude copilot codealta grok; do
    secretmask-gateway "$command" --fixture "two arguments preserved"
done
[[ "$(cat "$GROK_HOME/config.toml")" == unchanged && "$XAI_API_KEY" == unrelated ]]
if result=$(SECRETMASK_MODEL='bad"model' secretmask-gateway grok 2>&1); then exit 1; fi
[[ "$result" == *"Invalid SECRETMASK_MODEL"* ]]
touch "$GROK_HOME/requirements.toml"
if result=$(secretmask-gateway grok 2>&1); then exit 1; fi
[[ "$result" == *"managed user settings"* ]]
if result=$(SECRETMASK_MODEL='bad"model' secretmask-gateway codealta 2>&1); then exit 1; fi
[[ "$result" == *"Invalid SECRETMASK_MODEL"* ]]
if result=$(CLAUDE_CODE_USE_VERTEX=1 secretmask-gateway claude 2>&1); then exit 1; fi
[[ "$result" == *"Use the Anthropic API directly"* ]]
if result=$(NO_PROXY=one no_proxy=two secretmask-gateway codealta 2>&1); then exit 1; fi
[[ "$result" == *"matching NO_PROXY and no_proxy"* ]]
if compgen -G "$HOME/.local/share/secretmask-preview/client.*" > /dev/null; then exit 1; fi
