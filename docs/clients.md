# Try Grok Build, Copilot CLI, CodeAlta and Claude Code

**You can test all four clients without signing in or paying for a model.** Preview runs the filter locally and replies with a decision and a match count. It never sends a model request upstream. Use only fictional values. A client can keep its own history or make separate network calls.

Choose [Dev Container](#dev-container) if you already run SecretMask with Codex. For a quick check from the repository, use [standalone preview](#standalone-preview).

**Using an IDE or desktop app?** Open a terminal inside the Dev Container for the CLI commands. Built-in chat needs its own provider settings. You can also [try CodeAlta Desktop over SSH](#codealta-desktop-over-ssh) with its native Anthropic provider.

## Which client to try first

| Order | Client | Why this order | Default on a text match |
| --- | --- | --- | --- |
| 1 | [Grok Build](https://docs.grok.com/build/settings/reference) | The unified CLI can use Grok's Responses API through a temporary profile. | Mask on Grok Responses |
| 2 | [GitHub Copilot CLI](https://docs.github.com/en/copilot/how-tos/copilot-cli/set-up-copilot-cli/authenticate-copilot-cli#offline-mode) | Its custom provider supports an offline CLI mode, with no GitHub sign-in. | Mask on OpenAI Responses |
| 3 | [CodeAlta CLI](https://github.com/CodeAlta/CodeAlta/blob/e00ec75330ef9be744dd2f50fc045fa44757a744/site/docs/model-providers/configuration.md) | Its own agent can use the same route. Naming a single model avoids a separate model discovery request. | Mask on OpenAI Responses |
| 4 | [Claude Code](https://code.claude.com/docs/en/llm-gateway-protocol) | Anthropic Messages has its own streaming format and conversation signatures. Test blocking before trying experimental rewriting. | Block on Anthropic Messages |

The client and provider are separate choices. These examples route Copilot CLI and CodeAlta to the OpenAI API. They do **not** cover GitHub-hosted Copilot, the VS Code extension, CodeAlta's built-in sign-in providers, Grok's Agents Window or subscription sessions for Grok and Claude. [Codex with ChatGPT sign-in](gateway.md#codex-with-chatgpt-sign-in) keeps its own route.

## Dev Container

In a test project, merge this entry into `.devcontainer/devcontainer.json`. Keep your image and non-root development user. If SecretMask is already installed, update the existing entry. Remove `"configureCodex": false` to also set up a missing Codex profile.

```json
{
  "features": {
    "ghcr.io/iambipinpaul/secretmask-features/secretmask:0.1": {
      "mode": "preview",
      "apiClients": true,
      "configureCodex": false
    }
  },
  "portsAttributes": {
    "5279": { "onAutoForward": "ignore" }
  }
}
```

Rebuild and open a terminal inside the container. Run `secretmask-gateway status` and check for both `SecretMask preview healthy` and `API clients enabled`. If the second line is missing, check whether a lockfile pins an older release. Install your chosen client separately. From a trusted project folder, try one command at a time.

```sh
secretmask-gateway grok -p "Test pear-demo-4827 and sample-local-only-7298"
secretmask-gateway copilot --sync-session=off -s -p "Test pear-demo-4827 and sample-local-only-7298"
secretmask-gateway codealta "Test pear-demo-4827 and sample-local-only-7298"
secretmask-gateway claude -p "Test pear-demo-4827 and sample-local-only-7298"
```

Expect `SecretMask local preview. Decision: mask. Matches: 2. No request sent to a provider.` Claude Code says `block` in place of `mask`. Context can repeat a value, so the count may be higher. A normal model answer does not confirm this route. Stop and check the configuration if the preview marker is missing.

Start each new session through the launcher. Plain client commands can go directly to another provider. The launchers set local trust for the child process and leave existing client profiles alone.

- Grok Build uses a new private `GROK_HOME` for each run. It reads the local gateway header from a temporary `config.toml`. Its provider key stays in the environment. The launcher removes this directory and its session history on exit. It stops if the original profile has managed settings. Preview also disables built-in tools, subagents, memory and web search.
- Claude uses `--bare` in preview. Copilot uses `COPILOT_OFFLINE=true`. Even with [session sync](https://docs.github.com/en/copilot/concepts/security-governance-and-network-settings/session-data) off, Copilot can save the original prompt in its local history. CodeAlta runs `altacli run` with a temporary session, tools disabled and user settings ignored in preview.

For a repeatable Copilot CLI test, run `bash examples/check-copilot-preview.sh` from the SecretMask checkout inside the container. The [script](../examples/check-copilot-preview.sh) checks preview mode, uses a temporary profile and verifies both a clean prompt and a prompt with two fictional secrets.

To test a [local build](../features/README.md#build-and-release), copy the built `features/src/secretmask` directory into a new `.devcontainer/secretmask` folder in your test project. Replace the registry reference with `"./secretmask"` and rebuild. Keep the binaries out of version control.

## CodeAlta Desktop over SSH

**Run CodeAlta Desktop on your computer. Run CodeAlta Node and SecretMask together inside the Dev Container.** The node sends model requests. The desktop shows the session.

CodeAlta has [two ways to use Claude](https://github.com/CodeAlta/CodeAlta/blob/e00ec75330ef9be744dd2f50fc045fa44757a744/doc/providers.md#L3-L16). With `anthropic`, CodeAlta runs the agent and calls the Claude API. With `claude-code`, it starts the Claude Code program. This preview uses `anthropic` and needs no Claude Code installation or paid account. The separate `secretmask-gateway codealta` command uses OpenAI Responses.

1. Prepare a **disposable** [preview container](#dev-container) with `apiClients` enabled. Install [CodeAlta Desktop](https://codealta.io/docs/getting-started/) locally and [CodeAlta Node](https://codealta.io/docs/fleet/machines/#install-codealta-node-by-hand) inside the container. We tested 5.5.0 with .NET 11. Make sure `altanode` is on the container user's `PATH`.
2. On your computer, open an SSH tunnel to the node. Replace `my-container` with the SSH alias that signs you directly into the container. Keep the terminal open. If port 2585 is busy, check for an existing node or an automatic IDE forward. Keep ports 5278 and 5279 private.

   ```sh
   ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:2585:127.0.0.1:2585 my-container
   ```

3. In the container, run the [preview helper](../examples/codealta-node-preview.sh) from the SecretMask checkout. It starts a separate profile that listens only on the container's loopback address.

   ```sh
   bash examples/codealta-node-preview.sh
   ```

4. Once the node starts, run the printed `altanode pair --data-root …` command in another terminal inside the same container. Only pair your own trusted computer. A paired device can start sessions and run commands. Keep the one-time link private.
5. In CodeAlta Desktop, open **Settings → Fleet → Machines → Add a machine → With a pairing link**. Paste the link, compare all six words and select **Pair**. In a new chat choose **Run on → SecretMaskPreview**, **Chat (no project)** and the **SecretMask preview** provider.
6. Send `Test a plain sentence.` and expect the local preview to say `allow`. Then send `Test pear-demo-4827 and sample-local-only-7298`. Expect `block` and two matches with the default options. If you get a normal model answer, stop and check the selected machine and provider.

SecretMask blocks a matching Anthropic request locally by default. Rewriting earlier messages can invalidate [Claude's signed conversation history](https://code.claude.com/docs/en/llm-gateway-protocol). The optional `maskAnthropic` setting lets you try replacing ordinary text. Live compatibility requires a separate test.

Press Ctrl+C in the node terminal and then in the tunnel terminal. The helper keeps the local gateway header in a private, temporary file outside the project. On normal exit it removes that profile, including its history and pairing. Remove the offline test machine from Desktop. Your regular node profile stays separate. This helper refuses live mode.

## Other desktop and IDE chats

| Client | What to use |
| --- | --- |
| Codex Desktop | [Connect directly to the container over SSH](../features/README.md#ssh-and-provider-settings). Verify the preview in a new remote chat. |
| Claude Code in VS Code or Claude Desktop | These start separate processes. Check the [VS Code environment settings](https://code.claude.com/docs/en/vs-code-settings) or [Desktop SSH requirements](https://code.claude.com/docs/en/desktop-ssh). The CLI launcher applies to its own process only. |
| GitHub Copilot in VS Code | The [remote agent host option for custom models](https://code.visualstudio.com/docs/agent-customization/model-providers#bring-your-own-language-model-key) requires public HTTPS endpoints. Use Copilot CLI inside the container. Keep the gateway private. |
| GitHub Copilot in Rider | Use Copilot CLI in the container terminal. The launcher does not configure the Rider plugin, its chat or inline suggestions. |
| GitHub Copilot desktop app | Connecting over SSH selects a workspace. The app uses its own [model provider settings](https://docs.github.com/en/copilot/how-tos/github-copilot-app/add-llm-models). Masking in signed-in app sessions is unverified. |
| Grok Agents Window | [Grok routes its app requests through its servers](https://docs.grok.com/build/agents-window/help/models-and-usage/api-keys). Use Grok Build CLI inside the container. |

## Standalone preview

Use the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0). From the repository root, start the API listener and leave it running. It only reads the example file. Keep port 5278 private.

```sh
dotnet run --project src -c Release -- --preview --file "$PWD/examples/demo.json"
```

In a second terminal, use the same checkout. The CLI examples set fictional keys for one invocation. You can also check the listener with just curl.

```sh
curl --noproxy '*' -sS http://127.0.0.1:5278/v1/messages \
  -H 'Content-Type: application/json' \
  -d '{"messages":[{"role":"user","content":"Test pear-demo-4827"}]}'
```

Look for `"preview":true`, `"forwarded":false`, `"matches":1` and `"decision":"block"`. Change the path to `/v1/chat/completions` to check the OpenAI `mask` decision.

### Grok Build

Use the [unified CLI](https://docs.grok.com/build/overview) in a disposable, unmanaged environment. The example uses [grok.toml](../examples/grok.toml) in a temporary home. It skips your regular profile and deletes this test session when it exits.

```sh
(
  set -eu
  umask 077
  unset GROK_MODELS_BASE_URL GROK_MODELS_LIST_URL
  GROK_HOME=$(mktemp -d)
  export GROK_HOME
  trap 'rm -rf -- "$GROK_HOME"' EXIT
  cp examples/grok.toml "$GROK_HOME/config.toml"
  GROK_XAI_API_BASE_URL=http://127.0.0.1:5278/grok/v1 XAI_API_KEY=xai-secretmask-preview \
    GROK_DISABLE_AUTOUPDATER=1 GROK_PROMPT_SUGGESTIONS=0 \
    grok -m secretmask --disable-web-search --no-memory --no-subagents --max-turns 1 --tools '' \
    -p "Test pear-demo-4827 and sample-local-only-7298"
)
```

Grok can send more than one model request per turn. Check that you see a single preview answer and a successful exit. For a live text-only check in the Dev Container, use `secretmask-gateway grok --tools '' --disable-web-search --no-subagents --no-memory -p "Repeat this fictional value only"`.

### GitHub Copilot CLI

Use an OpenAI-compatible provider. A file named by `COPILOT_PROVIDERS_CONFIG` takes precedence over the environment. The example removes conflicting settings in a subshell. See `copilot help providers-env` and the [GitHub provider guide](https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/add-llm-models).

```sh
(
  unset COPILOT_PROVIDERS_CONFIG COPILOT_PROVIDER_API_KEY_COMMAND COPILOT_PROVIDER_BEARER_TOKEN
  COPILOT_OFFLINE=true COPILOT_PROVIDER_TYPE=openai \
  COPILOT_PROVIDER_BASE_URL=http://127.0.0.1:5278/v1 \
  COPILOT_PROVIDER_WIRE_API=responses COPILOT_PROVIDER_TRANSPORT=http \
  COPILOT_PROVIDER_API_KEY=sk-secretmask-preview COPILOT_MODEL=gpt-5.4 \
  copilot --sync-session=off -s -p "Test pear-demo-4827 and sample-local-only-7298"
)
```

### CodeAlta CLI

Use [the example TOML](../examples/codealta.toml) for one run. `--ephemeral` keeps this test out of your shared history. Run from a project folder where you have write access. CodeAlta 5.5 treats upper- and lowercase proxy variables as duplicates. This Bash example keeps one copy of identical settings for the child process.

```bash
(
  for upper in HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY; do
    lower=${upper,,}
    if [[ -v "$upper" && -v "$lower" ]]; then
      [[ "${!upper}" == "${!lower}" ]] || { echo "Resolve conflicting $upper and $lower settings." >&2; exit 1; }
      export -n "${upper?}"
    fi
  done
  CODEALTA_CONFIG_CONTENT="$(cat examples/codealta.toml)" OPENAI_API_KEY=sk-secretmask-preview \
    altacli run --ephemeral --ignore-user-config --strict-config --no-mcp --no-plugins \
    --no-skills --no-sub-sessions --disable-tools '*' -m secretmask:gpt-5.4 \
    "Test pear-demo-4827 and sample-local-only-7298"
)
```

### Claude Code

Use the base address **without** `/v1`. Claude Code appends it. The subshell clears conflicting provider and sign-in settings for this command only. `--bare` skips saved sign-in details.

```sh
(
  unset CLAUDE_CODE_USE_BEDROCK CLAUDE_CODE_USE_VERTEX CLAUDE_CODE_USE_FOUNDRY
  unset ANTHROPIC_AUTH_TOKEN CLAUDE_CODE_OAUTH_TOKEN ANTHROPIC_CUSTOM_HEADERS
  CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
    ANTHROPIC_BASE_URL=http://127.0.0.1:5278 ANTHROPIC_API_KEY=sk-ant-secretmask-preview \
    claude --bare --no-session-persistence -p "Test pear-demo-4827 and sample-local-only-7298"
)
```

Stop the listener with Ctrl+C. To try experimental Anthropic masking offline, restart the same preview command with `--mask-anthropic`. Expect `mask` instead of `block`. A preview cannot establish whether a provider will accept a rewritten conversation.

## Live use

**Live requests can cost money.** Use an API key for the selected provider. A personal Claude or GitHub login does not supply that key. Never copy a browser token, Codex credential or GitHub token into these settings. Keep keys out of the repository, command arguments and Feature options.

1. Confirm the preview first. Supply development stores inside the container using the [live setup](../features/README.md#use-live-mode). To require mounted stores, set `allowEmptySecrets` and `allowRemovedSecretFiles` to `false`. Keep `apiClients` enabled, set `mode` to `live` and rebuild.
2. Supply the key through your private environment. Use `XAI_API_KEY` (`xai-`) for Grok Build, `OPENAI_API_KEY` (`sk-`) for Copilot CLI or the CodeAlta CLI launcher, and `ANTHROPIC_API_KEY` (`sk-ant-`) for Claude Code. Grok defaults to `grok-4.7`. The two OpenAI launchers default to `gpt-5.4`. Set `SECRETMASK_MODEL` for one invocation to select another Responses model available to that provider key. Use Claude Code's `--model` option for Anthropic.
3. Run `secretmask-gateway status`. Check for `SecretMask live healthy` and any warnings. Test in a disposable project with a new fictional value in a loaded store. Ask the model to repeat only the test string. An OpenAI reply may show `[SECRET]`. Claude should stop locally on a match. A reply alone cannot prove what the provider received.
4. To return to preview, restore `"mode": "preview"` and rebuild. To disable the additional routes, remove `apiClients` and `maskAnthropic` and rebuild. Stop using the launchers before switching configurations.

**CodeAlta CLI can run tools without asking.** In live mode, use a trusted disposable project and add `--disable-tools '*'` for a text-only check. See [CodeAlta CLI permissions](https://github.com/CodeAlta/CodeAlta/blob/e00ec75330ef9be744dd2f50fc045fa44757a744/site/docs/command-line.md#full-trust).

For live standalone use, see [API-key mode](gateway.md#connect-an-api-key-client). For an authenticated HTTPS listener with the installed tool, choose a private `DIR` outside the checkout. Run `secretmask init --state-dir DIR` once, then `secretmask --chatgpt --state-dir DIR --api-clients --discover`. Read how to [protect the gateway state](gateway.md#security-and-lifetime) and [connect to this listener](gateway.md#share-the-https-gateway-with-codex). The launchers in this guide are part of the Linux Feature.

## Scope and evidence

Only the selected model routes are filtered. Client settings, fallback models, external tools, GitHub features, telemetry and other traffic may use separate connections. Work with trusted client settings. A client or its tools can read inherited environment variables, including the local header. Keep the listener local and never disable certificate validation. Read the [security limits](gateway.md#limits-and-trust).

On Linux x64, Grok Build 2.0.31 (unified), Claude Code 2.1.358, GitHub Copilot CLI 1.0.129 and CodeAlta CLI 5.5.0 displayed the local preview with external networking disabled. Copilot CLI and CodeAlta also displayed the preview through Chat Completions and Anthropic Messages. A local recording transport checked live-mode routing, credentials, masking and blocking with fictional data. Those checks do not verify real billing, subscription access or acceptance of modified messages by a provider. Retest after client upgrades.

CodeAlta Desktop and Node 5.5.0 also displayed the preview in a remote project using the native Anthropic provider. The Linux desktop ran in a separate container without a local model provider. An SSH tunnel carried the node connection on port 2585. Only the remote container ran SecretMask. A clean message returned `allow` and a second message containing both fixtures returned `block`. The tests used local replies with no paid account.
