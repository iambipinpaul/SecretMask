# SecretMask for .NET in Dev Containers

This Feature runs the SecretMask gateway inside a Linux Dev Container. Codex works by default. [GitHub Copilot CLI, CodeAlta, Grok Build and Claude Code](#use-other-clients) are opt-in. The default **preview** runs locally with two fictional values. In **live** mode, the gateway checks the container user's .NET User Secrets and Aspire development stores before forwarding supported requests. Both gateway builds are self-contained. Install the clients and any SSH server separately.

Install the [public Feature](https://github.com/iambipinpaul/SecretMask/pkgs/container/secretmask-features%2Fsecretmask) from GitHub Container Registry without signing in. You can also [build the Feature locally](#build-and-release) or [try the C# proxy from source](../docs/gateway.md#offline-quickstart).

## Start with preview

This complete `.devcontainer/devcontainer.json` shows all defaults. You can replace the Feature options with `{}` for the same offline preview.

Use a non-root development user under `/home` on Ubuntu 24.04 or 26.04, or Debian 12 or 13, on Linux x64 or Arm64. Rebuild the container when changing versions or options.

```json
{
  "image": "mcr.microsoft.com/devcontainers/dotnet:11.0-resolute",
  "remoteUser": "vscode",
  "features": {
    "ghcr.io/iambipinpaul/secretmask-features/secretmask:0.1": {
      "mode": "preview",
      "configureCodex": true,
      "apiClients": false,
      "maskAnthropic": false,
      "allowEmptySecrets": true,
      "allowRemovedSecretFiles": true,
      "nativeAot": false,
      "smartMatching": false,
      "smartKeys": "",
      "agentNamespace": ""
    }
  },
  "waitFor": "postStartCommand",
  "portsAttributes": {
    "5279": { "onAutoForward": "ignore" }
  }
}
```

The Feature prepares a certificate and a local gateway key at first start, then listens on `https://127.0.0.1:5279`. Keep that port unpublished. `waitFor` is optional and lets Dev Container tools wait for startup.

```sh
devcontainer up --workspace-folder .
devcontainer exec --workspace-folder . secretmask-gateway status
```

To test through Codex, sign in with ChatGPT and confirm the SecretMask provider is selected. A new Codex chat in preview should respond to `Test pear-demo-4827 and sample-local-only-7298` with a local masking decision. The match count can include repeated context. Preview reads only the bundled fixture and sends no model requests upstream. The old `secretmask-preview` command is available only in preview mode.

## Use other clients

If you use an IDE, run these commands in the container's terminal. Opening a remote project alone does not route an IDE's chat through the gateway. For CodeAlta's built-in chat, see [CodeAlta Desktop over SSH](../docs/clients.md#codealta-desktop-over-ssh).

Set `"apiClients": true` in the Feature options and rebuild. The [client setup example](../docs/clients.md#dev-container) uses `"mode": "preview"` for a test without a paid account. If you only use these clients, set `"configureCodex": false` to leave your Codex profile alone.

Install the client you want inside the container. From a trusted project directory, run its command.

```sh
secretmask-gateway status
secretmask-gateway grok -p "Test pear-demo-4827 and sample-local-only-7298"
secretmask-gateway copilot --sync-session=off -s -p "Test pear-demo-4827 and sample-local-only-7298"
secretmask-gateway codealta "Test pear-demo-4827 and sample-local-only-7298"
secretmask-gateway claude -p "Test pear-demo-4827 and sample-local-only-7298"
```

Expect a local preview decision with two matches in a clean folder. Grok, Copilot and CodeAlta should say `mask`. Claude Code should say `block`. To test experimental Anthropic masking, also set `"maskAnthropic": true` and rebuild. It can break conversation signatures.

For live use, review [credentials, billing and tool permissions](../docs/clients.md#live-use) first. A normal `grok`, `copilot`, `altacli` or `claude` invocation does not inherit these launcher settings. Keep port 5279 private.

## Automatic startup and recovery

Rebuild once after upgrading the Feature. No project startup command is required. The Feature entrypoint starts a supervisor as the development user on each container boot, including a plain `docker start` when the client installed the entrypoint. The Feature's `postStartCommand` also checks setup. Both paths share one supervisor.

If the gateway exits, the supervisor restarts it after one second. Repeated failures increase the delay up to 30 seconds. A blocked secret scan returns HTTP 503 and leaves the same process running. If the supervisor itself is missing, opening an SSH session or an interactive Bash or Zsh shell in an initialized container can start it again.

**A crash clears in-memory masking history.** The restarted gateway reads the current stores. It can no longer mask a deleted or rotated value from an old conversation unless that value is still available in a store. Check expected mounts before resuming work. If startup fails, run `secretmask-gateway start` as the development user to see setup errors, then check `secretmask-gateway status`.

## Use live mode

Replace the previous Feature entry and rebuild the container. The following example explicitly opts into live forwarding and secret discovery.

```json
{
  "features": {
    "ghcr.io/iambipinpaul/secretmask-features/secretmask:0.1": {
      "mode": "live",
      "configureCodex": true
    }
  }
}
```

**Live mode works before you add secrets and after you delete a file.** Both options below default to `true`. Preview stays offline.

| Option | When set to `false` |
| --- | --- |
| `allowRemovedSecretFiles` | Stop forwarding if a previously discovered file disappears, except for [recognized isolated copies](../docs/gateway.md#editing-secrets-while-the-gateway-runs). |
| `allowEmptySecrets` | Require at least one usable value on disk on every scan, including after deleting the last file. |

For example, after you delete a file containing a password, the gateway keeps masking that password until it exits. If you recreate the file with a different password, the next successful scan protects both. A restart clears this history.

**If you depend on mounted secrets**, consider setting both options to `false` next to `"mode": "live"`. A disconnected mount can look like a deletion. The gateway cannot mask values it has never loaded. Startup and `secretmask-gateway status` warn when a successful scan finds no current values.

1. When you have development secrets, make them available **inside the container**, under the same user as the client. SecretMask discovers all projects under `~/.microsoft/usersecrets/<id>/secrets.json` and `~/.aspire/secrets/<id>/Development.json`. Host stores are separate. Use your usual provisioning process or mount only the required stores read-only at runtime. Avoid committing secrets or baking them into the image.
2. Reconnect over SSH or open a fresh container terminal. Run the checks below. Expect `SecretMask live healthy` and a ChatGPT login. If needed, use `codex login --device-auth` where enabled. Keep the host's Codex credentials off the container.
3. Start a **new remote Codex chat**. A normal model reply should replace the offline decision message. To check masking, use only a unique fictional value registered in a development store. A normal reply by itself cannot prove the gateway handled it.

```sh
secretmask-gateway status
codex login status
```

**Editing secrets** works without restarting the gateway. It rereads the container's stores on each supported request and health check. Previously loaded values stay protected until the process exits. Save a valid file before using the new value. With bind mounts, check that the container can see the updated file.

**If forwarding is blocked**, check for an incomplete save, a linked file, or a permissions problem. These cause HTTP 503 regardless of the removal setting. If you require previously discovered files, restore the missing file or restart the gateway after confirming an intentional removal. A healthy status cannot tell you whether every intended secret is present.

Codex supplies its ChatGPT credential to the local gateway, which sends it to the [first-party Codex backend](https://learn.chatgpt.com/docs/enterprise/connect-to-a-gateway) with the masked request. No OpenAI API key is needed. Your subscription and workspace restrictions apply. Only use this in a trusted container. The gateway handles the session credential in memory.

The filter replaces exact matches in supported outgoing text with `[SECRET]`. It can miss transformed or unregistered secrets. It cannot prevent another process under the same user from reading files. Voice, plugins, tools and other traffic may use separate routes. See [limits](../docs/gateway.md#limits-and-trust).

## Optional smart matching

Version 0.1.9 adds optional smart matching. To try it offline, use these options inside the Feature entry.

```json
{
  "mode": "preview",
  "configureCodex": true,
  "nativeAot": true,
  "smartMatching": true,
  "smartKeys": "Display:Mode"
}
```

The default is strict. Setting `smartMatching` to true requires an explicit list of public keys to change matching. With an empty list the gateway stays strict. Separate paths with commas and no spaces. **Never put secret values in Feature options.** Options are baked into the image.

Smart preview adds a fictional `Display:Mode` with the value `auto`. In a direct text request, `automatic automation` gives zero matches and `password=auto token: auto` gives two. Codex can add more context. Live mode reads the container user's stores and ignores the preview fixtures. The same value found under any strict key stays strict, including after rotation.

The [matching rules and limitations](../docs/gateway.md#optional-smart-matching-for-public-settings) apply to both builds. Use only public settings. Remove these options and rebuild to revert.

## Choosing a build

The default is the existing self-contained .NET build. To use Native AOT, add `"nativeAot": true` to your Feature options and rebuild. This example keeps offline preview enabled.

```json
{
  "features": {
    "ghcr.io/iambipinpaul/secretmask-features/secretmask:0.1": {
      "nativeAot": true
    }
  }
}
```

Both builds support preview, live forwarding, and manual or automatic Codex setup. Keep your existing `mode` and `configureCodex` values when switching. The package contains both builds for Linux x64 and Arm64. Installation checks and copies only the selected binary. If that binary is unavailable or damaged, installation fails.

To switch back, set `nativeAot` to `false` or omit it and rebuild. Pin a full version to keep a specific release. Shorter tags can move to a newer release. A running container keeps its installed executable until you rebuild.

## Upgrading

Use `:0.1` to follow public patches when you rebuild. To pin a specific build, use its exact [version tag](https://github.com/iambipinpaul/SecretMask/pkgs/container/secretmask-features%2Fsecretmask/versions). If you use a Dev Container lockfile, update it when upgrading.

Version 0.1.16 is the first public release. It includes stricter checks on gateway credentials and Codex approvals, and distinguishes local rejections from upstream HTTP 422 responses.

**Existing private installations** can keep their current `ghcr.io/iambipinpaul/secretmask/secretmask` reference and credentials. Private versions through 0.1.15 remain at their original location and do not receive the public fixes. To switch, replace just the Feature key with `ghcr.io/iambipinpaul/secretmask-features/secretmask:0.1`, keep your options and rebuild. Use one SecretMask entry per container.

Before rebuilding, make sure you can restore any stores that exist only inside the current container. Changing the Feature version does not copy them. Keep your existing `mode` and `configureCodex` options.

Version 0.1.15 lets live Codex sessions resume [verified subagent handoffs](../docs/gateway.md#codex-subagents) for seven days across gateway restarts with the same private state. A fresh container may lose that state. For an older parent chat, send another message. If a short secret matches an unverifiable encrypted part of a past direct reply, SecretMask omits that part and masks the readable text. The model may lose encrypted-only context. No configuration change is needed.

Version 0.1.14 fixes HTTP 422 when a stored number overlaps an optional timeout in a replayed `collaboration.wait_agent` or `multi_agent_v1.wait_agent` call. Retry the same chat after upgrading. Standalone numeric secrets stay protected. See [numbers in Codex history](../docs/gateway.md#numbers-in-codex-history).

Leave `agentNamespace` empty for standard Codex. If you configured a custom Codex V2 tool namespace, set this Feature option to the same trusted name, for example `"agentNamespace": "team_agents"`. It applies only to the optional timeout on replayed V2 waits. It does not edit Codex settings or enable custom encrypted handoffs.

Version 0.1.13 keeps [Codex prompt caching](../docs/gateway.md#codex-prompt-caching) working when a short stored value overlaps a generated session or thread ID. It works automatically in live masking mode. A conversation that switches to a replacement ID may need to warm the cache again.

Version 0.1.12 fixes a reviewer startup failure when a short stored value overlaps an [encrypted Codex handoff](../docs/gateway.md#codex-subagents). After upgrading, ask Codex to start a fresh reviewer. A message created before the gateway started cannot be verified from old chat history.

Version 0.1.11 fixes recurring HTTP 422 errors when a stored number matches a [timer, token limit or timestamp in Codex history](../docs/gateway.md#numbers-in-codex-history). Retry the affected turn after upgrading. A protected number in a required field can still block the request.

Version 0.1.10 lets live sessions start with empty stores and continue after file deletion by default. See [live mode](#use-live-mode) for the independent `allowEmptySecrets` and `allowRemovedSecretFiles` settings.

Version 0.1.9 fixes HTTP 422 errors caused by short matches in recognized agent message and tool IDs. It also preserves known model and service tier settings. Strict matching remains the default for text. [Smart matching](#optional-smart-matching) is opt-in for selected public settings.

Version 0.1.8 introduced the optional Native AOT build for Linux x64 and Arm64.

Version 0.1.7 fixes a local HTTP 422 in **Approve for me** when a short stored value such as `auto` overlaps with the ChatGPT reviewer name. The gateway preserves the exact `codex-auto-review` value only in the top-level Codex model field. Matches of five or more characters in that name still block forwarding. Ordinary text masking and checks on the proposed action are unchanged.

Version 0.1.6 fixes a local HTTP 422 when short values overlap with recognized reasoning IDs or encrypted replay state. It preserves model settings during switches and checks that the planned action reaches automatic review unchanged. If masking would change the action or the decision schema, the gateway blocks that review locally. See [permissions and model switching](../docs/gateway.md#permissions-and-model-switching).

Version 0.1.5 fixed a local HTTP 422 that could follow a successful greeting when Codex used a custom tool. It recognizes the separate IDs for the tool and its result, plus their shared call reference. Short values still get masked in tool arguments, results and regular text. A longer secret match or a damaged ID still blocks the request locally.

Version 0.1.4 fixed invalid `input[].id` errors caused by a short value matching part of a Codex additional-tools ID. It also keeps recognized function call IDs paired with their results. If an older chat still contains a damaged ID, start a new chat. The gateway never rewrites saved conversations.

Version 0.1.3 fixed a local HTTP 422 on plain Codex messages when stored values overlap with request metadata. The gateway omits matching optional headers and client metadata, preserves fixed protocol fields, and keeps masking short values in prompts, history and tool results. Arbitrary keys and protected fields can still cause HTTP 422. See [matching rules](../docs/gateway.md#codex-protocol-fields).

## SSH and provider settings

[Desktop starts its remote app server through SSH](https://learn.chatgpt.com/docs/remote-connections#connect-to-an-ssh-host). Connect directly to the container's SSH endpoint. A session on the host uses that host's settings.

Since 0.1.2 the Feature installs a shell hook for the development account. It restores `CODEX_CA_CERTIFICATE` for Bash and Zsh SSH sessions without editing user dotfiles, changing system trust or replacing a nonempty SSH shell override. Have the shell installed before the Feature. After a rebuild, use a fresh SSH session and reconnect Desktop. A running server retains its original environment.

```sh
echo "$CODEX_CA_CERTIFICATE"
# Expected path /usr/local/share/secretmask/ca.crt
secretmask-gateway status
```

- **`configureCodex: true`** is the default. The Feature creates `$CODEX_HOME/config.toml` (normally `~/.codex/config.toml`) only when missing. A conflicting profile stops setup without overwriting it. Treat a failed setup as unprotected.
- **`configureCodex: false`** keeps the current provider and writes a suggested configuration for manual review. It does not switch an existing profile or turn on live mode. Live mode still reads the stores even if automatic provider setup is disabled.

Both modes retain the original private state directory `~/.local/share/secretmask-preview` so existing provider helpers still work. Its `provider.toml` is the generated suggestion. If persisting a home with certificates from 0.1.0, use a fresh profile if a strict TLS client reports a missing authority key identifier.

To stop live forwarding, change `mode` back to `preview`, rebuild, and open a new session. To uninstall, remove the Feature and rebuild. If the container home is persistent, restore your prior Codex configuration or remove just the generated provider settings.

## Build and release

Build on Linux x64 or Arm64 with the .NET 10 SDK, Python 3.11+, clang, zlib development headers, Docker and the Dev Container CLI. The local script builds the managed and Native AOT binaries for the current CPU.

```sh
dotnet build src -c Release
dotnet run --project tests -c Release
python3 -I scripts/codex-modes/check.py --restart-only
bash features/build.sh
bash features/test-recovery.sh
devcontainer features test --project-folder features -f secretmask --skip-autogenerated --skip-duplicated
```

[The workflow](../.github/workflows/features.yml) builds and exercises each pair on its own Linux architecture. It combines all four binaries into one Feature and checks installed hashes, both configuration options, SSH shell startup and live discovery on Ubuntu 24.04 and 26.04 with synthetic data. The integration tests use a simulated ChatGPT backend. No subscription credentials are required for CI.

Every push to `main` in the public SecretMask repository, including a merged pull request, automatically publishes the tested Feature to `ghcr.io/iambipinpaul/secretmask-features/secretmask`. Pull requests only build and test. The release job checks that both private packages remain private and their tags still point to the same digests.

The [Feature manifest](src/secretmask/devcontainer-feature.json) sets the major and minor version. CI replaces the patch number with the workflow run number before testing, so patch numbers can have gaps. A rerun verifies an existing version without republishing it. Older runs cannot roll back the collection. No version commit is needed.

After publication, a fresh runner installs the README's `:0.1` tag and the exact version without registry credentials. Run [the workflow](https://github.com/iambipinpaul/SecretMask/actions/workflows/features.yml) manually with **verify** to repeat those checks, **test** to build without publishing, or **publish** on `main` to create a new release. Run `bash features/test-release.sh` to exercise the safeguards offline.
