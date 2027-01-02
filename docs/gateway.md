# SecretMask gateway guide

SecretMask is a local proxy that masks or blocks known secrets in text sent to AI models. It can read **.NET User Secrets** and **Aspire development secrets** while your application keeps using the original values.

Only requests routed through SecretMask are checked. You can also supply a trusted JSON file from another stack. SecretMask doesn't automatically discover `.env` files or other frameworks' secret stores.

[Dev Container setup](../features/README.md) · [Try it offline](#offline-quickstart) · [Choose secret sources](#choose-which-secrets-to-protect) · [Change a rule](../CONTRIBUTING.md) · [Security limits](#limits-and-trust) · [Report a vulnerability](../SECURITY.md) · [MIT license](../LICENSE)

| Mode | Address | Live authentication |
| --- | --- | --- |
| [Codex with ChatGPT sign-in](#codex-with-chatgpt-sign-in) | `https://127.0.0.1:5279/v1` | Codex supplies your ChatGPT credential. A helper supplies a separate local gateway key. |
| [Copilot CLI, CodeAlta or Claude Code alongside Codex](clients.md#dev-container) | `https://127.0.0.1:5279/api/v1` | Opt in with `--api-clients`. The launcher supplies a local gateway key. Each provider requires its own API key. |
| [Grok Build alongside Codex](clients.md#dev-container) | `https://127.0.0.1:5279/api/grok/v1` | Use `--api-clients`, the local gateway key and `XAI_API_KEY`. |
| [Standalone Grok Build](clients.md#grok-build) | `http://127.0.0.1:5278/grok/v1` | Grok API key and standard API billing. |
| [Standalone API clients](#connect-an-api-key-client) | `http://127.0.0.1:5278/v1` | Caller-supplied provider key and standard API billing. |

```text
ASP.NET Core / Aspire ──reads──► original secrets ──► your services
                                       │
                                local lookup only
                                       ▼
Codex or Claude Code ──────► SecretMask on 127.0.0.1 ──► provider API
       ▲                       mask or block                │
       └────────────── streamed reply via SecretMask ◄───────┘
```

Suppose a log says `Login failed for pear-demo-4827`. The password appears only inside a connection string in the included example file. SecretMask recognizes it in the log and the OpenAI API receives `Login failed for [SECRET]`.

## Offline quickstart

Install the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) and run these commands from the repository root. The projects use only the SDK and shared frameworks. You need loopback sockets, but no account, private packages, installed service or Codex client.

```sh
dotnet build src -c Release
dotnet run --project tests -c Release
```

The console suite should finish with `checks passed. No provider contacted.` It creates temporary profiles, stores and TLS identities. See [Contributing](../CONTRIBUTING.md) for the test map and restart check.

### Try API-key mode offline

Start a temporary listener using only the fictional [demo file](../examples/demo.json). Keep both flags. If port 5278 is busy, choose an unused port with `--port` and change the example URL too. Wait for the preview startup message before sending anything.

```sh
dotnet src/bin/Release/net10.0/SecretMask.dll --file examples/demo.json --preview
```

In a second terminal on macOS or Linux, send the dummy password.

```sh
curl --noproxy '*' -sS http://127.0.0.1:5278/v1/responses \
  -H 'Content-Type: application/json' \
  -d '{"input":"Login failed for pear-demo-4827"}'
```

In PowerShell use the following command.

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:5278/v1/responses -ContentType application/json -Body '{"input":"Login failed for pear-demo-4827"}'
```

Expect `{"preview":true,"forwarded":false,"matches":1,"decision":"mask"}`. Streaming Responses, Chat Completions and Anthropic Messages clients get a local status message in their own format. Non-streaming Chat Completions and Messages replies include the same decision fields and a local assistant message. Preview reports zero tokens for `/v1/messages/count_tokens` because no tokenizer or provider runs. [Try the three CLIs offline](clients.md#standalone-preview). Stop the process with Ctrl+C.

## Run from source

For the platform guides and remaining examples, build into `run/` once. A prebuilt framework-dependent archive needs the ASP.NET Core 10 runtime. From the extracted folder you can try `dotnet run/SecretMask.dll --file examples/demo.json --preview`.

```sh
dotnet publish src -c Release -o run --no-self-contained -p:UseAppHost=false
```

## Codex with ChatGPT sign-in

The gateway runs under your user account. The platform installers leave your Codex profile and OS trust store alone. The Dev Container Feature can create a missing container profile. Start with the offline preview. It reads only the included fictional data and returns local decisions. **Choosing the gateway in Codex is a separate step.** A running process by itself does not protect an existing conversation.

### 1. Install at login

Follow your platform guide for the preview, startup controls, upgrade and removal.

| Platform | Install after publishing |
| --- | --- |
| [macOS LaunchAgent](macos.md) | `./scripts/macos.sh install --preview` |
| [Windows Scheduled Task](windows.md) | `.\scripts\windows.ps1 install -Preview` |
| [Linux systemd user service](linux.md) | `bash scripts/linux.sh install --preview` |

Each installer prepares a private state folder and starts the local service. On macOS, verify the mode using the public certificate.

```sh
base="$HOME/Library/Application Support/SecretMask"
curl --noproxy '*' --cacert "$base/state/ca.crt" https://127.0.0.1:5279/health
```

Expect `{"service":"SecretMask","preview":true}`. A failed refresh returns 503 and stops model forwarding. The installer uses the same check on macOS before accepting an upgrade.

### 2. Review the client settings

The platform guide shows how to print the suggested TOML with the installed executable. The command below is for macOS.

```sh
dotnet "$base/app/SecretMask.dll" codex-config --state-dir "$base/state"
```

The output has paths specific to your machine and contains no keys. It selects a custom Responses provider, enables `requires_openai_auth`, and uses HTTP streaming over TLS. The credential helper supplies the local key in a separate header. Leave `env_key` and `experimental_bearer_token` out of this provider. Never copy a ChatGPT token into a file or command. Codex owns sign-in and refresh. [OpenAI gateway setup](https://learn.chatgpt.com/docs/enterprise/connect-to-a-gateway#sign-in-with-chatgpt-through-a-gateway)

When ready, back up your user configuration and merge the generated block into `~/.codex/config.toml` on macOS or Linux, or `%USERPROFILE%\.codex\config.toml` on Windows. Keep the top-level `model_provider` before the first table and replace duplicate settings. This can affect both the CLI and Desktop. Follow any workspace restrictions.

Set `CODEX_CA_CERTIFICATE` to the absolute path of the public `ca.crt` **in the process launching Codex**. On macOS, fully quit Desktop before starting it again with the environment variable. A Dock launch may lose this variable. See the [macOS example](macos.md#connect-codex). This changes trust for that process's other Codex connections too. Preserve any existing required CA bundle. Do not disable TLS validation. [OpenAI custom CA bundles](https://learn.chatgpt.com/docs/auth#custom-ca-bundles)

### 3. Confirm the route before live use

Sign in with ChatGPT normally. Check the selected provider, start a **new local chat** and type `Test pear-demo-4827 and sample-local-only-7298`. Expect a local SecretMask preview reply with a mask decision. The isolated example has two matches. Codex may include extra context that repeats these values, and the count covers the whole request. A regular model answer means the preview route has not been verified. Never test routing with real secrets.

**Model picker in preview.** SecretMask declines optional model discovery locally with HTTP 403 on `GET /v1/models`. This lets Codex use the models and reasoning options built into the installed client. Keep the generated provider settings without an explicit catalog URL. Picking a model still produces only a local preview reply. Live mode requests the actual catalog using your ChatGPT sign-in, so the available models can differ. If you upgraded from an older preview and the list is empty, give the old catalog a few minutes to expire, then reopen the picker. If needed, fully quit and relaunch Desktop with the certificate as described in the platform guide.

If a text-only prompt returns HTTP 422, check the reason in the response. Codex can include tool definitions that describe optional attachments. SecretMask accepts those declarations and checks their text for secrets. Actual files, images and audio still trigger a rejection, including in earlier turns sent with the prompt. Retry in a new text-only chat and leave preview enabled until you see the expected mask decision.

To switch to live mode, repeat the platform install **without the preview flag**. That opts into all supported user secret stores. Check that health reports `preview: false` and use a fictional value to check a new session before trusting the connection. If you prefer to target only specific files, stop the service and run the installed DLL in the foreground with `--chatgpt --state-dir DIR --file PATH` instead.

Live mode forwards the user authorization and any ChatGPT account ID to the first-party Codex backend only. Your workspace permissions and plan limits apply. The gateway strips its own authentication header. Reusing the local key in the provider bearer returns 401. Including it in other headers selected for forwarding returns 422. Both stop locally. The active key also gets strict matching in request text, including tool output.

Requests use `GET /v1/models` with an optional numeric `client_version`, `POST /v1/responses` and `POST /v1/responses/compact`. No fallback to an API-key endpoint occurs. A stopped proxy prevents calls using this gateway. To revert, restore your prior provider and launch settings, restart Codex, then stop or uninstall the service.

### Security and lifetime

The gateway handles the active bearer token in memory. Run it only under a trusted account. It creates a unique local certificate authority, signs a loopback-only server certificate and discards the authority's private key. The state directory holds `ca.crt`, `localhost.crt`, `localhost.key` and `gateway.key`. Keep it outside your repository. Other processes with the same user permissions may access it. The server certificate lasts 365 days. To renew or replace a compromised identity, stop the service, move the state folder to a private backup, reinstall and restart the client with the new public CA. Reinstallation alone reuses existing credentials.

Only model requests using this provider pass through the gateway. Voice, agent-initiated network calls, plugins, remote tasks and other services can take separate paths. [OpenAI routing boundaries](https://learn.chatgpt.com/docs/enterprise/connect-to-a-gateway#add-routing-headers-optional)

### Codex protocol fields

In ChatGPT gateway mode, a stored value like `180` can occur in a client version even when the prompt only says “hi”. The gateway drops matching optional Codex headers, client metadata entries, message IDs with a `msg_` prefix, unrecognized cache keys and the model discovery version query. See [Codex prompt caching](#codex-prompt-caching) for generated session IDs. It preserves known field names and fixed choices such as `tool_choice: "auto"` only in their expected positions.

Short fragments of up to four characters can overlap with generated IDs. SecretMask decides what to do using the field's position, item type and ID format. For example, when a PIN appears in a generated `agent_message.id` and in the agent's text, the gateway preserves the ID and masks the text. An `id` inside a tool result is data and receives no such exception.

| Field | Accepted shape for short overlaps |
|---|---|
| Account ID | UUID |
| Agent message | `amsg_` and a UUIDv7 with the standard variant |
| Additional tools | `at_` and a UUID |
| Function, custom tool, local shell or tool search call | `fc_`, `ctc_`, `lsh_` or `tsc_` and 48 or 50 hexadecimal characters |
| Tool search result | `tso_` and a UUIDv7 or 48 or 50 hexadecimal characters |
| Reasoning, compaction, web search or file search | `rs_`, `cmp_`, `ws_` or `fs_` and 48 or 50 hexadecimal characters |
| Function or custom tool result | `fco_` or `ctco_` and a UUID |
| Shared call reference | `call_` and either 24 alphanumeric ASCII characters or 32 hexadecimal characters |

An unknown ID format with a match, an already masked required ID or a match of five or more characters in a required ID stops the entire request locally with HTTP 422. Retrying the same history can repeat the error. Optional matching message IDs can be dropped. ID syntax is a heuristic. Someone who controls the request could deliberately place a short value inside a correctly formatted ID. The gateway cannot authenticate who generated it.

The catalog follows [Codex's Responses item prefixes](https://github.com/openai/codex/blob/rust-v0.180.0/codex-rs/protocol/src/models.rs) and [model list](https://github.com/openai/codex/blob/rust-v0.180.0/codex-rs/models-manager/models.json). Unknown model names with no matches still pass. A recognized model, service tier or effort can retain a short overlap only in its expected field. A longer match in these settings blocks forwarding. For example, a stored `prio` leaves the requested `priority` tier intact and masks `prio` in a prompt.

Codex needs to replay [reasoning](https://developers.openai.com/api/docs/guides/reasoning) and [compaction](https://developers.openai.com/api/docs/guides/compaction) state unchanged. In a direct input item, a short overlap in `encrypted_content` can pass when the item has the expected ID and a long URL-safe encoded value with valid length and padding. A reasoning item also needs a summary array. These format checks are SecretMask heuristics. They cannot prove that a provider issued the data. A short value in a matching envelope can reach the provider unchanged. A match of five or more characters in that field still blocks the request.

By default, prompts, summaries and tool output mask short values, even inside ordinary words and branch names. The gateway checks one additional JSON layer in supported function arguments and tool results. Duplicate request fields, matching tool names or linked call IDs, and unsafe numeric substitutions can stop forwarding. Codex also protects proposed local shell actions. Its special rules for generated IDs, cache routing and optional numeric controls only apply on the ChatGPT route.

### Codex prompt caching

Codex can use the same session UUID in its routing headers and top-level `prompt_cache_key`. Dropping those fields on every turn can leave a long conversation repeatedly paying for uncached input. SecretMask does not cache prompts or replies locally.

In live ChatGPT masking mode a one-to-four-character match in a generated UUIDv4 or UUIDv7 triggers a stable replacement UUID. SecretMask derives it from the local gateway identity, the account scope and the original ID. It checks every candidate against the current secret index. The same session gets the same replacement across restarts with the same gateway key and account. Without an account header, a sign-in token change starts a new scope.

Only an exact match to the session header (or the thread header when the session is absent) can receive the replacement in the top-level cache key. A child keeps its own thread ID and shares its parent's session. The gateway continues to use the original IDs locally to verify subagent handoffs. Prompts, tool results and arbitrary metadata still pass through normal filtering.

A longer match, a full UUID credential or no safe replacement leaves the affected optional fields omitted. Preview and block modes retain their previous behavior. Clean IDs are unchanged. A new overlap, a protected replacement or a changed gateway identity can cause a one-time cache warm-up. Actual reuse also depends on the provider, model and repeated input. Compare cached input with total input on follow-up turns.

### Codex subagents

A stored PIN can appear by chance inside the encoded message Codex sends to a reviewer. Replacing those digits would damage the handoff. In live ChatGPT masking mode, SecretMask checks the exact message against a fingerprint of a completed collaboration call it saw in the provider's response stream. The gateway passes the stream through unchanged.

The exception covers only previously known overlaps of one to four characters in the encrypted part of a matching `agent_message` and its verified replay in the original collaboration call. It requires the same account, session, parent, sender and recipient. The first matching delivery binds the child thread. Retries and direct follow-ups stay scoped to that child. Readable text and tool output still go through normal masking. A match of five or more characters always blocks this handoff. If you add a secret that also matches the handoff, the old fingerprint cannot authorize the new match.

Codex also replays earlier calls when it launches another reviewer. To keep those tasks readable, SecretMask compares the call ID, method, thread and fingerprint of the full argument string with the original provider event. Changed arguments, escaped strings and matches outside the encrypted message or fixed routing prefix go through ordinary argument masking.

A short value may also overlap the fixed `/root` prefix in Codex addresses. The gateway preserves this prefix for a verified address, its exact generated routing label, and the corresponding spawn result tied to the original call ID. Secret matches in dynamic task names and message bodies still get scanned. A path copied into a prompt or general tool output receives no exception.

**After a restart**, the live gateway can verify a previously delivered handoff again. It stores up to 1,024 records in `handoffs-v1.bin` in its private state directory. Each record expires seven days after the original provider event. Retries do not extend that period. Pending spawns stay in memory for at most two hours and cannot be claimed after restart.

The encrypted, authenticated file contains routing metadata, timestamps and fingerprints. It stores no prompts, handoff bodies or secret values. The gateway checks the exact positions and lengths of short matches again on replay. Keep the gateway key and state directory private. Anyone with the same filesystem access as the gateway can access this state. Missing, damaged or unreadable records grant no trust. Preview and block modes never use the file.

**Resuming an older chat** can work even without a saved record. When a direct subagent reply precedes a later user message in the parent chat, a short collision in its unverified encrypted part causes SecretMask to omit that part from the outgoing history. The readable reply still goes through normal masking. The model loses any context that was only in the omitted part. The local transcript stays intact. This fallback does not apply to a new handoff, an approval review, a long secret match or malformed content. If a current handoff is blocked, start a fresh reviewer.

Only a completed upstream event can establish trust. A thread header scopes the check but does not authenticate the local caller. Replaying old chat history never registers a handoff.

### Numbers in Codex history

Codex sends earlier tool calls again when you continue a chat or compact its history. Suppose a stored PIN is `180` and a past `wait` call contains `{"cell_id":"job","yield_time_ms":18000}`. SecretMask sends `{"cell_id":"job"}` for that call. It leaves the local transcript alone. Each omitted value counts as a match, so block mode still stops the request.

Only [reviewed controls](../src/ReplayControls.cs) in Codex history can be omitted. The gateway checks the tool, namespace, field, numeric type and required context. Unmatched numbers stay in place. No setting treats standalone digits as public.

| Location | Handling on a match |
| --- | --- |
| `collaboration.wait_agent` or `multi_agent_v1.wait_agent` | Omit the optional timeout. Keep the V1 targets and call reference. |
| Built-in shell and wait calls, client tool search, and selected thread, history, note and memory tools | Omit the matching optional timer, token limit, page size or position. |
| Recognized item metadata | Omit a matching creation timestamp. |
| Prompt, command string or text result | Replace matching text with `[SECRET]`. |
| Required numbers, goal budgets, unknown tools, nested numeric data, structured results or approval actions | Block unsafe numeric matches locally. |

Standard namespaces work automatically. If you changed Codex's V2 agent namespace, pass `--agent-namespace team_agents` to the ChatGPT gateway using your own trusted name. This only enables timeout omission for that namespace's `wait_agent` calls. Ad hoc tool declarations cannot grant exceptions. MCP tools and required fields such as `clock.sleep.duration_ms` remain strict.

### Permissions and model switching

Codex controls permissions. Keep the mode you need. In **Ask for approval**, you review prompts in Codex. In **Approve for me**, Codex can send a separate [automatic review](https://learn.chatgpt.com/docs/sandboxing/auto-review) request. In **Full access**, the gateway still filters routed model requests. It cannot restrict a shell command's own network traffic.

In ChatGPT gateway mode, SecretMask checks for the Codex 0.180 approval markers in the last user message, the full set of decision fields, or a response format on the `codex-auto-review` model. A review can use another model. The model name alone also occurs in ordinary traffic.

For a detected review, the last user message must end with exactly one marked action. Earlier user turns can contain old markers. SecretMask masks surrounding history but must preserve the action, its markers and the decision format.

Strict reviews must declare a JSON schema with an object result. Codex 0.180.0 also sends a format with `strict: false` that requires only `outcome`. SecretMask accepts that setting only when the entire format matches the reviewed app-server schema. Extra markers in the same message, missing or renamed decision fields, unknown constraints and secret matches in protected parts stop the request locally with HTTP 422. For example, adding `"const":"allow"` would rule out denial even if the schema still listed both choices.

Check a blocked action manually or use a reference to the secret instead of its value. SecretMask never grants permission. Retest after client upgrades. New [decision formats](../CONTRIBUTING.md#change-one-rule) may need review, and a protocol that replaces all recognition signals could look like ordinary text.

Short overlaps in recognized reasoning and verbosity choices are preserved at their protocol locations. An earlier model may first receive a request to summarize the thread during a model switch. The next turn uses the selected model. Switching models does not require a gateway restart.

## Choose which secrets to protect

Start with a small set of trusted JSON files. Supply each path separately with `--file`. These files can come from any project. The [Aspire CLI](https://aspire.dev/reference/cli/commands/aspire-secret-path/) can print the path from the AppHost directory with `aspire secret path -e Development`.

```sh
dotnet run/SecretMask.dll --file "/path/to/secrets.json" --file "/path/to/Development.json" --preview
```

For one process across projects, use automatic discovery. This opts into reading **all projects** under the user stores below. You can combine discovery with additional explicit paths.

```sh
dotnet run/SecretMask.dll --discover --preview
```

| Store | Location |
| --- | --- |
| [ASP.NET Core User Secrets](https://learn.microsoft.com/aspnet/core/security/app-secrets) on macOS or Linux | `~/.microsoft/usersecrets/<UserSecretsId>/secrets.json` |
| ASP.NET Core on Windows | `%APPDATA%\Microsoft\UserSecrets\<UserSecretsId>\secrets.json` |
| [Aspire 17](https://github.com/microsoft/aspire/blob/v17.0.2/src/Shared/UserSecrets/AspireSecretsPathHelper.cs) | `~/.aspire/secrets/<AppHostId>/Development.json` under your user profile |

Discovery looks only in these stores. Passing an `appsettings*.json` file explicitly with `--file` fails the scan, even when the other files are valid.

SecretMask collects nonblank strings and numbers from nested JSON, including arrays, plus common password, key and token fields inside connection strings. It ignores nulls and booleans. Matching is case-sensitive. Short values such as `1` can cause unrelated requests to be blocked. Use `--file` to narrow the scope.

### Editing secrets while the gateway runs

Save changes to `secrets.json` or `Development.json` as usual. SecretMask rereads the stores on each supported request and health check. A successful refresh protects new values and keeps previously loaded values in memory until shutdown for replayed chat history. Changes made and undone between reads can go unseen. If a save leaves invalid JSON, forwarding stops with HTTP 503 and resumes on the next valid refresh.

Live Dev Containers keep forwarding by default when an automatically discovered file disappears. If you delete `secrets.json` and later recreate it with a new password, the gateway masks both passwords after the next successful scan. A restart clears the in-memory history. After a restart, a deleted file's values are protected only if they can be loaded again.

The standalone gateway requires previously discovered paths by default. To allow removal, use `--allow-removed-secret-files` with live `--chatgpt --discover`. Add `--allow-empty-secrets` if you also want to continue when no values remain on disk. Explicit `--file` paths always remain required and cannot be combined with these flags. Read errors, linked sources and malformed JSON still stop forwarding.

When paths are required, [Aspire isolation](https://github.com/microsoft/aspire/blob/v17.0.1/src/Shared/UserSecrets/IsolatedUserSecretsHelper.cs) still gets a narrow exception. A GUID-named .NET store can disappear if its full JSON text matched another discovered .NET store when first seen, the copy stayed unchanged, and a matching peer path is still present and readable. The original can rotate. Two independent stores with identical contents can look like copies.

### Starting without secrets

The standalone gateway requires at least one usable value by default. With live `--chatgpt --discover`, add `--allow-empty-secrets` to forward after a successful scan that finds no values. The [Dev Container Feature](../features/README.md#use-live-mode) enables this in live mode by default. Preview stays offline.

**An empty first scan means no stored secrets can be masked yet.** SecretMask cannot distinguish a new project from a missing mount at startup. If your stores should already exist, verify them before sending sensitive text or require a nonempty scan. The health response includes `"empty_stores":true` while the current scan has no usable values. Previously loaded values remain protected even if you clear every key from a file.

### Optional smart matching for public settings

Some development stores mix credentials with public settings. If a UI setting contains `auto`, strict matching also masks the beginning of `automatic`. To avoid that for a specific setting, pass its exact path with `--smart-keys`. Use **configuration key names only**. Process arguments and Feature options can be visible to other users.

Try the included fictional setting in offline preview after building from this checkout.

```sh
dotnet run/SecretMask.dll --file features/src/secretmask/smart-demo.json --smart-keys Display:Mode --preview
```

| Input | Strict default | Smart for `Display:Mode` |
|---|---|---|
| User message `automatic automation` | `[SECRET]matic [SECRET]mation` | `automatic automation` |
| User message `password=auto token: auto` | `password=[SECRET] token: [SECRET]` | `password=[SECRET] token: [SECRET]` |
| Tool result `automatic` | `[SECRET]matic` | `[SECRET]matic` |
| User message `automatic` with a password also set to `auto` | `[SECRET]matic` | `[SECRET]matic` |

- Paths are case-sensitive and comma-separated, such as `Display:Mode,UI:Theme`. A nested `{"Display":{"Mode":"auto"}}` and a flat `{"Display:Mode":"auto"}` both match. Paths apply across every loaded store. Use `--file` to narrow the scope. Each segment starts with an ASCII letter and can contain letters, numbers, underscores and hyphens.
- Only the lowercase public values `auto`, `on`, `off`, `low`, `high`, `dark`, `none`, `info`, `warn`, `fast`, `full` and `flex` qualify. Numeric values, arrays, extracted credentials and paths containing common credential indicators such as `Password`, `Token`, `Secret`, `PIN` or `Key` stay strict. A strict source anywhere overrides the same smart value until shutdown, including after rotation.
- In message text and instructions, a selected value immediately beside an ASCII letter can remain visible. This includes identifiers like `myautopassword`. **Only select paths whose values are public in every loaded store.** Key names cannot prove that a value is safe. Keep strict defaults if unsure.
- Headers, structured tool data, protected actions and blocking modes keep their strict checks. Codex protocol validation remains separate. Remove the flag and restart to revert. For containers, see [Feature configuration](../features/README.md#optional-smart-matching).

## Connect an API-key client

Start with the [offline examples for Copilot CLI, CodeAlta, Grok Build and Claude Code](clients.md). Keep the proxy running while working. To switch the standalone listener to live forwarding, stop it and run the same command **without** `--preview`. For example, to cover the default stores, run `dotnet run/SecretMask.dll --discover`. You can use `--port` to change the port if you also change the client settings. To stop using the proxy, restore your previous client settings and restart the client.

### Share the HTTPS gateway with Codex

Set `apiClients` to `true` in the [Dev Container Feature](clients.md#dev-container), or add `--api-clients` to the `--chatgpt --state-dir DIR` command. The gateway adds the API routes under `/api/v1` and `/api/grok/v1`. It keeps `/v1` for Codex with ChatGPT sign-in. All model requests on this listener need the private `X-SecretMask-Key` header, including preview. This header stays local. Trust the public CA and let the launchers supply the header. Never paste the private key into a client profile.

In live mode the API routes also need a provider credential. Use `Authorization: Bearer …` with an OpenAI key for Responses or Chat Completions. Use the same header with a Grok API key for Grok Responses. Use `x-api-key` with an Anthropic key for Messages. There is no API model discovery or automatic fallback to another provider. Choose a supported model in the client.

### Codex CLI with an API key

Merge [examples/codex.toml](../examples/codex.toml) into your user-level `~/.codex/config.toml`. Keep the top-level `model_provider` setting above TOML section headers. Back up existing settings first. Set `OPENAI_API_KEY` in the client environment. Use a dummy value for the offline preview. Start a new local session. With the example file loaded, ask about `pear-demo-4827` and `sample-local-only-7298`. The expected preview reply reports two matches. Use only fictional values when testing. Local conversation history may include the original input.

Live calls in this mode require your provider API key. For subscription use, choose the separate [ChatGPT gateway](#codex-with-chatgpt-sign-in). [Codex provider configuration](https://developers.openai.com/codex/config-advanced/#custom-model-providers)

### Grok Build with an API key

Use the [Grok Build example](clients.md#grok-build) and supply `XAI_API_KEY` in live mode. The dedicated `/grok/v1` base accepts Grok keys beginning with `xai-`. It maps only Responses and compaction to [the Grok API](https://docs.grok.com/developers/rest-api-reference/inference/responses) at `https://api.grok.com/v1`. The gateway never chooses a destination from the model name.

### Claude Code with an API key

For standalone use, set `ANTHROPIC_BASE_URL=http://127.0.0.1:5278` in the launching environment or merge [examples/claude.json](../examples/claude.json) into your user settings. Use `ANTHROPIC_API_KEY`. SecretMask accepts the Anthropic `x-api-key` header only. It blocks matches by default because [body changes can break conversation signatures](https://code.claude.com/docs/en/llm-gateway-protocol). The experimental `--mask-anthropic` option masks ordinary text matches, with possible compatibility errors. Use `--block` for blocking on both providers.

## Limits and trust

- This reduces accidental disclosure in routed text. A local agent with permission to read the files can still see their contents. Direct network traffic, telemetry, separate tools and clients in a Dev Container can bypass this listener. A container's loopback is separate.
- Model submissions must use uncompressed UTF-8 JSON up to 8 MiB. In API-key mode, routes are `/v1/responses`, `/v1/responses/compact`, `/v1/chat/completions`, `/v1/messages` and `/v1/messages/count_tokens`. Grok has separate `/grok/v1/responses` and `/grok/v1/responses/compact` routes. The Anthropic routes also accept `?beta=true`. WebSockets and recognized attachment formats are rejected. Audio, images and arbitrary binary content cannot be scanned.
- Split, transformed, encoded or unregistered secrets may be missed. Some JSON escape forms are matched. No guarantee covers every representation. Matching protocol fields, numeric tokens and signed fields may force a block. The proxy never restores credentials in responses.
- The standalone HTTP listener has no separate local authentication. Other local processes could infer matches. The proxy forwards the provider key in the authentication header to its fixed API origin over HTTPS. Never use a ChatGPT token in API-key mode. SecretMask does not persist provider credentials, prompts or replies. The local client and OS can retain their own records.
- Refresh costs grow with the number of projects. Limits are 4 MiB per secret file, 16,384 collected values and 4,194,304 characters across the retained values. Use specific trusted files when needed.

## Build and verify

Start with the [offline quickstart](#offline-quickstart) and the [contributor checks](../CONTRIBUTING.md#verify-a-change). These cover the proxy with synthetic requests and a recording upstream. The optional app-server run below also checks how Codex itself sends requests.

After [building the Feature on Linux](../features/README.md#build-and-release), run the offline workflow test on both executables with Git, the .NET SDK and the full Python 3.11+ standard library. Use `linux-arm64` on ARM64. Preview checks both Responses routes with valid reviews, changed schemas and duplicate actions. The [recording tests](../CONTRIBUTING.md#verify-a-change) check what reaches the upstream transport.

```sh
python3 -I scripts/test-codex-workflow.py features/src/secretmask/bin/linux-x64
python3 -I scripts/test-codex-workflow.py features/src/secretmask/bin/linux-x64-aot
```

For the optional app-server test, use a trusted Linux Dev Container with a standalone Codex executable at `/home/vscode/.local/bin/codex` or supply its absolute path as the second argument. The container image needs the `vscode` user, Bash, the full Python 3.11+ standard library including `http.client` and `ssl`, tar and a .NET 10 or 11 SDK. The runner copies the CLI into a disposable instance of the image with networking disabled. It mounts the source and test scripts read-only, creates temporary settings, uses synthetic credentials and runs harmless `printf` commands. It tests the bundled catalog with a simulated provider. It does not check live model availability or plan entitlements.

```sh
bash scripts/codex-modes/run.sh "$CONTAINER_NAME"
```

The [Linux x64 CI job](../.github/workflows/features.yml) builds a [test image](../scripts/codex-modes/Dockerfile) with full Python and checks the imports as `vscode`. The build uses only the Dockerfile. CI downloads the reviewed Codex 0.180.0 CLI, checks its release digest and stages it in a stopped container. The same runner then exercises the actual app-server with networking disabled. The local quickstart and `--restart-only` checks need neither Docker nor a CLI download.

The [Codex tool compatibility workflow](../.github/workflows/codex-tools.yml) compares the latest stable upstream source tree with the reviewed revision on pull requests, weekly and on manual runs. It flags added, removed and changed files for review, including changes unrelated to schemas. It never imports new exceptions. Inspect the tool definitions, replay the affected workflows and update the reviewed revision only after checking them.

When reviewing a Codex update, compare both files from the same trusted release against SecretMask's catalog. This offline check reports new or retired prefixes and model names for manual review. It never modifies the gateway rules. Run the masking tests separately to verify ID shapes and content handling.

```sh
python3 -I scripts/check-codex-catalog.py \
  "$CODEX_CHECKOUT/codex-rs/protocol/src/models.rs" \
  "$CODEX_CHECKOUT/codex-rs/models-manager/models.json"
```
