# SecretMask

SecretMask is a small .NET 10 proxy for local development. It looks for actual values from your project's secret files in text going to a model API. Your app keeps using the original files. The proxy needs no subscription. Live API usage is billed by the provider.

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

## Run from source

With the [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0) installed, open the repository root and build the local executable once.

```sh
dotnet publish src -c Release -o run --no-self-contained -p:UseAppHost=false
```

## Try it offline

From the repository root, start the proxy with the included dummy file. If you have a prebuilt archive, you can skip the build step and run this command from the extracted SecretMask folder with the ASP.NET Core 10 runtime. No third-party packages, certificates or system-wide proxy changes are needed.

```sh
dotnet run/SecretMask.dll --file examples/demo.json --preview
```

In a second terminal on macOS or Linux, send the dummy password.

```sh
curl -sS http://127.0.0.1:5278/v1/responses \
  -H 'Content-Type: application/json' \
  -d '{"input":"Login failed for pear-demo-4827"}'
```

In PowerShell use the following command.

```powershell
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:5278/v1/responses -ContentType application/json -Body '{"input":"Login failed for pear-demo-4827"}'
```

Expect `{"preview":true,"forwarded":false,"matches":1,"decision":"mask"}`. In preview mode the proxy returns a count and decision locally. Streaming Responses API clients such as Codex get a local status message. Other streaming clients may report a protocol error in preview. Stop the process with Ctrl+C.

## Choose which secrets to protect

Start with a small set of trusted files. Supply each path separately with `--file`. The [Aspire CLI](https://aspire.dev/reference/cli/commands/aspire-secret-path/) can print the path from the AppHost directory with `aspire secret path -e Development`.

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

SecretMask skips appsettings files. It collects nonblank strings and numbers from nested JSON, including arrays, plus common password, key and token fields inside connection strings. It ignores nulls and booleans. Matching is case-sensitive. Short values such as `1` can cause unrelated requests to be blocked. Use `--file` to narrow the scope. The files are reread before each supported request. Old values stay in memory until shutdown to protect replayed chat history. If a tracked file disappears or cannot be parsed, requests stop. Restart after deliberately removing a store. Linked discovery folders and linked source files are unsupported.

## Connect a client

Run the proxy first. Clients must send their model requests to it. Keep it running while working. To switch to live forwarding, stop it and run the same command **without** `--preview`. For example, to cover the default stores, run `dotnet run/SecretMask.dll --discover`. You can use `--port 5279` to change the port if you also change the client settings. To stop using the proxy, restore your previous client settings and restart the client.

### Codex CLI with an API key

Merge [examples/codex.toml](examples/codex.toml) into your user-level `~/.codex/config.toml`. Keep the top-level `model_provider` setting above TOML section headers. Back up existing settings first. Set `OPENAI_API_KEY` in the client environment. Use a dummy value for the offline preview. Start a new local session. With the example file loaded, ask about `pear-demo-4827` and `sample-local-only-7298`. The expected preview reply reports two matches. Use only fictional values when testing. Local conversation history may include the original input.

Live calls require your provider API key. This setup does not use a ChatGPT subscription. ChatGPT sign-in, Codex Desktop, cloud tasks and voice are unverified. [Codex provider configuration](https://developers.openai.com/codex/config-advanced/#custom-model-providers)

### Claude Code with an API key

Merge [examples/claude.json](examples/claude.json) into your user settings, or set `ANTHROPIC_BASE_URL=http://127.0.0.1:5278` in the launching environment. Use `ANTHROPIC_API_KEY` for API-key authentication. This prototype accepts the Anthropic `x-api-key` header only. It blocks matches by default because [Anthropic warns that body changes can break conversation signatures](https://code.claude.com/docs/en/llm-gateway-protocol). The experimental `--mask-anthropic` option masks ordinary text matches, with possible compatibility errors. Use `--block` for blocking on both providers.

## Limits and trust

- This reduces accidental disclosure in routed text. A local agent with permission to read the files can still see their contents. Direct network traffic, telemetry, separate tools and clients in a Dev Container can bypass this listener. A container's loopback is separate.
- Only UTF-8 uncompressed JSON POST requests up to 8 MiB are supported. Routes are `/v1/responses`, `/v1/responses/compact`, `/v1/chat/completions`, `/v1/messages` and `/v1/messages/count_tokens`. The Anthropic routes also accept `?beta=true`. Other routes, WebSockets and recognized attachment formats are rejected. Audio, images and arbitrary binary content cannot be scanned.
- Split, transformed, encoded or unregistered secrets may be missed. Some JSON escape forms are matched. No guarantee covers every representation. Matching protocol fields, numeric tokens and signed fields may force a block. The proxy never restores credentials in responses.
- Use on a trusted, single-user machine. The loopback listener has no separate local authentication. Other local processes could infer matches. The proxy receives the provider key in the client's authentication header and passes it to the fixed API origin over HTTPS. Do not send it any other credential as authentication. It does not store prompts, keys or response bodies on disk. The local client and OS can retain their own records.
- Refresh costs grow with the number of projects. Limits are 4 MiB per secret file, 16,384 collected values and 4,194,304 characters across the retained values. Use specific trusted files when needed.

## Build and verify

From the repository root with a .NET 10 SDK, run the following commands.

```sh
dotnet build src -c Release
dotnet run --project tests -c Release
dotnet run --project src -c Release -- --file examples/demo.json --preview
```

Tests use temporary fake home directories, loopback HTTP and a recording HTTP handler in place of both providers. The linked-directory test runs on Unix. Verified on macOS with 32 checks and an isolated Codex CLI preview. Live API calls and the Claude Code application have not been tested.
