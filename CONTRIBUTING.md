# Contributing to SecretMask for .NET

Start with the [offline quickstart](docs/gateway.md#offline-quickstart). The production project is [src](src/SecretMask.csproj). The [console suite](tests/SecretMask.Tests.csproj) references it directly and can exercise internal types. Both target .NET 10.

## Follow a request

For a live `POST /v1/responses` from Codex with ChatGPT sign-in, imagine the caller sends `{"input":"Login failed for pear-demo-4827"}` with the [demo file](examples/demo.json) loaded.

1. [Program.Build](src/Program.cs) creates the loopback listener and connects it to [Proxy.Handle](src/Proxy.cs). The proxy normally scans at startup. [SecretSources](src/SecretSources.cs) finds the password inside the connection string. With discovery enabled, [StoreDiscovery](src/StoreDiscovery.cs) tracks required files and temporary Aspire copies by default.
2. `Proxy.Serve` checks the caller. [ProviderRoute](src/ProviderRoute.cs) maps the allowed method, path and query to the first-party Codex backend. ChatGPT validates the session. The ChatGPT gateway requires TLS and a separate local key. Reusing that key in the provider bearer or forwarded metadata stops the request before dispatch.
3. After the upload, [SecretIndex](src/SecretIndex.cs) refreshes again so a rotation during upload counts. One snapshot covers headers and body. A failed scan stops the request with 503. Successful scans retain earlier values until shutdown, with strict matches taking precedence over smart ones. The active gateway key joins the strict matcher after the store health and size checks. It cannot make an empty store look populated.
4. `ProviderRoute.FilterHeaders` checks the query and allowed headers. [TextFilter.Filter](src/TextFilter.cs) parses the body. [RequestWriter](src/RequestWriter.cs) walks the JSON once per request, asking [RequestFields](src/RequestFields.cs) which paths are prose, protocol fields or ordinary data. Embedded tool JSON shares the match limit. A nested field named like a protocol field cannot acquire its privileges.
5. `Proxy.Serve` returns preview and block decisions locally. In this live example `Proxy.Relay` sends `{"input":"Login failed for [SECRET]"}` to `https://chatgpt.com/backend-api/codex/responses`. This is the single `HttpClient.SendAsync` call. Replies stream back without restoring values.

**Trace a rejection** by putting the same password in `model`. The first three steps are identical. `RequestFields.MustStayIntact` protects the model, so a replacement raises `UnsafePayload`. `Proxy.Serve` returns a fixed 422 with “Nothing forwarded.” before it calls `Relay`. Live `--block` rejects a match in otherwise maskable text with 403. A provider can also return 422 after a send. The proxy passes that reply through unchanged. A transport exception before the response starts produces a generic 502.

## Change one rule

For example, follow `history.search_contents` in [LongSessionChecks](tests/LongSessionChecks.cs). Both `demo-dotnet-4321` and `180` are stored. A replayed function call has a JSON **string** as its arguments. The decoded string changes from `{"query":"demo-dotnet-4321","limit":180}` to `{"query":"[SECRET]"}`. Only the optional limit disappears. A missing query, lookalike namespace or nested limit must give 422 with zero calls.

To support another built-in with an optional number, first add those cases for both Responses and compaction. Verify the namespace, field, required siblings and range against the reviewed tool definition. For an existing call shape, add one guarded case in [ReplayControls.CanOmit](src/ReplayControls.cs). Leave unknown tools and required numbers blocked on a match. A client tool declaration cannot authorize an exception.

For automatic approvals, keep recognition separate from validation in [CodexProtocol.CheckReview](src/CodexProtocol.cs). Start with a valid action and compare the full masked request, including any trailing developer note. Then rename `risk_level` or constrain `outcome` with `const`. Require a local 422 with zero sends on both routes, even for a clean action. Other structured outputs can share the format name. Keep a passing test for those too.

The approval validator accepts a small set of fields and keywords. It requires both `allow` and `deny` for `outcome`. The `risk_level` and `user_authorization` fields may omit their enums, as in the minimal fixture. When supplied, each must contain exactly the reviewed choices. The only optional decision field is a string `rationale`. A strict format must declare `format.type = json_schema`, `schema.type = object` and the required decision fields. Text annotations still undergo secret scanning. Unknown constraints, references and composed schemas fail locally. Check any proposed addition against a trusted client fixture before expanding this list.

An explicit `strict: false` takes a narrower path. [AppServerDecision](src/CodexProtocol.cs) records the Codex 0.180.0 format with four typed properties, closed choices and only `outcome` required. JSON object key order and whitespace can differ. Array order and every field must match. To support another version, capture its format in an isolated app-server run, add a recording test in [LongSessionChecks](tests/LongSessionChecks.cs) and verify that adding a constraint still prevents dispatch on both routes.

| What changes | Where to start | Check alongside the console entry point |
| --- | --- | --- |
| Discovery, removal or strict versus smart matching | [SecretIndex](src/SecretIndex.cs), [SmartMatching](src/SmartMatching.cs), [TextFilter](src/TextFilter.cs) | [StoreDiscoveryChecks](tests/StoreDiscoveryChecks.cs), [SmartMatchingChecks](tests/SmartMatchingChecks.cs) |
| Credentials, headers, streaming or model switches | [ProviderRoute](src/ProviderRoute.cs), [Proxy](src/Proxy.cs) | [ChatGptChecks](tests/ChatGptChecks.cs), [CacheRoutingChecks](tests/CacheRoutingChecks.cs) |
| Tool arguments, results or numeric controls | [RequestWriter](src/RequestWriter.cs), [ReplayControls](src/ReplayControls.cs) | [NumericPolicyChecks](tests/NumericPolicyChecks.cs), [CodexToolChecks](tests/CodexToolChecks.cs) |
| New item kinds, IDs or automatic review | [CodexProtocol](src/CodexProtocol.cs), [RequestFields](src/RequestFields.cs) | [ProtocolPolicyChecks](tests/ProtocolPolicyChecks.cs), [CodexReplayChecks](tests/CodexReplayChecks.cs), [LongSessionChecks](tests/LongSessionChecks.cs) |
| Subagent messages and resumed threads | [HandoffStream](src/HandoffStream.cs), [AgentHandoffs](src/AgentHandoffs.cs), [HandoffStore](src/HandoffStore.cs) | [AgentHandoffChecks](tests/AgentHandoffChecks.cs) and the process restart check |

**History has two identities.** A cache alias must agree across outgoing headers and the body. Handoff verification uses the original local IDs. Only observed provider events can establish receipts for encrypted messages. The gateway can reload encrypted receipts from its private state directory after restart. Old secret values held in memory are lost on shutdown. A resumed chat can contain secrets that are no longer in any store.

## Verify a change

Only support clients that can send their complete model requests through SecretMask using their own subscription login. A prompt hook alone cannot cover tool results or later turns. Never add an API-key fallback. Check the actual login configuration separately from offline transport tests.

Run these from the repository root before editing and after each change. Use the console runner so its assertions actually execute. Use Python 3.11+ on Linux or macOS for the last command. It starts two successive gateways with the same temporary identity and a mock provider.

```sh
dotnet build src -c Release
dotnet run --project tests -c Release
python3 -I scripts/codex-modes/check.py --restart-only
```

- Use fictional values and the temporary profiles in [tests/Program.cs](tests/Program.cs). For a forwarded request, assert the call count, destination, credentials, headers and exact affected body. For a rejection, check the status, safe error and **zero calls**. A status alone cannot prove where the request stopped.
- The restart check counts every attempt before the mock validates the request. Expect one send each for the initial spawn, child delivery and replay, and zero for the altered message. The parent and child must keep distinct thread aliases across both processes and share the same session. Catalog requests retain the account, drop the matching session header and omit only the sensitive version query.
- The restart check also sends a main turn and a synthetic automatic review. The review must use the parent's recorded cache alias. Removing the strict result type must produce zero sends.
- The concurrency test pairs each prompt with its expected route, cache key and reply. Both streaming paths must deliver bytes while the provider is still open. A later failure must abort without appending an error. Only a complete ChatGPT event can authorize replay.
- For store limits, load two individually valid generations. Their union must succeed at each limit, fail locally with 503 one value or character above it, and recover with both generations protected.
- The suite simulates Ask for approval, Approve for me and Full access. Codex owns manual decisions. Automatic review must preserve the action and decision schema or fail locally. See [additional checks](docs/gateway.md#build-and-verify) for packaged binaries, the network-disabled Codex app-server run and the catalog comparison.
- Keep production sources directly under `src/` while [the offline harness](scripts/codex-modes/check.py) copies `*.cs` there. [The catalog check](scripts/check-codex-catalog.py) reads `Describe` and `IsKnownModel` in `src/CodexProtocol.cs`. Update these scripts if those locations or formats change.

Read the [security limits](docs/gateway.md#limits-and-trust) before testing. Keep real credentials, profiles, prompts, TLS keys and gateway state out of fixtures and reports. [Report suspected vulnerabilities privately](SECURITY.md).
