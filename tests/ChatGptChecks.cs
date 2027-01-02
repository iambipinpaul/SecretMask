using System.IO.Compression;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using SecretMask;

internal static class ChatGptChecks
{
    const string Origin = "https://chatgpt.com/backend-api/codex";
    const string Models = "/v1/models?client_version=0.180.0";
    const string Responses = "/v1/responses";
    const string Account = "894c4dda-e4b6-4204-9374-d859d7468768";
    const string Secret = "test-only-pear";
    const string ToolOutput = """
        {"input":[{"type":"function_call_output","call_id":"call_1","output":"password=test-only-pear"}],"stream":true}
        """;

    // Desktop can advertise file-capable tools even for a text-only chat.
    const string DesktopTurn = """
        {
          "input":[
            {"type":"additional_tools","role":"developer","tools":[
              {"type":"namespace","name":"demo","tools":[
                {"type":"function","name":"send","parameters":{"type":"object","properties":{
                  "attachments":{"type":"array","items":{"type":"object","properties":{"image_url":{"type":"string"}}}},
                  "type":{"type":"string","description":"test-only-pear"}
                }}}
              ]}
            ]},
            {"role":"user","content":[{"type":"input_text","text":"Test test-only-pear"}]}
          ],"stream":true
        }
        """;

    public static async Task Run(string home, Action<bool, string> check)
    {
        var dir = Path.Combine(home, "chatgpt-state");
        var file = Path.Combine(home, "chatgpt-fixture.json");
        File.WriteAllText(file, JsonSerializer.Serialize(new { Password = Secret }));
        var exit = await SecretMask.Program.Main(["init", "--state-dir", dir]);
        check(exit == 0 && new[] { "ca.crt", "localhost.crt", "localhost.key", "gateway.key" }
            .All(name => File.Exists(Path.Combine(dir, name))), "init creates test-only TLS and gateway files");
        var key = File.ReadAllText(Path.Combine(dir, "gateway.key")).Trim();
        using var leaf = X509Certificate2.CreateFromPem(File.ReadAllText(Path.Combine(dir, "localhost.crt")));
        using var root = X509Certificate2.CreateFromPem(File.ReadAllText(Path.Combine(dir, "ca.crt")));
        var issuerId = root.Extensions.OfType<X509SubjectKeyIdentifierExtension>().Single();
        var authority = leaf.Extensions.OfType<X509AuthorityKeyIdentifierExtension>().SingleOrDefault();
        check(authority?.KeyIdentifier is { } id && id.Span.SequenceEqual(issuerId.SubjectKeyIdentifierBytes.Span),
            "loopback certificate identifies its issuing CA for strict TLS clients");
        var expected = leaf.GetRawCertData();
        check(await SecretMask.Program.Main(["init", "--state-dir", dir]) == 0 &&
            File.ReadAllText(Path.Combine(dir, "gateway.key")).Trim() == key,
            "reinstall preserves gateway credentials");
        if (!OperatingSystem.IsWindows())
            check(File.GetUnixFileMode(Path.Combine(dir, "gateway.key")) == (UnixFileMode.UserRead | UnixFileMode.UserWrite),
                "local credentials are owner-only");
        var originalOut = Console.Out;
        using var config = new StringWriter();
        int generated;
        try
        {
            Console.SetOut(config);
            generated = await SecretMask.Program.Main(["codex-config", "--state-dir", dir, "--port", "5280"]);
        }
        finally { Console.SetOut(originalOut); }
        string sample = config.ToString();
        check(generated == 0 && sample.Contains("https://127.0.0.1:5280/v1") &&
            sample.Contains("forced_login_method = \"chatgpt\"") &&
            sample.Contains("requires_openai_auth = true") && sample.Contains("supports_websockets = false") &&
            sample.Contains("credential_export") && !sample.Contains(key) && !sample.Contains("env_key") &&
            !sample.Contains("experimental_bearer_token"),
            "generated config uses Codex sign-in and a separate helper without embedding a key");
        var settings = Settings.Parse(["--chatgpt", "--state-dir", dir, "--file", file]) with { Port = 0 };
        var live = Settings.Parse(["--chatgpt", "--state-dir", dir, "--discover", "--wait-for-secrets"]) with { Port = 0 };
        var empty = Settings.Parse(["--chatgpt", "--state-dir", dir, "--discover", "--wait-for-secrets",
            "--allow-empty-secrets"]) with { Port = 0 };
        var removable = Settings.Parse(["--chatgpt", "--state-dir", dir, "--discover", "--wait-for-secrets",
            "--allow-empty-secrets", "--allow-removed-secret-files", "--smart-keys", "Display:Mode"]) with { Port = 0 };
        var smart = Settings.Parse(["--chatgpt", "--state-dir", dir, "--file", file,
            "--smart-keys", "Display:Mode"]) with { Port = 0 };
        var valueLimit = settings with { Files = [Path.Combine(home, "value-limit.json")] };
        var characterLimit = settings with { Files = [Path.Combine(home, "character-limit.json")] };
        foreach (var scenario in new[] { settings with { Preview = true }, settings, removable, empty, live, smart,
            settings with { Block = true }, valueLimit, characterLimit })
        {
            // Two individually valid scans reach exactly 16,384 values or 4,194,304 characters.
            // Shared prefixes keep the search index small even for the 1,024-character terms.
            int half = scenario == valueLimit ? 8_192 : 2_048;
            string Term(int n) => n.ToString("x4").PadLeft(scenario == valueLimit ? 8 : 1_024, 'v');
            void WriteHalf(int start) => File.WriteAllText(scenario.Files[0],
                JsonSerializer.Serialize(Enumerable.Range(start, half).Select(Term)));
            if (scenario == valueLimit || scenario == characterLimit) WriteHalf(0);

            var transport = new ChatTransport();
            using var upstream = new HttpClient(transport);
            bool preview = scenario.Preview;
            await using var app = SecretMask.Program.Build(scenario, upstream);
            await app.StartAsync();
            var address = new Uri(app.Urls.Single());
            string mode = preview ? "Preview" : "Mock provider";
            check(address.Scheme == "https" && address.IsLoopback, mode + " listens on loopback HTTPS");
            using var local = new HttpClient(new HttpClientHandler
            {
                UseProxy = false, AllowAutoRedirect = false,
                ServerCertificateCustomValidationCallback = (_, cert, _, errors) =>
                    (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None &&
                    cert is not null && cert.GetRawCertData().AsSpan().SequenceEqual(expected)
            }) { BaseAddress = address };

            async Task<HttpResponseMessage> Call(string path, string? body, Action<HttpRequestMessage>? edit = null)
            {
                using var req = new HttpRequestMessage(body is null ? HttpMethod.Get : HttpMethod.Post, path);
                if (body is not null) req.Content = new StringContent(body, Encoding.UTF8, "application/json");
                req.Headers.Add("X-SecretMask-Key", "Bearer " + key);
                req.Headers.Add("Authorization", "Bearer synthetic-chatgpt");
                req.Headers.Add("ChatGPT-Account-ID", Account);
                req.Headers.Add("X-Private-Note", "do-not-forward");
                edit?.Invoke(req);
                int before = transport.Calls;
                var reply = await local.SendAsync(req);
                if (!preview && reply.IsSuccessStatusCode && transport.Calls != before + 1)
                    throw new Exception("Expected exactly one fresh upstream call for a successful ChatGPT request.");
                if (transport.Calls != before &&
                    (transport.Calls != before + 1 || transport.Method != req.Method ||
                    (body != null && transport.Target != Origin + path[3..]) || transport.Auth != "Bearer synthetic-chatgpt" ||
                    transport.AccountId != Account || transport.Headers.Contains(key) || transport.Headers.Contains("do-not-forward") ||
                    transport.Headers.Contains(GatewayState.Header, StringComparison.OrdinalIgnoreCase)))
                    throw new Exception("Unexpected ChatGPT route or credentials.");
                return reply;
            }

            async Task Deny(string name, string path = Responses, string? body = ToolOutput,
                Action<HttpRequestMessage>? edit = null, int? status = null)
            {
                int before = transport.Calls;
                using var reply = await Call(path, body, edit);
                var text = await reply.Content.ReadAsStringAsync();
                var code = (int)reply.StatusCode;
                check((status.HasValue ? code == status : code is >= 400 and < 500) && before == transport.Calls &&
                    (code != 422 || text.Contains("Nothing forwarded.")) && !text.Contains(Secret) && !text.Contains(key),
                    "ChatGPT rejects " + name + " locally");
            }

            if (scenario == settings || preview)
            {
                foreach (var path in new[] { "/api/v1/responses", "/api/v1/responses/compact", "/api/v1/chat/completions",
                    "/api/v1/messages", "/api/v1/messages/count_tokens?beta=true", "/api/grok/v1/responses",
                    "/api/grok/v1/responses/compact", "/grok/v1/responses", "/grok/v1/responses/compact",
                    "/v1/chat/completions", "/v1/messages", "/v1/messages?beta=true", "/v1/messages/count_tokens" })
                    await Deny(mode + " removed route " + path, path, status: 404);

                foreach (var path in new[] { Responses, Responses + "/compact", Models })
                {
                    if (preview && path == Models) continue; // Offline discovery is disabled.
                    string? body = path == Models ? null : ToolOutput;
                    foreach (var prefix in new[] { "sk-", "sk-proj-", "sk-ant-", "xai-", "ghp_", "github_pat_" })
                        await Deny(mode + " " + prefix + " key on " + path, path, body,
                            r => r.Headers.Authorization = new("Bearer", prefix + "fixture"), 401);
                    foreach (var header in new[] { "X-API-Key", "api-key" })
                        await Deny(mode + " mixed " + header + " on " + path, path, body,
                            r => r.Headers.Add(header, "fixture"), 401);
                    if (!preview)
                        await Deny("missing ChatGPT sign-in on " + path, path, body,
                            r => r.Headers.Remove("Authorization"), 401);
                }
            }
            if (scenario == valueLimit || scenario == characterLimit)
            {
                string limit = scenario == valueLimit ? "value count" : "character count";
                var history = JsonSerializer.Serialize(new { input = Term(0) + " " + Term(2 * half - 1) });
                async Task Masked(string stage)
                {
                    using var reply = await Call(Responses, history);
                    check(reply.StatusCode == HttpStatusCode.OK && transport.Body == """{"input":"[SECRET] [SECRET]"}""",
                        $"retained {limit} {stage} masks both generations");
                }

                WriteHalf(half);
                await Masked("at the limit");
                File.WriteAllText(scenario.Files[0], """["Q"]""");
                await Deny($"retained {limit} over the limit by one", body: history, status: 503);
                File.WriteAllText(scenario.Files[0], JsonSerializer.Serialize(new[] { Term(0) }));
                await Masked("after recovery");
                await app.StopAsync();
                continue;
            }

            const string timedCall = """
                {"input":[{"type":"function_call","name":"wait","call_id":"call_fixture",
                "arguments":"{\"cell_id\":\"job\",\"yield_time_ms\":18000,\"max_tokens\":500}"}]}
                """;
            const string agentWait = """
                {"input":[{"type":"function_call","name":"wait_agent","namespace":"collaboration",
                "call_id":"call_fixture","arguments":"{\"timeout_ms\":18000}"}]}
                """;
            if (scenario.Block)
            {
                File.WriteAllText(file, """{"Pin":180}""");
                await Deny("a timer collision alone in block mode", body: timedCall, status: 403);
                await Deny("an agent timeout in block mode", body: agentWait, status: 403);
                await Deny("gateway key in block mode", body: ToolOutput.Replace(Secret, key), status: 403);
                await app.StopAsync();
                continue;
            }
            if (scenario.AllowRemovedSecretFiles)
            {
                var project = Directory.CreateDirectory(Path.Combine(home, ".microsoft", "usersecrets", "removable"));
                var host = Directory.CreateDirectory(Path.Combine(home, ".aspire", "secrets", "removable"));
                var userFile = Path.Combine(project.FullName, "secrets.json");
                var hostFile = Path.Combine(host.FullName, "Development.json");
                async Task Masked(string name, string input, string expectedText, string route = Responses)
                {
                    int calls = transport.Calls;
                    using var result = await Call(route, JsonSerializer.Serialize(new { input }));
                    check(result.IsSuccessStatusCode && transport.Calls == calls + 1 &&
                        transport.Body == JsonSerializer.Serialize(new { input = expectedText }), name);
                }

                File.WriteAllText(userFile, """{"Db":"Server=test;Password=fixture-old","Password":"auto"}""");
                File.WriteAllText(hostFile, """{"Token":"fixture-host","Display:Mode":"auto"}""");
                const string history = "fixture-old fixture-host automatic";
                const string protectedText = "[SECRET] [SECRET] [SECRET]matic";
                await Masked("live discovery masks extracted credentials and strict collisions", history, protectedText);
                File.Delete(userFile);
                await Masked("deleting one file preserves strict protection over a remaining smart key", history, protectedText);
                File.WriteAllText(hostFile, """{"Token":"fixture-rotated"}""");
                await Masked("remaining stores refresh while a file is absent", history + " fixture-rotated",
                    protectedText + " [SECRET]", Responses + "/compact");

                host.Delete(recursive: true);
                await Masked("deleting the last store retains all observed secrets", history + " fixture-rotated",
                    protectedText + " [SECRET]");
                check(await local.GetStringAsync("/health") == """{"service":"SecretMask","preview":false,"empty_stores":true}""",
                    "last removal reports no active sources even with retained values");
                using (var afterRemoval = await Call(Models, null))
                    check(afterRemoval.IsSuccessStatusCode && transport.Target == Origin + Models[3..], "model discovery after last removal");
                File.WriteAllText(userFile, "{");
                await Deny("invalid replacement despite retained masks", status: 503);
                using (var oversized = File.OpenWrite(userFile)) oversized.SetLength(4 * 1024 * 1024 + 1);
                await Deny("oversized replacement despite retained masks", status: 503);
                if (!OperatingSystem.IsWindows())
                {
                    File.Delete(userFile);
                    File.CreateSymbolicLink(userFile, file);
                    await Deny("linked replacement despite retained masks", status: 503);
                    File.Delete(userFile);
                }
                File.WriteAllText(userFile, """{"Token":"fixture-next"}""");
                await Masked("recreated file adds secrets to the retained history on the next request",
                    history + " fixture-rotated fixture-next", protectedText + " [SECRET] [SECRET]");
                project.Delete(recursive: true);
                await Masked("second deletion still protects the replacement", "fixture-next", "[SECRET]");
                await app.StopAsync();
                continue;
            }

            if (scenario.SmartKeys != null)
            {
                File.WriteAllText(file, """{"Display:Mode":"auto","Pin":1438,"Password":"test-only-pear"}""");
                const string request = """
                    {"model":"codex-auto-review","tool_choice":"auto","input":[
                      {"type":"message","role":"user","content":[{"type":"input_text","text":"automatic au\u0074o 1438 test-only-pear"}]},
                      {"type":"agent_message","author":"worker","recipient":"parent","id":"amsg_0195a6ce-12d7-7bc3-8151-4191438adabc",
                       "content":[{"type":"input_text","text":"automation token: auto"}]},
                      {"type":"function_call","name":"run","arguments":"{\"value\":\"automatic\"}"},
                      {"type":"function_call_output","output":"automatic test-only-pear"},
                      {"type":"custom_tool_call","input":"echo automatic"}]}
                    """;
                foreach (var path in new[] { Responses, Responses + "/compact" })
                {
                    using var reply = await Call(path, request, r => r.Headers.Add("Session-ID", "automatic"));
                    using var forwarded = JsonDocument.Parse(transport.Body);
                    var sent = forwarded.RootElement;
                    var items = sent.GetProperty("input");
                    check(reply.IsSuccessStatusCode && !transport.Headers.Contains("Session-ID") &&
                        !transport.Body.Contains(Secret) && sent.GetProperty("model").ValueEquals("codex-auto-review") &&
                        sent.GetProperty("tool_choice").ValueEquals("auto") &&
                        items[0].GetProperty("content")[0].GetProperty("text").ValueEquals("automatic [SECRET] [SECRET] [SECRET]") &&
                        items[1].GetProperty("id").ValueEquals("amsg_0195a6ce-12d7-7bc3-8151-4191438adabc") &&
                        items[1].GetProperty("content")[0].GetProperty("text").ValueEquals("automation token: [SECRET]") &&
                        items[2].GetProperty("arguments").ValueEquals("""{"value":"[SECRET]matic"}""") &&
                        items[3].GetProperty("output").ValueEquals("[SECRET]matic [SECRET]") &&
                        items[4].GetProperty("input").ValueEquals("echo [SECRET]matic"),
                        "protocol, smart prose and strict tools coexist on " + path);
                }
                const string smartReview = """
                    {"model":"codex-auto-review","input":[{"role":"user","content":[
                      {"type":"input_text","text":"Planned action JSON:"},
                      {"type":"input_text","text":"{\"command\":[\"echo\",\"automatic\"]}"},
                      {"type":"input_text","text":">>> APPROVAL REQUEST END"}]}],
                      "text":{"format":{"name":"codex_output_schema","schema":{"properties":{
                      "outcome":{},"risk_level":{},"user_authorization":{}}}}}}
                    """;
                await Deny("smart word in proposed command", body: smartReview, status: 422);
                var validReview = smartReview.Replace("\"outcome\":{}", "\"outcome\":{\"enum\":[\"allow\",\"deny\"]}");
                await Deny("strict action check despite smart prose", body: validReview, status: 422);
                using (var reply = await Call(Responses, validReview.Replace("automatic", "ok")))
                    check(reply.IsSuccessStatusCode && transport.Body == validReview.Replace("automatic", "ok"),
                        "the same smart review accepts an unchanged safe command");
                await Deny("unknown ID despite smart matching", body:
                    """{"input":[{"type":"agent_message","id":"automatic"}]}""", status: 422);
                // A failed rebuild must neither serve a stale filter nor commit a partial promotion.
                File.WriteAllText(file, JsonSerializer.Serialize(new
                {
                    Password = "auto", Values = Enumerable.Range(0, 16_385).Select(i => $"fictional-{i}")
                }));
                await Deny("oversized retained index", status: 503);
                File.WriteAllText(file, """{"Display:Mode":"auto","Password":"fixture-new"}""");
                int before = transport.Calls;
                using (var recovered = await Call(Responses, """{"input":"automatic auto 1438 test-only-pear fixture-new"}"""))
                    check(recovered.StatusCode == HttpStatusCode.OK && transport.Calls == before + 1 &&
                        transport.Body == """{"input":"automatic [SECRET] [SECRET] [SECRET] [SECRET]"}""",
                        "a valid scan recovers with the last successful strict and smart history");
                File.WriteAllText(file, """{"Display:Mode":"auto","Password":"auto"}""");
                using var promoted = await Call(Responses, """{"input":"automatic auto"}""");
                check(promoted.IsSuccessStatusCode && transport.Body == """{"input":"[SECRET]matic [SECRET]"}""",
                    "a password collision immediately restores strict forwarding");
                await app.StopAsync();
                continue;
            }

            if (scenario.AllowEmptySecrets)
            {
                const string emptyHealth = """{"service":"SecretMask","preview":false,"empty_stores":true}""";
                check(await local.GetStringAsync("/health") == emptyHealth && transport.Calls == 0,
                    "clean empty scan reports live forwarding without active values");
                using (var plain = await Call(Responses, """{"input":"hello"}"""))
                    check(plain.IsSuccessStatusCode && transport.Calls == 1 && transport.Body == """{"input":"hello"}""",
                        "fresh live container can chat before provisioning");
                using (var catalog = await Call(Models, null))
                    check(catalog.IsSuccessStatusCode && transport.Calls == 2 && transport.Target == Origin + Models[3..],
                        "model discovery works before provisioning");
                await Deny("missing key with no secrets", edit: r => r.Headers.Remove("X-SecretMask-Key"), status: 401);
                await Deny("file input with no secrets", body: """{"input":[{"type":"input_file","file_data":"fake"}]}""", status: 422);

                var invalidRoot = Directory.CreateDirectory(Path.Combine(home, "invalid-profile", "Microsoft"));
                File.WriteAllText(Path.Combine(invalidRoot.FullName, "UserSecrets"), "not a directory");
                Environment.SetEnvironmentVariable("APPDATA", invalidRoot.Parent!.FullName);
                try { await Deny("invalid discovery root with empty forwarding enabled", status: 503); }
                finally { Environment.SetEnvironmentVariable("APPDATA", null); }

                var folder = Directory.CreateDirectory(Path.Combine(home, ".microsoft", "usersecrets", "fresh"));
                var first = Path.Combine(folder.FullName, "secrets.json");
                Directory.CreateDirectory(first);
                await Deny("directory in place of the first secret file", status: 503);
                Directory.Delete(first);
                if (!OperatingSystem.IsWindows())
                {
                    File.CreateSymbolicLink(first, file);
                    await Deny("linked secret file with empty forwarding enabled", status: 503);
                    File.Delete(first);
                }
                File.WriteAllText(first, "{}");
                check(await local.GetStringAsync("/health") == emptyHealth, "an empty JSON object is a clean empty store");
                File.WriteAllText(first, "{");
                await Deny("invalid first save with empty discovery enabled", status: 503);
                using (var invalid = await local.GetAsync("/health"))
                    check(invalid.StatusCode == HttpStatusCode.ServiceUnavailable && transport.Calls == 2,
                        "a parse failure never advertises empty readiness");
                File.WriteAllText(first, """{"Password":"test-only-pear"}""");
                using (var masked = await Call(Responses, """{"input":"test-only-pear"}"""))
                    check(masked.IsSuccessStatusCode && transport.Calls == 3 && transport.Body == """{"input":"[SECRET]"}""",
                        "first manual secret is protected on the next request without health polling");
                check(await local.GetStringAsync("/health") == """{"service":"SecretMask","preview":false}""",
                    "warning clears after the first usable secret");
                File.WriteAllText(first, "{}");
                using (var retained = await Call(Responses, """{"input":"test-only-pear"}"""))
                    check(retained.IsSuccessStatusCode && transport.Calls == 4 && transport.Body == """{"input":"[SECRET]"}""" &&
                        await local.GetStringAsync("/health") == emptyHealth, "clearing all keys preserves history and reports empty stores");
                File.Delete(first);
                await Deny("missing required store even with empty forwarding enabled", status: 503);
                File.WriteAllText(first, """{"Token":"fictional-next"}""");
                using (var restored = await Call(Responses, """{"input":"test-only-pear fictional-next"}"""))
                    check(restored.IsSuccessStatusCode && transport.Calls == 5 && transport.Body == """{"input":"[SECRET] [SECRET]"}""",
                        "restoring a missing store protects both generations");
                folder.Delete(recursive: true);
                await app.StopAsync();
                continue;
            }

            if (scenario.WaitForSecrets)
            {
                await Deny("empty live store", status: 503);
                await Deny("model discovery before secrets exist", Models, null, status: 503);
                var dotnet = Directory.CreateDirectory(Path.Combine(home, ".microsoft", "usersecrets", "live"));
                var aspire = Directory.CreateDirectory(Path.Combine(home, ".aspire", "secrets", "live"));
                var source = Path.Combine(aspire.FullName, "Development.json");
                File.WriteAllText(Path.Combine(dotnet.FullName, "secrets.json"), """{"Token":"demo-dotnet-4321"}""");
                File.WriteAllText(source, """{"Parameters":{"Other":"demo-aspire-8765"}}""");
                using var reply = await Call(Responses, """{"input":"demo-dotnet-4321 and demo-aspire-8765","stream":true}""");
                check(reply.IsSuccessStatusCode && await reply.Content.ReadAsStringAsync() == RecordingHandler.Sse &&
                    transport.Calls == 1 && transport.Target == Origin + "/responses" &&
                    transport.Body.Contains("[SECRET] and [SECRET]") && !transport.Body.Contains("demo-") &&
                    transport.Auth == "Bearer synthetic-chatgpt" && transport.AccountId == Account &&
                    !transport.Headers.Contains(key), "live discovery masks both stores and streams a ChatGPT reply via the mock backend");

                // Aspire --isolated copies User Secrets to a fresh GUID, then removes the folder on stop.
                var original = Path.Combine(dotnet.FullName, "secrets.json");
                var isolated = Directory.CreateDirectory(Path.Combine(dotnet.Parent!.FullName, Guid.NewGuid().ToString()));
                var copy = Path.Combine(isolated.FullName, "secrets.json");
                File.Copy(original, copy);
                using (var healthReply = await local.GetAsync("/health"))
                    check(healthReply.IsSuccessStatusCode && transport.Calls == 1, "health discovers the isolated copy locally");

                File.WriteAllText(original, "{");
                await Deny("incomplete manual save while a copy exists", status: 503);
                File.WriteAllText(original + ".tmp", """{"Token":"demo-dotnet-7654"}""");
                File.Move(original + ".tmp", original, overwrite: true);
                File.WriteAllText(source, """{"Parameters":{"Other":"demo-aspire-1234"}}""");
                const string rotationHistory = """{"input":"demo-dotnet-4321 demo-dotnet-7654 demo-aspire-8765 demo-aspire-1234"}""";
                const string redacted = """{"input":"[SECRET] [SECRET] [SECRET] [SECRET]"}""";
                using (var repaired = await Call(Responses, rotationHistory))
                    check(repaired.IsSuccessStatusCode && transport.Calls == 2 && transport.Body == redacted,
                        "manual .NET and Aspire edits mask old and new values on the next request");
                isolated.Delete(recursive: true);
                using (var afterStop = await Call(Responses, rotationHistory))
                    check(afterStop.IsSuccessStatusCode && transport.Calls == 3 && transport.Body == redacted,
                        "stopping isolated Aspire after rotation preserves history and live forwarding");
                using (var ready = await local.GetAsync("/health"))
                    check(ready.IsSuccessStatusCode && transport.Calls == 3, "health remains ready after isolated cleanup");
                File.WriteAllText(original, """{"Token":"demo-dotnet-9988"}""");
                using (var edited = await Call(Responses + "/compact", """{"input":"demo-dotnet-4321 demo-dotnet-7654 demo-dotnet-9988"}"""))
                    check(edited.IsSuccessStatusCode && transport.Calls == 4 &&
                        transport.Body == """{"input":"[SECRET] [SECRET] [SECRET]"}""",
                        "compaction sees subsequent manual rotations without a restart");

                // One short value collides with a version, another with the account UUID.
                // The same strings are still sensitive when they occur in actual content.
                File.WriteAllText(source, """
                    {"terms":["demo-aspire-8765",180,"894","auto","turn","input","demo-header-secret"]}
                    """);
                foreach (var route in new[] { Responses, Responses + "/compact" })
                {
                    int before = transport.Calls;
                    using var timerReply = await Call(route, timedCall);
                    using var sent = JsonDocument.Parse(transport.Body);
                    var tool = sent.RootElement.GetProperty("input")[0];
                    check(timerReply.IsSuccessStatusCode && transport.Calls == before + 1 &&
                        !transport.Body.Contains("180") && tool.GetProperty("call_id").ValueEquals("call_fixture") &&
                        tool.GetProperty("arguments").ValueEquals("""{"cell_id":"job","max_tokens":500}"""),
                        "a timer-only collision rebuilds the outbound request on " + route);
                    await Deny("PIN alongside a matching optional timer on " + route, route,
                        timedCall.Replace("max_tokens", "pin").Replace("500", "180"), status: 422);
                    await Deny("unrecognized tool with matching timer on " + route, route,
                        timedCall.Replace("wait", "extension"), status: 422);
                    using var agentReply = await Call(route, agentWait);
                    using var agentBody = JsonDocument.Parse(transport.Body);
                    var agentItem = agentBody.RootElement.GetProperty("input")[0];
                    check(agentReply.IsSuccessStatusCode && transport.Calls == before + 2 &&
                        agentItem.GetProperty("arguments").ValueEquals("{}") && !transport.Body.Contains("180") &&
                        agentItem.GetProperty("namespace").ValueEquals("collaboration") &&
                        agentItem.GetProperty("call_id").ValueEquals("call_fixture"),
                        "forward the same agent wait without the protected digits on " + route);
                    await Deny("matching number under an unknown namespace on " + route, route,
                        agentWait.Replace("collaboration", "mcp__agent"), status: 422);
                    await Deny("numeric data in an agent wait on " + route, route,
                        agentWait.Replace("timeout_ms", "pin"), status: 422);
                }
                const string turn = """
                    {
                      "input":[
                        {"id":"msg_180","role":"user","content":[{"type":"input_text","text":"180 auto input"}]},
                        {"type":"function_call_output","output":"894 demo-dotnet-4321"}
                      ],
                      "tool_choice":"auto",
                      "client_metadata":{"x-codex-turn-metadata":"unneeded","extra":"demo-header-secret","clean":"ok"},
                      "stream":true
                    }
                    """;
                using var accepted = await Call(Responses, turn, r =>
                {
                    r.Headers.Add("User-Agent", "codex_cli_rs/0.180.0");
                    r.Headers.Add("Session-ID", "session-180");
                    r.Headers.Add("X-Codex-Turn-Metadata", "demo-header-secret");
                    r.Headers.Add("Originator", "codex_cli_rs");
                });
                check(accepted.IsSuccessStatusCode && transport.AccountId == Account &&
                    transport.Headers.Contains("Originator") && !transport.Headers.Contains("User-Agent") &&
                    !transport.Headers.Contains("Session-ID") && !transport.Headers.Contains("X-Codex-Turn-Metadata") &&
                    !transport.Headers.Contains("demo-header-secret"), "colliding optional Codex headers are omitted without losing account routing");
                using var masked = JsonDocument.Parse(transport.Body);
                var requestBody = masked.RootElement;
                var input = requestBody.GetProperty("input");
                var metadata = requestBody.GetProperty("client_metadata");
                check(requestBody.GetProperty("tool_choice").GetString() == "auto" &&
                    !input[0].TryGetProperty("id", out _) && metadata.EnumerateObject().Single().Name == "clean" &&
                    input[0].GetProperty("content")[0].GetProperty("text").GetString() == "[SECRET] [SECRET] [SECRET]" &&
                    input[1].GetProperty("output").GetString() == "[SECRET] [SECRET]",
                    "Codex preserves protocol fields, omits matching metadata and still masks short secrets in prompts and results");
                using var catalog = await Call(Models, null, r =>
                    r.Headers.Add("Session-ID", "0195a6ce-12d7-7bc3-8151-4191804adabe"));
                check(catalog.IsSuccessStatusCode && transport.Target == Origin + "/models",
                    "model discovery drops a matching optional version query");
                check(transport.HeaderCount == 2 && !transport.Headers.Contains("Session-ID", StringComparison.OrdinalIgnoreCase) &&
                    !transport.Headers.Contains("180") && transport.Body.Length == 0,
                    "model discovery forwards only the account and bearer when the session ID matches a secret");
                using var optional = await Call(Responses,
                    """{"input":"hi","client_metadata":{"turn":"omit"},"prompt_cache_key":"180"}""");
                check(optional.IsSuccessStatusCode && transport.Body == """{"input":"hi","client_metadata":{}}""",
                    "metadata-only removals rebuild the outgoing JSON even when the prompt is clean");
                await Deny("custom tool choices cannot claim the fixed enum exemption or be renamed", body:
                    """{"tool_choice":{"type":"function","name":"auto"},"input":"hi"}""", status: 422);
                const string agent = "amsg_0195a6ce-12d7-7bc3-8151-4191804adabe";
                var multiAgent = JsonSerializer.Serialize(new
                {
                    service_tier = "auto", model = "codex-auto-review",
                    input = new object[]
                    {
                        new { type = "agent_message", id = agent, author = "worker", recipient = "parent",
                            content = new[] { new { type = "input_text", text = "demo-dotnet-4321 180 auto" } } },
                        new { type = "tool_search_call", id = "tsc_180" + new string('a', 47), execution = "client",
                            call_id = "call_180" + new string('b', 29), arguments = new { query = "180" } },
                        new { type = "tool_search_output", id = "tso_" + agent[5..], execution = "client",
                            call_id = "call_180" + new string('b', 29), tools = Array.Empty<object>() },
                        new { type = "function_call_output", output = new { id = agent, service_tier = "auto" } }
                    }
                });
                foreach (var path in new[] { Responses, Responses + "/compact" })
                {
                    using var ok = await Call(path, multiAgent);
                    using var outbound = JsonDocument.Parse(transport.Body);
                    var body = outbound.RootElement;
                    var sequence = body.GetProperty("input");
                    check(ok.IsSuccessStatusCode && !transport.Body.Contains("demo-dotnet") &&
                        body.GetProperty("service_tier").ValueEquals("auto") &&
                        sequence[0].GetProperty("id").ValueEquals(agent) &&
                        sequence[0].GetProperty("content")[0].GetProperty("text").ValueEquals("[SECRET] [SECRET] [SECRET]") &&
                        sequence[1].GetProperty("arguments").GetProperty("query").ValueEquals("[SECRET]") &&
                        sequence[1].GetProperty("call_id").GetString() == sequence[2].GetProperty("call_id").GetString() &&
                        sequence[3].GetProperty("output").GetProperty("id").ValueEquals(agent.Replace("180", "[SECRET]")) &&
                        sequence[3].GetProperty("output").GetProperty("service_tier").ValueEquals("[SECRET]"),
                        "multi-agent history preserves routing and search IDs only at their protocol locations on " + path);
                    await Deny("wrong agent ID type", path, multiAgent.Replace("agent_message", "new_message"), status: 422);
                    await Deny("malformed agent UUID", path, multiAgent.Replace("-7bc3-", "-4bc3-"), status: 422);
                    await Deny("protected agent ID", path, multiAgent.Replace(agent, "amsg_demo-dotnet-4321"), status: 422);
                }
                const string toolId = "at_0195a6ce-12d7-7bc3-8151-4191804adabe";
                const string tools = """
                    {"input":[{"type":"additional_tools","id":"at_0195a6ce-12d7-7bc3-8151-4191804adabe","tools":[]},
                      {"type":"function_call_output","output":{"id":"reference-180"}}]}
                    """;
                using var toolReply = await Call(Responses, tools);
                using var toolRequest = JsonDocument.Parse(transport.Body);
                var items = toolRequest.RootElement.GetProperty("input");
                check(toolReply.IsSuccessStatusCode && items[0].GetProperty("id").GetString() == toolId &&
                    items[1].GetProperty("output").GetProperty("id").GetString() == "reference-[SECRET]",
                    "additional tools keep a valid UUID despite a short overlap while nested tool data stays masked");
                await Deny("invalid generated ID with a secret", body: tools.Replace(toolId, "at_demo-header-secret"), status: 422);
                await Deny("previously damaged generated ID", body: tools.Replace(toolId, "at_bad[SECRET]id"), status: 422);
                await Deny("unrecognized item carrying a matching ID", body: tools.Replace("additional_tools", "unknown"), status: 422);
                await Deny("matching tool call reference", body:
                    """{"input":[{"type":"function_call_output","call_id":"call_demo-header-secret","output":"hi"}]}""", status: 422);
                const string callId = "call_abcdef180ghijklmnopqrstu";
                const string pair = """
                    {"input":[{"type":"function_call","call_id":"call_abcdef180ghijklmnopqrstu","name":"example","arguments":"{}"},
                    {"type":"function_call_output","call_id":"call_abcdef180ghijklmnopqrstu","output":"180"}]}
                    """;
                using var paired = await Call(Responses + "/compact", pair);
                using var pairedRequest = JsonDocument.Parse(transport.Body);
                var calls = pairedRequest.RootElement.GetProperty("input");
                check(paired.IsSuccessStatusCode && calls[0].GetProperty("call_id").GetString() == callId &&
                    calls[1].GetProperty("call_id").GetString() == callId && calls[1].GetProperty("output").GetString() == "[SECRET]",
                    "compaction keeps generated call IDs paired and filters the output");
                await Deny("invalid matching call reference shape", body: pair.Replace(callId, "call_abcdef180ghijklmnopqrst!"), status: 422);

                // A custom tool round trip has three different ID shapes, all with
                // the same synthetic short overlap. Inspect the second request.
                var itemId = "ctc_180" + new string('a', 47);
                const string resultId = "ctco_0195a6ce-12d7-7bc3-8151-4191804adabe";
                var reference = "call_180" + new string('b', 29);
                var followUp = JsonSerializer.Serialize(new
                {
                    input = new object[]
                    {
                        new { type = "message", role = "user", content = "check the branch" },
                        new { type = "custom_tool_call", id = itemId, call_id = reference, name = "fixture", input = "read 180" },
                        new { type = "custom_tool_call_output", id = resultId, call_id = reference, output = "demo-dotnet-4321 180" }
                    }
                });
                using var followUpReply = await Call(Responses, followUp);
                check(followUpReply.IsSuccessStatusCode, "Codex custom tool follow-up reaches the mock backend");
                using var followUpRequest = JsonDocument.Parse(transport.Body);
                var replay = followUpRequest.RootElement.GetProperty("input");
                check(replay[1].GetProperty("id").GetString() == itemId && replay[2].GetProperty("id").GetString() == resultId &&
                    replay[1].GetProperty("call_id").GetString() == reference && replay[2].GetProperty("call_id").GetString() == reference,
                    "custom tool IDs and the shared call reference survive the round trip");
                check(replay[1].GetProperty("input").GetString() == "read [SECRET]" &&
                    replay[2].GetProperty("output").GetString() == "[SECRET] [SECRET]",
                    "custom tool input and output remain filtered");
                await Deny("wrong custom tool ID prefix", body: followUp.Replace("ctc_", "bad_"), status: 422);
                await Deny("non-hex custom tool ID", body: followUp.Replace(itemId, itemId[..^1] + "z"), status: 422);
                await Deny("malformed custom result UUID", body: followUp.Replace(resultId, resultId[..^1]), status: 422);
                await Deny("non-hex call reference", body: followUp.Replace(reference, reference[..^1] + "z"), status: 422);
                await Deny("custom tool ID on wrong item type", body: followUp.Replace("custom_tool_call\"", "message\""), status: 422);
                var session = new LongSessionChecks(async (route, request) =>
                {
                    int before = transport.Calls;
                    using var response = await Call(route, request);
                    string replyText = await response.Content.ReadAsStringAsync();
                    return ((int)response.StatusCode, transport.Calls - before, transport.Body, replyText);
                }, check);
                await session.Run(source);
                File.WriteAllText(source, JsonSerializer.Serialize(new { Item = itemId[4..12] }));
                await Deny("long secret inside generated custom tool ID", body: followUp, status: 422);
                File.WriteAllText(source, JsonSerializer.Serialize(new { Reference = reference }));
                await Deny("stored full reference", body: followUp.Replace(itemId, "ctc_180" + new string('f', 47)), status: 422);
                File.WriteAllText(source, JsonSerializer.Serialize(new { Fragment = toolId[^7..], Call = callId }));
                await Deny("long match inside an additional tools ID", body: tools, status: 422);
                await Deny("full generated call ID in store", body: pair, status: 422);
                const string another = "at_0195a6ce-12d7-7bc3-8151-4191804ab234";
                File.WriteAllText(source, JsonSerializer.Serialize(new { Secret = another }));
                await Deny("full generated tools ID in store", body: tools.Replace(toolId, another), status: 422);
                await Deny("secret tool schema property", body:
                    """{"tools":[{"type":"function","parameters":{"properties":{"input":{"type":"string"}}}}]}""", status: 422);
                await Deny("sensitive opaque protocol data", body:
                    """{"input":[{"type":"reasoning","encrypted_content":"demo-header-secret"}]}""", status: 422);
                await Deny("sensitive nested field with protocol spelling", body: """{"input":[{"output":{"input":"x"}}]}""", status: 422);
                await Deny("unknown sensitive top-level field", body: """{"input_private":"x"}""", status: 422);
                await Deny("ambiguous account routing", edit: r =>
                    r.Headers.Add("ChatGPT-Account-ID", Account), status: 422);
                File.WriteAllText(source, JsonSerializer.Serialize(new { Secret = Account[..10] }));
                await Deny("long account fragment in secret store", status: 422);
                File.WriteAllText(source, JsonSerializer.Serialize(new { Secret = Account }));
                await Deny("entire account UUID in secret store", status: 422);
                File.Delete(source);
                await Deny("live source removed", status: 503);
                await app.StopAsync();
                continue;
            }

            using var health = JsonDocument.Parse(await local.GetStringAsync("/health"));
            check(health.RootElement.GetProperty("preview").GetBoolean() == preview &&
                health.RootElement.GetProperty("service").GetString() == "SecretMask" && transport.Calls == 0,
                mode + " health check is local and identifies the mode");
            using var stream = await Call(Responses, ToolOutput, req => req.Headers.Add("X-Codex-Turn-State", "turn-state"));
            var data = await stream.Content.ReadAsStringAsync();
            if (preview)
            {
                check(stream.IsSuccessStatusCode && data.Contains("response.completed") && !data.Contains(Secret) &&
                    transport.Calls == 0, "ChatGPT preview stays offline");
                foreach (var route in new[] { Models, "/v1/models" })
                {
                    using var catalog = await Call(route, null);
                    using var body = JsonDocument.Parse(await catalog.Content.ReadAsStringAsync());
                    check(catalog.StatusCode == HttpStatusCode.Forbidden && catalog.Headers.CacheControl?.NoStore == true &&
                        !body.RootElement.TryGetProperty("models", out _) && transport.Calls == 0,
                        "preview declines optional discovery so Codex can use its built-in picker for " + route);
                }
                await Deny("preview model lookup without gateway key", Models, null,
                    r => r.Headers.Remove("X-SecretMask-Key"), 401);
                await Deny("unexpected preview catalog query", Models + "&other=1", null, status: 404);
                using var desktop = await Call(Responses, DesktopTurn);
                string decision = await desktop.Content.ReadAsStringAsync();
                check(desktop.IsSuccessStatusCode && decision.Contains("Decision: mask. Matches: 2.") &&
                    !decision.Contains(Secret) && transport.Calls == 0, "Desktop tool definitions allow text-only preview");
                await Deny("actual attachment in preview", body: """{"input":[{"attachments":[{"name":"test-only-pear"}]}]}""", status: 422);
                await Deny("unauthenticated preview", edit: r => r.Headers.Remove("X-SecretMask-Key"), status: 401);
                await app.StopAsync();
                continue;
            }
            check(stream.IsSuccessStatusCode && stream.Content.Headers.ContentType?.MediaType == "text/event-stream" &&
                data == RecordingHandler.Sse && transport.Target == Origin + "/responses" &&
                transport.Body.Contains("password=[SECRET]") && !transport.Body.Contains(Secret),
                "ChatGPT masks tool output and relays SSE without restoring secrets");
            check(transport.Auth == "Bearer synthetic-chatgpt" && transport.AccountId == Account &&
                !transport.Headers.Contains("X-SecretMask-Key", StringComparison.OrdinalIgnoreCase) &&
                !transport.Headers.Contains(key) && !transport.Headers.Contains("do-not-forward"),
                "ChatGPT forwards only provider credentials and approved headers");
            check(transport.Headers.Contains("turn-state") &&
                stream.Headers.GetValues("X-Codex-Turn-State").Single() == "next-turn" &&
                !stream.Headers.Contains("Set-Cookie"), "turn metadata passes through without cookies");

            using var desktopReply = await Call(Responses, DesktopTurn);
            check(desktopReply.IsSuccessStatusCode && !transport.Body.Contains(Secret) &&
                transport.Body.Contains("\"description\":\"[SECRET]\"") && transport.Body.Contains("Test [SECRET]") &&
                transport.Body.Contains("\"attachments\"") && transport.Body.Contains("\"image_url\""),
                "Desktop tool descriptors are preserved and their text is still masked");
            await Deny("image alongside a valid tool declaration", body: DesktopTurn.Replace("\"type\":\"input_text\"",
                "\"type\":\"input_image\",\"image_url\":\"test-only-pear\""), status: 422);
            await Deny("attachment data disguised as a schema entry", body:
                """{"tools":[{"type":"function","parameters":{"properties":{"attachments":["test-only-pear"]}}}]}""", status: 422);
            await Deny("attachment in a tool schema default", body:
                """{"tools":[{"type":"function","parameters":{"default":{"properties":{"attachments":{"type":"string"}}}}}]}""", status: 422);
            await Deny("data pretending to be a tool definition in user input", body:
                """{"input":[{"role":"user","tools":[{"type":"function","parameters":{"properties":{"file_data":{"type":"string"}}}}]}]}""", status: 422);
            await Deny("remote MCP tool", body: """{"tools":[{"type":"mcp"}]}""", status: 422);

            using var models = await Call(Models, null);
            check(models.IsSuccessStatusCode && transport.Method == HttpMethod.Get &&
                transport.Target == Origin + "/models?client_version=0.180.0" && models.Headers.ETag?.Tag == "\"fixture\"",
                "ChatGPT models preserves client version and ETag");
            using var compact = await Call(Responses + "/compact", ToolOutput.Replace(",\"stream\":true", ""));
            check(compact.IsSuccessStatusCode && transport.Method == HttpMethod.Post &&
                transport.Target == Origin + "/responses/compact" && transport.Body.Contains("password=[SECRET]") &&
                !transport.Body.Contains(Secret), "ChatGPT masks replayed output during compaction");

            await Deny("missing gateway key", edit: r => r.Headers.Remove("X-SecretMask-Key"), status: 401);
            await Deny("wrong gateway key", edit: r =>
            {
                r.Headers.Remove("X-SecretMask-Key");
                r.Headers.Add("X-SecretMask-Key", "Bearer wrong-token");
            }, status: 401);
            foreach (var path in new[] { Responses, Responses + "/compact", Models })
                await Deny("gateway key reused as provider bearer on " + path, path, path == Models ? null : ToolOutput,
                    r => r.Headers.Authorization = new("bEaReR", key), 401);
            await Deny("gateway key embedded in a provider credential", edit: r =>
                r.Headers.Authorization = new("Bearer", "prefix-" + key.ToLowerInvariant()), status: 401);
            await Deny("gateway key in forwarded metadata", edit: r =>
                r.Headers.Add("X-Codex-Turn-State", "state-" + key), status: 422);
            foreach (var path in new[] { Responses, Responses + "/compact" })
            {
                string escaped = "\\u" + ((int)key[0]).ToString("x4") + key[1..];
                using var maskedKey = await Call(path, ToolOutput.Replace(Secret, escaped));
                check(maskedKey.IsSuccessStatusCode && transport.Body == ToolOutput.Replace(Secret, "[SECRET]"),
                    "a local key in decoded tool output stays masked on " + path);
                using var lower = await Call(path, ToolOutput.Replace(Secret, key.ToLowerInvariant()));
                check(lower.IsSuccessStatusCode && transport.Body == ToolOutput.Replace(Secret, "[SECRET]"),
                    "lowercase hex rendering of the gateway key stays masked on " + path);
                await Deny("gateway key in a protected field on " + path, path,
                    JsonSerializer.Serialize(new { model = key, input = "hello" }), status: 422);
            }
            await Deny("model lookup without gateway key", Models, null, r => r.Headers.Remove("X-SecretMask-Key"), 401);
            await Deny("secret in account header", edit: r =>
            {
                r.Headers.Remove("ChatGPT-Account-ID");
                r.Headers.Add("ChatGPT-Account-ID", Secret);
            });
            await Deny("zstd encoding", edit: r => r.Content!.Headers.ContentEncoding.Add("zstd"));
            await Deny("compressed bytes", edit: r =>
            {
                using var buffer = new MemoryStream();
                using (var gzip = new GZipStream(buffer, CompressionMode.Compress))
                    gzip.Write(Encoding.UTF8.GetBytes(ToolOutput));
                r.Content!.Dispose();
                r.Content = new ByteArrayContent(buffer.ToArray());
                r.Content.Headers.ContentType = new("application/json");
                r.Content.Headers.ContentEncoding.Add("gzip");
            });
            await Deny("unparseable JSON", body: "{broken");
            await Deny("image input", body: """{"input":[{"type":"input_image","image_url":"example"}]}""");
            await Deny("model query extension", Models + "&other=1", null);
            await Deny("invalid model version", "/v1/models?client_version=untrusted", null);
            foreach (var path in new[] { "/v1/files", Responses + "?other=1" })
                await Deny(path, path);

            int beforeExpiry = transport.Calls;
            transport.Expired = true;
            using var expired = await Call(Responses, ToolOutput);
            check(expired.StatusCode == HttpStatusCode.Unauthorized && transport.Calls == beforeExpiry + 1 &&
                transport.Target == Origin + "/responses", "session expiry returns to Codex without a provider fallback");
            transport.Expired = false;
            int priorRedirect = transport.Calls;
            transport.Redirect = true;
            using var denied = await Call(Responses, ToolOutput);
            check(denied.StatusCode == HttpStatusCode.BadGateway && denied.Headers.Location is null &&
                transport.Calls == priorRedirect + 1, "ChatGPT refuses upstream redirects");
            await app.StopAsync();
        }
    }

    sealed class ChatTransport : HttpMessageHandler
    {
        public int Calls;
        public int HeaderCount;
        public bool Redirect, Expired;
        public HttpMethod? Method;
        public string Body = "", Target = "", Headers = "";
        public string? Auth, AccountId;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken token)
        {
            Calls++;
            Method = request.Method;
            Target = request.RequestUri!.AbsoluteUri;
            Body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(token);
            HeaderCount = request.Headers.Count();
            Headers = request.Headers.ToString();
            Auth = request.Headers.Authorization?.ToString();
            AccountId = request.Headers.TryGetValues("ChatGPT-Account-ID", out var ids) ? ids.Single() : null;
            var reply = new HttpResponseMessage(Expired ? HttpStatusCode.Unauthorized :
                Redirect ? HttpStatusCode.TemporaryRedirect : HttpStatusCode.OK);
            reply.Headers.Add("X-Codex-Turn-State", "next-turn");
            reply.Headers.Add("Set-Cookie", "never=returned");
            if (Redirect) reply.Headers.Location = new Uri("https://elsewhere.invalid/");
            reply.Headers.ETag = new("\"fixture\"");
            reply.Content = Target.EndsWith("/responses", StringComparison.Ordinal)
                ? new StringContent(RecordingHandler.Sse, Encoding.UTF8, "text/event-stream")
                : new StringContent("{}", Encoding.UTF8, "application/json");
            return reply;
        }
    }
}
