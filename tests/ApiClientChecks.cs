using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using SecretMask;

// The same listener can serve Codex and API clients. Verify the actual
// outbound contract using a recording transport, including zero sends.
internal static class ApiClientChecks
{
    const string Responses = "/api/v1/responses";
    const string Grok = "/api/grok/v1/responses";
    const string Chat = "/api/v1/chat/completions";
    const string Messages = "/api/v1/messages";
    const string Count = Messages + "/count_tokens";
    const string Secret = "pear-test-8361";
    const string Prompt = """{"model":"local-model","messages":[{"role":"user","content":"pear-test-8361"}]}""";
    const string Clean = """{ "model": "local-model", "messages": [{"role":"user","content":"hello"}] }""";
    const string Key = "sk-openai-fixture";
    const string ClaudeKey = "sk-ant-fixture";
    const string GrokKey = "xai-fixture";

    public static async Task Run(string home, Action<bool, string> check)
    {
        var dir = Path.Combine(home, "api-gateway");
        var file = Path.Combine(home, "api-fixture.json");
        File.WriteAllText(file, JsonSerializer.Serialize(new { Password = Secret, Pin = 83041 }));
        GatewayState.Command(["init", "--state-dir", dir]);
        string token = File.ReadAllText(Path.Combine(dir, "gateway.key")).Trim();
        using var leaf = X509Certificate2.CreateFromPem(File.ReadAllText(Path.Combine(dir, "localhost.crt")));
        string[] gatewayArgs = ["--chatgpt", "--state-dir", dir, "--file", file];
        var settings = Settings.Parse([.. gatewayArgs, "--api-clients"]) with { Port = 0 };
        var mask = Settings.Parse([.. gatewayArgs, "--api-clients", "--mask-anthropic"]) with { Port = 0 };
        foreach (var args in new string[][] { ["--api-clients", "--file", file], [.. gatewayArgs, "--mask-anthropic"],
            [.. gatewayArgs, "--api-clients", "--mask-anthropic", "--block"] })
        {
            try { Settings.Parse(args); throw new Exception("Invalid gateway options accepted"); }
            catch (ArgumentException) { check(true, "incompatible API client options refused"); }
        }

        foreach (var options in new[] { settings with { ApiClients = false }, settings with { Preview = true },
            mask with { Preview = true }, settings with { Block = true }, settings, mask })
        {
            var transport = new RecordingHandler();
            using var upstream = new HttpClient(transport);
            await using var app = SecretMask.Program.Build(options, upstream);
            await app.StartAsync();
            using var client = new HttpClient(new HttpClientHandler
            {
                UseProxy = false,
                AllowAutoRedirect = false,
                ServerCertificateCustomValidationCallback = (_, cert, _, errors) =>
                    (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None &&
                    cert != null && cert.RawData.AsSpan().SequenceEqual(leaf.RawData)
            })
            { BaseAddress = new(app.Urls.Single()) };

            HttpRequestMessage Request(string path, string body)
            {
                var req = new HttpRequestMessage(HttpMethod.Post, path)
                {
                    Content = new StringContent(body, Encoding.UTF8, "application/json")
                };
                req.Headers.Add(GatewayState.Header, "Bearer " + token);
                req.Headers.Add("X-Private-Note", Secret);
                req.Headers.Add("X-Client-Session-Id", "not-for-provider");
                if (path.StartsWith(Messages, StringComparison.Ordinal))
                {
                    req.Headers.Add("x-api-key", ClaudeKey);
                    req.Headers.Add("anthropic-version", "2023-06-01");
                    req.Headers.Add("anthropic-beta", "fixture-beta");
                }
                else if (path.StartsWith(Grok, StringComparison.Ordinal))
                {
                    req.Headers.Authorization = new("Bearer", GrokKey);
                    req.Headers.Add("OpenAI-Project", "unrelated");
                }
                else
                    req.Headers.Authorization = new("Bearer", path.StartsWith("/api/", StringComparison.Ordinal) ? Key : "session-fixture");
                return req;
            }

            void CheckForwarded(string path, string expected, int before)
            {
                bool anthropic = path.StartsWith(Messages, StringComparison.Ordinal);
                var (target, credentials) = path switch
                {
                    "/v1/responses" => ("https://chatgpt.com/backend-api/codex/responses", "Bearer session-fixture"),
                    Grok => ("https://api.grok.com/v1/responses", "Bearer " + GrokKey),
                    Grok + "/compact" => ("https://api.grok.com/v1/responses/compact", "Bearer " + GrokKey),
                    _ when anthropic => ("https://api.anthropic.com" + path[4..], ClaudeKey),
                    _ => ("https://api.openai.com" + path[4..], "Bearer " + Key)
                };
                check(transport.Calls == before + 1 && transport.Target == target && transport.Method == HttpMethod.Post &&
                    transport.Auth == credentials &&
                    transport.SentHeaders != null && transport.SentHeaders.Count() == (anthropic ? 3 : 1) &&
                    (!anthropic || (transport.SentHeaders.GetValues("anthropic-version").Single() == "2023-06-01" &&
                        transport.SentHeaders.GetValues("anthropic-beta").Single() == "fixture-beta")) &&
                    !transport.Headers.Contains(token) && transport.Body == expected,
                    "one request with only provider headers and the expected body reaches " + target);
            }

            async Task<string> Send(string path, string body, int status = 200, string? expected = null,
                Action<HttpRequestMessage>? edit = null)
            {
                using var req = Request(path, body);
                edit?.Invoke(req);
                int before = transport.Calls;
                using var reply = await client.SendAsync(req);
                var result = await reply.Content.ReadAsStringAsync();
                check((int)reply.StatusCode == status && !result.Contains(Secret) && !result.Contains(token) &&
                    !result.Contains(Key) && !result.Contains(ClaudeKey) && !result.Contains(GrokKey) &&
                    (status != 422 || result.Contains("Nothing forwarded.")) &&
                    (expected == null ? transport.Calls == before : result == RecordingHandler.Sse),
                    $"{path} returns {status} with {(expected == null ? "no sends" : "one send")}");
                if (expected != null) CheckForwarded(path, expected, before);
                return result;
            }

            if (!options.ApiClients)
            {
                foreach (var path in new[] { Responses, Chat, Messages, Count, Grok, Grok + "/compact" })
                    await Send(path, Clean, 404);
                continue;
            }
            await Send(Chat, Prompt, 401, edit: r => r.Headers.Remove(GatewayState.Header));
            await Send(Grok, Prompt, 401, edit: r => r.Headers.Remove(GatewayState.Header));
            await Send(Messages, Prompt, 401, edit: r => r.Headers.Add(GatewayState.Header, "Bearer extra"));
            if (options.Preview)
            {
                var events = await Send(Grok, """{"input":"pear-test-8361","stream":true}""");
                var last = events.Split('\n', StringSplitOptions.RemoveEmptyEntries).Last();
                using var completed = JsonDocument.Parse(last["data: ".Length..]);
                var usage = completed.RootElement.GetProperty("response").GetProperty("usage");
                check(completed.RootElement.GetProperty("type").ValueEquals("response.completed") &&
                    usage.GetProperty("input_tokens").GetInt32() == 0 && usage.GetProperty("output_tokens").GetInt32() == 0 &&
                    usage.GetProperty("total_tokens").GetInt32() == 0 && events.Contains("Decision: mask. Matches: 1."),
                    "Grok can finish a preview turn with zero billed tokens");
                foreach (var path in new[] { Chat, Messages, Messages + "?beta=true", Count, Count + "?beta=true" })
                {
                    string decision = path == Chat || options.MaskAnthropic ? "mask" : "block";
                    var json = await Send(path, Prompt);
                    using var parsed = JsonDocument.Parse(json);
                    var root = parsed.RootElement;
                    bool count = path.StartsWith(Count, StringComparison.Ordinal);
                    check(root.GetProperty("preview").GetBoolean() && !root.GetProperty("forwarded").GetBoolean() &&
                        root.GetProperty("decision").ValueEquals(decision) && root.GetProperty("matches").GetInt32() == 1 &&
                        (count ? root.GetProperty("input_tokens").GetInt32() == 0 :
                            (path == Chat ? root.GetProperty("choices")[0].GetProperty("message").GetProperty("content")
                                : root.GetProperty("content")[0].GetProperty("text")).GetString()!.Contains("Decision: " + decision)),
                        "non-streaming offline client response on " + path);
                    if (count) continue;
                    var stream = await Send(path, Prompt.Replace("{\"model\"", "{\"stream\":true,\"model\""));
                    CheckStream(stream, path == Chat, decision, check);
                }
                await Send(Messages, Clean, 422, edit: r => r.Headers.Add("anthropic-beta", Secret));
                continue;
            }

            if (options.Block)
            {
                foreach (var path in new[] { Chat, Messages, Count, Responses, Grok }) await Send(path, Prompt, 403);
                continue;
            }

            const string history = """{"input":[{"type":"function_call_output","call_id":"call_a","output":"pear-test-8361"}]}""";
            foreach (var path in new[] { Responses, Responses + "/compact", Grok, Grok + "/compact", "/v1/responses" })
                await Send(path, history, expected: history.Replace(Secret, "[SECRET]"));
            await Send(Chat, Prompt, expected: Prompt.Replace(Secret, "[SECRET]"));
            foreach (var path in new[] { Messages, Messages + "?beta=true", Count, Count + "?beta=true" })
            {
                await Send(path, Clean, expected: Clean);
                if (options.MaskAnthropic) await Send(path, Prompt, expected: Prompt.Replace(Secret, "[SECRET]"));
                else await Send(path, Prompt, 403);
            }

            if (options.MaskAnthropic)
            {
                await CheckHistory(Send);
                continue;
            }

            foreach (var path in new[] { Chat, Messages, Grok, "/v1/responses" })
            {
                const string error = """{"type":"error","error":{"message":"fixture-limit"}}""";
                transport.NextResponse = () => new(HttpStatusCode.TooManyRequests)
                {
                    Content = new StringContent(error, Encoding.UTF8, "application/json"),
                    Headers =
                    {
                        { "Retry-After", "12" }, { "X-Should-Retry", "false" },
                        { "Anthropic-RateLimit-Unified-Status", "rejected" },
                        { "X-Codex-Turn-State", "codex-only" }, { "Set-Cookie", "unrelated=1" }
                    }
                };
                var body = path is "/v1/responses" or Grok ? """{"input":"hello"}""" : Clean;
                using var req = Request(path, body);
                int before = transport.Calls;
                using var reply = await client.SendAsync(req);
                CheckForwarded(path, body, before);
                check(reply.StatusCode == HttpStatusCode.TooManyRequests &&
                    await reply.Content.ReadAsStringAsync() == error && reply.Headers.RetryAfter?.Delta?.TotalSeconds == 12 &&
                    !reply.Headers.Contains("Set-Cookie") &&
                    reply.Headers.Contains("X-Codex-Turn-State") == (path == "/v1/responses") &&
                    (path == Messages
                        ? reply.Headers.GetValues("x-should-retry").Single() == "false" &&
                            reply.Headers.GetValues("anthropic-ratelimit-unified-status").Single() == "rejected"
                        : !reply.Headers.Contains("x-should-retry") && !reply.Headers.Contains("anthropic-ratelimit-unified-status")),
                    "preserve upstream error and route-specific retry headers on " + path);
            }
            foreach (bool disconnect in new[] { false, true })
            {
                const string streaming = """{"model":"local-model","messages":[{"role":"user","content":"hello"}],"stream":true}""";
                using var request = Request(Messages, streaming);
                int before = transport.Calls;
                await transport.CheckSse(client, request, "event: ping\ndata: {\"type\":\"ping\"}\n\n"u8.ToArray(),
                    disconnect ? null : "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"u8.ToArray(), check);
                CheckForwarded(Messages, streaming, before);
            }
            const string unknown = """{"input":"hello","functions":[{"name":"pear-test-8361"}]}""";
            await Send("/v1/responses", unknown, expected: unknown.Replace(Secret, "[SECRET]"));
            await Send(Chat, """{"functions":[{"name":"pear-test-8361"}],"messages":[]}""", 422);

            foreach (var path in new[] { "/v1/messages", "/v1/chat/completions", "/api/v1/models", "/api/v1/files",
                "/grok/v1/responses", "/api/grok/v1/messages", "/api/grok/v1/models", Grok + "?beta=true",
                "/api/api/v1/responses", Chat + "?beta=true", Messages + "?beta=false", Count + "?beta=true&extra=1" })
                await Send(path, Clean, 404);
            await Send(Responses, history, 401, edit: r => r.Headers.Authorization = new("Bearer", "session-fixture"));
            await Send(Responses, history, 401, edit: r => r.Headers.Authorization = new("Bearer", ClaudeKey));
            foreach (var wrongKey in new[] { Key, ClaudeKey, "session-fixture", "xai-" + token })
                await Send(Grok, history, 401, edit: r => r.Headers.Authorization = new("Bearer", wrongKey));
            await Send(Grok, history, 401, edit: r => r.Headers.Add("x-api-key", ClaudeKey));
            await Send(Grok, history, 401, edit: r => r.Headers.Add("ChatGPT-Account-ID", "account"));
            await Send(Grok, history, 401, edit: r => r.Headers.Authorization = null);
            await Send(Grok, """{"input":[{"type":"input_image"}]}""", 422);
            foreach (var path in new[] { Responses, "/v1/responses", Chat })
                await Send(path, history, 401, edit: r => r.Headers.Authorization = new("Bearer", GrokKey));
            await Send(Responses, history, 401, edit: r => r.Headers.Add("ChatGPT-Account-ID", "account"));
            await Send(Responses, history, 401, edit: r => r.Headers.Authorization = new("Bearer", "sk-" + token));
            await Send("/v1/responses", history, 401, edit: r => r.Headers.Authorization = new("Bearer", Key));
            await Send(Chat, Prompt, 401, edit: r => r.Headers.Add("x-api-key", ClaudeKey));
            await Send(Messages, Clean, 401, edit: r => r.Headers.Authorization = new("Bearer", Key));
            await Send(Messages, Clean, 401, edit: r => r.Headers.Remove("x-api-key"));
            await Send(Messages, Clean, 401, edit: r =>
            {
                r.Headers.Remove("x-api-key");
                r.Headers.Add("x-api-key", Key);
            });
            await Send(Count, Clean, 401, edit: r =>
            {
                r.Headers.Remove("x-api-key");
                r.Headers.Add("x-api-key", "sk-ant-" + token.ToLowerInvariant());
            });
            await Send(Messages, Clean, 422, edit: r => r.Headers.Add("anthropic-beta", token));
            await Send(Chat, Prompt, 422, edit: r => r.Headers.Add("OpenAI-Project", token));
            await Send(Chat, Prompt.Replace(Secret, token), expected: Prompt.Replace(Secret, "[SECRET]"));
            await Send(Messages, Prompt.Replace(Secret, token), 403);
            await Send(Chat, Prompt, 403, edit: r => r.Headers.Add("Origin", "https://example.invalid"));
            await Send(Messages, Clean, 415, edit: r => r.Content!.Headers.ContentEncoding.Add("gzip"));
            await Send(Responses, """{"input":[{"type":"input_image"}]}""", 422);
            await Send(Chat, """{"messages":[],"messages":[]}""", 422);
            await Send(Messages, """{"messages":[{"content":[{"type":"document"}]}]}""", 422);
            await Send(Chat, """{"messages":[{"role":"user","content":"unrelated"}]}""", 401,
                edit: r => r.Headers.Authorization = null);
            File.WriteAllText(file, "{");
            await Send(Messages, Clean, 503);
            File.WriteAllText(file, """{"Password":"rotated-7493","Pin":83041}""");
            await Send(Chat, Prompt.Replace(Secret, "rotated-7493 " + Secret),
                expected: Prompt.Replace(Secret, "[SECRET] [SECRET]"));
            File.WriteAllText(file, JsonSerializer.Serialize(new { Password = Secret, Pin = 83041 }));
        }
    }

    delegate Task<string> SendRequest(string path, string body, int status = 200, string? expected = null,
        Action<HttpRequestMessage>? edit = null);

    static async Task CheckHistory(SendRequest send)
    {
        // A tool can return a serialized JSON object whose text uses a Unicode
        // escape. A raw substring check of the outer JSON would miss this.
        const string escaped = """pear-\\u0074est-8361""";
        const string chat = """
            {"model":"fixture","messages":[{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"read","arguments":"{\"path\":\"pear-\\u0074est-8361\"}"}}]},{"role":"tool","tool_call_id":"call_1","content":"{\"log\":\"pear-\\u0074est-8361\"}"}]}
            """;
        const string claude = """
            {"model":"fixture","system":[{"type":"text","text":"pear-test-8361"}],"messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"clean","signature":"unchanged"},{"type":"tool_use","id":"toolu_1","name":"read","input":{"path":"pear-test-8361"}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"toolu_1","content":[{"type":"text","text":"{\"log\":\"pear-\\u0074est-8361\"}"}]}]}]}
            """;
        const string responses = """
            {"input":[{"type":"function_call","name":"read","call_id":"call_1","arguments":"{\"path\":\"pear-\\u0074est-8361\"}"},{"type":"function_call_output","call_id":"call_1","output":"{\"log\":\"pear-\\u0074est-8361\"}"}]}
            """;
        const string chatParts = """
            {"messages":[{"role":"tool","tool_call_id":"call_1","content":[{"type":"text","text":"{\"log\":\"pear-\\u0074est-8361\"}"}]}]}
            """;
        const string responseParts = """
            {"input":[{"type":"function_call_output","call_id":"call_1","output":[{"type":"input_text","text":"{\"log\":\"pear-\\u0074est-8361\"}"}]}]}
            """;
        foreach (var (path, body) in new[] { (Chat, chat), (Messages, claude), (Responses, responses),
            (Chat, chatParts), (Responses, responseParts) })
            await send(path, body, expected: body.Replace(escaped, "[SECRET]").Replace(Secret, "[SECRET]"));
        await send(Chat, chat.Replace("call_1", Secret), 422);
        await send(Chat, chat.Replace("read", Secret), 422);
        await send(Messages, claude.Replace("toolu_1", Secret), 422);
        await send(Messages, claude.Replace("unchanged", Secret), 422);
        await send(Messages, claude.Replace("clean", Secret), 422);
        await send(Messages, """{"messages":[{"role":"assistant","content":[{"type":"redacted_thinking","data":"pear-test-8361"}]}]}""", 422);
        await send(Responses, responses.Replace("call_1", Secret), 422);
        await send(Responses, """{"input":[{"type":"function_call","encrypted_function_args":"pear-test-8361"}]}""", 422);
        await send(Responses, """{"input":[{"type":"function_call","name":"wait","arguments":"{\"cell_id\":\"x\",\"yield_time_ms\":83041}"}]}""", 422);
        await send(Responses, """{"model":"gpt-5.4","input":"hello","max_output_tokens":83041}""", 422);
    }

    static void CheckStream(string data, bool chat, string decision, Action<bool, string> check)
    {
        var frames = data.Split("\n\n", StringSplitOptions.RemoveEmptyEntries);
        string expected = $"SecretMask local preview. Decision: {decision}. Matches: 1. No request sent to a provider.";
        if (chat)
        {
            using var start = JsonDocument.Parse(frames[0]["data: ".Length..]);
            using var end = JsonDocument.Parse(frames[1]["data: ".Length..]);
            var choice = start.RootElement.GetProperty("choices")[0];
            check(frames.Length == 3 && frames[2] == "data: [DONE]" &&
                start.RootElement.GetProperty("object").ValueEquals("chat.completion.chunk") &&
                start.RootElement.GetProperty("id").ValueEquals(end.RootElement.GetProperty("id").GetString()) &&
                choice.GetProperty("delta").GetProperty("content").ValueEquals(expected) &&
                end.RootElement.GetProperty("choices")[0].GetProperty("finish_reason").ValueEquals("stop"),
                "Chat Completions preview streams one safe decision and terminates");
            return;
        }
        string[] names = ["message_start", "content_block_start", "content_block_delta", "content_block_stop",
            "message_delta", "message_stop"];
        check(frames.Length == names.Length && frames.Select((frame, i) =>
        {
            var lines = frame.Split('\n');
            using var evt = JsonDocument.Parse(lines[1]["data: ".Length..]);
            var root = evt.RootElement;
            return lines.Length == 2 && lines[0] == "event: " + names[i] && lines[1].StartsWith("data: ") &&
                root.GetProperty("type").ValueEquals(names[i]) &&
                (i != 2 || root.GetProperty("delta").GetProperty("text").ValueEquals(expected)) &&
                (i != 4 || root.GetProperty("delta").GetProperty("stop_reason").ValueEquals("end_turn"));
        }).All(x => x), "Anthropic preview streams a complete message with a safe decision");
    }
}
