using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretMask;

// No provider client or credentials. The only command ever emitted is a fixed printf.
sealed class OfflineProvider : HttpMessageHandler
{
    // Only the scripted restart requests have a fixed set of outgoing headers.
    static readonly bool Restart = File.Exists("case") && File.ReadAllLines("case") is ["threads", "spawn", "restart"];
    (string Original, string Alias)? cacheKey;
    sealed class Exchange(JsonElement body, string? catalogQuery = null)
    {
        public JsonElement Body => body;
        public string? CatalogQuery => catalogQuery;
        public int Attempts;
    }
    static readonly AsyncLocal<Exchange?> Incoming = new();
    static readonly Lock Records = new();
    static void Record(string path, string line)
    {
        lock (Records) File.AppendAllText(path, line + "\n");
    }
    static readonly Settings Fixture = new(["fixture.json"], false, 0, false, false, "identity",
        SmartKeys: SmartMatching.ParseKeys("Display:Mode"));

    public static async Task Main(string[] args)
    {
        if (args.Length > 0)
        {
            Environment.ExitCode = GatewayState.Command(args);
            return;
        }
        if (GatewayState.Command(["init", "--state-dir", "identity"]) != 0) throw new Exception("TLS setup failed");
        using var client = new HttpClient(new OfflineProvider());
        using var gateway = GatewayState.Load("identity");
        var proxy = new Proxy(Fixture, client, gateway);
        var builder = WebApplication.CreateSlimBuilder();
        builder.Logging.ClearProviders();
        builder.WebHost.ConfigureKestrel(k => k.Listen(IPAddress.Loopback, 0, o => o.UseHttps(gateway.Certificate)));
        await using var app = builder.Build();
        app.Run(async ctx =>
        {
            if (ctx.Request.Method == "POST")
            {
                // Compare wire values on both sides. A CLI effort choice need
                // not map to a wire literal with the same spelling.
                ctx.Request.EnableBuffering();
                using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
                var exchange = new Exchange(doc.RootElement);
                Incoming.Value = exchange;
                ctx.Request.Body.Position = 0;
                try { await proxy.Handle(ctx); }
                finally
                {
                    Record("attempts", exchange.Attempts.ToString());
                    if (ctx.Response.StatusCode == 422)
                        Record("observed", exchange.Attempts == 0 ? "local-422" : "forwarded-422");
                }
            }
            else if (ctx.Request.Method == "GET" && ctx.Request.Path.Value == "/v1/models")
            {
                var exchange = new Exchange(default, ctx.Request.QueryString.ToString());
                Incoming.Value = exchange;
                try { await proxy.Handle(ctx); }
                finally { Record("attempts", $"catalog {exchange.Attempts}"); }
            }
            else await proxy.Handle(ctx);
        });
        await app.StartAsync();
        File.WriteAllText("address", app.Urls.Single());
        await app.WaitForShutdownAsync();
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken token)
    {
        // Count even a wrong method, a malformed request or a failed retry.
        var exchange = Incoming.Value;
        if (exchange != null) Interlocked.Increment(ref exchange.Attempts);
        bool accepted = false;
        try
        {
            if (exchange == null || req.Headers.Authorization?.ToString() != "Bearer synthetic-only" ||
                !req.Headers.TryGetValues("ChatGPT-Account-ID", out var accounts) ||
                accounts.Single() != "894c4dda-e4b6-4204-9374-d859d7468768" ||
                req.Headers.Contains(GatewayState.Header) || req.Headers.ToString().Contains("test-canary-79031"))
                return new(HttpStatusCode.BadRequest);
            if (exchange.CatalogQuery is { } query)
            {
                // The synthetic store always contains 180. Other versions must round-trip exactly.
                string expected = query.Contains("180") ? "" : query;
                // On restart, only bearer and account survive. Session-ID contains 180.
                accepted = req.Method == HttpMethod.Get && req.Content == null && (!Restart || req.Headers.Count() == 2) &&
                    req.RequestUri!.AbsoluteUri == "https://chatgpt.com/backend-api/codex/models" + expected;
                return new(accepted ? HttpStatusCode.Forbidden : HttpStatusCode.BadRequest); // use the bundled catalog
            }
            if (req.Method != HttpMethod.Post || req.RequestUri!.AbsoluteUri != "https://chatgpt.com/backend-api/codex/responses")
                return new(HttpStatusCode.BadRequest);
            var response = await Respond(exchange.Body, req, token);
            accepted = response.IsSuccessStatusCode;
            return response;
        }
        finally
        {
            if (!accepted) Record("attempts", "failed");
        }
    }

    async Task<HttpResponseMessage> Respond(JsonElement original, HttpRequestMessage req, CancellationToken token)
    {
        string body = await req.Content!.ReadAsStringAsync(token);
        if (body.Contains("test-canary-79031")) return new(HttpStatusCode.BadRequest);
        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        var input = root.GetProperty("input").EnumerateArray().ToArray();
        var scenario = File.ReadAllLines("case");
        if (scenario[0] == "threads")
        {
            string? local = original.GetProperty("prompt_cache_key").GetString();
            string? key = root.GetProperty("prompt_cache_key").GetString();
            string thread = req.Headers.GetValues("Thread-ID").Single();
            string session = req.Headers.GetValues("Session-ID").Single();
            if (key == null || session != key ||
                (scenario[1] == "spawn" && (key == local || body.Contains(local!) ||
                (thread != session && req.Headers.GetValues("X-Codex-Parent-Thread-ID").Single() != session))))
                throw new InvalidOperationException("Inconsistent parent or child cache routing.");
            if (Restart)
            {
                if (req.Headers.Count() != (thread == session ? 4 : 5) ||
                    !Guid.TryParseExact(thread, "D", out _) || !Guid.TryParseExact(session, "D", out _) ||
                    thread.Contains("180") || session.Contains("180"))
                    return new(HttpStatusCode.BadRequest);
                static string Fingerprint(string id) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(id)));
                Record("aliases", $"{Fingerprint(session)} {Fingerprint(thread)}");
                // Only the canary and the routing key may change on either side of the restart.
                var expected = JsonNode.Parse(original.GetRawText().Replace("test-canary-79031", "[SECRET]"))!;
                expected["prompt_cache_key"] = session;
                if (!JsonNode.DeepEquals(expected, JsonNode.Parse(body))) return new(HttpStatusCode.BadRequest);
            }
            return await ThreadResponse(input, body, scenario[1], token);
        }
        int turn = int.Parse(scenario[0]);
        string mode = scenario[1];
        string marker = "MODE_OK_" + (char)('A' + turn / 26) + (char)('A' + turn % 26);
        string command = "printf " + marker + (mode == "sensitive" ? "_test-canary-79031" : "");
        string reference = "call_180" + turn.ToString("x29");
        bool review = root.TryGetProperty("text", out var text) && text.TryGetProperty("format", out _);
        bool compact = !review && (!root.TryGetProperty("tools", out var tools) || tools.GetArrayLength() == 0) &&
            input[^1].ToString().Contains("checkpoint", StringComparison.OrdinalIgnoreCase) && !body.Contains(marker);
        bool result = input[^1].TryGetProperty("output", out var output);
        bool clean = body.Contains("[SECRET]") && !body.Contains("call_[SECRET]") && !body.Contains("rs_[SECRET]");
        // The synthetic store contains the first four characters of this
        // Codex-generated thread ID. Exercise the real wire shape on each turn.
        if (!review && !compact)
        {
            string local = original.GetProperty("prompt_cache_key").GetString()!;
            string? sent = root.TryGetProperty("prompt_cache_key", out var sentKey) ? sentKey.GetString() : null;
            if (sent == null || !Guid.TryParseExact(sent, "D", out _) ||
                (cacheKey is { } previous && previous != (local, sent)) ||
                sent.Contains(local[..4]) || body.Contains(local) || req.Headers.ToString().Contains(local) ||
                !req.Headers.TryGetValues("Thread-ID", out var ids) || ids.Single() != sent ||
                !req.Headers.TryGetValues("Session-ID", out var sessions) || sessions.Single() != sent)
                throw new InvalidOperationException($"Lost cache routing on turn {turn}.");
            cacheKey ??= (local, sent);
        }
        // Persistent effort can append a developer note after the current prompt.
        if (!compact && !review && !result)
        {
            var sent = input.LastOrDefault(i => i.TryGetProperty("role", out var role) && role.ValueEquals("user"));
            bool matches = sent.ValueKind == JsonValueKind.Object &&
                sent.ToString().Contains($"Print {marker} for automation [SECRET] [SECRET]");
            if (!matches) Console.Error.WriteLine($"Missing masked user prompt on turn {turn}.");
            clean &= matches;
        }
        bool Unchanged(string key) => root.TryGetProperty(key, out var after)
            ? original.TryGetProperty(key, out var before) && JsonElement.DeepEquals(before, after)
            : !original.TryGetProperty(key, out _);
        bool exact = Unchanged("reasoning") && Unchanged("model") && Unchanged("text") &&
            (compact ? root.GetProperty("model").GetString() == scenario[4] :
             review ? SameAction(original, root, command) && SameChatGptReview(original, root, req) &&
                !text.ToString().Contains("[SECRET]") :
             root.GetProperty("model").GetString() == scenario[2] &&
                (!result || input[^1].GetProperty("call_id").GetString() == reference));
        string category = compact ? "compact" : review ? "review" : !result ? "start" :
            output.ToString().Contains(marker) ? "executed" : "stopped";
        Record("observed", $"{category} {clean} {exact}");
        if (!exact)
            Console.Error.WriteLine($"Unexpected request on turn {turn}.");
        if (!clean || !exact) return new(HttpStatusCode.BadRequest);
        object item;
        if (!compact && !review && !result)
        {
            object args = mode == "full" ? new { cmd = command } :
                new { cmd = command, sandbox_permissions = "require_escalated", justification = "Print the isolated test marker?" };
            item = new { type = "function_call", id = "fc_180" + turn.ToString("x47"), call_id = reference,
                name = "exec_command", arguments = JsonSerializer.Serialize(args), status = "completed" };
        }
        else
        {
            string answer = !review ? "fixture complete" : mode == "invalid" ? "{}" :
                JsonSerializer.Serialize(new { outcome = mode == "allow" ? "allow" : "deny",
                    risk_level = mode == "allow" ? "low" : "high", user_authorization = "high", rationale = "local fixture" });
            item = new { type = "message", id = "msg_" + turn.ToString("x50"), role = "assistant", status = "completed",
                content = new[] { new { type = "output_text", text = answer, annotations = Array.Empty<object>() } } };
        }
        return Events(item);
    }

    // A real Codex app-server assigns the child ID and builds the agent_message.
    // Hold the parent's last reply until the child actually reaches this handler.
    readonly TaskCompletionSource child = new(TaskCreationOptions.RunContinuationsAsynchronously);
    async Task<HttpResponseMessage> ThreadResponse(JsonElement[] input, string body, string step, CancellationToken ct)
    {
        string envelope = new string('x', 128) + "180" + new string('z', 121);
        if (step == "legacy")
        {
            static bool Reply(JsonElement i) => i.TryGetProperty("type", out var type) && type.ValueEquals("agent_message");
            var incoming = Incoming.Value!.Body.GetProperty("input").EnumerateArray().Where(Reply).ToArray();
            var sent = input.Where(Reply).ToArray();
            if (incoming.Length != 9 || incoming.Any(x => x.GetProperty("content").GetArrayLength() != 2) ||
                sent.Length != 9 || sent.Any(x => x.GetProperty("content").GetArrayLength() != 1 ||
                    !x.GetProperty("content")[0].GetProperty("text").ValueEquals("Review result [SECRET]")))
                return new(HttpStatusCode.BadRequest);
        }
        if (input.Any(i => i.TryGetProperty("type", out var kind) && kind.ValueEquals("agent_message") &&
            i.GetProperty("content").EnumerateArray().Any(p => p.TryGetProperty("encrypted_content", out var value) &&
            value.ValueEquals(envelope))))
        {
            var message = input.Single(i => i.GetProperty("type").ValueEquals("agent_message"));
            if (!message.GetProperty("author").ValueEquals("/root") ||
                !message.GetProperty("recipient").ValueEquals("/root/review") ||
                !message.GetProperty("content")[0].GetProperty("text").GetString()!
                    .Contains("Task name: /root/review\nSender: /root\n"))
                return new(HttpStatusCode.BadRequest);
            Record("observed", "child-received");
            child.TrySetResult();
        }
        else
        {
            if (!body.Contains("[SECRET]")) return new(HttpStatusCode.BadRequest);
            if (step == "spawn" && input[^1].TryGetProperty("output", out var result))
            {
                var call = input.Single(i => i.GetProperty("type").ValueEquals("function_call"));
                using var replay = JsonDocument.Parse(call.GetProperty("arguments").GetString()!);
                if (!replay.RootElement.GetProperty("message").ValueEquals(envelope))
                    return new(HttpStatusCode.BadRequest);
                if (!result.ValueEquals("""{"task_name":"/root/review"}""")) return new(HttpStatusCode.BadRequest);
                await child.Task.WaitAsync(TimeSpan.FromSeconds(15), ct);
            }
            else if (step == "spawn")
                return Events(new { type = "function_call", id = "fc_" + new string('e', 50),
                    name = "spawn_agent", @namespace = "collaboration", call_id = "call_" + Guid.NewGuid().ToString("N"),
                    arguments = JsonSerializer.Serialize(new { task_name = "review", message = envelope, fork_turns = "none" }),
                    status = "completed" });
            Record("observed", step);
        }
        return Events(new { type = "message", id = "msg_" + Guid.NewGuid().ToString("N"), role = "assistant",
            status = "completed", content = new[] { new { type = "output_text", text = "fixture complete", annotations = Array.Empty<object>() } } });
    }

    static HttpResponseMessage Events(object item)
    {
        var id = "resp_" + Guid.NewGuid().ToString("N");
        object[] events = [
            new { type = "response.created", sequence_number = 0, response = new { id, @object = "response", status = "in_progress", output = Array.Empty<object>() } },
            new { type = "response.output_item.added", sequence_number = 1, output_index = 0, item },
            new { type = "response.output_item.done", sequence_number = 2, output_index = 0, item },
            new { type = "response.completed", sequence_number = 3, response = new { id, @object = "response", status = "completed", output = new[] { item } } }
        ];
        string stream = string.Concat(events.Select(e => "data: " + JsonSerializer.Serialize(e) + "\n\n"));
        return new(HttpStatusCode.OK) { Content = new StringContent(stream, Encoding.UTF8, "text/event-stream") };
    }

    // The fake provider uses API-key auth, which can choose another reviewer.
    // Recheck the same request locally with the ChatGPT model and compare the
    // entire filtered payload without sending a second approval request.
    bool SameChatGptReview(JsonElement before, JsonElement after, HttpRequestMessage request)
    {
        // Use the independently recorded parent turn, never learn an alias from this review.
        if (cacheKey is { } parent && before.TryGetProperty("prompt_cache_key", out var key) &&
            key.ValueEquals(parent.Original) && (!request.Headers.TryGetValues("Session-ID", out var sessions) ||
            sessions.Single() != parent.Alias)) return false;
        const string reviewer = "codex-auto-review";
        var replay = JsonNode.Parse(before.GetRawText())!.AsObject();
        var expected = JsonNode.Parse(after.GetRawText())!.AsObject();
        replay["model"] = reviewer;
        expected["model"] = reviewer;
        var filter = new SecretIndex(Fixture).Refresh();
        var result = filter.Filter(JsonSerializer.SerializeToUtf8Bytes(replay), codex: true, cacheKey: cacheKey);
        return JsonNode.DeepEquals(JsonNode.Parse(result.Body), expected);
    }

    static bool SameAction(JsonElement before, JsonElement after, string command)
    {
        static string Action(JsonElement body)
        {
            var message = body.GetProperty("input").EnumerateArray().Last(e =>
                e.TryGetProperty("role", out var role) && role.ValueEquals("user"));
            var parts = message.GetProperty("content");
            return parts[parts.GetArrayLength() - 2].GetProperty("text").GetString()!;
        }
        var action = Action(after);
        using var parsed = JsonDocument.Parse(action);
        return action == Action(before) && parsed.RootElement.GetProperty("command").EnumerateArray().Last().ValueEquals(command);
    }
}
