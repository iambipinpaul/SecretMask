using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using SecretMask;

// No provider client or credentials. The only command ever emitted is a fixed printf.
sealed class OfflineProvider : HttpMessageHandler
{
    string? cacheAlias;
    static readonly AsyncLocal<JsonElement> Incoming = new();
    static readonly Settings Fixture = new(["fixture.json"], false, 0, false, false, false, "identity",
        SmartKeys: SmartMatching.ParseKeys("Display:Mode"));

    public static async Task Main()
    {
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
                Incoming.Value = doc.RootElement;
                ctx.Request.Body.Position = 0;
                await proxy.Handle(ctx);
                if (ctx.Response.StatusCode == 422)
                    File.AppendAllText("observed", "local-422\n");
            }
            else await proxy.Handle(ctx);
        });
        await app.StartAsync();
        File.WriteAllText("address", app.Urls.Single());
        await app.WaitForShutdownAsync();
    }

    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken token)
    {
        if (req.Method == HttpMethod.Get) return new(HttpStatusCode.Forbidden); // use the bundled catalog
        string body = await req.Content!.ReadAsStringAsync(token);
        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        var input = root.GetProperty("input").EnumerateArray().ToArray();
        var scenario = File.ReadAllLines("case");
        if (scenario[0] == "threads")
        {
            string? local = Incoming.Value.GetProperty("prompt_cache_key").GetString();
            string? key = root.GetProperty("prompt_cache_key").GetString();
            string thread = req.Headers.GetValues("Thread-ID").Single();
            string session = req.Headers.GetValues("Session-ID").Single();
            if (key == null || session != key ||
                (scenario[1] == "spawn" && (key == local || body.Contains(local!) ||
                (thread != session && req.Headers.GetValues("X-Codex-Parent-Thread-ID").Single() != session))))
                throw new InvalidOperationException("Inconsistent parent or child cache routing.");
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
        bool clean = req.RequestUri!.AbsoluteUri == "https://chatgpt.com/backend-api/codex/responses" &&
            req.Headers.Authorization?.Parameter == "synthetic-only" && !req.Headers.Contains(GatewayState.Header) &&
            req.Headers.GetValues("ChatGPT-Account-ID").Single() == "894c4dda-e4b6-4204-9374-d859d7468768" &&
            !body.Contains("test-canary-79031") && !req.Headers.ToString().Contains("test-canary-79031") &&
            body.Contains("[SECRET]") && !body.Contains("call_[SECRET]") && !body.Contains("rs_[SECRET]");
        // The synthetic store contains the first four characters of this
        // Codex-generated thread ID. Exercise the real wire shape on each turn.
        if (!review && !compact)
        {
            string local = Incoming.Value.GetProperty("prompt_cache_key").GetString()!;
            string? sent = root.TryGetProperty("prompt_cache_key", out var sentKey) ? sentKey.GetString() : null;
            cacheAlias ??= sent;
            if (sent == null || sent != cacheAlias || !Guid.TryParseExact(sent, "D", out _) ||
                sent.Contains(local[..4]) || body.Contains(local) || req.Headers.ToString().Contains(local) ||
                !req.Headers.TryGetValues("Thread-ID", out var ids) || ids.Single() != sent ||
                !req.Headers.TryGetValues("Session-ID", out var sessions) || sessions.Single() != sent)
                throw new InvalidOperationException($"Lost cache routing on turn {turn}.");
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
        var original = Incoming.Value;
        bool Unchanged(string key) => root.TryGetProperty(key, out var after)
            ? original.TryGetProperty(key, out var before) && JsonElement.DeepEquals(before, after)
            : !original.TryGetProperty(key, out _);
        bool exact = Unchanged("reasoning") && Unchanged("model") && Unchanged("text") &&
            (compact ? root.GetProperty("model").GetString() == scenario[4] :
             review ? SameAction(original, root, command) && SameChatGptReview(original, root) &&
                !text.ToString().Contains("[SECRET]") :
             root.GetProperty("model").GetString() == scenario[2] &&
                (!result || input[^1].GetProperty("call_id").GetString() == reference));
        string category = compact ? "compact" : review ? "review" : !result ? "start" :
            output.ToString().Contains(marker) ? "executed" : "stopped";
        File.AppendAllText("observed", $"{category} {clean} {exact}\n");
        if (!exact)
            Console.Error.WriteLine($"Unexpected turn {turn} for {scenario[2]} {scenario[3]}, got {root.GetProperty("model")} {root.GetProperty("reasoning")}, marker={body.Contains(marker)}.");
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
        if (body.Contains("test-canary-79031")) return new(HttpStatusCode.BadRequest);
        if (step == "legacy")
        {
            static bool Reply(JsonElement i) => i.TryGetProperty("type", out var type) && type.ValueEquals("agent_message");
            var incoming = Incoming.Value.GetProperty("input").EnumerateArray().Where(Reply).ToArray();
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
            File.AppendAllText("observed", "child-received\n");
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
            File.AppendAllText("observed", step + "\n");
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
    static bool SameChatGptReview(JsonElement before, JsonElement after)
    {
        const string reviewer = "codex-auto-review";
        var replay = JsonNode.Parse(before.GetRawText())!.AsObject();
        var expected = JsonNode.Parse(after.GetRawText())!.AsObject();
        replay["model"] = reviewer;
        expected["model"] = reviewer;
        var filter = new SecretIndex(Fixture).Refresh();
        var result = filter.Filter(JsonSerializer.SerializeToUtf8Bytes(replay), codex: true);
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
