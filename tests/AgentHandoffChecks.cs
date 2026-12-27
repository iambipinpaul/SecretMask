using System.Net;
using System.Net.Security;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using SecretMask;

internal static class AgentHandoffChecks
{
    const string Parent = "0197abce-0000-7000-8000-aaaaaaaaaaaa";
    const string Child = "0197abce-0000-7000-8000-bbbbbbbbbbbb";
    const string Other = "0197abce-0000-7000-8000-cccccccccccc";
    const string Account = "894c4dda-e4b6-4204-9374-d859d7468768";
    const string Password = "sample-credential";
    static readonly string Payload = new string('a', 128) + "1438" + new string('z', 120);

    static string Event(string value, string name = "spawn_agent", string task = "review",
        string ns = "collaboration", string type = "response.output_item.done")
    {
        object args = name == "spawn_agent" ? new { task_name = task, message = value, fork_turns = "none" }
            : new { target = task, message = value };
        var item = new { type = "function_call", id = "fc_" + new string('a', 50),
            call_id = "call_" + new string('b', 32), status = "completed", name, @namespace = ns,
            arguments = JsonSerializer.Serialize(args) };
        return "event: " + type + "\r\ndata: " + JsonSerializer.Serialize(new { type, item }) + "\r\n\r\n";
    }

    static string Replay(string frame)
    {
        int offset = frame.IndexOf("data: ", StringComparison.Ordinal) + 6;
        using var doc = JsonDocument.Parse(frame[offset..]);
        return JsonSerializer.Serialize(new { input = new[] { doc.RootElement.GetProperty("item") } });
    }

    static string Body(string value, string target = "/root/review", string source = "/root") =>
        JsonSerializer.Serialize(new { stream = true, input = new[] { new
        {
            type = "agent_message", id = "amsg_" + Child, author = source, recipient = target,
            content = new object[] {
                new { type = "input_text", text = "PIN 1438 and " + Password },
                new { type = "encrypted_content", encrypted_content = value }
            }
        } } });

    public static async Task Run(string home, Action<bool, string> check)
    {
        CheckReceiptLifetime(check);
        var file = Path.Combine(home, "handoff-fixture.json");
        File.WriteAllText(file, JsonSerializer.Serialize(new { Pin = 1438, Password }));
        var dir = Path.Combine(home, "chatgpt-state");
        using var identity = GatewayState.Load(dir);
        var settings = new Settings([file], false, 0, false, false, false, dir);
        await CheckInterruptedHandoff(settings, identity, check);
        var transport = new Provider();
        using var client = new HttpClient(transport);
        var proxy = new Proxy(settings, client, identity);
        async Task<int> Send(string body, string thread = Child, string? parent = Parent, string session = Parent,
            string account = Account, string route = "/v1/responses")
        {
            var ctx = new DefaultHttpContext();
            var req = ctx.Request;
            req.Scheme = "https";
            req.Host = new HostString("127.0.0.1");
            req.Method = "POST";
            req.Path = route;
            req.ContentType = "application/json";
            req.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
            req.Headers[GatewayState.Header] = "Bearer " + File.ReadAllText(Path.Combine(dir, "gateway.key")).Trim();
            req.Headers.Authorization = "Bearer fictional";
            req.Headers["ChatGPT-Account-ID"] = account;
            req.Headers["Session-ID"] = session;
            req.Headers["Thread-ID"] = thread;
            if (parent != null) req.Headers["X-Codex-Parent-Thread-ID"] = parent;
            using var response = new MemoryStream();
            ctx.Response.Body = response;
            int before = transport.Calls;
            var expected = transport.Response;
            await proxy.Handle(ctx);
            if (ctx.Response.StatusCode == transport.Status)
            {
                if (transport.Calls != before + 1 || transport.AccountId != account ||
                    transport.Target != "https://chatgpt.com/backend-api/codex" + route[3..])
                    throw new Exception("Unexpected handoff route or account.");
                if (!response.ToArray().AsSpan()
                    .SequenceEqual(Encoding.UTF8.GetBytes(expected))) throw new Exception("SSE relay changed fixture bytes");
            }
            else
            {
                if (transport.Calls != before) throw new Exception("Rejected handoff reached test provider");
                var error = Encoding.UTF8.GetString(response.ToArray());
                if (error.Contains(Password) || error.Contains("1438") || error.Contains(Payload))
                    throw new Exception("Handoff rejection echoed sensitive input.");
            }
            return ctx.Response.StatusCode;
        }
        async Task Offer(string events, string thread = Parent, string? parent = null)
        {
            transport.Response = events;
            if (await Send("""{"input":[],"stream":true}""", thread, parent) != transport.Status)
                throw new Exception("Mock provider response failed");
            transport.Response = "";
        }

        const string userTurn = """{"type":"message","role":"user","content":[{"type":"input_text","text":"continue"}]}""";
        static string Received(string value)
        {
            using var doc = JsonDocument.Parse(Body(value, "/root", "/root/review"));
            return doc.RootElement.GetProperty("input")[0].GetRawText();
        }
        static string History(string item, string user = userTurn) => "{\"input\":[" + item + "," + user + "]}";
        string legacy = Received(Payload).Replace("PIN 1438 and " + Password, "review complete");
        var oldChat = History(legacy);
        check(await Send(oldChat, Parent, null) == 200 && !transport.Body.Contains(Payload) &&
            !transport.Body.Contains("encrypted_content") && transport.Body.Contains("review complete"),
            "old parent history omits the opaque part even when it is the only match");
        var nine = History(string.Join(",", Enumerable.Range(0, 9).Select(n => Received(Payload + n + "abc"))));
        foreach (var endpoint in new[] { "/v1/responses", "/v1/responses/compact" })
        {
            check(await Send(nine, Parent, null, route: endpoint) == 200, "older multi-reviewer history resumes at " + endpoint);
            using var sent = JsonDocument.Parse(transport.Body);
            var items = sent.RootElement.GetProperty("input");
            check(items.GetArrayLength() == 10 && items[9].GetRawText() == userTurn &&
                items.EnumerateArray().Take(9).All(x => x.GetProperty("content").GetArrayLength() == 1 &&
                    x.GetProperty("content")[0].GetProperty("text").ValueEquals("PIN [SECRET] and [SECRET]")) &&
                !transport.Body.Contains(Password) && !transport.Body.Contains("1438") && !transport.Body.Contains("encrypted_content"),
                "all nine old replies retain only masked text, followed by the user turn");
        }
        using var reopened = GatewayState.Load(dir);
        proxy = new Proxy(settings, client, reopened);
        var maskedReply = JsonSerializer.Serialize(new
        {
            type = "agent_message", id = "amsg_" + Child, author = "/root/review", recipient = "/root",
            content = new[] { new { type = "input_text", text = "PIN [SECRET] and [SECRET]" } }
        });
        var expectedHistory = History(string.Join(",", Enumerable.Repeat(maskedReply, 9)));
        check(await Send(nine, Parent, null) == 200 && transport.Body == expectedHistory,
            "after restart all nine legacy replies resume as masked text with the user turn intact");
        check(await Send(Body(Payload + "0abc", "/root", "/root/review"), Parent, null) == 422,
            "resuming after restart cannot authorize the same unverified reply as a current handoff");
        check(await Send(History(legacy, userTurn.Replace("continue", Password)), Parent, null) == 200 &&
            !transport.Body.Contains(Password) && transport.Body.Contains("[SECRET]"), "new user prompt remains masked on legacy resume");
        check(await Send(oldChat, Parent, null) == 200 && await Send(Body(Payload, "/root", "/root/review"), Parent, null) == 422,
            "replaying a historical reply never creates a receipt for a current reply");
        check(await Send(oldChat, Child, Parent) == 422 && await Send(oldChat, Other, null) == 422,
            "child or invalid route cannot omit encrypted content");
        foreach (var (label, body) in new (string, string)[] {
            ("user turn before reply", History(userTurn, legacy)),
            ("no user turn", History(legacy, userTurn.Replace("user", "assistant"))),
            ("tool acting as a user", History(legacy, userTurn.Replace("message", "function_call_output"))),
            ("empty user turn", History(legacy, userTurn.Replace("continue", ""))),
            ("blank user turn", History(legacy, userTurn.Replace("continue", "  "))),
            ("foreign ID", oldChat.Replace("amsg_", "msg_")),
            ("nested sender", oldChat.Replace("/root/review", "/root/test/review")),
            ("parent to child", History(legacy.Replace("/root/review", "/root").Replace("\"recipient\":\"/root\"", "\"recipient\":\"/root/test\""))),
            ("opaque part with extra data", oldChat.Replace("\"encrypted_content\":", "\"extra\":\"value\",\"encrypted_content\":")),
            ("plaintext", oldChat.Replace(Payload, "1438")),
            ("long secret inside opaque data", oldChat.Replace(Payload, Payload + Password + "xxx")),
            ("tool output instead of history", History("{\"type\":\"function_call_output\",\"output\":" + legacy + "}")),
            ("approval model", oldChat.Replace("{\"input\":", "{\"model\":\"codex-auto-review\",\"input\":")) })
            check(await Send(body, Parent, null) == 422, label + " cannot claim the historical fallback");
        string clear = oldChat.Replace(Payload, new string('x', 252));
        check(await Send(clear, Parent, null) == 200 && transport.Body == clear, "legacy history without matches is byte stable");
        foreach (var isolated in new[] { settings with { Preview = true }, settings with { Block = true } })
        {
            proxy = new Proxy(isolated, client, identity);
            check(await Send(oldChat, Parent, null) == 422, "historical omission is disabled outside live masking");
        }
        proxy = new Proxy(settings, client, identity);

        string request = Body(Payload);
        check(await Send(request) == 422, "unobserved agent handoff is blocked");
        transport.MediaType = null;
        await Offer(Event(Payload));
        transport.MediaType = "text/event-stream";
        var pending = proxy;
        proxy = new Proxy(settings, client, identity);
        check(await Send(request) == 422, "a restart cannot restore an unbound child grant");
        proxy = pending;
        check(await Send(request) == 200 && transport.Body.Contains(Payload) &&
            transport.Body.Contains("PIN [SECRET] and [SECRET]") && !transport.Body.Contains(Password),
            "headerless ChatGPT stream verifies reviewer while masking readable text");
        var replay = Replay(Event(Payload));
        check(await Send(replay, Parent, null) == 200 && transport.Body.Contains(Payload),
            "parent replays the original encrypted call before launching a second reviewer");
        foreach (var (label, altered) in new (string, string)[] {
            ("changed call ID", replay.Replace("call_b", "call_a")),
            ("changed method", replay.Replace("spawn_agent", "send_message")),
            ("changed namespace", replay.Replace("collaboration", "other")),
            ("changed argument", replay.Replace("review", "other")),
            ("altered payload", replay.Replace(Payload, "x" + Payload)) })
            check(await Send(altered, Parent, null) == 200 && !transport.Body.Contains("1438") &&
                transport.Body.Contains("[SECRET]"), label + " gets ordinary argument masking");
        check(await Send(replay, account: Account) == 200 && !transport.Body.Contains(Payload) &&
            await Send(replay, Parent, null, account: Other) == 200 && !transport.Body.Contains(Payload) &&
            await Send(replay, Other, null, session: Other) == 200 && !transport.Body.Contains(Payload),
            "replayed calls cannot borrow another thread, account or session");
        string inTask = Event(Payload + "TTTT", task: "job1438");
        await Offer(inTask);
        check(await Send(Replay(inTask), Parent, null) == 200 && !transport.Body.Contains("1438"),
            "an observed call with a separate PIN in its task name stays masked");
        string extra = Event(Payload + "EEEE", task: "job" + Password);
        await Offer(extra);
        check(await Send(Replay(extra), Parent, null) == 200 && !transport.Body.Contains(Password) &&
            !transport.Body.Contains("1438"), "a credential outside the opaque payload overrides replay");
        proxy = new Proxy(settings, client, identity);
        int resumed = await Send(request);
        check(resumed == 200 && transport.Body.Contains(Payload) && transport.Body.Contains("PIN [SECRET] and [SECRET]"),
            $"verified handoff after restart expected 200, received {resumed}");
        check(await Send(replay, Parent, null) == 200 && transport.Body.Contains(Payload),
            "unchanged parent spawn arguments resume across restart");
        File.WriteAllText(file, """{"NewPin":"438"}""");
        proxy = new Proxy(settings, client, identity);
        check(await Send(request) == 422 && await Send(replay, Parent, null) == 200 &&
            !transport.Body.Contains("438") && transport.Body.Contains("[SECRET]"),
            "same number of overlaps after PIN rotation cannot authorize handoff or arguments");
        File.WriteAllText(file, """{"NewCredential":"a1438z"}""");
        proxy = new Proxy(settings, client, identity);
        check(await Send(request) == 422 && await Send(replay, Parent, null) == 200 &&
            !transport.Body.Contains("a1438z"), "new long credential overrides persisted handoff and arguments");
        File.WriteAllText(file, JsonSerializer.Serialize(new { Pin = 1438, Password }));
        foreach (var (label, isolated) in new[] { ("block mode", settings with { Block = true }),
            ("preview", settings with { Preview = true }) })
        {
            proxy = new Proxy(isolated, client, identity);
            check(await Send(request) == 422, label + " cannot reuse live handoff state");
        }
        proxy = new Proxy(settings, client, identity);
        check(await Send(request, parent: null) == 422 && await Send(request, session: "invalid") == 422 &&
            await Send(request, parent: Child) == 422, "missing or invalid routing cannot authorize a handoff");
        check(await Send(request) == 200 && await Send(request, route: "/v1/responses/compact") == 200,
            "reviewer retry and compaction keep the verified handoff");
        check(await Send(request, thread: Other) == 422 && await Send(request, session: Other) == 422 &&
            await Send(request, parent: Other) == 422 && await Send(request, account: Other) == 422,
            "handoff cannot cross threads, sessions, parents or accounts");
        check(await Send(Body(Payload[..^1] + "x")) == 422 && await Send(Body(Payload, "/root/other")) == 422 &&
            await Send(Body(Payload, source: "/other")) == 422, "modified handoff or route is rejected");
        check(await Send(request.Replace("agent_message", "message")) == 422 &&
            await Send(request.Replace("amsg_", "unknown_")) == 422 &&
            await Send(request.Replace("encrypted_content\",", "input_text\",")) == 422,
            "only the original agent message shape is accepted");
        check(await Send("""{"input":[{"type":"function_call_output","output":""" +
            request + "}]}") == 422, "a tool result cannot borrow a handoff");
        check(await Send(request.Replace("PIN ", Payload + " PIN ")) == 200 &&
            transport.Body.Split(Payload).Length == 2, "matching ciphertext text outside its field is masked");

        var reply = JsonSerializer.Serialize(new { input = new[] { new { type = "agent_message",
            id = "amsg_" + Other, author = "/root/review", recipient = "/root",
            content = new[] { new { type = "input_text", text = "reply " + Password + " 1438" } } } } });
        check(await Send(reply, Parent, null) == 200 && transport.Body.Contains("reply [SECRET] [SECRET]"),
            "readable agent reply is masked on the parent thread");
        File.WriteAllText(file, JsonSerializer.Serialize(new { Pin = 1438, Password, Short = "root" }));
        const string taskLabel = "Message Type: NEW_TASK\nTask name: /root/review\nSender: /root\nPayload:\n";
        string labelled = request.Replace("PIN ", taskLabel.Replace("\n", "\\n") + "root PIN ");
        check(await Send(labelled) == 200 && transport.Body.Contains("/root/review") &&
            transport.Body.Contains("[SECRET] PIN [SECRET]") && !transport.Body.Contains("/[SECRET]"),
            "verified root label keeps only fixed addresses and masks the actual payload");
        string answer = reply.Replace("reply ", "Message Type: FINAL_ANSWER\\nTask name: /root\\nSender: /root/review\\nPayload:\\n/root/review reply ");
        check(await Send(answer, Parent, null) == 200 && transport.Body.Contains("Sender: /root/review") &&
            transport.Body.Contains("/[SECRET]/review reply [SECRET]"), "a verified return address never exempts the same path in prose");
        check(await Send(answer, Other, Parent) == 200 && !transport.Body.Contains("/root"), "other sender cannot borrow address labels");
        var result = JsonSerializer.Serialize(new { input = new[] { new { type = "function_call_output",
            call_id = "call_" + new string('b', 32), output = """{"task_name":"/root/review"}""" } } });
        check(await Send(result, Parent, null) == 200 && transport.Body.Contains("/root/review") &&
            await Send(result.Replace("call_b", "call_a"), Parent, null) == 200 && !transport.Body.Contains("/root"),
            "only exact spawn result with the observed call ID keeps its routing address");
        var next = Payload + "AAAA";
        await Offer(Event(next, "followup_task"));
        check(await Send(Body(next), Other) == 422 && await Send(Body(next)) == 200,
            "verified follow-up uses only the previously bound child");
        await Offer(Event(next + "BBBB", "send_message", "/root/review"));
        check(await Send(Replay(Event(next + "BBBB", "send_message", "/root/review")), Parent, null) == 200 &&
            transport.Body.Contains(next + "BBBB") && transport.Body.Contains("/root/review"),
            "replay keeps the exact encrypted message and its fixed target prefix");
        check(await Send(Body(next + "BBBB")) == 200, "verified message to an absolute recipient");
        string responsePayload = next + "CCCC";
        var returned = Body(responsePayload, "/root", "/root/review");
        check(await Send(returned, Parent, null) == 422, "unobserved encrypted return is blocked");
        await Offer(Event(responsePayload, "send_message", "/root"), Child, Parent);
        var childReplay = Replay(Event(responsePayload, "send_message", "/root"));
        check(await Send(childReplay) == 200 && transport.Body.Contains(responsePayload) &&
            await Send(childReplay, Parent, null) == 200 && !transport.Body.Contains(responsePayload),
            "only the child that sent the encrypted message can replay its call");
        check(await Send(returned, Parent, null) == 200 && transport.Body.Contains(responsePayload) &&
            transport.Body.Contains("PIN [SECRET] and [SECRET]"), "verified child can send an encrypted reply to its parent");
        proxy = new Proxy(settings, client, identity);
        check(await Send(History(Received(responsePayload)), Parent, null) == 200 &&
            transport.Body.Contains(responsePayload) && transport.Body.Contains("PIN [SECRET] and [SECRET]"),
            "verified encrypted return survives restart intact with readable PIN and password still masked");
        check(await Send(Body(next)) == 200 && transport.Body.Contains(next) &&
            await Send(Body(next), Other) == 422, "a follow-up stays bound to its original child after restart");
        check(await Send(returned, Other, Parent) == 422 &&
            await Send(returned.Replace("/root/review", "/root/checks"), Parent, null) == 422,
            "encrypted reply cannot cross recipients or claim another sender");
        await Offer(Event(next, task: "nested"), Child, Parent);
        check(await Send(Body(next, "/root/review/nested", "/root/review"), Other, Child) == 200,
            "nested agent uses its immediate parent");
        await Offer(Event(Payload, task: "other"));
        check(await Send(Body(Payload, "/root/other"), Other) == 200, "parallel siblings have separate grants");
        foreach (var (label, invalid) in new (string, string)[] {
            ("unfinished event", Event(next, task: "bad", type: "response.output_item.added")),
            ("wrong namespace", Event(next, task: "bad", ns: "untrusted")),
            ("unrelated tool", Event(next, "other", "bad")),
            ("unknown follow-up", Event(next, "followup_task", "bad")),
            ("ambiguous multiline data", "data: {}\n" + Event(next, task: "bad")),
            ("invalid Unicode", Event(next, task: "bad").Replace("spawn_agent", "\\ud800")),
            ("broken JSON", "data: {oops}\n\n"),
            ("duplicate key", Event(next, task: "bad").Replace("\"item\":", "\"item\":{},\"item\":")),
            ("missing boundary", Event(next, task: "bad").TrimEnd()),
            ("oversized event", Event(next, task: "bad").Replace("data: ", "data: " + new string(' ', 300000))) })
        {
            await Offer(invalid);
            check(await Send(Body(next, "/root/bad"), Other) == 422, label + " cannot authorize a handoff");
        }
        transport.Status = 400;
        await Offer(Event(next, task: "bad"));
        transport.Status = 200;
        transport.MediaType = "text/plain";
        await Offer(Event(next, task: "bad"));
        transport.MediaType = "text/event-stream";
        check(await Send(Body(next, "/root/bad"), Other) == 422, "errors and non-event streams are untrusted");
        await Offer(Event("1438") + Event(Password) + Event(Payload + "auto"));
        check(await Send(Body("1438")) == 422 && await Send(Body(Password)) == 422, "short plaintext and passwords stay blocked");
        File.WriteAllText(file, """{"Word":"auto"}""");
        check(await Send(Body(Payload + "auto")) == 422, "a newly stored word overrides a previous numeric overlap");
        var mixed = Payload + "autoAAAA";
        await Offer(Event(mixed));
        check(await Send(Body(mixed).Replace("PIN ", "auto PIN ")) == 200 &&
            transport.Body.Contains(mixed) && transport.Body.Contains("[SECRET] PIN [SECRET]"),
            "known short word and PIN overlap only in the verified encrypted field");
        File.WriteAllText(file, """{"PinSuffix":438}""");
        check(await Send(replay, Parent, null) == 200 && !transport.Body.Contains(Payload),
            "new short credential revokes parent argument replay");
        check(await Send(request) == 422, "new shorter overlapping PIN invalidates the receipt");
        await Offer(Event(Payload + "BBBB"));
        File.WriteAllText(file, """{"NewCredential":"a1438z"}""");
        check(await Send(Body(Payload + "BBBB")) == 422, "new overlapping credential overrides an earlier handoff");
        await Offer(Event(Payload + "CCCC"));
        check(await Send(Body(Payload + "CCCC")) == 422, "long credentials block even an exact upstream handoff");
        CheckSavedState(home, check);
    }

    static async Task CheckInterruptedHandoff(Settings settings, GatewayState identity, Action<bool, string> check)
    {
        var transport = new RecordingHandler();
        using var upstream = new HttpClient(transport);
        await using var app = SecretMask.Program.Build(settings, upstream);
        await app.StartAsync();
        using var local = new HttpClient(new HttpClientHandler
        {
            UseProxy = false, AllowAutoRedirect = false,
            ServerCertificateCustomValidationCallback = (_, cert, _, errors) =>
                (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None &&
                cert != null && cert.RawDataMemory.Span.SequenceEqual(identity.Certificate.RawDataMemory.Span)
        }) { BaseAddress = new Uri(app.Urls.Single()), Timeout = TimeSpan.FromSeconds(10) };
        local.DefaultRequestHeaders.Add(GatewayState.Header, "Bearer " +
            File.ReadAllText(Path.Combine(settings.ChatGptState!, "gateway.key")).Trim());
        local.DefaultRequestHeaders.Add("Authorization", "Bearer fictional");
        local.DefaultRequestHeaders.Add("ChatGPT-Account-ID", Account);
        local.DefaultRequestHeaders.Add("Session-ID", Parent);
        local.DefaultRequestHeaders.Add("Thread-ID", Parent);

        const string path = "/v1/responses";
        static HttpRequestMessage Post(string json) => new(HttpMethod.Post, path)
        {
            Content = new StringContent(json, Encoding.UTF8, "application/json")
        };
        bool Sent(int calls, string body) => transport.Calls == calls && transport.Method == HttpMethod.Post &&
            transport.Target == "https://chatgpt.com/backend-api/codex/responses" && transport.Body == body &&
            transport.Auth == "Bearer fictional" && !transport.SentHeaders!.Contains(GatewayState.Header) &&
            transport.SentHeaders.GetValues("ChatGPT-Account-ID").Single() == Account &&
            transport.SentHeaders.GetValues("Session-ID").Single() == Parent &&
            transport.SentHeaders.GetValues("Thread-ID").Single() == Parent;

        // Keep these receipts distinct from the ordinary handoff fixtures.
        string complete = Event(Payload + "DONE");
        string pending = Payload + "ABCD";
        // The second JSON object is complete, but its SSE delimiter never arrives.
        using var start = Post("""{"stream":true,"input":"PIN 1438"}""");
        await transport.CheckSse(local, start, Encoding.UTF8.GetBytes(complete + Event(pending)[..^2]), null, check);
        check(Sent(1, """{"stream":true,"input":"PIN [SECRET]"}"""), "one masked parent request opens the ChatGPT stream");

        string replay = Replay(complete);
        using var retry = Post(replay);
        using var accepted = await local.SendAsync(retry);
        check(accepted.StatusCode == HttpStatusCode.OK && Sent(2, replay),
            "the complete event before a disconnect authorizes exact replay");
        using var child = Post(Body(pending));
        child.Headers.Add("Thread-ID", Child);
        child.Headers.Add("X-Codex-Parent-Thread-ID", Parent);
        using var denied = await local.SendAsync(child);
        string error = await denied.Content.ReadAsStringAsync();
        check(denied.StatusCode == HttpStatusCode.UnprocessableEntity && transport.Calls == 2 &&
            error.Contains("Nothing forwarded.") && !error.Contains(Password) && !error.Contains("1438"),
            "a disconnected partial event grants no handoff receipt");

        // On a clean retry the event boundary arrives in a later chunk.
        using var resumed = Post("""{"stream":true,"input":"PIN 1438"}""");
        string frame = Event(pending);
        await transport.CheckSse(local, resumed, Encoding.UTF8.GetBytes(frame[..^2]), "\r\n"u8.ToArray(), check);
        check(Sent(3, """{"stream":true,"input":"PIN [SECRET]"}"""), "one masked request reopens the ChatGPT stream");
        using var final = Post(Replay(frame));
        using var confirmed = await local.SendAsync(final);
        check(confirmed.StatusCode == HttpStatusCode.OK && Sent(4, Replay(frame)),
            "a split event permits exact replay once the delimiter arrives");
        await app.StopAsync();
    }

    static void CheckSavedState(string home, Action<bool, string> check)
    {
        var dir = Path.Combine(home, "receipt-state");
        GatewayState.Command(["init", "--state-dir", dir]);
        using var identity = GatewayState.Load(dir);
        var path = Path.Combine(dir, "handoffs-v1.bin");
        var clock = new Clock();
        var parent = new AgentHandoffs.Route(Account, Guid.Parse(Parent), Guid.Parse(Parent), null);
        var child = parent with { Parent = parent.Thread, Thread = Guid.Parse(Child) };
        var filter = new TextFilter(["1438"]);
        using var doc = JsonDocument.Parse(Body(Payload));
        var item = doc.RootElement.GetProperty("input")[0];
        bool Valid(AgentHandoffs store) => store.Verify(child, filter, item).Encrypted.ValueKind == JsonValueKind.Object;
        bool Reload() => Valid(new AgentHandoffs(clock, identity));
        var first = new AgentHandoffs(clock, identity);
        new HandoffStream(first, parent, filter).Feed(Encoding.UTF8.GetBytes(Event(Payload)));
        check(!File.Exists(path) && Valid(first) && File.Exists(path), "first delivery persists only a bound receipt");
        var snapshot = File.ReadAllBytes(path);
        string raw = Encoding.UTF8.GetString(snapshot);
        check(new[] { Account, Parent, Child, "/root/review", Password, Payload, "call_bbbbb" }.All(x => !raw.Contains(x)),
            "saved handoffs do not expose routing data, arguments or readable text");
        if (!OperatingSystem.IsWindows())
            check(File.GetUnixFileMode(path) == (UnixFileMode.UserRead | UnixFileMode.UserWrite),
                "saved receipts are owner-only");
        clock.Now = TimeSpan.FromDays(5).Ticks;
        check(Reload() && Reload() && snapshot.SequenceEqual(File.ReadAllBytes(path)), "reloads and retries never renew the receipt");
        clock.Now = TimeSpan.FromDays(7).Ticks;
        check(!Reload(), "expired receipts are not restored");
        clock.Now = -1;
        check(!Reload(), "future-dated receipts are not restored");
        clock.Now = 1;
        var damaged = snapshot.ToArray();
        damaged[^1] ^= 1;
        File.WriteAllBytes(path, damaged);
        check(!Reload(), "a changed receipt file cannot establish trust");
        File.WriteAllBytes(path, snapshot[..10]);
        check(!Reload(), "a truncated file restores no trust");
        File.WriteAllBytes(path, new byte[4 * 1024 * 1024 + 1]);
        check(!Reload(), "oversize receipt file restores no trust");
        File.WriteAllBytes(path, snapshot);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.OtherRead);
            check(!Reload(), "permissive receipt file cannot authorize a replay");
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            File.Move(path, path + ".bak");
            File.CreateSymbolicLink(path, path + ".bak");
            check(!Reload(), "a linked receipt file cannot authorize a replay");
            File.Delete(path);
            File.Move(path + ".bak", path);
        }
        check(Reload(), "the original authenticated snapshot still works");
        var result = Payload + "AAAA";
        new HandoffStream(first, child, filter).Feed(Encoding.UTF8.GetBytes(Event(result, "send_message", "/root")));
        using var answer = JsonDocument.Parse(Body(result, "/root", "/root/review"));
        var response = answer.RootElement.GetProperty("input")[0];
        check(new AgentHandoffs(clock, identity).Verify(parent, filter, response, historical: true).Encrypted.ValueKind ==
            JsonValueKind.Object, "a verified historical return keeps its encrypted part");
        clock.Now += TimeSpan.FromDays(7).Ticks;
        foreach (var expired in new[] { first, new AgentHandoffs(clock, identity) })
        {
            check(expired.Verify(parent, filter, response, historical: true).Omit.ValueKind == JsonValueKind.Object &&
                expired.Verify(parent, filter, response) == default, "expiry permits only historical text recovery before and after restart");
        }
        clock.Now = 2;
        File.WriteAllText(Path.Combine(dir, "gateway.key"), new string('a', 64));
        using var rotated = GatewayState.Load(dir);
        check(!Valid(new AgentHandoffs(clock, rotated)), "a different gateway identity rejects copied receipts");
        File.Delete(path);
        Directory.CreateDirectory(path);
        var unavailable = new AgentHandoffs(clock, identity);
        new HandoffStream(unavailable, parent, filter).Feed(Encoding.UTF8.GetBytes(Event(Payload)));
        check(Valid(unavailable) && !Reload(), "a failed atomic save cannot create trust after a restart");
    }

    sealed class Clock : TimeProvider
    {
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public long Now;
        public override long GetTimestamp() => Now;
        public override DateTimeOffset GetUtcNow() => DateTimeOffset.UnixEpoch.AddTicks(Now);
    }

    static void CheckReceiptLifetime(Action<bool, string> check)
    {
        var clock = new Clock();
        var store = new AgentHandoffs(clock);
        var parent = new AgentHandoffs.Route(Account, Guid.Parse(Parent), Guid.Parse(Parent), null);
        var child = parent with { Parent = parent.Thread, Thread = Guid.Parse(Child) };
        var filter = new TextFilter(["1438"]);
        var stream = new HandoffStream(store, parent, filter);
        bool Verified(AgentHandoffs.Route route, string value = "", string path = "/root/review")
        {
            using var doc = JsonDocument.Parse(Body(value == "" ? Payload : value, path));
            return store.Verify(route, filter, doc.RootElement.GetProperty("input")[0]).Encrypted.ValueKind == JsonValueKind.Object;
        }
        byte[] frame = Encoding.UTF8.GetBytes(Event(Payload));
        foreach (byte b in frame.AsSpan(0, frame.Length - 2)) stream.Feed([b]);
        check(!Verified(child), "a partial SSE record grants no exception");
        stream.Feed(frame.AsSpan(frame.Length - 2));
        check(Verified(child), "a one-byte-at-a-time SSE handoff survives split CRLF");
        stream.Feed(Encoding.UTF8.GetBytes(Event(Payload, task: "pending")));
        clock.Now = TimeSpan.FromHours(2).Ticks - 1;
        stream.Feed(frame);
        check(Verified(child), "a valid handoff can be retried before expiry");
        clock.Now++;
        check(!Verified(child, path: "/root/pending"), "unclaimed spawns expire at two hours");
        check(Verified(child), "bound handoff survives the former two-hour limit");
        clock.Now = TimeSpan.FromDays(7).Ticks - 1;
        stream.Feed(frame);
        check(Verified(child), "bound handoff can be retried just before seven days");
        clock.Now++;
        check(!Verified(child), "a duplicate event cannot extend the seven-day replay lifetime");
        stream.Feed(Encoding.UTF8.GetBytes("data: " + new string('x', 280000) + "\n\n" +
            Event(Payload).Replace("\r\n", "\n")));
        check(Verified(child), "stream recovers at the event after an oversized frame");
        var routes = new[] { child, child with { Thread = Guid.Parse(Other) } };
        stream.Feed(Encoding.UTF8.GetBytes(Event(Payload, task: "race")));
        var ok = new bool[32];
        Parallel.For(0, ok.Length, n => ok[n] = Verified(routes[n % 2], path: "/root/race"));
        check(ok[0] != ok[1] && ok.Select((v, n) => v == ok[n % 2]).All(v => v),
            "concurrent first delivery binds only one child and allows its retries");
        for (int i = 0; i < 1024; i++)
        {
            clock.Now++;
            stream.Feed(Encoding.UTF8.GetBytes(Event(Payload, task: "agent" + i)));
        }
        check(!Verified(child) && Verified(child, path: "/root/agent1023"),
            "bounded handoff history evicts old entries and accepts new arrivals");
    }

    sealed class Provider : HttpMessageHandler
    {
        public int Calls;
        public string? Target, AccountId;
        public string Response = "", Body = "";
        public string? MediaType = "text/event-stream";
        public int Status = 200;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            Calls++;
            if (req.Method != HttpMethod.Post || req.Headers.Authorization?.ToString() != "Bearer fictional" ||
                req.Headers.Contains(GatewayState.Header)) throw new Exception("Unexpected handoff credentials.");
            Target = req.RequestUri!.AbsoluteUri;
            AccountId = req.Headers.GetValues("ChatGPT-Account-ID").Single();
            Body = await req.Content!.ReadAsStringAsync(ct);
            HttpContent content = MediaType == null
                ? new ByteArrayContent(Encoding.UTF8.GetBytes(Response))
                : new StringContent(Response, Encoding.UTF8, MediaType);
            return new((HttpStatusCode)Status) { Content = content };
        }
    }
}
