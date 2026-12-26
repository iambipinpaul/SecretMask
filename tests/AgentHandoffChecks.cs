using System.Net;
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
            ctx.Response.Body = new MemoryStream();
            int before = transport.Calls;
            var expected = transport.Response;
            await proxy.Handle(ctx);
            if (ctx.Response.StatusCode == transport.Status)
            {
                if (transport.Calls != before + 1 || !((MemoryStream)ctx.Response.Body).ToArray().AsSpan()
                    .SequenceEqual(Encoding.UTF8.GetBytes(expected))) throw new Exception("SSE relay changed fixture bytes");
            }
            else if (transport.Calls != before) throw new Exception("Rejected handoff reached test provider");
            return ctx.Response.StatusCode;
        }
        async Task Offer(string events, string thread = Parent, string? parent = null)
        {
            transport.Response = events;
            if (await Send("""{"input":[],"stream":true}""", thread, parent) != transport.Status)
                throw new Exception("Mock provider response failed");
            transport.Response = "";
        }

        string request = Body(Payload);
        check(await Send(request) == 422, "unobserved agent handoff is blocked");
        transport.MediaType = null;
        await Offer(Event(Payload));
        transport.MediaType = "text/event-stream";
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
        var original = proxy;
        foreach (var (label, isolated) in new[] { ("restart", settings), ("block mode", settings with { Block = true }),
            ("preview", settings with { Preview = true }) })
        {
            proxy = new Proxy(isolated, client, identity);
            check(await Send(request) == 422, label + " cannot reuse live handoff state");
        }
        proxy = original;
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
        File.WriteAllText(file, """{"Short":"root"}""");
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
    }

    sealed class Clock : TimeProvider
    {
        public override long TimestampFrequency => TimeSpan.TicksPerSecond;
        public long Now;
        public override long GetTimestamp() => Now;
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
        clock.Now = TimeSpan.FromHours(2).Ticks - 1;
        stream.Feed(frame);
        check(Verified(child), "a valid handoff can be retried before expiry");
        clock.Now++;
        check(!Verified(child), "a duplicate event cannot extend the two-hour lifetime");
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
        public string Response = "", Body = "";
        public string? MediaType = "text/event-stream";
        public int Status = 200;
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            Calls++;
            Body = await req.Content!.ReadAsStringAsync(ct);
            HttpContent content = MediaType == null
                ? new ByteArrayContent(Encoding.UTF8.GetBytes(Response))
                : new StringContent(Response, Encoding.UTF8, MediaType);
            return new((HttpStatusCode)Status) { Content = content };
        }
    }
}
