using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Http;
using SecretMask;

internal static class CacheRoutingChecks
{
    const string Thread = "0195a6ce-12d7-7bc3-8151-4191438adabc";
    const string Sibling = "0195a6ce-12d7-7bc3-8151-4191438adabd";
    const string Account = "894c4dda-e4b6-4204-9374-d859d7468768";
    const string Pin = "1438";
    const string Password = "test-only-password";
    const string Responses = "/v1/responses";

    sealed record Capture(string Target, string Body, string? Session, string? ThreadId, string? Parent, string? RequestId,
        string? AccountId, string? Extra)
    {
        public string? CacheKey
        {
            get
            {
                using var doc = JsonDocument.Parse(Body);
                return doc.RootElement.TryGetProperty("prompt_cache_key", out var key) ? key.GetString() : null;
            }
        }
    }

    sealed class Sink : HttpMessageHandler
    {
        public int Calls;
        public readonly List<Capture> Requests = [];
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage req, CancellationToken ct)
        {
            // Count even a malformed request that throws while we read the headers.
            Interlocked.Increment(ref Calls);
            if (req.Method != HttpMethod.Post || req.Headers.Authorization?.ToString() != "Bearer fictional" ||
                req.Headers.Contains(GatewayState.Header)) throw new Exception("Unexpected cache request credentials.");
            string? Header(string name) => req.Headers.TryGetValues(name, out var values) ? values.Single() : null;
            var request = new Capture(req.RequestUri!.AbsoluteUri, await req.Content!.ReadAsStringAsync(ct),
                Header("Session-ID"), Header("Thread-ID"),
                Header("X-Codex-Parent-Thread-ID"), Header("X-Client-Request-ID"), Header("ChatGPT-Account-ID"),
                Header("X-Codex-Turn-Metadata"));
            lock (Requests) Requests.Add(request);
            // The caller can identify its reply even if two complete requests trade places.
            return new(HttpStatusCode.OK) { Content = new StringContent(request.Body) };
        }
    }

    public static async Task Run(string home, Action<bool, string> check)
    {
        var dir = Path.Combine(home, "chatgpt-state");
        var token = File.ReadAllText(Path.Combine(dir, "gateway.key")).Trim();
        using var identity = GatewayState.Load(dir);
        var file = Path.Combine(home, "routing.json");
        void Store(params string[] values) => File.WriteAllText(file, JsonSerializer.Serialize(new { values }));
        Store(Pin, Password);
        var settings = new Settings([file], false, 0, false, false, false, dir);
        var sink = new Sink();
        using var client = new HttpClient(sink);
        var proxy = new Proxy(settings, client, identity);
        async Task<int> Send(string? thread = Thread, string? session = Thread, string? key = Thread,
            string? parent = null, string account = Account, string path = Responses,
            string? body = null, bool repeat = false, bool expectSingleForward = true, string? expectedEcho = null)
        {
            var ctx = new DefaultHttpContext();
            var req = ctx.Request;
            req.Method = "POST";
            req.Scheme = "https";
            req.Host = new HostString("127.0.0.1");
            req.Path = path;
            req.ContentType = "application/json";
            req.Headers[GatewayState.Header] = "Bearer " + token;
            req.Headers.Authorization = "Bearer fictional";
            req.Headers["ChatGPT-Account-ID"] = account;
            if (thread != null)
            {
                req.Headers["Thread-ID"] = thread;
                req.Headers["X-Client-Request-ID"] = thread;
            }
            if (session != null) req.Headers["Session-ID"] = session;
            if (parent != null) req.Headers["X-Codex-Parent-Thread-ID"] = parent;
            if (repeat) req.Headers.Append("Thread-ID", Sibling);
            req.Headers["X-Codex-Turn-Metadata"] = JsonSerializer.Serialize(new { note = Password });
            body ??= JsonSerializer.Serialize(new { prompt_cache_key = key, input = "PIN " + Pin + " " + Password,
                client_metadata = new { note = Password, clean = "keep" }, stream = true });
            req.Body = new MemoryStream(Encoding.UTF8.GetBytes(body));
            using var response = new MemoryStream();
            ctx.Response.Body = response;
            // Only read Last() after a fresh capture. Concurrent sends are checked as a batch.
            int prior = expectSingleForward ? sink.Requests.Count : 0;
            int attempts = sink.Calls;
            await proxy.Handle(ctx);
            if (expectSingleForward && (ctx.Response.StatusCode != 200 || sink.Calls != attempts + 1 ||
                sink.Requests.Count != prior + 1))
                throw new Exception($"Expected one forwarded cache request, got status {ctx.Response.StatusCode}.");
            if (expectedEcho != null && Encoding.UTF8.GetString(response.ToArray()) != expectedEcho)
                throw new Exception("Concurrent caller did not receive its own masked request back.");
            if (ctx.Response.StatusCode >= 400)
            {
                var error = Encoding.UTF8.GetString(response.ToArray());
                if (error.Contains(Pin) || error.Contains(Password) || error.Contains(token))
                    throw new Exception("Cache rejection echoed sensitive input.");
            }
            return ctx.Response.StatusCode;
        }

        Capture Last() => sink.Requests[^1];
        check(await Send() == 200 && Last().CacheKey is { } first && Guid.TryParseExact(first, "D", out _) &&
            first != Thread && first == Last().ThreadId && first == Last().Session && first == Last().RequestId,
            "colliding thread uses one replacement UUID for cache and routing");
        var alias = Last().CacheKey!;
        check(!alias.Contains(Pin) && !Last().Body.Contains(Pin) && !Last().Body.Contains(Password) &&
            Last().Body.Contains("PIN [SECRET] [SECRET]") && Last().Body.Contains("keep") &&
            Last().AccountId == Account && Last().Extra == null, "alias and request stay clear of protected values");
        await Send(path: "/v1/responses/compact");
        check(Last().CacheKey == alias && Last().Session == alias, "compaction keeps the same masked cache identity");
        const string upstream = "https://chatgpt.com/backend-api/codex/responses";
        foreach (var (path, target, model, effort) in new[]
        {
            (Responses, upstream, "gpt-6.2-sol", "medium"),
            (Responses + "/compact", upstream + "/compact", "gpt-6.2-sol", "medium"),
            (Responses, upstream, "gpt-6.3-astra", "high")
        })
        {
            var request = new { model, reasoning = new { effort }, prompt_cache_key = Thread, input = "retry " + Password };
            await Send(path: path, body: JsonSerializer.Serialize(request));
            var expected = new { model, reasoning = new { effort }, prompt_cache_key = alias, input = "retry [SECRET]" };
            check(Last().Target == target && Last().AccountId == Account && Last().Extra == null &&
                Last().Body == JsonSerializer.Serialize(expected) &&
                Last().ThreadId == alias && Last().Session == alias && Last().RequestId == alias,
                $"model and effort survive with one masked cache identity for {model} at {path}");
        }
        await Send(Sibling, Sibling, Sibling);
        var sibling = Last().CacheKey;
        await Send(Sibling, Thread, Thread, Thread);
        check(sibling != null && sibling != alias && Last().ThreadId == sibling && Last().Parent == alias &&
            Last().Session == alias && Last().CacheKey == alias, "child has a distinct thread and shares the parent session cache");
        await Send(Sibling, Thread, Sibling, Thread);
        check(Last().CacheKey == null, "a mismatched key cannot borrow a child route");
        await Send(session: null);
        check(Last().CacheKey == alias && Last().ThreadId == alias, "thread header supports clients without session header");
        await Send(body: JsonSerializer.Serialize(new { prompt_cache_key = Thread, input = "hello" }));
        check(Last().CacheKey == alias && !Last().Body.Contains(Thread), "cache-only changes rebuild otherwise clean JSON");
        await Send(body: """{"input":"hello"}""");
        check(Last().CacheKey == null && Last().ThreadId == alias, "missing cache key is never invented");
        await Send(account: "894c4dda-e4b6-4204-9374-d859d7468769");
        check(Last().CacheKey != null && Last().CacheKey != alias, "accounts do not share aliases");
        using var reopened = GatewayState.Load(dir);
        proxy = new Proxy(settings, client, reopened);
        await Send();
        check(Last().CacheKey == alias, "gateway restart with the same identity keeps the cache key");

        const string clean = "0195a6ce-12d7-7bc3-8151-4195555adabc";
        string body = $$"""{"prompt_cache_key":"{{clean}}", "input":"hello"}""";
        await Send(clean, clean, clean, body: body);
        check(Last().Body == body && Last().ThreadId == clean && Last().Session == clean, "clean cache key stays byte identical");
        await Send(key: Password);
        check(Last().CacheKey == null && !Last().Body.Contains(Password), "arbitrary secret cache key is omitted");
        await Send(key: Sibling);
        check(Last().CacheKey == null, "a different colliding body UUID cannot claim the route");
        await Send(null, null);
        check(Last().CacheKey == null, "unbound matching cache key remains omitted");
        await Send("session-1438", "session-1438", "session-1438");
        check(Last().CacheKey == null && Last().ThreadId == null && Last().Session == null, "malformed routes get no alias");
        await Send(body: JsonSerializer.Serialize(new { input = new[] { new { type = "function_call_output",
            output = new { prompt_cache_key = Thread, text = Thread } } } }));
        check(!Last().Body.Contains(alias) && !Last().Body.Contains(Pin) && Last().Body.Contains("[SECRET]"),
            "tool output and nested keys are data even when they contain the exact thread ID");
        int before = sink.Calls;
        check(await Send(repeat: true, expectSingleForward: false) == 422 &&
            await Send(body: """{"prompt_cache_key":"a","prompt_cache_key":"b"}""", expectSingleForward: false) == 422 &&
            sink.Calls == before, "duplicate routing and cache fields never forward");
        proxy = new Proxy(settings with { Block = true }, client, identity);
        check(await Send(expectSingleForward: false) == 403 && sink.Calls == before, "strict block mode still stops matching prompts");
        proxy = new Proxy(settings with { Preview = true }, client, identity);
        check(await Send(expectSingleForward: false) == 200 && sink.Calls == before, "offline preview never forwards");
        proxy = new Proxy(settings, client, identity);
        // Establish each session's alias independently of the concurrent requests.
        var sessions = new (string Id, string Alias)[16];
        for (int i = 0; i < sessions.Length; i++)
        {
            string id = Thread[..^5] + i.ToString("x5");
            await Send(id, id, id);
            sessions[i] = (id, Last().CacheKey ?? throw new Exception("Missing session alias."));
        }

        int offset = sink.Requests.Count;
        int batchStart = sink.Calls;
        var expectedBatch = new HashSet<Capture>();
        var requests = new List<Task<int>>();
        for (int n = 0; n < 128; n++)
        {
            var (id, key) = sessions[n % sessions.Length];
            string suffix = n % 3 == 0 ? "/compact" : "";
            string marker = $"request {n} PIN ";
            var original = JsonSerializer.Serialize(new { prompt_cache_key = id, input = marker + Pin + " " + Password,
                client_metadata = new { note = Password, clean = "keep" }, stream = true });
            var masked = JsonSerializer.Serialize(new { prompt_cache_key = key, input = marker + "[SECRET] [SECRET]",
                client_metadata = new { clean = "keep" }, stream = true });
            expectedBatch.Add(new(upstream + suffix, masked, key, key, null, key, Account, null));
            requests.Add(Task.Run(() => Send(id, id, id, path: Responses + suffix, body: original,
                expectSingleForward: false, expectedEcho: masked)));
        }
        var statuses = await Task.WhenAll(requests);
        var batch = sink.Requests.Skip(offset).ToArray();
        check(sink.Calls == batchStart + 128 && expectedBatch.Count == 128 && expectedBatch.SetEquals(batch),
            "every concurrent prompt reaches its own session and endpoint exactly once");
        var groups = batch.GroupBy(r => r.CacheKey).ToArray();
        check(statuses.All(s => s == 200) && batch.Length == 128 && groups.Length == 16 &&
            groups.All(g => g.Key != null && g.Count() == 8 && g.All(r => r.Session == g.Key &&
                r.ThreadId == g.Key && !r.Body.Contains(Pin) && !r.Body.Contains(Password))),
            "128 concurrent requests keep distinct stable caches for 16 colliding sessions");
        Store(Pin, Password, "unrelated-value");
        await Send();
        check(Last().CacheKey == alias, "unrelated secret rotation keeps the alias stable");
        Store(Pin, Password, alias);
        await Send();
        check(Last().CacheKey is { } rotated && rotated != alias && rotated == Last().ThreadId && !rotated.Contains(Pin),
            "a newly protected alias is replaced before forwarding");
        Store(Pin, Password, "4191438");
        await Send();
        check(Last().CacheKey == null && Last().ThreadId == null && Last().Session == null, "long overlap still omits the ID");
        Store(Thread);
        await Send();
        check(Last().CacheKey == null && Last().RequestId == null && !Last().Body.Contains(Thread), "whole UUID credentials stay protected");
        Store(Pin, "a6ce", "bc3", Password);
        proxy = new Proxy(settings, client, identity);
        await Send();
        check(Last().CacheKey is { } many && !many.Contains(Pin) && !many.Contains("a6ce") && !many.Contains("bc3"),
            "multiple short numeric and text collisions are checked together");
        Store("7");
        proxy = new Proxy(settings, client, identity);
        await Send(account: "fixture");
        check(Last().CacheKey is { } single && !single.Contains('7') && Last().ThreadId == single,
            "even a one-digit match in the UUID version is absent from the replacement");
        Store("-");
        proxy = new Proxy(settings, client, identity);
        await Send(account: "fixture");
        check(Last().CacheKey == null && Last().Session == null, "no safe UUID means omission, never the original");
    }
}
