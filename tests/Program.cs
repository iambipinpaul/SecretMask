using System.Net;
using System.Text;
using System.Net.Http.Json;
using System.Diagnostics;
using System.Xml.Linq;
using SecretMask;

// Throwaway stores only. A recording handler replaces the internet-facing transport.
var home = Directory.CreateTempSubdirectory("secretmask-tests-").FullName;
Environment.SetEnvironmentVariable("HOME", home);
Environment.SetEnvironmentVariable("USERPROFILE", home);
Environment.SetEnvironmentVariable("APPDATA", null);
Environment.SetEnvironmentVariable("DOTNET_USER_SECRETS_FALLBACK_DIR", null);
int passed = 0;
void Check(bool ok, string name)
{
    if (!ok) throw new Exception("Failed: " + name);
    Console.WriteLine($"ok {++passed} - {name}");
}
void Put(string path, string text)
{
    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
    File.WriteAllText(path, text);
}
void ExpectFailure(Action action, string name)
{
    try { action(); }
    catch (Exception ex) when (ex is InvalidDataException or UnsafePayload or ArgumentException)
    {
        Check(true, name);
        return;
    }
    Check(false, name);
}

try
{
    var dotnet = Path.Combine(home, ".microsoft", "usersecrets", "one", "secrets.json");
    var aspire = Path.Combine(home, ".aspire", "secrets", "two", "development.json");
    var ordinary = Path.Combine(home, "appsettings.Development.json");
    Put(dotnet, """
        {
          // Synthetic fixtures
          "Db": { "Primary": "Host=test;Password=\"pass;word!\";Database=demo" },
          "Storage:Key": "AccountName=demo;AccountKey=fake-key-value==",
          "Nested": ["mask-me-long", "mask-me", "quote\"and\\slash", "abc!"],
          "Number": 745311, "Copy": "demo\u0040example",
        }
        """);
    Put(aspire, """{"Parameters":{"custom":"plain-pear","cache":"localhost,password=redis-fake","url":"postgres://demo:fake%21pass@localhost/db"}}""");
    Put(ordinary, """{"Example":"public-ordinary"}""");
    Put(Path.Combine(Path.GetDirectoryName(aspire)!, "Production.json"), """{"prod":"outside-test"}""");
    var found = SecretSources.Load([], true);
    Check(found.Contains("pass;word!") && found.Contains("fake-key-value=="), "ADO.NET quoted password and account key");
    Check(found.Contains("plain-pear") && found.Contains("redis-fake") && found.Contains("fake!pass"), "Aspire nested values and credential components");
    Check(!found.Contains("public-ordinary") && !found.Contains("outside-test"), "exclude appsettings and other environments");
    ExpectFailure(() => SecretSources.Load([ordinary], false), "refuse appsettings flag");
    ExpectFailure(() => Settings.Parse([]), "require explicit sources or discovery");
    ExpectFailure(() => Settings.Parse(["--discover", "--wait-for-secrets"]), "wait requires the ChatGPT gateway");
    ExpectFailure(() => Settings.Parse(["--chatgpt", "--state-dir", home, "--discover", "--wait-for-secrets", "--preview"]),
        "preview cannot opt into live startup");
    ExpectFailure(() => SecretSources.Load([], false), "refuse empty index");
    ExpectFailure(() => Settings.Parse(["--discover", "--allow-empty-secrets"]), "API-key mode requires secrets");
    ExpectFailure(() => Settings.Parse(["--chatgpt", "--state-dir", home, "--discover", "--preview", "--allow-empty-secrets"]),
        "preview rejects empty live forwarding");
    ExpectFailure(() => Settings.Parse(["--chatgpt", "--state-dir", home, "--discover", "--file", dotnet, "--allow-empty-secrets"]),
        "empty discovery cannot waive an explicit file");
    ExpectFailure(() => Settings.Parse(["--discover", "--allow-removed-secret-files"]),
        "API-key mode rejects optional removal");
    ExpectFailure(() => Settings.Parse(["--chatgpt", "--state-dir", home, "--discover", "--preview", "--allow-removed-secret-files"]),
        "preview rejects optional removal");
    ExpectFailure(() => Settings.Parse(["--chatgpt", "--state-dir", home, "--discover", "--file", dotnet, "--allow-removed-secret-files"]),
        "optional removal cannot waive an explicit file");
    Environment.SetEnvironmentVariable("APPDATA", home);
    var win = Path.Combine(home, "Microsoft", "UserSecrets", "three", "secrets.json");
    Put(win, """{"Local":"win-fixture"}""");
    Check(SecretSources.Load([], true).Contains("win-fixture"), "APPDATA layout");
    Environment.SetEnvironmentVariable("APPDATA", null);

    var filter = new TextFilter(found);
    var escaped = filter.Filter("""{"x":"mask-me-long mask-me plain-\u0070ear quote\"and\\slash abc! 745311"}"""u8.ToArray());
    Check(escaped.Matches == 6 && !Encoding.UTF8.GetString(escaped.Body).Contains("-long"), "longest match, JSON escapes, punctuation and number in text");
    Check(filter.Filter("""{"input":"even demo\\u0040example inside a log"}"""u8.ToArray()).Matches == 1, "literal JSON source escape inside a tool result");
    if (!OperatingSystem.IsWindows())
    {
        var alias = Path.Combine(home, ".microsoft", "usersecrets", "linked-fixture");
        Directory.CreateSymbolicLink(alias, Path.GetDirectoryName(dotnet)!);
        ExpectFailure(() => SecretSources.Load([], true), "linked project fails closed");
        Directory.Delete(alias);
    }
    ExpectFailure(() => filter.Filter("""{"mask-me":"value"}"""u8.ToArray()), "block sensitive property name");
    ExpectFailure(() => new TextFilter(["input"]).Filter("""{"input":"hi"}"""u8.ToArray()),
        "Codex protocol exemptions do not apply in API-key mode");
    ExpectFailure(() => filter.Filter("""{"count":745311}"""u8.ToArray()), "block numeric token that would need a type change");

    var schema = filter.Filter("""
        {"tools":[{"type":"function","name":"send","parameters":{"type":"object","properties":{
            "attachments":{"type":"array","items":{"anyOf":[{"type":"object","properties":{
                "image_url":{"type":"string","description":"mask-me"} }}]}},
            "file_data":false,"input_audio":{"type":"string"}
        }}}],"input":"plain-pear"}
        """u8.ToArray());
    var filteredSchema = Encoding.UTF8.GetString(schema.Body);
    Check(schema.Matches == 2 && !filteredSchema.Contains("mask-me") && !filteredSchema.Contains("plain-pear") &&
        filteredSchema.Contains("\"file_data\":false"), "top-level tool parameter declarations still mask descriptions and input");
    ExpectFailure(() => filter.Filter("""
        {"tools":[{"type":"function","parameters":{"properties":{"mask-me":{"type":"string"}}}}]}
        """u8.ToArray()), "secret in a tool parameter name still blocks");
    ExpectFailure(() => filter.Filter("""
        {"tools":[{"type":"function","parameters":{"properties":{"attachments":{"default":{"file_data":"mask-me"}}}}}]}
        """u8.ToArray()), "real file data inside a tool descriptor is blocked");
    ExpectFailure(() => filter.Filter("""
        {"input":[{"type":"function_call_output","output":{"properties":{"image_url":{"type":"string"}}}}]}
        """u8.ToArray()), "tool outputs cannot declare safe schema fields");
    ExpectFailure(() => filter.Filter("""{"input":[{"type":"input_audio","input_audio":{"data":"mask-me"}}]}"""u8.ToArray()),
        "actual audio is still blocked");
    ExpectFailure(() => filter.Filter("""{"signature":"mask-me"}"""u8.ToArray()), "signed data cannot be rewritten");

    var transport = new RecordingHandler();
    using var upstream = new HttpClient(transport);
    Settings settings = new([], true, 0, false, false, false);
    await using var app = SecretMask.Program.Build(settings, upstream);
    await app.StartAsync();
    using var local = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri(app.Urls.Single()) };

    async Task<HttpResponseMessage> Call(string path, string body, Action<HttpRequestMessage>? change = null)
    {
        using var req = new HttpRequestMessage(HttpMethod.Post, path);
        req.Content = new StringContent(body, Encoding.UTF8, "application/json");
        if (path.StartsWith("/v1/messages", StringComparison.Ordinal))
        {
            req.Headers.Add("x-api-key", "anthropic-dummy");
            req.Headers.Add("anthropic-version", "2023-06-01");
            req.Headers.Add("anthropic-beta", "dummy-feature");
        }
        else req.Headers.Add("Authorization", "Bearer openai-dummy");
        change?.Invoke(req);
        return await local.SendAsync(req);
    }
    async Task Deny(string path, string body, int status, string name, Action<HttpRequestMessage>? change = null)
    {
        int before = transport.Calls;
        using var response = await Call(path, body, change);
        var error = await response.Content.ReadAsStringAsync();
        Check((int)response.StatusCode == status && before == transport.Calls && !error.Contains("plain-pear"), name);
    }
    const string responses = "/v1/responses";
    const string messages = "/v1/messages?beta=true";
    const string sample = """{"input":[{"type":"function_call_output","output":"pass;word! plain-pear redis-fake"}],"stream":true}""";
    using var first = await Call(responses, sample, req => req.Headers.Add("X-Private-Note", "plain-pear"));
    Check(first.StatusCode == HttpStatusCode.OK && transport.Body.Contains("[SECRET] [SECRET] [SECRET]") &&
        !transport.Body.Contains("plain-pear"), "tool output masked before upstream transport");
    Check(transport.Target == "https://api.openai.com/v1/responses" && transport.Auth == "Bearer openai-dummy" &&
        !transport.Headers.Contains("X-Private-Note"), "fixed OpenAI origin, caller authorization and header allowlist");
    Check(first.Content.Headers.ContentType?.MediaType == "text/event-stream" &&
        await first.Content.ReadAsStringAsync() == RecordingHandler.Sse, "SSE response passes through without unmasking");
    const string clean = """{ "messages": [{"content":"nothing private"}] }""";
    using var second = await Call(messages, clean);
    Check(second.IsSuccessStatusCode && transport.Target == "https://api.anthropic.com/v1/messages?beta=true" &&
        transport.Headers.Contains("dummy-feature") && transport.Auth == "anthropic-dummy" && transport.Body == clean,
        "Claude beta query, headers, and unchanged clean request");
    await Deny(messages, sample, 403, "Anthropic blocks a match by default");
    await Deny(responses, "{broken", 422, "invalid JSON never forwarded");
    await Deny(responses, """{"input":[{"type":"input_image","image_url":"example"}]}""", 422, "reject image payload");
    await Deny(responses, sample, 415, "reject compressed bytes", req => req.Content!.Headers.ContentEncoding.Add("zstd"));
    await Deny(responses, sample, 403, "reject browser origin", req => req.Headers.Add("Origin", "https://example.invalid"));
    await Deny(responses, sample, 401, "missing provider key", req => req.Headers.Remove("Authorization"));
    await Deny(responses, sample, 422, "secret in optional header", req => req.Headers.Add("OpenAI-Project", "plain-pear"));
    await Deny("/v1/files", sample, 404, "no arbitrary route");
    await Deny(responses + "?secret=plain-pear", sample, 404, "no arbitrary query");

    Put(aspire, """{"rotated":"new-value"}""");
    using var rotated = await Call("/v1/chat/completions", """{"messages":[{"content":"plain-pear new-value"}]}""");
    Check(rotated.IsSuccessStatusCode && transport.Body.Contains("[SECRET] [SECRET]"), "refresh and retain rotated values for chat history");
    Put(dotnet, "{");
    await Deny(responses, sample, 503, "unreadable index stops forwarding");
    Put(dotnet, """{"example":"refreshed-value"}""");
    File.Delete(aspire);
    await Deny(responses, sample, 503, "removed discovered file stops forwarding");
    await app.StopAsync();

    async Task Mode(Settings options, string route, int status, string expected, int calls, string name, bool stream = false)
    {
        var before = transport.Calls;
        await using var instance = SecretMask.Program.Build(options, upstream);
        await instance.StartAsync();
        using var client = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new Uri(instance.Urls.Single()) };
        client.DefaultRequestHeaders.Add("Authorization", "Bearer openai-dummy");
        client.DefaultRequestHeaders.Add("x-api-key", "anthropic-dummy");
        using var response = await client.PostAsJsonAsync(route, new { input = "refreshed-value", stream });
        string data = calls > 0 ? transport.Body : await response.Content.ReadAsStringAsync();
        Check((int)response.StatusCode == status && data.Contains(expected) && !data.Contains("refreshed-value") && transport.Calls == before + calls, name);
        await instance.StopAsync();
    }
    await Mode(settings with { Preview = true }, responses, 200, "\"decision\":\"mask\"", 0, "preview shows decision without forwarding");
    await Mode(settings with { Preview = true }, responses, 200, "response.completed", 0, "local Codex preview stream", true);
    await Mode(settings with { Block = true }, responses, 403, "detected", 0, "strict block mode");
    await Mode(settings with { MaskAnthropic = true }, "/v1/messages/count_tokens", 200, "[SECRET]", 1, "optional Anthropic masking");
    File.Delete(dotnet); // Start the dev container check with empty synthetic stores.
    StoreDiscoveryChecks.Run(home, Check);
    CodexToolChecks.Run(Check);
    ProtocolPolicyChecks.Run(Check);
    NumericPolicyChecks.Run(Check);
    SmartMatchingChecks.Run(home, Check);
    await SmartMatchingChecks.Routes(home, Check);
    CodexReplayChecks.Run(Check);
    await ChatGptChecks.Run(home, Check);
    await AgentHandoffChecks.Run(home, Check);
    await CacheRoutingChecks.Run(home, Check);
    if (OperatingSystem.IsMacOS())
    {
        // Rendering never bootstraps launchd or mutates a real login session.
        var script = Path.GetFullPath("../../../../scripts/macos.sh", AppContext.BaseDirectory);
        foreach (bool preview in new[] { true, false })
        {
            var start = new ProcessStartInfo("/bin/bash") { RedirectStandardOutput = true, UseShellExecute = false };
            start.Environment["HOME"] = Path.Combine(home, "Example & Demo");
            start.ArgumentList.Add(script);
            start.ArgumentList.Add("render-plist");
            if (preview) start.ArgumentList.Add("--preview");
            using var process = Process.Start(start)!;
            var plist = XDocument.Parse(await process.StandardOutput.ReadToEndAsync());
            await process.WaitForExitAsync();
            var entries = plist.Root!.Element("dict")!.Elements().Chunk(2).ToDictionary(x => x[0].Value, x => x[1]);
            var argv = entries["ProgramArguments"].Elements().Select(x => x.Value).ToArray();
            var root = Path.Combine(start.Environment["HOME"]!, "Library/Application Support/SecretMask");
            string[] tail = preview ? ["--preview", "--file", Path.Combine(root, "app/demo.json")] : ["--discover"];
            string[] wanted = [Path.Combine(root, "app/SecretMask.dll"), "--chatgpt", "--state-dir", Path.Combine(root, "state"),
                "--port", "5279", .. tail];
            Check(process.ExitCode == 0 && entries["RunAtLoad"].Name == "true" &&
                entries["Label"].Value == "local.secretmask.gateway" && argv.Skip(1).SequenceEqual(wanted),
                preview ? "login preview uses only the example file" : "live login opts into discovery");
        }
    }
    Console.WriteLine($"{passed} checks passed. No provider contacted.");
}
finally { Directory.Delete(home, true); }

internal sealed class RecordingHandler : HttpMessageHandler
{
    public const string Sse = "data: [SECRET]\n\ndata: [DONE]\n\n";
    public int Calls;
    public string Body = "", Target = "", Auth = "", Headers = "";
    protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        Calls++;
        Body = await request.Content!.ReadAsStringAsync(cancellationToken);
        Target = request.RequestUri!.AbsoluteUri;
        Auth = request.Headers.Authorization?.ToString() ?? request.Headers.GetValues("x-api-key").Single();
        Headers = request.Headers.ToString();
        return new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent(Sse, Encoding.UTF8, "text/event-stream")
        };
    }
}
