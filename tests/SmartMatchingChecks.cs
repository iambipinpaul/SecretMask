using System.Net.Http.Json;
using System.Text.Json;
using SecretMask;

internal static class SmartMatchingChecks
{
    public static void Run(string home, Action<bool, string> check)
    {
        string file = Path.Combine(home, "smart.json");
        string other = Path.Combine(home, "strict.json");
        const string mode = """{"Display":{"Mode":"auto"}}""";
        File.WriteAllText(file, mode);
        Settings SettingsFor(string keys) => Settings.Parse(["--file", file, "--smart-keys", keys]);
        var settings = SettingsFor("Display:Mode,UI:Theme");
        static string Prompt(TextFilter filter, string input, bool codex = true)
        {
            var result = filter.Filter(JsonSerializer.SerializeToUtf8Bytes(new { input }), codex);
            using var request = JsonDocument.Parse(result.Body);
            return request.RootElement.GetProperty("input").GetString()!;
        }
        void Invalid(string label, params string[] args)
        {
            try { Settings.Parse(["--file", file, .. args]); }
            catch (ArgumentException) { check(true, label); return; }
            check(false, label);
        }
        Invalid("missing smart key argument", "--smart-keys");
        Invalid("empty smart key list", "--smart-keys", "");
        Invalid("no wildcard smart keys", "--smart-keys", "*");
        Invalid("empty path segment refused", "--smart-keys", "Display::Mode");
        Invalid("no values in smart key list", "--smart-keys", "Display:Mode=auto");
        Invalid("no duplicate smart keys", "--smart-keys", "Mode,Mode");
        Invalid("no repeated smart flag", "--smart-keys", "Mode", "--smart-keys", "Theme");
        Invalid("no empty key after comma", "--smart-keys", "Mode,");
        Invalid("no embedded whitespace in keys", "--smart-keys", "Mode\nTheme");
        Invalid("bounded key list", "--smart-keys", new string('a', 2049));

        var strict = new SecretIndex(Settings.Parse(["--file", file])).Refresh();
        check(Prompt(strict, "automatic automation") == "[SECRET]matic [SECRET]mation",
            "strict matching remains the default");
        check(Prompt(new SecretIndex(settings with { Block = true }).Refresh(), "automatic") == "[SECRET]matic",
            "block mode always scans strictly");
        foreach (var key in new[] { "Mode", "display:mode", "Other:Mode" })
            check(Prompt(new SecretIndex(SettingsFor(key)).Refresh(), "automatic") == "[SECRET]matic",
                "a nonmatching exact path stays strict for " + key);

        var filter = new SecretIndex(settings).Refresh();
        check(Prompt(filter, "automatic automation automatically") == "automatic automation automatically",
            "smart matching keeps ordinary words intact");
        check(Prompt(filter, "auto password=auto token: auto 'auto' Bearer auto \"auto\"") ==
            "[SECRET] password=[SECRET] token: [SECRET] '[SECRET]' Bearer [SECRET] \"[SECRET]\"",
            "standalone values and assignments stay masked");
        check(Prompt(filter, "auto1 1auto _auto_ auto/auto авто: auto 🐝auto") ==
            "[SECRET]1 1[SECRET] _[SECRET]_ [SECRET]/[SECRET] авто: [SECRET] 🐝[SECRET]",
            "numeric, punctuation and Unicode neighbors stay strict");
        check(Prompt(filter, "automatic auto automation auto") == "automatic [SECRET] automation [SECRET]",
            "final validation retains word exceptions without missing later matches");
        check(Prompt(filter, "xautoY 42 auto-é") == "xautoY 42 [SECRET]-é",
            "only adjacent ASCII letters qualify for a word exception");
        check(filter.Contains("automatic"), "non-prose checks stay strict");
        check(Prompt(filter, "automatic auto", codex: false) == "automatic [SECRET]", "API-key Responses prose");
        var raw = """{"input":"automatic automation"}"""u8.ToArray();
        check(filter.Filter(raw, true).Body.SequenceEqual(raw), "no-op filtering keeps original bytes");
        check(filter.Filter(raw, true, allowSmart: false).Matches == 2, "a strict route overrides smart rules");

        var chat = """{"messages":[{"role":"user","content":"automatic auto"},{"role":"assistant","content":[{"type":"text","text":"automation"}]},{"role":"tool","content":[{"type":"text","text":"automatic"}]}]}"""u8.ToArray();
        using var messages = JsonDocument.Parse(filter.Filter(chat).Body);
        var list = messages.RootElement.GetProperty("messages");
        check(list[0].GetProperty("content").ValueEquals("automatic [SECRET]") &&
            list[1].GetProperty("content")[0].GetProperty("text").ValueEquals("automation") &&
            list[2].GetProperty("content")[0].GetProperty("text").ValueEquals("[SECRET]matic"),
            "chat text supports smart matching while nested tool messages stay strict");

        foreach (string credential in new[] { "Password", "Api_Key", "AccessToken", "Client-Secret", "Nested:Pin", "ConnectionStrings:Db", "Authorization" })
        {
            File.WriteAllText(file, JsonSerializer.Serialize(new Dictionary<string, string> { [credential] = "auto" }));
            check(Prompt(new SecretIndex(SettingsFor(credential)).Refresh(), "automatic") == "[SECRET]matic",
                "selected credential key stays strict for " + credential);
        }
        foreach (string value in new[] { "ab", "abcd", "AUTO", "1438", "short-password", "q!z", "☃" })
        {
            File.WriteAllText(file, JsonSerializer.Serialize(new { Display = new { Mode = value } }));
            check(Prompt(new SecretIndex(settings).Refresh(), "x" + value + "z") == "x[SECRET]z",
                "non-public values in a selected setting remain strict");
        }
        File.WriteAllText(file, """{"Display:Mode":[{"Mode":"auto"},1438,"low"]}""");
        check(Prompt(new SecretIndex(settings).Refresh(), "automatic A1438B lower") == "[SECRET]matic A[SECRET]B [SECRET]er",
            "arrays and numeric PINs never inherit smart matching");
        File.WriteAllText(file, """{"Display:Mode":"au\u0074o","UI":{"Theme":"dark"}}""");
        check(Prompt(new SecretIndex(settings).Refresh(), @"automation darkness auto dark au\u0074omatic") ==
            "automation darkness [SECRET] [SECRET] [SECRET]matic", "nested and flattened keys support literal and escaped spellings");

        File.WriteAllText(file, mode);
        foreach (string source in new[] {
            """{"Unselected":"auto"}""", """{"Password":"auto"}""", """{"Connection":"Host=db;Password=auto"}""",
            """{"Url":"https://fixture:a%75to@example.invalid"}""", """{"Cache":"localhost,password=auto"}""" })
        {
            File.WriteAllText(other, source);
            foreach (var files in new[] { new[] { file, other }, new[] { other, file } })
                check(Prompt(new SecretIndex(settings with { Files = files }).Refresh(), "automatic") == "[SECRET]matic",
                    "strict source or extracted credential wins in either file order");
        }

        var rotating = new SecretIndex(settings);
        var before = rotating.Refresh();
        File.WriteAllText(file, """{"Display:Mode":"auto","Password":"auto"}""");
        check(Prompt(rotating.Refresh(), "automatic") == "[SECRET]matic", "new credential promotes an existing smart value");
        File.WriteAllText(file, """{"Display:Mode":"low","Password":"synthetic-password"}""");
        check(Prompt(rotating.Refresh(), "automatic lower low synthetic-password") == "[SECRET]matic lower [SECRET] [SECRET]",
            "rotation retains strict history and applies new smart settings");
        check(Prompt(before, "automatic") == "automatic", "refresh leaves in-flight snapshots immutable");
        File.WriteAllText(file, mode);
        check(Prompt(rotating.Refresh(), "automatic") == "[SECRET]matic", "strict history cannot be downgraded before restart");

        foreach (var (secret, expected) in new[] {
            ("auto", "[SECRET]matic"), ("automatic", "[SECRET]"), ("aut", "[SECRET]omatic"),
            ("utom", "a[SECRET]atic"), ("tomatic", "au[SECRET]"), ("matic", "[SECRET][SECRET]") })
        {
            File.WriteAllText(other, JsonSerializer.Serialize(new { Password = secret }));
            var mixed = new SecretIndex(settings with { Files = [file, other] }).Refresh();
            check(Prompt(mixed, "automatic") == expected, "smart word never hides an overlapping strict value");
        }

        var samples = Enumerable.Range(0, 512).Select(i => i % 2 == 0 ? "automatic auto" : "automation token:auto");
        Parallel.ForEach(samples, text =>
        {
            var result = Prompt(filter, text);
            if (result != (text.StartsWith("automatic", StringComparison.Ordinal) ? "automatic [SECRET]" : "automation token:[SECRET]"))
                throw new Exception("Unexpected concurrent masking result.");
        });
        check(true, "512 parallel requests preserve independent smart and strict decisions");
    }

    public static async Task Routes(string home, Action<bool, string> check)
    {
        var file = Path.Combine(home, "smart-routes.json");
        File.WriteAllText(file, """{"Display:Mode":"auto","Password":"fake-credentials"}""");
        var settings = Settings.Parse(["--file", file, "--smart-keys", "Display:Mode"]) with { Port = 0 };
        var mock = new RecordingHandler();
        using var upstream = new HttpClient(mock);
        foreach (var (route, config, blocked) in new[]
        {
            ("/v1/chat/completions", settings, false),
            ("/v1/chat/completions", settings with { Block = true }, true),
            ("/v1/messages", settings, true),
            ("/v1/messages/count_tokens", settings, true),
            ("/v1/messages", settings with { MaskAnthropic = true }, false)
        })
        {
            await using var app = SecretMask.Program.Build(config, upstream);
            await app.StartAsync();
            using var client = new HttpClient(new HttpClientHandler { UseProxy = false }) { BaseAddress = new(app.Urls.Single()) };
            if (route.StartsWith("/v1/messages", StringComparison.Ordinal))
                client.DefaultRequestHeaders.Add("x-api-key", "dummy-api-token");
            else client.DefaultRequestHeaders.Add("Authorization", "Bearer dummy-api-token");
            int before = mock.Calls;
            var text = blocked ? "automatic" : "automatic auto fake-credentials";
            using var response = await client.PostAsJsonAsync(route, new { messages = new[] { new { role = "user", content = text } } });
            if (blocked)
                check((int)response.StatusCode == 403 && mock.Calls == before, "smart keys cannot relax blocking on " + route);
            else
                check(response.IsSuccessStatusCode && mock.Calls == before + 1 &&
                    mock.Body == """{"messages":[{"role":"user","content":"automatic [SECRET] [SECRET]"}]}""",
                    "masked message reaches the mock on " + route);
            await app.StopAsync();
        }
    }
}
