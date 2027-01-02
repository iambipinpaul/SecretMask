using System.Text;
using System.Text.Json;
using SecretMask;

internal static class NumericPolicyChecks
{
    public static void Run(Action<bool, string> check)
    {
        var filter = new TextFilter(["4", "fixture-password"]);
        static byte[] Body(object value) => JsonSerializer.SerializeToUtf8Bytes(value);
        static byte[] Input(params object[] items) => Body(new { input = items });
        static object Call(string name, string arguments) =>
            new { type = "function_call", call_id = "call_safe", name, arguments };
        static string Args(Filtered result)
        {
            using var doc = JsonDocument.Parse(result.Body);
            return doc.RootElement.GetProperty("input")[0].GetProperty("arguments").GetString()!;
        }
        void Reject(string label, byte[] body, bool codex = true, Rejection reason = Rejection.NumericValue)
        {
            try { filter.Filter(body, codex); }
            catch (UnsafePayload e) when (e.Reason == reason) { check(true, label); return; }
            check(false, label);
        }

        const string wait = """{"cell_id":"job","yield_time_ms":45000,"max_tokens":17}""";
        var replay = Input(Call("wait", wait),
            new { type = "function_call_output", call_id = "call_safe", output = "exit 4 fixture-password" });
        var filtered = filter.Filter(replay, codex: true);
        using var payload = JsonDocument.Parse(filtered.Body);
        check(filtered.Matches == 3 && Args(filtered) == """{"cell_id":"job","max_tokens":17}""" &&
            payload.RootElement.GetProperty("input")[1].GetProperty("output").ValueEquals("exit [SECRET] [SECRET]"),
            "wait replay omits only the matching timer and still masks tool output");
        check(filter.Filter(filtered.Body, codex: true).Matches == 0, "replaying sanitized history is stable");
        check(new TextFilter(["45000"]).Filter(replay, codex: true).Body.AsSpan().IndexOf("45000"u8) < 0,
            "an entire protected timeout is never sent");
        var clean = Input(Call("wait", wait.Replace("45000", "15000")));
        check(filter.Filter(clean, codex: true).Body.SequenceEqual(clean), "clean history stays byte-identical");

        // A one-digit store entry can collide with almost any long-running session.
        foreach (char digit in "0123456789")
        {
            var single = new TextFilter([digit.ToString()]);
            var args = JsonSerializer.Serialize(new { cell_id = "job", yield_time_ms = 10000 + digit - '0',
                max_tokens = 100 + digit - '0' });
            var result = single.Filter(Input(Call("wait", args)), codex: true);
            check(result.Matches == 2 && Args(result) == """{"cell_id":"job"}""",
                $"both controls omitted for digit {digit}");
        }
        foreach (int timeout in new[] { 1, 1000, 10000, 30000, 60000, 120000, 300000 })
        {
            var args = JsonSerializer.Serialize(new { cell_id = "job", yield_time_ms = timeout });
            var exact = new TextFilter([JsonSerializer.Serialize(timeout)]);
            check(Args(exact.Filter(Input(Call("wait", args)), codex: true)) == """{"cell_id":"job"}""",
                $"exact timer match removed at {timeout} ms");
        }
        var zero = new TextFilter(["0"]);
        var poll = Input(Call("write_stdin", """{"session_id":123,"yield_time_ms":0}"""));
        check(Args(zero.Filter(poll, codex: true)) == """{"session_id":123}""", "zero-delay poll");
        var overlapping = new TextFilter(["4", "45", "450", "45000", "fixture-password"]);
        var combined = overlapping.Filter(replay, codex: true);
        check(combined.Matches == 3 && !Encoding.UTF8.GetString(combined.Body).Contains('4'),
            "overlapping literals cannot restore an omitted value");

        foreach (var (name, args, expected) in new[]
        {
            ("functions.wait", """{"cell_id":"job","max_tokens":4}""", """{"cell_id":"job"}"""),
            ("wait", """{"ids":["job"],"timeout_ms":14000}""", """{"ids":["job"]}"""),
            ("wait_agent", """{"timeout_ms":4000}""", "{}"),
            ("exec_command", """{"cmd":"echo 4","yield_time_ms":4000,"max_output_tokens":400}""", """{"cmd":"echo [SECRET]"}"""),
            ("write_stdin", """{"session_id":101,"yield_time_ms":4,"max_output_tokens":40}""", """{"session_id":101}"""),
            ("shell_command", """{"command":"pwd","timeout_ms":4000}""", """{"command":"pwd"}"""),
            ("shell", """{"command":["pwd"],"timeout_ms":4000}""", """{"command":["pwd"]}"""),
            ("wait", """{"cell_id":"job","yield_time_\u006ds":4,"note":"\u0034"}""", """{"cell_id":"job","note":"[SECRET]"}""")
        })
        {
            var result = filter.Filter(Input(Call(name, args)), codex: true);
            check(Args(result) == expected, $"only optional matching controls omitted for {name} ({expected})");
        }
        var namespaced = new { type = "function_call", @namespace = "functions", name = "wait", arguments = wait };
        check(filter.Filter(Input(namespaced), codex: true).Matches == 1, "explicit functions namespace");
        ReplayChecks(check);
        var metadata = new { create_time = 1730000000.452, note = "4", duration = 1 };
        foreach (string type in new[] { "message", "reasoning", "function_call", "function_call_output",
            "custom_tool_call", "custom_tool_call_output" })
        {
            var result = filter.Filter(Input(new { type, internal_chat_message_metadata_passthrough = metadata }), codex: true);
            using var doc = JsonDocument.Parse(result.Body);
            var entry = doc.RootElement.GetProperty("input")[0].GetProperty("internal_chat_message_metadata_passthrough");
            check(result.Matches == 2 && !entry.TryGetProperty("create_time", out _) &&
                entry.GetProperty("note").ValueEquals("[SECRET]") && entry.GetProperty("duration").GetInt32() == 1,
                $"optional {type} creation time removed without losing sibling protection");
        }

        foreach (string number in new[] { "4", "-4", "1438", "0.4", "4.00", "4e+1", "1E-4", "184467440737095516161" })
            Reject($"numeric data stays protected ({number})", Encoding.UTF8.GetBytes("""{"input":"ok","pin":""" + number + "}"));
        foreach (string invalid in new[] { "-4", "4.0", "4e0", "400000", "4294967296", "[4]", """{"nested":4}""" })
            Reject($"unrecognized wait value {invalid}", Input(Call("wait", wait.Replace("45000", invalid))));
        foreach (var (name, args) in new[]
        {
            ("mcp__example__wait", wait), ("Wait", wait), ("wait", """{"yield_time_ms":4}"""),
            ("wait", """{"cell_id":"job","data":{"yield_time_ms":4}}"""),
            ("wait", """{"cell_id":"job","list":[{"yield_time_ms":4}]}"""),
            ("wait", "[" + wait + "]"), ("wait", wait.Replace("max_tokens\":17", "pin\":4")),
            ("write_stdin", """{"session_id":4,"max_output_tokens":40}"""),
            ("shell_command", """{"command":"pwd","max_tokens":4}"""),
            ("exec_command", """{"cmd":"pwd","credentials":{"pin":4}}""")
        })
            Reject($"protected data in {name} {args}", Input(Call(name, args)));
        Reject("duplicate controls", Input(Call("wait", wait.Replace("45000", """4,"yield_time_ms":1"""))),
            reason: Rejection.AmbiguousItem);
        Reject("other namespace", Input(namespaced with { @namespace = "third_party" }));
        Reject("non-string namespace", Input(new { type = "function_call", @namespace = 1, name = "wait", arguments = wait }));
        Reject("non-function item", Input(namespaced with { type = "tool_search_call" }));
        Reject("object-valued arguments", Input(new { type = "function_call", name = "wait",
            arguments = new { cell_id = "job", yield_time_ms = 4 } }));
        Reject("output cannot imitate input metadata", Input(new { type = "function_call_output",
            output = new { internal_chat_message_metadata_passthrough = metadata } }));
        Reject("unsupported item metadata", Input(new { type = "unknown", internal_chat_message_metadata_passthrough = metadata }));
        Reject("sibling metadata PIN", Input(new { type = "message",
            internal_chat_message_metadata_passthrough = new { create_time = 400000000, pin = 4 } }));
        Reject("nested metadata", Input(new { type = "message",
            internal_chat_message_metadata_passthrough = new { other = metadata } }));
        Reject("invalid timestamp", Input(new { type = "message",
            internal_chat_message_metadata_passthrough = new { create_time = -4 } }));
        Reject("client data cannot claim item metadata", Body(new { client_metadata = metadata }));
        Reject("protected number in an array", Body(new { input = new[] { 1, 2, 4 } }));
        Reject("protected property name", Input(Call("wait", """{"cell_id":"job","4":1,"yield_time_ms":4}""")),
            reason: Rejection.PropertyName);
        Reject("required ID in tool result", Input(new { type = "function_call_output", output = new { id = 4 } }));
        Reject("tool schema default", Body(new { tools = new[] { new { type = "function", parameters = new { @default = 4 } } } }));
        Reject("root token budget", Body(new { input = "ok", max_output_tokens = 400 }));
        Reject("local action", Input(new { type = "local_shell_call", action = new { timeout_ms = 400 } }));
        Reject("ordinary JSON has no timestamp exception", Input(new { type = "message",
            internal_chat_message_metadata_passthrough = metadata }), codex: false);
    }

    static void ReplayChecks(Action<bool, string> check)
    {
        var filter = new TextFilter(["4", "demo-password"]);
        static byte[] Input(object item) => JsonSerializer.SerializeToUtf8Bytes(new { input = new[] { item } });
        static byte[] Call(string ns, string name, string arguments) =>
            Input(new { type = "function_call", @namespace = ns, name, arguments, call_id = "call_example" });
        static string Arguments(Filtered result)
        {
            using var doc = JsonDocument.Parse(result.Body);
            return doc.RootElement.GetProperty("input")[0].GetProperty("arguments").GetString()!;
        }
        void Blocked(string label, byte[] input)
        {
            try { filter.Filter(input, codex: true); }
            catch (UnsafePayload e) when (e.Reason == Rejection.NumericValue) { check(true, label); return; }
            check(false, label);
        }

        const string timer = """{"timeout_ms":45000}""";
        const string targets = """{"targets":["job"],"timeout_ms":45000}""";
        foreach (var (ns, name, args, expected) in new[]
        {
            ("collaboration", "wait_agent", timer, "{}"),
            ("multi_agent_v1", "wait_agent", targets, """{"targets":["job"]}"""),
            ("", "wait", """{"cell_id":"job","yield_time_ms":45000}""", """{"cell_id":"job"}"""),
            ("functions", "exec_command", """{"cmd":"pwd","timeout_ms":45000}""", """{"cmd":"pwd"}"""),
            ("codex_tui", "wait_threads", """{"targets":[{"threadId":"job"}],"timeoutMs":45000}""",
                """{"targets":[{"threadId":"job"}]}"""),
            ("codex_tui", "list_threads", """{"limit":4}""", "{}"),
            ("codex_tui", "list_archived_threads", """{"limit":4}""", "{}"),
            ("codex_tui", "read_thread", """{"threadId":"job","turnLimit":4,"maxOutputCharsPerItem":100}""",
                """{"threadId":"job","maxOutputCharsPerItem":100}"""),
            ("history", "list_windows", """{"limit":4}""", "{}"),
            ("history", "list_items", """{"max_chars_per_item":400}""", "{}"),
            ("history", "read_item", """{"item_id":"item","window_id":"win","limit_chars":400}""",
                """{"item_id":"item","window_id":"win"}"""),
            ("history", "search_contents", """{"query":"hello","limit":4}""", """{"query":"hello"}"""),
            ("notes", "search_contents", """{"query":"x","max_files":4}""", """{"query":"x"}"""),
            ("notes", "read_file", """{"path":"log","start_line":4,"stop_line":10}""", """{"path":"log","stop_line":10}"""),
            ("notes", "list_files_by_prefix", """{"max_results":4}""", "{}"),
            ("memories", "list", """{"max_results":4}""", "{}"),
            ("memories", "search", """{"queries":["hello"],"context_lines":4}""", """{"queries":["hello"]}"""),
            ("memories", "read", """{"path":"note","max_lines":4}""", """{"path":"note"}""")
        })
        {
            var body = Call(ns, name, args);
            var result = filter.Filter(body, codex: true);
            check(result.Matches == 1 && Arguments(result) == expected &&
                filter.Filter(result.Body, codex: true).Body.SequenceEqual(result.Body),
                $"omit one matching history control and keep replay stable for {ns}.{name}");
            var clean = Call(ns, name, args.Replace('4', '5'));
            check(filter.Filter(clean, codex: true).Body.SequenceEqual(clean), $"unchanged clean replay for {ns}.{name}");
        }

        var exact = new TextFilter(["45000"]);
        var dotted = Input(new { type = "function_call", name = "collaboration.wait_agent", arguments = timer });
        check(Arguments(filter.Filter(dotted, codex: true)) == "{}", "dotted collaboration replay");
        check(Arguments(exact.Filter(Call("collaboration", "wait_agent", timer), codex: true)) == "{}",
            "even an exact match is removed from the timer");
        var mixed = Input(new { type = "message", role = "user", content = "45000" });
        check(Encoding.UTF8.GetString(exact.Filter(mixed, codex: true).Body).Contains("\"[SECRET]\""),
            "standalone digits in a prompt are still protected");
        var command = Call("functions", "exec_command", """{"cmd":"echo 4 demo-password","timeout_ms":45000}""");
        check(Arguments(filter.Filter(command, codex: true)) == """{"cmd":"echo [SECRET] [SECRET]"}""",
            "timeout removal does not skip command masking");

        foreach (var (ns, name, args) in new[]
        {
            ("collaboration", "wait_agent", """{"timeout_ms":45000,"pin":4}"""),
            ("collaboration", "wait_agent", """{"data":{"timeout_ms":45000}}"""),
            ("collaboration", "wait_agent", """{"timeout_ms":-4}"""),
            ("collaboration", "wait_agent", """{"timeout_ms":4.5}"""),
            ("multi_agent_v1", "wait_agent", timer),
            ("multi_agent_v1", "wait_agent", """{"targets":[],"timeout_ms":45000}"""),
            ("multi_agent_v1", "wait_agent", """{"targets":[true],"timeout_ms":45000}"""),
            ("collaboration", "send_message", timer),
            ("Collaboration", "wait_agent", timer),
            ("mcp__untrusted", "wait_agent", timer),
            ("custom", "wait_agent", timer),
            ("functions", "exec_command", timer),
            ("goals", "create_goal", """{"objective":"work","token_budget":4}"""),
            ("clock", "sleep", """{"duration_ms":4}"""),
            ("mcp__cua_repl", "js", """{"code":"undefined","timeout_ms":45000}"""),
            ("mcp__node_repl", "js", """{"code":"undefined","timeout_ms":45000}"""),
            ("codex_settings", "update", """{"max_concurrent_subagents":4}"""),
            ("image_gen", "imagegen", """{"prompt":"x","num_last_images_to_include":4}"""),
            ("web", "run", """{"open":[{"ref_id":"page","lineno":4}]}"""),
            ("codex_tui", "read_thread", """{"turnLimit":4}"""),
            ("codex_tui", "read_thread", """{"threadId":"job","turnLimit":14}"""),
            ("codex_tui", "list_threads", """{"limit":54}"""),
            ("codex_tui", "wait_threads", """{"targets":[{"threadId":"job"}],"timeoutMs":140000}"""),
            ("codex_tui", "wait_threads", """{"targets":[{}],"timeoutMs":4}"""),
            ("memories", "read", """{"path":"note","pin":4}"""),
            ("history", "read_item", """{"limit_chars":4}""")
        })
            Blocked($"protected argument in {ns}.{name}", Call(ns, name, args));

        static byte[] Search(string execution, object arguments) =>
            Input(new { type = "tool_search_call", execution, call_id = "call_example", arguments });
        var search = Search("client", new { query = "demo-password", limit = 4 });
        var cleaned = filter.Filter(search, codex: true);
        using var parsed = JsonDocument.Parse(cleaned.Body);
        check(cleaned.Matches == 2 && parsed.RootElement.GetProperty("input")[0].GetProperty("arguments")
            .GetRawText() == """{"query":"[SECRET]"}""", "client search omits only its optional result limit");
        Blocked("server search", Search("server", new { query = "test", limit = 4 }));
        Blocked("search without required query", Search("client", new { limit = 4 }));
        Blocked("search nested data", Search("client", new { query = "test", data = new { limit = 4 } }));
        Blocked("search sibling PIN", Search("client", new { query = "test", limit = 4, pin = 4 }));
        var custom = new TextFilter(["4"], agentNamespace: "custom");
        check(Arguments(custom.Filter(Call("custom", "wait_agent", timer), codex: true)) == "{}",
            "configured V2 alias only omits the wait timeout");
        foreach (var invalid in new[] { "", "--help", "functions", "multi_agent_v1", "mcp__agent", "MCP__agent",
            "a.b", "a b", new string('a', 65) })
        {
            try { Settings.Parse(["--chatgpt", "--state-dir", ".", "--discover", "--agent-namespace", invalid]); }
            catch (ArgumentException) { check(true, "reject invalid or reserved agent namespace"); continue; }
            check(false, "accepted a reserved agent namespace");
        }
        foreach (var bad in new[] { Call("custom", "exec_command", """{"cmd":"pwd","timeout_ms":45000}"""),
            Call("custom", "wait_agent", """{"timeout_ms":45000,"pin":4}"""),
            Call("collaboration", "wait_agent", """{"timeout_ms":45000,"other":"not a wait"}""") })
        {
            try { custom.Filter(bad, codex: true); }
            catch (UnsafePayload e) when (e.Reason == Rejection.NumericValue) { check(true, "strict alias scope"); continue; }
            check(false, "unexpected authorization by alias");
        }
    }
}
