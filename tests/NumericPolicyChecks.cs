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
        Reject("API-key mode has no timestamp exception", Input(new { type = "message",
            internal_chat_message_metadata_passthrough = metadata }), codex: false);
    }
}
