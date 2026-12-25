using System.Text;
using System.Text.Json;
using SecretMask;

internal static class ProtocolPolicyChecks
{
    public static void Run(Action<bool, string> check)
    {
        const string pin = "1438", password = "fictional-$ecret";
        const string uuid = "0195a6ce-12d7-7bc3-8151-4191438adabc";
        const string reference = "call_1438" + "abcdefabcdefabcdefabcdefabcd";
        var filter = new TextFilter([pin, password, "auto", "prio", "flex", "astr", "low"]);
        static byte[] Body(object value) => JsonSerializer.SerializeToUtf8Bytes(value);
        static byte[] Input(params object[] items) => Body(new { input = items });
        static byte[] Raw(string value) => Encoding.UTF8.GetBytes(value);
        void Block(string label, byte[] data, TextFilter? policy = null)
        {
            try { (policy ?? filter).Filter(data, codex: true); }
            catch (UnsafePayload) { check(true, label); return; }
            check(false, label);
        }

        // The same string has different meanings at different paths.
        foreach (string tier in new[] { "flex", "priority", "auto" })
        {
            var data = Body(new { service_tier = tier, model = "gpt-6.3-astra",
                input = new object[] {
                    new { type = "message", role = "user", content = "flex prio auto astr 1438" },
                    new { type = "function_call_output", output = new { service_tier = tier, id = "amsg_" + uuid } }
                } });
            using var doc = JsonDocument.Parse(filter.Filter(data, codex: true).Body);
            var root = doc.RootElement;
            var result = root.GetProperty("input")[1].GetProperty("output");
            check(root.GetProperty("service_tier").ValueEquals(tier) && root.GetProperty("model").ValueEquals("gpt-6.3-astra") &&
                root.GetProperty("input")[0].GetProperty("content").ValueEquals("[SECRET] [SECRET] [SECRET] [SECRET] [SECRET]") &&
                result.GetProperty("service_tier").GetString()!.Contains("[SECRET]") &&
                result.GetProperty("id").GetString()!.Contains("[SECRET]"), $"tier {tier} and model survive only at the request root");
        }
        Block("long protected tier", Body(new { service_tier = "priority" }), new TextFilter(["prio", "prior"]));
        Block("unknown tier with short match", Body(new { service_tier = "flexible" }));
        Block("unknown model cannot borrow a catalog prefix", Body(new { model = "gpt-6.3-astra-1438" }));
        Block("full catalog slug protected", Body(new { model = "gpt-6.3-astra" }), new TextFilter(["gpt-6.3-astra"]));
        Block("overlapping long match overrides catalog slug", Body(new { model = "gpt-6.3-astra" }), new TextFilter(["astr", "astra"]));
        Block("tool name cannot be silently rewritten", Body(new { tools = new[] { new { type = "function", name = "read_1438" } } }));
        Block("secret in a planned shell action", Input(new { type = "local_shell_call", action = new { command = new[] { "echo", pin } } }));
        Block("unknown call reference carrying a PIN", Input(new { type = "new_tool", call_id = reference }));
        Block("unexpected item cannot claim optional msg ID", Input(new { type = "new_tool", id = "msg_" + pin }));
        Block("malformed ID object", Input(new { type = "agent_message", id = new { text = pin } }));
        Block("nested input array cannot claim protocol controls", Body(new { input = new[] { new[] { new { type = "agent_message", id = "amsg_" + uuid } } } }));
        Block("ambiguous escaped request property", Raw("""{"input":[],"\u0069nput":[{"type":"agent_message","id":"amsg_invalid"}]}"""));
        Block("duplicate service tiers", Raw("""{"service_tier":"flex","service_tier":"priority"}"""));
        Block("overlapping longer UUID secret", Input(new { type = "agent_message", id = "amsg_" + uuid }),
            new TextFilter(["1438", "1438a"]));
        Block("unknown item carrying valid ID syntax", Input(new { type = "new_tool", id = "amsg_" + uuid }));
        Block("unsupported image generation payload", Input(new { type = "image_generation_call", result = "opaque" }));
        Block("matching encrypted tool arguments", Input(new { type = "function_call", encrypted_function_args = new[] { password } }));
        Block("matching encrypted agent content", Input(new { type = "agent_message", id = "amsg_" + uuid,
            content = new[] { new { type = "encrypted_content", encrypted_content = password } } }));
        Block("duplicate escaped agent field", Raw("""{"input":[{"type":"agent_message","id":"a","\u0069d":"b"}]}"""));
        Block("secret in service tier object", Body(new { service_tier = new { text = pin } }));
        Block("tool namespace cannot be renamed", Input(new { type = "function_call", @namespace = "tools_" + pin }));
        Block("sensitive metadata field with invalid type", Body(new { client_metadata = new { auto = new { text = password } } }));
        var future = Input(new { type = "unlisted_item", id = "future_example", content = "ordinary" });
        check(filter.Filter(future, codex: true).Body.SequenceEqual(future), "unknown clean item passes without exemptions");
        var phases = new TextFilter(["part", "comp", "clie"]);
        var statuses = Input(new { type = "message", phase = "partial_answer", content = "part" },
            new { type = "tool_search_call", status = "completed", execution = "client", call_id = (string?)null });
        using var statusBody = JsonDocument.Parse(phases.Filter(statuses, codex: true).Body);
        var fields = statusBody.RootElement.GetProperty("input");
        check(fields[0].GetProperty("phase").ValueEquals("partial_answer") && fields[0].GetProperty("content").ValueEquals("[SECRET]") &&
            fields[1].GetProperty("status").ValueEquals("completed") && fields[1].GetProperty("execution").ValueEquals("client") &&
            fields[1].GetProperty("call_id").ValueKind == JsonValueKind.Null, "message phase, search controls and nullable call reference");

        // Test each ID family in a mixed request. One unexpected pair should stop the whole request.
        var hex = pin + new string('a', 46);
        var families = new (string Type, string Prefix, string Tail, bool Call)[]
        {
            ("agent_message", "amsg_", uuid, false), ("additional_tools", "at_", uuid, false),
            ("local_shell_call", "lsh_", hex, true), ("tool_search_call", "tsc_", hex, true),
            ("tool_search_output", "tso_", uuid, true), ("tool_search_output", "tso_", hex, true),
            ("function_call", "fc_", hex, true), ("custom_tool_call", "ctc_", hex, true),
            ("function_call_output", "fco_", uuid, true), ("custom_tool_call_output", "ctco_", uuid, true),
            ("reasoning", "rs_", hex, false), ("web_search_call", "ws_", hex, false),
            ("file_search_call", "fs_", hex, false), ("compaction", "cmp_", hex, false),
            ("context_compaction", "cmp_", hex, false)
        };
        foreach (var (kind, prefix, suffix, call) in families)
        {
            var id = prefix + suffix;
            var data = Input(new { type = kind, id, call_id = call ? reference : null });
            check(filter.Filter(data, codex: true).Body.SequenceEqual(data), $"{kind} preserves valid matching {prefix} ID");
            Block($"{kind} never permits a stored entire ID", data, new TextFilter([id]));
            Block($"{kind} rejects wrong prefix", Input(new { type = kind, id = "fake_" + suffix }));
            Block($"{kind} rejects damaged shape", Input(new { type = kind, id = id + "!" }));
            Block($"{kind} rejects matching fake call reference", Input(new { type = kind, id, call_id = "call_" + pin }));
        }

        // Make every generated UUID collide with a synthetic PIN, rather than relying on chance.
        var history = Enumerable.Range(0, 500).Select(i => new
        {
            type = "agent_message", id = $"amsg_0195a6ce-12d7-7bc3-8151-1438{i:x8}",
            author = "worker", recipient = "parent", content = new[] { new { type = "input_text", text = pin + " " + password } }
        }).ToArray();
        byte[] batch = Body(new { input = history });
        var masked = filter.Filter(batch, codex: true);
        using var messages = JsonDocument.Parse(masked.Body);
        var entries = messages.RootElement.GetProperty("input").EnumerateArray();
        check(masked.Matches == 1000 && entries.Select(x => x.GetProperty("id").GetString()).SequenceEqual(history.Select(x => x.id)) &&
            entries.All(x => x.GetProperty("content")[0].GetProperty("text").ValueEquals("[SECRET] [SECRET]")),
            "500 colliding UUIDs stay intact while every short PIN and password in agent content is masked");
        check(filter.Filter(masked.Body, codex: true).Body.SequenceEqual(masked.Body), "replaying all 500 results is stable");
        check(filter.Filter(batch, codex: false).Matches == 1500, "the API-key path receives no ID exemptions");
        foreach (string literal in new[] { "1", "14", "143", "1438" })
        {
            var shortFilter = new TextFilter([literal]);
            var data = Input(new { type = "agent_message", id = "amsg_" + uuid, content = literal },
                new { type = "message", role = "user", content = "pin=" + literal },
                new { type = "function_call_output", output = literal });
            using var exact = JsonDocument.Parse(shortFilter.Filter(data, codex: true).Body);
            var messagesIn = exact.RootElement.GetProperty("input");
            check(messagesIn[0].GetProperty("id").ValueEquals("amsg_" + uuid) &&
                messagesIn[0].GetProperty("content").ValueEquals("[SECRET]") &&
                messagesIn[1].GetProperty("content").ValueEquals("pin=[SECRET]") &&
                messagesIn[2].GetProperty("output").ValueEquals("[SECRET]"),
                $"{literal.Length}-digit secrets remain protected in all three content paths");
        }

        var secretInArgs = Input(new { type = "function_call", name = "example", arguments = """{"value":"14\u00338"}""" });
        using var args = JsonDocument.Parse(filter.Filter(secretInArgs, codex: true).Body);
        using var inner = JsonDocument.Parse(args.RootElement.GetProperty("input")[0].GetProperty("arguments").GetString()!);
        check(inner.RootElement.GetProperty("value").ValueEquals("[SECRET]"), "escaped PIN inside JSON tool arguments is masked");
        Block("numeric PIN in serialized arguments", Input(new { type = "function_call", arguments = """{"code":1438}""" }));
        Block("escaped key inside JSON tool arguments", Input(new { type = "function_call", arguments = """{"14\u00338":true}""" }));
        Block("duplicate escaped argument", Input(new { type = "function_call", arguments = """{"code":"1438","\u0063ode":"ok"}""" }));
        Block("malformed result with an escaped PIN", Input(new { type = "function_call_output", output = """{"pin":"14\u00338" """ }));
        foreach (string kind in new[] { "function_call_output", "custom_tool_call_output" })
        {
            var result = Input(new { type = kind, output = """{"id":"amsg_14\u00338","service_tier":"au\u0074o"}""" },
                new { type = kind, output = @"[log] C:\users\1438" });
            using var validated = JsonDocument.Parse(filter.Filter(result, codex: true).Body);
            var items = validated.RootElement.GetProperty("input");
            using var decoded = JsonDocument.Parse(items[0].GetProperty("output").GetString()!);
            check(decoded.RootElement.GetProperty("id").ValueEquals("amsg_[SECRET]") &&
                decoded.RootElement.GetProperty("service_tier").ValueEquals("[SECRET]") &&
                items[1].GetProperty("output").ValueEquals(@"[log] C:\users\[SECRET]"),
                kind + " JSON escapes are inspected without granting control privileges or breaking ordinary logs");
        }
    }
}
