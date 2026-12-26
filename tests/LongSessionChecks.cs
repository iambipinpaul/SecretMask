using System.Text.Json;
using SecretMask;

// Exercises the real TLS listener with a recording transport. Only the suite's
// temporary Aspire file changes. No CLI, remote repository or account needed.
internal static class LongSessionChecks
{
    const string Route = "/v1/responses";
    const string Old = "demo-aspire-8765";
    const string Current = "synthetic-new-key-zz";
    const string Dotnet = "demo-dotnet-4321";

    public static async Task Run(string source,
        Func<string, string, Task<(int Status, int Calls, string Body, string Reply)>> send,
        Action<bool, string> check)
    {
        string original = File.ReadAllText(source);
        var history = new List<object>();
        var expectedRefs = new List<string>();
        var expectedAgents = new List<string>();
        var expectedState = new List<string>();
        string State(int step) => string.Concat(Enumerable.Repeat("A1-b_c90Z180auto", 14)) + step.ToString("x4");
        string Request() => JsonSerializer.Serialize(new { input = history.ToArray(), tool_choice = "auto" });
        int checkedTurns = 0, completedTools = 0, compacted = 0;

        async Task Verify(string route)
        {
            var r = await send(route, Request());
            if (r.Status != 200 || r.Calls != 1 || r.Body.Contains(Old) || r.Body.Contains(Current) ||
                r.Body.Contains(Dotnet) || !r.Body.Contains("[SECRET]"))
                throw new Exception($"Expected one safely masked request at checkpoint {checkedTurns}, got status {r.Status}.");
            using var doc = JsonDocument.Parse(r.Body);
            var items = doc.RootElement.GetProperty("input").EnumerateArray().ToArray();
            if (items.Length != history.Count || r.Body.Contains("yield_time_ms") || r.Body.Contains("create_time") ||
                !items.Where(i => i.GetProperty("type").ValueEquals("agent_message"))
                    .Select(i => i.GetProperty("id").GetString()).SequenceEqual(expectedAgents) ||
                !items.Where(i => i.TryGetProperty("call_id", out _)).Select(i => i.GetProperty("call_id").GetString()).SequenceEqual(expectedRefs) ||
                !items.Where(i => i.TryGetProperty("encrypted_content", out _)).Select(i => i.GetProperty("encrypted_content").GetString()).SequenceEqual(expectedState))
                throw new Exception($"History order or replay state changed at checkpoint {checkedTurns}.");
            checkedTurns++;
        }

        async Task Blocked(string label, string body, int status)
        {
            var r = await send(Route, body);
            check(r.Status == status && r.Calls == 0 && !r.Reply.Contains(Old) &&
                !r.Reply.Contains(Current) && !r.Reply.Contains(Dotnet) && !r.Reply.Contains("180"),
                label + " fails locally without a value in the error");
        }

        try
        {
            for (int turn = 0; turn < 60; turn++)
            {
                if (turn == 10) File.WriteAllText(source, JsonSerializer.Serialize(new { Key = Current }));
                if (turn == 30)
                {
                    File.WriteAllText(source, "{");
                    await Blocked("invalid store mid-session", Request(), 503);
                    File.Delete(source);
                    await Blocked("missing store mid-session", Request(), 503);
                    File.WriteAllText(source, JsonSerializer.Serialize(new { Key = Current }));
                    await Verify(Route);
                }
                history.Add(new { type = "message", role = "user", content = $"étape {turn} — {Old} {Dotnet}" });
                foreach (string worker in new[] { "first", "second" })
                {
                    string id = $"amsg_0195a6ce-12d7-7bc3-8151-180{expectedAgents.Count:x2}{turn:x7}";
                    expectedAgents.Add(id);
                    history.Add(new { type = "agent_message", id, author = worker, recipient = "parent",
                        content = new[] { new { type = "input_text", text = Old + " " + Dotnet } } });
                }
                string state = State(turn);
                expectedState.Add(state);
                history.Add(new { type = "reasoning", id = "rs_180" + turn.ToString("x47"), encrypted_content = state,
                    summary = new[] { new { type = "summary_text", text = "Review " + Dotnet } } });
                string custom = "call_180" + turn.ToString("x29");
                string function = "call_180" + turn.ToString("x21");
                expectedRefs.AddRange([custom, function, function, custom]);
                history.Add(new { type = "custom_tool_call", id = "ctc_180" + turn.ToString("x47"),
                    call_id = custom, name = "fixture", input = "read " + Old });
                bool wait = turn % 2 == 0;
                history.Add(new { type = "function_call", id = "fc_180" + turn.ToString("x47"),
                    call_id = function, name = wait ? "wait" : "query",
                    arguments = wait ? JsonSerializer.Serialize(new { cell_id = "job", yield_time_ms = 18000 })
                                     : JsonSerializer.Serialize(new { text = Dotnet }) });
                history.Add(new { type = "function_call_output", call_id = function, output = "result: " + Dotnet,
                    internal_chat_message_metadata_passthrough = new { create_time = 1800000000 + turn } });
                history.Add(new { type = "custom_tool_call_output", call_id = custom, output = turn < 10 ? Old : Current });
                completedTools += 2;
                await Verify(Route);

                if ((turn + 1) % 15 == 0)
                {
                    await Verify(Route + "/compact");
                    // A synthetic compacted window starts the next group of turns.
                    history.Clear();
                    expectedAgents.Clear();
                    expectedRefs.Clear();
                    expectedState.Clear();
                    history.Add(new { type = "compaction", id = "cmp_180" + turn.ToString("x47"), encrypted_content = state });
                    expectedState.Add(state);
                    history.Add(new { type = "message", role = "user", content = Old + " " + Current });
                    await Verify(Route);
                    compacted++;
                }
            }
            check(completedTools == 120 && compacted == 4 && checkedTurns == 69,
                "60 turns, 120 agent messages, 120 tool results, 4 compactions, rotation and recovery preserve all 69 successful checkpoints");

            string Review(string action, string decision = "allow", string label = "Planned action JSON:")
            {
                object Text(string text) => new { type = "input_text", text };
                return JsonSerializer.Serialize(new
                {
                    // ChatGPT sign-in selects this reviewer even when the main turn uses a different model.
                    model = "codex-auto-review",
                    reasoning = new { effort = "xhigh", context = "all_turns", summary = "auto" },
                    input = new object[]
                    {
                        new { role = "user", content = new[] { Text(Old), Text(label), Text(action), Text(">>> APPROVAL REQUEST END") } },
                        new { role = "developer", content = new[] { Text("follow-up " + Current) } }
                    },
                    text = new { verbosity = "low", format = new { name = "codex_output_schema",
                        schema = new { properties = new { risk_level = new {}, user_authorization = new {},
                            outcome = new { @enum = new[] { decision, "deny" } } } } } }
                });
            }
            const string safe = """{"command":["printf","ok"],"tool":"exec_command"}""";
            var reviewed = await send(Route, Review(safe));
            check(reviewed.Status == 200 && reviewed.Calls == 1,
                "ChatGPT auto-review reaches the mock with a short model-name overlap");
            using var doc = JsonDocument.Parse(reviewed.Body);
            var clean = doc.RootElement;
            check(clean.GetProperty("model").ValueEquals("codex-auto-review") && !reviewed.Body.Contains(Old) &&
                !reviewed.Body.Contains(Current) && clean.GetProperty("input")[0].GetProperty("content")[2]
                    .GetProperty("text").GetString() == safe &&
                clean.GetProperty("reasoning").GetProperty("context").GetString() == "all_turns" &&
                clean.GetProperty("reasoning").GetProperty("summary").GetString() == "auto",
                "review preserves planned command and model settings while masking surrounding history and a trailing developer note");
            await Blocked("secret in proposed command", Review(safe.Replace("ok", Current)), 422);
            await Blocked("matching timer in a proposed action",
                Review("""{"tool":"wait","cell_id":"job","yield_time_ms":18000}"""), 422);
            await Blocked("escaped secret in action", Review(safe.Replace("ok", @"demo\u002ddotnet-4321")), 422);
            await Blocked("pre-masked action", Review(safe.Replace("ok", "[SECRET]")), 422);
            await Blocked("unknown reviewer framing", Review(safe, label: "moved"), 422);
            await Blocked("unparseable action", Review("{"), 422);
            await Blocked("decision enum collision", Review(safe, decision: Dotnet), 422);
            await Blocked("unknown effort containing a secret", Review(safe).Replace("xhigh", Current), 422);
            await Blocked("matching dynamic tool parameter name", """{"tools":[{"type":"function","parameters":{"properties":{"fork_turns":{"type":"string"}}}}]}""", 422);
            await Blocked("malformed replay state", """{"input":[{"type":"reasoning","encrypted_content":"180"}]}""", 422);
            await Blocked("sensitive ID after a long history", """{"input":[{"type":"function_call","id":"demo-dotnet-4321"}]}""", 422);
            await Blocked("damaged call reference", """{"input":[{"type":"function_call_output","call_id":"call_[SECRET]"}]}""", 422);
            await Blocked("numeric data requiring a type change", """{"input":[{"output":{"pin":180}}]}""", 422);
            await Blocked("attachment in a previous turn", """{"input":[{"type":"input_file"},{"type":"message","content":"hi"}]}""", 422);
            await Blocked("duplicate replay fields", """{"input":[{"type":"reasoning","id":"first","id":"second"}]}""", 422);
            await Blocked("unknown colliding ID", """{"input":[{"type":"unknown","id":"future_180"}]}""", 422);
            await Blocked("malformed input after a valid stream", "{broken", 422);
            await Blocked("audio in replayed input", """{"input":[{"type":"input_audio"}]}""", 422);
            await Verify(Route);
            check(checkedTurns == 70, "a denied request does not poison subsequent valid turns");
        }
        finally { File.WriteAllText(source, original); }
    }
}
