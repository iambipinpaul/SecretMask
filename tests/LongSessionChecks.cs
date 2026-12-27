using System.Text.Json;
using System.Text.Json.Nodes;
using SecretMask;

// Exercises the real TLS listener with a recording transport. Only the suite's
// temporary Aspire file changes. No CLI, remote repository or account needed.
internal sealed class LongSessionChecks(
    Func<string, string, Task<(int Status, int Calls, string Body, string Reply)>> send,
    Action<bool, string> check)
{
    const string Route = "/v1/responses";
    const string Old = "demo-aspire-8765";
    const string Current = "synthetic-new-key-zz";
    const string Dotnet = "demo-dotnet-4321";

    public async Task Run(string source)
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

            static string Search(object args, string ns = "history") => JsonSerializer.Serialize(new
            {
                input = new[] { new { type = "function_call", @namespace = ns, name = "search_contents",
                    call_id = "call_safe", arguments = JsonSerializer.Serialize(args) } }
            });
            var search = new { query = Dotnet, limit = 180 };
            const string maskedSearch = """
                {"input":[{"type":"function_call","namespace":"history","name":"search_contents","call_id":"call_safe","arguments":"{\"query\":\"[SECRET]\"}"}]}
                """;
            foreach (var path in new[] { Route, Route + "/compact" })
            {
                var sent = await send(path, Search(search));
                check(sent.Status == 200 && sent.Calls == 1 && sent.Body == maskedSearch,
                    "history search masks the query and omits only the optional limit on " + path);
                await Blocked("lookalike namespace on " + path, Search(search, "mcp__history"), 422, path);
                await Blocked("missing query on " + path, Search(new { limit = 180 }), 422, path);
                await Blocked("nested limit on " + path, Search(new { query = Dotnet, data = search }), 422, path);
            }

            // Codex makes manual decisions locally. Only the call and its result reach the proxy.
            // These are the two command shapes used by scripts/codex-modes/OfflineProvider.cs.
            const string ask = """{"cmd":"printf ok","sandbox_permissions":"require_escalated","justification":"Print a marker?"}""";
            const string full = """{"cmd":"printf ok"}""";
            foreach (var (mode, arguments, output) in new[]
            {
                ("Ask for approval, accepted", ask, "ok"),
                ("Ask for approval, declined", ask, "declined"),
                ("Full access", full, "ok")
            })
            {
                string Turn(string secret) => JsonSerializer.Serialize(new
                {
                    input = new object[]
                    {
                        new { role = "user", content = "check " + secret },
                        new { type = "function_call", call_id = "call_fixture", name = "exec_command", arguments },
                        new { type = "function_call_output", call_id = "call_fixture", output = output + " " + secret }
                    }
                });
                var sent = await send(Route, Turn(Dotnet));
                using var expected = JsonDocument.Parse(Turn("[SECRET]"));
                using var actual = JsonDocument.Parse(sent.Body);
                check(sent.Status == 200 && sent.Calls == 1 && JsonElement.DeepEquals(expected.RootElement, actual.RootElement),
                    mode + " preserves the command and result while masking history");
            }

            var reviewed = await send(Route, Review(SafeAction));
            check(reviewed.Status == 200 && reviewed.Calls == 1,
                "ChatGPT auto-review reaches the mock with a short model-name overlap");
            using var doc = JsonDocument.Parse(reviewed.Body);
            var clean = doc.RootElement;
            using var expectedReview = JsonDocument.Parse(Review(SafeAction).Replace(Old, "[SECRET]").Replace(Current, "[SECRET]"));
            check(JsonElement.DeepEquals(clean, expectedReview.RootElement),
                "Approve for me preserves the complete decision schema and planned action on the wire");
            check(clean.GetProperty("model").ValueEquals("codex-auto-review") && !reviewed.Body.Contains(Old) &&
                !reviewed.Body.Contains(Current) && clean.GetProperty("input")[0].GetProperty("content")[2]
                    .GetProperty("text").GetString() == SafeAction &&
                clean.GetProperty("reasoning").GetProperty("context").GetString() == "all_turns" &&
                clean.GetProperty("reasoning").GetProperty("summary").GetString() == "auto",
                "review preserves planned command and model settings while masking surrounding history and a trailing developer note");
            await Blocked("secret in proposed command", Review(SafeAction.Replace("ok", Current)), 422);
            await Blocked("matching timer in a proposed action",
                Review("""{"tool":"wait","cell_id":"job","yield_time_ms":18000}"""), 422);
            await Blocked("escaped secret in action", Review(SafeAction.Replace("ok", @"demo\u002ddotnet-4321")), 422);
            await Blocked("pre-masked action", Review(SafeAction.Replace("ok", "[SECRET]")), 422);
            await Blocked("unknown reviewer framing", Review(SafeAction, label: "moved"), 422);
            await Blocked("unparseable action", Review("{"), 422);
            await Blocked("decision enum collision", Review(SafeAction, decision: Dotnet), 422);

            await CheckApprovalSchemas();
            await Blocked("unknown effort containing a secret", Review(SafeAction).Replace("xhigh", Current), 422);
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
            // The first value is retained, so include its trailing space only in that request.
            File.WriteAllText(source, """{"Key":"Planned action JSON: "}""");
            await Blocked("a match in the action label would break approval framing",
                Review(SafeAction, label: "Planned action JSON: "), 422);
            File.WriteAllText(source, """{"Key":">>> APPROVAL REQUEST END"}""");
            await Blocked("a match in the end marker would break approval framing", Review(SafeAction), 422);
        }
        finally { File.WriteAllText(source, original); }
    }

    async Task Blocked(string label, string body, int status, string route = Route)
    {
        var r = await send(route, body);
        check(r.Status == status && r.Calls == 0 && (status != 422 || r.Reply.Contains("Nothing forwarded.")) &&
            !r.Reply.Contains(Old) &&
            !r.Reply.Contains(Current) && !r.Reply.Contains(Dotnet) && !r.Reply.Contains("180"),
            label + " fails locally without a value in the error");
    }

    const string SafeAction = """{"command":["printf","ok"],"tool":"exec_command"}""";

    static string Review(string action, string decision = "allow", string label = "Planned action JSON:",
        string end = ">>> APPROVAL REQUEST END", string model = "codex-auto-review")
    {
        object Text(string text) => new { type = "input_text", text };
        return JsonSerializer.Serialize(new
        {
            // ChatGPT sign-in selects this reviewer even when the main turn uses a different model.
            model,
            reasoning = new { effort = "xhigh", context = "all_turns", summary = "auto" },
            input = new object[]
            {
                new { role = "user", content = new[] { Text(Old), Text(label), Text(action), Text(end) } },
                new { role = "developer", content = new[] { Text("follow-up " + Current) } }
            },
            text = new { verbosity = "low", format = new { name = "codex_output_schema",
                schema = new { properties = new { risk_level = new {}, user_authorization = new {},
                    outcome = new { @enum = new[] { decision, "deny" } } } } } }
        });
    }

    async Task CheckApprovalSchemas()
    {
        // Recognize a review before trusting its schema. A changed format must
        // never turn the planned action into ordinary maskable user text.
        var sensitive = Review(SafeAction.Replace("ok", Current));
        var otherModel = Review(SafeAction, model: "gpt-6.2-sol");
        var alternate = JsonNode.Parse(otherModel)!;
        var format = alternate["text"]!["format"]!;
        format["type"] = "json_schema";
        format["strict"] = true;
        var schema = format["schema"]!;
        schema["type"] = "object";
        schema["properties"]!["rationale"] = new JsonObject { ["type"] = "string" };
        schema["required"] = new JsonArray("outcome", "risk_level", "user_authorization", "rationale");
        var valid = alternate.ToJsonString();
        var detailed = alternate.DeepClone();
        var decisionSchema = detailed["text"]!["format"]!["schema"]!;
        decisionSchema["additionalProperties"] = false;
        var fields = decisionSchema["properties"]!;
        fields["outcome"]!["enum"] = new JsonArray("deny", "allow");
        fields["risk_level"]!["enum"] = new JsonArray("low", "medium", "high", "critical");
        fields["user_authorization"]!["enum"] = new JsonArray("unknown", "low", "medium", "high");
        fields["rationale"]!["description"] = "Brief explanation";
        static JsonNode Property(JsonNode format, string name) => format["schema"]!["properties"]![name]!;
        // The 0.180.0 app-server declares all four fields but only requires the outcome.
        var appServer = detailed.DeepClone();
        var appFormat = appServer["text"]!["format"]!;
        appFormat["strict"] = false;
        appFormat["schema"]!["required"] = new JsonArray("outcome");
        Property(appFormat, "rationale").AsObject().Remove("description");
        Property(appFormat, "outcome")["enum"] = new JsonArray("allow", "deny");
        foreach (var name in new[] { "outcome", "risk_level", "user_authorization" })
            Property(appFormat, name)["type"] = "string";

        var missingFormat = JsonNode.Parse(otherModel)!.AsObject();
        missingFormat.Remove("text");
        foreach (var path in new[] { Route, Route + "/compact" })
        {
            var sent = await send(path, valid);
            var expected = valid.Replace(Old, "[SECRET]").Replace(Current, "[SECRET]");
            check(sent.Status == 200 && sent.Calls == 1 && JsonNode.DeepEquals(JsonNode.Parse(sent.Body), JsonNode.Parse(expected)),
                "another model preserves the action and decision fields on " + path);
            var described = await send(path, detailed.ToJsonString());
            var masked = detailed.ToJsonString().Replace(Old, "[SECRET]").Replace(Current, "[SECRET]");
            check(described.Status == 200 && described.Calls == 1 &&
                JsonNode.DeepEquals(JsonNode.Parse(described.Body), JsonNode.Parse(masked)),
                "known decision choices and annotations stay intact on " + path);
            var actual = await send(path, appServer.ToJsonString());
            var expectedApp = appServer.ToJsonString().Replace(Old, "[SECRET]").Replace(Current, "[SECRET]");
            check(actual.Status == 200 && actual.Calls == 1 &&
                JsonNode.DeepEquals(JsonNode.Parse(actual.Body), JsonNode.Parse(expectedApp)),
                "Codex 0.180.0 forwards one unchanged approval with masked history on " + path);
            foreach (var (label, change) in new (string, Action<JsonNode>)[]
            {
                ("unknown constraint", f => Property(f, "outcome")["const"] = "allow"),
                ("composed decision", f => f["schema"]!["anyOf"] = new JsonArray(true)),
                ("open object", f => f["schema"]!.AsObject().Remove("additionalProperties")),
                ("changed required list", f => f["schema"]!["required"] = new JsonArray("outcome", "risk_level")),
                ("untyped decision", f => Property(f, "outcome").AsObject().Remove("type")),
                ("missing risk choices", f => Property(f, "risk_level").AsObject().Remove("enum")),
                ("missing rationale", f => f["schema"]!["properties"]!.AsObject().Remove("rationale")),
                ("unknown option", f => f["future"] = true),
                ("strict with only outcome required", f => f["strict"] = true)
            })
            {
                var changed = appServer.DeepClone();
                change(changed["text"]!["format"]!);
                await Blocked("Codex 0.180.0 " + label + " on " + path, changed.ToJsonString(), 422, path);
            }
            var unsafeReview = appServer.DeepClone();
            unsafeReview["input"]![0]!["content"]![2]!["text"] = SafeAction.Replace("ok", Current);
            await Blocked("Codex 0.180.0 sensitive action on " + path, unsafeReview.ToJsonString(), 422, path);
            foreach (var (label, change) in new (string, Action<JsonNode>)[]
            {
                ("strict review without format type", f => f.AsObject().Remove("type")),
                ("strict review without object type", f => f["schema"]!.AsObject().Remove("type")),
                ("allow-only outcome", f => Property(f, "outcome")["const"] = "allow"),
                ("duplicate decision choice", f => Property(f, "outcome")["enum"] = new JsonArray("allow", "allow")),
                ("narrower risk choices", f => Property(f, "risk_level")["enum"] = new JsonArray("low")),
                ("authorization constraint", f => Property(f, "user_authorization")["pattern"] = "^high$"),
                ("changed authorization choices", f => Property(f, "user_authorization")["enum"]![0] = "high"),
                ("untyped rationale", f => Property(f, "rationale").AsObject().Remove("type")),
                ("rationale reference", f => Property(f, "rationale")["$ref"] = "#/other"),
                ("additional decision field", f => f["schema"]!["properties"]!["override"] = new JsonObject()),
                ("composed decision", f => f["schema"]!["allOf"] = new JsonArray(false)),
                ("strict decision without required fields", f => f["schema"]!.AsObject().Remove("required")),
                ("open decision object", f => f["schema"]!["additionalProperties"] = true),
                ("non-text annotation", f => f["description"] = new JsonObject()),
                ("unknown format option", f => f["future"] = true)
            })
            {
                var changed = detailed.DeepClone();
                change(changed["text"]!["format"]!);
                await Blocked(label + " on " + path, changed.ToJsonString(), 422, path);
            }
            // Earlier turns may contain markers. Two actions in the current turn are ambiguous.
            var earlier = JsonNode.Parse(sensitive)!["input"]![0]!;
            var history = detailed.DeepClone();
            history["input"]!.AsArray().Insert(0, earlier.DeepClone());
            var prior = await send(path, history.ToJsonString());
            var expectedHistory = history.ToJsonString().Replace(Old, "[SECRET]").Replace(Current, "[SECRET]");
            check(prior.Status == 200 && prior.Calls == 1 &&
                JsonNode.DeepEquals(JsonNode.Parse(prior.Body), JsonNode.Parse(expectedHistory)),
                "an older action is ordinary masked history on " + path);
            var ambiguous = detailed.DeepClone();
            var parts = ambiguous["input"]![0]!["content"]!.AsArray();
            int index = 1;
            foreach (var part in earlier["content"]!.AsArray().Skip(1))
                parts.Insert(index++, part!.DeepClone());
            await Blocked("two planned actions in one review on " + path, ambiguous.ToJsonString(), 422, path);
            foreach (var marker in new[] { " Planned action JSON: ", ">>> APPROVAL REQUEST END\n" })
            {
                var extra = detailed.DeepClone();
                extra["input"]![0]!["content"]![0]!["text"] = marker;
                await Blocked("extra approval marker " + marker.Trim() + " on " + path, extra.ToJsonString(), 422, path);
            }
            await Blocked("renamed risk field with a sensitive command " + path,
                sensitive.Replace("risk_level", "risk"), 422, path);
            await Blocked("missing reviewer format " + path, missingFormat.ToJsonString(), 422, path);
            await Blocked("unknown reviewer format " + path,
                otherModel.Replace("codex_output_schema", "changed_schema"), 422, path);
            await Blocked("changed authorization field on a clean action " + path,
                otherModel.Replace("user_authorization", "permission"), 422, path);
            await Blocked("changed outcome options " + path, Review(SafeAction, decision: "approve"), 422, path);
            await Blocked("changed schema and framing on reviewer model " + path,
                Review(SafeAction, label: "moved", end: "end").Replace("risk_level", "risk"), 422, path);
            await Blocked("decision fields alone identify a review with broken markers " + path,
                Review(SafeAction.Replace("ok", Current), label: "moved", end: "end", model: "gpt-6.2-sol"), 422, path);
        }
        await Blocked("non-schema response format", valid.Replace("json_schema", "text"), 422);
        await Blocked("non-strict reviewer", valid.Replace("\"strict\":true", "\"strict\":false"), 422);
        await Blocked("non-object decision", valid.Replace("\"object\"", "\"array\""), 422);
        await Blocked("secret in a valid decision description",
            valid.Replace("\"type\":\"string\"", $"\"type\":\"string\",\"description\":\"{Dotnet}\""), 422);
        await Blocked("missing decision choices", valid.Replace("\"enum\"", "\"choices\""), 422);
        await Blocked("extra decision choice", valid.Replace("\"deny\"", "\"deny\",\"defer\""), 422);
        schema["required"] = new JsonArray("outcome", "risk_level");
        await Blocked("optional authorization", alternate.ToJsonString(), 422);
        schema["required"] = new JsonArray("risk_level", "user_authorization", "outcome", "missing");
        await Blocked("unknown required field", alternate.ToJsonString(), 422);
        schema["required"] = new JsonArray("risk_level", "user_authorization", "outcome", "risk_level");
        await Blocked("duplicate required field", alternate.ToJsonString(), 422);
        foreach (var field in new[] { "outcome", "risk_level", "user_authorization" })
        {
            var changed = JsonNode.Parse(Review(SafeAction))!;
            var properties = changed["text"]!["format"]!["schema"]!["properties"]!.AsObject();
            properties.Remove(field);
            await Blocked("missing review property " + field, changed.ToJsonString(), 422);
            properties[field] = false;
            await Blocked("malformed review property " + field, changed.ToJsonString(), 422);
            properties[field] = new JsonObject { ["type"] = "number" };
            await Blocked("numeric review property " + field, changed.ToJsonString(), 422);
        }

        // Other structured responses also use codex_output_schema.
        const string ordinary = """
            {"input":"demo-dotnet-4321","text":{"format":{"name":"codex_output_schema","schema":{"properties":{"title":{}}}}}}
            """;
        var structured = await send(Route, ordinary);
        check(structured.Status == 200 && structured.Calls == 1 && structured.Body == ordinary.Replace(Dotnet, "[SECRET]"),
            "unrelated structured output still masks ordinary text");
        var report = ordinary.Replace("\"title\":{}", "\"outcome\":{},\"risk_level\":{}");
        var reportSent = await send(Route, report);
        check(reportSent.Status == 200 && reportSent.Calls == 1 && reportSent.Body == report.Replace(Dotnet, "[SECRET]"),
            "overlapping report fields alone do not select automatic review");
        const string historyOnly = """
            {"input":[{"role":"user","content":[{"text":"Planned action JSON:"}]},{"role":"user","content":[{"text":"demo-dotnet-4321"}]}]}
            """;
        var historySent = await send(Route, historyOnly);
        check(historySent.Status == 200 && historySent.Calls == 1 && historySent.Body == historyOnly.Replace(Dotnet, "[SECRET]"),
            "an older user turn cannot select automatic review");
    }
}
