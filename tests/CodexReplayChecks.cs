using System.Text.Json;
using SecretMask;

internal static class CodexReplayChecks
{
    public static void Run(Action<bool, string> check)
    {
        // Only synthetic data. Nothing from a session or a credential store.
        const string token = "demo-replay-password";
        const string shortValue = "180";
        var filter = new TextFilter([shortValue, "auto", token]);
        var id = "rs_180" + new string('f', 47);
        var cleanId = "rs_" + new string('a', 50);
        var envelope = string.Concat(Enumerable.Repeat("A1-b_c90Z180auto", 12));
        byte[] Request(params object[] items) => JsonSerializer.SerializeToUtf8Bytes(new { input = items });
        object Reasoning(string key, string value) => new { type = "reasoning", id = key,
            summary = new[] { new { type = "summary_text", text = token } }, encrypted_content = value };

        void Reject(string name, byte[] body, bool codex = true, TextFilter? withFilter = null)
        {
            try { (withFilter ?? filter).Filter(body, codex); }
            catch (UnsafePayload) { check(true, name); return; }
            check(false, name);
        }

        const string reviewer = "codex-auto-review";
        byte[] WithModel(string model) => JsonSerializer.SerializeToUtf8Bytes(new { model, input = "review auto" });
        var audit = filter.Filter(WithModel(reviewer), codex: true);
        using (var review = JsonDocument.Parse(audit.Body))
            check(audit.Matches == 1 && review.RootElement.GetProperty("model").ValueEquals(reviewer) &&
                review.RootElement.GetProperty("input").ValueEquals("review [SECRET]"),
                "the fixed reviewer name survives while the same short value in a prompt stays masked");
        Reject("reviewer lookalike with suffix", WithModel(reviewer + "-other"));
        Reject("unrelated model with a short overlap", WithModel("other-auto-model"));
        Reject("a longer reviewer fragment overrides the short overlap", WithModel(reviewer),
            withFilter: new TextFilter(["auto", "auto-"]));
        Reject("the full reviewer name is itself protected", WithModel(reviewer), withFilter: new TextFilter([reviewer]));
        Reject("reviewer literal inside tool data", Request(new { type = "function_call_output", output = new { model = reviewer } }));
        Reject("reviewer literal in ordinary JSON", WithModel(reviewer), codex: false);
        var idOnly = Request(new { type = "reasoning", id, summary = Array.Empty<string>() });
        var options = JsonSerializer.SerializeToUtf8Bytes(new
        {
            reasoning = new { effort = "xhigh", context = "all_turns", summary = "auto" },
            text = new { verbosity = "low" },
            input = new[] { new { role = "user", content = "high low turn auto" } }
        });
        var choices = new TextFilter(["high", "low", "turn", "auto"]);
        using (var settings = JsonDocument.Parse(choices.Filter(options, codex: true).Body))
        {
            var root = settings.RootElement;
            check(root.GetProperty("reasoning").GetProperty("effort").ValueEquals("xhigh") &&
                  root.GetProperty("reasoning").GetProperty("context").ValueEquals("all_turns") &&
                  root.GetProperty("reasoning").GetProperty("summary").ValueEquals("auto") &&
                  root.GetProperty("text").GetProperty("verbosity").ValueEquals("low") &&
                  root.GetProperty("input")[0].GetProperty("content").ValueEquals("[SECRET] [SECRET] [SECRET] [SECRET]"),
                "model settings survive short overlaps only at the expected location");
        }
        Reject("long stored effort blocks instead of changing model settings", options, withFilter: new TextFilter(["xhigh"]));
        var imitation = Request(new { type = "function_call_output", output = new { reasoning = new { effort = "xhigh" } } });
        check(choices.Filter(imitation, codex: true).Matches == 1, "tool output cannot claim the effort exception");
        check(filter.Filter(idOnly, codex: true).Body.SequenceEqual(idOnly), "short match only in reasoning ID is preserved");
        foreach (var key in new[] { cleanId, id })
        {
            var result = filter.Filter(Request(Reasoning(key, envelope)), codex: true);
            using var doc = JsonDocument.Parse(result.Body);
            var reasoning = doc.RootElement.GetProperty("input")[0];
            check(result.Matches == 1 && reasoning.GetProperty("id").GetString() == key &&
                reasoning.GetProperty("encrypted_content").GetString() == envelope &&
                reasoning.GetProperty("summary")[0].GetProperty("text").GetString() == "[SECRET]",
                key == cleanId ? "opaque-only overlap keeps the envelope and masks summary text"
                               : "joint overlaps preserve ID and opaque state while masking the summary");
        }

        var history = new List<object> { new { type = "additional_tools", id = "at_0195a6ce-12d7-7bc3-8151-4191804adabe", tools = Array.Empty<string>() } };
        for (int i = 0; i < 23; i++)
            history.Add(new { type = "message", role = "user", content = token });
        for (int i = 0; i < 13; i++)
        {
            if (i == 6) history.Add(Reasoning(id, envelope));
            var reference = "call_180" + i.ToString("x29");
            history.Add(new { type = "custom_tool_call", id = "ctc_180" + i.ToString("x47"), call_id = reference, input = "read 180" });
            history.Add(new { type = "custom_tool_call_output", id = $"ctco_0195a6ce-12d7-7bc3-8151-4191804a{i:x4}",
                call_id = reference, output = token });
            var step = filter.Filter(Request(history.ToArray()), codex: true);
            check(step.Matches == 23 + 2 * (i + 1) + (i >= 6 ? 1 : 0), $"tool checkpoint {i + 1:D2} masks only text");
        }
        var final = filter.Filter(Request(history.ToArray()), codex: true);
        using var all = JsonDocument.Parse(final.Body);
        var entries = all.RootElement.GetProperty("input").EnumerateArray().ToArray();
        check(entries.Length == 51 && entries.Count(x => x.TryGetProperty("call_id", out _)) == 26 &&
            entries.Where(x => x.TryGetProperty("call_id", out _)).GroupBy(x => x.GetProperty("call_id").GetString())
                .All(g => g.Count() == 2) && filter.Filter(final.Body, codex: true).Body.SequenceEqual(final.Body),
            "51-item history retains order, pairings and idempotent replay");

        var compact = Request(new { type = "compaction", id = "cmp_180" + new string('a', 47), encrypted_content = envelope });
        check(filter.Filter(compact, codex: true).Body.SequenceEqual(compact), "opaque compaction replay survives short collisions");
        Reject("long match inside a reasoning ID", idOnly, withFilter: new TextFilter([id[^5..]]));
        Reject("full reasoning ID in the secret store", idOnly, withFilter: new TextFilter([id]));
        Reject("long match in an otherwise well-shaped replay envelope", Request(Reasoning(id, envelope)),
            withFilter: new TextFilter([envelope[100..105]]));
        Reject("entire replay envelope in store", Request(Reasoning(id, envelope)), withFilter: new TextFilter([envelope]));
        Reject("short placeholder posing as opaque state", Request(Reasoning(id, "180")));
        Reject("matches in text posing as a replay envelope", Request(Reasoning(id, envelope + " 180")));
        Reject("inner padding is invalid", Request(Reasoning(id, envelope[..30] + "=" + envelope[31..])));
        Reject("reasoning envelope requires a correctly typed ID", Request(Reasoning("msg_abc", envelope)));
        Reject("reasoning envelope requires a summary array", Request(new { type = "reasoning", id, encrypted_content = envelope }));
        Reject("replay-shaped data in ordinary JSON", Request(Reasoning(id, envelope)), codex: false);
        Reject("tool output cannot opt into replay handling", Request(new { type = "custom_tool_call_output", output = Reasoning(id, envelope) }));
        Reject("user metadata cannot opt into replay handling", Request(new { type = "message", metadata = Reasoning(id, envelope) }));
        Reject("a signature is never a replay envelope", Request(new { type = "reasoning", id, signature = envelope }));
        Reject("duplicate item type cannot select an exemption",
            System.Text.Encoding.UTF8.GetBytes("{\"input\":[{\"type\":\"message\",\"type\":\"reasoning\",\"id\":\"" + id + "\"}]}"));
        Reject("duplicate escaped ID cannot select an exemption",
            System.Text.Encoding.UTF8.GetBytes("{\"input\":[{\"type\":\"reasoning\",\"id\":\"other\",\"\\u0069d\":\"" + id + "\"}]}"));
        Reject("a reasoning ID cannot be used for a compaction item", Request(new { type = "compaction", id, encrypted_content = envelope }));
        Reject("a valid replay ID in a nested data field grants no exemption",
            Request(new { type = "function_call_output", output = new { type = "reasoning", id, encrypted_content = envelope } }));
        var declarations = Request(new { type = "tool_search_output", call_id = "call_180" + new string('a', 29),
            tools = new[] { new { type = "function", parameters = new { properties = new { attachments = new { type = "array", description = token } } } } } });
        check(filter.Filter(declarations, codex: true).Matches == 1, "deferred tools expose schemas but still filter descriptions");
        Reject("a deferred tool cannot embed an actual attachment",
            Request(new { type = "tool_search_output", tools = new[] { new { attachments = new[] { token } } } }));

        // Exercise many collision offsets with reproducible inputs. Each pass
        // includes a nested lookalike ID that must still be treated as data.
        var random = new Random(20261225);
        var kinds = new[] { ("reasoning", "rs_"), ("compaction", "cmp_"), ("function_call", "fc_"),
            ("custom_tool_call", "ctc_"), ("web_search_call", "ws_"), ("file_search_call", "fs_") };
        for (int n = 0; n < 1024; n++)
        {
            var (type, prefix) = kinds[n % kinds.Length];
            int length = n % 4 < 2 ? 48 : 50;
            string digits = new string(Enumerable.Range(0, length - shortValue.Length).Select(_ => "abcdef2345679"[random.Next(13)]).ToArray());
            string generated = prefix + digits.Insert(random.Next(digits.Length + 1), shortValue);
            var payload = Request(new { type, id = generated },
                new { type = "function_call_output", output = new { id = generated, label = token } });
            var result = filter.Filter(payload, codex: true);
            using var doc = JsonDocument.Parse(result.Body);
            var pair = doc.RootElement.GetProperty("input");
            if (pair[0].GetProperty("id").GetString() != generated || result.Matches != 2 ||
                pair[1].GetProperty("output").GetProperty("id").GetString() != generated.Replace(shortValue, "[SECRET]") ||
                pair[1].GetProperty("output").GetProperty("label").GetString() != "[SECRET]")
                throw new Exception($"Structural ID invariant failed at synthetic case {n}.");
        }
        check(true, "1024 seeded ID collisions across six item kinds preserve only structural identifiers");
    }
}
