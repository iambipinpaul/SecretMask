using System.Text.Json;
using SecretMask;

// Protocol fixtures contain only synthetic identifiers and values.
internal static class CodexToolChecks
{
    public static void Run(Action<bool, string> check)
    {
        // A four-character match is tolerated only in validated structural IDs.
        const string shortValue = "1438";
        var custom = "ctc_" + new string('b', 46) + shortValue;
        var function = "fc_" + shortValue + new string('f', 46);
        const string functionResult = "fco_0195a6ce-12d7-7bc3-8151-4191438adabe";
        const string customResult = "ctco_0195a6ce-12d7-7bc3-8151-4191438adabf";
        var customRef = "call_" + new string('A', 20) + shortValue;
        var functionRef = "call_" + new string('D', 28) + shortValue;
        var filter = new TextFilter([shortValue, "fictional-password", "custom"]);
        byte[] parallel = JsonSerializer.SerializeToUtf8Bytes(new
        {
            input = new object[]
            {
                new { type = "custom_tool_call", id = custom, call_id = customRef, input = "read 1438" },
                new { type = "function_call", id = function, call_id = functionRef, arguments = "{\"pin\":\"1438\"}" },
                new { type = "function_call_output", id = functionResult, call_id = functionRef, output = "fictional-password" },
                new { type = "custom_tool_call_output", id = customResult, call_id = customRef,
                    output = new[] { new { type = "input_text", text = "custom 1438" } } },
                new { type = "message", role = "user", content = "retry 1438" }
            }
        });
        var masked = filter.Filter(parallel, codex: true);
        using var payload = JsonDocument.Parse(masked.Body);
        var items = payload.RootElement.GetProperty("input");
        check(items.EnumerateArray().Select(x => x.TryGetProperty("id", out var id) ? id.GetString() : null)
            .SequenceEqual([custom, function, functionResult, customResult, null]),
            "mixed parallel tool calls retain all generated item and output IDs");
        check(items.EnumerateArray().Take(4).Select(x => x.GetProperty("call_id").GetString())
            .SequenceEqual([customRef, functionRef, functionRef, customRef]),
            "reversed results retain the correct 24-character and 32-character references");
        check(masked.Matches == 6 && items[0].GetProperty("input").GetString() == "read [SECRET]" &&
            items[1].GetProperty("arguments").GetString() == "{\"pin\":\"[SECRET]\"}" &&
            items[2].GetProperty("output").GetString() == "[SECRET]" &&
            items[3].GetProperty("output")[0].GetProperty("text").GetString() == "[SECRET] [SECRET]" &&
            items[4].GetProperty("content").GetString() == "retry [SECRET]",
            "parallel call arguments, structured results and later prompts still mask text");
        var replay = filter.Filter(masked.Body, codex: true);
        check(replay.Matches == 0 && replay.Body.SequenceEqual(masked.Body),
            "already filtered tool history survives a second pass unchanged");

        void Reject(string label, string type, string id, string callId, string secret = shortValue,
            Rejection expected = Rejection.Identifier)
        {
            var data = JsonSerializer.SerializeToUtf8Bytes(new { input = new[] { new { type, id, call_id = callId } } });
            try { new TextFilter([shortValue, secret]).Filter(data, codex: true); }
            catch (UnsafePayload e) when (e.Reason == expected) { check(true, label); return; }
            check(false, label);
        }
        Reject("custom output cannot use a function result ID", "custom_tool_call_output", functionResult, customRef);
        Reject("an ordinary message cannot use a matching custom tool ID", "message", custom, customRef);
        Reject("a shortened result reference is unsafe", "function_call_output", functionResult, functionRef[1..]);
        Reject("a five-character match anywhere inside a valid ID blocks", "custom_tool_call", custom, customRef, custom[^5..]);
        Reject("stored output UUID is protected even without its prefix", "custom_tool_call_output", customResult, customRef, customResult[5..]);
        Reject("a stored complete custom tool ID stays protected", "custom_tool_call", custom, customRef, custom);
        Reject("placeholder inside a required reference cannot be replayed", "function_call", function, "call_[SECRET]",
            expected: Rejection.DamagedId);

        var nested = JsonSerializer.SerializeToUtf8Bytes(new
        {
            input = new[] { new { type = "function_call_output", output = new { type = "custom_tool_call", id = custom, call_id = customRef } } }
        });
        var nestedResult = new TextFilter([shortValue]).Filter(nested, codex: true);
        check(nestedResult.Matches == 2, "nested tool output cannot opt into structural ID handling");
    }
}
