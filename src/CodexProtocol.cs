using System.Text.Json;

namespace SecretMask;

// Consulted only for direct members of a Codex Responses input array.
// A matching value still has to pass TextFilter's long-match check.
internal static class CodexProtocol
{
    public static string? ItemType(JsonElement item)
    {
        string? type = null;
        int seen = 0;
        foreach (var field in item.EnumerateObject())
        {
            int bit = field.Name switch
            {
                "type" => 1, "id" => 2, "call_id" => 4, "encrypted_content" => 8, "summary" => 16,
                _ => 0
            };
            // Do not rely on first-vs-last property resolution for an exemption.
            if ((seen & bit) != 0) throw new UnsafePayload(Rejection.AmbiguousItem);
            seen |= bit;
            if (field.NameEquals("type") && field.Value.ValueKind == JsonValueKind.String)
                type = field.Value.GetString();
        }
        return type;
    }

    public static bool IsUuid(ReadOnlySpan<char> value) =>
        value.Length == 36 && Guid.TryParseExact(value, "D", out _);

    // Codex 0.180 sends the planned action as a separate JSON string in the
    // reviewer message. A developer note can follow it on persistent effort.
    public static void CheckReview(JsonElement request, TextFilter filter)
    {
        if (!request.TryGetProperty("text", out var text) || text.ValueKind != JsonValueKind.Object ||
            !text.TryGetProperty("format", out var format) || format.ValueKind != JsonValueKind.Object ||
            !format.TryGetProperty("name", out var name) || name.ValueKind != JsonValueKind.String ||
            !name.ValueEquals("codex_output_schema") ||
            !format.TryGetProperty("schema", out var schema) || schema.ValueKind != JsonValueKind.Object ||
            !schema.TryGetProperty("properties", out var props) || props.ValueKind != JsonValueKind.Object ||
            !props.TryGetProperty("outcome", out _) || !props.TryGetProperty("risk_level", out _) ||
            !props.TryGetProperty("user_authorization", out _)) return;

        if (!request.TryGetProperty("input", out var items) || items.ValueKind != JsonValueKind.Array)
            throw new UnsafePayload(Rejection.Review);
        var message = items.EnumerateArray().LastOrDefault(i => i.ValueKind == JsonValueKind.Object &&
            i.TryGetProperty("role", out var role) && role.ValueKind == JsonValueKind.String && role.ValueEquals("user"));
        if (message.ValueKind != JsonValueKind.Object || !message.TryGetProperty("content", out var parts) ||
            parts.ValueKind != JsonValueKind.Array || parts.GetArrayLength() < 3)
            throw new UnsafePayload(Rejection.Review);
        string Part(int fromEnd)
        {
            var part = parts[parts.GetArrayLength() - fromEnd];
            return part.ValueKind == JsonValueKind.Object && part.TryGetProperty("text", out var value) &&
                value.ValueKind == JsonValueKind.String ? value.GetString()! : throw new UnsafePayload(Rejection.Review);
        }
        if (Part(3).Trim() != "Planned action JSON:" || Part(1).Trim() != ">>> APPROVAL REQUEST END")
            throw new UnsafePayload(Rejection.Review);
        string planned = Part(2);
        bool Sensitive(string value) => value.Contains("[SECRET]", StringComparison.Ordinal) || filter.Contains(value);
        bool HasMatch(JsonElement value) => value.ValueKind switch
        {
            JsonValueKind.Object => value.EnumerateObject().Any(p => Sensitive(p.Name) || HasMatch(p.Value)),
            JsonValueKind.Array => value.EnumerateArray().Any(HasMatch),
            JsonValueKind.String => Sensitive(value.GetString()!),
            JsonValueKind.Number => Sensitive(value.GetRawText()),
            _ => false
        };

        if (Sensitive(planned) || HasMatch(format)) throw new UnsafePayload(Rejection.Review);
        using var action = JsonDocument.Parse(planned);
        if (action.RootElement.ValueKind != JsonValueKind.Object || HasMatch(action.RootElement))
            throw new UnsafePayload(Rejection.Review);
    }

    // The item, its result and the shared call reference have different shapes.
    // Keep the field, item kind and prefix coupled even if the suffix looks valid.
    public static bool IsGeneratedId(string? kind, string field, string value)
    {
        bool UuidId(string prefix) => value.StartsWith(prefix, StringComparison.Ordinal) &&
            IsUuid(value.AsSpan(prefix.Length));
        bool HexId(string prefix, int digits) => value.Length == prefix.Length + digits &&
            value.StartsWith(prefix, StringComparison.Ordinal) && value.Skip(prefix.Length).All(char.IsAsciiHexDigit);
        bool ServerId(string prefix) => HexId(prefix, 48) || HexId(prefix, 50);

        return (field, kind) switch
        {
            ("id", "additional_tools") => UuidId("at_"),
            ("id", "reasoning") => ServerId("rs_"),
            ("id", "compaction") => ServerId("cmp_"),
            ("id", "web_search_call") => ServerId("ws_"),
            ("id", "file_search_call") => ServerId("fs_"),
            ("id", "custom_tool_call") => ServerId("ctc_"),
            ("id", "custom_tool_call_output") => UuidId("ctco_"),
            ("id", "function_call") => ServerId("fc_"),
            ("id", "function_call_output") => UuidId("fco_"),
            ("call_id", "function_call" or "function_call_output" or "custom_tool_call" or "custom_tool_call_output"
                or "tool_search_call" or "tool_search_output") =>
                HexId("call_", 32) || (value.Length == 29 && value.StartsWith("call_", StringComparison.Ordinal) &&
                    value.Skip(5).All(char.IsAsciiLetterOrDigit)),
            _ => false
        };
    }

    // The Responses API replays opaque state verbatim. Validate structure without
    // decoding it. This is a format check, not proof of who issued the state.
    public static bool IsReplayState(string? kind, JsonElement item, string value)
    {
        if (kind is not ("reasoning" or "compaction") ||
            !item.TryGetProperty("id", out var id) || id.ValueKind != JsonValueKind.String ||
            !IsGeneratedId(kind, "id", id.GetString()!)) return false;
        if (kind == "reasoning" && (!item.TryGetProperty("summary", out var summary) ||
            summary.ValueKind != JsonValueKind.Array)) return false;

        var text = value.AsSpan().TrimEnd('=');
        int padding = value.Length - text.Length;
        if (text.Length < 128 || padding > 2 || text.Length % 4 == 1 ||
            (padding > 0 && value.Length % 4 != 0)) return false;
        foreach (char c in text)
            if (!char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_') return false;
        return true;
    }
}
