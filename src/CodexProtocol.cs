using System.Text.Json;

namespace SecretMask;

// Rules for direct Codex Responses fields. Tool data cannot select these policies.
internal static class CodexProtocol
{
    public static bool IsUuid(ReadOnlySpan<char> value) =>
        value.Length == 36 && !value.ContainsAnyExcept("0123456789abcdefABCDEF-") &&
        Guid.TryParseExact(value, "D", out _);

    // Codex 0.180 sends the planned action as a separate JSON string in the
    // reviewer message. A developer note can follow it on persistent effort.
    public static bool CheckReview(JsonElement request, TextFilter filter)
    {
        if (!request.TryGetProperty("text", out var text) || text.ValueKind != JsonValueKind.Object ||
            !text.TryGetProperty("format", out var format) || format.ValueKind != JsonValueKind.Object ||
            !format.TryGetProperty("name", out var name) || name.ValueKind != JsonValueKind.String ||
            !name.ValueEquals("codex_output_schema") ||
            !format.TryGetProperty("schema", out var schema) || schema.ValueKind != JsonValueKind.Object ||
            !schema.TryGetProperty("properties", out var props) || props.ValueKind != JsonValueKind.Object ||
            !props.TryGetProperty("outcome", out _) || !props.TryGetProperty("risk_level", out _) ||
            !props.TryGetProperty("user_authorization", out _))
            return request.TryGetProperty("model", out var model) &&
                model.ValueKind == JsonValueKind.String && model.ValueEquals("codex-auto-review");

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
        using var action = JsonDocument.Parse(planned, new JsonDocumentOptions { AllowDuplicateProperties = false });
        if (action.RootElement.ValueKind != JsonValueKind.Object || HasMatch(action.RootElement))
            throw new UnsafePayload(Rejection.Review);
        return true;
    }

    // A later user turn distinguishes history from the current handoff.
    // It never proves provenance or grants permission to send ciphertext.
    internal static int LastUserTurn(JsonElement items)
    {
        int index = 0, last = -1;
        foreach (var item in items.EnumerateArray())
        {
            if (item.ValueKind == JsonValueKind.Object &&
                (!item.TryGetProperty("type", out var kind) || kind.ValueKind == JsonValueKind.String && kind.ValueEquals("message")) &&
                item.TryGetProperty("role", out var role) && role.ValueKind == JsonValueKind.String && role.ValueEquals("user") &&
                item.TryGetProperty("content", out var parts) && parts.ValueKind == JsonValueKind.Array &&
                parts.EnumerateArray().Any(p => p.ValueKind == JsonValueKind.Object &&
                    p.TryGetProperty("type", out var type) && type.ValueKind == JsonValueKind.String && type.ValueEquals("input_text") &&
                    p.TryGetProperty("text", out var text) && text.ValueKind == JsonValueKind.String &&
                    !string.IsNullOrWhiteSpace(text.GetString())))
                last = index;
            index++;
        }
        return last;
    }

    // Reviewed against openai/codex rust-v0.180.0, protocol/src/models.rs
    // (ResponseItem::id_prefix). Never learn new shapes from incoming user data.
    enum IdShape { Optional, Uuid, Uuid7, Server, ServerOrUuid7 }
    readonly record struct Item(string Prefix, IdShape Shape, bool Call = false, bool Replay = false);

    static Item? Describe(string? kind) => kind switch
    {
        "message" => new("msg_", IdShape.Optional),
        "agent_message" => new("amsg_", IdShape.Uuid7),
        "additional_tools" => new("at_", IdShape.Uuid),
        "function_call" => new("fc_", IdShape.Server, Call: true),
        "custom_tool_call" => new("ctc_", IdShape.Server, Call: true),
        "function_call_output" => new("fco_", IdShape.Uuid, Call: true),
        "custom_tool_call_output" => new("ctco_", IdShape.Uuid, Call: true),
        "local_shell_call" => new("lsh_", IdShape.Server, Call: true),
        "tool_search_call" => new("tsc_", IdShape.Server, Call: true),
        "tool_search_output" => new("tso_", IdShape.ServerOrUuid7, Call: true),
        "web_search_call" => new("ws_", IdShape.Server),
        "file_search_call" => new("fs_", IdShape.Server),
        "reasoning" => new("rs_", IdShape.Server, Replay: true),
        "compaction" or "context_compaction" => new("cmp_", IdShape.Server, Replay: true),
        _ => null
    };

    public static bool IsInputType(string value) => Describe(value) is not null;
    public static bool IsReplayItem(string? kind) => Describe(kind)?.Replay == true;

    public static bool IsOptionalMessageId(string? kind, JsonElement item, string value) =>
        value.StartsWith("msg_", StringComparison.Ordinal) &&
        (Describe(kind)?.Shape == IdShape.Optional ||
         (kind is null && !item.TryGetProperty("type", out _) && item.TryGetProperty("role", out var role)
            && role.ValueKind == JsonValueKind.String && role.GetString() is "user" or "assistant" or "developer" or "system"));

    static bool Hex(ReadOnlySpan<char> text) => !text.ContainsAnyExcept("0123456789abcdefABCDEF");
    static bool ClientUuid7(ReadOnlySpan<char> text) =>
        IsUuid(text) && text[14] == '7' && text[19] is '8' or '9' or 'a' or 'A' or 'b' or 'B';

    // A shape only permits an incidental short match. The filter independently
    // checks for longer matches, including a stored full ID or a stored suffix.
    public static bool IsGeneratedId(string? kind, string field, string value)
    {
        if (Describe(kind) is not { } spec) return false;
        if (field == "call_id")
        {
            if (!spec.Call || !value.StartsWith("call_", StringComparison.Ordinal)) return false;
            var tail = value.AsSpan(5);
            return (tail.Length == 32 && Hex(tail)) ||
                (tail.Length == 24 && !tail.ContainsAnyExcept("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"));
        }
        if (field != "id" || !value.StartsWith(spec.Prefix, StringComparison.Ordinal)) return false;
        var suffix = value.AsSpan(spec.Prefix.Length);
        return spec.Shape switch
        {
            IdShape.Uuid => IsUuid(suffix),
            IdShape.Uuid7 => ClientUuid7(suffix),
            IdShape.Server or IdShape.ServerOrUuid7 when suffix.Length is 48 or 50 => Hex(suffix),
            IdShape.ServerOrUuid7 => ClientUuid7(suffix),
            _ => false
        };
    }

    // Only verified slugs may keep a short substring. An unknown model with no
    // match still works. Do not accept arbitrary names that begin with "gpt-".
    // Source: openai/codex rust-v0.180.0, models-manager/models.json.
    public static bool IsKnownModel(string value) => value is
        "codex-auto-review" or "gpt-6.3-astra" or "gpt-6.2-sol" or "gpt-6.2-astra" or "gpt-6-astra"
        or "gpt-6.1-sol" or "gpt-6.1-terra" or "gpt-6-sol" or "gpt-6-luna" or "gpt-5.6-sol"
        or "gpt-5.6-terra" or "gpt-5.6-luna" or "gpt-daybreak-blue-latest" or "gpt-daybreak-red-latest" or "gpt-5.5";

    // The Responses API replays opaque state verbatim. Validate structure without
    // decoding it. This is a format check, not proof of who issued the state.
    public static bool IsReplayState(string? kind, JsonElement item, string value)
    {
        if (!IsReplayItem(kind) ||
            !item.TryGetProperty("id", out var id) || id.ValueKind != JsonValueKind.String ||
            !IsGeneratedId(kind, "id", id.GetString()!)) return false;
        if (kind == "reasoning" && (!item.TryGetProperty("summary", out var summary) ||
            summary.ValueKind != JsonValueKind.Array)) return false;

        return IsOpaqueValue(value);
    }

    internal static bool IsOpaqueValue(string value)
    {
        var text = value.AsSpan().TrimEnd('=');
        int padding = value.Length - text.Length;
        if (text.Length < 128 || padding > 2 || text.Length % 4 == 1 ||
            (padding > 0 && value.Length % 4 != 0)) return false;
        foreach (char c in text)
            if (!char.IsAsciiLetterOrDigit(c) && c is not '-' and not '_') return false;
        return true;
    }
}
