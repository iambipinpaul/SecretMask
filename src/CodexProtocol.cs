using System.Text.Json;

namespace SecretMask;

// Rules for direct Codex Responses fields. Tool data cannot select these policies.
internal static class CodexProtocol
{
    public static bool IsUuid(ReadOnlySpan<char> value) =>
        value.Length == 36 && !value.ContainsAnyExcept("0123456789abcdefABCDEF-") &&
        Guid.TryParseExact(value, "D", out _);

    static JsonElement Field(JsonElement item, string key) =>
        item.ValueKind == JsonValueKind.Object && item.TryGetProperty(key, out var value) ? value : default;

    static string? StringValue(JsonElement item) => item.ValueKind == JsonValueKind.String ? item.GetString() : null;

    static readonly string[] DecisionFields = ["outcome", "risk_level", "user_authorization"];

    // Codex 0.180.0 requires only outcome. Match the entire non-strict format so
    // a new constraint cannot silently change which decisions are possible.
    static readonly JsonElement AppServerDecision = JsonElement.Parse("""
        {
          "name": "codex_output_schema", "type": "json_schema", "strict": false,
          "schema": {
            "type": "object", "additionalProperties": false, "required": ["outcome"],
            "properties": {
              "risk_level": {"type": "string", "enum": ["low", "medium", "high", "critical"]},
              "user_authorization": {"type": "string", "enum": ["unknown", "low", "medium", "high"]},
              "outcome": {"type": "string", "enum": ["allow", "deny"]},
              "rationale": {"type": "string"}
            }
          }
        }
        """u8);

    // Accept only the reviewed keywords. Even with the right enum, a constraint
    // such as "const" can remove the reviewer's ability to deny an action.
    static bool KnownShape(JsonElement item, string type, params ReadOnlySpan<string> keys)
    {
        if (item.ValueKind != JsonValueKind.Object) return false;
        foreach (var field in item.EnumerateObject())
        {
            bool known = field.Name switch
            {
                "type" => StringValue(field.Value) == type,
                "description" or "title" => field.Value.ValueKind == JsonValueKind.String,
                _ => keys.Contains(field.Name)
            };
            if (!known) return false;
        }
        return true;
    }

    static bool Choices(JsonElement values, params ReadOnlySpan<string> expected)
    {
        if (values.ValueKind != JsonValueKind.Array || values.GetArrayLength() != expected.Length) return false;
        foreach (var choice in expected)
            if (!values.EnumerateArray().Any(v => StringValue(v) == choice)) return false;
        return true;
    }

    static bool KnownDecision(JsonElement format, JsonElement schema, JsonElement properties)
    {
        var strict = Field(format, "strict").ValueKind;
        if (strict == JsonValueKind.False) return JsonElement.DeepEquals(format, AppServerDecision);
        if (!KnownShape(format, "json_schema", "name", "schema", "strict") ||
            StringValue(Field(format, "name")) != "codex_output_schema" ||
            strict is not (JsonValueKind.Undefined or JsonValueKind.True) ||
            !KnownShape(schema, "object", "properties", "required", "additionalProperties") ||
            Field(schema, "additionalProperties").ValueKind is not (JsonValueKind.Undefined or JsonValueKind.False))
            return false;
        // The minimal format omits types. Strict reviews must constrain the result to an object.
        if (strict == JsonValueKind.True && (!format.TryGetProperty("type", out _) || !schema.TryGetProperty("type", out _)))
            return false;

        foreach (var field in properties.EnumerateObject())
        {
            if (!KnownShape(field.Value, "string", "enum")) return false;
            var choices = Field(field.Value, "enum");
            bool omitted = choices.ValueKind == JsonValueKind.Undefined;
            bool valid = field.Name switch
            {
                "outcome" => Choices(choices, "allow", "deny"),
                "risk_level" => omitted || Choices(choices, "low", "medium", "high", "critical"),
                "user_authorization" => omitted || Choices(choices, "unknown", "low", "medium", "high"),
                "rationale" => omitted && StringValue(Field(field.Value, "type")) == "string",
                _ => false
            };
            if (!valid) return false;
        }

        if (!schema.TryGetProperty("required", out var required)) return strict == JsonValueKind.Undefined;
        if (required.ValueKind != JsonValueKind.Array) return false;
        var optional = properties.EnumerateObject().Select(p => p.Name).ToHashSet(StringComparer.Ordinal);
        foreach (var entry in required.EnumerateArray())
            if (StringValue(entry) is not { } key || !optional.Remove(key)) return false;
        return !DecisionFields.Any(optional.Contains);
    }

    // Identify approval traffic independently of the schema we are about to trust.
    // Codex 0.180 can use a different model and append a developer note after the action.
    public static bool CheckReview(JsonElement request, TextFilter filter)
    {
        const string label = "Planned action JSON:";
        const string end = ">>> APPROVAL REQUEST END";
        bool reviewer = StringValue(Field(request, "model")) == "codex-auto-review";
        var format = Field(Field(request, "text"), "format");
        var schema = Field(format, "schema");
        var properties = Field(schema, "properties");
        var input = Field(request, "input");
        var user = input.ValueKind == JsonValueKind.Array
            ? input.EnumerateArray().LastOrDefault(i => StringValue(Field(i, "role")) == "user") : default;
        var parts = Field(user, "content");
        int count = parts.ValueKind == JsonValueKind.Array ? parts.GetArrayLength() : 0;
        static string? Text(JsonElement part) => StringValue(Field(part, "text"));

        int markers = count == 0 ? 0 : parts.EnumerateArray().Count(p => Text(p)?.Trim() is label or end);
        bool decision = DecisionFields.All(key => Field(properties, key).ValueKind != JsonValueKind.Undefined);
        bool reviewerFormat = reviewer && format.ValueKind != JsonValueKind.Undefined;
        if (markers == 0 && !decision && !reviewerFormat)
            return reviewer; // Model-only traffic still disables the historical handoff fallback.

        bool Sensitive(string value) => value.Contains(TextFilter.Mask, StringComparison.Ordinal) || filter.Contains(value);
        bool Marker(int index, string expected) => Text(parts[index]) is { } value &&
            value.Trim() == expected && !Sensitive(value);
        // Never let an earlier action in the same message fall back to ordinary prose.
        if (markers != 2 || count < 3 || !decision || !KnownDecision(format, schema, properties) ||
            !Marker(count - 3, label) || !Marker(count - 1, end) ||
            Text(parts[count - 2]) is not { } planned)
            throw new UnsafePayload(Rejection.Review);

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
