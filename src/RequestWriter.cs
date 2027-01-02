using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using static SecretMask.RequestFields;

namespace SecretMask;

// One traversal per request. Embedded JSON shares the match limit but starts
// as ordinary data, without smart matching, handoff proofs or Codex controls.
internal sealed class RequestWriter(TextFilter filter, string? agentNamespace,
    Func<JsonElement, bool, AgentHandoffs.Proof>? verify, (string Original, string Alias)? cacheKey)
{
    int matches;
    int lastUser = -1;

    internal int WriteRequest(JsonElement request, Utf8JsonWriter writer, bool codex, bool allowSmart)
    {
        bool review = codex && CodexProtocol.CheckReview(request, filter);
        if (!review && verify != null && request.TryGetProperty("input", out var input) && input.ValueKind == JsonValueKind.Array)
            lastUser = CodexProtocol.LastUserTurn(input);

        Write(request, writer, Part.Request, codex, allowSmart);
        return matches;
    }

    void Write(JsonElement item, Utf8JsonWriter writer, Part part, bool codex, bool allowSmart = false,
        JsonElement call = default, AgentHandoffs.Proof proof = default)
    {
        switch (item.ValueKind)
        {
            case JsonValueKind.Object:
                string? kind = part is Part.Input or Part.ChatContent && item.TryGetProperty("type", out var type)
                    && type.ValueKind == JsonValueKind.String ? type.GetString() : null;
                writer.WriteStartObject();
                foreach (var field in item.EnumerateObject())
                {
                    CheckField(filter, codex, part, kind, field);
                    if (codex && WriteControl(item, field, part, kind, writer, proof)) continue;
                    if (!codex && WriteApiToolData(item, field, part, kind, writer)) continue;
                    if (field.Value.ValueKind == JsonValueKind.Number)
                    {
                        WriteNumber(item, field, writer, codex, part, call);
                        continue;
                    }

                    writer.WritePropertyName(field.Name);
                    int before = matches;
                    if (allowSmart && field.Value.ValueKind == JsonValueKind.String && IsProse(part, item, field.Name))
                        writer.WriteStringValue(filter.Replace(field.Value.GetString()!, ref matches, prose: true));
                    else
                    {
                        var child = Child(part, item, field, codex, kind);
                        bool smartChild = allowSmart &&
                            (child is not (Part.Content or Part.ChatContent) || IsProse(part, item, field.Name));
                        // Only the direct arguments object gets search's numeric policy.
                        bool search = codex && kind == "tool_search_call" && field.NameEquals("arguments") &&
                            field.Value.ValueKind == JsonValueKind.Object;
                        Write(field.Value, writer, child, codex, smartChild, call: search ? item : default, proof: proof);
                    }
                    if (before != matches && MustStayIntact(codex, part, kind, field))
                        throw new UnsafePayload(Rejection.ProtectedField);
                }
                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                WriteArray(item, writer, part, codex, allowSmart, proof);
                break;
            case JsonValueKind.String:
                writer.WriteStringValue(filter.Replace(item.GetString()!, ref matches));
                break;
            default:
                if (item.ValueKind == JsonValueKind.Number && filter.Contains(item.GetRawText()))
                    throw new UnsafePayload(Rejection.NumericValue);
                item.WriteTo(writer);
                break;
        }
    }

    // Copilot and CodeAlta can replay JSON inside a string on any of the three
    // wire formats. Decode it as data, without Codex's numeric exceptions.
    bool WriteApiToolData(JsonElement item, JsonProperty field, Part part, string? kind, Utf8JsonWriter writer)
    {
        if (field.Value.ValueKind != JsonValueKind.String) return false;
        var policy = ApiToolData(part, kind, item, field.Name);
        return policy != Handling.Text && WriteEmbeddedJson(field.Name, field.Value.GetString()!, policy, writer, default);
    }

    void WriteArray(JsonElement items, Utf8JsonWriter writer, Part part, bool codex, bool allowSmart, AgentHandoffs.Proof proof)
    {
        writer.WriteStartArray();
        int index = 0;
        foreach (var child in items.EnumerateArray())
        {
            if (part == Part.Content && child.Equals(proof.Omit))
            {
                TextFilter.RecordMatch(ref matches);
                continue;
            }
            var childProof = proof;
            if (codex && part == Part.Input)
            {
                if (child.ValueKind == JsonValueKind.Array) throw new UnsafePayload(Rejection.AmbiguousItem);
                if (verify != null && child.ValueKind == JsonValueKind.Object)
                    childProof = verify(child, index < lastUser);
            }
            Write(child, writer, child.ValueKind == JsonValueKind.Object ? part : Part.Data,
                codex, allowSmart, proof: childProof);
            index++;
        }
        writer.WriteEndArray();
    }

    void WriteNumber(JsonElement item, JsonProperty field, Utf8JsonWriter writer, bool codex, Part part, JsonElement call)
    {
        if (!filter.Contains(field.Value.GetRawText()))
        {
            field.WriteTo(writer);
            return;
        }
        // Client-supplied creation times can have fractional seconds.
        bool optional = call.ValueKind == JsonValueKind.Object
            ? ReplayControls.CanOmit(call, item, field, agentNamespace)
            : codex && part == Part.ItemMetadata && field.NameEquals("create_time") &&
                field.Value.TryGetDouble(out double timestamp) && double.IsFinite(timestamp) && timestamp >= 0;
        if (!optional) throw new UnsafePayload(Rejection.NumericValue);
        TextFilter.RecordMatch(ref matches);
    }

    bool WriteHandoff(JsonElement item, JsonProperty field, Part part, Utf8JsonWriter writer, AgentHandoffs.Proof proof)
    {
        // These exceptions are bound to exact nodes of one verified input item.
        if (part == Part.Content && field.NameEquals("encrypted_content") && item.Equals(proof.Encrypted)
            || part == Part.Input && proof.Addresses && field.Name is "author" or "recipient"
            || part == Part.Input && proof.Arguments && field.NameEquals("arguments")
            || part == Part.Input && proof.TaskResult && field.NameEquals("output"))
        {
            field.WriteTo(writer);
            return true;
        }
        if (part == Part.Content && field.NameEquals("text") && item.Equals(proof.Label))
        {
            writer.WriteString(field.Name, filter.Replace(field.Value.GetString()!, ref matches, verifiedPrefix: proof.Prefix));
            return true;
        }
        return false;
    }

    // Returns true when this field was emitted intact, rewritten, or omitted.
    // All other values go through the regular recursive content scanner.
    bool WriteControl(JsonElement item, JsonProperty field, Part part, string? kind,
        Utf8JsonWriter writer, AgentHandoffs.Proof proof)
    {
        if (WriteHandoff(item, field, part, writer, proof)) return true;
        if (part == Part.Request && cacheKey is { } key && field.NameEquals("prompt_cache_key") &&
            field.Value.ValueKind == JsonValueKind.String && field.Value.ValueEquals(key.Original))
        {
            TextFilter.RecordMatch(ref matches);
            writer.WriteString(field.Name, key.Alias);
            return true;
        }

        string name = field.Name;
        if (field.Value.ValueKind != JsonValueKind.String)
        {
            if (part == Part.Input && (name is "id" or "call_id") && field.Value.ValueKind != JsonValueKind.Null)
                throw new UnsafePayload(Rejection.Identifier);
            return false;
        }
        var value = field.Value.GetString()!;
        var policy = StringHandling(part, kind, item, name, value);
        switch (policy)
        {
            case Handling.Text:
                return false;
            case Handling.Optional:
                if (part == Part.Input && value.Contains(TextFilter.Mask, StringComparison.Ordinal))
                    throw new UnsafePayload(Rejection.DamagedId);
                if (!filter.Contains(value) && !(part == Part.ClientMetadata && filter.Contains(name))) return false;
                TextFilter.RecordMatch(ref matches);
                return true;
            case Handling.Id:
                if (value.Contains(TextFilter.Mask, StringComparison.Ordinal)) throw new UnsafePayload(Rejection.DamagedId);
                if (filter.HasLongMatch(value)) throw new UnsafePayload(Rejection.ProtectedIdentifier);
                if (filter.Contains(value) && !CodexProtocol.IsGeneratedId(kind, name, value))
                    throw new UnsafePayload(Rejection.Identifier);
                break;
            case Handling.State:
                if (value.Contains(TextFilter.Mask, StringComparison.Ordinal) || filter.HasLongMatch(value) ||
                    (filter.Contains(value) && !CodexProtocol.IsReplayState(kind, item, value)))
                    throw new UnsafePayload(Rejection.ReplayState);
                break;
            case Handling.Literal:
                // Fixed public vocabulary such as "function_call_output".
                break;
            case Handling.Setting:
                if (filter.HasLongMatch(value)) throw new UnsafePayload(Rejection.ProtectedField);
                break;
            case Handling.Protected:
                if (filter.Contains(value) || value.Contains(TextFilter.Mask, StringComparison.Ordinal))
                    throw new UnsafePayload(Rejection.ProtectedField);
                break;
            case Handling.Arguments:
            case Handling.Result:
                var call = policy == Handling.Arguments && kind == "function_call" ? item : default;
                return WriteEmbeddedJson(name, value, policy, writer, call);
            default:
                throw new UnsafePayload();
        }
        writer.WriteString(name, value);
        return true;
    }

    // A function argument or tool result can itself be a JSON document.
    // Only the direct arguments object can omit optional numeric controls.
    // The inner data never inherits the outer request's protocol exceptions.
    bool WriteEmbeddedJson(string name, string value, Handling policy, Utf8JsonWriter writer,
        JsonElement call)
    {
        if (!value.Contains('\\') && (policy == Handling.Result || !filter.Contains(value))) return false;
        if (value.AsSpan().TrimStart() is not ['{' or '[' or '"', ..]) return false;
        JsonDocument document;
        try { document = JsonDocument.Parse(value, new JsonDocumentOptions { AllowDuplicateProperties = false }); }
        catch (JsonException) when (policy == Handling.Result && !HasUnicodeEscape(value))
        {
            // A log line or terminal transcript beginning with '[' is plain text.
            return false;
        }
        catch (JsonException) { throw new UnsafePayload(Rejection.AmbiguousItem); }
        using var data = document;
        using var buffer = new MemoryStream();
        int before = matches;
        using (var inner = new Utf8JsonWriter(buffer, new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
            Write(data.RootElement, inner, Part.Data, codex: false, call: call);
        if (matches == before)
        {
            if (filter.Contains(value)) throw new UnsafePayload(Rejection.ProtectedField);
            return false;
        }
        var result = Encoding.UTF8.GetString(buffer.GetBuffer(), 0, checked((int)buffer.Length));
        if (filter.Contains(result)) throw new UnsafePayload();
        writer.WriteString(name, result);
        return true;
    }

    static bool HasUnicodeEscape(ReadOnlySpan<char> text)
    {
        while (text.IndexOf("\\u", StringComparison.Ordinal) is >= 0 and var index)
        {
            text = text[(index + 2)..];
            if (text.Length >= 4 && !text[..4].ContainsAnyExcept("0123456789abcdefABCDEF")) return true;
        }
        return false;
    }
}
