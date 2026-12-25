using System.Buffers;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace SecretMask;

// Serialise refreshes, then let concurrent requests use an immutable snapshot.
// Keep rotated values until shutdown because chat histories replay older turns.
internal sealed class SecretIndex(Settings settings)
{
    readonly Lock gate = new();
    readonly HashSet<string> paths = new(StringComparer.Ordinal);
    readonly HashSet<string> values = new(StringComparer.Ordinal);
    TextFilter? current;

    public TextFilter Refresh()
    {
        lock (gate)
        {
            if (settings.Discover)
            {
                var found = SecretSources.DiscoverFiles().ToHashSet(StringComparer.Ordinal);
                if (!paths.IsSubsetOf(found)) throw new InvalidDataException("A store disappeared.");
                paths.UnionWith(found);
            }
            var read = SecretSources.Load([.. settings.Files, .. paths], false);
            if (current is null || !values.IsSupersetOf(read))
            {
                var next = values.Union(read, StringComparer.Ordinal).ToArray();
                if (next.Length > 16_384 || next.Sum(x => (long)x.Length) > 4_194_304)
                    throw new InvalidDataException("Secret index exceeds local limits.");
                var filter = new TextFilter(next);
                values.UnionWith(read);
                current = filter;
            }
            return current;
        }
    }
}

internal enum Rejection { UnsafeMatch, MediaField, UnsupportedItem, RemoteTool, PropertyName, ProtectedField, NumericValue, Header, Identifier }
internal sealed class UnsafePayload(Rejection reason = Rejection.UnsafeMatch) : Exception
{
    public Rejection Reason { get; } = reason;
}
internal sealed record Filtered(byte[] Body, int Matches, bool Stream);

internal sealed class TextFilter
{
    const string Mask = "[SECRET]";
    readonly SearchValues<string> search;
    readonly Dictionary<char, string[]> byFirst;
    public bool HasShortValues { get; }

    public TextFilter(IEnumerable<string> literals)
    {
        // A file displayed in a tool result may contain JSON escapes inside a text field.
        var terms = new HashSet<string>(StringComparer.Ordinal);
        foreach (var value in literals)
        {
            terms.Add(value);
            terms.Add(JsonEncodedText.Encode(value).ToString());
            terms.Add(JsonEncodedText.Encode(value, JavaScriptEncoder.UnsafeRelaxedJsonEscaping).ToString());
        }
        HasShortValues = terms.Any(t => t.Length < 4);
        search = SearchValues.Create(terms.ToArray(), StringComparison.Ordinal);
        byFirst = terms.GroupBy(s => s[0]).ToDictionary(g => g.Key, g => g.OrderByDescending(x => x.Length).ToArray());
    }

    public bool Contains(string text) => text.AsSpan().IndexOfAny(search) >= 0;

    // Codex supplies the account independently of the prompt. A short hex fragment
    // can occur by chance in a UUID. Keep longer matches and full IDs protected.
    public bool IsRoutingUuid(string value) => IsUuid(value) && !HasLongMatch(value);

    static bool IsUuid(ReadOnlySpan<char> value) =>
        value.Length == 36 && Guid.TryParseExact(value, "D", out _);

    bool HasLongMatch(string value)
    {
        for (int i = 0; i < value.Length; i++)
            if (byFirst.TryGetValue(value[i], out var candidates))
                foreach (var term in candidates)
                {
                    if (term.Length < 5) break;
                    if (value.AsSpan(i).StartsWith(term, StringComparison.Ordinal)) return true;
                }
        return false;
    }

    // A placeholder is not a legal ID and would also break the link between a
    // function call and its output. Only tolerate short overlaps in generated IDs.
    bool GeneratedIdentifier(JsonElement item, string name, string value)
    {
        if (!item.TryGetProperty("type", out var type) || type.ValueKind != JsonValueKind.String)
            return false;

        bool UuidId(string prefix) => value.StartsWith(prefix, StringComparison.Ordinal) &&
            IsUuid(value.AsSpan(prefix.Length));
        bool HexId(string prefix, int digits) => value.Length == prefix.Length + digits &&
            value.StartsWith(prefix, StringComparison.Ordinal) && value.Skip(prefix.Length).All(char.IsAsciiHexDigit);

        // The server assigns an item ID, the client assigns a separate output ID,
        // and both halves share a call_id. Check each in its own protocol position.
        bool recognized = (name, type.GetString()) switch
        {
            ("id", "additional_tools") => UuidId("at_"),
            ("id", "custom_tool_call") => HexId("ctc_", 50),
            ("id", "custom_tool_call_output") => UuidId("ctco_"),
            ("id", "function_call") => HexId("fc_", 50),
            ("id", "function_call_output") => UuidId("fco_"),
            ("call_id", "function_call" or "function_call_output" or "custom_tool_call" or "custom_tool_call_output") =>
                HexId("call_", 32) || (value.Length == 29 && value.StartsWith("call_", StringComparison.Ordinal) &&
                    value.Skip(5).All(char.IsAsciiLetterOrDigit)),
            _ => false
        };
        return recognized && !HasLongMatch(value);
    }

    string Replace(string text, ref int matches)
    {
        int offset = 0;
        StringBuilder? result = null;
        while (text.AsSpan(offset).IndexOfAny(search) is >= 0 and var index)
        {
            result ??= new StringBuilder();
            result.Append(text, offset, index).Append(Mask);
            offset += index;
            // Select the longest value at this position, so a shorter key can't expose its suffix.
            var match = byFirst[text[offset]].First(s => text.AsSpan(offset).StartsWith(s, StringComparison.Ordinal));
            offset += match.Length;
            if (++matches > 100_000) throw new UnsafePayload();
        }
        if (result is null) return text;
        string masked = result.Append(text, offset, text.Length - offset).ToString();
        if (Contains(masked)) throw new UnsafePayload();
        return masked;
    }

    public Filtered Filter(byte[] body, bool codex = false)
    {
        using var doc = JsonDocument.Parse(body);
        if (doc.RootElement.ValueKind != JsonValueKind.Object) throw new UnsafePayload();
        using var output = new MemoryStream();
        int matches = 0;
        using (var writer = new Utf8JsonWriter(output, new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
            Write(doc.RootElement, writer, ref matches, Part.Request, codex);
        bool stream = doc.RootElement.TryGetProperty("stream", out var value) && value.ValueKind == JsonValueKind.True;
        return new(matches == 0 ? body : output.ToArray(), matches, stream);
    }

    // A tool may declare an argument called "attachments" without sending any files.
    // Follow only schema edges. Defaults, examples and tool results remain ordinary data.
    enum Part { Data, Request, Input, Content, ClientMetadata, Tool, Schema, Properties, Definitions }

    static Part Child(Part parent, JsonElement item, JsonProperty field)
    {
        bool HasType(string name) => item.TryGetProperty("type", out var type) &&
            type.ValueKind == JsonValueKind.String && type.ValueEquals(name);

        if (field.Value.ValueKind == JsonValueKind.Array)
            return (parent, field.Name) switch
            {
                (Part.Request, "input") => Part.Input,
                (Part.Request, "tools") => Part.Tool,
                (Part.Input, "content") => Part.Content,
                (Part.Input, "tools") when HasType("additional_tools") => Part.Tool,
                (Part.Tool, "tools") when HasType("namespace") => Part.Tool,
                (Part.Schema, "anyOf" or "allOf" or "oneOf" or "prefixItems" or "items") => Part.Schema,
                _ => Part.Data
            };
        if (field.Value.ValueKind != JsonValueKind.Object) return Part.Data;
        return (parent, field.Name) switch
        {
            (Part.Request, "client_metadata") => Part.ClientMetadata,
            (Part.Tool, "function") when HasType("function") => Part.Tool,
            (Part.Tool, "parameters" or "input_schema") => Part.Schema,
            (Part.Schema, "properties") => Part.Properties,
            (Part.Schema, "$defs" or "definitions" or "patternProperties") => Part.Definitions,
            (Part.Schema, "items" or "additionalProperties" or "contains" or "not" or "if" or "then" or "else") => Part.Schema,
            (Part.Properties or Part.Definitions, _) => Part.Schema,
            _ => Part.Data
        };
    }

    // Only fixed Responses vocabulary at its protocol location is structural.
    // Never give arbitrary user objects, schema property names or tool results this exemption.
    static bool ProtocolName(Part part, JsonElement item, string name) => part switch
    {
        Part.Request => name is "model" or "instructions" or "input" or "tools" or "tool_choice"
            or "parallel_tool_calls" or "stream" or "store" or "reasoning" or "text" or "include"
            or "client_metadata" or "prompt_cache_key" or "service_tier",
        Part.Input when name == "input" => item.TryGetProperty("type", out var type) &&
            type.ValueKind == JsonValueKind.String && type.ValueEquals("custom_tool_call"),
        Part.Input => name is "id" or "type" or "role" or "content" or "output" or "call_id"
            or "name" or "arguments" or "tools" or "status" or "summary" or "encrypted_content",
        Part.Content => name is "type" or "text",
        Part.Tool => name is "name" or "description" or "type" or "parameters" or "strict" or "tools",
        Part.Schema => name is "type" or "description" or "items" or "properties" or "required"
            or "additionalProperties" or "enum" or "anyOf" or "oneOf" or "allOf",
        _ => false
    };

    static bool ProtocolLiteral(Part part, string name, string value) => (part, name) switch
    {
        (Part.Request, "tool_choice") => value is "auto" or "none" or "required",
        (Part.Input, "role") => value is "user" or "assistant" or "developer" or "system",
        (Part.Input, "type") => value is "message" or "function_call" or "function_call_output"
            or "custom_tool_call" or "custom_tool_call_output" or "additional_tools" or "reasoning",
        (Part.Content, "type") => value is "input_text" or "output_text",
        (Part.Tool, "type") => value is "function" or "namespace",
        (Part.Schema, "type") => value is "string" or "number" or "integer" or "array" or "object" or "boolean" or "null",
        _ => false
    };

    void Write(JsonElement item, Utf8JsonWriter writer, ref int matches, Part part, bool codex)
    {
        switch (item.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var p in item.EnumerateObject())
                {
                    bool declaration = part == Part.Properties &&
                        p.Value.ValueKind is JsonValueKind.Object or JsonValueKind.True or JsonValueKind.False;
                    if (!declaration && p.Name is "image_url" or "file_data" or "input_audio" or "attachments")
                        throw new UnsafePayload(Rejection.MediaField);
                    if (p.NameEquals("type") && p.Value.ValueKind == JsonValueKind.String)
                    {
                        if (p.Value.ValueEquals("mcp")) throw new UnsafePayload(Rejection.RemoteTool);
                        if (p.Value.GetString() is "input_image" or "image" or "image_url" or "input_audio" or "audio"
                            or "input_file" or "file" or "document" or "computer_screenshot")
                            throw new UnsafePayload(Rejection.UnsupportedItem);
                    }
                    if (codex && p.Value.ValueKind == JsonValueKind.String)
                    {
                        var value = p.Value.GetString()!;
                        // These optional fields cannot use a text placeholder as a valid identifier.
                        if ((part == Part.ClientMetadata && (Contains(p.Name) || Contains(value))) ||
                            (part == Part.Input && p.Name == "id" && value.StartsWith("msg_", StringComparison.Ordinal) && Contains(value)) ||
                            (part == Part.Request && p.Name == "prompt_cache_key" && Contains(value)))
                        {
                            if (++matches > 100_000) throw new UnsafePayload();
                            continue;
                        }
                        if (part == Part.Input && p.Name is "id" or "call_id")
                        {
                            if (value.Contains(Mask, StringComparison.Ordinal) ||
                                (Contains(value) && !GeneratedIdentifier(item, p.Name, value)))
                                throw new UnsafePayload(Rejection.Identifier);
                            writer.WriteString(p.Name, value);
                            continue;
                        }
                        if (ProtocolLiteral(part, p.Name, value))
                        {
                            writer.WriteString(p.Name, value);
                            continue;
                        }
                    }
                    if (!(codex && ProtocolName(part, item, p.Name)) && Contains(p.Name))
                        throw new UnsafePayload(Rejection.PropertyName);
                    writer.WritePropertyName(p.Name);
                    int before = matches;
                    Write(p.Value, writer, ref matches, Child(part, item, p), codex);
                    if (!declaration && before != matches && p.Name is "model" or "type" or "signature" or "encrypted_content" or "thinking")
                        throw new UnsafePayload(Rejection.ProtectedField);
                }
                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var child in item.EnumerateArray())
                    Write(child, writer, ref matches, child.ValueKind == JsonValueKind.Object ? part : Part.Data, codex);
                writer.WriteEndArray();
                break;
            case JsonValueKind.String:
                writer.WriteStringValue(Replace(item.GetString()!, ref matches));
                break;
            default:
                if (item.ValueKind == JsonValueKind.Number && Contains(item.GetRawText())) throw new UnsafePayload(Rejection.NumericValue);
                item.WriteTo(writer);
                break;
        }
    }
}
