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

internal enum Rejection { UnsafeMatch, MediaField, UnsupportedItem, RemoteTool, PropertyName, ProtectedField, NumericValue, Header, Identifier, DamagedId, AmbiguousItem, ReplayState, Review }
internal sealed class UnsafePayload(Rejection reason = Rejection.UnsafeMatch) : Exception
{
    public Rejection Reason { get; } = reason;
}
internal sealed record Filtered(byte[] Body, int Matches, bool Stream);

internal sealed class TextFilter
{
    const string Mask = "[SECRET]";
    readonly SearchValues<string> search;
    readonly SearchValues<string>? longSearch;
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
        var longer = terms.Where(t => t.Length >= 5).ToArray();
        if (longer.Length > 0)
            longSearch = longer.Length == terms.Count ? search : SearchValues.Create(longer, StringComparison.Ordinal);
        byFirst = terms.GroupBy(s => s[0]).ToDictionary(g => g.Key, g => g.OrderByDescending(x => x.Length).ToArray());
    }

    public bool Contains(string text) => text.AsSpan().IndexOfAny(search) >= 0;

    // Codex supplies the account independently of the prompt. A short hex fragment
    // can occur by chance in a UUID. Keep longer matches and full IDs protected.
    public bool IsRoutingUuid(string value) => CodexProtocol.IsUuid(value) && !HasLongMatch(value);

    // Scan all offsets once, even in long opaque replay fields. A short hit
    // must never hide an overlapping longer secret.
    bool HasLongMatch(string value) => longSearch is not null && value.AsSpan().IndexOfAny(longSearch) >= 0;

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
        if (codex) CodexProtocol.CheckReview(doc.RootElement, this);
        using var output = new MemoryStream();
        int matches = 0;
        using (var writer = new Utf8JsonWriter(output, new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
            Write(doc.RootElement, writer, ref matches, Part.Request, codex);
        bool stream = doc.RootElement.TryGetProperty("stream", out var value) && value.ValueKind == JsonValueKind.True;
        return new(matches == 0 ? body : output.ToArray(), matches, stream);
    }

    // A tool may declare an argument called "attachments" without sending any files.
    // Follow only schema edges. Defaults, examples and tool results remain ordinary data.
    enum Part { Data, Request, Input, Content, Summary, ClientMetadata, Tool, Schema, Properties, Definitions, Reasoning, TextOptions }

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
                (Part.Input, "summary") when HasType("reasoning") => Part.Summary,
                (Part.Input, "tools") when HasType("additional_tools") || HasType("tool_search_output") => Part.Tool,
                (Part.Tool, "tools") when HasType("namespace") => Part.Tool,
                (Part.Schema, "anyOf" or "allOf" or "oneOf" or "prefixItems" or "items") => Part.Schema,
                _ => Part.Data
            };
        if (field.Value.ValueKind != JsonValueKind.Object) return Part.Data;
        return (parent, field.Name) switch
        {
            (Part.Request, "client_metadata") => Part.ClientMetadata,
            (Part.Request, "reasoning") => Part.Reasoning,
            (Part.Request, "text") => Part.TextOptions,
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
    static bool ProtocolName(Part part, string? kind, string name) => part switch
    {
        Part.Request => name is "model" or "instructions" or "input" or "tools" or "tool_choice"
            or "parallel_tool_calls" or "stream" or "store" or "reasoning" or "text" or "include"
            or "client_metadata" or "prompt_cache_key" or "service_tier",
        Part.Input when name == "input" => kind == "custom_tool_call",
        Part.Input => name is "id" or "type" or "role" or "content" or "output" or "call_id"
            or "name" or "arguments" or "tools" or "status" or "summary" or "encrypted_content",
        Part.Content or Part.Summary => name is "type" or "text",
        Part.Reasoning => name is "effort" or "summary" or "context",
        Part.TextOptions => name is "verbosity" or "format",
        Part.Tool => name is "name" or "description" or "type" or "parameters" or "strict" or "tools",
        Part.Schema => name is "type" or "description" or "items" or "properties" or "required"
            or "additionalProperties" or "enum" or "anyOf" or "oneOf" or "allOf",
        _ => false
    };

    static bool ProtocolLiteral(Part part, string name, string value) => (part, name) switch
    {
        // ChatGPT can route approval checks to this fixed model independently
        // of the selected chat model. Never generalize this to arbitrary slugs.
        (Part.Request, "model") => value == "codex-auto-review",
        (Part.Request, "tool_choice") => value is "auto" or "none" or "required",
        (Part.Reasoning, "context") => value == "all_turns",
        (Part.Reasoning, "summary") => value is "auto" or "concise" or "detailed",
        (Part.Reasoning, "effort") => value is "none" or "minimal" or "low" or "medium" or "high" or "xhigh" or "max" or "ultra" or "persistent",
        (Part.TextOptions, "verbosity") => value is "low" or "medium" or "high",
        (Part.Input, "role") => value is "user" or "assistant" or "developer" or "system",
        (Part.Input, "type") => value is "message" or "function_call" or "function_call_output"
            or "custom_tool_call" or "custom_tool_call_output" or "additional_tools" or "reasoning" or "compaction"
            or "web_search_call" or "file_search_call" or "tool_search_call" or "tool_search_output",
        (Part.Content, "type") => value is "input_text" or "output_text",
        (Part.Summary, "type") => value == "summary_text",
        (Part.Tool, "type") => value is "function" or "namespace",
        (Part.Schema, "type") => value is "string" or "number" or "integer" or "array" or "object" or "boolean" or "null",
        _ => false
    };

    void Write(JsonElement item, Utf8JsonWriter writer, ref int matches, Part part, bool codex)
    {
        switch (item.ValueKind)
        {
            case JsonValueKind.Object:
                string? kind = codex && part == Part.Input ? CodexProtocol.ItemType(item) : null;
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
                            if (value.Contains(Mask, StringComparison.Ordinal))
                                throw new UnsafePayload(Rejection.DamagedId);
                            if (Contains(value) && (!CodexProtocol.IsGeneratedId(kind, p.Name, value) || HasLongMatch(value)))
                                throw new UnsafePayload(Rejection.Identifier);
                            writer.WriteString(p.Name, value);
                            continue;
                        }
                        if (part == Part.Input && p.NameEquals("encrypted_content") && kind is "reasoning" or "compaction")
                        {
                            if (value.Contains(Mask, StringComparison.Ordinal) ||
                                (Contains(value) && (!CodexProtocol.IsReplayState(kind, item, value) || HasLongMatch(value))))
                                throw new UnsafePayload(Rejection.ReplayState);
                            writer.WriteString(p.Name, value);
                            continue;
                        }
                        if (ProtocolLiteral(part, p.Name, value))
                        {
                            if ((part is Part.Reasoning or Part.TextOptions || p.NameEquals("model")) && HasLongMatch(value))
                                throw new UnsafePayload(Rejection.ProtectedField);
                            writer.WriteString(p.Name, value);
                            continue;
                        }
                    }
                    if (!(codex && ProtocolName(part, kind, p.Name)) && Contains(p.Name))
                        throw new UnsafePayload(Rejection.PropertyName);
                    writer.WritePropertyName(p.Name);
                    int before = matches;
                    Write(p.Value, writer, ref matches, Child(part, item, p), codex);
                    if (codex && before != matches && (part == Part.Reasoning && p.Name is "context" or "effort" or "summary"
                        || part == Part.TextOptions && p.Name == "verbosity"))
                        throw new UnsafePayload(Rejection.ProtectedField);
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
