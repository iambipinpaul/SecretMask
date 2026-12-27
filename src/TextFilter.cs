using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace SecretMask;

// Serialise refreshes, then let concurrent requests use an immutable snapshot.
// Keep rotated values until shutdown because chat histories replay older turns.
internal sealed class SecretIndex(Settings settings)
{
    readonly Lock gate = new();
    // Only strict discovery pins paths. Both policies reread the current stores
    // and use the same retained index, even after the last file disappears.
    readonly StoreDiscovery? trackedStores = settings.Discover && !settings.AllowRemovedSecretFiles ? new() : null;
    readonly HashSet<string> strict = new(StringComparer.Ordinal);
    readonly HashSet<string> smart = new(StringComparer.Ordinal);
    TextFilter? current;

    public TextFilter Refresh() => Refresh(out _);

    public TextFilter Refresh(out bool empty)
    {
        lock (gate)
        {
            var keys = settings.Block ? null : settings.SmartKeys;
            var read = trackedStores is null
                ? SecretSources.Load(settings.Files, settings.Discover, keys, allowEmpty: settings.AllowEmptySecrets)
                : trackedStores.Load(settings.Files, keys, settings.AllowEmptySecrets);
            // Report the current scan separately from retained history.
            empty = read.Strict.Count == 0 && read.Smart.Count == 0;
            if (current is null || !strict.IsSupersetOf(read.Strict) || !smart.IsSupersetOf(read.Smart))
            {
                // A previous smart term may become a credential, even when the
                // set of distinct values has not changed. Never downgrade it.
                var next = strict.Union(read.Strict, StringComparer.Ordinal).ToHashSet(StringComparer.Ordinal);
                var eligible = smart.Union(read.Smart, StringComparer.Ordinal).ToHashSet(StringComparer.Ordinal);
                eligible.ExceptWith(next);
                if (next.Count + eligible.Count > 16_384 || next.Concat(eligible).Sum(x => (long)x.Length) > 4_194_304)
                    throw new InvalidDataException("Secret index exceeds local limits.");
                var filter = new TextFilter(next.Concat(eligible), eligible, settings.AgentNamespace);
                strict.UnionWith(read.Strict);
                smart.UnionWith(read.Smart);
                current = filter;
            }
            return current;
        }
    }
}

internal enum Rejection { UnsafeMatch, MediaField, UnsupportedItem, RemoteTool, PropertyName, ProtectedField, NumericValue, Header, Identifier, ProtectedIdentifier, DamagedId, AmbiguousItem, ReplayState, Review }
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
    readonly HashSet<string> shortTerms;
    readonly Dictionary<char, string[]> byFirst;
    readonly IReadOnlySet<string>? smart;
    readonly string? agentNamespace;
    public bool HasShortValues { get; }

    public TextFilter(IEnumerable<string> literals, IReadOnlySet<string>? smart = null, string? agentNamespace = null)
    {
        this.agentNamespace = agentNamespace;
        this.smart = smart?.Count > 0 ? smart : null;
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
        shortTerms = terms.Where(t => t.Length <= 4).ToHashSet(StringComparer.Ordinal);
        byFirst = terms.GroupBy(s => s[0]).ToDictionary(g => g.Key, g => g.OrderByDescending(x => x.Length).ToArray());
    }

    public bool Contains(string text) => text.AsSpan().IndexOfAny(search) >= 0;

    // Codex supplies the account independently of the prompt. A short hex fragment
    // can occur by chance in a UUID. Keep longer matches and full IDs protected.
    public bool IsRoutingUuid(string value) => CodexProtocol.IsUuid(value) && !HasLongMatch(value);

    // Scan all offsets once, even in long opaque replay fields. A short hit
    // must never hide an overlapping longer secret.
    bool HasLongMatch(string value) => longSearch is not null && value.AsSpan().IndexOfAny(longSearch) >= 0;

    // A restart can replace one PIN with another that occurs just as often.
    // Bind the locations AND widths of all short matches to the exact payload.
    // No matched text or secret-store fingerprint is retained.
    internal string? HandoffPattern(string value, out int count)
    {
        var positions = new byte[value.Length];
        var matches = HandoffMatches(value, positions);
        count = matches ?? 0;
        return matches == null ? null : Convert.ToHexString(SHA256.HashData(positions));
    }

    internal int? HandoffMatches(string value, byte[]? positions = null)
    {
        if (HasLongMatch(value)) return null;
        if (shortTerms.Count == 0 || !Contains(value)) return 0;
        var lookup = shortTerms.GetAlternateLookup<ReadOnlySpan<char>>();
        int count = 0;
        for (int i = 0; i < value.Length; i++)
            for (int width = 1; width <= Math.Min(4, value.Length - i); width++)
                if (lookup.Contains(value.AsSpan(i, width)))
                {
                    count++;
                    if (positions != null) positions[i] |= (byte)(1 << (width - 1));
                }
        return count;
    }

    // Only an explicit prose field can use the word rule. Contains() stays
    // strict for keys, headers, protocol validation and automatic approvals.
    (int Index, int Length) Find(string text, int offset, bool prose, int verifiedPrefix = 0)
    {
        while (text.AsSpan(offset).IndexOfAny(search) is >= 0 and var index)
        {
            offset += index;
            foreach (var term in byFirst[text[offset]])
            {
                if (!text.AsSpan(offset).StartsWith(term, StringComparison.Ordinal)) continue;
                // Still check for credentials that straddle the label/body boundary.
                if (offset + term.Length <= verifiedPrefix && term.Length <= 4) continue;
                if (prose && smart != null && smart.Contains(term) &&
                    ((offset > 0 && char.IsAsciiLetter(text[offset - 1])) ||
                     (offset + term.Length < text.Length && char.IsAsciiLetter(text[offset + term.Length]))))
                    continue;
                return (offset, term.Length);
            }
            // Do not jump past another secret starting inside an ignored word.
            offset++;
        }
        return (-1, 0);
    }

    static void RecordMatch(ref int matches)
    {
        if (++matches > 100_000) throw new UnsafePayload();
    }

    string Replace(string text, ref int matches, bool prose = false, int verifiedPrefix = 0)
    {
        int before = matches;
        int offset = 0;
        StringBuilder? result = null;
        while (Find(text, offset, prose, verifiedPrefix) is (>= 0, _) and var match)
        {
            result ??= new StringBuilder();
            result.Append(text, offset, match.Index - offset).Append(Mask);
            offset = match.Index + match.Length;
            RecordMatch(ref matches);
        }
        if (result is null) return text;
        string masked = result.Append(text, offset, text.Length - offset).ToString();
        if (Find(masked, 0, prose, verifiedPrefix).Index < 0) return masked;
        // Masking a neighbor can turn an embedded word into a standalone value.
        // Rescan the original strictly once, retaining the final safety check.
        if (!prose) throw new UnsafePayload();
        matches = before;
        return Replace(text, ref matches, verifiedPrefix: verifiedPrefix);
    }

    static JsonDocument ParseRequest(byte[] body, bool codex)
    {
        // Decide the policy from the same unambiguous keys that will be forwarded.
        try { return JsonDocument.Parse(body, new JsonDocumentOptions { AllowDuplicateProperties = !codex }); }
        catch (JsonException) when (codex) { throw new UnsafePayload(Rejection.AmbiguousItem); }
    }

    public Filtered Filter(byte[] body, bool codex = false, bool allowSmart = true,
        Func<JsonElement, bool, AgentHandoffs.Proof>? verify = null, (string Original, string Alias)? cacheKey = null)
    {
        using var doc = ParseRequest(body, codex);
        if (doc.RootElement.ValueKind != JsonValueKind.Object) throw new UnsafePayload();
        bool review = codex && CodexProtocol.CheckReview(doc.RootElement, this);
        int lastUser = !review && verify != null && doc.RootElement.TryGetProperty("input", out var input)
            && input.ValueKind == JsonValueKind.Array ? CodexProtocol.LastUserTurn(input) : -1;
        using var output = new MemoryStream();
        int matches = 0;
        using (var writer = new Utf8JsonWriter(output, new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
            Write(doc.RootElement, writer, ref matches, Part.Request, codex, allowSmart && smart != null,
                verify: verify, cacheKey: cacheKey, lastUser: lastUser);
        bool stream = doc.RootElement.TryGetProperty("stream", out var value) && value.ValueKind == JsonValueKind.True;
        return new(matches == 0 ? body : output.ToArray(), matches, stream);
    }

    // A tool may declare an argument called "attachments" without sending any files.
    // Follow only schema edges. Defaults, examples and tool results remain ordinary data.
    enum Part { Data, Request, Input, Content, Summary, ClientMetadata, ItemMetadata, Tool, Schema, Properties, Definitions, Reasoning, TextOptions, ChatMessage, ChatContent }

    static Part Child(Part parent, JsonElement item, JsonProperty field)
    {
        bool HasType(string name) => item.TryGetProperty("type", out var type) &&
            type.ValueKind == JsonValueKind.String && type.ValueEquals(name);

        if (field.Value.ValueKind == JsonValueKind.Array)
            return (parent, field.Name) switch
            {
                (Part.Request, "input") => Part.Input,
                (Part.Request, "messages") => Part.ChatMessage,
                (Part.ChatMessage, "content") => Part.ChatContent,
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
            (Part.Input, "internal_chat_message_metadata_passthrough") when
                item.TryGetProperty("type", out var type) && type.ValueKind == JsonValueKind.String &&
                CodexProtocol.IsInputType(type.GetString()!) => Part.ItemMetadata,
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
        Part.Input when name is "author" or "recipient" => kind == "agent_message",
        Part.Input when name == "phase" => kind == "message",
        Part.Input when name == "execution" => kind is "tool_search_call" or "tool_search_output",
        Part.Input when name == "namespace" => kind is "function_call" or "custom_tool_call"
            or "function_call_output" or "custom_tool_call_output",
        Part.Input => name is "id" or "type" or "role" or "content" or "output" or "call_id"
            or "name" or "arguments" or "tools" or "status" or "summary" or "encrypted_content",
        Part.Content => name is "type" or "text" or "encrypted_content",
        Part.Summary => name is "type" or "text",
        Part.Reasoning => name is "effort" or "summary" or "context",
        Part.TextOptions => name is "verbosity" or "format",
        Part.Tool => name is "name" or "description" or "type" or "parameters" or "strict" or "tools",
        Part.Schema => name is "type" or "description" or "items" or "properties" or "required"
            or "additionalProperties" or "enum" or "anyOf" or "oneOf" or "allOf",
        _ => false
    };

    // Keep structural vocabulary distinct from variables. A name or a familiar
    // value inside an arbitrary tool result must never select a protocol rule.
    enum Handling { Text, Optional, Id, State, Literal, Setting, Protected, Arguments, Result }

    static Handling Policy(Part part, string? kind, JsonElement item, string name, string value)
    {
        if (part == Part.Input)
        {
            if (name == "id" && CodexProtocol.IsOptionalMessageId(kind, item, value)) return Handling.Optional;
            if (name is "id" or "call_id") return Handling.Id;
            if (name == "encrypted_content" && CodexProtocol.IsReplayItem(kind)) return Handling.State;
            if (name == "arguments" && kind is "function_call" or "tool_search_call") return Handling.Arguments;
            if (name == "output" && kind is "function_call_output" or "custom_tool_call_output") return Handling.Result;
        }

        return (part, name) switch
        {
            (Part.Request, "prompt_cache_key") or (Part.ClientMetadata, _) => Handling.Optional,
            (Part.Request, "model") => Option(CodexProtocol.IsKnownModel(value)),
            (Part.Request, "service_tier") => Option(value is "auto" or "default" or "flex" or "priority" or "fast" or "scale"),
            (Part.Request, "tool_choice") => Option(value is "auto" or "none" or "required"),
            (Part.Reasoning, "context") => Option(value == "all_turns"),
            (Part.Reasoning, "summary") => Option(value is "auto" or "concise" or "detailed"),
            (Part.Reasoning, "effort") => Option(value is "none" or "minimal" or "low" or "medium" or "high"
                or "xhigh" or "max" or "ultra" or "persistent"),
            (Part.TextOptions, "verbosity") => Option(value is "low" or "medium" or "high"),
            (Part.Input, "status") when CodexProtocol.IsInputType(kind ?? "") =>
                Option(value is "completed" or "in_progress" or "incomplete" or "failed"),
            (Part.Input, "execution") when kind is "tool_search_call" or "tool_search_output" =>
                Option(value is "client" or "server"),
            (Part.Input, "phase") when kind == "message" => Option(value is "commentary" or "partial_answer" or "final_answer"),
            (Part.Input, "role") => Fixed(value is "user" or "assistant" or "developer" or "system"),
            (Part.Input, "type") => Fixed(CodexProtocol.IsInputType(value)),
            (Part.Content, "type") => Fixed(value is "input_text" or "output_text" or "reasoning_text" or "text" or "encrypted_content"),
            (Part.Summary, "type") => Fixed(value == "summary_text"),
            (Part.Tool, "type") => Fixed(value is "function" or "namespace"),
            (Part.Schema, "type") => Fixed(value is "string" or "number" or "integer" or "array" or "object" or "boolean" or "null"),
            (Part.Tool or Part.Input, "name" or "namespace") => Handling.Protected,
            _ => Handling.Text
        };

        static Handling Option(bool known) => known ? Handling.Setting : Handling.Protected;
        static Handling Fixed(bool known) => known ? Handling.Literal : Handling.Protected;
    }

    // Returns true when this field was emitted intact, rewritten, or omitted.
    // All other values go through the regular recursive content scanner.
    bool WriteControl(JsonElement item, JsonProperty field, Part part, string? kind,
        Utf8JsonWriter writer, ref int matches)
    {
        string name = field.Name;
        if (field.Value.ValueKind != JsonValueKind.String)
        {
            if (part == Part.Input && (name is "id" or "call_id") && field.Value.ValueKind != JsonValueKind.Null)
                throw new UnsafePayload(Rejection.Identifier);
            return false;
        }
        var value = field.Value.GetString()!;
        var policy = Policy(part, kind, item, name, value);
        switch (policy)
        {
            case Handling.Text:
                return false;
            case Handling.Optional:
                if (part == Part.Input && value.Contains(Mask, StringComparison.Ordinal))
                    throw new UnsafePayload(Rejection.DamagedId);
                if (!Contains(value) && !(part == Part.ClientMetadata && Contains(name))) return false;
                RecordMatch(ref matches);
                return true;
            case Handling.Id:
                if (value.Contains(Mask, StringComparison.Ordinal)) throw new UnsafePayload(Rejection.DamagedId);
                if (HasLongMatch(value)) throw new UnsafePayload(Rejection.ProtectedIdentifier);
                if (Contains(value) && !CodexProtocol.IsGeneratedId(kind, name, value))
                    throw new UnsafePayload(Rejection.Identifier);
                break;
            case Handling.State:
                if (value.Contains(Mask, StringComparison.Ordinal) || HasLongMatch(value) ||
                    (Contains(value) && !CodexProtocol.IsReplayState(kind, item, value)))
                    throw new UnsafePayload(Rejection.ReplayState);
                break;
            case Handling.Literal:
                // Fixed public vocabulary such as "function_call_output".
                break;
            case Handling.Setting:
                if (HasLongMatch(value)) throw new UnsafePayload(Rejection.ProtectedField);
                break;
            case Handling.Protected:
                if (Contains(value) || value.Contains(Mask, StringComparison.Ordinal))
                    throw new UnsafePayload(Rejection.ProtectedField);
                break;
            case Handling.Arguments:
            case Handling.Result:
                var call = policy == Handling.Arguments && kind == "function_call" ? item : default;
                return WriteEmbeddedJson(name, value, policy, writer, ref matches, call);
            default:
                throw new UnsafePayload();
        }
        writer.WriteString(name, value);
        return true;
    }

    // A function argument or tool result can itself be a JSON document.
    // Only the direct arguments object can omit optional numeric controls.
    // The inner data never inherits the outer request's protocol exceptions.
    bool WriteEmbeddedJson(string name, string value, Handling policy, Utf8JsonWriter writer, ref int matches,
        JsonElement call)
    {
        if (!value.Contains('\\') && (policy == Handling.Result || !Contains(value))) return false;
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
            Write(data.RootElement, inner, ref matches, Part.Data, codex: false, call: call);
        if (matches == before)
        {
            if (Contains(value)) throw new UnsafePayload(Rejection.ProtectedField);
            return false;
        }
        var result = Encoding.UTF8.GetString(buffer.GetBuffer(), 0, checked((int)buffer.Length));
        if (Contains(result)) throw new UnsafePayload();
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

    static bool IsProse(Part part, JsonElement item, string name)
    {
        if (part == Part.Request) return name is "input" or "instructions";
        if (part is not (Part.Input or Part.Content or Part.ChatMessage or Part.ChatContent)) return false;
        if (item.TryGetProperty("role", out var role) && (role.ValueKind != JsonValueKind.String ||
            role.GetString() is not ("user" or "assistant" or "system" or "developer"))) return false;
        if (!item.TryGetProperty("type", out var type))
            return (part is Part.Input or Part.ChatMessage) && name == "content" && role.ValueKind == JsonValueKind.String;
        if (type.ValueKind != JsonValueKind.String) return false;
        return part switch
        {
            Part.Input => name == "content" && type.GetString() is "message" or "agent_message",
            Part.Content or Part.ChatContent => name == "text" && type.GetString() is "input_text" or "output_text" or "text",
            _ => false
        };
    }

    bool OptionalNumber(bool codex, Part part, JsonElement call, JsonElement item, JsonProperty field)
    {
        if (call.ValueKind == JsonValueKind.Object)
            return ReplayControls.CanOmit(call, item, field, agentNamespace);
        // Client-supplied creation times can have fractional seconds.
        return codex && part == Part.ItemMetadata && field.NameEquals("create_time") &&
            field.Value.TryGetDouble(out double timestamp) && double.IsFinite(timestamp) && timestamp >= 0;
    }

    void Write(JsonElement item, Utf8JsonWriter writer, ref int matches, Part part, bool codex,
        bool allowSmart = false, JsonElement call = default,
        Func<JsonElement, bool, AgentHandoffs.Proof>? verify = null, AgentHandoffs.Proof verified = default,
        (string Original, string Alias)? cacheKey = null, int lastUser = -1)
    {
        switch (item.ValueKind)
        {
            case JsonValueKind.Object:
                string? kind = codex && part == Part.Input && item.TryGetProperty("type", out var type)
                    && type.ValueKind == JsonValueKind.String ? type.GetString() : null;
                writer.WriteStartObject();
                foreach (var p in item.EnumerateObject())
                {
                    bool declaration = part == Part.Properties &&
                        p.Value.ValueKind is JsonValueKind.Object or JsonValueKind.True or JsonValueKind.False;
                    if (!declaration && p.Name is "image_url" or "file_data" or "input_audio" or "attachments")
                        throw new UnsafePayload(Rejection.MediaField);
                    if (p.NameEquals("type") && p.Value.ValueKind == JsonValueKind.String)
                    {
                        if (codex && p.Value.ValueEquals("image_generation_call")) throw new UnsafePayload(Rejection.UnsupportedItem);
                        if (p.Value.ValueEquals("mcp")) throw new UnsafePayload(Rejection.RemoteTool);
                        if (p.Value.GetString() is "input_image" or "image" or "image_url" or "input_audio" or "audio"
                            or "input_file" or "file" or "document" or "computer_screenshot")
                            throw new UnsafePayload(Rejection.UnsupportedItem);
                    }
                    if (!(codex && ProtocolName(part, kind, p.Name)) && Contains(p.Name)
                        && !(codex && part == Part.ClientMetadata && p.Value.ValueKind == JsonValueKind.String))
                        throw new UnsafePayload(Rejection.PropertyName);
                    if (codex && (part == Part.Content && p.NameEquals("encrypted_content") && item.Equals(verified.Encrypted)
                        || part == Part.Input && verified.Addresses && p.Name is "author" or "recipient"
                        || part == Part.Input && verified.Arguments && p.NameEquals("arguments")
                        || part == Part.Input && verified.TaskResult && p.NameEquals("output")))
                    {
                        // Only the verified JSON node can retain its exact upstream value.
                        p.WriteTo(writer);
                        continue;
                    }
                    if (codex && part == Part.Content && p.NameEquals("text") && item.Equals(verified.Label))
                    {
                        writer.WriteString(p.Name, Replace(p.Value.GetString()!, ref matches, verifiedPrefix: verified.Prefix));
                        continue;
                    }
                    if (codex && part == Part.Request && cacheKey is { } key && p.NameEquals("prompt_cache_key") &&
                        p.Value.ValueKind == JsonValueKind.String && p.Value.ValueEquals(key.Original))
                    {
                        RecordMatch(ref matches);
                        writer.WriteString(p.Name, key.Alias);
                        continue;
                    }
                    if (codex && WriteControl(item, p, part, kind, writer, ref matches)) continue;
                    if (p.Value.ValueKind == JsonValueKind.Number)
                    {
                        if (!Contains(p.Value.GetRawText()))
                        {
                            p.WriteTo(writer);
                            continue;
                        }
                        if (!OptionalNumber(codex, part, call, item, p))
                            throw new UnsafePayload(Rejection.NumericValue);
                        RecordMatch(ref matches);
                        continue;
                    }
                    writer.WritePropertyName(p.Name);
                    int before = matches;
                    if (allowSmart && p.Value.ValueKind == JsonValueKind.String && IsProse(part, item, p.Name))
                        writer.WriteStringValue(Replace(p.Value.GetString()!, ref matches, prose: true));
                    else
                    {
                        var child = Child(part, item, p);
                        bool smartChild = allowSmart &&
                            (child is not (Part.Content or Part.ChatContent) || IsProse(part, item, p.Name));
                        // Only the direct arguments object gets search's numeric policy.
                        bool search = kind == "tool_search_call" && p.NameEquals("arguments") &&
                            p.Value.ValueKind == JsonValueKind.Object;
                        Write(p.Value, writer, ref matches, child, codex, smartChild, call: search ? item : default,
                            verify: verify, verified: verified, lastUser: child == Part.Input ? lastUser : -1);
                    }
                    if (codex && before != matches && (part == Part.Reasoning && p.Name is "context" or "effort" or "summary"
                        || part == Part.TextOptions && p.Name == "verbosity"
                        || part == Part.Request && p.Name is "service_tier" or "tool_choice"
                        || part == Part.Input && (p.Name is "encrypted_function_args" or "status" or "phase" or "execution"
                            || kind == "local_shell_call" && p.Name == "action")))
                        throw new UnsafePayload(Rejection.ProtectedField);
                    if (!declaration && before != matches && p.Name is "model" or "type" or "signature" or "encrypted_content" or "thinking")
                        throw new UnsafePayload(Rejection.ProtectedField);
                }
                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                int index = 0;
                foreach (var child in item.EnumerateArray())
                {
                    if (part == Part.Content && child.Equals(verified.Omit))
                    {
                        RecordMatch(ref matches);
                        continue;
                    }
                    if (codex && part == Part.Input && child.ValueKind == JsonValueKind.Array)
                        throw new UnsafePayload(Rejection.AmbiguousItem);
                    var proof = verified;
                    if (codex && part == Part.Input && verify != null && child.ValueKind == JsonValueKind.Object &&
                        child.TryGetProperty("type", out var itemType) && itemType.ValueKind == JsonValueKind.String &&
                        itemType.GetString() is "agent_message" or "function_call_output" or "function_call")
                        proof = verify(child, index < lastUser);
                    Write(child, writer, ref matches, child.ValueKind == JsonValueKind.Object ? part : Part.Data,
                        codex, allowSmart, verify: verify, verified: proof);
                    index++;
                }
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
