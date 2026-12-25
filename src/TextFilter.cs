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

internal sealed class UnsafePayload : Exception;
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

    public Filtered Filter(byte[] body)
    {
        using var doc = JsonDocument.Parse(body);
        if (doc.RootElement.ValueKind != JsonValueKind.Object) throw new UnsafePayload();
        using var output = new MemoryStream();
        int matches = 0;
        using (var writer = new Utf8JsonWriter(output, new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
            Write(doc.RootElement, writer, ref matches);
        bool stream = doc.RootElement.TryGetProperty("stream", out var value) && value.ValueKind == JsonValueKind.True;
        return new(matches == 0 ? body : output.ToArray(), matches, stream);
    }

    void Write(JsonElement item, Utf8JsonWriter writer, ref int matches)
    {
        switch (item.ValueKind)
        {
            case JsonValueKind.Object:
                writer.WriteStartObject();
                foreach (var p in item.EnumerateObject())
                {
                    // Never rename protocol fields or rewrite signed/binary blocks.
                    if (Contains(p.Name) || p.Name is "image_url" or "file_data" or "input_audio" or "attachments")
                        throw new UnsafePayload();
                    if (p.NameEquals("type") && p.Value.ValueKind == JsonValueKind.String &&
                        p.Value.GetString() is "input_image" or "image" or "image_url" or "input_audio" or "audio"
                            or "input_file" or "file" or "document" or "computer_screenshot" or "mcp")
                        throw new UnsafePayload();
                    writer.WritePropertyName(p.Name);
                    int before = matches;
                    Write(p.Value, writer, ref matches);
                    if (before != matches && p.Name is "model" or "type" or "signature" or "encrypted_content" or "thinking")
                        throw new UnsafePayload();
                }
                writer.WriteEndObject();
                break;
            case JsonValueKind.Array:
                writer.WriteStartArray();
                foreach (var child in item.EnumerateArray()) Write(child, writer, ref matches);
                writer.WriteEndArray();
                break;
            case JsonValueKind.String:
                writer.WriteStringValue(Replace(item.GetString()!, ref matches));
                break;
            default:
                if (item.ValueKind == JsonValueKind.Number && Contains(item.GetRawText())) throw new UnsafePayload();
                item.WriteTo(writer);
                break;
        }
    }
}
