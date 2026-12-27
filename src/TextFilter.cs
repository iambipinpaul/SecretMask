using System.Buffers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace SecretMask;

internal enum Rejection
{
    UnsafeMatch, MediaField, UnsupportedItem, RemoteTool, PropertyName, ProtectedField, NumericValue,
    Header, Identifier, ProtectedIdentifier, DamagedId, AmbiguousItem, ReplayState, Review
}

internal sealed class UnsafePayload(Rejection reason = Rejection.UnsafeMatch) : Exception
{
    public Rejection Reason { get; } = reason;
}
internal sealed record Filtered(byte[] Body, int Matches, bool Stream);

// Immutable search snapshot shared by concurrent requests. Each JSON traversal owns its match count.
internal sealed class TextFilter
{
    internal const string Mask = "[SECRET]";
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
    internal bool HasLongMatch(string value) => longSearch is not null && value.AsSpan().IndexOfAny(longSearch) >= 0;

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

    internal static void RecordMatch(ref int matches)
    {
        if (++matches > 100_000) throw new UnsafePayload();
    }

    internal string Replace(string text, ref int matches, bool prose = false, int verifiedPrefix = 0)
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
        var request = new RequestWriter(this, agentNamespace, verify, cacheKey);
        using var output = new MemoryStream();
        int matches;
        using (var writer = new Utf8JsonWriter(output, new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping }))
            matches = request.WriteRequest(doc.RootElement, writer, codex, allowSmart && smart != null);
        bool stream = doc.RootElement.TryGetProperty("stream", out var value) && value.ValueKind == JsonValueKind.True;
        return new(matches == 0 ? body : output.ToArray(), matches, stream);
    }
}
