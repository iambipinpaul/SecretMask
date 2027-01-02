using System.Net.Http.Headers;
using System.Text.RegularExpressions;

namespace SecretMask;

// Only the native ChatGPT backend can receive a live request. The client
// cannot supply another origin, even when ChatGPT rejects a sign-in.
internal sealed partial class ProviderRoute
{
    const string CodexBackend = "https://chatgpt.com/backend-api/codex";
    const string Responses = "/v1/responses";
    readonly string path;
    readonly string query;

    ProviderRoute(string path, string query)
    {
        this.path = path;
        this.query = query;
    }

    internal bool IsModels => path == "/v1/models";
    internal bool IsResponses => path == Responses;

    [GeneratedRegex(@"^\?client_version=[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}\z")]
    private static partial Regex VersionQuery();

    internal static ProviderRoute? Match(HttpRequest request)
    {
        string path = request.Path.Value ?? "";
        string query = request.QueryString.Value ?? "";
        return (request.Method, path) switch
        {
            ("GET", "/v1/models") when query == "" || VersionQuery().IsMatch(query) => new(path, query),
            ("POST", Responses or "/v1/responses/compact") when query == "" => new(path, query),
            _ => null
        };
    }

    internal HttpRequestMessage CreateMessage() =>
        new(IsModels ? HttpMethod.Get : HttpMethod.Post, CodexBackend + path[3..] + query);

    internal static bool Authenticate(IHeaderDictionary headers, HttpRequestMessage message, bool preview)
    {
        // The generated Codex config requires ChatGPT sign-in. Reject common
        // provider credentials locally too. Only ChatGPT can validate a session.
        if (headers.ContainsKey("x-api-key") || headers.ContainsKey("api-key")) return false;
        if (!headers.TryGetValue("Authorization", out var values)) return preview;
        if (values.Count != 1 || values[0] is not { Length: > 0 } value ||
            GatewayState.ContainsLocalKey(headers, value) ||
            !AuthenticationHeaderValue.TryParse(value, out var bearer) ||
            !bearer.Scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(bearer.Parameter) ||
            bearer.Parameter.Any(c => char.IsWhiteSpace(c) || c == ',')) return false;

        var token = bearer.Parameter;
        if (token.StartsWith("sk-", StringComparison.OrdinalIgnoreCase) ||
            token.StartsWith("xai-", StringComparison.OrdinalIgnoreCase) ||
            token.StartsWith("ghp_", StringComparison.OrdinalIgnoreCase) ||
            token.StartsWith("github_pat_", StringComparison.OrdinalIgnoreCase)) return false;
        return preview || message.Headers.TryAddWithoutValidation("Authorization", value);
    }

    // Inspect the query even in preview. Only live masking may substitute a
    // cache key, and it must use the same alias as the direct routing headers.
    internal (string Original, string Alias)? FilterHeaders(IHeaderDictionary headers, HttpRequestMessage message,
        TextFilter filter, bool preview, GatewayState? cacheIdentity)
    {
        if (query.Length > 0 && filter.Contains(query))
        {
            if (!IsModels) throw new UnsafePayload();
            message.RequestUri = new Uri(CodexBackend + "/models");
        }
        if (preview) return null;

        var aliases = !IsModels && cacheIdentity != null ? CacheAliases(headers, cacheIdentity, filter) : null;
        CopyHeaders(headers, message, filter, aliases);
        if (aliases == null) return null;

        // A reviewer has its own thread but uses the parent's session for caching.
        var id = headers["Session-ID"].FirstOrDefault() ?? headers["Thread-ID"].FirstOrDefault();
        return id != null && aliases.TryGetValue(id, out var alias) ? (id, alias) : null;
    }

    static readonly string[] CodexHeaders =
    [
        "ChatGPT-Account-ID", "Originator", "User-Agent", "Version", "Accept", "OpenAI-Beta",
        "Session-ID", "Thread-ID", "X-Client-Request-ID", "X-Codex-Turn-State", "X-Codex-Turn-Metadata",
        "X-Codex-Session-ID", "X-Codex-Window-ID", "X-Codex-Subagent", "X-Codex-Parent-Thread-ID",
        "X-Codex-Beta-Features", "X-Codex-Installation-ID", "If-None-Match"
    ];

    // Only direct routing headers establish a binding. Never infer it from a
    // body value, tool output, or arbitrary client metadata. The handoff checks
    // still use the local IDs. Only the upstream request gets the replacements.
    static Dictionary<string, string>? CacheAliases(IHeaderDictionary headers, GatewayState identity, TextFilter filter)
    {
        Dictionary<string, string>? aliases = null;
        string? scope = null;
        foreach (var name in new[] { "Session-ID", "Thread-ID", "X-Codex-Parent-Thread-ID" })
        {
            if (!headers.TryGetValue(name, out var values) || values.Count != 1 ||
                values[0] is not { Length: 36 } value || aliases?.ContainsKey(value) == true ||
                !filter.Contains(value) || !filter.IsRoutingUuid(value) || value[14] is not ('4' or '7') ||
                value[19] is not ('8' or '9' or 'a' or 'b' or 'A' or 'B')) continue;
            scope ??= AgentHandoffs.Route.AccountScope(headers);
            for (int attempt = 0; attempt < 128; attempt++)
            {
                string candidate = identity.CacheAlias(scope, value, attempt);
                if (filter.Contains(candidate)) continue;
                (aliases ??= new(StringComparer.Ordinal)).Add(value, candidate);
                break;
            }
            // No safe candidate means ordinary omission, never the original ID.
        }
        return aliases;
    }

    static void CopyHeaders(IHeaderDictionary headers, HttpRequestMessage message, TextFilter filter,
        IReadOnlyDictionary<string, string>? aliases)
    {
        foreach (var name in CodexHeaders)
        {
            if (!headers.TryGetValue(name, out var values)) continue;
            if (values.Count != 1) throw new UnsafePayload(Rejection.Header);
            var value = values.ToString();
            if (GatewayState.ContainsLocalKey(headers, value))
                throw new UnsafePayload(Rejection.Header);
            if (name == "ChatGPT-Account-ID" && value.Contains(',')) throw new UnsafePayload(Rejection.Header);
            if (filter.Contains(value))
            {
                // Optional Codex telemetry can contain version numbers, paths and turn IDs.
                // Omit it on a hit. Account routing must never be dropped or rewritten.
                if (name == "ChatGPT-Account-ID")
                {
                    if (!filter.IsRoutingUuid(value)) throw new UnsafePayload(Rejection.Header);
                }
                else if (aliases != null && name is ("Session-ID" or "Thread-ID" or "X-Codex-Session-ID"
                    or "X-Client-Request-ID" or "X-Codex-Parent-Thread-ID") && aliases.TryGetValue(value, out var alias))
                    value = alias;
                else continue;
            }
            message.Headers.TryAddWithoutValidation(name, value);
        }
    }
}
