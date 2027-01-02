using System.Net.Http.Headers;
using System.Text.RegularExpressions;

namespace SecretMask;

// The allowlist selects the destination, credentials and headers together.
// A caller cannot supply an upstream host or switch providers with a header.
internal sealed partial class ProviderRoute
{
    const string CodexBackend = "https://chatgpt.com/backend-api/codex";
    const string Responses = "/v1/responses";
    enum Provider { ChatGpt, OpenAI, Anthropic, Grok }

    readonly Provider provider;
    readonly string path;
    readonly string query;
    readonly bool gateway;

    ProviderRoute(Provider provider, string path, string query, bool gateway)
    {
        this.provider = provider;
        this.path = path;
        this.query = query;
        this.gateway = gateway;
    }

    internal bool IsModels => path == "/v1/models";
    internal bool IsResponses => path == Responses;
    internal bool IsChatGpt => provider == Provider.ChatGpt;
    internal bool IsAnthropic => provider == Provider.Anthropic;
    internal bool IsChatCompletions => path == "/v1/chat/completions";
    internal bool IsCountTokens => path == "/v1/messages/count_tokens";

    internal bool AllowsResponseHeader(string header)
    {
        string name = header.ToLowerInvariant();
        if (name is "request-id" or "x-request-id" or "retry-after" or "etag" ||
            name.StartsWith("x-ratelimit-", StringComparison.Ordinal)) return true;
        if (IsAnthropic)
            return name == "x-should-retry" || name.StartsWith("anthropic-ratelimit-unified-", StringComparison.Ordinal);
        if (provider == Provider.Grok) return false;
        if (name == "openai-model") return true;
        return IsChatGpt && (name is "x-codex-turn-state" or "x-models-etag" or "x-codex-active-limit" ||
            name.StartsWith("x-codex-primary-", StringComparison.Ordinal) ||
            name.StartsWith("x-codex-secondary-", StringComparison.Ordinal));
    }

    [GeneratedRegex(@"^\?client_version=[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}\z")]
    private static partial Regex VersionQuery();

    internal static ProviderRoute? Match(HttpRequest request, Settings settings)
    {
        string path = request.Path.Value ?? "";
        string query = request.QueryString.Value ?? "";
        // Several providers use the Responses protocol with different credentials.
        // Only the explicit /api prefix switches a TLS request to API-key mode.
        bool chatGpt = settings.ChatGpt;
        if (chatGpt && settings.ApiClients && path.StartsWith("/api/", StringComparison.Ordinal))
        {
            path = path[4..];
            chatGpt = false;
        }
        ProviderRoute Select(Provider target) => new(target, path, query, settings.ChatGpt);
        return (request.Method, path) switch
        {
            ("GET", "/v1/models") when chatGpt && (query == "" || VersionQuery().IsMatch(query))
                => Select(Provider.ChatGpt),
            ("POST", Responses or "/v1/responses/compact") when query == ""
                => Select(chatGpt ? Provider.ChatGpt : Provider.OpenAI),
            ("POST", "/grok/v1/responses" or "/grok/v1/responses/compact") when !chatGpt && query == ""
                => new(Provider.Grok, path["/grok".Length..], query, settings.ChatGpt),
            ("POST", "/v1/chat/completions") when !chatGpt && query == ""
                => Select(Provider.OpenAI),
            ("POST", "/v1/messages" or "/v1/messages/count_tokens") when !chatGpt && query is "" or "?beta=true"
                => Select(Provider.Anthropic),
            _ => null
        };
    }

    internal HttpRequestMessage CreateMessage()
    {
        string target = provider switch
        {
            Provider.ChatGpt => CodexBackend + path[3..],
            Provider.OpenAI => "https://api.openai.com" + path,
            Provider.Grok => "https://api.grok.com" + path,
            Provider.Anthropic => "https://api.anthropic.com" + path,
            _ => throw new InvalidOperationException()
        };
        return new(IsModels ? HttpMethod.Get : HttpMethod.Post, target + query);
    }

    internal bool Authenticate(IHeaderDictionary headers, HttpRequestMessage message)
    {
        string auth = IsAnthropic ? "x-api-key" : "Authorization";
        var key = headers[auth];
        if (key.Count != 1 || key[0] is not { Length: > 0 } value) return false;
        if (gateway && GatewayState.ContainsLocalKey(headers, value)) return false;
        if ((gateway || provider == Provider.Grok) && !IsChatGpt && (headers.ContainsKey("ChatGPT-Account-ID") ||
            headers.ContainsKey(IsAnthropic ? "Authorization" : "x-api-key"))) return false;
        if (IsAnthropic)
        {
            if (value.Any(c => char.IsWhiteSpace(c) || c == ',')) return false;
            if (value.StartsWith("xai-", StringComparison.Ordinal) ||
                (gateway && !value.StartsWith("sk-ant-", StringComparison.Ordinal))) return false;
        }
        else
        {
            if (!AuthenticationHeaderValue.TryParse(value, out var bearer) ||
                !bearer.Scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase) ||
                string.IsNullOrWhiteSpace(bearer.Parameter) ||
                bearer.Parameter.Any(c => char.IsWhiteSpace(c) || c == ',')) return false;
            // Never send a Grok key to another provider or a provider key to Codex.
            var parameter = bearer.Parameter;
            if (parameter.StartsWith("xai-", StringComparison.Ordinal) != (provider == Provider.Grok)) return false;
            bool apiKey = parameter.StartsWith("sk-", StringComparison.Ordinal);
            if (IsChatGpt && apiKey) return false;
            if (gateway && provider == Provider.OpenAI &&
                (!apiKey || parameter.StartsWith("sk-ant-", StringComparison.Ordinal))) return false;
        }
        return message.Headers.TryAddWithoutValidation(auth, value);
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
        if (preview && IsChatGpt) return null;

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

    void CopyHeaders(IHeaderDictionary headers, HttpRequestMessage message, TextFilter filter,
        IReadOnlyDictionary<string, string>? aliases)
    {
        string[] allowed = provider switch
        {
            Provider.ChatGpt => CodexHeaders,
            Provider.Anthropic => ["anthropic-version", "anthropic-beta"],
            Provider.OpenAI => ["OpenAI-Organization", "OpenAI-Project", "OpenAI-Beta"],
            _ => []
        };
        foreach (var name in allowed)
        {
            if (!headers.TryGetValue(name, out var values)) continue;
            if (values.Count != 1) throw new UnsafePayload(Rejection.Header);
            var value = values.ToString();
            if (gateway && GatewayState.ContainsLocalKey(headers, value))
                throw new UnsafePayload(Rejection.Header);
            if (name == "ChatGPT-Account-ID" && value.Contains(',')) throw new UnsafePayload(Rejection.Header);
            if (filter.Contains(value))
            {
                // Optional Codex telemetry can contain version numbers, paths and turn IDs.
                // Omit it on a hit. Account routing must never be dropped or rewritten.
                if (provider != Provider.ChatGpt) throw new UnsafePayload(Rejection.Header);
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
