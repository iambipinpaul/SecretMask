using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace SecretMask;

internal sealed partial class Proxy
{
    internal const int MaxBytes = 8 * 1024 * 1024;
    const string CodexBackend = "https://chatgpt.com/backend-api/codex";
    const string Responses = "/v1/responses";
    readonly Settings settings;
    readonly HttpClient upstream;
    readonly SecretIndex index;
    readonly GatewayState? gateway;
    readonly AgentHandoffs handoffs;

    static readonly string[] CodexHeaders =
    [
        "ChatGPT-Account-ID", "Originator", "User-Agent", "Version", "Accept", "OpenAI-Beta",
        "Session-ID", "Thread-ID", "X-Client-Request-ID", "X-Codex-Turn-State", "X-Codex-Turn-Metadata",
        "X-Codex-Session-ID", "X-Codex-Window-ID", "X-Codex-Subagent", "X-Codex-Parent-Thread-ID",
        "X-Codex-Beta-Features", "X-Codex-Installation-ID", "If-None-Match"
    ];

    public Proxy(Settings settings, HttpClient upstream, GatewayState? gateway)
    {
        if (settings.ChatGpt != (gateway != null)) throw new ArgumentException();
        this.settings = settings;
        this.upstream = upstream;
        this.gateway = gateway;
        handoffs = new(TimeProvider.System, settings.Preview || settings.Block ? null : gateway);
        index = new(settings);
        // Fresh dev containers need to finish SSH startup before the user can
        // provision secrets. Every request must still pass Refresh() below.
        var initial = settings.WaitForSecrets ? Refresh(out var empty) : index.Refresh(out empty);
        if (empty)
            Console.Error.WriteLine("No secret values found. Live forwarding is enabled with an empty store.");
        if (initial?.HasShortValues == true)
            Console.Error.WriteLine("Short values found. Common text can match and block requests. Try --preview with --file.");
    }

    public async Task Handle(HttpContext ctx)
    {
        try { await Serve(ctx); }
        catch (OperationCanceledException) when (ctx.RequestAborted.IsCancellationRequested) { ctx.Abort(); }
        catch (BadHttpRequestException ex) { await Reject(ctx, ex.StatusCode, "Invalid or oversized request."); }
        catch (UnsafePayload ex)
        {
            // Fixed categories only. Exception text, request paths and field values may contain secrets.
            string reason = ex.Reason switch
            {
                Rejection.MediaField => "Attachment or media field detected. Send text only.",
                Rejection.UnsupportedItem => "Unsupported image, file or audio item. Send text only.",
                Rejection.RemoteTool => "Remote MCP tool detected. Remote tool requests are unsupported.",
                Rejection.PropertyName => "Secret matched a JSON field name.",
                Rejection.ProtectedField => "Secret matched a protected protocol field.",
                Rejection.NumericValue => "Secret matched a numeric value that cannot be replaced with text.",
                Rejection.Header => "Repeated or sensitive request header.",
                Rejection.Identifier => "A Codex ID has an unexpected format or a short match in an unrecognized field.",
                Rejection.ProtectedIdentifier => "A Codex ID contains a protected value of five or more characters.",
                Rejection.DamagedId => "A Codex ID already contains a mask. Retry in a new chat.",
                Rejection.AmbiguousItem => "Malformed Codex input or duplicate JSON fields.",
                Rejection.ReplayState => "Encrypted reasoning or compaction state cannot be safely replayed.",
                Rejection.Review => "Cannot preserve the planned action and decision schema for automatic review. Check the action manually.",
                _ => "Request cannot be safely masked."
            };
            await Reject(ctx, 422, reason + " Nothing forwarded.");
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            await Reject(ctx, 422, "Invalid or unsupported JSON structure. Nothing forwarded.");
        }
        catch { await Reject(ctx, 502, "Proxy or upstream failure."); }
    }

    [GeneratedRegex(@"^\?client_version=[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}\z")]
    private static partial Regex VersionQuery();

    async Task Serve(HttpContext ctx)
    {
        var req = ctx.Request;
        var cancel = ctx.RequestAborted;
        ctx.Response.Headers.CacheControl = "no-store";
        if (req.Host.Host is not ("127.0.0.1" or "localhost") ||
            req.Headers.ContainsKey("Origin") || req.Headers.ContainsKey("Sec-Fetch-Site"))
        {
            await Reject(ctx, 403, "Use a local API client.");
            return;
        }

        string path = req.Path.Value ?? "";
        string query = req.QueryString.Value ?? "";
        bool chatGpt = gateway != null;
        bool health = chatGpt && req.Method == "GET" && path == "/health" && query.Length == 0;
        if (health)
        {
            if (Refresh(out var empty) is null)
            {
                if (!settings.WaitForSecrets) { await Unavailable(ctx); return; }
                ctx.Response.StatusCode = 503;
                await ctx.Response.WriteAsJsonAsync(new GatewayHealth("SecretMask", false, false),
                    GatewayJson.Default.GatewayHealth, cancellationToken: cancel);
                return;
            }
            await ctx.Response.WriteAsJsonAsync(new GatewayHealth("SecretMask", settings.Preview, EmptyStores: empty ? true : null),
                GatewayJson.Default.GatewayHealth, cancellationToken: cancel);
            return;
        }
        if (gateway != null && (!req.IsHttps || !gateway.Accepts(req.Headers)))
        {
            await Reject(ctx, 401, "SecretMask local authentication required.");
            return;
        }

        bool models = chatGpt && req.Method == "GET" && path == "/v1/models";
        bool anthropic = !chatGpt && path is "/v1/messages" or "/v1/messages/count_tokens";
        bool post = req.Method == "POST" && (path is Responses or "/v1/responses/compact" ||
            (!chatGpt && path == "/v1/chat/completions") || anthropic);
        if ((!models && !post) ||
            (query.Length > 0 && !(models && VersionQuery().IsMatch(query)) && !(anthropic && query == "?beta=true")))
        {
            await Reject(ctx, 404, "Unsupported route.");
            return;
        }
        if (models && settings.Preview)
        {
            // A successful empty catalog hides every model. Declining optional discovery
            // lets Codex discard a stale gateway catalog and use its own bundled models.
            await Reject(ctx, 403, "Model discovery is disabled in offline preview. Use the built-in Codex models.");
            return;
        }

        // Only validated paths and queries can reach these fixed HTTPS destinations.
        string target = chatGpt ? CodexBackend + path[3..] + query
            : (anthropic ? "https://api.anthropic.com" : "https://api.openai.com") + path + query;
        using var message = new HttpRequestMessage(models ? HttpMethod.Get : HttpMethod.Post, target);
        if (!settings.Preview && !Authenticate(req, message, anthropic, chatGpt))
        {
            await Reject(ctx, 401, chatGpt ? "Use your ChatGPT sign-in." : "Supply the provider API key through the client.");
            return;
        }

        if (post && (!MediaTypeHeaderValue.TryParse(req.ContentType, out var media) ||
            !string.Equals(media.MediaType, "application/json", StringComparison.OrdinalIgnoreCase) ||
            (media.CharSet != null && !media.CharSet.Trim('"').Equals("utf-8", StringComparison.OrdinalIgnoreCase)) ||
            (req.Headers.ContentEncoding.Count != 0 && req.Headers.ContentEncoding.ToString() != "identity")))
        {
            await Reject(ctx, 415, "Only uncompressed UTF-8 JSON is supported.");
            return;
        }
        using var input = new MemoryStream();
        if (post) await req.Body.CopyToAsync(input, cancel);
        // Read the latest snapshot after the upload, including any in-flight rotations.
        var filter = Refresh(out _);
        if (filter is null) { await Unavailable(ctx); return; }
        if (query.Length > 0 && filter.Contains(query))
        {
            if (!models) throw new UnsafePayload();
            // client_version is optional. Never echo a matching value into a URL.
            message.RequestUri = new Uri(CodexBackend + "/models");
        }
        var aliases = post && !settings.Preview && !settings.Block && gateway != null
            ? CacheAliases(req.Headers, gateway, filter) : null;
        if (!settings.Preview) CopyHeaders(req, message, filter, anthropic, chatGpt, aliases);
        if (models)
        {
            await Relay(ctx, message);
            return;
        }
        bool strictBlock = settings.Block || (anthropic && !settings.MaskAnthropic);
        var route = chatGpt && !settings.Preview && !strictBlock ? AgentHandoffs.Route.Read(req.Headers) : null;
        // A reviewer has a different thread ID but uses the parent's session
        // as its cache key. Never accept a key supplied by unrelated metadata.
        (string Original, string Alias)? cacheKey = null;
        if (aliases != null)
        {
            var id = req.Headers["Session-ID"].FirstOrDefault() ?? req.Headers["Thread-ID"].FirstOrDefault();
            if (id != null && aliases.TryGetValue(id, out var alias)) cacheKey = (id, alias);
        }
        var result = filter.Filter(input.ToArray(), codex: chatGpt, allowSmart: !strictBlock,
            verify: route != null ? (item, historical) => handoffs.Verify(route, filter, item, historical) : null, cacheKey: cacheKey);
        bool block = result.Matches > 0 && strictBlock;
        if (settings.Preview)
        {
            string decision = block ? "block" : result.Matches > 0 ? "mask" : "allow";
            Console.WriteLine($"Preview | {decision} | matches {result.Matches} | no upstream call");
            if (path == Responses && result.Stream)
                await PreviewStream.Send(ctx, decision, result.Matches);
            else
                await ctx.Response.WriteAsJsonAsync(new PreviewDecision(true, false, result.Matches, decision),
                    GatewayJson.Default.PreviewDecision, cancellationToken: cancel);
            return;
        }
        if (block)
        {
            await Reject(ctx, 403, "Local secret detected. Nothing forwarded.");
            return;
        }
        message.Content = new ByteArrayContent(result.Body);
        message.Content.Headers.ContentType = new("application/json");
        var observer = path == Responses && result.Stream && route != null
            ? new HandoffStream(handoffs, route, filter) : null;
        await Relay(ctx, message, observer);
    }

    TextFilter? Refresh(out bool empty)
    {
        try { return index.Refresh(out empty); }
        catch { empty = false; return null; }
    }

    static Task Unavailable(HttpContext ctx) =>
        Reject(ctx, 503, "Secret sources unavailable. Check files or restart after intentional removal.");

    static bool Authenticate(HttpRequest req, HttpRequestMessage message, bool anthropic, bool chatGpt)
    {
        string auth = anthropic ? "x-api-key" : "Authorization";
        var key = req.Headers[auth];
        if (key.Count != 1 || key[0] is not { Length: > 0 } value) return false;
        if (!anthropic && (!AuthenticationHeaderValue.TryParse(value, out var bearer) ||
            !bearer.Scheme.Equals("Bearer", StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(bearer.Parameter) || bearer.Parameter.Any(c => char.IsWhiteSpace(c) || c == ',') ||
            (chatGpt && bearer.Parameter.StartsWith("sk-", StringComparison.Ordinal)))) return false;
        return message.Headers.TryAddWithoutValidation(auth, value);
    }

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

    static void CopyHeaders(HttpRequest req, HttpRequestMessage message, TextFilter filter, bool anthropic, bool chatGpt,
        IReadOnlyDictionary<string, string>? aliases)
    {
        string[] allowed = chatGpt ? CodexHeaders : anthropic ? ["anthropic-version", "anthropic-beta"]
            : ["OpenAI-Organization", "OpenAI-Project", "OpenAI-Beta"];
        foreach (var name in allowed)
        {
            if (!req.Headers.TryGetValue(name, out var values)) continue;
            if (values.Count != 1) throw new UnsafePayload(Rejection.Header);
            var value = values.ToString();
            if (name == "ChatGPT-Account-ID" && value.Contains(',')) throw new UnsafePayload(Rejection.Header);
            if (filter.Contains(value))
            {
                // Optional Codex telemetry can contain version numbers, paths and turn IDs.
                // Omit it on a hit. Account routing must never be dropped or rewritten.
                if (!chatGpt) throw new UnsafePayload(Rejection.Header);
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

    async Task Relay(HttpContext ctx, HttpRequestMessage message, HandoffStream? observer = null)
    {
        var cancel = ctx.RequestAborted;
        using var response = await upstream.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cancel);
        if ((int)response.StatusCode is >= 300 and < 400 && response.StatusCode != HttpStatusCode.NotModified)
        {
            await Reject(ctx, 502, "Upstream redirect refused.");
            return;
        }
        ctx.Response.StatusCode = (int)response.StatusCode;
        foreach (var header in response.Headers)
        {
            string name = header.Key.ToLowerInvariant();
            if (name is "request-id" or "x-request-id" or "retry-after" or "etag" or "x-codex-turn-state"
                or "x-models-etag" or "openai-model" or "x-codex-active-limit"
                || name.StartsWith("x-ratelimit-", StringComparison.Ordinal) ||
                name.StartsWith("x-codex-primary-", StringComparison.Ordinal) ||
                name.StartsWith("x-codex-secondary-", StringComparison.Ordinal))
                ctx.Response.Headers[header.Key] = header.Value.ToArray();
        }
        if (response.StatusCode is HttpStatusCode.NotModified or HttpStatusCode.NoContent) return;
        ctx.Response.ContentType = response.Content.Headers.ContentType?.ToString() ?? "application/octet-stream";
        // Stream SSE chunks as they arrive. Never put secrets back in tool calls.
        // ChatGPT can omit Content-Type on a streaming Responses reply. The
        // observer still requires a complete SSE event and a known tool call.
        var media = response.Content.Headers.ContentType?.MediaType;
        if (observer != null && response.StatusCode == HttpStatusCode.OK &&
            response.Content.Headers.ContentEncoding.Count == 0 &&
            (media == null || media.Equals("text/event-stream", StringComparison.OrdinalIgnoreCase)))
        {
            var stream = await response.Content.ReadAsStreamAsync(cancel);
            await observer.Relay(stream, ctx.Response.Body, cancel);
        }
        else await response.Content.CopyToAsync(ctx.Response.Body, cancel);
    }

    static Task Reject(HttpContext ctx, int code, string reason)
    {
        if (ctx.Response.HasStarted)
        {
            ctx.Abort();
            return Task.CompletedTask;
        }
        ctx.Response.StatusCode = code;
        return ctx.Response.WriteAsJsonAsync(new ErrorResponse(new GatewayError("local_filter", reason)),
            GatewayJson.Default.ErrorResponse);
    }
}
