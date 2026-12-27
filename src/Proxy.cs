using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;

namespace SecretMask;

internal sealed class Proxy
{
    internal const int MaxBytes = 8 * 1024 * 1024;
    readonly Settings settings;
    readonly HttpClient upstream;
    readonly SecretIndex index;
    readonly GatewayState? gateway;
    readonly AgentHandoffs handoffs;

    public Proxy(Settings settings, HttpClient upstream, GatewayState? gateway)
    {
        if (settings.ChatGpt != (gateway != null)) throw new ArgumentException();
        this.settings = settings;
        this.upstream = upstream;
        this.gateway = gateway;
        handoffs = new(TimeProvider.System, settings.Preview || settings.Block ? null : gateway);
        index = new(settings, gateway);
        // Fresh dev containers need to finish SSH startup before the user can
        // provision secrets. Every request must still pass a fresh scan.
        var initial = settings.WaitForSecrets ? index.TryRefresh(out var empty) : index.Refresh(out empty);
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
        catch { await Reject(ctx, 502, "Proxy or upstream failure."); }
    }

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

        if (gateway != null && req.Method == "GET" && req.Path.Value == "/health" && !req.QueryString.HasValue)
        {
            await Health(ctx);
            return;
        }
        if (gateway != null && (!req.IsHttps || !gateway.Accepts(req.Headers)))
        {
            await Reject(ctx, 401, "SecretMask local authentication required.");
            return;
        }

        var route = ProviderRoute.Match(req, settings.ChatGpt);
        if (route == null)
        {
            await Reject(ctx, 404, "Unsupported route.");
            return;
        }
        if (route.IsModels && settings.Preview)
        {
            // A successful empty catalog hides every model. Declining optional discovery
            // lets Codex discard a stale gateway catalog and use its own bundled models.
            await Reject(ctx, 403, "Model discovery is disabled in offline preview. Use the built-in Codex models.");
            return;
        }

        using var message = route.CreateMessage();
        if (!settings.Preview && !route.Authenticate(req.Headers, message))
        {
            await Reject(ctx, 401, settings.ChatGpt ? "Use your ChatGPT sign-in." : "Supply the provider API key through the client.");
            return;
        }

        if (!route.IsModels && (!MediaTypeHeaderValue.TryParse(req.ContentType, out var media) ||
            !string.Equals(media.MediaType, "application/json", StringComparison.OrdinalIgnoreCase) ||
            (media.CharSet != null && !media.CharSet.Trim('"').Equals("utf-8", StringComparison.OrdinalIgnoreCase)) ||
            (req.Headers.ContentEncoding.Count != 0 && req.Headers.ContentEncoding.ToString() != "identity")))
        {
            await Reject(ctx, 415, "Only uncompressed UTF-8 JSON is supported.");
            return;
        }
        using var input = new MemoryStream();
        if (!route.IsModels) await req.Body.CopyToAsync(input, cancel);
        // Read the latest snapshot after the upload, including any in-flight rotations.
        var filter = index.TryRefresh(out _);
        if (filter is null) { await Unavailable(ctx); return; }
        bool strictBlock = settings.Block || (route.IsAnthropic && !settings.MaskAnthropic);
        var liveIdentity = settings.Preview || strictBlock ? null : gateway;
        HandoffStream? observer = null;
        try
        {
            var cacheKey = route.FilterHeaders(req.Headers, message, filter, settings.Preview, liveIdentity);
            if (!route.IsModels)
            {
                // Receipts bind local IDs. Replacements apply only to the outgoing request.
                var handoff = liveIdentity != null ? AgentHandoffs.Route.Read(req.Headers) : null;
                var result = filter.Filter(input.ToArray(), codex: settings.ChatGpt, allowSmart: !strictBlock,
                    verify: handoff != null ? (item, historical) => handoffs.Verify(handoff, filter, item, historical) : null,
                    cacheKey: cacheKey);
                bool block = result.Matches > 0 && strictBlock;
                if (settings.Preview)
                {
                    await Preview(ctx, result, block, route.IsResponses);
                    return;
                }
                if (block)
                {
                    await Reject(ctx, 403, "Local secret detected. Nothing forwarded.");
                    return;
                }
                message.Content = new ByteArrayContent(result.Body);
                message.Content.Headers.ContentType = new("application/json");
                observer = route.IsResponses && result.Stream && handoff != null
                    ? new HandoffStream(handoffs, handoff, filter) : null;
            }
        }
        catch (UnsafePayload ex)
        {
            await Reject(ctx, 422, RejectionMessage(ex.Reason) + " Nothing forwarded.");
            return;
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            await Reject(ctx, 422, "Invalid or unsupported JSON structure. Nothing forwarded.");
            return;
        }

        // Once dispatch begins, even a failure before the first response byte may follow a send.
        await Relay(ctx, message, observer);
    }

    async Task Health(HttpContext ctx)
    {
        if (index.TryRefresh(out var empty) is null)
        {
            if (!settings.WaitForSecrets) { await Unavailable(ctx); return; }
            ctx.Response.StatusCode = 503;
            await ctx.Response.WriteAsJsonAsync(new GatewayHealth("SecretMask", false, false),
                GatewayJson.Default.GatewayHealth, cancellationToken: ctx.RequestAborted);
            return;
        }
        await ctx.Response.WriteAsJsonAsync(new GatewayHealth("SecretMask", settings.Preview, EmptyStores: empty ? true : null),
            GatewayJson.Default.GatewayHealth, cancellationToken: ctx.RequestAborted);
    }

    static async Task Preview(HttpContext ctx, Filtered result, bool block, bool responses)
    {
        string decision = block ? "block" : result.Matches > 0 ? "mask" : "allow";
        Console.WriteLine($"Preview | {decision} | matches {result.Matches} | no upstream call");
        if (responses && result.Stream)
            await PreviewStream.Send(ctx, decision, result.Matches);
        else
            await ctx.Response.WriteAsJsonAsync(new PreviewDecision(true, false, result.Matches, decision),
                GatewayJson.Default.PreviewDecision, cancellationToken: ctx.RequestAborted);
    }

    static Task Unavailable(HttpContext ctx) =>
        Reject(ctx, 503, "Secret sources unavailable. Check files or restart after intentional removal.");

    async Task Relay(HttpContext ctx, HttpRequestMessage message, HandoffStream? observer)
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

    static string RejectionMessage(Rejection reason)
    {
        // Fixed categories only. Exception text, request paths and field values may contain secrets.
        return reason switch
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
