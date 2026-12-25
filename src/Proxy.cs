using System.Net.Http.Headers;
using System.Text.Json;

namespace SecretMask;

internal sealed class Proxy
{
    internal const int MaxBytes = 8 * 1024 * 1024;
    readonly Settings settings;
    readonly HttpClient upstream;
    readonly SecretIndex index;

    public Proxy(Settings settings, HttpClient upstream)
    {
        this.settings = settings;
        this.upstream = upstream;
        index = new(settings);
        if (index.Refresh().HasShortValues)
            Console.Error.WriteLine("Short values found. Common text can match and block requests. Try --preview with --file.");
    }

    public async Task Handle(HttpContext ctx)
    {
        try { await Serve(ctx); }
        catch (OperationCanceledException) when (ctx.RequestAborted.IsCancellationRequested) { ctx.Abort(); }
        catch (BadHttpRequestException ex) { await Reject(ctx, ex.StatusCode, "Invalid or oversized request."); }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException or UnsafePayload)
        {
            await Reject(ctx, 422, "Unsupported content or unsafe to mask. Nothing forwarded.");
        }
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

        var path = req.Path.Value;
        bool anthropic = path is "/v1/messages" or "/v1/messages/count_tokens";
        if (req.Method != "POST" || (!anthropic &&
            path is not ("/v1/responses" or "/v1/responses/compact" or "/v1/chat/completions")) ||
            (req.QueryString.HasValue && !(anthropic && req.QueryString.Value == "?beta=true")))
        {
            await Reject(ctx, 404, "Unsupported route.");
            return;
        }

        if (!MediaTypeHeaderValue.TryParse(req.ContentType, out var media) ||
            !string.Equals(media.MediaType, "application/json", StringComparison.OrdinalIgnoreCase) ||
            (media.CharSet != null && !media.CharSet.Trim('"').Equals("utf-8", StringComparison.OrdinalIgnoreCase)) ||
            (req.Headers.ContentEncoding.Count != 0 && req.Headers.ContentEncoding.ToString() != "identity"))
        {
            await Reject(ctx, 415, "Only uncompressed UTF-8 JSON is supported.");
            return;
        }

        using var input = new MemoryStream();
        await req.Body.CopyToAsync(input, cancel);
        TextFilter filter;
        try { filter = index.Refresh(); }
        catch
        {
            await Reject(ctx, 503, "Secret sources unavailable. Check files or restart after intentional removal.");
            return;
        }
        var result = filter.Filter(input.ToArray());
        bool block = result.Matches > 0 && (settings.Block || (anthropic && !settings.MaskAnthropic));
        if (settings.Preview)
        {
            string decision = block ? "block" : result.Matches > 0 ? "mask" : "allow";
            Console.WriteLine($"Preview | {decision} | matches {result.Matches} | no upstream call");
            if (path == "/v1/responses" && result.Stream)
            {
                await PreviewStream.Send(ctx, decision, result.Matches);
                return;
            }
            await ctx.Response.WriteAsJsonAsync(new
            {
                preview = true, forwarded = false, matches = result.Matches, decision
            }, cancel);
            return;
        }
        if (block)
        {
            await Reject(ctx, 403, "Local secret detected. Nothing forwarded.");
            return;
        }

        // Fixed origins and paths. Never take a destination or a credential from a secret file.
        string origin = anthropic ? "https://api.anthropic.com" : "https://api.openai.com";
        using var message = new HttpRequestMessage(HttpMethod.Post, origin + path + req.QueryString.Value);
        message.Content = new ByteArrayContent(result.Body);
        message.Content.Headers.ContentType = new("application/json");
        string auth = anthropic ? "x-api-key" : "Authorization";
        var key = req.Headers[auth];
        if (key.Count != 1 || string.IsNullOrWhiteSpace(key[0]) ||
            (!anthropic && !key[0]!.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)))
        {
            await Reject(ctx, 401, "Supply the provider API key through the client.");
            return;
        }
        message.Headers.TryAddWithoutValidation(auth, key[0]);
        string[] allowed = anthropic ? ["anthropic-version", "anthropic-beta"] : ["OpenAI-Organization", "OpenAI-Project", "OpenAI-Beta"];
        foreach (var name in allowed)
        {
            if (!req.Headers.TryGetValue(name, out var values)) continue;
            if (filter.Contains(values.ToString())) throw new UnsafePayload();
            message.Headers.TryAddWithoutValidation(name, values.ToString());
        }

        using var response = await upstream.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cancel);
        if ((int)response.StatusCode is >= 300 and < 400)
        {
            await Reject(ctx, 502, "Upstream redirect refused.");
            return;
        }
        ctx.Response.StatusCode = (int)response.StatusCode;
        ctx.Response.ContentType = response.Content.Headers.ContentType?.ToString() ?? "application/octet-stream";
        foreach (var name in new[] { "request-id", "x-request-id", "retry-after" })
            if (response.Headers.TryGetValues(name, out var values)) ctx.Response.Headers[name] = values.ToArray();
        // Stream SSE chunks as they arrive. Never put secrets back in tool calls.
        await response.Content.CopyToAsync(ctx.Response.Body, cancel);
    }

    static Task Reject(HttpContext ctx, int code, string reason)
    {
        if (ctx.Response.HasStarted)
        {
            ctx.Abort();
            return Task.CompletedTask;
        }
        ctx.Response.StatusCode = code;
        return ctx.Response.WriteAsJsonAsync(new { error = new { type = "local_filter", message = reason } });
    }
}
