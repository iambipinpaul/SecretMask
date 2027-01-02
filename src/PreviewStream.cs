using System.Text.Json;
using System.Text.Json.Nodes;

namespace SecretMask;

// Each client gets its native reply format. Never echo a request field (even
// the model name), a prompt fragment or a credential in an offline decision.
internal static class PreviewStream
{
    static string Status(string decision, int matches) =>
        $"SecretMask local preview. Decision: {decision}. Matches: {matches}. No request sent to a provider.";

    public static async Task Send(HttpContext ctx, string decision, int matches)
    {
        string text = Status(decision, matches);
        string id = $"resp_local_{Guid.NewGuid():N}";
        string itemId = $"msg_local_{Guid.NewGuid():N}";
        var part = new PreviewPart("output_text", text, []);
        var item = new PreviewItem(itemId, "message", "assistant", "completed", [part]);
        var start = item with { Status = "in_progress", Content = [] };
        var response = new PreviewResponse(id, "response", "completed", [item]);
        var beginning = response with { Status = "in_progress", Output = [] };
        ctx.Response.ContentType = "text/event-stream";
        Task Emit(PreviewEvent evt) => ctx.Response.WriteAsync(
            $"data: {JsonSerializer.Serialize(evt, GatewayJson.Default.PreviewEvent)}\n\n", ctx.RequestAborted);
        await Emit(new("response.created", 0, Response: beginning));
        await Emit(new("response.output_item.added", 1, OutputIndex: 0, Item: start));
        await Emit(new("response.content_part.added", 2, OutputIndex: 0, ItemId: itemId, ContentIndex: 0, Part: part with { Text = "" }));
        await Emit(new("response.output_text.delta", 3, OutputIndex: 0, ItemId: itemId, ContentIndex: 0, Delta: text));
        await Emit(new("response.output_text.done", 4, OutputIndex: 0, ItemId: itemId, ContentIndex: 0, Text: text));
        await Emit(new("response.content_part.done", 5, OutputIndex: 0, ItemId: itemId, ContentIndex: 0, Part: part));
        await Emit(new("response.output_item.done", 6, OutputIndex: 0, Item: item));
        // Grok Build retries a completed turn without usage. No model ran.
        await Emit(new("response.completed", 7, Response: response with { Usage = new(0, 0, 0) }));
    }

    public static async Task SendChat(HttpContext ctx, ProviderRoute route, bool stream, string decision, int matches)
    {
        string text = Status(decision, matches);
        if (!stream || route.IsCountTokens)
        {
            // Keep the original decision fields for direct JSON checks. The
            // preview has no tokenizer, so all synthetic usage counts are zero.
            var reply = route.IsCountTokens ? new JsonObject { ["input_tokens"] = 0 }
                : route.IsAnthropic ? Message(text)
                : Completion($"chatcmpl-local-{Guid.NewGuid():N}", text, stream: false, finished: true);
            reply["preview"] = true;
            reply["forwarded"] = false;
            reply["matches"] = matches;
            reply["decision"] = decision;
            await ctx.Response.WriteAsJsonAsync(reply, GatewayJson.Default.JsonObject, cancellationToken: ctx.RequestAborted);
            return;
        }

        ctx.Response.ContentType = "text/event-stream";
        Task Emit(JsonObject data, string? name = null)
        {
            if (name != null) data["type"] = name;
            string prefix = name == null ? "" : $"event: {name}\n";
            return ctx.Response.WriteAsync(prefix + "data: " + data.ToJsonString() + "\n\n", ctx.RequestAborted);
        }
        if (route.IsChatCompletions)
        {
            string id = $"chatcmpl-local-{Guid.NewGuid():N}";
            await Emit(Completion(id, text, stream: true, finished: false));
            await Emit(Completion(id, "", stream: true, finished: true));
            await ctx.Response.WriteAsync("data: [DONE]\n\n", ctx.RequestAborted);
            return;
        }

        await Emit(new() { ["message"] = Message(null) }, "message_start");
        await Emit(new()
        {
            ["index"] = 0,
            ["content_block"] = new JsonObject { ["type"] = "text", ["text"] = "" }
        }, "content_block_start");
        await Emit(new()
        {
            ["index"] = 0,
            ["delta"] = new JsonObject { ["type"] = "text_delta", ["text"] = text }
        }, "content_block_delta");
        await Emit(new() { ["index"] = 0 }, "content_block_stop");
        await Emit(new()
        {
            ["delta"] = new JsonObject { ["stop_reason"] = "end_turn", ["stop_sequence"] = null },
            ["usage"] = new JsonObject { ["output_tokens"] = 0 }
        }, "message_delta");
        await Emit(new(), "message_stop");
    }

    static JsonObject Message(string? text) => new()
    {
        ["id"] = $"msg_local_{Guid.NewGuid():N}",
        ["type"] = "message",
        ["role"] = "assistant",
        ["model"] = "secretmask-preview",
        ["stop_reason"] = text == null ? null : "end_turn",
        ["stop_sequence"] = null,
        ["content"] = text == null ? new JsonArray() : new JsonArray(new JsonObject { ["type"] = "text", ["text"] = text }),
        ["usage"] = new JsonObject { ["input_tokens"] = 0, ["output_tokens"] = 0 }
    };

    static JsonObject Completion(string id, string text, bool stream, bool finished) => new()
    {
        ["id"] = id,
        ["object"] = stream ? "chat.completion.chunk" : "chat.completion",
        ["created"] = 0,
        ["model"] = "secretmask-preview",
        ["choices"] = new JsonArray(new JsonObject
        {
            ["index"] = 0,
            ["finish_reason"] = finished ? "stop" : null,
            [stream ? "delta" : "message"] = stream && finished ? new JsonObject()
                : new JsonObject { ["role"] = "assistant", ["content"] = text }
        })
    };
}
