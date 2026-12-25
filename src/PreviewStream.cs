using System.Text.Json;

namespace SecretMask;

// Give Codex an offline status message in the Responses API event format.
// No prompt fragments or original credential values are used to build the reply.
internal static class PreviewStream
{
    public static async Task Send(HttpContext ctx, string decision, int matches)
    {
        string text = $"SecretMask local preview. Decision: {decision}. Matches: {matches}. No request sent to a provider.";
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
        await Emit(new("response.completed", 7, Response: response));
    }
}
