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
        var part = new { type = "output_text", text, annotations = Array.Empty<object>() };
        var item = new { id = itemId, type = "message", role = "assistant", status = "completed", content = new[] { part } };
        var start = item with { status = "in_progress", content = [] };
        var response = new { id, @object = "response", status = "completed", output = new[] { item } };
        var beginning = response with { status = "in_progress", output = [] };
        ctx.Response.ContentType = "text/event-stream";
        Task Emit(object evt) => ctx.Response.WriteAsync($"data: {JsonSerializer.Serialize(evt)}\n\n", ctx.RequestAborted);
        await Emit(new { type = "response.created", sequence_number = 0, response = beginning });
        await Emit(new { type = "response.output_item.added", sequence_number = 1, output_index = 0, item = start });
        await Emit(new { type = "response.content_part.added", sequence_number = 2, output_index = 0, item_id = itemId, content_index = 0, part = part with { text = "" } });
        await Emit(new { type = "response.output_text.delta", sequence_number = 3, output_index = 0, item_id = itemId, content_index = 0, delta = text });
        await Emit(new { type = "response.output_text.done", sequence_number = 4, output_index = 0, item_id = itemId, content_index = 0, text });
        await Emit(new { type = "response.content_part.done", sequence_number = 5, output_index = 0, item_id = itemId, content_index = 0, part });
        await Emit(new { type = "response.output_item.done", sequence_number = 6, output_index = 0, item });
        await Emit(new { type = "response.completed", sequence_number = 7, response });
    }
}
