using System.Text.Json.Serialization;

namespace SecretMask;

// Only the gateway's own output has a fixed schema. User and provider input
// stays on the JsonDocument / Utf8JsonWriter path.
[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.SnakeCaseLower,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(string))]
[JsonSerializable(typeof(System.Text.Json.Nodes.JsonObject))]
[JsonSerializable(typeof(List<string>))]
[JsonSerializable(typeof(GatewayHealth))]
[JsonSerializable(typeof(PreviewDecision))]
[JsonSerializable(typeof(ErrorResponse))]
[JsonSerializable(typeof(PreviewEvent))]
[JsonSerializable(typeof(AgentHandoffs.Saved[]))]
internal partial class GatewayJson : JsonSerializerContext;

internal sealed record GatewayHealth(string Service, bool Preview, bool? Ready = null, bool? EmptyStores = null);
internal sealed record PreviewDecision(bool Preview, bool Forwarded, int Matches, string Decision);
internal sealed record ErrorResponse(GatewayError Error);
internal sealed record GatewayError(string Type, string Message);

internal sealed record PreviewPart(string Type, string Text, string[] Annotations);
internal sealed record PreviewItem(string Id, string Type, string Role, string Status, PreviewPart[] Content);
internal sealed record PreviewUsage(int InputTokens, int OutputTokens, int TotalTokens);
internal sealed record PreviewResponse(string Id, string Object, string Status, PreviewItem[] Output, PreviewUsage? Usage = null);
internal sealed record PreviewEvent(string Type, int SequenceNumber, PreviewResponse? Response = null,
    int? OutputIndex = null, PreviewItem? Item = null, string? ItemId = null, int? ContentIndex = null,
    PreviewPart? Part = null, string? Delta = null, string? Text = null);
