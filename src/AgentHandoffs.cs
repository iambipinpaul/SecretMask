using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace SecretMask;

// Per live gateway. Only completed calls received from the fixed upstream can
// create receipts. Never learn from client history, headers alone, or tool output.
internal sealed class AgentHandoffs(TimeProvider clock)
{
    const int Capacity = 1024;
    static readonly TimeSpan Lifetime = TimeSpan.FromHours(2);
    readonly Lock gate = new();
    readonly Dictionary<Key, Receipt> receipts = new();
    readonly record struct Key(string Account, Guid Session, Guid Sender, string Target, string Digest);
    sealed record Receipt(long Created, string Author, Guid? Receiver, int Matches);

    internal sealed record Route(string Account, Guid Session, Guid Thread, Guid? Parent)
    {
        public static Route? Read(IHeaderDictionary headers)
        {
            static Guid? Id(string value) => Guid.TryParseExact(value, "D", out var id) && id != Guid.Empty ? id : null;
            if (Id(headers["Session-ID"].ToString()) is not { } session ||
                Id(headers["Thread-ID"].ToString()) is not { } thread) return null;
            Guid? parent = Id(headers["X-Codex-Parent-Thread-ID"].ToString());
            if (headers.ContainsKey("X-Codex-Parent-Thread-ID") && (parent == null || parent == thread)) return null;
            if (parent == null && thread != session) return null;
            string account = headers["ChatGPT-Account-ID"].ToString();
            // Keep a digest only. A bearer refresh without account routing is a new scope.
            return new(Digest(account.Length == 0 ? "token:" + headers.Authorization : "account:" + account),
                session, thread, parent);
        }
    }

    static string Digest(string text) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    static string? Field(JsonElement item, string name) =>
        item.ValueKind == JsonValueKind.Object && item.TryGetProperty(name, out var value) &&
        value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    static bool ValidName(string name) => name.Length is > 0 and <= 96 &&
        name.All(c => char.IsAsciiLetterOrDigit(c) || c is '_' or '-');

    bool Current(Receipt receipt) => clock.GetElapsedTime(receipt.Created) < Lifetime;

    string? SenderPath(Route route)
    {
        if (route.Parent == null) return "/root";
        foreach (var (key, receipt) in receipts)
            if (key.Account == route.Account && key.Session == route.Session && key.Sender == route.Parent &&
                receipt.Receiver == route.Thread && Current(receipt)) return key.Target;
        return null;
    }

    // A spawn names a direct child. Subsequent messages may refer to the same
    // child by its short name or absolute path. Do not infer arbitrary routes.
    internal void Observe(Route route, TextFilter filter, ReadOnlyMemory<byte> data)
    {
        try
        {
            var options = new JsonDocumentOptions { AllowDuplicateProperties = false };
            using var doc = JsonDocument.Parse(data, options);
            var root = doc.RootElement;
            if (Field(root, "type") != "response.output_item.done" || !root.TryGetProperty("item", out var item) ||
                Field(item, "type") != "function_call" || Field(item, "namespace") != "collaboration" ||
                Field(item, "name") is not ("spawn_agent" or "send_message" or "followup_task") ||
                Field(item, "status") != "completed" ||
                !CodexProtocol.IsGeneratedId("function_call", "call_id", Field(item, "call_id") ?? "") ||
                Field(item, "arguments") is not { } args) return;
            using var parsed = JsonDocument.Parse(args, options);
            bool spawn = Field(item, "name") == "spawn_agent";
            var target = Field(parsed.RootElement, spawn ? "task_name" : "target");
            var payload = Field(parsed.RootElement, "message");
            if (target is null || payload is null || !CodexProtocol.IsOpaqueValue(payload) ||
                filter.HandoffMatches(payload) is not { } matches) return;
            var digest = Digest(payload);
            lock (gate)
            {
                string? author = SenderPath(route);
                if (author == null || author.Length > 512) return;
                string prefix = author + "/";
                if (!spawn && target.StartsWith(prefix, StringComparison.Ordinal)) target = target[prefix.Length..];
                if (!ValidName(target)) return;
                var key = new Key(route.Account, route.Session, route.Thread, prefix + target, digest);
                if (receipts.TryGetValue(key, out var prior) && Current(prior)) return;
                // Follow-ups may only reuse a child already bound by its spawn.
                Guid? child = null;
                if (!spawn)
                {
                    foreach (var (other, receipt) in receipts)
                        if (other.Sender == route.Thread && other.Account == key.Account && other.Session == key.Session &&
                            other.Target == key.Target && receipt.Receiver != null && Current(receipt))
                        {
                            if (child != null && child != receipt.Receiver) return;
                            child = receipt.Receiver;
                        }
                    if (child == null) return;
                }
                if (receipts.Count >= Capacity)
                    receipts.Remove(receipts.MinBy(p => p.Value.Created).Key);
                receipts[key] = new(clock.GetTimestamp(), author, child, matches);
            }
        }
        // Invalid JSON and invalid escaped Unicode cannot establish provenance.
        catch (Exception ex) when (ex is JsonException or InvalidOperationException) { }
    }

    // Return the exact JSON node. Equal-looking values elsewhere in the same
    // request, including text and tool results, must still be scanned.
    internal JsonElement VerifiedPart(Route route, TextFilter filter, JsonElement item)
    {
        if (route.Parent is not { } parent || Field(item, "type") != "agent_message" ||
            !CodexProtocol.IsGeneratedId("agent_message", "id", Field(item, "id") ?? "") ||
            Field(item, "author") is not { } author || Field(item, "recipient") is not { } recipient ||
            !item.TryGetProperty("content", out var parts) || parts.ValueKind != JsonValueKind.Array ||
            parts.GetArrayLength() != 2 || Field(parts[0], "type") != "input_text" ||
            Field(parts[0], "text") == null || Field(parts[1], "type") != "encrypted_content" ||
            Field(parts[1], "encrypted_content") is not { } value || !CodexProtocol.IsOpaqueValue(value) ||
            filter.HandoffMatches(value) is not { } matches)
            return default;
        var key = new Key(route.Account, route.Session, parent, recipient, Digest(value));
        lock (gate)
        {
            if (!receipts.TryGetValue(key, out var receipt) || receipt.Author != author ||
                receipt.Matches != matches || !Current(receipt) ||
                receipt.Receiver is { } receiver && receiver != route.Thread) return default;
            // The child ID isn't assigned until Codex runs the call. Bind the
            // first matching delivery under the lock, then allow retries only there.
            if (receipt.Receiver == null) receipts[key] = receipt with { Receiver = route.Thread };
            return parts[1];
        }
    }
}
