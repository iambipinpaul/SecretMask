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
    readonly record struct Key(string Account, Guid Session, Guid Parent, string ChildPath, string Digest, bool Reply = false);
    sealed record Receipt(long Created, string ParentPath, Guid? ChildThread, int Matches,
        string CallId, string Method, string ArgumentsDigest, bool AbsoluteTarget);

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
            return new(AccountScope(headers), session, thread, parent);
        }

        internal static string AccountScope(IHeaderDictionary headers)
        {
            string account = headers["ChatGPT-Account-ID"].ToString();
            // Keep a digest only. A bearer refresh without account routing is a new scope.
            return Digest(account.Length == 0 ? "token:" + headers.Authorization : "account:" + account);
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
            if (key.Account == route.Account && key.Session == route.Session && key.Parent == route.Parent &&
                receipt.ChildThread == route.Thread && Current(receipt)) return key.ChildPath;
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
            var method = Field(item, "name")!;
            var callId = Field(item, "call_id")!;
            var argsDigest = Digest(args);
            bool absoluteTarget = !spawn && target.StartsWith('/');
            lock (gate)
            {
                string? author = SenderPath(route);
                if (author == null || author.Length > 512) return;
                // Index both directions by the original parent-child relationship.
                // Only an observed child may issue a reply to its direct parent.
                if (Field(item, "name") == "send_message" && route.Parent is { } parent &&
                    (target == author[..author.LastIndexOf('/')] || target == ".."))
                {
                    Save(new(route.Account, route.Session, parent, author, digest, Reply: true),
                        new(clock.GetTimestamp(), author[..author.LastIndexOf('/')], route.Thread, matches,
                            callId, method, argsDigest, absoluteTarget));
                    return;
                }
                string prefix = author + "/";
                if (!spawn && target.StartsWith(prefix, StringComparison.Ordinal)) target = target[prefix.Length..];
                if (!ValidName(target)) return;
                var key = new Key(route.Account, route.Session, route.Thread, prefix + target, digest);
                // Follow-ups may only reuse a child already bound by its spawn.
                Guid? child = null;
                if (!spawn)
                {
                    foreach (var (other, receipt) in receipts)
                        if (other.Parent == route.Thread && other.Account == key.Account && other.Session == key.Session &&
                            other.ChildPath == key.ChildPath && receipt.ChildThread != null && Current(receipt))
                        {
                            if (child != null && child != receipt.ChildThread) return;
                            child = receipt.ChildThread;
                        }
                    if (child == null) return;
                }
                Save(key, new(clock.GetTimestamp(), author, child, matches, callId, method, argsDigest, absoluteTarget));
            }
        }
        // Invalid JSON and invalid escaped Unicode cannot establish provenance.
        catch (Exception ex) when (ex is JsonException or InvalidOperationException) { }
    }

    // Called under gate. Repeated SSE events must not reset a binding or its lifetime.
    void Save(Key key, Receipt receipt)
    {
        if (receipts.TryGetValue(key, out var prior) && Current(prior)) return;
        if (receipts.Count >= Capacity) receipts.Remove(receipts.MinBy(p => p.Value.Created).Key);
        receipts[key] = receipt;
    }

    internal readonly record struct Proof(JsonElement Encrypted = default, JsonElement Label = default,
        int Prefix = 0, bool Addresses = false, bool TaskResult = false, bool Arguments = false);

    // A second spawn replays the first call in the same thread. Only keep the
    // original argument string if every match belongs to its opaque message
    // or the fixed root of an already verified target. Escapes, changes and
    // additional matches fall back to ordinary argument scanning.
    Proof VerifyArguments(Route route, TextFilter filter, JsonElement item, int? rootHits)
    {
        if (Field(item, "namespace") != "collaboration" || Field(item, "call_id") is not { } id ||
            Field(item, "name") is not { } method || method is not ("spawn_agent" or "send_message" or "followup_task") ||
            Field(item, "arguments") is not { Length: <= 262144 } args ||
            args.Contains('\\') || filter.HandoffMatches(args) is not { } count || count == 0) return default;
        string digest = Digest(args);
        lock (gate)
        {
            foreach (var (key, record) in receipts)
            {
                if (record.CallId != id || record.Method != method || record.ArgumentsDigest != digest ||
                    key.Account != route.Account || key.Session != route.Session || !Current(record) ||
                    (key.Reply ? record.ChildThread != route.Thread || key.Parent != route.Parent : key.Parent != route.Thread) ||
                    SenderPath(route) != (key.Reply ? key.ChildPath : record.ParentPath)) continue;
                int extra = record.AbsoluteTarget ? rootHits ?? 0 : 0;
                return new(Arguments: count == record.Matches + extra);
            }
        }
        return default;
    }

    // The fixed /root component can itself overlap a short value. Preserve it
    // only on a route observed from the provider. Never exempt a dynamic task
    // name, arbitrary output JSON, or the message following the generated label.
    internal Proof Verify(Route route, TextFilter filter, JsonElement item)
    {
        int? rootHits = filter.HandoffMatches("/root");
        if (Field(item, "type") == "function_call")
            return VerifyArguments(route, filter, item, rootHits);
        if (Field(item, "type") == "function_call_output")
        {
            if (rootHits is not > 0 || Field(item, "call_id") is not { } call ||
                Field(item, "output") is not { Length: < 640 } result ||
                !result.StartsWith("{\"task_name\":\"/root/", StringComparison.Ordinal) ||
                filter.HandoffMatches(result) != rootHits) return default;
            lock (gate)
                foreach (var (key, record) in receipts)
                    if (key.Parent == route.Thread && key.Session == route.Session && key.Account == route.Account &&
                        record.Method == "spawn_agent" && record.CallId == call && Current(record) &&
                        result == "{\"task_name\":\"" + key.ChildPath + "\"}")
                        return new(TaskResult: true);
            return default;
        }

        if (Field(item, "type") != "agent_message" ||
            !CodexProtocol.IsGeneratedId("agent_message", "id", Field(item, "id") ?? "") ||
            Field(item, "author") is not { } author || Field(item, "recipient") is not { } recipient ||
            !item.TryGetProperty("content", out var parts) || parts.ValueKind != JsonValueKind.Array ||
            parts.GetArrayLength() is not (1 or 2) || Field(parts[0], "type") != "input_text" ||
            Field(parts[0], "text") is not { } text) return default;

        var encrypted = default(JsonElement);
        if (parts.GetArrayLength() == 2)
        {
            if (Field(parts[1], "type") != "encrypted_content" ||
                Field(parts[1], "encrypted_content") is not { Length: <= 262144 } value ||
                !CodexProtocol.IsOpaqueValue(value) || filter.HandoffMatches(value) is not { } matches)
                return default;
            var digest = Digest(value);
            lock (gate)
            {
                var back = new Key(route.Account, route.Session, route.Thread, author, digest, Reply: true);
                if (receipts.TryGetValue(back, out var reply))
                {
                    if (reply.ParentPath != recipient || reply.Matches != matches || !Current(reply) ||
                        SenderPath(route) != recipient) return default;
                }
                else
                {
                    if (route.Parent is not { } parent) return default;
                    var key = new Key(route.Account, route.Session, parent, recipient, digest);
                    if (!receipts.TryGetValue(key, out var receipt) || receipt.ParentPath != author ||
                        receipt.Matches != matches || !Current(receipt) ||
                        receipt.ChildThread is { } receiver && receiver != route.Thread) return default;
                    // Bind the first matching delivery. Codex assigns the child ID
                    // only after it receives the original spawn call.
                    if (receipt.ChildThread == null) receipts[key] = receipt with { ChildThread = route.Thread };
                }
            }
            encrypted = parts[1];
        }
        else
        {
            if (rootHits is not > 0) return default;
            lock (gate)
                if (!receipts.Any(p => p.Key.Account == route.Account && p.Key.Session == route.Session &&
                    p.Key.Parent == route.Thread && p.Value.ChildThread != null && p.Key.ChildPath == author &&
                    p.Value.ParentPath == recipient && Current(p.Value))) return default;
        }

        if (rootHits is not > 0 || filter.HandoffMatches(author) != rootHits ||
            filter.HandoffMatches(recipient) != rootHits) return new(encrypted);
        foreach (string category in new[] { "NEW_TASK", "MESSAGE", "FOLLOWUP_TASK", "FINAL_ANSWER" })
        {
            string prefix = $"Message Type: {category}\nTask name: {recipient}\nSender: {author}\nPayload:\n";
            if (text.StartsWith(prefix, StringComparison.Ordinal) && filter.HandoffMatches(prefix) == 2 * rootHits)
                return new(encrypted, parts[0], prefix.Length, Addresses: true);
        }
        return new(encrypted, Addresses: true);
    }
}
