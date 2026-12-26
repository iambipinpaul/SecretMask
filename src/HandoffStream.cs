namespace SecretMask;

// Observe a bounded, single-data-line Responses event without buffering the
// response or modifying its bytes. Ignore ambiguous, oversized or partial events.
internal sealed class HandoffStream(AgentHandoffs receipts, AgentHandoffs.Route route, TextFilter filter)
{
    const int MaxEvent = 256 * 1024;
    readonly MemoryStream line = new();
    byte[]? data;
    bool skip, afterCr;

    public async Task Relay(Stream source, Stream destination, CancellationToken cancel)
    {
        byte[] buffer = new byte[16384];
        int count;
        while ((count = await source.ReadAsync(buffer, cancel)) != 0)
        {
            Feed(buffer.AsSpan(0, count));
            await destination.WriteAsync(buffer.AsMemory(0, count), cancel);
        }
    }

    internal void Feed(ReadOnlySpan<byte> chunk)
    {
        while (!chunk.IsEmpty)
        {
            if (afterCr && chunk[0] == '\n') chunk = chunk[1..];
            afterCr = false;
            int end = chunk.IndexOfAny((byte)'\r', (byte)'\n');
            var part = end < 0 ? chunk : chunk[..end];
            // Retain one extra byte only as an overflow indicator. In particular,
            // fragments of a discarded line must never become a blank separator.
            int remaining = MaxEvent + 1 - (int)line.Length;
            line.Write(part[..Math.Min(part.Length, remaining)]);
            if (line.Length > MaxEvent) skip = true;
            if (end < 0) return;
            afterCr = chunk[end] == '\r';
            chunk = chunk[(end + 1)..];
            var value = line.GetBuffer().AsSpan(0, (int)line.Length);
            if (value.IsEmpty)
            {
                if (!skip && data is not null) receipts.Observe(route, filter, data);
                skip = false;
                data = null;
            }
            else if (!skip && (value.StartsWith("data:"u8) || value.SequenceEqual("data"u8)))
            {
                if (data is not null || value.Length < 6 ||
                    value.IndexOf("response.output_item.done"u8) < 0) skip = true;
                else data = value[5..].ToArray();
            }
            line.SetLength(0);
        }
    }
}
