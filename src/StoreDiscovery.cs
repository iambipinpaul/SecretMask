using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace SecretMask;

// Accessed under SecretIndex's refresh lock. A normal store stays required even
// when its contents change. Aspire --isolated makes an extra GUID-named .NET
// store by copying the original, and removes that copy on shutdown.
internal sealed class StoreDiscovery
{
    readonly HashSet<string> tracked = new(StringComparer.Ordinal);
    readonly Dictionary<string, Copy> copies = new(StringComparer.Ordinal);
    sealed record Copy(string Fingerprint, HashSet<string> Peers);

    public (HashSet<string> Strict, HashSet<string> Smart) Load(string[] files, IReadOnlySet<string>? keys, bool allowEmpty)
    {
        var found = SecretSources.DiscoverFiles().ToHashSet(StringComparer.Ordinal);
        var missing = tracked.Where(path => !found.Contains(path)).ToArray();
        foreach (var path in missing)
            if (!copies.TryGetValue(path, out var copy) || !copy.Peers.Overlaps(found))
                throw new InvalidDataException("A store disappeared.");

        var candidates = found.Where(path => !tracked.Contains(path) && IsIsolatedPath(path)).ToHashSet(StringComparer.Ordinal);
        // Compare the very same text we parse. Never re-open a file to identify
        // a copy, since a manual save can replace it between reads.
        var fingerprints = new Dictionary<string, string>(StringComparer.Ordinal);
        void Observe(string path, string json)
        {
            if (candidates.Count == 0 && !copies.ContainsKey(path)) return;
            if (!found.Contains(path) || !Path.GetFileName(path).Equals("secrets.json", StringComparison.OrdinalIgnoreCase))
                return;
            var fingerprint = Convert.ToHexString(SHA256.HashData(MemoryMarshal.AsBytes(json.AsSpan())));
            fingerprints.Add(path, fingerprint);
            // A copy that was edited independently becomes a required store.
            if (copies.TryGetValue(path, out var copy) && copy.Fingerprint != fingerprint)
                copies.Remove(path);
        }

        try
        {
            // Explicit --file paths are always read, even when also discovered.
            var read = SecretSources.Load([.. files, .. found], false, keys, Observe, allowEmpty);
            if (missing.Length > 0) Retire(missing);
            if (candidates.Count > 0) RememberCopies(candidates, fingerprints);
            return read;
        }
        finally
        {
            // A failed read must not make an unverified source optional.
            tracked.UnionWith(found);
        }
    }

    void Retire(string[] missing)
    {
        tracked.ExceptWith(missing);
        foreach (var path in missing) copies.Remove(path);
        // If two GUIDs were first seen together, either may be the original.
        // The last survivor becomes required, even if a retired path is reused.
        foreach (var copy in copies.Values.Distinct().ToArray())
        {
            copy.Peers.ExceptWith(missing);
            if (copy.Peers.Count == 1) copies.Remove(copy.Peers.Single());
        }
    }

    void RememberCopies(HashSet<string> candidates, Dictionary<string, string> fingerprints)
    {
        // Only new paths can qualify. Editing two established stores to
        // contain identical data must never relax either guard.
        foreach (var group in fingerprints.GroupBy(pair => pair.Value, pair => pair.Key))
        {
            var peers = group.ToHashSet(StringComparer.Ordinal);
            if (peers.Count < 2) continue;
            var copy = new Copy(group.Key, peers);
            foreach (var path in peers)
                if (candidates.Contains(path)) copies.Add(path, copy);
        }
    }

    static bool IsIsolatedPath(string path) =>
        Path.GetFileName(path).Equals("secrets.json", StringComparison.OrdinalIgnoreCase) &&
        Guid.TryParseExact(Path.GetFileName(Path.GetDirectoryName(path)), "D", out _);
}
