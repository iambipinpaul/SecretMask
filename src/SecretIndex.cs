namespace SecretMask;

// Refresh under one lock. Requests can keep using an earlier snapshot during a rotation.
internal sealed class SecretIndex(Settings settings, GatewayState? gateway = null)
{
    readonly Lock gate = new();
    readonly StoreDiscovery? trackedStores = settings.Discover && !settings.AllowRemovedSecretFiles ? new() : null;
    HashSet<string> strict = new(StringComparer.Ordinal);
    HashSet<string> smart = new(StringComparer.Ordinal);
    TextFilter? current;

    // Startup normally requires a successful scan. A running gateway must never
    // fall back to its last snapshot if the current scan fails.
    public TextFilter? TryRefresh(out bool empty)
    {
        try { return Refresh(out empty); }
        catch { empty = false; return null; }
    }

    public TextFilter Refresh() => Refresh(out _);

    public TextFilter Refresh(out bool empty)
    {
        lock (gate)
        {
            var keys = settings.Block ? null : settings.SmartKeys;
            var scan = trackedStores is null
                ? SecretSources.Load(settings.Files, settings.Discover, keys, allowEmpty: settings.AllowEmptySecrets)
                : trackedStores.Load(settings.Files, keys, settings.AllowEmptySecrets);

            // Health reports the current stores, even when replay still needs old values.
            empty = scan.Strict.Count == 0 && scan.Smart.Count == 0;
            if (current != null && strict.IsSupersetOf(scan.Strict) &&
                scan.Smart.All(value => smart.Contains(value) || strict.Contains(value)))
                return current;

            // Merge into the fresh sets. A credential always overrides a smart word,
            // including when its file has since disappeared. Publish only on success.
            scan.Strict.UnionWith(strict);
            scan.Smart.UnionWith(smart);
            scan.Smart.ExceptWith(scan.Strict);
            var values = scan.Strict.Concat(scan.Smart);
            if (scan.Strict.Count + scan.Smart.Count > 16_384 || values.Sum(x => (long)x.Length) > 4_194_304)
                throw new InvalidDataException("Secret index exceeds local limits.");

            // A tool may print gateway.key. Protect it without counting it as a configured store value.
            if (gateway != null) values = gateway.WithLocalKey(values);
            current = new TextFilter(values, scan.Smart, settings.AgentNamespace);
            strict = scan.Strict;
            smart = scan.Smart;
            return current;
        }
    }
}
