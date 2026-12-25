namespace SecretMask;

// This is an opt-in for ordinary configuration words, never a minimum secret length.
internal static class SmartMatching
{
    public static IReadOnlySet<string> ParseKeys(string paths)
    {
        var keys = new HashSet<string>(StringComparer.Ordinal);
        if (paths.Length > 2048) throw new ArgumentException();
        foreach (var path in paths.Split(','))
        {
            foreach (string segment in path.Split(':'))
                if (segment.Length == 0 || !char.IsAsciiLetter(segment[0]) ||
                    segment.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '_' and not '-'))
                    throw new ArgumentException();
            if (!keys.Add(path)) throw new ArgumentException();
        }
        return keys;
    }

    // Scope exceptions to a small public vocabulary. A typo or rotation to an
    // arbitrary short password must never make that password eligible.
    public static bool Eligible(string path, string value, IReadOnlySet<string> keys)
    {
        if (!keys.Contains(path) || value is not ("auto" or "on" or "off" or "low" or "high"
            or "dark" or "none" or "info" or "warn" or "fast" or "full" or "flex")) return false;

        string key = path.Replace("_", "").Replace("-", "").ToLowerInvariant();
        return !CredentialNames.Any(key.Contains);
    }

    static readonly string[] CredentialNames =
    [
        "pass", "pwd", "token", "key", "secret", "connectionstring", "accesscode",
        "credential", "auth", "signature", "cookie", "bearer", "pin", "otp", "certificate", "private"
    ];
}
