using System.Data.Common;
using System.Text;
using System.Text.Json;

namespace SecretMask;

internal static class SecretSources
{
    public static string[] Load(string[] files, bool discover) =>
        Load(files, discover, null).Strict.ToArray();

    public static (HashSet<string> Strict, HashSet<string> Smart) Load(
        string[] files, bool discover, IReadOnlySet<string>? smartKeys, Action<string, string>? observe = null,
        bool allowEmpty = false)
    {
        var values = new HashSet<string>(StringComparer.Ordinal);
        var smart = new HashSet<string>(StringComparer.Ordinal);
        IEnumerable<string> paths = discover ? files.Concat(DiscoverFiles()) : files;
        var options = new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip };
        foreach (var path in paths.Select(Path.GetFullPath).Distinct(StringComparer.Ordinal))
        {
            var name = Path.GetFileName(path);
            if (name.StartsWith("appsettings", StringComparison.OrdinalIgnoreCase) &&
                name.EndsWith(".json", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("appsettings files cannot be used as secret sources.");

            try
            {
                if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidDataException($"Secret file is a symbolic link: {path}");
                if (new FileInfo(path).Length > 4 * 1024 * 1024)
                    throw new InvalidDataException("Secret file exceeds 4 MiB.");
                var json = File.ReadAllText(path, new UTF8Encoding(false, true));
                observe?.Invoke(path, json);
                using var document = JsonDocument.Parse(json, options);
                Collect(document.RootElement, values, smart, smartKeys, "");
            }
            catch (Exception ex) when (ex is JsonException or DecoderFallbackException or InvalidOperationException)
            {
                // Parser diagnostics can include raw secrets.
                throw new InvalidDataException($"Invalid secret file: {path}");
            }
        }

        if (!allowEmpty && values.Count == 0 && smart.Count == 0)
            throw new InvalidDataException("No usable secret values were found.");
        return (values, smart);
    }

    internal static IEnumerable<string> DiscoverFiles()
    {
        var profile = FirstPath(
            Environment.GetEnvironmentVariable(OperatingSystem.IsWindows() ? "USERPROFILE" : "HOME"),
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        var appData = Environment.GetEnvironmentVariable("APPDATA");
        var home = FirstPath(Environment.GetEnvironmentVariable("HOME"),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), profile,
            Environment.GetEnvironmentVariable("DOTNET_USER_SECRETS_FALLBACK_DIR"));
        var dotnet = !string.IsNullOrWhiteSpace(appData)
            ? Find(appData, "Microsoft", "UserSecrets", "secrets.json")
            : Find(home, ".microsoft", "usersecrets", "secrets.json");
        return dotnet.Concat(Find(profile, ".aspire", "secrets", "Development.json"));

        static string? FirstPath(params string?[] paths) =>
            paths.FirstOrDefault(p => !string.IsNullOrWhiteSpace(p));
    }

    private static IEnumerable<string> Find(string? home, string parent, string store, string filename)
    {
        if (string.IsNullOrWhiteSpace(home) || !Path.IsPathFullyQualified(home))
            throw new InvalidDataException("Cannot resolve the user secret store directory.");
        var folder = Path.Combine(home, parent);
        var root = Path.Combine(folder, store);
        if (!IsStoreDirectory(folder) || !IsStoreDirectory(root))
            yield break;

        var options = new EnumerationOptions
        {
            AttributesToSkip = 0,
            IgnoreInaccessible = false,
            MatchCasing = MatchCasing.CaseInsensitive
        };
        foreach (var project in Directory.EnumerateDirectories(root, "*", options))
        {
            if (!IsStoreDirectory(project)) throw new InvalidDataException("Project directory disappeared.");
            foreach (var file in Directory.EnumerateFileSystemEntries(project, filename, options))
                yield return file;
        }
    }

    private static bool IsStoreDirectory(string path)
    {
        try
        {
            var attributes = File.GetAttributes(path);
            if ((attributes & FileAttributes.ReparsePoint) != 0)
                throw new InvalidDataException("Linked secret directories are unsupported.");
            if ((attributes & FileAttributes.Directory) == 0)
                throw new InvalidDataException("Expected a directory for secret discovery.");
            return true;
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException)
        {
            return false;
        }
    }

    private static void Collect(JsonElement item, HashSet<string> values, HashSet<string> smart,
        IReadOnlySet<string>? keys, string path)
    {
        switch (item.ValueKind)
        {
            case JsonValueKind.Object:
                foreach (var property in item.EnumerateObject())
                {
                    // Nested objects and flattened .NET keys use the same colon-separated path.
                    var next = keys is null ? "" : path.Length == 0 ? property.Name : path + ":" + property.Name;
                    Collect(property.Value, values, smart, next.Length is 0 or > 2048 ? null : keys, next);
                }
                break;
            case JsonValueKind.Array:
                foreach (var child in item.EnumerateArray())
                    Collect(child, values, smart, null, "");
                break;
            case JsonValueKind.Number:
                values.Add(item.GetRawText());
                break;
            case JsonValueKind.String:
                var value = item.GetString()!;
                if (!string.IsNullOrWhiteSpace(value))
                {
                    if (keys != null && SmartMatching.Eligible(path, value, keys)) smart.Add(value);
                    else values.Add(value);
                    // Also match a literal copy of the original escaped text in a file-read result.
                    string raw = item.GetRawText()[1..^1];
                    if (raw != value) values.Add(raw);
                    AddCredentials(value, values);
                }
                break;
        }
    }

    private static void AddCredentials(string value, HashSet<string> values)
    {
        if (value.Contains("://", StringComparison.Ordinal) &&
            Uri.TryCreate(value, UriKind.Absolute, out var uri) && uri.UserInfo.Contains(':'))
        {
            var password = uri.UserInfo[(uri.UserInfo.IndexOf(':') + 1)..];
            if (password.Length > 0)
            {
                values.Add(password);
                values.Add(Uri.UnescapeDataString(password));
            }
        }

        if (!value.Contains('='))
            return;
        try
        {
            // Let ADO.NET handle quoted values and embedded semicolons.
            var parts = new DbConnectionStringBuilder { ConnectionString = value };
            foreach (string key in parts.Keys)
                AddPart(key, parts[key].ToString()!, values);
        }
        catch (ArgumentException)
        {
            // A literal secret can contain '=' without being a connection string.
        }

        // StackExchange.Redis uses comma-delimited options after the endpoint.
        if (value.Contains(',') && !value.Contains(';'))
            foreach (var part in value.Split(','))
            {
                var index = part.IndexOf('=');
                if (index > 0)
                    AddPart(part[..index], part[(index + 1)..].Trim(), values);
            }
    }

    private static void AddPart(string key, string value, HashSet<string> values)
    {
        if (string.IsNullOrWhiteSpace(value))
            return;
        var normalized = key.Replace(" ", "").Replace("_", "").Replace("-", "").ToLowerInvariant();
        if (normalized is "pwd" or "sharedaccesssignature" ||
            normalized.EndsWith("password", StringComparison.Ordinal) ||
            normalized.EndsWith("token", StringComparison.Ordinal) ||
            normalized.EndsWith("secret", StringComparison.Ordinal) ||
            normalized.EndsWith("key", StringComparison.Ordinal))
            values.Add(value);
    }
}
