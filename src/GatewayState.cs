using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;

namespace SecretMask;

/// <summary>Local listener identity and client credential, independent of ChatGPT sign-in.</summary>
internal sealed class GatewayState : IDisposable
{
    internal const string Header = "X-SecretMask-Key";
    const string Prefix = "Bearer ";
    const UnixFileMode PrivateFile = UnixFileMode.UserRead | UnixFileMode.UserWrite;
    const UnixFileMode PrivateDir = PrivateFile | UnixFileMode.UserExecute;
    static readonly string[] Names = ["ca.crt", "localhost.crt", "localhost.key", "gateway.key"];

    public X509Certificate2 Certificate { get; }
    readonly byte[] key;

    internal string DirectoryPath { get; }

    GatewayState(X509Certificate2 certificate, string token, string dir)
    {
        DirectoryPath = dir;
        Certificate = certificate;
        key = Encoding.ASCII.GetBytes(Prefix + token);
    }

    internal AesGcm ReceiptCipher()
    {
        var derived = HMACSHA256.HashData(key, "SecretMask/HandoffReceipts/v1"u8);
        try { return new AesGcm(derived, 16); }
        finally { CryptographicOperations.ZeroMemory(derived); }
    }

    public void Dispose()
    {
        Certificate.Dispose();
        CryptographicOperations.ZeroMemory(key);
    }

    public bool Accepts(IHeaderDictionary headers) =>
        headers.TryGetValue(Header, out var values) && values.Count == 1 &&
        values[0] is { } token && token.Length == key.Length &&
        CryptographicOperations.FixedTimeEquals(key, Encoding.ASCII.GetBytes(token));

    // After Accepts, the local header contains exactly "Bearer " and the verified hex key.
    internal static bool ContainsLocalKey(IHeaderDictionary headers, string value) =>
        value.AsSpan().Contains(headers[Header][0].AsSpan(Prefix.Length), StringComparison.OrdinalIgnoreCase);

    internal IEnumerable<string> WithLocalKey(IEnumerable<string> values)
    {
        string token = Encoding.ASCII.GetString(key.AsSpan(Prefix.Length));
        return values.Append(token).Append(token.ToLowerInvariant()).Append(token.ToUpperInvariant());
    }

    // Domain-separated from authentication. Only pseudonyms for generated
    // Codex route IDs, stable across restarts of this particular gateway.
    internal string CacheAlias(string scope, string id, int attempt)
    {
        var message = Encoding.UTF8.GetBytes($"SecretMask/CodexCache/v1/{scope}/{id}/{attempt}");
        var bytes = HMACSHA256.HashData(key, message);
        // Use the UUID custom layout, with an alternate version when the
        // version digit itself is protected. Always scan the final string.
        bytes[6] = (byte)((bytes[6] & 15) | (attempt % 2 == 0 ? 0x80 : 0x40));
        bytes[8] = (byte)((bytes[8] & 63) | 0x80);
        return new Guid(bytes.AsSpan(0, 16), bigEndian: true).ToString("D");
    }

    public static int Command(string[] args)
    {
        int port = 5279;
        if (args.Length is not (3 or 5) || args[1] != "--state-dir" ||
            (args.Length == 5 && (args[0] != "codex-config" || args[3] != "--port" ||
                !int.TryParse(args[4], out port) || port is < 1 or > 65535)))
            throw new ArgumentException();
        string dir = Path.GetFullPath(args[2]);
        switch (args[0])
        {
            case "init":
                Initialize(dir);
                using (Load(dir)) { }
                Console.WriteLine("Local HTTPS and gateway credentials ready. No trust or Codex settings changed.");
                return 0;
            case "codex-config":
                using (Load(dir)) { }
                Console.WriteLine(Config(dir, port));
                return 0;
            case "gateway-key":
                // Only the credential-export child process needs this value.
                if (!Console.IsOutputRedirected) return 2;
                CheckPath(dir);
                Console.WriteLine(ReadToken(dir));
                return 0;
            default: throw new ArgumentException();
        }
    }

    static string Config(string dir, int port)
    {
        var command = Environment.ProcessPath ?? throw new InvalidOperationException();
        var args = new List<string>();
        if (Path.GetFileNameWithoutExtension(command).Equals("dotnet", StringComparison.OrdinalIgnoreCase))
        {
            string dll = Path.Combine(AppContext.BaseDirectory, typeof(Program).Assembly.GetName().Name + ".dll");
            if (!File.Exists(dll)) throw new InvalidOperationException();
            args.Add(dll);
        }
        args.AddRange(["gateway-key", "--state-dir", dir]);
        return $$"""
            # Review before merging. Use the public ca.crt in CODEX_CA_CERTIFICATE.
            model_provider = "secretmask-chatgpt"
            forced_login_method = "chatgpt"

            [model_providers.secretmask-chatgpt]
            name = "SecretMask ChatGPT"
            base_url = "https://127.0.0.1:{{port}}/v1"
            wire_api = "responses"
            requires_openai_auth = true
            supports_websockets = false

            [model_providers.secretmask-chatgpt.gateway_oauth]
            delivery = { kind = "header", name = "{{Header}}", scheme = "Bearer" }

            [model_providers.secretmask-chatgpt.gateway_oauth.credential_export]
            command = {{JsonSerializer.Serialize(command, GatewayJson.Default.String)}}
            args = {{JsonSerializer.Serialize(args, GatewayJson.Default.ListString)}}
            """;
    }

    internal static void CheckPath(string path)
    {
        if (File.GetAttributes(path).HasFlag(FileAttributes.ReparsePoint))
            throw new InvalidDataException("Linked gateway state is unsupported.");
        if (!OperatingSystem.IsWindows() && (File.GetUnixFileMode(path) & ~PrivateDir) != 0)
            throw new InvalidDataException("Only the owner should have access.");
    }

    static string ReadToken(string dir)
    {
        string path = Path.Combine(dir, "gateway.key");
        CheckPath(path);
        string token = File.ReadAllText(path).Trim();
        if (token.Length != 64 || !token.All(char.IsAsciiHexDigit)) throw new InvalidDataException();
        return token;
    }

    public static GatewayState Load(string dir)
    {
        CheckPath(dir);
        foreach (var name in Names) CheckPath(Path.Combine(dir, name));
        var token = ReadToken(dir);
        using var root = X509Certificate2.CreateFromPem(File.ReadAllText(Path.Combine(dir, "ca.crt")));
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(root);
        chain.ChainPolicy.DisableCertificateDownloads = true;
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
        var leaf = X509Certificate2.CreateFromPemFile(Path.Combine(dir, "localhost.crt"), Path.Combine(dir, "localhost.key"));
        try
        {
            if (!leaf.HasPrivateKey || !leaf.MatchesHostname("127.0.0.1") || !chain.Build(leaf))
                throw new InvalidDataException("Invalid gateway identity.");
            // Schannel requires a persisted user key handle for server-side TLS.
            if (OperatingSystem.IsWindows())
            {
                var pfx = leaf.Export(X509ContentType.Pkcs12);
                leaf.Dispose();
                try { leaf = X509CertificateLoader.LoadPkcs12(pfx, null, X509KeyStorageFlags.UserKeySet); }
                finally { CryptographicOperations.ZeroMemory(pfx); }
            }
            return new GatewayState(leaf, token, Path.GetFullPath(dir));
        }
        catch { leaf.Dispose(); throw; }
    }

    static void Initialize(string dir)
    {
        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(dir);
        else Directory.CreateDirectory(dir, PrivateDir);
        CheckPath(dir);
        // Never overwrite a partial, expired or otherwise untrusted installation.
        if (Names.Any(n => File.Exists(Path.Combine(dir, n)))) return;

        void Save(string name, string data)
        {
            var options = new FileStreamOptions { Access = FileAccess.Write, Mode = FileMode.CreateNew, Share = FileShare.None };
            if (!OperatingSystem.IsWindows()) options.UnixCreateMode = PrivateFile;
            using var stream = new FileStream(Path.Combine(dir, name), options);
            using var writer = new StreamWriter(stream);
            writer.WriteLine(data);
        }

        // Sign one loopback certificate, then dispose of the issuer key without exporting it.
        var now = DateTimeOffset.UtcNow;
        using var issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var issuer = new CertificateRequest("CN=SecretMask Local", issuerKey, HashAlgorithmName.SHA256);
        issuer.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        issuer.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        issuer.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(issuer.PublicKey, false));
        using var root = issuer.CreateSelfSigned(now.AddMinutes(-10), now.AddDays(366));
        using var serverKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var server = new CertificateRequest("CN=localhost", serverKey, HashAlgorithmName.SHA256);
        server.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(
            root, includeKeyIdentifier: true, includeIssuerAndSerial: false));
        server.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        server.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        server.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1") }, false));
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName("localhost");
        names.AddIpAddress(IPAddress.Loopback);
        server.CertificateExtensions.Add(names.Build());
        using var leaf = server.Create(root, now.AddMinutes(-5), now.AddDays(365), RandomNumberGenerator.GetBytes(16));
        Save("ca.crt", root.ExportCertificatePem());
        Save("localhost.crt", leaf.ExportCertificatePem());
        Save("localhost.key", serverKey.ExportPkcs8PrivateKeyPem());
        Save("gateway.key", Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));
    }
}
