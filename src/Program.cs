using System.Net;

namespace SecretMask;

internal sealed record Settings(string[] Files, bool Discover, int Port, bool Preview, bool Block, bool MaskAnthropic,
    string? ChatGptState = null, bool WaitForSecrets = false, IReadOnlySet<string>? SmartKeys = null,
    bool AllowEmptySecrets = false, bool AllowRemovedSecretFiles = false, string? AgentNamespace = null,
    bool ApiClients = false)
{
    public bool ChatGpt => ChatGptState != null;

    public static Settings Parse(string[] args)
    {
        var files = new List<string>();
        IReadOnlySet<string>? smartKeys = null;
        string? state = null;
        string? agentNamespace = null;
        int port = 0;
        bool chatGpt = false, waitForSecrets = false, allowEmptySecrets = false, allowRemovedSecretFiles = false;
        bool discover = false, preview = false, block = false, maskAnthropic = false, apiClients = false;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--file" when i + 1 < args.Length: files.Add(Path.GetFullPath(args[++i])); break;
                case "--discover": discover = true; break;
                case "--smart-keys" when smartKeys is null && i + 1 < args.Length:
                    smartKeys = SmartMatching.ParseKeys(args[++i]);
                    break;
                case "--wait-for-secrets": waitForSecrets = true; break;
                case "--allow-empty-secrets": allowEmptySecrets = true; break;
                case "--allow-removed-secret-files": allowRemovedSecretFiles = true; break;
                case "--chatgpt": chatGpt = true; break;
                case "--api-clients": apiClients = true; break;
                case "--agent-namespace" when agentNamespace == null && i + 1 < args.Length:
                    agentNamespace = args[++i];
                    break;
                case "--state-dir" when i + 1 < args.Length: state = Path.GetFullPath(args[++i]); break;
                case "--port" when i + 1 < args.Length && int.TryParse(args[++i], out port) && port is >= 1 and <= 65535: break;
                case "--preview": preview = true; break;
                case "--block": block = true; break;
                case "--mask-anthropic": maskAnthropic = true; break;
                default: throw new ArgumentException();
            }
        }
        if ((waitForSecrets || allowEmptySecrets || allowRemovedSecretFiles) &&
            (!chatGpt || !discover || preview || files.Count > 0)) throw new ArgumentException();
        if (agentNamespace != null && (!chatGpt || !ReplayControls.ValidAlias(agentNamespace)))
            throw new ArgumentException();
        if ((!discover && files.Count == 0) || (block && maskAnthropic) ||
            chatGpt != (state != null) || (apiClients && !chatGpt) || (chatGpt && maskAnthropic && !apiClients))
            throw new ArgumentException();
        return new(files.ToArray(), discover, port == 0 ? (chatGpt ? 5279 : 5278) : port,
            preview, block, maskAnthropic, state, waitForSecrets, smartKeys, allowEmptySecrets, allowRemovedSecretFiles,
            agentNamespace, apiClients);
    }
}

internal static class Program
{
    const string Usage = """
        SecretMask for .NET  |  v0.2  |  local secret filter for AI requests
        secretmask (--file PATH ... | --discover) [--preview] [--port 5278] [--block | --mask-anthropic] [--smart-keys PATHS]
        secretmask init --state-dir DIR
        secretmask codex-config --state-dir DIR [--port 5279]
        secretmask --chatgpt --state-dir DIR (--file PATH ... | --discover) [--preview] [--port 5279] [--block] [--smart-keys PATHS] [--agent-namespace NAME] [--api-clients [--mask-anthropic]]
        --chatgpt          HTTPS gateway for ChatGPT-authenticated Codex. Requires initialized state.
        --api-clients      Also serve API-key clients on the authenticated HTTPS gateway under /api.
                           Use Grok Build, Claude Code, GitHub Copilot CLI or CodeAlta with a provider API key.
        --agent-namespace NAME  Additional trusted Codex V2 namespace for replayed wait_agent timeouts only.
        --file PATH        Read one trusted JSON file. Repeat for more files. Rejects appsettings*.json.
        --discover         Read this user's .NET User Secrets and Aspire development secrets across projects.
        --smart-keys PATHS Opt in for comma-separated public setting paths (e.g. Display:Mode,UI:Theme).
                           Use key names only. Credentials and blocking modes always use strict matching.
        --wait-for-secrets With live --chatgpt --discover, listen locally but return 503 until stores are usable.
        --allow-empty-secrets Allow live --chatgpt --discover to forward after a clean scan with no values.
        --allow-removed-secret-files Keep forwarding after discovered files disappear. Loaded values stay masked
                           until shutdown. Use --allow-empty-secrets too if no active values will remain.
        --preview          Return only a local decision and match count. Never call a provider.
        --block            Reject a request on any match. OpenAI and Grok mask by default.
        --mask-anthropic   Opt into experimental Anthropic masking. Default is blocking on a match.
        """;

    public static async Task<int> Main(string[] args)
    {
        if (args.Length == 0 || args.Contains("--help"))
        {
            Console.WriteLine(Usage);
            return args.Length == 0 ? 2 : 0;
        }
        if (args[0] is "init" or "codex-config" or "gateway-key")
        {
            try { return GatewayState.Command(args); }
            catch
            {
                Console.Error.WriteLine("Check the command, state directory, file permissions, and certificate validity.");
                return 1;
            }
        }
        Settings settings;
        try { settings = Settings.Parse(args); }
        catch
        {
            Console.Error.WriteLine(Usage);
            return 2;
        }

        try
        {
            using var handler = new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                UseCookies = false,
                UseProxy = false,
                ActivityHeadersPropagator = null,
                ConnectTimeout = TimeSpan.FromSeconds(15),
                PooledConnectionLifetime = TimeSpan.FromMinutes(5)
            };
            using var upstream = new HttpClient(handler) { Timeout = TimeSpan.FromMinutes(5) };
            await using var app = Build(settings, upstream);
            await app.StartAsync();
            string protocol = settings.ChatGpt ? "https" : "http";
            Console.WriteLine($"Listening on {protocol}://127.0.0.1:{settings.Port} | " +
                (settings.Preview ? "preview only, no upstream calls" : "live API forwarding") + " | Ctrl+C to stop");
            await app.WaitForShutdownAsync();
            return 0;
        }
        catch
        {
            // Exceptions can include request data, file paths or a JSON token.
            Console.Error.WriteLine("Could not start or continue. Check secret files, usable values and port availability.");
            return 1;
        }
    }

    internal static WebApplication Build(Settings settings, HttpClient upstream)
    {
        var gateway = settings.ChatGptState is { } dir ? GatewayState.Load(dir) : null;
        var proxy = new Proxy(settings, upstream, gateway);
        // Do not load settings, Kestrel endpoints or logging providers from the working directory.
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions
        {
            Args = [],
            ContentRootPath = AppContext.BaseDirectory
        });
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrelCore().UseSockets().UseKestrelHttpsConfiguration().ConfigureKestrel(server =>
        {
            server.AddServerHeader = false;
            server.Limits.MaxRequestBodySize = Proxy.MaxBytes;
            server.Limits.MaxConcurrentConnections = 32;
            server.Listen(IPAddress.Loopback, settings.Port, endpoint =>
            {
                if (gateway != null) endpoint.UseHttps(gateway.Certificate);
            });
        });
        var app = builder.Build();
        if (gateway != null) app.Lifetime.ApplicationStopped.Register(gateway.Dispose);
        app.Run(proxy.Handle);
        return app;
    }
}
