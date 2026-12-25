using System.Net;

namespace SecretMask;

internal sealed record Settings(string[] Files, bool Discover, int Port, bool Preview, bool Block, bool MaskAnthropic)
{
    public static Settings Parse(string[] args)
    {
        var files = new List<string>();
        int port = 5278;
        bool discover = false, preview = false, block = false, maskAnthropic = false;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--file" when i + 1 < args.Length: files.Add(Path.GetFullPath(args[++i])); break;
                case "--discover": discover = true; break;
                case "--port" when i + 1 < args.Length && int.TryParse(args[++i], out port) && port is >= 1 and <= 65535: break;
                case "--preview": preview = true; break;
                case "--block": block = true; break;
                case "--mask-anthropic": maskAnthropic = true; break;
                default: throw new ArgumentException();
            }
        }
        if ((!discover && files.Count == 0) || (block && maskAnthropic)) throw new ArgumentException();
        return new(files.ToArray(), discover, port, preview, block, maskAnthropic);
    }
}

internal static class Program
{
    const string Usage = """
        SecretMask 0.1  |  local text filter
        secretmask (--file PATH ... | --discover) [--preview] [--port 5278] [--block | --mask-anthropic]
        --file PATH        Read one trusted JSON file. Repeat for more files.
        --discover         Include this user's .NET and Aspire Development secret stores across projects.
        --preview          Return only a local decision and match count. Never call a provider.
        --block            Reject a request on any match. Default OpenAI action is masking.
        --mask-anthropic   Opt into experimental Anthropic masking. Default is blocking on a match.
        """;

    public static async Task<int> Main(string[] args)
    {
        if (args.Length == 0 || args.Contains("--help"))
        {
            Console.WriteLine(Usage);
            return args.Length == 0 ? 2 : 0;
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
            Console.WriteLine($"Listening on http://127.0.0.1:{settings.Port} | " +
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
        var proxy = new Proxy(settings, upstream);
        // Do not load settings, Kestrel endpoints or logging providers from the working directory.
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions
        {
            Args = [], ContentRootPath = AppContext.BaseDirectory
        });
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrelCore().UseSockets().ConfigureKestrel(server =>
        {
            server.AddServerHeader = false;
            server.Limits.MaxRequestBodySize = Proxy.MaxBytes;
            server.Limits.MaxConcurrentConnections = 32;
            server.Listen(IPAddress.Loopback, settings.Port);
        });
        var app = builder.Build();
        app.Run(proxy.Handle);
        return app;
    }
}
