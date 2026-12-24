using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using KitDrop.Core.Discovery;
using KitDrop.Core.Protocol;
using KitDrop.Core.Security;
using KitDrop.Core.Transfer;

namespace KitDrop.Cli;

public static class Program
{
    public static async Task<int> Main(string[] args)
    {
        if (args.Length == 0 || args[0] is "--help" or "-h")
        {
            Console.WriteLine("KitDrop CLI (.NET 8+): identity | discover | receive | send");
            return args.Length == 0 ? 1 : 0;
        }

        string cmd = args[0].ToLowerInvariant();
        string[] rest = args[1..];
        try
        {
            return cmd switch
            {
                "identity" => RunIdentity(rest),
                "discover" => await RunDiscoverAsync(rest),
                "receive" => await RunReceiveAsync(rest),
                "send" => await RunSendAsync(rest),
                _ => throw new ArgumentException($"Unknown command: {cmd}"),
            };
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"Error: {ex.Message}");
            return 1;
        }
    }

    private static int RunIdentity(string[] args)
    {
        (Dictionary<string, string> opts, _) = ParseOptions(args);
        using DeviceIdentity id = DeviceIdentity.LoadOrCreate(GetDataDir(opts), opts.GetValueOrDefault("--name"));
        string uri = id.BuildQrPairingUri(IPAddress.Loopback, ProtocolConstants.TransferTcpPort, RandomNumberGenerator.GetBytes(16));
        Console.WriteLine($"Device ID   : {id.DeviceId:D}");
        Console.WriteLine($"Display Name: {id.DisplayName}");
        Console.WriteLine($"SPKI SHA-256: {id.FingerprintHex}");
        Console.WriteLine($"Sample QR   : {uri}");
        return 0;
    }

    private static async Task<int> RunDiscoverAsync(string[] args)
    {
        (Dictionary<string, string> opts, _) = ParseOptions(args);
        int sec = opts.TryGetValue("--timeout", out string? t) && int.TryParse(t, out int p) && p > 0 ? p : 5;
        using DeviceIdentity id = DeviceIdentity.LoadOrCreate(GetDataDir(opts));
        await using var disc = new LanDiscoveryService(id);
        disc.Start();
        await disc.SendProbeAsync();
        await Task.Delay(TimeSpan.FromSeconds(sec));
        foreach (DiscoveredPeer peer in disc.GetActivePeers())
        {
            Console.WriteLine($"{peer.DisplayName} ({peer.Platform}) | {peer.Address}:{peer.TransferPort} | {peer.FingerprintHex[..16]} | via={peer.Source}");
        }
        return 0;
    }

    private static async Task<int> RunReceiveAsync(string[] args)
    {
        (Dictionary<string, string> opts, _) = ParseOptions(args);
        string dataDir = GetDataDir(opts);
        string outDir = opts.GetValueOrDefault("--out-dir") ?? Path.Combine(Environment.CurrentDirectory, "KitDropReceived");
        ushort port = opts.TryGetValue("--port", out string? ps) && ushort.TryParse(ps, out ushort pv) ? pv : ProtocolConstants.TransferTcpPort;
        bool acceptSas = opts.ContainsKey("--accept-sas");
        byte[]? qrTok = opts.TryGetValue("--pair-qr-token", out string? qh) ? Convert.FromHexString(qh) : null;
        AutoAcceptPolicy policy = (opts.GetValueOrDefault("--auto-accept") ?? "ask").ToLowerInvariant() switch
        {
            "ask" => AutoAcceptPolicy.AlwaysAsk,
            "trusted" => AutoAcceptPolicy.TrustedPeers,
            "session" => AutoAcceptPolicy.SessionOnly,
            var bad => throw new ArgumentException($"Invalid policy: {bad}"),
        };

        using DeviceIdentity id = DeviceIdentity.LoadOrCreate(dataDir, opts.GetValueOrDefault("--name"));
        var trust = new TrustStore(Path.Combine(dataDir, "trust_store.json"));
        var engine = new TransferEngine(id, trust);
        await using var disc = new LanDiscoveryService(id, transferPort: port);
        disc.Start();

        var listener = new TcpListener(IPAddress.Any, port);
        listener.Start();
        Console.WriteLine($"KitDrop TLS 1.3 receiver listening on port {port} -> {Path.GetFullPath(outDir)}");

        TransferSummary sum = await engine.AcceptSingleSessionAsync(listener, new TransferServerOptions
        {
            ReceiveDirectory = outDir,
            DefaultPolicyForUntrusted = policy,
            ValidateQrToken = tok => qrTok is not null && CryptographicOperations.FixedTimeEquals(tok, qrTok),
            ConfirmSasAsync = (name, sas) => Task.FromResult(acceptSas || Prompt($"Verify SAS {sas} for {name} [y/N]: ", "y")),
            ConfirmOfferAsync = (_, name, o) => Task.FromResult(acceptSas || Prompt($"Accept {o.Files.Count} file(s) from {name} [Y/n]: ", "y", defaultYes: true)),
            OnProgress = s => Console.WriteLine($"[{s.Fraction * 100:F1}%] {s.CurrentFile} | {ThroughputMeter.FormatRate(s.BytesPerSecond)} | ETA {(s.EstimatedRemaining.HasValue ? $"{s.EstimatedRemaining.Value:mm\\:ss}" : "--:--")}"),
        });
        listener.Stop();
        Console.WriteLine($"Completed {sum.FilesCompleted} file(s) ({sum.TotalBytes} bytes) at {ThroughputMeter.FormatRate(sum.AverageBytesPerSecond)}");
        return 0;
    }

    private static async Task<int> RunSendAsync(string[] args)
    {
        (Dictionary<string, string> opts, List<string> pos) = ParseOptions(args);
        if (!opts.TryGetValue("--host", out string? host) || string.IsNullOrWhiteSpace(host) || pos.Count == 0)
        {
            throw new ArgumentException("Usage: kitdrop send --host <ip> [--port <port>] <files...>");
        }
        string dataDir = GetDataDir(opts);
        ushort port = opts.TryGetValue("--port", out string? ps) && ushort.TryParse(ps, out ushort pv) ? pv : ProtocolConstants.TransferTcpPort;
        bool acceptSas = opts.ContainsKey("--accept-sas");

        using DeviceIdentity id = DeviceIdentity.LoadOrCreate(dataDir, opts.GetValueOrDefault("--name"));
        var engine = new TransferEngine(id, new TrustStore(Path.Combine(dataDir, "trust_store.json")));
        var inputs = pos.Select(p => new TransferFileInput(Path.GetFullPath(p), Path.GetFileName(p))).ToList();
        TransferSummary sum = await engine.SendFilesAsync(host, port, inputs, new TransferClientOptions
        {
            ExpectedFingerprintHex = opts.GetValueOrDefault("--expected-fp"),
            QrPairToken = opts.TryGetValue("--pair-token", out string? th) ? Convert.FromHexString(th) : null,
            ConfirmSasAsync = (name, sas) => Task.FromResult(acceptSas || Prompt($"Verify SAS {sas} for {name} [y/N]: ", "y")),
            OnProgress = s => Console.WriteLine($"[{s.Fraction * 100:F1}%] {s.CurrentFile} | {ThroughputMeter.FormatRate(s.BytesPerSecond)} | ETA {(s.EstimatedRemaining.HasValue ? $"{s.EstimatedRemaining.Value:mm\\:ss}" : "--:--")}"),
        });
        Console.WriteLine($"Sent {sum.FilesCompleted} file(s) at {ThroughputMeter.FormatRate(sum.AverageBytesPerSecond)}");
        return 0;
    }

    public static (Dictionary<string, string> Options, List<string> Positionals) ParseOptions(string[] args)
    {
        var opts = new Dictionary<string, string>(StringComparer.Ordinal);
        var pos = new List<string>();
        var flags = new HashSet<string>(StringComparer.Ordinal) { "--accept-sas" };
        for (int i = 0; i < args.Length; i++)
        {
            string a = args[i];
            if (flags.Contains(a)) opts[a] = "true";
            else if (a.StartsWith("--", StringComparison.Ordinal))
            {
                if (i + 1 >= args.Length) throw new ArgumentException($"Option '{a}' requires a value.");
                opts[a] = args[++i];
            }
            else pos.Add(a);
        }
        return (opts, pos);
    }

    private static string GetDataDir(Dictionary<string, string> opts) =>
        opts.GetValueOrDefault("--data-dir") ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "KitDrop");

    private static bool Prompt(string msg, string yesVal, bool defaultYes = false)
    {
        Console.Write(msg);
        string ans = (Console.ReadLine() ?? string.Empty).Trim();
        return defaultYes ? !ans.Equals("n", StringComparison.OrdinalIgnoreCase) : ans.Equals(yesVal, StringComparison.OrdinalIgnoreCase);
    }
}
