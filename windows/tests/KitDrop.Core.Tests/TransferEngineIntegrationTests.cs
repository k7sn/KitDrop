using System.Net;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using KitDrop.Cli;
using KitDrop.Core.Discovery;
using KitDrop.Core.Protocol;
using KitDrop.Core.Security;
using KitDrop.Core.Transfer;
using Xunit;

namespace KitDrop.Core.Tests;

internal sealed class ManualTimeProvider : TimeProvider
{
    private DateTimeOffset _utc = new(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);
    private long _ticks;
    public override DateTimeOffset GetUtcNow() => _utc;
    public override long GetTimestamp() => _ticks;
    public override long TimestampFrequency => TimeSpan.TicksPerSecond;
    public void Advance(TimeSpan d) { _utc = _utc.Add(d); _ticks += d.Ticks; }
}

public sealed class TransferEngineIntegrationTests
{
    [Fact]
    public async Task EndToEndTls13MultiChunkAndZeroByteTransferSucceeds()
    {
        string tmp = Directory.CreateTempSubdirectory("kitdrop_e2e_").FullName;
        try
        {
            string src = Path.Combine(tmp, "src");
            string rx = Path.Combine(tmp, "rx");
            Directory.CreateDirectory(src);
            Directory.CreateDirectory(rx);

            byte[] large = RandomNumberGenerator.GetBytes(ProtocolConstants.MaxChunkSize * 2 + 65_537);
            string largePath = Path.Combine(src, "video.bin");
            string emptyPath = Path.Combine(src, "empty.txt");
            await File.WriteAllBytesAsync(largePath, large);
            await File.WriteAllBytesAsync(emptyPath, Array.Empty<byte>());

            using DeviceIdentity sId = DeviceIdentity.CreateEphemeral("Sender");
            using DeviceIdentity rId = DeviceIdentity.CreateEphemeral("Receiver");
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            ushort port = (ushort)((IPEndPoint)listener.LocalEndpoint).Port;

            string? rxSas = null, txSas = null;
            Task<TransferSummary> rxTask = new TransferEngine(rId, new TrustStore()).AcceptSingleSessionAsync(listener, new TransferServerOptions
            {
                ReceiveDirectory = rx,
                DefaultPolicyForUntrusted = AutoAcceptPolicy.TrustedPeers,
                ConfirmSasAsync = (_, sas) => { rxSas = sas; return Task.FromResult(true); },
                ConfirmOfferAsync = (_, _, _) => Task.FromResult(true),
            });

            TransferSummary txSum = await new TransferEngine(sId, new TrustStore()).SendFilesAsync(IPAddress.Loopback.ToString(), port,
                new[] { new TransferFileInput(largePath, "media/video.bin"), new TransferFileInput(emptyPath, "empty.txt") },
                new TransferClientOptions { ConfirmSasAsync = (_, sas) => { txSas = sas; return Task.FromResult(true); } });

            TransferSummary rxSum = await rxTask;
            listener.Stop();

            Assert.Equal(txSas, rxSas);
            Assert.Equal(2, rxSum.FilesCompleted);
            Assert.Equal(2, txSum.FilesCompleted);
            Assert.Equal(large, await File.ReadAllBytesAsync(Path.Combine(rx, "media", "video.bin")));
            Assert.Empty(await File.ReadAllBytesAsync(Path.Combine(rx, "empty.txt")));
            Assert.False(File.Exists(Path.Combine(rx, "media", "video.bin.part")));
        }
        finally { Directory.Delete(tmp, true); }
    }

    [Fact]
    public async Task PartResumeSkipsAlreadyVerifiedPrefixChunks()
    {
        string tmp = Directory.CreateTempSubdirectory("kitdrop_resume_").FullName;
        try
        {
            string src = Path.Combine(tmp, "src");
            string rx = Path.Combine(tmp, "rx");
            Directory.CreateDirectory(src);
            Directory.CreateDirectory(rx);

            byte[] payload = RandomNumberGenerator.GetBytes(ProtocolConstants.MaxChunkSize * 2 + 4096);
            string srcPath = Path.Combine(src, "archive.bin");
            await File.WriteAllBytesAsync(srcPath, payload);
            byte[] sha = SHA256.HashData(payload);

            using (var seed = new PartFileManager(rx, "archive.bin", RandomNumberGenerator.GetBytes(16), (ulong)payload.Length, sha))
            {
                seed.PrepareStaging();
                byte[] chunk1 = payload.AsSpan(0, ProtocolConstants.MaxChunkSize).ToArray();
                Assert.True(seed.VerifyAndWriteChunk(0, chunk1, SHA256.HashData(chunk1)));
            }

            using DeviceIdentity sId = DeviceIdentity.CreateEphemeral("S");
            using DeviceIdentity rId = DeviceIdentity.CreateEphemeral("R");
            var sTrust = new TrustStore();
            var rTrust = new TrustStore();
            sTrust.PinPeer(rId.DeviceId, "R", rId.FingerprintHex, "qr", AutoAcceptPolicy.TrustedPeers);
            rTrust.PinPeer(sId.DeviceId, "S", sId.FingerprintHex, "qr", AutoAcceptPolicy.TrustedPeers);

            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            ushort port = (ushort)((IPEndPoint)listener.LocalEndpoint).Port;

            int sentChunks = 0;
            Task<TransferSummary> rxTask = new TransferEngine(rId, rTrust).AcceptSingleSessionAsync(listener, new TransferServerOptions { ReceiveDirectory = rx });
            await new TransferEngine(sId, sTrust).SendFilesAsync(IPAddress.Loopback.ToString(), port, new[] { new TransferFileInput(srcPath, "archive.bin") },
                new TransferClientOptions { OnProgress = _ => sentChunks++ });
            await rxTask;
            listener.Stop();

            Assert.Equal(2, sentChunks);
            Assert.Equal(payload, await File.ReadAllBytesAsync(Path.Combine(rx, "archive.bin")));
        }
        finally { Directory.Delete(tmp, true); }
    }

    [Fact]
    public async Task FingerprintMismatchTriggersHardSecurityStop()
    {
        using DeviceIdentity sId = DeviceIdentity.CreateEphemeral("S");
        using DeviceIdentity rId = DeviceIdentity.CreateEphemeral("R");
        using DeviceIdentity imp = DeviceIdentity.CreateEphemeral("Imp");

        var rTrust = new TrustStore();
        rTrust.PinPeer(sId.DeviceId, "S", imp.FingerprintHex, "sas");
        Assert.Equal(TrustEvaluation.FingerprintMismatch, rTrust.EvaluatePeer(sId.DeviceId, sId.FingerprintHex));

        string tmp = Directory.CreateTempSubdirectory("kitdrop_fp_").FullName;
        string src = Path.Combine(tmp, "a.txt");
        await File.WriteAllTextAsync(src, "hi");
        try
        {
            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            ushort port = (ushort)((IPEndPoint)listener.LocalEndpoint).Port;
            Task rxTask = new TransferEngine(rId, rTrust).AcceptSingleSessionAsync(listener, new TransferServerOptions { ReceiveDirectory = tmp });
            await Assert.ThrowsAnyAsync<AuthenticationException>(() =>
                new TransferEngine(sId, new TrustStore()).SendFilesAsync(IPAddress.Loopback.ToString(), port, new[] { new TransferFileInput(src, "a.txt") },
                    new TransferClientOptions { ConfirmSasAsync = (_, _) => Task.FromResult(true) }));
            await Assert.ThrowsAnyAsync<AuthenticationException>(() => rxTask);
            listener.Stop();
        }
        finally { Directory.Delete(tmp, true); }
    }

    [Fact]
    public void SessionAutoAcceptQrMdnsDiscoveryAndThroughputWork()
    {
        var clock = new ManualTimeProvider();
        var trust = new TrustStore(timeProvider: clock);
        Guid pid = Guid.NewGuid();
        string fp = new string('b', 64);
        trust.PinPeer(pid, "Phone", fp, "qr", AutoAcceptPolicy.SessionOnly, TimeSpan.FromMinutes(5));
        Assert.True(trust.ShouldAutoAccept(pid, fp));
        clock.Advance(TimeSpan.FromMinutes(6));
        Assert.False(trust.ShouldAutoAccept(pid, fp));

        using DeviceIdentity id = DeviceIdentity.CreateEphemeral("Host");
        byte[] token = RandomNumberGenerator.GetBytes(16);
        QrPairingPayload parsed = QrPairingPayload.Parse(id.BuildQrPairingUri(IPAddress.Parse("10.0.0.5"), 53319, token));
        Assert.Equal(id.DeviceId, parsed.DeviceId);
        Assert.Equal(token, parsed.PairToken);

        byte[] mdns = MdnsCodec.EncodeServiceAnnouncement(new MdnsAnnouncement(id.DeviceId, id.FingerprintHex, "windows", "Host", 53319, IPAddress.Parse("10.0.0.5")));
        MdnsAnnouncement? dec = MdnsCodec.TryDecodeAnnouncement(mdns, IPAddress.Loopback);
        Assert.NotNull(dec);
        Assert.Equal(id.DeviceId, dec.DeviceId);

        var meter = new ThroughputMeter(10_000_000, timeProvider: clock);
        clock.Advance(TimeSpan.FromSeconds(1));
        meter.RecordBytes(2_000_000);
        clock.Advance(TimeSpan.FromSeconds(1));
        meter.RecordBytes(2_000_000);
        Assert.InRange(meter.GetBytesPerSecond(), 1_900_000, 2_100_000);
        Assert.NotNull(meter.GetEstimatedRemaining());

        (Dictionary<string, string> opts, List<string> pos) = Program.ParseOptions(new[] { "--host", "10.0.0.5", "--accept-sas", "x.bin" });
        Assert.Equal("10.0.0.5", opts["--host"]);
        Assert.Equal(new[] { "x.bin" }, pos);
    }
}
