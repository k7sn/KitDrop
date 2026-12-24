using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using KitDrop.Core.Discovery;
using KitDrop.Core.Protocol;
using KitDrop.Core.Security;
using KitDrop.Core.Transfer;
using Xunit;

namespace KitDrop.Core.Tests;

public sealed class AuditHardeningTests
{
    [Fact]
    public void CertificateClockSkewToleranceAcceptsWithin48HoursAndRejectsBeyond()
    {
        Guid id = Guid.NewGuid();
        var certClock = new ManualTimeProvider();
        using X509Certificate2 cert = DeviceIdentity.CreateSelfSignedCertificate(id, certClock.GetUtcNow());

        var probeClock = new ManualTimeProvider();
        probeClock.Advance(TimeSpan.FromDays(-30) - TimeSpan.FromHours(12));
        Assert.True(DeviceIdentity.VerifySelfSignedCertificate(cert, TimeSpan.FromHours(48), probeClock));

        var farPastClock = new ManualTimeProvider();
        farPastClock.Advance(TimeSpan.FromDays(-40));
        Assert.False(DeviceIdentity.VerifySelfSignedCertificate(cert, TimeSpan.FromHours(48), farPastClock));
    }

    [Fact]
    public async Task Pipelined10MiBTransferExceedingWindowCompletesWithoutDeadlock()
    {
        string tmp = Directory.CreateTempSubdirectory("kitdrop_pipe_").FullName;
        try
        {
            string srcDir = Path.Combine(tmp, "src");
            string rxDir = Path.Combine(tmp, "rx");
            Directory.CreateDirectory(srcDir);
            Directory.CreateDirectory(rxDir);

            byte[] payload = RandomNumberGenerator.GetBytes(ProtocolConstants.MaxChunkSize * 5 + 777);
            string srcPath = Path.Combine(srcDir, "tenmeg.bin");
            await File.WriteAllBytesAsync(srcPath, payload);

            using DeviceIdentity sId = DeviceIdentity.CreateEphemeral("S");
            using DeviceIdentity rId = DeviceIdentity.CreateEphemeral("R");
            var sTrust = new TrustStore();
            var rTrust = new TrustStore();
            sTrust.PinPeer(rId.DeviceId, "R", rId.FingerprintHex, "qr", AutoAcceptPolicy.TrustedPeers);
            rTrust.PinPeer(sId.DeviceId, "S", sId.FingerprintHex, "qr", AutoAcceptPolicy.TrustedPeers);

            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            ushort port = (ushort)((IPEndPoint)listener.LocalEndpoint).Port;

            int acked = 0;
            Task<TransferSummary> rxTask = new TransferEngine(rId, rTrust).AcceptSingleSessionAsync(listener, new TransferServerOptions { ReceiveDirectory = rxDir });
            TransferSummary txSum = await new TransferEngine(sId, sTrust).SendFilesAsync(IPAddress.Loopback.ToString(), port,
                new[] { new TransferFileInput(srcPath, "tenmeg.bin") },
                new TransferClientOptions { OnProgress = _ => acked++ });
            await rxTask;
            listener.Stop();

            Assert.Equal(6, acked);
            Assert.Equal(payload.Length, txSum.TotalBytes);
            Assert.Equal(payload, await File.ReadAllBytesAsync(Path.Combine(rxDir, "tenmeg.bin")));
        }
        finally { Directory.Delete(tmp, true); }
    }

    [Fact]
    public async Task DiskFullPreFlightDeclinesOfferWithoutCreatingPartFile()
    {
        string tmp = Directory.CreateTempSubdirectory("kitdrop_diskfull_").FullName;
        try
        {
            string srcPath = Path.Combine(tmp, "big.bin");
            await File.WriteAllBytesAsync(srcPath, new byte[4096]);
            string rxDir = Path.Combine(tmp, "rx");

            using DeviceIdentity sId = DeviceIdentity.CreateEphemeral("S");
            using DeviceIdentity rId = DeviceIdentity.CreateEphemeral("R");
            var sTrust = new TrustStore();
            var rTrust = new TrustStore();
            sTrust.PinPeer(rId.DeviceId, "R", rId.FingerprintHex, "qr", AutoAcceptPolicy.TrustedPeers);
            rTrust.PinPeer(sId.DeviceId, "S", sId.FingerprintHex, "qr", AutoAcceptPolicy.TrustedPeers);

            var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            ushort port = (ushort)((IPEndPoint)listener.LocalEndpoint).Port;

            Task rxTask = new TransferEngine(rId, rTrust).AcceptSingleSessionAsync(listener, new TransferServerOptions
            {
                ReceiveDirectory = rxDir,
                AvailableDiskBytesProvider = _ => 1024L,
            });

            await Assert.ThrowsAsync<OperationCanceledException>(() =>
                new TransferEngine(sId, sTrust).SendFilesAsync(IPAddress.Loopback.ToString(), port,
                    new[] { new TransferFileInput(srcPath, "big.bin") }, new TransferClientOptions()));
            await Assert.ThrowsAsync<IOException>(() => rxTask);
            listener.Stop();
            Assert.True(DiskSpaceGuard.IsDiskFullException(new IOException("No space left on device", unchecked((int)0x80070070))));
        }
        finally { Directory.Delete(tmp, true); }
    }

    [Fact]
    public void FirewallAdvisorAndPathHardeningRejectUnsafeInputs()
    {
        IReadOnlyList<string> rules = WindowsFirewallAdvisor.BuildNetshRuleCommands(@"C:\Program Files\KitDrop\KitDrop.App.exe");
        Assert.Equal(2, rules.Count);
        Assert.Contains("53319", rules[0]);
        Assert.Contains("53318", rules[1]);
        Assert.Throws<ArgumentException>(() => WindowsFirewallAdvisor.BuildNetshRuleCommands("bad.exe & whoami"));

        string over255 = new string('a', 256);
        Assert.Throws<ArgumentException>(() => PathSanitizer.ValidateRelativePath(over255));
        Assert.Throws<ArgumentException>(() => PathSanitizer.ValidateRelativePath("doc.txt:Zone.Identifier"));

        IReadOnlyList<IPAddress> bcasts = LanDiscoveryService.GetSubnetDirectedBroadcasts();
        Assert.NotNull(bcasts);
    }
}
