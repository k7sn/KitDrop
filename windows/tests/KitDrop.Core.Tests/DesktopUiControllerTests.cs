using System.Net;
using KitDrop.Core.Discovery;
using KitDrop.Core.Protocol;
using KitDrop.Core.Security;
using KitDrop.Core.Transfer;
using KitDrop.Core.UI;
using Xunit;

namespace KitDrop.Core.Tests;

public sealed class DesktopUiControllerTests
{
    [Fact]
    public async Task DesktopControllerTracksProgressNotificationsAndCleanAsciiLabels()
    {
        string rxDir = Directory.CreateTempSubdirectory("kitdrop_ui_").FullName;
        try
        {
            using DeviceIdentity localId = DeviceIdentity.CreateEphemeral("Win-UI");
            using DeviceIdentity peerId = DeviceIdentity.CreateEphemeral("Android-UI");
            var trust = new TrustStore();
            var disc = new LanDiscoveryService(localId, enableMdns: false, enableMulticast: false);

            var controller = new DesktopUiController(localId, trust, rxDir, disc);
            var notifications = new List<DesktopNotification>();
            controller.NotificationRaised += notifications.Add;

            byte[] udp = DiscoveryCodec.Encode(new DiscoveryPacket(
                DiscoveryMessageType.Announce,
                DiscoveryFlags.Default,
                53319,
                peerId.DeviceId.ToByteArray(),
                peerId.SpkiSha256,
                PeerPlatform.Android,
                "Pixel-8"));
            disc.IngestUdpDatagram(udp, IPAddress.Parse("192.168.1.44"));

            IReadOnlyList<DiscoveredPeer> peers = controller.GetPeers();
            Assert.Single(peers);
            Assert.Equal("Pixel-8", peers[0].DisplayName);

            controller.RecordExternalProgress(
                new TransferProgressSnapshot("tx-9", "archive.zip", 1_048_576, 2_097_152, 0.5, 1_048_576.0, TimeSpan.FromSeconds(1)),
                "Pixel-8",
                "Receiving",
                "Transferring");

            IReadOnlyList<DesktopTransferRow> rows = controller.GetTransfers();
            Assert.Single(rows);
            Assert.Equal("archive.zip", rows[0].FileName);
            Assert.Equal("00:01", rows[0].EtaText);
            Assert.All(rows[0].StateText, c => Assert.True(c <= 127));

            await Assert.ThrowsAsync<ArgumentException>(() => controller.SendFilesToPeerAsync(peers[0], Array.Empty<string>()));
            await controller.DisposeAsync();
            Assert.All(notifications, n => Assert.True(n.Title.All(c => c <= 127) && n.Body.All(c => c <= 127)));
        }
        finally
        {
            Directory.Delete(rxDir, recursive: true);
        }
    }
}
