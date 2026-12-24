using System.Net;
using System.Net.Sockets;
using KitDrop.Core.Discovery;
using KitDrop.Core.Protocol;
using KitDrop.Core.Security;
using KitDrop.Core.Transfer;

namespace KitDrop.Core.UI;

public enum DesktopNotificationKind { Info, Offer, Completed, Error }

public sealed record DesktopNotification(string Title, string Body, DesktopNotificationKind Kind);

public sealed record DesktopTransferRow(
    string TransferId,
    string FileName,
    string PeerName,
    string Direction,
    double Fraction,
    string RateText,
    string EtaText,
    string StateText);

public sealed class DesktopUiController : IAsyncDisposable
{
    private readonly object _sync = new();
    private readonly DeviceIdentity _identity;
    private readonly TrustStore _trustStore;
    private readonly TransferEngine _engine;
    private readonly LanDiscoveryService _discovery;
    private readonly Dictionary<string, DesktopTransferRow> _transfers = new(StringComparer.Ordinal);
    private TcpListener? _listener;
    private CancellationTokenSource? _receiverCts;
    private Task? _receiverTask;

    public string ReceiveDirectory { get; set; }
    public AutoAcceptPolicy DefaultPolicy { get; set; } = AutoAcceptPolicy.AlwaysAsk;
    public Func<string, string, Task<bool>>? ConfirmSasAsync { get; set; }
    public Func<Guid, string, OfferPayload, Task<bool>>? ConfirmOfferAsync { get; set; }

    public event Action? StateChanged;
    public event Action<DesktopNotification>? NotificationRaised;

    public DeviceIdentity Identity => _identity;

    public DesktopUiController(
        DeviceIdentity identity,
        TrustStore trustStore,
        string receiveDirectory,
        LanDiscoveryService? discoveryService = null)
    {
        _identity = identity;
        _trustStore = trustStore;
        ReceiveDirectory = receiveDirectory;
        _engine = new TransferEngine(identity, trustStore);
        _discovery = discoveryService ?? new LanDiscoveryService(identity);
    }

    public IReadOnlyList<DiscoveredPeer> GetPeers() => _discovery.GetActivePeers();

    public IReadOnlyList<DesktopTransferRow> GetTransfers()
    {
        lock (_sync)
        {
            return _transfers.Values.Reverse().ToList();
        }
    }

    public void StartBackgroundServices(ushort listenPort = ProtocolConstants.TransferTcpPort)
    {
        _discovery.Start();
        if (_listener is not null) return;

        _receiverCts = new CancellationTokenSource();
        _listener = new TcpListener(IPAddress.Any, listenPort);
        _listener.Start();
        _receiverTask = Task.Run(() => ReceiveLoopAsync(_receiverCts.Token));
        RaiseNotification("KitDrop Ready", $"Listening on TLS 1.3 port {listenPort}", DesktopNotificationKind.Info);
    }

    public async Task ScanNetworkAsync(CancellationToken ct = default)
    {
        await _discovery.SendProbeAsync(cancellationToken: ct).ConfigureAwait(false);
        StateChanged?.Invoke();
    }

    public async Task<TransferSummary> SendFilesToPeerAsync(
        DiscoveredPeer peer,
        IReadOnlyList<string> filePaths,
        CancellationToken ct = default)
    {
        if (filePaths.Count == 0) throw new ArgumentException("No files selected.", nameof(filePaths));
        var inputs = filePaths.Select(p => new TransferFileInput(Path.GetFullPath(p), Path.GetFileName(p))).ToList();
        string txKey = Guid.NewGuid().ToString("N");
        UpsertTransfer(new DesktopTransferRow(txKey, inputs[0].RelativePath, peer.DisplayName, "Sending", 0.0, "0 B/s", "--:--", "Connecting"));

        try
        {
            TransferSummary summary = await _engine.SendFilesAsync(
                peer.Address.ToString(),
                peer.TransferPort,
                inputs,
                new TransferClientOptions
                {
                    ExpectedFingerprintHex = peer.FingerprintHex,
                    ConfirmSasAsync = ConfirmSasAsync,
                    OnProgress = snap =>
                    {
                        string eta = snap.EstimatedRemaining.HasValue ? $"{snap.EstimatedRemaining.Value:mm\\:ss}" : "--:--";
                        UpsertTransfer(new DesktopTransferRow(
                            snap.TransferId,
                            snap.CurrentFile,
                            peer.DisplayName,
                            "Sending",
                            snap.Fraction,
                            ThroughputMeter.FormatRate(snap.BytesPerSecond),
                            eta,
                            "Transferring"));
                    },
                },
                ct).ConfigureAwait(false);

            string doneKey = summary.TransferId.ToString("N");
            UpsertTransfer(new DesktopTransferRow(
                doneKey,
                inputs[0].RelativePath,
                peer.DisplayName,
                "Sending",
                1.0,
                ThroughputMeter.FormatRate(summary.AverageBytesPerSecond),
                "00:00",
                "Verified"));
            RaiseNotification("Send Complete", $"Sent {summary.FilesCompleted} file(s) to {peer.DisplayName}", DesktopNotificationKind.Completed);
            return summary;
        }
        catch (Exception ex)
        {
            UpsertTransfer(new DesktopTransferRow(txKey, inputs[0].RelativePath, peer.DisplayName, "Sending", 0.0, "0 B/s", "--:--", "Failed"));
            RaiseNotification("Send Failed", ex.Message, DesktopNotificationKind.Error);
            throw;
        }
    }

    public void RecordExternalProgress(TransferProgressSnapshot snap, string peerName, string direction, string stateText)
    {
        string eta = snap.EstimatedRemaining.HasValue ? $"{snap.EstimatedRemaining.Value:mm\\:ss}" : "--:--";
        UpsertTransfer(new DesktopTransferRow(snap.TransferId, snap.CurrentFile, peerName, direction, snap.Fraction, ThroughputMeter.FormatRate(snap.BytesPerSecond), eta, stateText));
    }

    private async Task ReceiveLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _listener is not null)
        {
            try
            {
                TransferSummary summary = await _engine.AcceptSingleSessionAsync(
                    _listener,
                    new TransferServerOptions
                    {
                        ReceiveDirectory = ReceiveDirectory,
                        DefaultPolicyForUntrusted = DefaultPolicy,
                        ConfirmSasAsync = ConfirmSasAsync,
                        ConfirmOfferAsync = ConfirmOfferAsync,
                        OnProgress = snap => RecordExternalProgress(snap, "LAN Peer", "Receiving", "Transferring"),
                    },
                    ct).ConfigureAwait(false);

                string txId = summary.TransferId.ToString("N");
                UpsertTransfer(new DesktopTransferRow(
                    txId,
                    summary.OutputPaths.FirstOrDefault() is string p ? Path.GetFileName(p) : "Batch",
                    summary.PeerDeviceName,
                    "Receiving",
                    1.0,
                    ThroughputMeter.FormatRate(summary.AverageBytesPerSecond),
                    "00:00",
                    "Verified"));
                RaiseNotification("Transfer Received", $"Verified {summary.FilesCompleted} file(s) from {summary.PeerDeviceName}", DesktopNotificationKind.Completed);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                RaiseNotification("Receive Error", ex.Message, DesktopNotificationKind.Error);
            }
        }
    }

    private void UpsertTransfer(DesktopTransferRow row)
    {
        lock (_sync)
        {
            _transfers[row.TransferId] = row;
        }
        StateChanged?.Invoke();
    }

    private void RaiseNotification(string title, string body, DesktopNotificationKind kind)
    {
        NotificationRaised?.Invoke(new DesktopNotification(title, body, kind));
    }

    public async ValueTask DisposeAsync()
    {
        _receiverCts?.Cancel();
        _listener?.Stop();
        if (_receiverTask is not null)
        {
            await _receiverTask.ConfigureAwait(false);
        }
        await _discovery.DisposeAsync().ConfigureAwait(false);
        _receiverCts?.Dispose();
    }
}
