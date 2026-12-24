using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using KitDrop.Core.Protocol;
using KitDrop.Core.Security;

namespace KitDrop.Core.Transfer;

public sealed record TransferProgressSnapshot(string TransferId, string CurrentFile, long BytesCompleted, long TotalBytes, double Fraction, double BytesPerSecond, TimeSpan? EstimatedRemaining);
public sealed record TransferFileInput(string SourcePath, string RelativePath);
public sealed record TransferSummary(Guid TransferId, string PeerDeviceName, Guid PeerDeviceId, string PeerFingerprintHex, int FilesCompleted, long TotalBytes, double AverageBytesPerSecond, IReadOnlyList<string> OutputPaths);
public sealed record PartResumePlan(ulong ResumeOffset, byte[] PrefixSha256);

public sealed class ThroughputMeter
{
    private readonly TimeProvider _tp;
    private readonly TimeSpan _window;
    private readonly Queue<(long Ticks, long Delta)> _samples = new();
    private readonly long _startTicks;
    private long _windowBytes;
    private long _wireBytes;

    public long TotalBytes { get; }
    public long CompletedBytes { get; private set; }

    public ThroughputMeter(long totalBytes, long initialCompleted = 0, TimeSpan? window = null, TimeProvider? timeProvider = null)
    {
        TotalBytes = totalBytes;
        CompletedBytes = initialCompleted;
        _tp = timeProvider ?? TimeProvider.System;
        _window = window ?? TimeSpan.FromSeconds(3);
        _startTicks = _tp.GetTimestamp();
    }

    public void RecordBytes(long delta)
    {
        if (delta <= 0) return;
        long now = _tp.GetTimestamp();
        CompletedBytes = Math.Min(TotalBytes, CompletedBytes + delta);
        _wireBytes += delta;
        _samples.Enqueue((now, delta));
        _windowBytes += delta;
        Prune(now);
    }

    public double GetBytesPerSecond()
    {
        long now = _tp.GetTimestamp();
        Prune(now);
        if (_samples.Count > 0)
        {
            double winSec = _tp.GetElapsedTime(_samples.Peek().Ticks, now).TotalSeconds;
            if (winSec >= 0.05) return _windowBytes / winSec;
        }
        double totalSec = _tp.GetElapsedTime(_startTicks, now).TotalSeconds;
        return totalSec > 0.001 ? _wireBytes / totalSec : 0.0;
    }

    public TimeSpan? GetEstimatedRemaining()
    {
        long rem = TotalBytes - CompletedBytes;
        if (rem <= 0) return TimeSpan.Zero;
        double rate = GetBytesPerSecond();
        return rate > 1.0 ? TimeSpan.FromSeconds(Math.Min(rem / rate, TimeSpan.MaxValue.TotalSeconds - 1)) : null;
    }

    public TransferProgressSnapshot CreateSnapshot(string transferId, string currentFile) =>
        new(transferId, currentFile, CompletedBytes, TotalBytes, TotalBytes == 0 ? 1.0 : Math.Clamp((double)CompletedBytes / TotalBytes, 0.0, 1.0), GetBytesPerSecond(), GetEstimatedRemaining());

    public static string FormatRate(double bps) =>
        bps >= 1024 * 1024 ? $"{bps / (1024 * 1024):F2} MiB/s" : bps >= 1024 ? $"{bps / 1024:F1} KiB/s" : $"{bps:F0} B/s";

    private void Prune(long now)
    {
        while (_samples.Count > 0 && _tp.GetElapsedTime(_samples.Peek().Ticks, now) > _window)
        {
            _windowBytes -= _samples.Dequeue().Delta;
        }
    }
}

public sealed class PartFileManager : IDisposable
{
    private sealed record PartMeta(string TransferIdHex, string FileSha256Hex, ulong TotalSize, ulong VerifiedOffset, string PrefixSha256Hex);
    private readonly string _finalTarget;
    private readonly string _partPath;
    private readonly string _metaPath;
    private readonly string _transferIdHex;
    private readonly ulong _expectedSize;
    private readonly byte[] _expectedSha;
    private FileStream? _stream;
    private ulong _verifiedOffset;

    public string PartPath => _partPath;
    public ulong ExpectedOffset => _verifiedOffset;

    public PartFileManager(string receiveRoot, string relativePath, byte[] transferId, ulong expectedSize, byte[] expectedSha256)
    {
        Directory.CreateDirectory(receiveRoot);
        string rootFull = Path.GetFullPath(receiveRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        string rel = PathSanitizer.ValidateRelativePath(relativePath);
        string candidate = Path.GetFullPath(Path.Combine(receiveRoot, rel.Replace('/', Path.DirectorySeparatorChar)));
        if (!candidate.StartsWith(rootFull, StringComparison.Ordinal)) throw new InvalidOperationException($"Destination escapes root: {relativePath}");

        string cur = Path.GetFullPath(receiveRoot);
        foreach (string seg in rel.Split('/'))
        {
            cur = Path.Combine(cur, seg);
            if (Directory.Exists(cur))
            {
                var di = new DirectoryInfo(cur);
                if (di.LinkTarget is not null || (di.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    throw new InvalidOperationException($"Refusing reparse/symlink directory in path: {cur}");
                }
            }
            else if (File.Exists(cur))
            {
                var fi = new FileInfo(cur);
                if (fi.LinkTarget is not null || (fi.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    throw new InvalidOperationException($"Refusing reparse/symlink file in path: {cur}");
                }
            }
        }

        _finalTarget = candidate;
        _partPath = candidate + ProtocolConstants.PartSuffix;
        _metaPath = candidate + ProtocolConstants.MetaSuffix;
        _transferIdHex = Convert.ToHexString(transferId).ToLowerInvariant();
        _expectedSize = expectedSize;
        _expectedSha = (byte[])expectedSha256.Clone();
    }

    public ulong InspectResumableBytes()
    {
        string shaHex = Convert.ToHexString(_expectedSha).ToLowerInvariant();
        if (!File.Exists(_partPath) || !File.Exists(_metaPath)) return 0;
        try
        {
            PartMeta? m = JsonSerializer.Deserialize<PartMeta>(File.ReadAllText(_metaPath));
            var fi = new FileInfo(_partPath);
            if (m is not null &&
                m.FileSha256Hex.Equals(shaHex, StringComparison.OrdinalIgnoreCase) &&
                m.TotalSize == _expectedSize &&
                m.VerifiedOffset > 0 &&
                m.VerifiedOffset <= (ulong)fi.Length &&
                m.VerifiedOffset <= _expectedSize &&
                m.VerifiedOffset % (ulong)ProtocolConstants.MaxChunkSize == 0)
            {
                return m.VerifiedOffset;
            }
        }
        catch { }
        return 0;
    }

    public PartResumePlan PrepareStaging()
    {
        string? dir = Path.GetDirectoryName(_partPath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        string shaHex = Convert.ToHexString(_expectedSha).ToLowerInvariant();

        if (File.Exists(_partPath) && File.Exists(_metaPath))
        {
            try
            {
                PartMeta? m = JsonSerializer.Deserialize<PartMeta>(File.ReadAllText(_metaPath));
                var fi = new FileInfo(_partPath);
                if (m is not null &&
                    m.FileSha256Hex.Equals(shaHex, StringComparison.OrdinalIgnoreCase) &&
                    m.TotalSize == _expectedSize &&
                    m.VerifiedOffset > 0 &&
                    m.VerifiedOffset <= (ulong)fi.Length &&
                    m.VerifiedOffset <= _expectedSize &&
                    m.VerifiedOffset % (ulong)ProtocolConstants.MaxChunkSize == 0)
                {
                    _stream = new FileStream(_partPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                    _stream.SetLength((long)m.VerifiedOffset);
                    byte[] prefixHash = HashPrefix(_stream, (long)m.VerifiedOffset);
                    if (Convert.ToHexString(prefixHash).Equals(m.PrefixSha256Hex, StringComparison.OrdinalIgnoreCase))
                    {
                        _verifiedOffset = m.VerifiedOffset;
                        _stream.Position = (long)_verifiedOffset;
                        return new PartResumePlan(_verifiedOffset, prefixHash);
                    }
                    _stream.Dispose();
                    _stream = null;
                }
            }
            catch { _stream?.Dispose(); _stream = null; }
        }

        _stream = new FileStream(_partPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None);
        _verifiedOffset = 0;
        WriteMeta(0, new byte[32]);
        return new PartResumePlan(0, new byte[32]);
    }

    public void TruncateToZero()
    {
        _stream!.SetLength(0);
        _stream.Position = 0;
        _stream.Flush(true);
        _verifiedOffset = 0;
        WriteMeta(0, new byte[32]);
    }

    public bool VerifyAndWriteChunk(ulong offset, ReadOnlySpan<byte> data, ReadOnlySpan<byte> expectedChunkSha)
    {
        if (offset != _verifiedOffset || offset + (ulong)data.Length > _expectedSize) return false;
        Span<byte> actual = stackalloc byte[32];
        SHA256.HashData(data, actual);
        if (!actual.SequenceEqual(expectedChunkSha)) return false;

        _stream!.Position = (long)offset;
        _stream.Write(data);
        _stream.Flush(false);
        _verifiedOffset = offset + (ulong)data.Length;
        if (_verifiedOffset % (ulong)ProtocolConstants.MaxChunkSize == 0 || _verifiedOffset == _expectedSize)
        {
            WriteMeta(_verifiedOffset, HashPrefix(_stream, (long)_verifiedOffset));
        }
        return true;
    }

    public (bool Verified, string? FinalPath) VerifyFullFileAndPromote(ulong totalBytes, ReadOnlySpan<byte> fileSha)
    {
        if (totalBytes != _expectedSize || _verifiedOffset != _expectedSize || !fileSha.SequenceEqual(_expectedSha))
        {
            PurgeCorruptedStaging();
            return (false, null);
        }
        _stream!.Flush(true);
        byte[] actual = HashPrefix(_stream, (long)_expectedSize);
        if (!actual.AsSpan().SequenceEqual(_expectedSha))
        {
            PurgeCorruptedStaging();
            return (false, null);
        }
        _stream.Dispose();
        _stream = null;

        string finalPath = _finalTarget;
        if (File.Exists(finalPath))
        {
            string d = Path.GetDirectoryName(finalPath) ?? string.Empty;
            string s = Path.GetFileNameWithoutExtension(finalPath);
            string e = Path.GetExtension(finalPath);
            int n = 1;
            while (File.Exists(finalPath = Path.Combine(d, $"{s} ({n}){e}"))) n++;
        }
        File.Move(_partPath, finalPath, overwrite: false);
        if (File.Exists(_metaPath)) File.Delete(_metaPath);
        return (true, finalPath);
    }

    public void PurgeCorruptedStaging()
    {
        _stream?.Dispose();
        _stream = null;
        if (File.Exists(_partPath)) File.Delete(_partPath);
        if (File.Exists(_metaPath)) File.Delete(_metaPath);
    }

    public void Dispose() { _stream?.Dispose(); _stream = null; }

    private void WriteMeta(ulong verified, byte[] prefixHash)
    {
        var meta = new PartMeta(_transferIdHex, Convert.ToHexString(_expectedSha).ToLowerInvariant(), _expectedSize, verified, Convert.ToHexString(prefixHash).ToLowerInvariant());
        string tmp = $"{_metaPath}.{Guid.NewGuid():N}.tmp";
        File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(meta));
        File.Move(tmp, _metaPath, overwrite: true);
    }

    private static byte[] HashPrefix(Stream s, long len)
    {
        s.Position = 0;
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buf = new byte[64 * 1024];
        long rem = len;
        while (rem > 0)
        {
            int r = s.Read(buf, 0, (int)Math.Min(buf.Length, rem));
            if (r <= 0) throw new EndOfStreamException();
            sha.AppendData(buf, 0, r);
            rem -= r;
        }
        return sha.GetHashAndReset();
    }
}

public sealed class TransferServerOptions
{
    public required string ReceiveDirectory { get; init; }
    public AutoAcceptPolicy DefaultPolicyForUntrusted { get; init; } = AutoAcceptPolicy.AlwaysAsk;
    public TimeSpan FrameTimeout { get; init; } = TimeSpan.FromSeconds(30);
    public Func<string, long>? AvailableDiskBytesProvider { get; init; }
    public Func<string, string, Task<bool>>? ConfirmSasAsync { get; init; }
    public Func<Guid, string, OfferPayload, Task<bool>>? ConfirmOfferAsync { get; init; }
    public Func<byte[], bool>? ValidateQrToken { get; init; }
    public Action<TransferProgressSnapshot>? OnProgress { get; init; }
}

public sealed class TransferClientOptions
{
    public string? ExpectedFingerprintHex { get; init; }
    public byte[]? QrPairToken { get; init; }
    public TimeSpan FrameTimeout { get; init; } = TimeSpan.FromSeconds(30);
    public Func<string, string, Task<bool>>? ConfirmSasAsync { get; init; }
    public Action<TransferProgressSnapshot>? OnProgress { get; init; }
}

public sealed class TransferEngine
{
    private readonly DeviceIdentity _identity;
    private readonly TrustStore _trustStore;
    private readonly TimeProvider _tp;

    public TransferEngine(DeviceIdentity identity, TrustStore trustStore, TimeProvider? timeProvider = null)
    {
        _identity = identity;
        _trustStore = trustStore;
        _tp = timeProvider ?? TimeProvider.System;
    }

    public async Task<TransferSummary> AcceptSingleSessionAsync(TcpListener listener, TransferServerOptions opts, CancellationToken ct = default)
    {
        using TcpClient client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
        client.NoDelay = true;
        return await HandleInboundClientAsync(client, opts, ct).ConfigureAwait(false);
    }

    public async Task<TransferSummary> HandleInboundClientAsync(TcpClient tcpClient, TransferServerOptions opts, CancellationToken ct = default)
    {
        byte[]? peerFp = null;
        using var ssl = new SslStream(tcpClient.GetStream(), false, (_, cert, _, _) =>
        {
            if (cert is null) return false;
            var x = cert as X509Certificate2 ?? new X509Certificate2(cert);
            if (!DeviceIdentity.VerifySelfSignedCertificate(x, DeviceIdentity.DefaultClockSkewTolerance, _tp)) return false;
            peerFp = DeviceIdentity.ComputeSpkiSha256(x);
            return true;
        });

        await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
        {
            ServerCertificate = _identity.Certificate,
            ClientCertificateRequired = true,
            EnabledSslProtocols = SslProtocols.Tls13,
            EncryptionPolicy = EncryptionPolicy.RequireEncryption,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            ApplicationProtocols = new List<SslApplicationProtocol> { new(ProtocolConstants.TlsAlpn) },
        }, ct).ConfigureAwait(false);

        if (ssl.SslProtocol != SslProtocols.Tls13 || peerFp is null) throw new AuthenticationException("Mutual TLS 1.3 failed.");
        string peerFpHex = Convert.ToHexString(peerFp).ToLowerInvariant();

        (FrameHeader h1, byte[] p1) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, ct).ConfigureAwait(false);
        if (h1.Type != FrameType.Hello) throw new InvalidOperationException("Expected HELLO.");
        HelloPayload hello = WirePayloadCodec.DecodeHello(p1);
        var peerId = new Guid(hello.DeviceId);
        byte[] serverNonce = RandomNumberGenerator.GetBytes(32);

        TrustEvaluation eval = _trustStore.EvaluatePeer(peerId, peerFpHex);
        if (eval == TrustEvaluation.FingerprintMismatch)
        {
            await WriteFrameAsync(ssl, FrameType.HelloAck, WirePayloadCodec.EncodeHelloAck(new HelloAckPayload(1, PeerPlatform.Windows, 1, _identity.DeviceId.ToByteArray(), serverNonce, TrustStatusCode.FingerprintMismatch, _identity.DisplayName)), ct: ct).ConfigureAwait(false);
            throw new AuthenticationException($"Fingerprint mismatch for {peerId}.");
        }

        await WriteFrameAsync(ssl, FrameType.HelloAck, WirePayloadCodec.EncodeHelloAck(new HelloAckPayload(1, PeerPlatform.Windows, 1, _identity.DeviceId.ToByteArray(), serverNonce, eval == TrustEvaluation.Trusted ? TrustStatusCode.TrustedVerified : TrustStatusCode.Untrusted, _identity.DisplayName)), ct: ct).ConfigureAwait(false);

        if (eval == TrustEvaluation.Untrusted)
        {
            (FrameHeader hp, byte[] pp) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, ct).ConfigureAwait(false);
            if (hp.Type != FrameType.PairRequest) throw new AuthenticationException("Expected PAIR_REQUEST.");
            PairRequestPayload req = WirePayloadCodec.DecodePairRequest(pp);
            bool ok = false;
            string via = "sas";
            if (req.Action == PairingAction.Confirm)
            {
                if (req.Method == PairingMethod.QrOob)
                {
                    ok = opts.ValidateQrToken is not null && opts.ValidateQrToken(req.Token);
                    via = "qr";
                }
                else
                {
                    string sas = SasCalculator.Derive6DigitCode(peerFp, _identity.SpkiSha256, hello.ClientNonce, serverNonce);
                    ok = opts.ConfirmSasAsync is not null && await opts.ConfirmSasAsync(hello.DisplayName, sas).ConfigureAwait(false);
                }
            }
            if (!ok)
            {
                await WriteFrameAsync(ssl, FrameType.PairResponse, WirePayloadCodec.EncodePairResponse(new PairResponsePayload(PairingResponseStatus.Rejected, (ushort)ProtocolErrorCode.PairingFailed)), ct: ct).ConfigureAwait(false);
                throw new AuthenticationException("Pairing rejected.");
            }
            _trustStore.PinPeer(peerId, hello.DisplayName, peerFpHex, via, opts.DefaultPolicyForUntrusted);
            await WriteFrameAsync(ssl, FrameType.PairResponse, WirePayloadCodec.EncodePairResponse(new PairResponsePayload(PairingResponseStatus.Accepted, 0)), ct: ct).ConfigureAwait(false);
        }

        (FrameHeader ho, byte[] po) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, ct).ConfigureAwait(false);
        if (ho.Type != FrameType.Offer) throw new InvalidOperationException("Expected OFFER.");
        OfferPayload offer = WirePayloadCodec.DecodeOffer(po);

        bool approved = _trustStore.ShouldAutoAccept(peerId, peerFpHex) || (opts.ConfirmOfferAsync is not null && await opts.ConfirmOfferAsync(peerId, hello.DisplayName, offer).ConfigureAwait(false));
        if (!approved)
        {
            await WriteFrameAsync(ssl, FrameType.Decline, WirePayloadCodec.EncodeDecline(new DeclinePayload(offer.TransferId, (ushort)ProtocolErrorCode.UserDeclined)), ct: ct).ConfigureAwait(false);
            throw new OperationCanceledException("Offer declined.");
        }

        var staging = new Dictionary<uint, (OfferFileEntry Offer, PartFileManager Mgr)>();
        var acceptEntries = new List<AcceptFileEntry>(offer.Files.Count);
        ulong initialBytes = 0;

        try
        {
            ulong estimatedStagedBytes = 0;
            foreach (OfferFileEntry f in offer.Files)
            {
                var mgr = new PartFileManager(opts.ReceiveDirectory, f.RelativePath, offer.TransferId, f.SizeBytes, f.FileSha256);
                staging[f.FileId] = (f, mgr);
                estimatedStagedBytes += mgr.InspectResumableBytes();
            }

            try
            {
                DiskSpaceGuard.EnsureSufficientSpace(
                    opts.ReceiveDirectory,
                    offer.TotalBytes,
                    estimatedStagedBytes,
                    availableBytesProvider: opts.AvailableDiskBytesProvider);
            }
            catch (IOException)
            {
                await WriteFrameAsync(ssl, FrameType.Decline, WirePayloadCodec.EncodeDecline(new DeclinePayload(offer.TransferId, (ushort)ProtocolErrorCode.InsufficientSpace)), ct: ct).ConfigureAwait(false);
                throw;
            }

            foreach (OfferFileEntry f in offer.Files)
            {
                PartResumePlan plan = staging[f.FileId].Mgr.PrepareStaging();
                acceptEntries.Add(new AcceptFileEntry(f.FileId, plan.ResumeOffset, plan.PrefixSha256));
                initialBytes += plan.ResumeOffset;
            }

            await WriteFrameAsync(ssl, FrameType.Accept, WirePayloadCodec.EncodeAccept(new AcceptPayload(offer.TransferId, acceptEntries)), ct: ct).ConfigureAwait(false);
            var meter = new ThroughputMeter((long)offer.TotalBytes, (long)initialBytes, timeProvider: _tp);
            string txHex = Convert.ToHexString(offer.TransferId).ToLowerInvariant();
            var outPaths = new List<string>(offer.Files.Count);
            uint verified = 0;

            while (verified < offer.Files.Count)
            {
                (FrameHeader fh, byte[] fp) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, ct).ConfigureAwait(false);
                if (fh.Type == FrameType.ChunkData)
                {
                    ChunkDataPayload c = WirePayloadCodec.DecodeChunkData(fp);
                    (OfferFileEntry fo, PartFileManager mgr) = staging[c.FileId];
                    if ((fh.Flags & FrameFlags.TruncatePart) != 0 && c.Offset == 0) mgr.TruncateToZero();

                    bool ok;
                    try
                    {
                        ok = mgr.VerifyAndWriteChunk(c.Offset, c.Data, c.ChunkSha256);
                    }
                    catch (IOException ioEx) when (DiskSpaceGuard.IsDiskFullException(ioEx))
                    {
                        await WriteFrameAsync(ssl, FrameType.ChunkAck, WirePayloadCodec.EncodeChunkAck(new ChunkAckPayload(offer.TransferId, c.FileId, mgr.ExpectedOffset, ChunkAckStatus.IoError)), ct: ct).ConfigureAwait(false);
                        await WriteFrameAsync(ssl, FrameType.Error, WirePayloadCodec.EncodeError(new ErrorPayload(ProtocolErrorCode.InsufficientSpace, "Receiver disk full.")), ct: ct).ConfigureAwait(false);
                        throw;
                    }

                    await WriteFrameAsync(ssl, FrameType.ChunkAck, WirePayloadCodec.EncodeChunkAck(new ChunkAckPayload(offer.TransferId, c.FileId, mgr.ExpectedOffset, ok ? ChunkAckStatus.Ok : ChunkAckStatus.ChunkHashMismatch)), ct: ct).ConfigureAwait(false);
                    if (!ok) { mgr.PurgeCorruptedStaging(); throw new InvalidDataException($"Chunk SHA-256 mismatch for {fo.RelativePath}."); }
                    meter.RecordBytes(c.Data.Length);
                    opts.OnProgress?.Invoke(meter.CreateSnapshot(txHex, fo.RelativePath));
                }
                else if (fh.Type == FrameType.FileComplete)
                {
                    FileCompletePayload fc = WirePayloadCodec.DecodeFileComplete(fp);
                    (OfferFileEntry fo, PartFileManager mgr) = staging[fc.FileId];
                    (bool ok, string? finalPath) = mgr.VerifyFullFileAndPromote(fc.TotalBytes, fc.FileSha256);
                    await WriteFrameAsync(ssl, FrameType.FileVerified, WirePayloadCodec.EncodeFileVerified(new FileVerifiedPayload(offer.TransferId, fc.FileId, ok ? FileVerifyStatus.VerifiedOk : FileVerifyStatus.Sha256Mismatch)), ct: ct).ConfigureAwait(false);
                    if (!ok || finalPath is null) throw new InvalidDataException($"File SHA-256 mismatch for {fo.RelativePath}.");
                    verified++;
                    outPaths.Add(finalPath);
                    opts.OnProgress?.Invoke(meter.CreateSnapshot(txHex, fo.RelativePath));
                }
                else if (fh.Type == FrameType.Ping)
                {
                    await WriteFrameAsync(ssl, FrameType.Pong, fp, ct: ct).ConfigureAwait(false);
                }
                else
                {
                    throw new InvalidOperationException($"Unexpected frame {fh.Type}.");
                }
            }

            await WriteFrameAsync(ssl, FrameType.TransferComplete, WirePayloadCodec.EncodeTransferComplete(new TransferCompletePayload(offer.TransferId, verified, 0)), ct: ct).ConfigureAwait(false);
            return new TransferSummary(new Guid(offer.TransferId), hello.DisplayName, peerId, peerFpHex, (int)verified, (long)offer.TotalBytes, meter.GetBytesPerSecond(), outPaths);
        }
        finally
        {
            foreach ((_, PartFileManager m) in staging.Values) m.Dispose();
        }
    }

    public async Task<TransferSummary> SendFilesAsync(string host, ushort port, IReadOnlyList<TransferFileInput> inputs, TransferClientOptions opts, CancellationToken ct = default)
    {
        using var tcp = new TcpClient { NoDelay = true };
        await tcp.ConnectAsync(host, port, ct).ConfigureAwait(false);

        byte[]? serverFp = null;
        using var ssl = new SslStream(tcp.GetStream(), false, (_, cert, _, _) =>
        {
            if (cert is null) return false;
            var x = cert as X509Certificate2 ?? new X509Certificate2(cert);
            if (!DeviceIdentity.VerifySelfSignedCertificate(x, DeviceIdentity.DefaultClockSkewTolerance, _tp)) return false;
            serverFp = DeviceIdentity.ComputeSpkiSha256(x);
            return true;
        });

        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "kitdrop.local",
            EnabledSslProtocols = SslProtocols.Tls13,
            EncryptionPolicy = EncryptionPolicy.RequireEncryption,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            ClientCertificates = new X509Certificate2Collection(_identity.Certificate),
            LocalCertificateSelectionCallback = (_, _, _, _, _) => _identity.Certificate,
            ApplicationProtocols = new List<SslApplicationProtocol> { new(ProtocolConstants.TlsAlpn) },
        }, ct).ConfigureAwait(false);

        if (ssl.SslProtocol != SslProtocols.Tls13 || serverFp is null) throw new AuthenticationException("Mutual TLS 1.3 failed.");
        string serverFpHex = Convert.ToHexString(serverFp).ToLowerInvariant();
        if (!string.IsNullOrWhiteSpace(opts.ExpectedFingerprintHex) && !serverFpHex.Equals(opts.ExpectedFingerprintHex, StringComparison.OrdinalIgnoreCase))
        {
            throw new AuthenticationException("Server fingerprint mismatch.");
        }

        byte[] clientNonce = RandomNumberGenerator.GetBytes(32);
        await WriteFrameAsync(ssl, FrameType.Hello, WirePayloadCodec.EncodeHello(new HelloPayload(1, PeerPlatform.Windows, 1, _identity.DeviceId.ToByteArray(), clientNonce, _identity.DisplayName)), ct: ct).ConfigureAwait(false);

        (FrameHeader ha, byte[] pa) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, ct).ConfigureAwait(false);
        if (ha.Type != FrameType.HelloAck) throw new InvalidOperationException("Expected HELLO_ACK.");
        HelloAckPayload ack = WirePayloadCodec.DecodeHelloAck(pa);
        var serverId = new Guid(ack.DeviceId);
        if (ack.TrustStatus == TrustStatusCode.FingerprintMismatch || _trustStore.EvaluatePeer(serverId, serverFpHex) == TrustEvaluation.FingerprintMismatch)
        {
            throw new AuthenticationException("Pinned fingerprint mismatch.");
        }

        if (ack.TrustStatus == TrustStatusCode.Untrusted || _trustStore.EvaluatePeer(serverId, serverFpHex) == TrustEvaluation.Untrusted)
        {
            PairingMethod method = opts.QrPairToken is { Length: > 0 } ? PairingMethod.QrOob : PairingMethod.Sas6Digit;
            bool confirm = true;
            if (method == PairingMethod.Sas6Digit)
            {
                string sas = SasCalculator.Derive6DigitCode(_identity.SpkiSha256, serverFp, clientNonce, ack.ServerNonce);
                confirm = opts.ConfirmSasAsync is not null && await opts.ConfirmSasAsync(ack.DisplayName, sas).ConfigureAwait(false);
            }
            await WriteFrameAsync(ssl, FrameType.PairRequest, WirePayloadCodec.EncodePairRequest(new PairRequestPayload(method, confirm ? PairingAction.Confirm : PairingAction.Reject, method == PairingMethod.QrOob ? opts.QrPairToken! : Array.Empty<byte>())), ct: ct).ConfigureAwait(false);
            if (!confirm) throw new AuthenticationException("SAS rejected.");
            (FrameHeader hpr, byte[] ppr) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, ct).ConfigureAwait(false);
            if (hpr.Type != FrameType.PairResponse || WirePayloadCodec.DecodePairResponse(ppr).Status != PairingResponseStatus.Accepted)
            {
                throw new AuthenticationException("Pairing failed.");
            }
            _trustStore.PinPeer(serverId, ack.DisplayName, serverFpHex, method == PairingMethod.QrOob ? "qr" : "sas");
        }

        byte[] transferId = RandomNumberGenerator.GetBytes(16);
        var offers = new List<OfferFileEntry>(inputs.Count);
        var sources = new Dictionary<uint, (string Path, OfferFileEntry Offer)>();
        ulong totalBytes = 0;

        for (int i = 0; i < inputs.Count; i++)
        {
            var fi = new FileInfo(inputs[i].SourcePath);
            string rel = PathSanitizer.ValidateRelativePath(inputs[i].RelativePath);
            byte[] sha = HashFilePrefix(fi.FullName, (ulong)fi.Length);
            uint fid = (uint)(i + 1);
            var entry = new OfferFileEntry(fid, (ulong)fi.Length, new DateTimeOffset(fi.LastWriteTimeUtc).ToUnixTimeMilliseconds(), sha, rel);
            offers.Add(entry);
            sources[fid] = (fi.FullName, entry);
            totalBytes += (ulong)fi.Length;
        }

        await WriteFrameAsync(ssl, FrameType.Offer, WirePayloadCodec.EncodeOffer(new OfferPayload(transferId, totalBytes, offers)), ct: ct).ConfigureAwait(false);
        (FrameHeader hd, byte[] pd) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, ct).ConfigureAwait(false);
        if (hd.Type == FrameType.Decline)
        {
            ushort reason = pd.Length >= 18 ? (ushort)((pd[16] << 8) | pd[17]) : (ushort)0;
            throw new OperationCanceledException($"Offer declined (reason 0x{reason:X4}).");
        }
        if (hd.Type != FrameType.Accept) throw new InvalidOperationException("Expected ACCEPT.");
        AcceptPayload accept = WirePayloadCodec.DecodeAccept(pd);

        long skipped = 0;
        var plan = new Dictionary<uint, (ulong Offset, bool Truncate)>();
        foreach (AcceptFileEntry a in accept.Files)
        {
            (string path, OfferFileEntry oe) = sources[a.FileId];
            ulong off = 0;
            bool trunc = false;
            if (a.ResumeOffset > 0 && a.ResumeOffset <= oe.SizeBytes)
            {
                if (HashFilePrefix(path, a.ResumeOffset).AsSpan().SequenceEqual(a.PrefixSha256)) { off = a.ResumeOffset; skipped += (long)off; }
                else trunc = true;
            }
            plan[a.FileId] = (off, trunc);
        }

        var meter = new ThroughputMeter((long)totalBytes, skipped, timeProvider: _tp);
        string txHex = Convert.ToHexString(transferId).ToLowerInvariant();
        byte[] chunkBuf = new byte[ProtocolConstants.MaxChunkSize];

        foreach (AcceptFileEntry a in accept.Files)
        {
            (string path, OfferFileEntry oe) = sources[a.FileId];
            (ulong off, bool truncFirst) = plan[a.FileId];

            if (oe.SizeBytes > off)
            {
                ulong remainingBytes = oe.SizeBytes - off;
                long expectedChunks = (long)((remainingBytes + (ulong)ProtocolConstants.MaxChunkSize - 1) / (ulong)ProtocolConstants.MaxChunkSize);

                using var window = new SemaphoreSlim(ProtocolConstants.InFlightChunkWindow, ProtocolConstants.InFlightChunkWindow);
                using var fileCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                var chunkSizes = new System.Collections.Concurrent.ConcurrentQueue<int>();

                Task ackTask = Task.Run(async () =>
                {
                    try
                    {
                        for (long acked = 0; acked < expectedChunks; acked++)
                        {
                            (FrameHeader hAck, byte[] pAck) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, fileCts.Token).ConfigureAwait(false);
                            if (hAck.Type == FrameType.Ping)
                            {
                                acked--;
                                continue;
                            }
                            if (hAck.Type == FrameType.Error)
                            {
                                throw new InvalidDataException("Receiver reported transfer error.");
                            }
                            if (hAck.Type != FrameType.ChunkAck || WirePayloadCodec.DecodeChunkAck(pAck).Status != ChunkAckStatus.Ok)
                            {
                                throw new InvalidDataException("Chunk rejected by receiver.");
                            }
                            if (chunkSizes.TryDequeue(out int chunkLen))
                            {
                                meter.RecordBytes(chunkLen);
                                opts.OnProgress?.Invoke(meter.CreateSnapshot(txHex, oe.RelativePath));
                            }
                            window.Release();
                        }
                    }
                    catch
                    {
                        fileCts.Cancel();
                        throw;
                    }
                }, CancellationToken.None);

                try
                {
                    await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                    fs.Position = (long)off;
                    while (off < oe.SizeBytes)
                    {
                        int r = await ReadFullOrEofAsync(fs, chunkBuf.AsMemory(0, (int)Math.Min((ulong)chunkBuf.Length, oe.SizeBytes - off)), fileCts.Token).ConfigureAwait(false);
                        if (r == 0) break;
                        await window.WaitAsync(fileCts.Token).ConfigureAwait(false);
                        byte[] data = chunkBuf.AsSpan(0, r).ToArray();
                        byte flags = truncFirst && off == 0 ? FrameFlags.TruncatePart : FrameFlags.None;
                        chunkSizes.Enqueue(r);
                        await WriteFrameAsync(ssl, FrameType.ChunkData, WirePayloadCodec.EncodeChunkData(new ChunkDataPayload(transferId, a.FileId, off, SHA256.HashData(data), data)), flags, fileCts.Token).ConfigureAwait(false);
                        off += (ulong)r;
                        truncFirst = false;
                    }
                }
                catch
                {
                    fileCts.Cancel();
                    try { await ackTask.ConfigureAwait(false); } catch { }
                    throw;
                }

                await ackTask.ConfigureAwait(false);
            }

            await WriteFrameAsync(ssl, FrameType.FileComplete, WirePayloadCodec.EncodeFileComplete(new FileCompletePayload(transferId, a.FileId, oe.SizeBytes, oe.FileSha256)), ct: ct).ConfigureAwait(false);
            (FrameHeader hv, byte[] pv) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, ct).ConfigureAwait(false);
            if (hv.Type != FrameType.FileVerified || WirePayloadCodec.DecodeFileVerified(pv).Status != FileVerifyStatus.VerifiedOk)
            {
                throw new InvalidDataException($"Receiver verification failed for {oe.RelativePath}.");
            }
        }

        (FrameHeader hDone, byte[] pDone) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, ct).ConfigureAwait(false);
        if (hDone.Type != FrameType.TransferComplete) throw new InvalidOperationException("Expected TRANSFER_COMPLETE.");
        TransferCompletePayload done = WirePayloadCodec.DecodeTransferComplete(pDone);
        return new TransferSummary(new Guid(transferId), ack.DisplayName, serverId, serverFpHex, (int)done.VerifiedFiles, (long)totalBytes, meter.GetBytesPerSecond(), Array.Empty<string>());
    }

    private static async Task WriteFrameAsync(Stream s, FrameType type, ReadOnlyMemory<byte> payload, byte flags = FrameFlags.None, CancellationToken ct = default)
    {
        await s.WriteAsync(FrameCodec.EncodeHeader(new FrameHeader(type, flags, (uint)payload.Length)), ct).ConfigureAwait(false);
        if (!payload.IsEmpty) await s.WriteAsync(payload, ct).ConfigureAwait(false);
        await s.FlushAsync(ct).ConfigureAwait(false);
    }

    private static async Task<(FrameHeader Header, byte[] Payload)> ReadFrameWithTimeoutAsync(Stream s, TimeSpan timeout, CancellationToken ct)
    {
        using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        readCts.CancelAfter(timeout);
        byte[] hdr = new byte[ProtocolConstants.FrameHeaderSize];
        await s.ReadExactlyAsync(hdr, readCts.Token).ConfigureAwait(false);
        FrameHeader h = FrameCodec.DecodeHeader(hdr);
        byte[] body = h.PayloadLength == 0 ? Array.Empty<byte>() : new byte[h.PayloadLength];
        if (body.Length > 0) await s.ReadExactlyAsync(body, readCts.Token).ConfigureAwait(false);
        return (h, body);
    }

    private static byte[] HashFilePrefix(string path, ulong len)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buf = new byte[64 * 1024];
        ulong rem = len;
        while (rem > 0)
        {
            int r = fs.Read(buf, 0, (int)Math.Min((ulong)buf.Length, rem));
            if (r <= 0) throw new EndOfStreamException();
            sha.AppendData(buf, 0, r);
            rem -= (ulong)r;
        }
        return sha.GetHashAndReset();
    }

    private static async Task<int> ReadFullOrEofAsync(Stream s, Memory<byte> dst, CancellationToken ct)
    {
        int total = 0;
        while (total < dst.Length)
        {
            int n = await s.ReadAsync(dst[total..], ct).ConfigureAwait(false);
            if (n == 0) break;
            total += n;
        }
        return total;
    }
}
