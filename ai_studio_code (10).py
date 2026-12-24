#!/usr/bin/env python3
"""Fix sliding-window start tracking in ThroughputMeter (C# and Kotlin)
so rate and ETA accurately span from the active window start, then push to origin main.

Usage:
    python fix_throughput_meter.py
    python fix_throughput_meter.py --dir <path-to-repo> --remote <git-remote-url>
"""

from __future__ import annotations

import argparse
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
from urllib.parse import urlsplit

DEFAULT_DIR = r"C:\Users\giuse\Desktop\KitDrop"
DEFAULT_REMOTE = "https://github.com/k7sn/KitDrop"

CS_TRANSFER_ENGINE = r"""using System.Net;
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
    private long _windowStartTicks;
    private long _windowBytes;

    public long TotalBytes { get; }
    public long CompletedBytes { get; private set; }

    public ThroughputMeter(long totalBytes, long initialCompleted = 0, TimeSpan? window = null, TimeProvider? timeProvider = null)
    {
        TotalBytes = totalBytes;
        CompletedBytes = initialCompleted;
        _tp = timeProvider ?? TimeProvider.System;
        _window = window ?? TimeSpan.FromSeconds(3);
        _windowStartTicks = _tp.GetTimestamp();
    }

    public void RecordBytes(long delta)
    {
        if (delta <= 0) return;
        long now = _tp.GetTimestamp();
        CompletedBytes = Math.Min(TotalBytes, CompletedBytes + delta);
        _samples.Enqueue((now, delta));
        _windowBytes += delta;
        Prune(now);
    }

    public double GetBytesPerSecond()
    {
        long now = _tp.GetTimestamp();
        Prune(now);
        if (_windowBytes <= 0) return 0.0;
        double elapsedSec = _tp.GetElapsedTime(_windowStartTicks, now).TotalSeconds;
        return elapsedSec >= 0.001 ? _windowBytes / elapsedSec : 0.0;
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
            (long oldTicks, long oldDelta) = _samples.Dequeue();
            _windowBytes -= oldDelta;
            _windowStartTicks = oldTicks;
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
"""

KOTLIN_TRANSFER_ENGINE = r"""package dev.kitdrop.protocol

import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.io.InputStream
import java.io.RandomAccessFile
import java.net.ServerSocket
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Properties
import java.util.UUID
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLSocket

interface PayloadSource {
    val relativePath: String
    val sizeBytes: Long
    val mtimeUnixMs: Long
    fun openStream(): InputStream
    fun computeSha256(maxBytes: Long = sizeBytes): ByteArray
}

class FilePayloadSource(
    private val file: File,
    rawRelativePath: String = file.name,
) : PayloadSource {
    override val relativePath: String = PathSanitizer.validateRelativePath(rawRelativePath)
    override val sizeBytes: Long = file.length()
    override val mtimeUnixMs: Long = file.lastModified()

    override fun openStream(): InputStream = FileInputStream(file)

    override fun computeSha256(maxBytes: Long): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(64 * 1024)
        var rem = maxBytes
        openStream().use { input ->
            while (rem > 0) {
                val r = input.read(buf, 0, minOf(buf.size.toLong(), rem).toInt())
                if (r <= 0) error("Unexpected EOF hashing $relativePath")
                md.update(buf, 0, r)
                rem -= r
            }
        }
        return md.digest()
    }
}

data class TransferProgressSnapshot(
    val transferId: String,
    val currentFile: String,
    val bytesCompleted: Long,
    val totalBytes: Long,
    val fraction: Double,
    val bytesPerSecond: Double,
    val estimatedRemainingSeconds: Long?,
)

class ThroughputMeter(
    val totalBytes: Long,
    initialCompleted: Long = 0L,
    private val windowNs: Long = 3_000_000_000L,
    private val nanoClock: () -> Long = { System.nanoTime() },
) {
    private val samples = ArrayDeque<Pair<Long, Long>>()
    private var windowStartNs = nanoClock()
    private var windowBytes = 0L
    var completedBytes: Long = initialCompleted
        private set

    fun recordBytes(delta: Long) {
        if (delta <= 0L) return
        val now = nanoClock()
        completedBytes = minOf(totalBytes, completedBytes + delta)
        samples.addLast(now to delta)
        windowBytes += delta
        prune(now)
    }

    fun bytesPerSecond(): Double {
        val now = nanoClock()
        prune(now)
        if (windowBytes <= 0L) return 0.0
        val elapsedSec = (now - windowStartNs) / 1_000_000_000.0
        return if (elapsedSec >= 0.001) windowBytes / elapsedSec else 0.0
    }

    fun estimatedRemainingSeconds(): Long? {
        val rem = totalBytes - completedBytes
        if (rem <= 0L) return 0L
        val rate = bytesPerSecond()
        return if (rate > 1.0) (rem / rate).toLong() else null
    }

    fun snapshot(transferId: String, currentFile: String): TransferProgressSnapshot {
        val frac = if (totalBytes == 0L) 1.0 else (completedBytes.toDouble() / totalBytes).coerceIn(0.0, 1.0)
        return TransferProgressSnapshot(transferId, currentFile, completedBytes, totalBytes, frac, bytesPerSecond(), estimatedRemainingSeconds())
    }

    private fun prune(now: Long) {
        while (samples.isNotEmpty() && (now - samples.first().first) > windowNs) {
            val (oldTicks, oldDelta) = samples.removeFirst()
            windowBytes -= oldDelta
            windowStartNs = oldTicks
        }
    }
}

class PartStagingManager(
    receiveRoot: File,
    relativePath: String,
    private val expectedSize: Long,
    private val expectedSha256: ByteArray,
) : AutoCloseable {
    private val finalTarget: File
    val partFile: File
    private val metaFile: File
    private var raf: RandomAccessFile? = null
    var expectedOffset: Long = 0L
        private set

    init {
        receiveRoot.mkdirs()
        val rootPath = receiveRoot.toPath().toRealPath()
        val sanitized = PathSanitizer.validateRelativePath(relativePath)
        val targetPath = rootPath.resolve(sanitized).normalize()
        require(targetPath.startsWith(rootPath)) { "Destination escapes receive root: $relativePath" }
        var cur = rootPath
        for (seg in sanitized.split('/')) {
            cur = cur.resolve(seg)
            require(!Files.isSymbolicLink(cur)) { "Refusing symlink inside receive root: $cur" }
        }
        finalTarget = targetPath.toFile()
        partFile = File(finalTarget.parentFile, finalTarget.name + ProtocolConstants.PART_SUFFIX)
        metaFile = File(finalTarget.parentFile, finalTarget.name + ProtocolConstants.META_SUFFIX)
    }

    fun prepareStaging(): Pair<Long, ByteArray> {
        partFile.parentFile?.mkdirs()
        val expectedHex = expectedSha256.toHexLower()
        if (partFile.exists() && metaFile.exists()) {
            val props = Properties().apply { metaFile.inputStream().use { load(it) } }
            val metaSize = props.getProperty("total_size")?.toLongOrNull() ?: -1L
            val metaOffset = props.getProperty("verified_offset")?.toLongOrNull() ?: 0L
            val metaSha = props.getProperty("file_sha256") ?: ""
            val metaPrefix = props.getProperty("prefix_sha256") ?: ""
            if (metaSha.equals(expectedHex, true) &&
                metaSize == expectedSize &&
                metaOffset > 0L &&
                metaOffset <= partFile.length() &&
                metaOffset <= expectedSize &&
                metaOffset % ProtocolConstants.MAX_CHUNK_SIZE == 0L
            ) {
                val r = RandomAccessFile(partFile, "rw")
                r.setLength(metaOffset)
                val prefixHash = hashPrefix(r, metaOffset)
                if (prefixHash.toHexLower().equals(metaPrefix, true)) {
                    raf = r
                    expectedOffset = metaOffset
                    return metaOffset to prefixHash
                }
                r.close()
            }
        }
        raf = RandomAccessFile(partFile, "rw").apply { setLength(0L) }
        expectedOffset = 0L
        writeMeta(0L, ByteArray(32))
        return 0L to ByteArray(32)
    }

    fun truncateToZero() {
        val r = checkNotNull(raf)
        r.setLength(0L)
        r.seek(0L)
        expectedOffset = 0L
        writeMeta(0L, ByteArray(32))
    }

    fun verifyAndWriteChunk(offset: Long, data: ByteArray, expectedChunkSha: ByteArray): Boolean {
        val r = checkNotNull(raf)
        if (offset != expectedOffset || offset + data.size > expectedSize) return false
        val actual = MessageDigest.getInstance("SHA-256").digest(data)
        if (!actual.contentEquals(expectedChunkSha)) return false
        r.seek(offset)
        r.write(data)
        expectedOffset = offset + data.size
        if (expectedOffset % ProtocolConstants.MAX_CHUNK_SIZE == 0L || expectedOffset == expectedSize) {
            writeMeta(expectedOffset, hashPrefix(r, expectedOffset))
        }
        return true
    }

    fun verifyFullFileAndPromote(reportedSize: Long, reportedSha: ByteArray): File? {
        val r = checkNotNull(raf)
        if (reportedSize != expectedSize || expectedOffset != expectedSize || !reportedSha.contentEquals(expectedSha256)) {
            purge()
            return null
        }
        r.fd.sync()
        val actual = hashPrefix(r, expectedSize)
        if (!actual.contentEquals(expectedSha256)) {
            purge()
            return null
        }
        r.close()
        raf = null
        val dest = resolveNonColliding(finalTarget)
        Files.move(partFile.toPath(), dest.toPath(), StandardCopyOption.REPLACE_EXISTING)
        metaFile.delete()
        return dest
    }

    fun purge() {
        raf?.close()
        raf = null
        partFile.delete()
        metaFile.delete()
    }

    override fun close() {
        raf?.close()
        raf = null
    }

    private fun writeMeta(offset: Long, prefixHash: ByteArray) {
        val props = Properties().apply {
            setProperty("file_sha256", expectedSha256.toHexLower())
            setProperty("total_size", expectedSize.toString())
            setProperty("verified_offset", offset.toString())
            setProperty("prefix_sha256", prefixHash.toHexLower())
        }
        val tmp = File(metaFile.parentFile, "${metaFile.name}.${UUID.randomUUID()}.tmp")
        tmp.outputStream().use { props.store(it, "KitDrop") }
        Files.move(tmp.toPath(), metaFile.toPath(), StandardCopyOption.REPLACE_EXISTING)
    }

    private fun hashPrefix(r: RandomAccessFile, len: Long): ByteArray {
        r.seek(0L)
        val md = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(64 * 1024)
        var rem = len
        while (rem > 0L) {
            val n = r.read(buf, 0, minOf(buf.size.toLong(), rem).toInt())
            if (n <= 0) error("Unexpected EOF hashing .part")
            md.update(buf, 0, n)
            rem -= n
        }
        return md.digest()
    }

    private fun resolveNonColliding(desired: File): File {
        if (!desired.exists()) return desired
        val name = desired.name
        val dot = name.lastIndexOf('.')
        val stem = if (dot > 0) name.substring(0, dot) else name
        val ext = if (dot > 0) name.substring(dot) else ""
        var n = 1
        while (true) {
            val cand = File(desired.parentFile, "$stem ($n)$ext")
            if (!cand.exists()) return cand
            n++
        }
    }
}

data class TransferSummary(
    val transferId: UUID,
    val peerDisplayName: String,
    val filesCompleted: Int,
    val totalBytes: Long,
    val averageBytesPerSecond: Double,
    val outputFiles: List<File>,
)

class TransferEngine(
    private val identity: DeviceIdentity,
    private val trustStore: TrustStore,
    private val socketTimeoutMs: Int = 30_000,
    private val availableBytesProvider: (File) -> Long = { dir -> dir.usableSpace },
) {
    fun acceptSingleSession(
        receiveDir: File,
        serverSocket: ServerSocket,
        defaultPolicy: AutoAcceptPolicy = AutoAcceptPolicy.ALWAYS_ASK,
        confirmSas: (String, String) -> Boolean = { _, _ -> false },
        confirmOffer: (UUID, String, OfferPayload) -> Boolean = { _, _, _ -> false },
        onProgress: (TransferProgressSnapshot) -> Unit = {},
    ): TransferSummary {
        var observedFp: ByteArray? = null
        val ctx = identity.createMutualTls13Context { _, fp -> observedFp = fp }
        val rawClient = serverSocket.accept()
        rawClient.tcpNoDelay = true
        rawClient.soTimeout = socketTimeoutMs
        val ssl = (ctx.socketFactory.createSocket(rawClient, rawClient.inetAddress.hostAddress, rawClient.port, true) as SSLSocket).apply {
            useClientMode = false
            needClientAuth = true
            enabledProtocols = arrayOf("TLSv1.3")
            soTimeout = socketTimeoutMs
            startHandshake()
        }
        ssl.use { sock ->
            val peerFp = requireNotNull(observedFp) { "Missing client certificate." }
            val peerFpHex = peerFp.toHexLower()
            val input = sock.inputStream
            val output = sock.outputStream

            val helloFrame = FrameStreamIo.readFrame(input)
            require(helloFrame.header.frameType == FrameType.HELLO)
            val hello = WirePayloadCodec.decodeHello(helloFrame.payload)
            val peerId = bytesToUuid(hello.deviceId)
            val serverNonce = ByteArray(32).also { SecureRandom().nextBytes(it) }

            val eval = trustStore.evaluatePeer(peerId, peerFpHex)
            if (eval == TrustEvaluation.FINGERPRINT_MISMATCH) {
                FrameStreamIo.writeFrame(output, FrameType.HELLO_ACK, WirePayloadCodec.encodeHelloAck(
                    HelloAckPayload(1, PeerPlatform.ANDROID, 1, identity.deviceIdBytes(), serverNonce, TrustStatusCode.FINGERPRINT_MISMATCH, identity.displayName)))
                throw SecurityException("Pinned fingerprint mismatch for $peerId")
            }

            val status = if (eval == TrustEvaluation.TRUSTED) TrustStatusCode.TRUSTED_VERIFIED else TrustStatusCode.UNTRUSTED
            FrameStreamIo.writeFrame(output, FrameType.HELLO_ACK, WirePayloadCodec.encodeHelloAck(
                HelloAckPayload(1, PeerPlatform.ANDROID, 1, identity.deviceIdBytes(), serverNonce, status, identity.displayName)))

            if (eval == TrustEvaluation.UNTRUSTED) {
                val pf = FrameStreamIo.readFrame(input)
                require(pf.header.frameType == FrameType.PAIR_REQUEST)
                val pr = WirePayloadCodec.decodePairRequest(pf.payload)
                val sas = SasCalculator.derive6DigitCode(peerFp, identity.spkiSha256, hello.clientNonce, serverNonce)
                val ok = pr.action == PairingAction.CONFIRM && confirmSas(hello.displayName, sas)
                if (!ok) {
                    FrameStreamIo.writeFrame(output, FrameType.PAIR_RESPONSE, WirePayloadCodec.encodePairResponse(PairResponsePayload(PairingResponseStatus.REJECTED, 0x0012)))
                    throw SecurityException("Pairing rejected.")
                }
                trustStore.pinPeer(peerId, hello.displayName, peerFpHex, "sas", defaultPolicy)
                FrameStreamIo.writeFrame(output, FrameType.PAIR_RESPONSE, WirePayloadCodec.encodePairResponse(PairResponsePayload(PairingResponseStatus.ACCEPTED, 0)))
            }

            val offerFrame = FrameStreamIo.readFrame(input)
            require(offerFrame.header.frameType == FrameType.OFFER)
            val offer = WirePayloadCodec.decodeOffer(offerFrame.payload)
            if (!trustStore.shouldAutoAccept(peerId, peerFpHex) && !confirmOffer(peerId, hello.displayName, offer)) {
                FrameStreamIo.writeFrame(output, FrameType.DECLINE, WirePayloadCodec.encodeDecline(DeclinePayload(offer.transferId, 0x0024)))
                error("Offer declined.")
            }

            val staging = LinkedHashMap<Int, Pair<OfferFileEntry, PartStagingManager>>()
            val accepts = ArrayList<AcceptFileEntry>(offer.files.size)
            var skipped = 0L
            try {
                for (f in offer.files) {
                    val mgr = PartStagingManager(receiveDir, f.relativePath, f.sizeBytes, f.fileSha256)
                    val (resumeOff, prefixSha) = mgr.prepareStaging()
                    staging[f.fileId] = f to mgr
                    accepts.add(AcceptFileEntry(f.fileId, resumeOff, prefixSha))
                    skipped += resumeOff
                }

                receiveDir.mkdirs()
                val netAdditional = maxOf(0L, offer.totalBytes - skipped)
                val freeBytes = availableBytesProvider(receiveDir)
                if (freeBytes < netAdditional + 64L * 1024L * 1024L) {
                    FrameStreamIo.writeFrame(output, FrameType.DECLINE, WirePayloadCodec.encodeDecline(DeclinePayload(offer.transferId, 0x0021)))
                    throw IOException("Insufficient disk space on receiver.")
                }

                FrameStreamIo.writeFrame(output, FrameType.ACCEPT, WirePayloadCodec.encodeAccept(AcceptPayload(offer.transferId, accepts)))
                val meter = ThroughputMeter(offer.totalBytes, skipped)
                val txHex = offer.transferId.toHexLower()
                val outputs = ArrayList<File>()
                var done = 0

                while (done < offer.files.size) {
                    val f = FrameStreamIo.readFrame(input)
                    when (f.header.frameType) {
                        FrameType.CHUNK_DATA -> {
                            val c = WirePayloadCodec.decodeChunkData(f.payload)
                            val (entry, mgr) = staging.getValue(c.fileId)
                            if ((f.header.flags.toInt() and ProtocolConstants.FLAG_TRUNCATE_PART.toInt()) != 0 && c.offset == 0L) {
                                mgr.truncateToZero()
                            }
                            val ok = try {
                                mgr.verifyAndWriteChunk(c.offset, c.data, c.chunkSha256)
                            } catch (ioEx: IOException) {
                                FrameStreamIo.writeFrame(output, FrameType.CHUNK_ACK, WirePayloadCodec.encodeChunkAck(
                                    ChunkAckPayload(offer.transferId, c.fileId, mgr.expectedOffset, ChunkAckStatus.IO_ERROR)))
                                throw ioEx
                            }
                            FrameStreamIo.writeFrame(output, FrameType.CHUNK_ACK, WirePayloadCodec.encodeChunkAck(
                                ChunkAckPayload(offer.transferId, c.fileId, mgr.expectedOffset, if (ok) ChunkAckStatus.OK else ChunkAckStatus.CHUNK_HASH_MISMATCH)))
                            if (!ok) {
                                mgr.purge()
                                error("Chunk digest mismatch for ${entry.relativePath}")
                            }
                            meter.recordBytes(c.data.size.toLong())
                            onProgress(meter.snapshot(txHex, entry.relativePath))
                        }
                        FrameType.FILE_COMPLETE -> {
                            val fc = WirePayloadCodec.decodeFileComplete(f.payload)
                            val (entry, mgr) = staging.getValue(fc.fileId)
                            val dest = mgr.verifyFullFileAndPromote(fc.totalBytes, fc.fileSha256)
                            FrameStreamIo.writeFrame(output, FrameType.FILE_VERIFIED, WirePayloadCodec.encodeFileVerified(
                                FileVerifiedPayload(offer.transferId, fc.fileId, if (dest != null) FileVerifyStatus.VERIFIED_OK else FileVerifyStatus.SHA256_MISMATCH)))
                            if (dest == null) error("Final SHA-256 verification failed for ${entry.relativePath}")
                            outputs.add(dest)
                            done++
                        }
                        FrameType.PING -> {
                            FrameStreamIo.writeFrame(output, FrameType.PONG, f.payload)
                        }
                        else -> error("Unexpected frame: ${f.header.frameType}")
                    }
                }
                FrameStreamIo.writeFrame(output, FrameType.TRANSFER_COMPLETE, WirePayloadCodec.encodeTransferComplete(TransferCompletePayload(offer.transferId, done, 0)))
                return TransferSummary(bytesToUuid(offer.transferId), hello.displayName, done, offer.totalBytes, meter.bytesPerSecond(), outputs)
            } finally {
                staging.values.forEach { it.second.close() }
            }
        }
    }

    fun sendFiles(
        host: String,
        port: Int,
        sources: List<PayloadSource>,
        expectedFingerprintHex: String? = null,
        confirmSas: (String, String) -> Boolean = { _, _ -> false },
        onProgress: (TransferProgressSnapshot) -> Unit = {},
    ): TransferSummary {
        var observedFp: ByteArray? = null
        val ctx = identity.createMutualTls13Context { _, fp -> observedFp = fp }
        val sock = (ctx.socketFactory.createSocket(host, port) as SSLSocket).apply {
            tcpNoDelay = true
            soTimeout = socketTimeoutMs
            enabledProtocols = arrayOf("TLSv1.3")
            startHandshake()
        }
        sock.use { s ->
            val serverFp = requireNotNull(observedFp)
            val serverFpHex = serverFp.toHexLower()
            if (expectedFingerprintHex != null && !serverFpHex.equals(expectedFingerprintHex, true)) {
                throw SecurityException("Server fingerprint mismatch.")
            }

            val input = s.inputStream
            val output = s.outputStream
            val clientNonce = ByteArray(32).also { SecureRandom().nextBytes(it) }
            FrameStreamIo.writeFrame(output, FrameType.HELLO, WirePayloadCodec.encodeHello(
                HelloPayload(1, PeerPlatform.ANDROID, 1, identity.deviceIdBytes(), clientNonce, identity.displayName)))

            val ackFrame = FrameStreamIo.readFrame(input)
            require(ackFrame.header.frameType == FrameType.HELLO_ACK)
            val ack = WirePayloadCodec.decodeHelloAck(ackFrame.payload)
            val serverId = bytesToUuid(ack.deviceId)
            if (ack.trustStatus == TrustStatusCode.FINGERPRINT_MISMATCH || trustStore.evaluatePeer(serverId, serverFpHex) == TrustEvaluation.FINGERPRINT_MISMATCH) {
                throw SecurityException("Pinned fingerprint mismatch.")
            }

            if (ack.trustStatus == TrustStatusCode.UNTRUSTED || trustStore.evaluatePeer(serverId, serverFpHex) == TrustEvaluation.UNTRUSTED) {
                val sas = SasCalculator.derive6DigitCode(identity.spkiSha256, serverFp, clientNonce, ack.serverNonce)
                val ok = confirmSas(ack.displayName, sas)
                FrameStreamIo.writeFrame(output, FrameType.PAIR_REQUEST, WirePayloadCodec.encodePairRequest(
                    PairRequestPayload(PairingMethod.SAS_6DIGIT, if (ok) PairingAction.CONFIRM else PairingAction.REJECT, ByteArray(0))))
                if (!ok) throw SecurityException("SAS rejected.")
                val pr = WirePayloadCodec.decodePairResponse(FrameStreamIo.readFrame(input).payload)
                if (pr.status != PairingResponseStatus.ACCEPTED) throw SecurityException("Pairing failed.")
                trustStore.pinPeer(serverId, ack.displayName, serverFpHex, "sas")
            }

            val tid = uuidToBytes(UUID.randomUUID())
            val offers = ArrayList<OfferFileEntry>(sources.size)
            val sourceMap = LinkedHashMap<Int, Pair<PayloadSource, OfferFileEntry>>()
            var totalBytes = 0L
            sources.forEachIndexed { idx, src ->
                val fid = idx + 1
                val entry = OfferFileEntry(fid, src.sizeBytes, src.mtimeUnixMs, src.computeSha256(), src.relativePath)
                offers.add(entry)
                sourceMap[fid] = src to entry
                totalBytes += src.sizeBytes
            }

            FrameStreamIo.writeFrame(output, FrameType.OFFER, WirePayloadCodec.encodeOffer(OfferPayload(tid, totalBytes, offers)))
            val dec = FrameStreamIo.readFrame(input)
            require(dec.header.frameType == FrameType.ACCEPT) { "Offer was not accepted: ${dec.header.frameType}" }
            val accept = WirePayloadCodec.decodeAccept(dec.payload)

            var skipped = 0L
            val plan = LinkedHashMap<Int, Pair<Long, Boolean>>()
            for (a in accept.files) {
                val (src, oe) = sourceMap.getValue(a.fileId)
                var off = 0L
                var trunc = false
                if (a.resumeOffset in 1..oe.sizeBytes) {
                    if (src.computeSha256(a.resumeOffset).contentEquals(a.prefixSha256)) {
                        off = a.resumeOffset
                        skipped += off
                    } else {
                        trunc = true
                    }
                }
                plan[a.fileId] = off to trunc
            }

            val meter = ThroughputMeter(totalBytes, skipped)
            val txHex = tid.toHexLower()
            val buf = ByteArray(ProtocolConstants.MAX_CHUNK_SIZE)
            val ackExecutor = Executors.newSingleThreadExecutor()

            try {
                for (a in accept.files) {
                    val (src, oe) = sourceMap.getValue(a.fileId)
                    var (off, truncFirst) = plan.getValue(a.fileId)
                    if (oe.sizeBytes > off) {
                        val remBytes = oe.sizeBytes - off
                        val expectedChunks = (remBytes + ProtocolConstants.MAX_CHUNK_SIZE - 1L) / ProtocolConstants.MAX_CHUNK_SIZE
                        val window = Semaphore(ProtocolConstants.IN_FLIGHT_CHUNK_WINDOW)
                        val chunkSizes = ConcurrentLinkedQueue<Int>()
                        val aborted = AtomicBoolean(false)
                        val ackError = AtomicReference<Throwable?>(null)

                        val ackFuture = ackExecutor.submit {
                            try {
                                var acked = 0L
                                while (acked < expectedChunks && !aborted.get()) {
                                    val frame = FrameStreamIo.readFrame(input)
                                    if (frame.header.frameType == FrameType.PING) continue
                                    if (frame.header.frameType != FrameType.CHUNK_ACK) {
                                        error("Expected CHUNK_ACK, got ${frame.header.frameType}")
                                    }
                                    val ackChunk = WirePayloadCodec.decodeChunkAck(frame.payload)
                                    if (ackChunk.status != ChunkAckStatus.OK) error("Receiver rejected chunk.")
                                    chunkSizes.poll()?.let { sz ->
                                        meter.recordBytes(sz.toLong())
                                        onProgress(meter.snapshot(txHex, oe.relativePath))
                                    }
                                    window.release()
                                    acked++
                                }
                            } catch (t: Throwable) {
                                ackError.compareAndSet(null, t)
                                aborted.set(true)
                                window.release(ProtocolConstants.IN_FLIGHT_CHUNK_WINDOW)
                            }
                        }

                        try {
                            src.openStream().use { stream ->
                                var remSkip = off
                                while (remSkip > 0L) {
                                    val sBytes = stream.skip(remSkip)
                                    if (sBytes <= 0L) {
                                        if (stream.read() < 0) error("Unexpected EOF skipping")
                                        remSkip--
                                    } else {
                                        remSkip -= sBytes
                                    }
                                }
                                while (off < oe.sizeBytes && !aborted.get()) {
                                    val maxRead = minOf(buf.size.toLong(), oe.sizeBytes - off).toInt()
                                    var read = 0
                                    while (read < maxRead) {
                                        val r = stream.read(buf, read, maxRead - read)
                                        if (r <= 0) break
                                        read += r
                                    }
                                    if (read == 0) break
                                    window.acquire()
                                    if (aborted.get()) break
                                    val chunk = buf.copyOf(read)
                                    val chunkSha = MessageDigest.getInstance("SHA-256").digest(chunk)
                                    val flags = if (truncFirst && off == 0L) ProtocolConstants.FLAG_TRUNCATE_PART else ProtocolConstants.FLAG_NONE
                                    chunkSizes.add(read)
                                    FrameStreamIo.writeFrame(output, FrameType.CHUNK_DATA, WirePayloadCodec.encodeChunkData(ChunkDataPayload(tid, a.fileId, off, chunkSha, chunk)), flags)
                                    off += read
                                    truncFirst = false
                                }
                            }
                        } catch (t: Throwable) {
                            aborted.set(true)
                            runCatching { s.close() }
                            ackFuture.get()
                            throw t
                        }

                        ackFuture.get()
                        ackError.get()?.let { throw it }
                    }
                    FrameStreamIo.writeFrame(output, FrameType.FILE_COMPLETE, WirePayloadCodec.encodeFileComplete(FileCompletePayload(tid, a.fileId, oe.sizeBytes, oe.fileSha256)))
                    val fv = WirePayloadCodec.decodeFileVerified(FrameStreamIo.readFrame(input).payload)
                    if (fv.status != FileVerifyStatus.VERIFIED_OK) error("Receiver verification failed for ${oe.relativePath}")
                }
            } finally {
                ackExecutor.shutdownNow()
            }

            val done = WirePayloadCodec.decodeTransferComplete(FrameStreamIo.readFrame(input).payload)
            return TransferSummary(bytesToUuid(tid), ack.displayName, done.verifiedFiles, totalBytes, meter.bytesPerSecond(), emptyList())
        }
    }
}
"""


def validate_base_dir(raw_dir: str) -> Path:
    if not raw_dir or not raw_dir.strip():
        raise ValueError("--dir must not be empty.")
    if "\x00" in raw_dir:
        raise ValueError("--dir must not contain NUL bytes.")

    resolved = Path(raw_dir).expanduser().resolve()
    if resolved == resolved.parent:
        raise ValueError(f"Refusing filesystem root as target directory: {resolved}")
    if resolved.exists() and not resolved.is_dir():
        raise ValueError(f"Target path exists and is not a directory: {resolved}")
    return resolved


def validate_remote(raw_remote: str) -> str:
    if not raw_remote or not raw_remote.strip():
        raise ValueError("--remote must not be empty.")
    if raw_remote != raw_remote.strip():
        raise ValueError("--remote must not have leading or trailing whitespace.")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_remote):
        raise ValueError("--remote must not contain control characters.")
    if raw_remote.startswith("-"):
        raise ValueError("--remote must not begin with '-'.")

    if "://" in raw_remote:
        parsed = urlsplit(raw_remote)
        if not parsed.scheme:
            raise ValueError("--remote URL is missing a scheme.")
        if parsed.password is not None:
            raise ValueError("--remote URL must not embed passwords or tokens.")
        if parsed.scheme.lower() in {"http", "https"} and parsed.username is not None:
            raise ValueError("--remote HTTP/HTTPS URL must not embed usernames or tokens.")
    elif "@" in raw_remote and ":" in raw_remote and not re.match(r"^[A-Za-z]:[\\/]", raw_remote):
        before_at = raw_remote.split("@", 1)[0]
        if ":" in before_at and "/" not in before_at and "\\" not in before_at:
            raise ValueError("--remote SCP address must not embed passwords or tokens.")

    return raw_remote


def safe_child_path(base_dir: Path, rel_path: str) -> Path:
    if not rel_path or "\x00" in rel_path:
        raise ValueError("Relative path must be non-empty and free of NUL bytes.")
    if "\\" in rel_path or ":" in rel_path:
        raise ValueError(f"Invalid characters in relative path: {rel_path}")

    posix = PurePosixPath(rel_path)
    if posix.is_absolute() or not posix.parts:
        raise ValueError(f"Path must be relative to base directory: {rel_path}")
    if any(part in {"", ".", ".."} for part in posix.parts):
        raise ValueError(f"Unsafe path component in relative path: {rel_path}")

    current = base_dir
    for part in posix.parts:
        current = current / part
        if current.is_symlink():
            raise ValueError(f"Refusing symlink inside managed repository: {current}")

    resolved = current.resolve()
    if resolved == base_dir or not resolved.is_relative_to(base_dir):
        raise ValueError(f"Resolved path escapes target directory: {rel_path}")
    return current


def write_bytes_if_changed(target: Path, payload: bytes) -> bool:
    if target.is_symlink():
        raise ValueError(f"Refusing to write to symlink: {target}")
    if target.exists():
        if target.is_dir():
            raise ValueError(f"Expected file path, found directory: {target}")
        if target.read_bytes() == payload:
            return False
    target.write_bytes(payload)
    return True


def write_managed_file(repo_dir: Path, rel_path: str, content: str) -> Path:
    target = safe_child_path(repo_dir, rel_path)
    if target.is_symlink():
        raise ValueError(f"Refusing symlink inside managed repository: {target}")
    if target.exists() and target.is_dir():
        raise ValueError(f"Expected file path, found directory: {target}")

    target.parent.mkdir(parents=True, exist_ok=True)
    if target.parent.is_symlink() or not target.parent.resolve().is_relative_to(repo_dir):
        raise ValueError(f"Parent directory failed containment check: {target.parent}")

    write_bytes_if_changed(target, content.encode("utf-8"))
    return target


def write_fixes(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    files: tuple[tuple[str, str], ...] = (
        ("windows/src/KitDrop.Core/Transfer/TransferEngine.cs", CS_TRANSFER_ENGINE),
        ("android/core-protocol/src/main/kotlin/dev/kitdrop/protocol/TransferEngine.kt", KOTLIN_TRANSFER_ENGINE),
    )
    for rel_path, content in files:
        write_managed_file(repo_dir, rel_path, content)


def run_git(
    args: list[str],
    cwd: Path,
    *,
    check: bool = True,
    capture: bool = True,
) -> subprocess.CompletedProcess[str]:
    git_bin = shutil.which("git")
    if git_bin is None:
        raise RuntimeError("git executable was not found in PATH.")

    cmd = [git_bin, *args]
    if capture:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            shell=False,
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    else:
        proc = subprocess.run(cmd, cwd=str(cwd), shell=False, check=False, text=True)

    if check and proc.returncode != 0:
        details = (proc.stderr or proc.stdout or "").strip() if capture else ""
        suffix = f": {details}" if details else ""
        raise RuntimeError(f"Command `git {' '.join(args)}` failed with exit code {proc.returncode}{suffix}")
    return proc


def get_git_config(repo_dir: Path, key: str) -> str | None:
    proc = run_git(["config", "--get", key], cwd=repo_dir, check=False)
    if proc.returncode == 0:
        val = proc.stdout.strip()
        return val if val else None
    return None


def ensure_git_repository(repo_dir: Path) -> None:
    git_entry = repo_dir / ".git"
    if git_entry.is_symlink():
        raise ValueError(f"Refusing symlinked .git entry at {git_entry}")

    if not git_entry.exists():
        init_proc = run_git(["init", "-b", "main"], cwd=repo_dir, check=False)
        if init_proc.returncode != 0:
            err_lower = init_proc.stderr.lower()
            if "unknown switch" in err_lower or "usage: git init" in err_lower:
                run_git(["init"], cwd=repo_dir, check=True)
                run_git(["symbolic-ref", "HEAD", "refs/heads/main"], cwd=repo_dir, check=True)
            else:
                details = init_proc.stderr.strip() or init_proc.stdout.strip()
                raise RuntimeError(f"Command `git init -b main` failed: {details}")
        return

    has_head = run_git(["rev-parse", "--verify", "HEAD"], cwd=repo_dir, check=False).returncode == 0
    sym_proc = run_git(["symbolic-ref", "--short", "HEAD"], cwd=repo_dir, check=False)
    current_branch = sym_proc.stdout.strip() if sym_proc.returncode == 0 else None

    if not has_head:
        if current_branch != "main":
            run_git(["symbolic-ref", "HEAD", "refs/heads/main"], cwd=repo_dir, check=True)
        return

    if current_branch != "main":
        main_exists = (
            run_git(["show-ref", "--verify", "--quiet", "refs/heads/main"], cwd=repo_dir, check=False).returncode == 0
        )
        if not main_exists and current_branch == "master":
            run_git(["branch", "-m", "master", "main"], cwd=repo_dir, check=True)
        else:
            raise RuntimeError(f"Repository HEAD is on '{current_branch or 'detached HEAD'}', expected 'main'.")


def configure_remote(repo_dir: Path, remote: str) -> None:
    remotes_proc = run_git(["remote"], cwd=repo_dir, check=True)
    remotes = {line.strip() for line in remotes_proc.stdout.splitlines() if line.strip()}
    if "origin" not in remotes:
        run_git(["remote", "add", "origin", remote], cwd=repo_dir, check=True)
        return

    url_proc = run_git(["remote", "get-url", "origin"], cwd=repo_dir, check=True)
    if url_proc.stdout.strip() != remote:
        run_git(["remote", "set-url", "origin", remote], cwd=repo_dir, check=True)


def stage_all(repo_dir: Path) -> None:
    run_git(["add", "-A"], cwd=repo_dir, check=True)


def commit_if_changed(repo_dir: Path) -> bool:
    diff_proc = run_git(["diff", "--cached", "--quiet"], cwd=repo_dir, check=False)
    if diff_proc.returncode == 0:
        print("No staged changes to commit; skipping commit.")
        return False
    if diff_proc.returncode != 1:
        details = diff_proc.stderr.strip() or diff_proc.stdout.strip()
        raise RuntimeError(f"git diff --cached --quiet failed: {details}")

    commit_args: list[str] = []
    if not get_git_config(repo_dir, "user.name"):
        commit_args.extend(["-c", "user.name=KitDrop Bootstrap"])
    if not get_git_config(repo_dir, "user.email"):
        commit_args.extend(["-c", "user.email=bootstrap@kitdrop.local"])

    commit_args.extend(["commit", "-m", "Fix ThroughputMeter sliding-window elapsed calculation"])
    run_git(commit_args, cwd=repo_dir, check=True)
    return True


def push_main(repo_dir: Path) -> None:
    has_head = run_git(["rev-parse", "--verify", "HEAD"], cwd=repo_dir, check=False).returncode == 0
    if not has_head:
        raise RuntimeError("Cannot push 'main': repository has no commits.")
    run_git(["push", "-u", "origin", "main"], cwd=repo_dir, check=True, capture=False)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="fix_throughput_meter.py",
        description="Fix ThroughputMeter sliding-window start calculation in C# and Kotlin, then push.",
    )
    parser.add_argument(
        "--dir",
        default=DEFAULT_DIR,
        help=f"Target local directory for KitDrop (default: {DEFAULT_DIR}).",
    )
    parser.add_argument(
        "--remote",
        default=DEFAULT_REMOTE,
        help=f"Git remote URL or path for 'origin' (default: {DEFAULT_REMOTE}).",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    if sys.version_info < (3, 10):
        print("Python 3.10 or higher is required.", file=sys.stderr)
        return 1

    args = parse_args(argv)
    try:
        repo_dir = validate_base_dir(args.dir)
        remote = validate_remote(args.remote)
        write_fixes(repo_dir)
        ensure_git_repository(repo_dir)
        configure_remote(repo_dir, remote)
        stage_all(repo_dir)
        commit_if_changed(repo_dir)
        push_main(repo_dir)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"KitDrop ThroughputMeter fix pushed at {repo_dir} (origin -> {remote}, branch -> main).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())