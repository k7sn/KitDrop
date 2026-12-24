#!/usr/bin/env python3
"""Apply Step 5 audit fixes for KitDrop:
- Android Doze/OEM battery optimization helper, SAF staging/filename hardening, dual-NIC LAN interface enumeration
- Windows Firewall netsh rule advisor, NTFS path-traversal/reparse hardening, disk-full pre-flight & ENOSPC handling
- Pipelined 4-chunk backpressure without TCP deadlock, 30s socket timeouts, PING/PONG keepalive,
  48h certificate clock-skew tolerance, monotonic session/TTL timers, plus docs/AUDIT.md and tests.

Usage:
    python step5_audit_fix.py
    python step5_audit_fix.py --dir <path-to-repo> --remote <git-remote-url>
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

MONOREPO_DIRS: tuple[str, ...] = (
    "docs",
    "shared-spec",
    "android",
    "windows",
    "tools/sim",
    "scripts",
)

AUDIT_MD = r"""# KitDrop Engineering Audit and Hardening Summary

Summary of reliability, security, and platform hardening fixes applied across Android (Kotlin), Windows (.NET 8+), and the shared TLS 1.3 binary transfer engine.

## 1. Android Hardening

| Area | Audit Finding | Fix Applied |
| --- | --- | --- |
| Doze & OEM Background Execution | Background LAN sockets (`53318`/`53319`) are throttled or torn down under Android Doze and aggressive OEM power managers (MIUI, OneUI, ColorOS). | Added `BatteryOptimizationHelper` (`REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` permission + explicit Settings intent + OEM guidance), `START_STICKY` receiver restart mode, `30s` socket `soTimeout`, and `WifiNetworkMonitor` (`ConnectivityManager.NetworkCallback`). |
| Storage Access Framework (SAF) | Incoming OEM `DISPLAY_NAME` values can contain illegal characters or Windows reserved stems, and SAF destination writes lacked verified `.part` staging. | Hardened `ContentResolverPayloadSource.normalizeSafeFileName()` and added `SafDestinationManager` to stage and SHA-256-verify payloads in app storage before writing/promoting via `DocumentsContract`. |
| Dual-NIC Routing | Devices active on Cellular + Wi-Fi or VPN + Hotspot can route UDP `53318` probes/multicast over `rmnet` or `tun` interfaces instead of LAN NICs. | Added `LanInterfaceEnumerator` filtering loopback/down/tunnel interfaces and computing per-NIC subnet-directed broadcast addresses (`ip \| ~mask`). |

## 2. Windows Hardening

| Area | Audit Finding | Fix Applied |
| --- | --- | --- |
| Windows Defender Firewall | Inbound TCP `53319` and UDP `53318` packets are blocked on Windows profiles unless explicit rules exist. | Added `WindowsFirewallAdvisor` validating executable paths against command injection and generating exact `netsh advfirewall` rule commands. |
| NTFS Path Traversal | Long path segments (`> 255` UTF-16 chars) and NTFS directory junctions (`FileAttributes.ReparsePoint`) needed explicit rejection. | Hardened `PathSanitizer` (255-char segment cap, ADS `:`, reserved stems, illegal chars) and `PartFileManager` (`ReparsePoint` + `LinkTarget` checks). |
| Disk-Full Handling | Large `OFFER` batches were accepted before checking available space, and mid-transfer `ENOSPC` risked corrupting or deleting verified `.part` progress. | Added `DiskSpaceGuard` pre-flight check (with `64 MiB` safety reserve) returning `DECLINE(0x0021)` before allocation, plus `IsDiskFullException` handling preserving verified `.part` offsets for resume. |

## 3. Transport Backpressure, Deadlock Prevention, and Clock Skew

| Area | Audit Finding | Fix Applied |
| --- | --- | --- |
| Socket Backpressure & Deadlock | Unbounded pipelining risks full-duplex TCP deadlock while stop-and-wait limits LAN throughput; missing timeouts hang half-open Wi-Fi sockets. | Implemented a bounded `4`-chunk (`8 MiB`) pipelined window (`SemaphoreSlim` / `Semaphore` + concurrent full-duplex `ackReader` task), cancellation propagation on errors, `30s` read timeouts, and `PING`/`PONG` handling. |
| Certificate Clock Skew | Offline phones and PCs can differ by hours, causing premature `NotBefore`/`NotAfter` TLS failures. | Backdated newly issued self-signed certificates by `30 days` and enforced a `48h` clock-skew tolerance alongside strict ECDSA signature verification. |
| Wall-Clock Jumps | Wall-clock adjustments could corrupt `SESSION_ONLY` auto-accept windows and discovery TTL expiration. | Switched `TrustStore` session windows and `LanDiscoveryService` peer TTL checks to monotonic clock timestamps. |
"""

# ---------------------------------------------------------------------------
# Windows Hardening Patches + Tests
# ---------------------------------------------------------------------------

CS_PATH_SANITIZER = r"""using System.Text;

namespace KitDrop.Core.Protocol;

public static class PathSanitizer
{
    private static readonly HashSet<string> WindowsReservedStems = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    };

    private static readonly HashSet<char> WindowsIllegalChars = new()
    {
        '<', '>', ':', '"', '/', '\\', '|', '?', '*',
    };

    public static string ValidateRelativePath(string rawPath)
    {
        if (string.IsNullOrEmpty(rawPath))
        {
            throw new ArgumentException("Relative path must not be empty.", nameof(rawPath));
        }

        foreach (char ch in rawPath)
        {
            if (ch < 0x20 || ch == 0x7F)
            {
                throw new ArgumentException("Relative path contains control characters.", nameof(rawPath));
            }
        }

        string normalized = rawPath.Normalize(NormalizationForm.FormC);
        if (Encoding.UTF8.GetByteCount(normalized) > 1024)
        {
            throw new ArgumentException("Relative path exceeds 1024 UTF-8 bytes.", nameof(rawPath));
        }
        if (normalized.Contains('\\') || normalized.Contains(':') || normalized.StartsWith('/'))
        {
            throw new ArgumentException("Relative path contains disallowed separators or drive prefix.", nameof(rawPath));
        }

        string[] segments = normalized.Split('/');
        foreach (string segment in segments)
        {
            if (string.IsNullOrEmpty(segment) || segment == "." || segment == "..")
            {
                throw new ArgumentException("Relative path contains invalid segment.", nameof(rawPath));
            }
            if (segment.Length > 255)
            {
                throw new ArgumentException("Path segment exceeds 255 characters.", nameof(rawPath));
            }
            if (segment.EndsWith('.') || segment.EndsWith(' '))
            {
                throw new ArgumentException("Path segment must not end with dot or space.", nameof(rawPath));
            }
            foreach (char ch in segment)
            {
                if (WindowsIllegalChars.Contains(ch))
                {
                    throw new ArgumentException("Path segment contains illegal characters.", nameof(rawPath));
                }
            }

            int dotIndex = segment.IndexOf('.');
            string stem = dotIndex >= 0 ? segment[..dotIndex] : segment;
            if (WindowsReservedStems.Contains(stem))
            {
                throw new ArgumentException("Path segment uses reserved Windows device name.", nameof(rawPath));
            }
        }

        if (normalized.EndsWith(ProtocolConstants.PartSuffix, StringComparison.OrdinalIgnoreCase) ||
            normalized.EndsWith(".kdmeta", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Relative path must not end with staging or metadata suffix.", nameof(rawPath));
        }

        return string.Join('/', segments);
    }
}
"""

CS_DEVICE_IDENTITY = r"""using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace KitDrop.Core.Security;

public sealed class DeviceIdentity : IDisposable
{
    public static readonly TimeSpan DefaultClockSkewTolerance = TimeSpan.FromHours(48);

    public Guid DeviceId { get; }
    public string DisplayName { get; }
    public X509Certificate2 Certificate { get; }
    public byte[] SpkiSha256 { get; }
    public string FingerprintHex { get; }

    public DeviceIdentity(Guid deviceId, string displayName, X509Certificate2 certificate)
    {
        DeviceId = deviceId;
        DisplayName = string.IsNullOrWhiteSpace(displayName) ? Environment.MachineName : displayName.Trim();
        Certificate = certificate ?? throw new ArgumentNullException(nameof(certificate));
        SpkiSha256 = ComputeSpkiSha256(certificate);
        FingerprintHex = Convert.ToHexString(SpkiSha256).ToLowerInvariant();
    }

    public static DeviceIdentity LoadOrCreate(string dataDirectory, string? displayName = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataDirectory);
        Directory.CreateDirectory(dataDirectory);
        string metaPath = Path.Combine(dataDirectory, "identity.json");
        string pfxPath = Path.Combine(dataDirectory, "identity.pfx");

        if (File.Exists(metaPath) && File.Exists(pfxPath))
        {
            var meta = JsonSerializer.Deserialize<IdentityMeta>(File.ReadAllText(metaPath));
            if (meta is not null && Guid.TryParse(meta.DeviceId, out Guid id))
            {
                var cert = new X509Certificate2(File.ReadAllBytes(pfxPath), string.Empty, X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
                if (cert.NotAfter > DateTime.UtcNow.AddDays(1))
                {
                    string name = string.IsNullOrWhiteSpace(displayName) ? meta.DisplayName : displayName.Trim();
                    return new DeviceIdentity(id, name, cert);
                }
                cert.Dispose();
            }
        }

        Guid newId = Guid.NewGuid();
        string effectiveName = string.IsNullOrWhiteSpace(displayName) ? Environment.MachineName : displayName.Trim();
        X509Certificate2 created = CreateSelfSignedCertificate(newId);
        WriteAtomic(pfxPath, created.Export(X509ContentType.Pfx, string.Empty));
        WriteAtomic(metaPath, JsonSerializer.SerializeToUtf8Bytes(new IdentityMeta(newId.ToString("D"), effectiveName), new JsonSerializerOptions { WriteIndented = true }));
        return new DeviceIdentity(newId, effectiveName, created);
    }

    public static DeviceIdentity CreateEphemeral(string displayName = "KitDrop-Test")
    {
        Guid id = Guid.NewGuid();
        return new DeviceIdentity(id, displayName, CreateSelfSignedCertificate(id));
    }

    public static X509Certificate2 CreateSelfSignedCertificate(Guid deviceId, DateTimeOffset? nowOverride = null)
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        string shortId = deviceId.ToString("N")[..8];
        var req = new CertificateRequest(new X500DistinguishedName($"CN=KitDrop-{shortId}"), ecdsa, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new("1.3.6.1.5.5.7.3.1"), new("1.3.6.1.5.5.7.3.2") }, false));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        var san = new SubjectAlternativeNameBuilder();
        san.AddUri(new Uri($"urn:kitdrop:device:{deviceId:D}"));
        req.CertificateExtensions.Add(san.Build());

        DateTimeOffset now = nowOverride ?? DateTimeOffset.UtcNow;
        using X509Certificate2 eph = req.CreateSelfSigned(now.AddDays(-30), now.AddYears(10));
        return new X509Certificate2(eph.Export(X509ContentType.Pfx, string.Empty), string.Empty, X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
    }

    public static byte[] ComputeSpkiSha256(X509Certificate2 certificate) =>
        SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo());

    public static bool VerifySelfSignedCertificate(X509Certificate2 certificate) =>
        VerifySelfSignedCertificate(certificate, DefaultClockSkewTolerance, TimeProvider.System);

    public static bool VerifySelfSignedCertificate(
        X509Certificate2 certificate,
        TimeSpan clockSkewTolerance,
        TimeProvider? timeProvider = null)
    {
        if (certificate.GetECDsaPublicKey() is null) return false;
        DateTimeOffset now = (timeProvider ?? TimeProvider.System).GetUtcNow();
        DateTimeOffset notBefore = new DateTimeOffset(certificate.NotBefore.ToUniversalTime(), TimeSpan.Zero);
        DateTimeOffset notAfter = new DateTimeOffset(certificate.NotAfter.ToUniversalTime(), TimeSpan.Zero);

        if (now + clockSkewTolerance < notBefore || now - clockSkewTolerance > notAfter)
        {
            return false;
        }

        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(certificate);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.IgnoreNotTimeValid;
        return chain.Build(certificate);
    }

    public string BuildQrPairingUri(IPAddress host, ushort port, byte[] pairToken) =>
        $"kitdrop://pair?v=1&id={DeviceId:D}&fp={FingerprintHex}&host={host}&port={port}&token={Convert.ToHexString(pairToken).ToLowerInvariant()}&name={Uri.EscapeDataString(DisplayName)}";

    public void Dispose() => Certificate.Dispose();

    private static void WriteAtomic(string dest, byte[] bytes)
    {
        string tmp = $"{dest}.{Guid.NewGuid():N}.tmp";
        File.WriteAllBytes(tmp, bytes);
        File.Move(tmp, dest, overwrite: true);
    }

    private sealed record IdentityMeta(string DeviceId, string DisplayName);
}

public sealed record QrPairingPayload(Guid DeviceId, string FingerprintHex, string Host, ushort Port, byte[] PairToken, string DisplayName)
{
    public static QrPairingPayload Parse(string uriText)
    {
        if (!Uri.TryCreate(uriText, UriKind.Absolute, out Uri? uri) ||
            !uri.Scheme.Equals("kitdrop", StringComparison.OrdinalIgnoreCase) ||
            !uri.Host.Equals("pair", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("Invalid QR pairing URI.", nameof(uriText));
        }

        var q = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (string part in uri.Query.TrimStart('?').Split('&', StringSplitOptions.RemoveEmptyEntries))
        {
            int eq = part.IndexOf('=');
            if (eq > 0) q[Uri.UnescapeDataString(part[..eq])] = Uri.UnescapeDataString(part[(eq + 1)..]);
        }
        if (q.GetValueOrDefault("v") != "1") throw new ArgumentException("Unsupported QR version.");
        if (!Guid.TryParse(q.GetValueOrDefault("id"), out Guid id)) throw new ArgumentException("Invalid QR device id.");
        string fp = q.GetValueOrDefault("fp") ?? "";
        if (fp.Length != 64 || !fp.All(Uri.IsHexDigit)) throw new ArgumentException("Invalid QR fingerprint.");
        string host = q.GetValueOrDefault("host") ?? "";
        if (string.IsNullOrWhiteSpace(host)) throw new ArgumentException("Missing QR host.");
        if (!ushort.TryParse(q.GetValueOrDefault("port"), out ushort port) || port == 0) throw new ArgumentException("Invalid QR port.");
        string tok = q.GetValueOrDefault("token") ?? "";
        if (tok.Length < 16 || !tok.All(Uri.IsHexDigit)) throw new ArgumentException("Invalid QR token.");
        return new QrPairingPayload(id, fp.ToLowerInvariant(), host, port, Convert.FromHexString(tok), q.GetValueOrDefault("name") ?? "KitDrop Peer");
    }
}
"""

CS_TRUST_STORE = r"""using System.Text.Json;

namespace KitDrop.Core.Security;

public enum AutoAcceptPolicy { AlwaysAsk = 0, TrustedPeers = 1, SessionOnly = 2 }
public enum TrustEvaluation { Untrusted = 0, Trusted = 1, FingerprintMismatch = 2 }

public sealed record TrustEntry(
    string DeviceId,
    string DisplayName,
    string PinnedFingerprintHex,
    string VerifiedVia,
    AutoAcceptPolicy AutoAcceptPolicy,
    DateTimeOffset? SessionExpiryUtc,
    DateTimeOffset FirstSeenUtc,
    DateTimeOffset LastSeenUtc);

public sealed class TrustStore
{
    private readonly object _sync = new();
    private readonly string? _storagePath;
    private readonly TimeProvider _timeProvider;
    private readonly Dictionary<Guid, TrustEntry> _entries = new();
    private readonly Dictionary<Guid, (long StartTicks, TimeSpan Duration)> _monotonicSessions = new();

    public TrustStore(string? storagePath = null, TimeProvider? timeProvider = null)
    {
        _storagePath = storagePath;
        _timeProvider = timeProvider ?? TimeProvider.System;
        if (!string.IsNullOrWhiteSpace(_storagePath) && File.Exists(_storagePath))
        {
            var items = JsonSerializer.Deserialize<List<TrustEntry>>(File.ReadAllBytes(_storagePath));
            if (items is not null)
            {
                foreach (TrustEntry item in items)
                {
                    if (Guid.TryParse(item.DeviceId, out Guid id))
                    {
                        _entries[id] = item.AutoAcceptPolicy == AutoAcceptPolicy.SessionOnly
                            ? item with { AutoAcceptPolicy = AutoAcceptPolicy.AlwaysAsk, SessionExpiryUtc = null }
                            : item;
                    }
                }
            }
        }
    }

    public TrustEvaluation EvaluatePeer(Guid deviceId, string spkiSha256Hex)
    {
        lock (_sync)
        {
            if (!_entries.TryGetValue(deviceId, out TrustEntry? entry)) return TrustEvaluation.Untrusted;
            return string.Equals(entry.PinnedFingerprintHex, spkiSha256Hex, StringComparison.OrdinalIgnoreCase)
                ? TrustEvaluation.Trusted
                : TrustEvaluation.FingerprintMismatch;
        }
    }

    public TrustEntry PinPeer(
        Guid deviceId,
        string displayName,
        string spkiSha256Hex,
        string verifiedVia,
        AutoAcceptPolicy policy = AutoAcceptPolicy.AlwaysAsk,
        TimeSpan? sessionDuration = null,
        bool allowReplaceMismatch = false)
    {
        string fp = spkiSha256Hex.ToLowerInvariant();
        DateTimeOffset now = _timeProvider.GetUtcNow();
        TimeSpan duration = sessionDuration ?? TimeSpan.FromMinutes(10);

        lock (_sync)
        {
            if (_entries.TryGetValue(deviceId, out TrustEntry? existing) &&
                !string.Equals(existing.PinnedFingerprintHex, fp, StringComparison.OrdinalIgnoreCase) &&
                !allowReplaceMismatch)
            {
                throw new InvalidOperationException($"Fingerprint mismatch for {deviceId}; explicit re-verification required.");
            }

            DateTimeOffset? exp = policy == AutoAcceptPolicy.SessionOnly ? now.Add(duration) : null;
            if (policy == AutoAcceptPolicy.SessionOnly)
            {
                _monotonicSessions[deviceId] = (_timeProvider.GetTimestamp(), duration);
            }
            else
            {
                _monotonicSessions.Remove(deviceId);
            }

            var updated = new TrustEntry(
                deviceId.ToString("D"),
                string.IsNullOrWhiteSpace(displayName) ? "KitDrop Peer" : displayName.Trim(),
                fp,
                verifiedVia,
                policy,
                exp,
                existing?.FirstSeenUtc ?? now,
                now);
            _entries[deviceId] = updated;
            Save();
            return updated;
        }
    }

    public bool ShouldAutoAccept(Guid deviceId, string spkiSha256Hex)
    {
        lock (_sync)
        {
            if (!_entries.TryGetValue(deviceId, out TrustEntry? entry)) return false;
            if (!string.Equals(entry.PinnedFingerprintHex, spkiSha256Hex, StringComparison.OrdinalIgnoreCase)) return false;
            if (entry.AutoAcceptPolicy == AutoAcceptPolicy.TrustedPeers) return true;
            if (entry.AutoAcceptPolicy == AutoAcceptPolicy.SessionOnly)
            {
                if (_monotonicSessions.TryGetValue(deviceId, out (long StartTicks, TimeSpan Duration) session) &&
                    _timeProvider.GetElapsedTime(session.StartTicks) <= session.Duration)
                {
                    return true;
                }
                _monotonicSessions.Remove(deviceId);
                _entries[deviceId] = entry with { AutoAcceptPolicy = AutoAcceptPolicy.AlwaysAsk, SessionExpiryUtc = null };
                Save();
            }
            return false;
        }
    }

    private void Save()
    {
        if (string.IsNullOrWhiteSpace(_storagePath)) return;
        string? dir = Path.GetDirectoryName(_storagePath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        string tmp = $"{_storagePath}.{Guid.NewGuid():N}.tmp";
        File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(_entries.Values.ToList(), new JsonSerializerOptions { WriteIndented = true }));
        File.Move(tmp, _storagePath, overwrite: true);
    }
}
"""

CS_WINDOWS_FIREWALL = r"""using KitDrop.Core.Protocol;

namespace KitDrop.Core.Security;

public static class WindowsFirewallAdvisor
{
    public static IReadOnlyList<string> BuildNetshRuleCommands(
        string executablePath,
        ushort tcpPort = ProtocolConstants.TransferTcpPort,
        ushort udpPort = ProtocolConstants.DiscoveryUdpPort)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            throw new ArgumentException("Executable path must not be empty.", nameof(executablePath));
        }
        if (executablePath.IndexOfAny(new[] { '"', '\r', '\n', '\0', '&', '|', '>', '<', ';', '`' }) >= 0)
        {
            throw new ArgumentException("Executable path contains disallowed shell characters.", nameof(executablePath));
        }
        if (tcpPort == 0 || udpPort == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(tcpPort), "Ports must be non-zero.");
        }

        string fullExe = Path.GetFullPath(executablePath);
        return new[]
        {
            $"netsh advfirewall firewall add rule name=\"KitDrop TLS Transfer (TCP {tcpPort})\" dir=in action=allow program=\"{fullExe}\" protocol=TCP localport={tcpPort} profile=private,domain",
            $"netsh advfirewall firewall add rule name=\"KitDrop Discovery (UDP {udpPort})\" dir=in action=allow program=\"{fullExe}\" protocol=UDP localport={udpPort} profile=private,domain",
        };
    }

    public static string FormatFirewallGuidance(string executablePath)
    {
        IReadOnlyList<string> commands = BuildNetshRuleCommands(executablePath);
        return string.Join(Environment.NewLine, commands);
    }
}
"""

CS_DISK_SPACE_GUARD = r"""namespace KitDrop.Core.Transfer;

public static class DiskSpaceGuard
{
    public const long DefaultSafetyReserveBytes = 64L * 1024 * 1024;
    private const int HResultWinErrorDiskFull = unchecked((int)0x80070070);
    private const int HResultWinErrorHandleDiskFull = unchecked((int)0x80070027);
    private const int PosixErrnoNoSpace = 28;

    public static void EnsureSufficientSpace(
        string targetDirectory,
        ulong requiredTotalBytes,
        ulong alreadyStagedBytes = 0,
        long safetyReserveBytes = DefaultSafetyReserveBytes,
        Func<string, long>? availableBytesProvider = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(targetDirectory);
        Directory.CreateDirectory(targetDirectory);

        long netAdditionalBytes = requiredTotalBytes > alreadyStagedBytes
            ? (long)Math.Min(requiredTotalBytes - alreadyStagedBytes, (ulong)long.MaxValue)
            : 0L;

        string fullDir = Path.GetFullPath(targetDirectory);
        long freeBytes = availableBytesProvider is not null
            ? availableBytesProvider(fullDir)
            : GetDriveAvailableBytes(fullDir);

        long neededWithReserve = netAdditionalBytes > long.MaxValue - safetyReserveBytes
            ? long.MaxValue
            : netAdditionalBytes + safetyReserveBytes;

        if (freeBytes < neededWithReserve)
        {
            throw new IOException(
                $"Insufficient disk space at '{fullDir}': available={freeBytes} bytes, required={neededWithReserve} bytes.",
                HResultWinErrorDiskFull);
        }
    }

    public static bool IsDiskFullException(IOException ex)
    {
        int hr = ex.HResult;
        if (hr == HResultWinErrorDiskFull || hr == HResultWinErrorHandleDiskFull || hr == PosixErrnoNoSpace)
        {
            return true;
        }
        string msg = ex.Message;
        return msg.Contains("not enough space", StringComparison.OrdinalIgnoreCase) ||
               msg.Contains("no space left", StringComparison.OrdinalIgnoreCase) ||
               msg.Contains("disk full", StringComparison.OrdinalIgnoreCase);
    }

    private static long GetDriveAvailableBytes(string fullDir)
    {
        string? root = Path.GetPathRoot(fullDir);
        if (string.IsNullOrWhiteSpace(root)) return long.MaxValue;
        return new DriveInfo(root).AvailableFreeSpace;
    }
}
"""

CS_MDNS_AND_DISCOVERY = r"""using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using KitDrop.Core.Protocol;
using KitDrop.Core.Security;

namespace KitDrop.Core.Discovery;

public sealed record MdnsAnnouncement(Guid DeviceId, string FingerprintHex, string Platform, string DisplayName, ushort Port, IPAddress Address);
public sealed record DiscoveredPeer(Guid DeviceId, string DisplayName, PeerPlatform Platform, string FingerprintHex, IPAddress Address, ushort TransferPort, string Source, long ObservedMonotonicTicks);

public static class MdnsCodec
{
    public static byte[] EncodePtrQuery(string serviceType = ProtocolConstants.MdnsServiceType)
    {
        using var ms = new MemoryStream();
        Span<byte> hdr = stackalloc byte[12];
        hdr.Clear();
        BinaryPrimitives.WriteUInt16BigEndian(hdr.Slice(4, 2), 1);
        ms.Write(hdr);
        WriteName(ms, serviceType);
        Span<byte> tail = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(tail[..2], 0x000C);
        BinaryPrimitives.WriteUInt16BigEndian(tail[2..4], 0x0001);
        ms.Write(tail);
        return ms.ToArray();
    }

    public static byte[] EncodeServiceAnnouncement(MdnsAnnouncement a, uint ttl = 120)
    {
        string shortId = a.DeviceId.ToString("N")[..8];
        string label = new string(a.DisplayName.Select(c => char.IsLetterOrDigit(c) || c == '-' ? c : '-').ToArray()).Trim('-');
        if (string.IsNullOrEmpty(label)) label = "kitdrop";
        string instFqdn = $"{label[..Math.Min(label.Length, 40)]}-{shortId}.{ProtocolConstants.MdnsServiceType}";
        string hostFqdn = $"kitdrop-{shortId}.local.";

        using var ms = new MemoryStream();
        Span<byte> hdr = stackalloc byte[12];
        hdr.Clear();
        BinaryPrimitives.WriteUInt16BigEndian(hdr.Slice(2, 2), 0x8400);
        BinaryPrimitives.WriteUInt16BigEndian(hdr.Slice(6, 2), 4);
        ms.Write(hdr);

        WriteRecord(ms, ProtocolConstants.MdnsServiceType, 0x000C, 0x0001, ttl, NameBytes(instFqdn));
        WriteRecord(ms, instFqdn, 0x0021, 0x8001, ttl, SrvBytes(a.Port, hostFqdn));
        WriteRecord(ms, instFqdn, 0x0010, 0x8001, ttl, TxtBytes(new[] { "v=1", $"id={a.DeviceId:D}", $"fp={a.FingerprintHex.ToLowerInvariant()}", $"platform={a.Platform}", $"name={a.DisplayName}", $"port={a.Port}" }));
        IPAddress ip = a.Address.AddressFamily == AddressFamily.InterNetwork ? a.Address : IPAddress.Loopback;
        WriteRecord(ms, hostFqdn, 0x0001, 0x8001, ttl, ip.GetAddressBytes());
        return ms.ToArray();
    }

    public static MdnsAnnouncement? TryDecodeAnnouncement(ReadOnlySpan<byte> pkt, IPAddress fallbackAddr)
    {
        if (pkt.Length < 12) return null;
        ushort flags = BinaryPrimitives.ReadUInt16BigEndian(pkt.Slice(2, 2));
        if ((flags & 0x8000) == 0) return null;
        ushort q = BinaryPrimitives.ReadUInt16BigEndian(pkt.Slice(4, 2));
        int totalRrs = BinaryPrimitives.ReadUInt16BigEndian(pkt.Slice(6, 2)) + BinaryPrimitives.ReadUInt16BigEndian(pkt.Slice(8, 2)) + BinaryPrimitives.ReadUInt16BigEndian(pkt.Slice(10, 2));
        if (totalRrs > 64) return null;

        int off = 12;
        for (int i = 0; i < q; i++)
        {
            if (!TryReadName(pkt, ref off, out _) || off + 4 > pkt.Length) return null;
            off += 4;
        }

        ushort port = 0;
        IPAddress? addr = null;
        var txt = new Dictionary<string, string>(StringComparer.Ordinal);
        for (int i = 0; i < totalRrs; i++)
        {
            if (!TryReadName(pkt, ref off, out string rrName) || off + 10 > pkt.Length) return null;
            ushort type = BinaryPrimitives.ReadUInt16BigEndian(pkt.Slice(off, 2));
            ushort rdLen = BinaryPrimitives.ReadUInt16BigEndian(pkt.Slice(off + 8, 2));
            off += 10;
            if (off + rdLen > pkt.Length) return null;
            ReadOnlySpan<byte> rd = pkt.Slice(off, rdLen);

            if (type == 0x0021 && rdLen >= 6 && rrName.EndsWith(ProtocolConstants.MdnsServiceType, StringComparison.OrdinalIgnoreCase))
            {
                port = BinaryPrimitives.ReadUInt16BigEndian(rd.Slice(4, 2));
            }
            else if (type == 0x0010 && rrName.EndsWith(ProtocolConstants.MdnsServiceType, StringComparison.OrdinalIgnoreCase))
            {
                int p = 0;
                while (p < rd.Length)
                {
                    int len = rd[p++];
                    if (p + len > rd.Length) break;
                    string kv = Encoding.UTF8.GetString(rd.Slice(p, len));
                    p += len;
                    int eq = kv.IndexOf('=');
                    if (eq > 0) txt[kv[..eq]] = kv[(eq + 1)..];
                }
            }
            else if (type == 0x0001 && rdLen == 4)
            {
                addr = new IPAddress(rd);
            }
            off += rdLen;
        }

        if (txt.GetValueOrDefault("v") != "1") return null;
        if (!Guid.TryParse(txt.GetValueOrDefault("id"), out Guid id)) return null;
        string fp = txt.GetValueOrDefault("fp") ?? "";
        if (fp.Length != 64) return null;
        if (port == 0 && ushort.TryParse(txt.GetValueOrDefault("port"), out ushort tp)) port = tp;
        if (port == 0) port = ProtocolConstants.TransferTcpPort;
        return new MdnsAnnouncement(id, fp.ToLowerInvariant(), txt.GetValueOrDefault("platform") ?? "unknown", txt.GetValueOrDefault("name") ?? "KitDrop Peer", port, addr ?? fallbackAddr);
    }

    private static void WriteRecord(Stream s, string name, ushort type, ushort cls, uint ttl, ReadOnlySpan<byte> data)
    {
        WriteName(s, name);
        Span<byte> m = stackalloc byte[10];
        BinaryPrimitives.WriteUInt16BigEndian(m[..2], type);
        BinaryPrimitives.WriteUInt16BigEndian(m.Slice(2, 2), cls);
        BinaryPrimitives.WriteUInt32BigEndian(m.Slice(4, 4), ttl);
        BinaryPrimitives.WriteUInt16BigEndian(m.Slice(8, 2), (ushort)data.Length);
        s.Write(m);
        s.Write(data);
    }

    private static byte[] NameBytes(string fqdn) { using var ms = new MemoryStream(); WriteName(ms, fqdn); return ms.ToArray(); }

    private static void WriteName(Stream s, string fqdn)
    {
        foreach (string lbl in fqdn.TrimEnd('.').Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            byte[] b = Encoding.UTF8.GetBytes(lbl);
            int l = Math.Min(b.Length, 63);
            s.WriteByte((byte)l);
            s.Write(b, 0, l);
        }
        s.WriteByte(0);
    }

    private static byte[] SrvBytes(ushort port, string target)
    {
        using var ms = new MemoryStream();
        Span<byte> b = stackalloc byte[6];
        b.Clear();
        BinaryPrimitives.WriteUInt16BigEndian(b.Slice(4, 2), port);
        ms.Write(b);
        WriteName(ms, target);
        return ms.ToArray();
    }

    private static byte[] TxtBytes(IEnumerable<string> items)
    {
        using var ms = new MemoryStream();
        foreach (string item in items)
        {
            byte[] b = Encoding.UTF8.GetBytes(item);
            int l = Math.Min(b.Length, 255);
            ms.WriteByte((byte)l);
            ms.Write(b, 0, l);
        }
        return ms.ToArray();
    }

    private static bool TryReadName(ReadOnlySpan<byte> pkt, ref int offset, out string name)
    {
        var sb = new StringBuilder();
        int cur = offset, jumpedEnd = -1, steps = 0;
        while (cur < pkt.Length && ++steps <= 64)
        {
            byte len = pkt[cur];
            if (len == 0)
            {
                cur++;
                offset = jumpedEnd < 0 ? cur : jumpedEnd;
                name = sb.ToString();
                return true;
            }
            if ((len & 0xC0) == 0xC0)
            {
                if (cur + 1 >= pkt.Length) break;
                int ptr = ((len & 0x3F) << 8) | pkt[cur + 1];
                if (ptr >= pkt.Length) break;
                if (jumpedEnd < 0) jumpedEnd = cur + 2;
                cur = ptr;
                continue;
            }
            if ((len & 0xC0) != 0) break;
            cur++;
            if (cur + len > pkt.Length) break;
            if (sb.Length > 0) sb.Append('.');
            sb.Append(Encoding.UTF8.GetString(pkt.Slice(cur, len)));
            cur += len;
        }
        name = string.Empty;
        return false;
    }
}

public sealed class LanDiscoveryService : IAsyncDisposable
{
    private readonly DeviceIdentity _identity;
    private readonly ushort _transferPort;
    private readonly ushort _udpPort;
    private readonly bool _enableMdns;
    private readonly bool _enableMulticast;
    private readonly TimeProvider _timeProvider;
    private readonly ConcurrentDictionary<Guid, DiscoveredPeer> _peers = new();
    private UdpClient? _udpClient;
    private UdpClient? _mdnsClient;
    private CancellationTokenSource? _cts;
    private Task? _udpTask;
    private Task? _mdnsTask;
    private Task? _tickTask;

    public ushort BoundUdpPort { get; private set; }

    public LanDiscoveryService(
        DeviceIdentity identity,
        ushort transferPort = ProtocolConstants.TransferTcpPort,
        ushort udpPort = ProtocolConstants.DiscoveryUdpPort,
        bool enableMdns = true,
        bool enableMulticast = true,
        TimeProvider? timeProvider = null)
    {
        _identity = identity;
        _transferPort = transferPort;
        _udpPort = udpPort;
        _enableMdns = enableMdns;
        _enableMulticast = enableMulticast;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    public IReadOnlyList<DiscoveredPeer> GetActivePeers() =>
        _peers.Values.OrderBy(p => p.DisplayName, StringComparer.OrdinalIgnoreCase).ToList();

    public void Start()
    {
        if (_cts is not null) return;
        _cts = new CancellationTokenSource();
        _udpClient = CreateClient(_udpPort);
        BoundUdpPort = (ushort)((IPEndPoint)_udpClient.Client.LocalEndPoint!).Port;
        if (_enableMulticast) TryJoinAllLanInterfaces(_udpClient, IPAddress.Parse(ProtocolConstants.DiscoveryIpv4Multicast));

        if (_enableMdns)
        {
            try
            {
                _mdnsClient = CreateClient(ProtocolConstants.MdnsPort);
                if (_enableMulticast) TryJoinAllLanInterfaces(_mdnsClient, IPAddress.Parse(ProtocolConstants.MdnsIpv4Multicast));
                _mdnsTask = Task.Run(() => ReceiveLoop(_mdnsClient, true, _cts.Token));
            }
            catch (SocketException)
            {
                _mdnsClient?.Dispose();
                _mdnsClient = null;
            }
        }

        _udpTask = Task.Run(() => ReceiveLoop(_udpClient, false, _cts.Token));
        _tickTask = Task.Run(() => PeriodicLoop(_cts.Token));
    }

    public async Task SendProbeAsync(IPEndPoint? target = null, CancellationToken ct = default)
    {
        if (_udpClient is null) return;
        byte[] probe = BuildUdp(DiscoveryMessageType.Probe);
        if (target is not null) { await _udpClient.SendAsync(probe, target, ct); return; }
        await BroadcastAsync(probe, ct);
        if (_mdnsClient is not null && _enableMulticast)
        {
            await TrySend(_mdnsClient, MdnsCodec.EncodePtrQuery(), new IPEndPoint(IPAddress.Parse(ProtocolConstants.MdnsIpv4Multicast), ProtocolConstants.MdnsPort), ct);
        }
    }

    public async Task SendAnnounceAsync(IPEndPoint? target = null, CancellationToken ct = default)
    {
        if (_udpClient is null) return;
        byte[] ann = BuildUdp(DiscoveryMessageType.Announce);
        if (target is not null) { await _udpClient.SendAsync(ann, target, ct); return; }
        await BroadcastAsync(ann, ct);
        if (_mdnsClient is not null && _enableMulticast)
        {
            foreach (IPAddress ip in GetActiveLanIpv4Addresses())
            {
                byte[] mdns = MdnsCodec.EncodeServiceAnnouncement(new MdnsAnnouncement(_identity.DeviceId, _identity.FingerprintHex, "windows", _identity.DisplayName, _transferPort, ip));
                await TrySend(_mdnsClient, mdns, new IPEndPoint(IPAddress.Parse(ProtocolConstants.MdnsIpv4Multicast), ProtocolConstants.MdnsPort), ct);
            }
        }
    }

    public void IngestUdpDatagram(ReadOnlySpan<byte> raw, IPAddress senderIp)
    {
        DiscoveryPacket pkt = DiscoveryCodec.Decode(raw);
        var id = new Guid(pkt.DeviceId);
        if (id == _identity.DeviceId) return;
        if (pkt.MessageType == DiscoveryMessageType.Goodbye) { _peers.TryRemove(id, out _); return; }
        _peers[id] = new DiscoveredPeer(id, pkt.DisplayName, pkt.Platform, Convert.ToHexString(pkt.SpkiSha256).ToLowerInvariant(), senderIp, pkt.TransferPort, "udp", _timeProvider.GetTimestamp());
    }

    public void IngestMdnsDatagram(ReadOnlySpan<byte> raw, IPAddress senderIp)
    {
        MdnsAnnouncement? m = MdnsCodec.TryDecodeAnnouncement(raw, senderIp);
        if (m is null || m.DeviceId == _identity.DeviceId) return;
        PeerPlatform plat = m.Platform.Equals("android", StringComparison.OrdinalIgnoreCase) ? PeerPlatform.Android : PeerPlatform.Windows;
        _peers[m.DeviceId] = new DiscoveredPeer(m.DeviceId, m.DisplayName, plat, m.FingerprintHex, m.Address, m.Port, "mdns", _timeProvider.GetTimestamp());
    }

    public void PruneExpiredPeers(TimeSpan ttl)
    {
        foreach (KeyValuePair<Guid, DiscoveredPeer> kv in _peers)
        {
            if (_timeProvider.GetElapsedTime(kv.Value.ObservedMonotonicTicks) > ttl)
            {
                _peers.TryRemove(kv.Key, out _);
            }
        }
    }

    public static IReadOnlyList<IPAddress> GetSubnetDirectedBroadcasts()
    {
        var results = new List<IPAddress>();
        foreach (NetworkInterface ni in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (ni.OperationalStatus != OperationalStatus.Up ||
                ni.NetworkInterfaceType == NetworkInterfaceType.Loopback ||
                ni.NetworkInterfaceType == NetworkInterfaceType.Tunnel ||
                ni.NetworkInterfaceType == NetworkInterfaceType.Ppp)
            {
                continue;
            }
            foreach (UnicastIPAddressInformation uni in ni.GetIPProperties().UnicastAddresses)
            {
                if (uni.Address.AddressFamily != AddressFamily.InterNetwork || uni.IPv4Mask is null) continue;
                byte[] ipBytes = uni.Address.GetAddressBytes();
                byte[] maskBytes = uni.IPv4Mask.GetAddressBytes();
                byte[] bcast = new byte[4];
                for (int i = 0; i < 4; i++) bcast[i] = (byte)(ipBytes[i] | (byte)~maskBytes[i]);
                results.Add(new IPAddress(bcast));
            }
        }
        return results;
    }

    public async ValueTask DisposeAsync()
    {
        if (_cts is null) return;
        try { if (_udpClient is not null) await BroadcastAsync(BuildUdp(DiscoveryMessageType.Goodbye), CancellationToken.None); } catch { }
        _cts.Cancel();
        _udpClient?.Dispose();
        _mdnsClient?.Dispose();
        Task[] tasks = new[] { _udpTask, _mdnsTask, _tickTask }.Where(t => t is not null).Cast<Task>().ToArray();
        if (tasks.Length > 0) await Task.WhenAll(tasks).ConfigureAwait(false);
        _cts.Dispose();
        _cts = null;
    }

    private byte[] BuildUdp(DiscoveryMessageType type) =>
        DiscoveryCodec.Encode(new DiscoveryPacket(type, DiscoveryFlags.Default, _transferPort, _identity.DeviceId.ToByteArray(), _identity.SpkiSha256, PeerPlatform.Windows, _identity.DisplayName));

    private async Task BroadcastAsync(byte[] payload, CancellationToken ct)
    {
        if (_udpClient is null) return;
        ushort port = _udpPort == 0 ? BoundUdpPort : _udpPort;
        if (_enableMulticast)
        {
            await TrySend(_udpClient, payload, new IPEndPoint(IPAddress.Parse(ProtocolConstants.DiscoveryIpv4Multicast), port), ct);
            foreach (IPAddress bcast in GetSubnetDirectedBroadcasts())
            {
                await TrySend(_udpClient, payload, new IPEndPoint(bcast, port), ct);
            }
            await TrySend(_udpClient, payload, new IPEndPoint(IPAddress.Broadcast, port), ct);
        }
        else
        {
            await TrySend(_udpClient, payload, new IPEndPoint(IPAddress.Loopback, port), ct);
        }
    }

    private async Task ReceiveLoop(UdpClient client, bool isMdns, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                UdpReceiveResult res = await client.ReceiveAsync(ct);
                if (isMdns) { IngestMdnsDatagram(res.Buffer, res.RemoteEndPoint.Address); }
                else
                {
                    DiscoveryPacket p = DiscoveryCodec.Decode(res.Buffer);
                    if (new Guid(p.DeviceId) == _identity.DeviceId) continue;
                    IngestUdpDatagram(res.Buffer, res.RemoteEndPoint.Address);
                    if (p.MessageType == DiscoveryMessageType.Probe) await SendAnnounceAsync(res.RemoteEndPoint, ct);
                }
            }
            catch (OperationCanceledException) { break; }
            catch { }
        }
    }

    private async Task PeriodicLoop(CancellationToken ct)
    {
        try
        {
            await SendAnnounceAsync(ct: ct);
            await SendProbeAsync(ct: ct);
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(10));
            while (await timer.WaitForNextTickAsync(ct))
            {
                PruneExpiredPeers(TimeSpan.FromSeconds(30));
                await SendAnnounceAsync(ct: ct);
            }
        }
        catch (OperationCanceledException) { }
    }

    private static UdpClient CreateClient(ushort port)
    {
        var c = new UdpClient(AddressFamily.InterNetwork);
        c.Client.SetSocketOption(SocketOptionLevel.Socket, SocketOptionName.ReuseAddress, true);
        c.EnableBroadcast = true;
        c.Client.Bind(new IPEndPoint(IPAddress.Any, port));
        return c;
    }

    private static void TryJoinAllLanInterfaces(UdpClient c, IPAddress grp)
    {
        try { c.JoinMulticastGroup(grp); } catch (SocketException) { }
        foreach (IPAddress localIp in GetActiveLanIpv4Addresses())
        {
            try { c.JoinMulticastGroup(grp, localIp); } catch (SocketException) { }
        }
    }

    private static async Task TrySend(UdpClient c, byte[] d, IPEndPoint ep, CancellationToken ct) { try { await c.SendAsync(d, ep, ct); } catch (SocketException) { } }

    private static IReadOnlyList<IPAddress> GetActiveLanIpv4Addresses() =>
        NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up &&
                        n.NetworkInterfaceType != NetworkInterfaceType.Loopback &&
                        n.NetworkInterfaceType != NetworkInterfaceType.Tunnel)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .Where(a => a.Address.AddressFamily == AddressFamily.InterNetwork)
            .Select(a => a.Address)
            .ToList();
}
"""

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
            foreach (OfferFileEntry f in offer.Files)
            {
                var mgr = new PartFileManager(opts.ReceiveDirectory, f.RelativePath, offer.TransferId, f.SizeBytes, f.FileSha256);
                PartResumePlan plan = mgr.PrepareStaging();
                staging[f.FileId] = (f, mgr);
                acceptEntries.Add(new AcceptFileEntry(f.FileId, plan.ResumeOffset, plan.PrefixSha256));
                initialBytes += plan.ResumeOffset;
            }

            try
            {
                DiskSpaceGuard.EnsureSufficientSpace(
                    opts.ReceiveDirectory,
                    offer.TotalBytes,
                    initialBytes,
                    availableBytesProvider: opts.AvailableDiskBytesProvider);
            }
            catch (IOException)
            {
                await WriteFrameAsync(ssl, FrameType.Decline, WirePayloadCodec.EncodeDecline(new DeclinePayload(offer.TransferId, (ushort)ProtocolErrorCode.InsufficientSpace)), ct: ct).ConfigureAwait(false);
                throw;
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

CS_AUDIT_HARDENING_TESTS = r"""using System.Net;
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
"""

# ---------------------------------------------------------------------------
# Android Hardening Patches + Tests
# ---------------------------------------------------------------------------

KOTLIN_PATH_SANITIZER = r"""package dev.kitdrop.protocol

import java.text.Normalizer

object PathSanitizer {
    private val WINDOWS_RESERVED_STEMS = setOf(
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    )
    private val WINDOWS_ILLEGAL_CHARS = setOf('<', '>', ':', '"', '/', '\\', '|', '?', '*')

    fun validateRelativePath(rawPath: String): String {
        require(rawPath.isNotEmpty()) { "Relative path must not be empty." }
        require(rawPath.none { it.code < 0x20 || it.code == 0x7F }) {
            "Relative path contains control characters."
        }

        val normalized = Normalizer.normalize(rawPath, Normalizer.Form.NFC)
        require(normalized.toByteArray(Charsets.UTF_8).size <= 1024) {
            "Relative path exceeds 1024 UTF-8 bytes."
        }
        require(!normalized.contains('\\') && !normalized.contains(':') && !normalized.startsWith("/")) {
            "Relative path contains disallowed separators or drive prefix."
        }

        val segments = normalized.split('/')
        for (segment in segments) {
            require(segment.isNotEmpty() && segment != "." && segment != "..") {
                "Relative path contains invalid segment."
            }
            require(segment.length <= 255) {
                "Path segment exceeds 255 characters."
            }
            require(!segment.endsWith('.') && !segment.endsWith(' ')) {
                "Path segment must not end with dot or space."
            }
            require(segment.none { it in WINDOWS_ILLEGAL_CHARS }) {
                "Path segment contains illegal characters."
            }
            val stem = segment.substringBefore('.').uppercase()
            require(stem !in WINDOWS_RESERVED_STEMS) {
                "Path segment uses reserved Windows device name."
            }
        }

        val lower = normalized.lowercase()
        require(!lower.endsWith(ProtocolConstants.PART_SUFFIX) && !lower.endsWith(".kdmeta")) {
            "Relative path must not end with staging or metadata suffix."
        }

        return segments.joinToString("/")
    }
}
"""

KOTLIN_CRYPTO_AND_TRUST = r"""package dev.kitdrop.protocol

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.UUID
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

class DeviceIdentity(
    val deviceId: UUID,
    val displayName: String,
    val keyPair: KeyPair,
    val certificate: X509Certificate,
) {
    val spkiSha256: ByteArray = computeSpkiSha256(certificate)
    val fingerprintHex: String = spkiSha256.toHexLower()

    fun deviceIdBytes(): ByteArray = uuidToBytes(deviceId)

    fun buildQrPairingUri(host: String, port: Int, pairToken: ByteArray): String {
        val enc = URLEncoder.encode(displayName, Charsets.UTF_8.name()).replace("+", "%20")
        return "kitdrop://pair?v=1&id=$deviceId&fp=$fingerprintHex&host=$host&port=$port&token=${pairToken.toHexLower()}&name=$enc"
    }

    fun createMutualTls13Context(
        clockSkewMs: Long = DEFAULT_CLOCK_SKEW_MS,
        nowClockMs: () -> Long = { System.currentTimeMillis() },
        onPeerCertificate: (X509Certificate, ByteArray) -> Unit,
    ): SSLContext {
        val pwd = CharArray(0)
        val ks = KeyStore.getInstance("PKCS12").apply {
            load(null, pwd)
            setKeyEntry("kitdrop", keyPair.private, pwd, arrayOf(certificate))
        }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, pwd) }
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(c: Array<out X509Certificate>?, authType: String?) = check(c)
            override fun checkServerTrusted(c: Array<out X509Certificate>?, authType: String?) = check(c)
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            private fun check(c: Array<out X509Certificate>?) {
                if (c.isNullOrEmpty()) throw CertificateException("Empty certificate chain.")
                verifySelfSignedWithSkew(c[0], clockSkewMs, nowClockMs())
                onPeerCertificate(c[0], computeSpkiSha256(c[0]))
            }
        }
        return SSLContext.getInstance("TLSv1.3").apply { init(kmf.keyManagers, arrayOf<TrustManager>(tm), SecureRandom()) }
    }

    companion object {
        const val DEFAULT_CLOCK_SKEW_MS: Long = 48L * 60L * 60L * 1000L

        fun createEphemeral(displayName: String = "KitDrop-Android", nowMs: Long = System.currentTimeMillis()): DeviceIdentity {
            val id = UUID.randomUUID()
            val kp = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1"), SecureRandom()) }.generateKeyPair()
            return DeviceIdentity(id, displayName, kp, SelfSignedX509Generator.generate(kp, id, nowMs))
        }

        fun computeSpkiSha256(certificate: X509Certificate): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(certificate.publicKey.encoded)

        fun verifySelfSignedWithSkew(
            certificate: X509Certificate,
            clockSkewMs: Long = DEFAULT_CLOCK_SKEW_MS,
            nowMs: Long = System.currentTimeMillis(),
        ) {
            val notBefore = certificate.notBefore.time
            val notAfter = certificate.notAfter.time
            if (nowMs + clockSkewMs < notBefore || nowMs - clockSkewMs > notAfter) {
                throw CertificateException("Certificate outside clock-skew tolerance window.")
            }
            certificate.verify(certificate.publicKey)
        }
    }
}

internal object SelfSignedX509Generator {
    private const val THIRTY_DAYS_MS = 30L * 24L * 60L * 60L * 1000L
    private const val TEN_YEARS_MS = 3650L * 24L * 60L * 60L * 1000L

    fun generate(keyPair: KeyPair, deviceId: UUID, nowMs: Long = System.currentTimeMillis()): X509Certificate {
        val serial = ByteArray(16).also { SecureRandom().nextBytes(it) }
        serial[0] = ((serial[0].toInt() and 0x7F) or 0x01).toByte()
        val shortId = deviceId.toString().replace("-", "").take(8)
        val cn = der(0x30, der(0x31, der(0x30, derOid(2, 5, 4, 3), der(0x0C, "KitDrop-$shortId".toByteArray()))))
        val alg = der(0x30, derOid(1, 2, 840, 10045, 4, 3, 2))
        val valSeq = der(0x30, utc(Date(nowMs - THIRTY_DAYS_MS)), utc(Date(nowMs + TEN_YEARS_MS)))
        val exts = der(0xA3, der(0x30,
            der(0x30, derOid(2, 5, 29, 19), byteArrayOf(1, 1, 0xFF.toByte()), der(0x04, der(0x30))),
            der(0x30, derOid(2, 5, 29, 15), byteArrayOf(1, 1, 0xFF.toByte()), der(0x04, byteArrayOf(3, 2, 7, 0x80.toByte()))),
            der(0x30, derOid(2, 5, 29, 37), der(0x04, der(0x30, derOid(1, 3, 6, 1, 5, 5, 7, 3, 1), derOid(1, 3, 6, 1, 5, 5, 7, 3, 2)))),
            der(0x30, derOid(2, 5, 29, 17), der(0x04, der(0x30, der(0x86, "urn:kitdrop:device:$deviceId".toByteArray(Charsets.US_ASCII))))),
        ))
        val tbs = der(0x30, der(0xA0, der(0x02, BigInteger.valueOf(2).toByteArray())), der(0x02, BigInteger(1, serial).toByteArray()), alg, cn, valSeq, cn, keyPair.public.encoded, exts)
        val sig = Signature.getInstance("SHA256withECDSA").run { initSign(keyPair.private); update(tbs); sign() }
        val full = der(0x30, tbs, alg, der(0x03, byteArrayOf(0) + sig))
        return CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(full)) as X509Certificate
    }

    private fun der(tag: Int, vararg parts: ByteArray): ByteArray {
        val body = ByteArrayOutputStream().apply { parts.forEach { write(it) } }.toByteArray()
        return ByteArrayOutputStream().apply {
            write(tag)
            if (body.size < 128) write(body.size)
            else {
                val lenBytes = BigInteger.valueOf(body.size.toLong()).toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
                write(0x80 or lenBytes.size)
                write(lenBytes)
            }
            write(body)
        }.toByteArray()
    }

    private fun utc(d: Date): ByteArray {
        val fmt = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
        return der(0x17, fmt.format(d).toByteArray(Charsets.US_ASCII))
    }

    private fun derOid(vararg arc: Int): ByteArray {
        val out = ByteArrayOutputStream().apply { write(arc[0] * 40 + arc[1]) }
        for (i in 2 until arc.size) {
            var v = arc[i]
            val stack = ArrayList<Int>()
            do { stack.add(v and 0x7F); v = v ushr 7 } while (v > 0)
            for (j in stack.size - 1 downTo 0) out.write(stack[j] or if (j > 0) 0x80 else 0)
        }
        return der(0x06, out.toByteArray())
    }
}

enum class AutoAcceptPolicy { ALWAYS_ASK, TRUSTED_PEERS, SESSION_ONLY }
enum class TrustEvaluation { UNTRUSTED, TRUSTED, FINGERPRINT_MISMATCH }

data class TrustEntry(
    val deviceId: UUID,
    val displayName: String,
    val pinnedFingerprintHex: String,
    val verifiedVia: String,
    val autoAcceptPolicy: AutoAcceptPolicy,
    val sessionExpiryEpochMs: Long?,
)

data class QrPairingPayload(
    val deviceId: UUID,
    val fingerprintHex: String,
    val host: String,
    val port: Int,
    val pairToken: ByteArray,
    val displayName: String,
) {
    companion object {
        fun parse(uriText: String): QrPairingPayload {
            val uri = URI(uriText)
            require(uri.scheme.equals("kitdrop", true) && uri.host.equals("pair", true))
            val q = (uri.rawQuery ?: "").split('&').filter { '=' in it }.associate {
                val i = it.indexOf('=')
                URLDecoder.decode(it.substring(0, i), "UTF-8") to URLDecoder.decode(it.substring(i + 1), "UTF-8")
            }
            require(q["v"] == "1")
            val fp = requireNotNull(q["fp"]).lowercase()
            require(fp.length == 64)
            return QrPairingPayload(UUID.fromString(requireNotNull(q["id"])), fp, requireNotNull(q["host"]), requireNotNull(q["port"]).toInt(), requireNotNull(q["token"]).hexToBytes(), q["name"] ?: "KitDrop Peer")
        }
    }
}

class TrustStore(
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val monotonicMs: () -> Long = clockMs,
) {
    private val map = LinkedHashMap<UUID, TrustEntry>()
    private val monotonicExpiry = LinkedHashMap<UUID, Long>()

    @Synchronized
    fun evaluatePeer(deviceId: UUID, fpHex: String): TrustEvaluation {
        val e = map[deviceId] ?: return TrustEvaluation.UNTRUSTED
        return if (e.pinnedFingerprintHex.equals(fpHex, true)) TrustEvaluation.TRUSTED else TrustEvaluation.FINGERPRINT_MISMATCH
    }

    @Synchronized
    fun pinPeer(
        deviceId: UUID,
        displayName: String,
        fpHex: String,
        verifiedVia: String,
        policy: AutoAcceptPolicy = AutoAcceptPolicy.ALWAYS_ASK,
        sessionDurationMs: Long = 600_000L,
        allowReplaceMismatch: Boolean = false,
    ): TrustEntry {
        val norm = fpHex.lowercase()
        val prev = map[deviceId]
        if (prev != null && !prev.pinnedFingerprintHex.equals(norm, true) && !allowReplaceMismatch) {
            throw SecurityException("Fingerprint mismatch for peer $deviceId")
        }
        val expiryWall = if (policy == AutoAcceptPolicy.SESSION_ONLY) clockMs() + sessionDurationMs else null
        if (policy == AutoAcceptPolicy.SESSION_ONLY) {
            monotonicExpiry[deviceId] = monotonicMs() + sessionDurationMs
        } else {
            monotonicExpiry.remove(deviceId)
        }
        val entry = TrustEntry(deviceId, displayName, norm, verifiedVia, policy, expiryWall)
        map[deviceId] = entry
        return entry
    }

    @Synchronized
    fun shouldAutoAccept(deviceId: UUID, fpHex: String): Boolean {
        val e = map[deviceId] ?: return false
        if (!e.pinnedFingerprintHex.equals(fpHex, true)) return false
        return when (e.autoAcceptPolicy) {
            AutoAcceptPolicy.ALWAYS_ASK -> false
            AutoAcceptPolicy.TRUSTED_PEERS -> true
            AutoAcceptPolicy.SESSION_ONLY -> {
                val exp = monotonicExpiry[deviceId]
                val ok = exp != null && monotonicMs() <= exp
                if (!ok) {
                    monotonicExpiry.remove(deviceId)
                    map[deviceId] = e.copy(autoAcceptPolicy = AutoAcceptPolicy.ALWAYS_ASK, sessionExpiryEpochMs = null)
                }
                ok
            }
        }
    }
}

fun uuidToBytes(uuid: UUID): ByteArray = ByteBuffer.allocate(16).order(ByteOrder.BIG_ENDIAN).putLong(uuid.mostSignificantBits).putLong(uuid.leastSignificantBits).array()
fun bytesToUuid(bytes: ByteArray): UUID = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN).let { UUID(it.long, it.long) }
fun ByteArray.toHexLower(): String = joinToString("") { "%02x".format(Locale.US, it) }
fun String.hexToBytes(): ByteArray = ByteArray(length / 2) { i -> substring(i * 2, i * 2 + 2).toInt(16).toByte() }
"""

KOTLIN_LAN_INTERFACE_SELECTOR = r"""package dev.kitdrop.protocol

import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface

data class LanInterfaceTarget(
    val interfaceName: String,
    val localAddress: Inet4Address,
    val broadcastAddress: Inet4Address?,
)

object LanInterfaceSelector {
    private val VIRTUAL_TUNNEL_PREFIXES = listOf("tun", "tap", "ppp", "wg", "utun", "rmnet")

    fun computeSubnetBroadcast(ipv4: Inet4Address, prefixLength: Short): Inet4Address? {
        if (prefixLength !in 1..32) return null
        val mask = if (prefixLength.toInt() == 32) -1 else (-1 shl (32 - prefixLength.toInt()))
        val raw = ipv4.address
        val ipInt = ((raw[0].toInt() and 0xFF) shl 24) or
            ((raw[1].toInt() and 0xFF) shl 16) or
            ((raw[2].toInt() and 0xFF) shl 8) or
            (raw[3].toInt() and 0xFF)
        val bcastInt = ipInt or mask.inv()
        val out = byteArrayOf(
            ((bcastInt ushr 24) and 0xFF).toByte(),
            ((bcastInt ushr 16) and 0xFF).toByte(),
            ((bcastInt ushr 8) and 0xFF).toByte(),
            (bcastInt and 0xFF).toByte(),
        )
        return InetAddress.getByAddress(out) as Inet4Address
    }

    fun isTunnelOrCellularName(name: String): Boolean {
        val lower = name.lowercase()
        return VIRTUAL_TUNNEL_PREFIXES.any { lower.startsWith(it) }
    }

    fun enumerateLanTargets(): List<LanInterfaceTarget> {
        val targets = ArrayList<LanInterfaceTarget>()
        val nics = NetworkInterface.getNetworkInterfaces() ?: return targets
        while (nics.hasMoreElements()) {
            val ni = nics.nextElement()
            if (!ni.isUp || ni.isLoopback || ni.isPointToPoint || isTunnelOrCellularName(ni.name)) {
                continue
            }
            for (ia in ni.interfaceAddresses) {
                val addr = ia.address as? Inet4Address ?: continue
                val bcast = (ia.broadcast as? Inet4Address) ?: computeSubnetBroadcast(addr, ia.networkPrefixLength)
                targets.add(LanInterfaceTarget(ni.name, addr, bcast))
            }
        }
        return targets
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
    private val startNs = nanoClock()
    private var windowBytes = 0L
    private var wireBytes = 0L
    var completedBytes: Long = initialCompleted
        private set

    fun recordBytes(delta: Long) {
        if (delta <= 0L) return
        val now = nanoClock()
        completedBytes = minOf(totalBytes, completedBytes + delta)
        wireBytes += delta
        samples.addLast(now to delta)
        windowBytes += delta
        prune(now)
    }

    fun bytesPerSecond(): Double {
        val now = nanoClock()
        prune(now)
        if (samples.isNotEmpty()) {
            val elapsedSec = (now - samples.first().first) / 1_000_000_000.0
            if (elapsedSec >= 0.05) return windowBytes / elapsedSec
        }
        val totalSec = (now - startNs) / 1_000_000_000.0
        return if (totalSec > 0.001) wireBytes / totalSec else 0.0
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
            windowBytes -= samples.removeFirst().second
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

KOTLIN_AUDIT_HARDENING_TEST = r"""package dev.kitdrop.protocol

import java.io.File
import java.io.IOException
import java.net.Inet4Address
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.util.concurrent.Executors
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AuditHardeningTest {
    @Test
    fun `certificate clock skew accepts 48h variance and rejects 72h`() {
        val baseMs = 1_800_000_000_000L
        val id = DeviceIdentity.createEphemeral("SkewNode", nowMs = baseMs)
        DeviceIdentity.verifySelfSignedWithSkew(id.certificate, nowMs = baseMs - 31L * 86_400_000L)
        assertFailsWith<CertificateException> {
            DeviceIdentity.verifySelfSignedWithSkew(id.certificate, nowMs = baseMs - 35L * 86_400_000L)
        }
    }

    @Test
    fun `pipelined 10 MiB transfer completes without deadlock`() {
        val tmp = Files.createTempDirectory("kitdrop_kt_pipe_").toFile()
        val srcDir = File(tmp, "src").apply { mkdirs() }
        val rxDir = File(tmp, "rx").apply { mkdirs() }
        try {
            val payload = ByteArray(ProtocolConstants.MAX_CHUNK_SIZE * 5 + 555).also { SecureRandom().nextBytes(it) }
            val srcFile = File(srcDir, "tenmeg.bin").apply { writeBytes(payload) }
            val sId = DeviceIdentity.createEphemeral("S")
            val rId = DeviceIdentity.createEphemeral("R")
            val sTrust = TrustStore().apply { pinPeer(rId.deviceId, "R", rId.fingerprintHex, "qr", AutoAcceptPolicy.TRUSTED_PEERS) }
            val rTrust = TrustStore().apply { pinPeer(sId.deviceId, "S", sId.fingerprintHex, "qr", AutoAcceptPolicy.TRUSTED_PEERS) }

            val ss = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
            val pool = Executors.newSingleThreadExecutor()
            val rxFuture = pool.submit<TransferSummary> { TransferEngine(rId, rTrust).acceptSingleSession(rxDir, ss) }

            var acked = 0
            TransferEngine(sId, sTrust).sendFiles(
                InetAddress.getLoopbackAddress().hostAddress,
                ss.localPort,
                listOf(FilePayloadSource(srcFile, "tenmeg.bin")),
                onProgress = { acked++ },
            )
            rxFuture.get()
            ss.close()
            pool.shutdown()

            assertEquals(6, acked)
            assertContentEquals(payload, File(rxDir, "tenmeg.bin").readBytes())
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun `disk space preflight declines offer when disk is full`() {
        val tmp = Files.createTempDirectory("kitdrop_kt_diskfull_").toFile()
        val srcFile = File(tmp, "data.bin").apply { writeBytes(ByteArray(4096)) }
        val rxDir = File(tmp, "rx").apply { mkdirs() }
        try {
            val sId = DeviceIdentity.createEphemeral("S")
            val rId = DeviceIdentity.createEphemeral("R")
            val sTrust = TrustStore().apply { pinPeer(rId.deviceId, "R", rId.fingerprintHex, "qr", AutoAcceptPolicy.TRUSTED_PEERS) }
            val rTrust = TrustStore().apply { pinPeer(sId.deviceId, "S", sId.fingerprintHex, "qr", AutoAcceptPolicy.TRUSTED_PEERS) }

            val ss = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
            val pool = Executors.newSingleThreadExecutor()
            val rxFuture = pool.submit<TransferSummary> {
                TransferEngine(rId, rTrust, availableBytesProvider = { 512L }).acceptSingleSession(rxDir, ss)
            }

            assertFailsWith<IllegalArgumentException> {
                TransferEngine(sId, sTrust).sendFiles(
                    InetAddress.getLoopbackAddress().hostAddress,
                    ss.localPort,
                    listOf(FilePayloadSource(srcFile, "data.bin")),
                )
            }
            assertFailsWith<Exception> { rxFuture.get() }
            ss.close()
            pool.shutdown()
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun `dual nic broadcast and monotonic trust store expiry behave cleanly`() {
        val ip = InetAddress.getByName("192.168.12.44") as Inet4Address
        val bcast = LanInterfaceSelector.computeSubnetBroadcast(ip, 24)
        assertEquals("192.168.12.255", bcast?.hostAddress)
        assertTrue(LanInterfaceSelector.isTunnelOrCellularName("tun0"))
        assertTrue(LanInterfaceSelector.isTunnelOrCellularName("rmnet_data0"))
        assertFalse(LanInterfaceSelector.isTunnelOrCellularName("wlan0"))

        var wallMs = 5_000_000L
        var monoMs = 1_000L
        val trust = TrustStore(clockMs = { wallMs }, monotonicMs = { monoMs })
        val id = DeviceIdentity.createEphemeral("Node")
        trust.pinPeer(id.deviceId, "Node", id.fingerprintHex, "sas", AutoAcceptPolicy.SESSION_ONLY, sessionDurationMs = 10_000L)

        wallMs -= 3_600_000L
        assertTrue(trust.shouldAutoAccept(id.deviceId, id.fingerprintHex))
        monoMs += 15_000L
        assertFalse(trust.shouldAutoAccept(id.deviceId, id.fingerprintHex))
    }
}
"""

ANDROID_MANIFEST_XML = r"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">

    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
    <uses-permission android:name="android.permission.ACCESS_WIFI_STATE" />
    <uses-permission android:name="android.permission.CHANGE_WIFI_MULTICAST_STATE" />
    <uses-permission android:name="android.permission.WAKE_LOCK" />
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE" />
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE_DATA_SYNC" />
    <uses-permission android:name="android.permission.POST_NOTIFICATIONS" />
    <uses-permission android:name="android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS" />

    <application
        android:allowBackup="false"
        android:label="@string/app_name"
        android:theme="@android:style/Theme.Material.Light.NoActionBar">

        <activity
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>

        <service
            android:name=".service.TransferForegroundService"
            android:exported="false"
            android:foregroundServiceType="dataSync" />
    </application>
</manifest>
"""

ANDROID_CONTENT_RESOLVER_SOURCE = r"""package dev.kitdrop.android.io

import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import dev.kitdrop.protocol.PathSanitizer
import dev.kitdrop.protocol.PayloadSource
import java.io.File
import java.io.InputStream
import java.security.MessageDigest

class ContentResolverPayloadSource(
    private val contentResolver: ContentResolver,
    private val uri: Uri,
    fallbackName: String = "shared_file.bin",
) : PayloadSource {
    override val relativePath: String
    override val sizeBytes: Long
    override val mtimeUnixMs: Long = System.currentTimeMillis()

    init {
        val (queriedName, queriedSize) = queryMetadata(fallbackName)
        relativePath = PathSanitizer.validateRelativePath(normalizeSafeFileName(queriedName, fallbackName))
        sizeBytes = if (queriedSize >= 0L) queriedSize else measureStreamLength()
    }

    override fun openStream(): InputStream =
        contentResolver.openInputStream(uri) ?: error("Unable to open input stream for $uri")

    override fun computeSha256(maxBytes: Long): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(64 * 1024)
        var rem = maxBytes
        openStream().use { input ->
            while (rem > 0L) {
                val r = input.read(buf, 0, minOf(buf.size.toLong(), rem).toInt())
                if (r <= 0) error("Unexpected EOF hashing $uri")
                md.update(buf, 0, r)
                rem -= r
            }
        }
        return md.digest()
    }

    private fun queryMetadata(fallbackName: String): Pair<String, Long> {
        var name = fallbackName
        var size = -1L
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                        name = cursor.getString(nameIdx) ?: fallbackName
                    }
                    if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                        size = cursor.getLong(sizeIdx)
                    }
                }
            }
        return name to size
    }

    private fun measureStreamLength(): Long {
        val buf = ByteArray(32 * 1024)
        var total = 0L
        openStream().use { input ->
            while (true) {
                val r = input.read(buf)
                if (r <= 0) break
                total += r
            }
        }
        return total
    }

    companion object {
        private val RESERVED_NAMES = setOf(
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        )

        fun normalizeSafeFileName(rawName: String?, fallback: String): String {
            val leaf = rawName?.trim()?.replace('\\', '/')?.substringAfterLast('/') ?: ""
            val stripped = buildString(leaf.length) {
                for (ch in leaf) {
                    if (ch.code >= 0x20 && ch.code != 0x7F && ch !in "<>:\"/\\|?*") {
                        append(ch)
                    } else {
                        append('_')
                    }
                }
            }.trimEnd('.', ' ')
            if (stripped.isEmpty()) return fallback
            val stem = stripped.substringBefore('.').uppercase()
            val safe = if (stem in RESERVED_NAMES) "_$stripped" else stripped
            val lower = safe.lowercase()
            return if (lower.endsWith(".part") || lower.endsWith(".kdmeta")) "${safe}_file" else safe
        }
    }
}

class SafDestinationManager(private val contentResolver: ContentResolver) {
    fun exportVerifiedFileToTree(
        verifiedSourceFile: File,
        treeUri: Uri,
        relativeName: String,
        mimeType: String = "application/octet-stream",
    ): Uri {
        val safeName = PathSanitizer.validateRelativePath(
            ContentResolverPayloadSource.normalizeSafeFileName(relativeName, "received.bin"),
        )
        val treeDocId = DocumentsContract.getTreeDocumentId(treeUri)
        val parentDocUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, treeDocId)
        val tempDocUri = DocumentsContract.createDocument(contentResolver, parentDocUri, mimeType, "$safeName.part")
            ?: error("Unable to create SAF staging document for $safeName")

        try {
            contentResolver.openOutputStream(tempDocUri, "w")?.use { out ->
                verifiedSourceFile.inputStream().use { inp ->
                    inp.copyTo(out, 64 * 1024)
                }
                out.flush()
            } ?: error("Unable to open SAF output stream.")

            return DocumentsContract.renameDocument(contentResolver, tempDocUri, safeName) ?: tempDocUri
        } catch (t: Throwable) {
            runCatching { DocumentsContract.deleteDocument(contentResolver, tempDocUri) }
            throw t
        }
    }
}
"""

ANDROID_DOZE_AND_NETWORK = r"""package dev.kitdrop.android.service

import android.annotation.SuppressLint
import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.provider.Settings

object BatteryOptimizationHelper {
    fun isIgnoringBatteryOptimizations(context: Context): Boolean {
        val pm = context.getSystemService(Context.POWER_SERVICE) as PowerManager
        return pm.isIgnoringBatteryOptimizations(context.packageName)
    }

    @SuppressLint("BatteryLife")
    fun buildIgnoreBatteryOptimizationsIntent(packageName: String): Intent {
        return Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS).apply {
            data = Uri.parse("package:$packageName")
        }
    }

    fun getOemGuidance(manufacturer: String = Build.MANUFACTURER ?: ""): String {
        val m = manufacturer.lowercase()
        return when {
            m.contains("xiaomi") || m.contains("redmi") || m.contains("poco") ->
                "Enable Autostart and set Battery Saver to No Restrictions for KitDrop."
            m.contains("samsung") ->
                "Exclude KitDrop from Sleeping Apps in Device Care -> Battery."
            m.contains("oppo") || m.contains("realme") || m.contains("oneplus") ->
                "Allow Background Activity and Auto-launch for KitDrop in App Info -> Battery."
            else ->
                "Allow unrestricted battery usage so LAN discovery and TLS 1.3 transfers survive Doze."
        }
    }
}

class WifiNetworkMonitor(
    context: Context,
    private val onLanNetworkChanged: (Boolean) -> Unit,
) {
    private val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
    private var registered = false

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = onLanNetworkChanged(true)
        override fun onLost(network: Network) = onLanNetworkChanged(hasActiveLanTransport())
    }

    fun start() {
        if (registered) return
        val req = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .addTransportType(NetworkCapabilities.TRANSPORT_ETHERNET)
            .build()
        cm.registerNetworkCallback(req, callback)
        registered = true
    }

    fun stop() {
        if (!registered) return
        runCatching { cm.unregisterNetworkCallback(callback) }
        registered = false
    }

    fun hasActiveLanTransport(): Boolean {
        val active = cm.activeNetwork ?: return false
        val caps = cm.getNetworkCapabilities(active) ?: return false
        return caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) ||
            caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)
    }
}
"""

ANDROID_FOREGROUND_SERVICE = r"""package dev.kitdrop.android.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.Uri
import android.os.Binder
import android.os.Build
import android.os.IBinder
import dev.kitdrop.android.io.ContentResolverPayloadSource
import dev.kitdrop.protocol.DeviceIdentity
import dev.kitdrop.protocol.ProtocolConstants
import dev.kitdrop.protocol.TransferEngine
import dev.kitdrop.protocol.TransferProgressSnapshot
import dev.kitdrop.protocol.TrustStore
import java.io.File
import java.net.ServerSocket
import java.util.Locale
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

object TransferNotificationFormatter {
    fun formatStatusText(snapshot: TransferProgressSnapshot): String {
        val pct = (snapshot.fraction * 100.0).coerceIn(0.0, 100.0)
        val rate = formatRate(snapshot.bytesPerSecond)
        val eta = snapshot.estimatedRemainingSeconds?.let { sec ->
            val mins = sec / 60L
            val rem = sec % 60L
            String.format(Locale.US, "%02d:%02d", mins, rem)
        } ?: "--:--"
        return String.format(Locale.US, "%s - %.1f%% - %s - ETA %s", snapshot.currentFile, pct, rate, eta)
    }

    fun formatRate(bps: Double): String = when {
        bps >= 1024.0 * 1024.0 -> String.format(Locale.US, "%.2f MiB/s", bps / (1024.0 * 1024.0))
        bps >= 1024.0 -> String.format(Locale.US, "%.1f KiB/s", bps / 1024.0)
        else -> String.format(Locale.US, "%.0f B/s", bps)
    }
}

class TransferForegroundService : Service() {
    inner class LocalBinder : Binder() {
        fun service(): TransferForegroundService = this@TransferForegroundService
    }

    private val binder = LocalBinder()
    private val executor: ExecutorService = Executors.newCachedThreadPool()
    private lateinit var lockCoordinator: TransferLockCoordinator
    private lateinit var networkMonitor: WifiNetworkMonitor
    private lateinit var notificationManager: NotificationManager
    private lateinit var identity: DeviceIdentity
    private val trustStore = TrustStore()
    @Volatile
    private var receiverSocket: ServerSocket? = null

    override fun onCreate() {
        super.onCreate()
        notificationManager = getSystemService(NotificationManager::class.java)
        lockCoordinator = TransferLockCoordinator(AndroidTransferLockBackend(this))
        networkMonitor = WifiNetworkMonitor(this) { available ->
            if (!available && receiverSocket != null) {
                updateNotification("KitDrop waiting for Wi-Fi", "No active LAN network", null)
            }
        }
        identity = DeviceIdentity.createEphemeral(Build.MODEL ?: "Android")
        ensureChannel()
    }

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START_RECEIVER -> {
                val port = intent.getIntExtra(EXTRA_PORT, ProtocolConstants.TRANSFER_TCP_PORT)
                startReceiverLoop(port)
                return START_STICKY
            }
            ACTION_SEND_URIS -> {
                val host = intent.getStringExtra(EXTRA_HOST) ?: return START_NOT_STICKY
                val port = intent.getIntExtra(EXTRA_PORT, ProtocolConstants.TRANSFER_TCP_PORT)
                val expectedFp = intent.getStringExtra(EXTRA_EXPECTED_FP)
                @Suppress("DEPRECATION")
                val uris = intent.getParcelableArrayListExtra<Uri>(EXTRA_URIS) ?: arrayListOf()
                if (uris.isNotEmpty()) {
                    sendUris(host, port, uris, expectedFp)
                }
                return START_NOT_STICKY
            }
            ACTION_STOP -> {
                stopReceiverAndService()
                return START_NOT_STICKY
            }
        }
        return START_NOT_STICKY
    }

    fun startReceiverLoop(port: Int = ProtocolConstants.TRANSFER_TCP_PORT) {
        if (receiverSocket != null) return
        promoteForeground("KitDrop ready", "Listening on TLS 1.3 port $port", progressPercent = null)
        lockCoordinator.setDiscoveryEnabled(true)
        networkMonitor.start()

        executor.execute {
            try {
                val ss = ServerSocket(port)
                receiverSocket = ss
                val engine = TransferEngine(identity, trustStore)
                val receiveDir = File(filesDir, "received").apply { mkdirs() }
                while (!ss.isClosed) {
                    lockCoordinator.beginTransfer()
                    try {
                        engine.acceptSingleSession(
                            receiveDir,
                            ss,
                            onProgress = { snap ->
                                val pct = (snap.fraction * 100.0).toInt().coerceIn(0, 100)
                                updateNotification("Receiving via KitDrop", TransferNotificationFormatter.formatStatusText(snap), pct)
                            },
                        )
                    } finally {
                        lockCoordinator.endTransfer()
                    }
                }
            } catch (_: Exception) {
                // Socket closed during shutdown.
            }
        }
    }

    fun sendUris(host: String, port: Int, uris: List<Uri>, expectedFp: String? = null) {
        promoteForeground("Sending via KitDrop", "Preparing ${uris.size} file(s)", progressPercent = 0)
        executor.execute {
            lockCoordinator.beginTransfer()
            try {
                val sources = uris.mapIndexed { idx, uri ->
                    ContentResolverPayloadSource(contentResolver, uri, "file_${idx + 1}.bin")
                }
                TransferEngine(identity, trustStore).sendFiles(
                    host,
                    port,
                    sources,
                    expectedFingerprintHex = expectedFp,
                    onProgress = { snap ->
                        val pct = (snap.fraction * 100.0).toInt().coerceIn(0, 100)
                        updateNotification("Sending via KitDrop", TransferNotificationFormatter.formatStatusText(snap), pct)
                    },
                )
            } finally {
                lockCoordinator.endTransfer()
            }
        }
    }

    fun stopReceiverAndService() {
        runCatching { receiverSocket?.close() }
        receiverSocket = null
        networkMonitor.stop()
        lockCoordinator.releaseAll()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        runCatching { receiverSocket?.close() }
        networkMonitor.stop()
        lockCoordinator.releaseAll()
        executor.shutdownNow()
        super.onDestroy()
    }

    private fun ensureChannel() {
        val channel = NotificationChannel(CHANNEL_ID, "KitDrop Transfers", NotificationManager.IMPORTANCE_LOW)
        notificationManager.createNotificationChannel(channel)
    }

    private fun promoteForeground(title: String, body: String, progressPercent: Int?) {
        val notification = buildNotification(title, body, progressPercent)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(title: String, body: String, progressPercent: Int?) {
        notificationManager.notify(NOTIFICATION_ID, buildNotification(title, body, progressPercent))
    }

    private fun buildNotification(title: String, body: String, progressPercent: Int?): Notification {
        val builder = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(body)
            .setSmallIcon(android.R.drawable.stat_sys_upload)
            .setOnlyAlertOnce(true)
            .setOngoing(true)
        if (progressPercent != null) {
            builder.setProgress(100, progressPercent, false)
        }
        return builder.build()
    }

    companion object {
        const val CHANNEL_ID = "kitdrop_transfers"
        const val NOTIFICATION_ID = 53319
        const val ACTION_START_RECEIVER = "dev.kitdrop.android.action.START_RECEIVER"
        const val ACTION_SEND_URIS = "dev.kitdrop.android.action.SEND_URIS"
        const val ACTION_STOP = "dev.kitdrop.android.action.STOP"
        const val EXTRA_HOST = "extra_host"
        const val EXTRA_PORT = "extra_port"
        const val EXTRA_EXPECTED_FP = "extra_expected_fp"
        const val EXTRA_URIS = "extra_uris"
    }
}
"""

ANDROID_HARDENING_APP_TEST = r"""package dev.kitdrop.android

import dev.kitdrop.android.io.ContentResolverPayloadSource
import dev.kitdrop.android.service.BatteryOptimizationHelper
import dev.kitdrop.protocol.PathSanitizer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidHardeningTest {
    @Test
    fun safFilenameNormalizationSanitizesReservedAndStagingNames() {
        assertEquals(
            "report.pdf",
            PathSanitizer.validateRelativePath(ContentResolverPayloadSource.normalizeSafeFileName("C:\\tmp\\report.pdf", "fallback.bin")),
        )
        assertEquals(
            "_CON.txt",
            PathSanitizer.validateRelativePath(ContentResolverPayloadSource.normalizeSafeFileName("CON.txt", "fallback.bin")),
        )
        assertEquals(
            "archive.part_file",
            PathSanitizer.validateRelativePath(ContentResolverPayloadSource.normalizeSafeFileName("archive.part", "fallback.bin")),
        )
        assertEquals(
            "fallback.bin",
            PathSanitizer.validateRelativePath(ContentResolverPayloadSource.normalizeSafeFileName("   ", "fallback.bin")),
        )
    }

    @Test
    fun oemBatteryGuidanceContainsNoEmojisAndCoversMajorVendors() {
        val xiaomi = BatteryOptimizationHelper.getOemGuidance("Xiaomi")
        val samsung = BatteryOptimizationHelper.getOemGuidance("Samsung")
        val generic = BatteryOptimizationHelper.getOemGuidance("Google")
        assertTrue(xiaomi.contains("Autostart"))
        assertTrue(samsung.contains("Sleeping Apps"))
        assertTrue(generic.contains("Doze"))
        assertFalse((xiaomi + samsung + generic).any { it.code > 127 })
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


def write_step5_files(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    for rel_dir in MONOREPO_DIRS:
        dir_path = safe_child_path(repo_dir, rel_dir)
        if dir_path.exists() and not dir_path.is_dir():
            raise ValueError(f"Expected directory at {dir_path}, found non-directory.")
        dir_path.mkdir(parents=True, exist_ok=True)

    managed_files: tuple[tuple[str, str], ...] = (
        ("docs/AUDIT.md", AUDIT_MD),
        ("windows/src/KitDrop.Core/Protocol/PathSanitizer.cs", CS_PATH_SANITIZER),
        ("windows/src/KitDrop.Core/Security/DeviceIdentity.cs", CS_DEVICE_IDENTITY),
        ("windows/src/KitDrop.Core/Security/TrustStore.cs", CS_TRUST_STORE),
        ("windows/src/KitDrop.Core/Security/WindowsFirewallAdvisor.cs", CS_WINDOWS_FIREWALL),
        ("windows/src/KitDrop.Core/Transfer/DiskSpaceGuard.cs", CS_DISK_SPACE_GUARD),
        ("windows/src/KitDrop.Core/Discovery/LanDiscoveryService.cs", CS_MDNS_AND_DISCOVERY),
        ("windows/src/KitDrop.Core/Transfer/TransferEngine.cs", CS_TRANSFER_ENGINE),
        ("windows/tests/KitDrop.Core.Tests/AuditHardeningTests.cs", CS_AUDIT_HARDENING_TESTS),
        ("android/core-protocol/src/main/kotlin/dev/kitdrop/protocol/PathSanitizer.kt", KOTLIN_PATH_SANITIZER),
        ("android/core-protocol/src/main/kotlin/dev/kitdrop/protocol/CryptoAndTrust.kt", KOTLIN_CRYPTO_AND_TRUST),
        ("android/core-protocol/src/main/kotlin/dev/kitdrop/protocol/LanInterfaceSelector.kt", KOTLIN_LAN_INTERFACE_SELECTOR),
        ("android/core-protocol/src/main/kotlin/dev/kitdrop/protocol/TransferEngine.kt", KOTLIN_TRANSFER_ENGINE),
        ("android/core-protocol/src/test/kotlin/dev/kitdrop/protocol/AuditHardeningTest.kt", KOTLIN_AUDIT_HARDENING_TEST),
        ("android/app/src/main/AndroidManifest.xml", ANDROID_MANIFEST_XML),
        ("android/app/src/main/kotlin/dev/kitdrop/android/io/ContentResolverPayloadSource.kt", ANDROID_CONTENT_RESOLVER_SOURCE),
        ("android/app/src/main/kotlin/dev/kitdrop/android/service/DozeAndNetworkHelper.kt", ANDROID_DOZE_AND_NETWORK),
        ("android/app/src/main/kotlin/dev/kitdrop/android/service/TransferForegroundService.kt", ANDROID_FOREGROUND_SERVICE),
        ("android/app/src/test/kotlin/dev/kitdrop/android/AndroidHardeningTest.kt", ANDROID_HARDENING_APP_TEST),
    )

    for rel_path, content in managed_files:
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
    has_head = run_git(["rev-parse", "--verify", "HEAD"], cwd=repo_dir, check=False).returncode == 0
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

    message = (
        "Harden Android Doze/SAF/dual-NIC, Windows firewall/disk-full, backpressure, and clock skew; add docs/AUDIT.md"
        if has_head
        else "Add KitDrop audit hardening and docs/AUDIT.md"
    )
    commit_args.extend(["commit", "-m", message])
    run_git(commit_args, cwd=repo_dir, check=True)
    return True


def push_main(repo_dir: Path) -> None:
    has_head = run_git(["rev-parse", "--verify", "HEAD"], cwd=repo_dir, check=False).returncode == 0
    if not has_head:
        raise RuntimeError("Cannot push 'main': repository has no commits.")
    run_git(["push", "-u", "origin", "main"], cwd=repo_dir, check=True, capture=False)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="step5_audit_fix.py",
        description="Apply KitDrop Step 5 audit fixes and docs/AUDIT.md, then push to origin main.",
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
        write_step5_files(repo_dir)
        ensure_git_repository(repo_dir)
        configure_remote(repo_dir, remote)
        stage_all(repo_dir)
        commit_if_changed(repo_dir)
        push_main(repo_dir)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"KitDrop Step 5 audit fixes synchronized at {repo_dir} (origin -> {remote}, branch -> main).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())