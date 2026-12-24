#!/usr/bin/env python3
"""Create/update KitDrop Step 3: Windows .NET 8+ core/CLI transfer engine + tests
and Android Kotlin core + TransferForegroundService + tests, then stage, commit, and push.

Usage:
    python step3_core.py
    python step3_core.py --dir <path-to-repo> --remote <git-remote-url>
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

# ---------------------------------------------------------------------------
# Windows .NET 8+ Solution, Core Engine, CLI, and xUnit Tests
# ---------------------------------------------------------------------------

WINDOWS_SLN = r"""
Microsoft Visual Studio Solution File, Format Version 12.00
# Visual Studio Version 17
VisualStudioVersion = 17.0.31903.59
MinimumVisualStudioVersion = 10.0.40219.1
Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "KitDrop.Core", "src\KitDrop.Core\KitDrop.Core.csproj", "{B4C1A101-7D2E-4E6B-9A11-000000000001}"
EndProject
Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "KitDrop.Core.Tests", "tests\KitDrop.Core.Tests\KitDrop.Core.Tests.csproj", "{B4C1A101-7D2E-4E6B-9A11-000000000002}"
EndProject
Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "KitDrop.Cli", "src\KitDrop.Cli\KitDrop.Cli.csproj", "{B4C1A101-7D2E-4E6B-9A11-000000000003}"
EndProject
Global
	GlobalSection(SolutionConfigurationPlatforms) = preSolution
		Debug|Any CPU = Debug|Any CPU
		Release|Any CPU = Release|Any CPU
	EndGlobalSection
	GlobalSection(ProjectConfigurationPlatforms) = postSolution
		{B4C1A101-7D2E-4E6B-9A11-000000000001}.Debug|Any CPU.ActiveCfg = Debug|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000001}.Debug|Any CPU.Build.0 = Debug|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000001}.Release|Any CPU.ActiveCfg = Release|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000001}.Release|Any CPU.Build.0 = Release|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000002}.Debug|Any CPU.ActiveCfg = Debug|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000002}.Debug|Any CPU.Build.0 = Debug|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000002}.Release|Any CPU.ActiveCfg = Release|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000002}.Release|Any CPU.Build.0 = Release|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000003}.Debug|Any CPU.ActiveCfg = Debug|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000003}.Debug|Any CPU.Build.0 = Debug|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000003}.Release|Any CPU.ActiveCfg = Release|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000003}.Release|Any CPU.Build.0 = Release|Any CPU
	EndGlobalSection
	GlobalSection(SolutionProperties) = preSolution
		HideSolutionNode = FALSE
	EndGlobalSection
EndGlobal
"""

WINDOWS_CORE_CSPROJ = r"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <LangVersion>12</LangVersion>
  </PropertyGroup>
</Project>
"""

WINDOWS_CLI_CSPROJ = r"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net8.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <LangVersion>12</LangVersion>
    <AssemblyName>kitdrop</AssemblyName>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="..\KitDrop.Core\KitDrop.Core.csproj" />
  </ItemGroup>
</Project>
"""

WINDOWS_TESTS_CSPROJ = r"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <IsPackable>false</IsPackable>
    <IsTestProject>true</IsTestProject>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="Microsoft.NET.Test.Sdk" Version="17.11.1" />
    <PackageReference Include="xunit" Version="2.9.2" />
    <PackageReference Include="xunit.runner.visualstudio" Version="2.8.2">
      <IncludeAssets>runtime; build; native; contentfiles; analyzers; buildtransitive</IncludeAssets>
      <PrivateAssets>all</PrivateAssets>
    </PackageReference>
  </ItemGroup>
  <ItemGroup>
    <ProjectReference Include="..\..\src\KitDrop.Core\KitDrop.Core.csproj" />
    <ProjectReference Include="..\..\src\KitDrop.Cli\KitDrop.Cli.csproj" />
  </ItemGroup>
</Project>
"""

CS_PROTOCOL_CONSTANTS = r"""namespace KitDrop.Core.Protocol;

public static class ProtocolConstants
{
    public const byte ProtocolVersion = 0x01;
    public const ushort DiscoveryUdpPort = 53318;
    public const ushort TransferTcpPort = 53319;
    public const ushort MdnsPort = 5353;
    public const string DiscoveryIpv4Multicast = "239.255.77.77";
    public const string DiscoveryIpv6Multicast = "ff02::4b44";
    public const string MdnsIpv4Multicast = "224.0.0.251";
    public const string MdnsServiceType = "_kitdrop._tcp.local.";
    public const string TlsAlpn = "kitdrop/1";
    public const int MaxChunkSize = 2 * 1024 * 1024;
    public const int MaxFramePayload = MaxChunkSize + 64 * 1024;
    public const int InFlightChunkWindow = 4;
    public const int FrameHeaderSize = 12;
    public const int MaxDisplayNameBytes = 64;
    public const string PartSuffix = ".part";
    public const string MetaSuffix = ".part.kdmeta";
    public const string EmptySha256Hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    public static ReadOnlySpan<byte> DiscoveryMagic => "KDD1"u8;
    public static ReadOnlySpan<byte> FrameMagic => "KD"u8;
}

public static class FrameFlags
{
    public const byte None = 0x00;
    public const byte TruncatePart = 0x01;
}

public static class DiscoveryFlags
{
    public const byte Tls13Required = 0x01;
    public const byte SupportsResume = 0x02;
    public const byte Default = Tls13Required | SupportsResume;
}

public enum TrustStatusCode : byte { Untrusted = 0x00, TrustedVerified = 0x01, FingerprintMismatch = 0x02 }
public enum PairingMethod : byte { Sas6Digit = 0x01, QrOob = 0x02 }
public enum PairingAction : byte { Confirm = 0x01, Reject = 0x02 }
public enum PairingResponseStatus : byte { Accepted = 0x01, Rejected = 0x02, Expired = 0x03 }
public enum ChunkAckStatus : byte { Ok = 0x00, ChunkHashMismatch = 0x01, IoError = 0x02 }
public enum FileVerifyStatus : byte { VerifiedOk = 0x00, Sha256Mismatch = 0x01, IoError = 0x02 }

public enum ProtocolErrorCode : ushort
{
    ProtocolVersion = 0x0001,
    FrameMalformed = 0x0002,
    FrameTooLarge = 0x0003,
    UnexpectedState = 0x0004,
    UntrustedPeer = 0x0010,
    FingerprintMismatch = 0x0011,
    PairingFailed = 0x0012,
    InvalidPath = 0x0020,
    InsufficientSpace = 0x0021,
    ChunkDigestMismatch = 0x0022,
    FileDigestMismatch = 0x0023,
    UserDeclined = 0x0024,
    UserCancelled = 0x0025,
}
"""

CS_WIRE_PAYLOADS = r"""using System.Buffers.Binary;
using System.Text;

namespace KitDrop.Core.Protocol;

public sealed record HelloPayload(byte Version, PeerPlatform Platform, uint Capabilities, byte[] DeviceId, byte[] ClientNonce, string DisplayName);
public sealed record HelloAckPayload(byte Version, PeerPlatform Platform, uint Capabilities, byte[] DeviceId, byte[] ServerNonce, TrustStatusCode TrustStatus, string DisplayName);
public sealed record PairRequestPayload(PairingMethod Method, PairingAction Action, byte[] Token);
public sealed record PairResponsePayload(PairingResponseStatus Status, ushort ReasonCode);
public sealed record OfferFileEntry(uint FileId, ulong SizeBytes, long MtimeUnixMs, byte[] FileSha256, string RelativePath);
public sealed record OfferPayload(byte[] TransferId, ulong TotalBytes, IReadOnlyList<OfferFileEntry> Files);
public sealed record AcceptFileEntry(uint FileId, ulong ResumeOffset, byte[] PrefixSha256);
public sealed record AcceptPayload(byte[] TransferId, IReadOnlyList<AcceptFileEntry> Files);
public sealed record DeclinePayload(byte[] TransferId, ushort ReasonCode);
public sealed record ChunkDataPayload(byte[] TransferId, uint FileId, ulong Offset, byte[] ChunkSha256, byte[] Data);
public sealed record ChunkAckPayload(byte[] TransferId, uint FileId, ulong AckedOffset, ChunkAckStatus Status);
public sealed record FileCompletePayload(byte[] TransferId, uint FileId, ulong TotalBytes, byte[] FileSha256);
public sealed record FileVerifiedPayload(byte[] TransferId, uint FileId, FileVerifyStatus Status);
public sealed record TransferCompletePayload(byte[] TransferId, uint VerifiedFiles, uint FailedFiles);
public sealed record CancelPayload(byte[] TransferId, ushort ReasonCode);
public sealed record ErrorPayload(ProtocolErrorCode ErrorCode, string Message);

public static class WirePayloadCodec
{
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static byte[] EncodeHello(HelloPayload p)
    {
        CheckFixed(p.DeviceId, 16, nameof(p.DeviceId));
        CheckFixed(p.ClientNonce, 32, nameof(p.ClientNonce));
        byte[] name = EncodeName(p.DisplayName);
        byte[] buf = new byte[55 + name.Length];
        buf[0] = p.Version;
        buf[1] = (byte)p.Platform;
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(2, 4), p.Capabilities);
        p.DeviceId.CopyTo(buf.AsSpan(6, 16));
        p.ClientNonce.CopyTo(buf.AsSpan(22, 32));
        buf[54] = (byte)name.Length;
        name.CopyTo(buf.AsSpan(55));
        return buf;
    }

    public static HelloPayload DecodeHello(ReadOnlySpan<byte> raw)
    {
        if (raw.Length < 55) throw new ArgumentException("HELLO truncated.");
        var plat = (PeerPlatform)raw[1];
        if (!Enum.IsDefined(plat)) throw new ArgumentException("Invalid platform.");
        int nLen = raw[54];
        if (nLen > ProtocolConstants.MaxDisplayNameBytes || raw.Length != 55 + nLen) throw new ArgumentException("Invalid HELLO length.");
        return new HelloPayload(raw[0], plat, BinaryPrimitives.ReadUInt32BigEndian(raw.Slice(2, 4)), raw.Slice(6, 16).ToArray(), raw.Slice(22, 32).ToArray(), StrictUtf8.GetString(raw.Slice(55, nLen)));
    }

    public static byte[] EncodeHelloAck(HelloAckPayload p)
    {
        CheckFixed(p.DeviceId, 16, nameof(p.DeviceId));
        CheckFixed(p.ServerNonce, 32, nameof(p.ServerNonce));
        byte[] name = EncodeName(p.DisplayName);
        byte[] buf = new byte[56 + name.Length];
        buf[0] = p.Version;
        buf[1] = (byte)p.Platform;
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(2, 4), p.Capabilities);
        p.DeviceId.CopyTo(buf.AsSpan(6, 16));
        p.ServerNonce.CopyTo(buf.AsSpan(22, 32));
        buf[54] = (byte)p.TrustStatus;
        buf[55] = (byte)name.Length;
        name.CopyTo(buf.AsSpan(56));
        return buf;
    }

    public static HelloAckPayload DecodeHelloAck(ReadOnlySpan<byte> raw)
    {
        if (raw.Length < 56) throw new ArgumentException("HELLO_ACK truncated.");
        var plat = (PeerPlatform)raw[1];
        var trust = (TrustStatusCode)raw[54];
        if (!Enum.IsDefined(plat) || !Enum.IsDefined(trust)) throw new ArgumentException("Invalid HELLO_ACK enum.");
        int nLen = raw[55];
        if (nLen > ProtocolConstants.MaxDisplayNameBytes || raw.Length != 56 + nLen) throw new ArgumentException("Invalid HELLO_ACK length.");
        return new HelloAckPayload(raw[0], plat, BinaryPrimitives.ReadUInt32BigEndian(raw.Slice(2, 4)), raw.Slice(6, 16).ToArray(), raw.Slice(22, 32).ToArray(), trust, StrictUtf8.GetString(raw.Slice(56, nLen)));
    }

    public static byte[] EncodePairRequest(PairRequestPayload p)
    {
        if (p.Token.Length > 255) throw new ArgumentException("Token too long.");
        byte[] buf = new byte[3 + p.Token.Length];
        buf[0] = (byte)p.Method;
        buf[1] = (byte)p.Action;
        buf[2] = (byte)p.Token.Length;
        p.Token.CopyTo(buf.AsSpan(3));
        return buf;
    }

    public static PairRequestPayload DecodePairRequest(ReadOnlySpan<byte> raw)
    {
        if (raw.Length < 3) throw new ArgumentException("PAIR_REQUEST truncated.");
        var m = (PairingMethod)raw[0];
        var a = (PairingAction)raw[1];
        int len = raw[2];
        if (!Enum.IsDefined(m) || !Enum.IsDefined(a) || raw.Length != 3 + len) throw new ArgumentException("Invalid PAIR_REQUEST.");
        return new PairRequestPayload(m, a, raw.Slice(3, len).ToArray());
    }

    public static byte[] EncodePairResponse(PairResponsePayload p)
    {
        byte[] buf = new byte[3];
        buf[0] = (byte)p.Status;
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(1, 2), p.ReasonCode);
        return buf;
    }

    public static PairResponsePayload DecodePairResponse(ReadOnlySpan<byte> raw)
    {
        if (raw.Length != 3) throw new ArgumentException("PAIR_RESPONSE must be 3 bytes.");
        var st = (PairingResponseStatus)raw[0];
        if (!Enum.IsDefined(st)) throw new ArgumentException("Invalid PAIR_RESPONSE status.");
        return new PairResponsePayload(st, BinaryPrimitives.ReadUInt16BigEndian(raw.Slice(1, 2)));
    }

    public static byte[] EncodeOffer(OfferPayload p)
    {
        CheckFixed(p.TransferId, 16, nameof(p.TransferId));
        using var ms = new MemoryStream();
        ms.Write(p.TransferId);
        Span<byte> scratch = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(scratch, p.TotalBytes);
        ms.Write(scratch);
        BinaryPrimitives.WriteUInt32BigEndian(scratch[..4], (uint)p.Files.Count);
        ms.Write(scratch[..4]);

        foreach (OfferFileEntry f in p.Files)
        {
            CheckFixed(f.FileSha256, 32, nameof(f.FileSha256));
            byte[] pathBytes = StrictUtf8.GetBytes(PathSanitizer.ValidateRelativePath(f.RelativePath));
            BinaryPrimitives.WriteUInt32BigEndian(scratch[..4], f.FileId);
            ms.Write(scratch[..4]);
            BinaryPrimitives.WriteUInt64BigEndian(scratch, f.SizeBytes);
            ms.Write(scratch);
            BinaryPrimitives.WriteInt64BigEndian(scratch, f.MtimeUnixMs);
            ms.Write(scratch);
            ms.Write(f.FileSha256);
            BinaryPrimitives.WriteUInt16BigEndian(scratch[..2], (ushort)pathBytes.Length);
            ms.Write(scratch[..2]);
            ms.Write(pathBytes);
        }
        return ms.ToArray();
    }

    public static OfferPayload DecodeOffer(ReadOnlySpan<byte> raw)
    {
        if (raw.Length < 28) throw new ArgumentException("OFFER truncated.");
        byte[] tid = raw.Slice(0, 16).ToArray();
        ulong total = BinaryPrimitives.ReadUInt64BigEndian(raw.Slice(16, 8));
        uint count = BinaryPrimitives.ReadUInt32BigEndian(raw.Slice(24, 4));
        if (count > 10_000) throw new ArgumentException("OFFER count limit exceeded.");
        int pos = 28;
        var list = new List<OfferFileEntry>((int)count);
        for (uint i = 0; i < count; i++)
        {
            if (pos + 54 > raw.Length) throw new ArgumentException("OFFER entry truncated.");
            uint fid = BinaryPrimitives.ReadUInt32BigEndian(raw.Slice(pos, 4));
            ulong sz = BinaryPrimitives.ReadUInt64BigEndian(raw.Slice(pos + 4, 8));
            long mt = BinaryPrimitives.ReadInt64BigEndian(raw.Slice(pos + 12, 8));
            byte[] sha = raw.Slice(pos + 20, 32).ToArray();
            ushort pLen = BinaryPrimitives.ReadUInt16BigEndian(raw.Slice(pos + 52, 2));
            pos += 54;
            if (pos + pLen > raw.Length) throw new ArgumentException("OFFER path truncated.");
            string rel = PathSanitizer.ValidateRelativePath(StrictUtf8.GetString(raw.Slice(pos, pLen)));
            pos += pLen;
            list.Add(new OfferFileEntry(fid, sz, mt, sha, rel));
        }
        if (pos != raw.Length) throw new ArgumentException("Trailing bytes in OFFER.");
        return new OfferPayload(tid, total, list);
    }

    public static byte[] EncodeAccept(AcceptPayload p)
    {
        CheckFixed(p.TransferId, 16, nameof(p.TransferId));
        byte[] buf = new byte[20 + p.Files.Count * 44];
        p.TransferId.CopyTo(buf.AsSpan(0, 16));
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(16, 4), (uint)p.Files.Count);
        int pos = 20;
        foreach (AcceptFileEntry f in p.Files)
        {
            CheckFixed(f.PrefixSha256, 32, nameof(f.PrefixSha256));
            BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(pos, 4), f.FileId);
            BinaryPrimitives.WriteUInt64BigEndian(buf.AsSpan(pos + 4, 8), f.ResumeOffset);
            f.PrefixSha256.CopyTo(buf.AsSpan(pos + 12, 32));
            pos += 44;
        }
        return buf;
    }

    public static AcceptPayload DecodeAccept(ReadOnlySpan<byte> raw)
    {
        if (raw.Length < 20) throw new ArgumentException("ACCEPT truncated.");
        byte[] tid = raw.Slice(0, 16).ToArray();
        uint count = BinaryPrimitives.ReadUInt32BigEndian(raw.Slice(16, 4));
        if (count > 10_000 || raw.Length != 20 + (int)count * 44) throw new ArgumentException("ACCEPT length mismatch.");
        var list = new List<AcceptFileEntry>((int)count);
        for (int i = 0, pos = 20; i < count; i++, pos += 44)
        {
            list.Add(new AcceptFileEntry(
                BinaryPrimitives.ReadUInt32BigEndian(raw.Slice(pos, 4)),
                BinaryPrimitives.ReadUInt64BigEndian(raw.Slice(pos + 4, 8)),
                raw.Slice(pos + 12, 32).ToArray()));
        }
        return new AcceptPayload(tid, list);
    }

    public static byte[] EncodeDecline(DeclinePayload p)
    {
        CheckFixed(p.TransferId, 16, nameof(p.TransferId));
        byte[] buf = new byte[18];
        p.TransferId.CopyTo(buf.AsSpan(0, 16));
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(16, 2), p.ReasonCode);
        return buf;
    }

    public static byte[] EncodeChunkData(ChunkDataPayload p)
    {
        CheckFixed(p.TransferId, 16, nameof(p.TransferId));
        CheckFixed(p.ChunkSha256, 32, nameof(p.ChunkSha256));
        if (p.Data.Length == 0 || p.Data.Length > ProtocolConstants.MaxChunkSize) throw new ArgumentOutOfRangeException(nameof(p));
        byte[] buf = new byte[64 + p.Data.Length];
        p.TransferId.CopyTo(buf.AsSpan(0, 16));
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(16, 4), p.FileId);
        BinaryPrimitives.WriteUInt64BigEndian(buf.AsSpan(20, 8), p.Offset);
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(28, 4), (uint)p.Data.Length);
        p.ChunkSha256.CopyTo(buf.AsSpan(32, 32));
        p.Data.CopyTo(buf.AsSpan(64));
        return buf;
    }

    public static ChunkDataPayload DecodeChunkData(ReadOnlySpan<byte> raw)
    {
        if (raw.Length < 65) throw new ArgumentException("CHUNK_DATA truncated.");
        uint dataLen = BinaryPrimitives.ReadUInt32BigEndian(raw.Slice(28, 4));
        if (dataLen == 0 || dataLen > ProtocolConstants.MaxChunkSize || raw.Length != 64 + (int)dataLen) throw new ArgumentException("CHUNK_DATA length invalid.");
        return new ChunkDataPayload(
            raw.Slice(0, 16).ToArray(),
            BinaryPrimitives.ReadUInt32BigEndian(raw.Slice(16, 4)),
            BinaryPrimitives.ReadUInt64BigEndian(raw.Slice(20, 8)),
            raw.Slice(32, 32).ToArray(),
            raw.Slice(64, (int)dataLen).ToArray());
    }

    public static byte[] EncodeChunkAck(ChunkAckPayload p)
    {
        CheckFixed(p.TransferId, 16, nameof(p.TransferId));
        byte[] buf = new byte[29];
        p.TransferId.CopyTo(buf.AsSpan(0, 16));
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(16, 4), p.FileId);
        BinaryPrimitives.WriteUInt64BigEndian(buf.AsSpan(20, 8), p.AckedOffset);
        buf[28] = (byte)p.Status;
        return buf;
    }

    public static ChunkAckPayload DecodeChunkAck(ReadOnlySpan<byte> raw)
    {
        if (raw.Length != 29) throw new ArgumentException("CHUNK_ACK must be 29 bytes.");
        var st = (ChunkAckStatus)raw[28];
        if (!Enum.IsDefined(st)) throw new ArgumentException("Invalid CHUNK_ACK status.");
        return new ChunkAckPayload(raw.Slice(0, 16).ToArray(), BinaryPrimitives.ReadUInt32BigEndian(raw.Slice(16, 4)), BinaryPrimitives.ReadUInt64BigEndian(raw.Slice(20, 8)), st);
    }

    public static byte[] EncodeFileComplete(FileCompletePayload p)
    {
        CheckFixed(p.TransferId, 16, nameof(p.TransferId));
        CheckFixed(p.FileSha256, 32, nameof(p.FileSha256));
        byte[] buf = new byte[60];
        p.TransferId.CopyTo(buf.AsSpan(0, 16));
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(16, 4), p.FileId);
        BinaryPrimitives.WriteUInt64BigEndian(buf.AsSpan(20, 8), p.TotalBytes);
        p.FileSha256.CopyTo(buf.AsSpan(28, 32));
        return buf;
    }

    public static FileCompletePayload DecodeFileComplete(ReadOnlySpan<byte> raw)
    {
        if (raw.Length != 60) throw new ArgumentException("FILE_COMPLETE must be 60 bytes.");
        return new FileCompletePayload(raw.Slice(0, 16).ToArray(), BinaryPrimitives.ReadUInt32BigEndian(raw.Slice(16, 4)), BinaryPrimitives.ReadUInt64BigEndian(raw.Slice(20, 8)), raw.Slice(28, 32).ToArray());
    }

    public static byte[] EncodeFileVerified(FileVerifiedPayload p)
    {
        CheckFixed(p.TransferId, 16, nameof(p.TransferId));
        byte[] buf = new byte[21];
        p.TransferId.CopyTo(buf.AsSpan(0, 16));
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(16, 4), p.FileId);
        buf[20] = (byte)p.Status;
        return buf;
    }

    public static FileVerifiedPayload DecodeFileVerified(ReadOnlySpan<byte> raw)
    {
        if (raw.Length != 21) throw new ArgumentException("FILE_VERIFIED must be 21 bytes.");
        var st = (FileVerifyStatus)raw[20];
        if (!Enum.IsDefined(st)) throw new ArgumentException("Invalid FILE_VERIFIED status.");
        return new FileVerifiedPayload(raw.Slice(0, 16).ToArray(), BinaryPrimitives.ReadUInt32BigEndian(raw.Slice(16, 4)), st);
    }

    public static byte[] EncodeTransferComplete(TransferCompletePayload p)
    {
        CheckFixed(p.TransferId, 16, nameof(p.TransferId));
        byte[] buf = new byte[24];
        p.TransferId.CopyTo(buf.AsSpan(0, 16));
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(16, 4), p.VerifiedFiles);
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(20, 4), p.FailedFiles);
        return buf;
    }

    public static TransferCompletePayload DecodeTransferComplete(ReadOnlySpan<byte> raw)
    {
        if (raw.Length != 24) throw new ArgumentException("TRANSFER_COMPLETE must be 24 bytes.");
        return new TransferCompletePayload(raw.Slice(0, 16).ToArray(), BinaryPrimitives.ReadUInt32BigEndian(raw.Slice(16, 4)), BinaryPrimitives.ReadUInt32BigEndian(raw.Slice(20, 4)));
    }

    public static byte[] EncodeError(ErrorPayload p)
    {
        byte[] msg = StrictUtf8.GetBytes(p.Message);
        if (msg.Length > 256) msg = msg[..256];
        byte[] buf = new byte[4 + msg.Length];
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(0, 2), (ushort)p.ErrorCode);
        BinaryPrimitives.WriteUInt16BigEndian(buf.AsSpan(2, 2), (ushort)msg.Length);
        msg.CopyTo(buf.AsSpan(4));
        return buf;
    }

    private static byte[] EncodeName(string name)
    {
        byte[] b = StrictUtf8.GetBytes(name);
        if (b.Length > ProtocolConstants.MaxDisplayNameBytes) throw new ArgumentException("DisplayName > 64 bytes.");
        return b;
    }

    private static void CheckFixed(byte[] b, int expected, string name)
    {
        if (b is null || b.Length != expected) throw new ArgumentException($"{name} must be {expected} bytes.", name);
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

    public static X509Certificate2 CreateSelfSignedCertificate(Guid deviceId)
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

        DateTimeOffset now = DateTimeOffset.UtcNow;
        using X509Certificate2 eph = req.CreateSelfSigned(now.AddMinutes(-5), now.AddYears(10));
        return new X509Certificate2(eph.Export(X509ContentType.Pfx, string.Empty), string.Empty, X509KeyStorageFlags.Exportable | X509KeyStorageFlags.UserKeySet);
    }

    public static byte[] ComputeSpkiSha256(X509Certificate2 certificate) =>
        SHA256.HashData(certificate.PublicKey.ExportSubjectPublicKeyInfo());

    public static bool VerifySelfSignedCertificate(X509Certificate2 certificate)
    {
        if (certificate.GetECDsaPublicKey() is null) return false;
        DateTime now = DateTime.UtcNow;
        if (now < certificate.NotBefore.ToUniversalTime() || now > certificate.NotAfter.ToUniversalTime()) return false;
        using var chain = new X509Chain();
        chain.ChainPolicy.TrustMode = X509ChainTrustMode.CustomRootTrust;
        chain.ChainPolicy.CustomTrustStore.Add(certificate);
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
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
        lock (_sync)
        {
            if (_entries.TryGetValue(deviceId, out TrustEntry? existing) &&
                !string.Equals(existing.PinnedFingerprintHex, fp, StringComparison.OrdinalIgnoreCase) &&
                !allowReplaceMismatch)
            {
                throw new InvalidOperationException($"Fingerprint mismatch for {deviceId}; explicit re-verification required.");
            }
            DateTimeOffset? exp = policy == AutoAcceptPolicy.SessionOnly ? now.Add(sessionDuration ?? TimeSpan.FromMinutes(10)) : null;
            var updated = new TrustEntry(deviceId.ToString("D"), string.IsNullOrWhiteSpace(displayName) ? "KitDrop Peer" : displayName.Trim(), fp, verifiedVia, policy, exp, existing?.FirstSeenUtc ?? now, now);
            _entries[deviceId] = updated;
            Save();
            return updated;
        }
    }

    public bool ShouldAutoAccept(Guid deviceId, string spkiSha256Hex)
    {
        DateTimeOffset now = _timeProvider.GetUtcNow();
        lock (_sync)
        {
            if (!_entries.TryGetValue(deviceId, out TrustEntry? entry)) return false;
            if (!string.Equals(entry.PinnedFingerprintHex, spkiSha256Hex, StringComparison.OrdinalIgnoreCase)) return false;
            if (entry.AutoAcceptPolicy == AutoAcceptPolicy.TrustedPeers) return true;
            if (entry.AutoAcceptPolicy == AutoAcceptPolicy.SessionOnly)
            {
                if (entry.SessionExpiryUtc.HasValue && now <= entry.SessionExpiryUtc.Value) return true;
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
public sealed record DiscoveredPeer(Guid DeviceId, string DisplayName, PeerPlatform Platform, string FingerprintHex, IPAddress Address, ushort TransferPort, string Source, DateTimeOffset LastSeenUtc);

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
        if (_enableMulticast) TryJoin(_udpClient, IPAddress.Parse(ProtocolConstants.DiscoveryIpv4Multicast));

        if (_enableMdns)
        {
            try
            {
                _mdnsClient = CreateClient(ProtocolConstants.MdnsPort);
                if (_enableMulticast) TryJoin(_mdnsClient, IPAddress.Parse(ProtocolConstants.MdnsIpv4Multicast));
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
            IPAddress ip = GetPrimaryIpv4() ?? IPAddress.Loopback;
            byte[] mdns = MdnsCodec.EncodeServiceAnnouncement(new MdnsAnnouncement(_identity.DeviceId, _identity.FingerprintHex, "windows", _identity.DisplayName, _transferPort, ip));
            await TrySend(_mdnsClient, mdns, new IPEndPoint(IPAddress.Parse(ProtocolConstants.MdnsIpv4Multicast), ProtocolConstants.MdnsPort), ct);
        }
    }

    public void IngestUdpDatagram(ReadOnlySpan<byte> raw, IPAddress senderIp)
    {
        DiscoveryPacket pkt = DiscoveryCodec.Decode(raw);
        var id = new Guid(pkt.DeviceId);
        if (id == _identity.DeviceId) return;
        if (pkt.MessageType == DiscoveryMessageType.Goodbye) { _peers.TryRemove(id, out _); return; }
        _peers[id] = new DiscoveredPeer(id, pkt.DisplayName, pkt.Platform, Convert.ToHexString(pkt.SpkiSha256).ToLowerInvariant(), senderIp, pkt.TransferPort, "udp", _timeProvider.GetUtcNow());
    }

    public void IngestMdnsDatagram(ReadOnlySpan<byte> raw, IPAddress senderIp)
    {
        MdnsAnnouncement? m = MdnsCodec.TryDecodeAnnouncement(raw, senderIp);
        if (m is null || m.DeviceId == _identity.DeviceId) return;
        PeerPlatform plat = m.Platform.Equals("android", StringComparison.OrdinalIgnoreCase) ? PeerPlatform.Android : PeerPlatform.Windows;
        _peers[m.DeviceId] = new DiscoveredPeer(m.DeviceId, m.DisplayName, plat, m.FingerprintHex, m.Address, m.Port, "mdns", _timeProvider.GetUtcNow());
    }

    public void PruneExpiredPeers(TimeSpan ttl)
    {
        DateTimeOffset cutoff = _timeProvider.GetUtcNow().Subtract(ttl);
        foreach (KeyValuePair<Guid, DiscoveredPeer> kv in _peers)
        {
            if (kv.Value.LastSeenUtc < cutoff) _peers.TryRemove(kv.Key, out _);
        }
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

    private static void TryJoin(UdpClient c, IPAddress grp) { try { c.JoinMulticastGroup(grp); } catch (SocketException) { } }
    private static async Task TrySend(UdpClient c, byte[] d, IPEndPoint ep, CancellationToken ct) { try { await c.SendAsync(d, ep, ct); } catch (SocketException) { } }

    private static IPAddress? GetPrimaryIpv4() =>
        NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .SelectMany(n => n.GetIPProperties().UnicastAddresses)
            .FirstOrDefault(a => a.Address.AddressFamily == AddressFamily.InterNetwork)?.Address;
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
            if ((Directory.Exists(cur) && new DirectoryInfo(cur).LinkTarget is not null) || (File.Exists(cur) && new FileInfo(cur).LinkTarget is not null))
            {
                throw new InvalidOperationException($"Refusing symlink in path: {cur}");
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
    public Func<string, string, Task<bool>>? ConfirmSasAsync { get; init; }
    public Func<Guid, string, OfferPayload, Task<bool>>? ConfirmOfferAsync { get; init; }
    public Func<byte[], bool>? ValidateQrToken { get; init; }
    public Action<TransferProgressSnapshot>? OnProgress { get; init; }
}

public sealed class TransferClientOptions
{
    public string? ExpectedFingerprintHex { get; init; }
    public byte[]? QrPairToken { get; init; }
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
        return await HandleInboundClientAsync(client, opts, ct).ConfigureAwait(false);
    }

    public async Task<TransferSummary> HandleInboundClientAsync(TcpClient tcpClient, TransferServerOptions opts, CancellationToken ct = default)
    {
        byte[]? peerFp = null;
        using var ssl = new SslStream(tcpClient.GetStream(), false, (_, cert, _, _) =>
        {
            if (cert is null) return false;
            var x = cert as X509Certificate2 ?? new X509Certificate2(cert);
            if (!DeviceIdentity.VerifySelfSignedCertificate(x)) return false;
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

        (FrameHeader h1, byte[] p1) = await ReadFrameAsync(ssl, ct).ConfigureAwait(false);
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
            (FrameHeader hp, byte[] pp) = await ReadFrameAsync(ssl, ct).ConfigureAwait(false);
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

        (FrameHeader ho, byte[] po) = await ReadFrameAsync(ssl, ct).ConfigureAwait(false);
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
        long initialBytes = 0;

        try
        {
            foreach (OfferFileEntry f in offer.Files)
            {
                var mgr = new PartFileManager(opts.ReceiveDirectory, f.RelativePath, offer.TransferId, f.SizeBytes, f.FileSha256);
                PartResumePlan plan = mgr.PrepareStaging();
                staging[f.FileId] = (f, mgr);
                acceptEntries.Add(new AcceptFileEntry(f.FileId, plan.ResumeOffset, plan.PrefixSha256));
                initialBytes += (long)plan.ResumeOffset;
            }

            await WriteFrameAsync(ssl, FrameType.Accept, WirePayloadCodec.EncodeAccept(new AcceptPayload(offer.TransferId, acceptEntries)), ct: ct).ConfigureAwait(false);
            var meter = new ThroughputMeter((long)offer.TotalBytes, initialBytes, timeProvider: _tp);
            string txHex = Convert.ToHexString(offer.TransferId).ToLowerInvariant();
            var outPaths = new List<string>(offer.Files.Count);
            uint verified = 0;

            while (verified < offer.Files.Count)
            {
                (FrameHeader fh, byte[] fp) = await ReadFrameAsync(ssl, ct).ConfigureAwait(false);
                if (fh.Type == FrameType.ChunkData)
                {
                    ChunkDataPayload c = WirePayloadCodec.DecodeChunkData(fp);
                    (OfferFileEntry fo, PartFileManager mgr) = staging[c.FileId];
                    if ((fh.Flags & FrameFlags.TruncatePart) != 0 && c.Offset == 0) mgr.TruncateToZero();
                    bool ok = mgr.VerifyAndWriteChunk(c.Offset, c.Data, c.ChunkSha256);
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
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(host, port, ct).ConfigureAwait(false);

        byte[]? serverFp = null;
        using var ssl = new SslStream(tcp.GetStream(), false, (_, cert, _, _) =>
        {
            if (cert is null) return false;
            var x = cert as X509Certificate2 ?? new X509Certificate2(cert);
            if (!DeviceIdentity.VerifySelfSignedCertificate(x)) return false;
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

        (FrameHeader ha, byte[] pa) = await ReadFrameAsync(ssl, ct).ConfigureAwait(false);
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
            (FrameHeader hpr, byte[] ppr) = await ReadFrameAsync(ssl, ct).ConfigureAwait(false);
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
        (FrameHeader hd, byte[] pd) = await ReadFrameAsync(ssl, ct).ConfigureAwait(false);
        if (hd.Type == FrameType.Decline) throw new OperationCanceledException("Offer declined.");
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
            if (oe.SizeBytes > 0)
            {
                await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                fs.Position = (long)off;
                while (off < oe.SizeBytes)
                {
                    int r = await ReadFullOrEofAsync(fs, chunkBuf.AsMemory(0, (int)Math.Min((ulong)chunkBuf.Length, oe.SizeBytes - off)), ct).ConfigureAwait(false);
                    if (r == 0) break;
                    byte[] data = chunkBuf.AsSpan(0, r).ToArray();
                    byte flags = truncFirst && off == 0 ? FrameFlags.TruncatePart : FrameFlags.None;
                    await WriteFrameAsync(ssl, FrameType.ChunkData, WirePayloadCodec.EncodeChunkData(new ChunkDataPayload(transferId, a.FileId, off, SHA256.HashData(data), data)), flags, ct).ConfigureAwait(false);
                    (FrameHeader hAck, byte[] pAck) = await ReadFrameAsync(ssl, ct).ConfigureAwait(false);
                    if (hAck.Type != FrameType.ChunkAck || WirePayloadCodec.DecodeChunkAck(pAck).Status != ChunkAckStatus.Ok)
                    {
                        throw new InvalidDataException("Chunk rejected by receiver.");
                    }
                    off += (ulong)r;
                    truncFirst = false;
                    meter.RecordBytes(r);
                    opts.OnProgress?.Invoke(meter.CreateSnapshot(txHex, oe.RelativePath));
                }
            }
            await WriteFrameAsync(ssl, FrameType.FileComplete, WirePayloadCodec.EncodeFileComplete(new FileCompletePayload(transferId, a.FileId, oe.SizeBytes, oe.FileSha256)), ct: ct).ConfigureAwait(false);
            (FrameHeader hv, byte[] pv) = await ReadFrameAsync(ssl, ct).ConfigureAwait(false);
            if (hv.Type != FrameType.FileVerified || WirePayloadCodec.DecodeFileVerified(pv).Status != FileVerifyStatus.VerifiedOk)
            {
                throw new InvalidDataException($"Receiver verification failed for {oe.RelativePath}.");
            }
        }

        (FrameHeader hDone, byte[] pDone) = await ReadFrameAsync(ssl, ct).ConfigureAwait(false);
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

    private static async Task<(FrameHeader Header, byte[] Payload)> ReadFrameAsync(Stream s, CancellationToken ct)
    {
        byte[] hdr = new byte[ProtocolConstants.FrameHeaderSize];
        await s.ReadExactlyAsync(hdr, ct).ConfigureAwait(false);
        FrameHeader h = FrameCodec.DecodeHeader(hdr);
        byte[] body = h.PayloadLength == 0 ? Array.Empty<byte>() : new byte[h.PayloadLength];
        if (body.Length > 0) await s.ReadExactlyAsync(body, ct).ConfigureAwait(false);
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

CS_CLI_PROGRAM = r"""using System.Net;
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
"""

CS_INTEGRATION_TESTS = r"""using System.Net;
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
"""

# ---------------------------------------------------------------------------
# Android Kotlin Core (:core-protocol) + Android App Service (:app) + Tests
# ---------------------------------------------------------------------------

ANDROID_SETTINGS_GRADLE_KTS = r"""pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

val hasAndroidSdk = !System.getenv("ANDROID_HOME").isNullOrBlank() ||
    !System.getenv("ANDROID_SDK_ROOT").isNullOrBlank() ||
    file("local.properties").exists()

rootProject.name = "KitDropAndroid"
include(":core-protocol")
if (hasAndroidSdk) {
    include(":app")
}
"""

ANDROID_ROOT_BUILD_GRADLE_KTS = r"""plugins {
    kotlin("jvm") version "2.0.21" apply false
    kotlin("android") version "2.0.21" apply false
    id("com.android.application") version "8.7.3" apply false
}
"""

KOTLIN_PROTOCOL_CONSTANTS = r"""package dev.kitdrop.protocol

object ProtocolConstants {
    const val PROTOCOL_VERSION: Byte = 0x01
    const val DISCOVERY_UDP_PORT: Int = 53318
    const val TRANSFER_TCP_PORT: Int = 53319
    const val MDNS_PORT: Int = 5353
    const val DISCOVERY_IPV4_MULTICAST: String = "239.255.77.77"
    const val DISCOVERY_IPV6_MULTICAST: String = "ff02::4b44"
    const val MDNS_IPV4_MULTICAST: String = "224.0.0.251"
    const val MDNS_SERVICE_TYPE: String = "_kitdrop._tcp.local."
    const val TLS_ALPN: String = "kitdrop/1"

    const val MAX_CHUNK_SIZE: Int = 2 * 1024 * 1024
    const val MAX_FRAME_PAYLOAD: Int = MAX_CHUNK_SIZE + 64 * 1024
    const val IN_FLIGHT_CHUNK_WINDOW: Int = 4
    const val FRAME_HEADER_SIZE: Int = 12
    const val MAX_DISPLAY_NAME_BYTES: Int = 64

    val DISCOVERY_MAGIC: ByteArray = byteArrayOf(0x4B, 0x44, 0x44, 0x31)
    val FRAME_MAGIC: ByteArray = byteArrayOf(0x4B, 0x44)

    const val FLAG_NONE: Byte = 0x00
    const val FLAG_TRUNCATE_PART: Byte = 0x01
    const val DISCOVERY_FLAGS_DEFAULT: Byte = 0x03

    const val PART_SUFFIX: String = ".part"
    const val META_SUFFIX: String = ".part.kdmeta"
    const val EMPTY_SHA256_HEX: String =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
}

enum class TrustStatusCode(val code: Byte) {
    UNTRUSTED(0x00), TRUSTED_VERIFIED(0x01), FINGERPRINT_MISMATCH(0x02);
    companion object {
        fun fromCode(code: Byte): TrustStatusCode = entries.first { it.code == code }
    }
}

enum class PairingMethod(val code: Byte) {
    SAS_6DIGIT(0x01), QR_OOB(0x02);
    companion object {
        fun fromCode(code: Byte): PairingMethod = entries.first { it.code == code }
    }
}

enum class PairingAction(val code: Byte) {
    CONFIRM(0x01), REJECT(0x02);
    companion object {
        fun fromCode(code: Byte): PairingAction = entries.first { it.code == code }
    }
}

enum class PairingResponseStatus(val code: Byte) {
    ACCEPTED(0x01), REJECTED(0x02), EXPIRED(0x03);
    companion object {
        fun fromCode(code: Byte): PairingResponseStatus = entries.first { it.code == code }
    }
}

enum class ChunkAckStatus(val code: Byte) {
    OK(0x00), CHUNK_HASH_MISMATCH(0x01), IO_ERROR(0x02);
    companion object {
        fun fromCode(code: Byte): ChunkAckStatus = entries.first { it.code == code }
    }
}

enum class FileVerifyStatus(val code: Byte) {
    VERIFIED_OK(0x00), SHA256_MISMATCH(0x01), IO_ERROR(0x02);
    companion object {
        fun fromCode(code: Byte): FileVerifyStatus = entries.first { it.code == code }
    }
}
"""

KOTLIN_WIRE_PAYLOADS = r"""package dev.kitdrop.protocol

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CodingErrorAction

data class WireFrame(val header: FrameHeader, val payload: ByteArray)
data class HelloPayload(val version: Byte, val platform: PeerPlatform, val capabilities: Int, val deviceId: ByteArray, val clientNonce: ByteArray, val displayName: String)
data class HelloAckPayload(val version: Byte, val platform: PeerPlatform, val capabilities: Int, val deviceId: ByteArray, val serverNonce: ByteArray, val trustStatus: TrustStatusCode, val displayName: String)
data class PairRequestPayload(val method: PairingMethod, val action: PairingAction, val token: ByteArray)
data class PairResponsePayload(val status: PairingResponseStatus, val reasonCode: Int)
data class OfferFileEntry(val fileId: Int, val sizeBytes: Long, val mtimeUnixMs: Long, val fileSha256: ByteArray, val relativePath: String)
data class OfferPayload(val transferId: ByteArray, val totalBytes: Long, val files: List<OfferFileEntry>)
data class AcceptFileEntry(val fileId: Int, val resumeOffset: Long, val prefixSha256: ByteArray)
data class AcceptPayload(val transferId: ByteArray, val files: List<AcceptFileEntry>)
data class DeclinePayload(val transferId: ByteArray, val reasonCode: Int)
data class ChunkDataPayload(val transferId: ByteArray, val fileId: Int, val offset: Long, val chunkSha256: ByteArray, val data: ByteArray)
data class ChunkAckPayload(val transferId: ByteArray, val fileId: Int, val ackedOffset: Long, val status: ChunkAckStatus)
data class FileCompletePayload(val transferId: ByteArray, val fileId: Int, val totalBytes: Long, val fileSha256: ByteArray)
data class FileVerifiedPayload(val transferId: ByteArray, val fileId: Int, val status: FileVerifyStatus)
data class TransferCompletePayload(val transferId: ByteArray, val verifiedFiles: Int, val failedFiles: Int)

object FrameStreamIo {
    fun writeFrame(output: OutputStream, type: FrameType, payload: ByteArray = ByteArray(0), flags: Byte = ProtocolConstants.FLAG_NONE) {
        output.write(FrameCodec.encodeHeader(FrameHeader(type, flags, payload.size)))
        if (payload.isNotEmpty()) output.write(payload)
        output.flush()
    }

    fun readFrame(input: InputStream): WireFrame {
        val dis = DataInputStream(input)
        val hdrBytes = ByteArray(ProtocolConstants.FRAME_HEADER_SIZE)
        dis.readFully(hdrBytes)
        val hdr = FrameCodec.decodeHeader(hdrBytes)
        val body = ByteArray(hdr.payloadLength)
        if (body.isNotEmpty()) dis.readFully(body)
        return WireFrame(hdr, body)
    }
}

object WirePayloadCodec {
    private fun strictUtf8(bytes: ByteArray): String =
        Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes)).toString()

    fun encodeHello(p: HelloPayload): ByteArray {
        val n = p.displayName.toByteArray(Charsets.UTF_8)
        require(p.deviceId.size == 16 && p.clientNonce.size == 32 && n.size <= ProtocolConstants.MAX_DISPLAY_NAME_BYTES)
        return ByteBuffer.allocate(55 + n.size).order(ByteOrder.BIG_ENDIAN).apply {
            put(p.version); put(p.platform.code); putInt(p.capabilities); put(p.deviceId); put(p.clientNonce); put(n.size.toByte()); put(n)
        }.array()
    }

    fun decodeHello(raw: ByteArray): HelloPayload {
        require(raw.size >= 55)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        val ver = b.get(); val plat = PeerPlatform.fromCode(b.get()); val caps = b.int
        val id = ByteArray(16).also { b.get(it) }; val nonce = ByteArray(32).also { b.get(it) }
        val nLen = b.get().toInt() and 0xFF
        require(nLen <= ProtocolConstants.MAX_DISPLAY_NAME_BYTES && raw.size == 55 + nLen)
        return HelloPayload(ver, plat, caps, id, nonce, strictUtf8(ByteArray(nLen).also { b.get(it) }))
    }

    fun encodeHelloAck(p: HelloAckPayload): ByteArray {
        val n = p.displayName.toByteArray(Charsets.UTF_8)
        require(p.deviceId.size == 16 && p.serverNonce.size == 32 && n.size <= ProtocolConstants.MAX_DISPLAY_NAME_BYTES)
        return ByteBuffer.allocate(56 + n.size).order(ByteOrder.BIG_ENDIAN).apply {
            put(p.version); put(p.platform.code); putInt(p.capabilities); put(p.deviceId); put(p.serverNonce); put(p.trustStatus.code); put(n.size.toByte()); put(n)
        }.array()
    }

    fun decodeHelloAck(raw: ByteArray): HelloAckPayload {
        require(raw.size >= 56)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        val ver = b.get(); val plat = PeerPlatform.fromCode(b.get()); val caps = b.int
        val id = ByteArray(16).also { b.get(it) }; val nonce = ByteArray(32).also { b.get(it) }
        val trust = TrustStatusCode.fromCode(b.get()); val nLen = b.get().toInt() and 0xFF
        require(nLen <= ProtocolConstants.MAX_DISPLAY_NAME_BYTES && raw.size == 56 + nLen)
        return HelloAckPayload(ver, plat, caps, id, nonce, trust, strictUtf8(ByteArray(nLen).also { b.get(it) }))
    }

    fun encodePairRequest(p: PairRequestPayload): ByteArray =
        ByteBuffer.allocate(3 + p.token.size).apply { put(p.method.code); put(p.action.code); put(p.token.size.toByte()); put(p.token) }.array()

    fun decodePairRequest(raw: ByteArray): PairRequestPayload {
        require(raw.size >= 3)
        val len = raw[2].toInt() and 0xFF
        require(raw.size == 3 + len)
        return PairRequestPayload(PairingMethod.fromCode(raw[0]), PairingAction.fromCode(raw[1]), raw.copyOfRange(3, raw.size))
    }

    fun encodePairResponse(p: PairResponsePayload): ByteArray =
        ByteBuffer.allocate(3).order(ByteOrder.BIG_ENDIAN).apply { put(p.status.code); putShort(p.reasonCode.toShort()) }.array()

    fun decodePairResponse(raw: ByteArray): PairResponsePayload {
        require(raw.size == 3)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        return PairResponsePayload(PairingResponseStatus.fromCode(b.get()), b.short.toInt() and 0xFFFF)
    }

    fun encodeOffer(p: OfferPayload): ByteArray {
        require(p.transferId.size == 16)
        val baos = ByteArrayOutputStream()
        baos.write(p.transferId)
        baos.write(ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN).putLong(p.totalBytes).putInt(p.files.size).array())
        for (f in p.files) {
            val pb = PathSanitizer.validateRelativePath(f.relativePath).toByteArray(Charsets.UTF_8)
            baos.write(ByteBuffer.allocate(54 + pb.size).order(ByteOrder.BIG_ENDIAN).apply {
                putInt(f.fileId); putLong(f.sizeBytes); putLong(f.mtimeUnixMs); put(f.fileSha256); putShort(pb.size.toShort()); put(pb)
            }.array())
        }
        return baos.toByteArray()
    }

    fun decodeOffer(raw: ByteArray): OfferPayload {
        require(raw.size >= 28)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        val tid = ByteArray(16).also { b.get(it) }; val total = b.long; val count = b.int
        require(count in 0..10_000)
        val list = ArrayList<OfferFileEntry>(count)
        repeat(count) {
            val fid = b.int; val sz = b.long; val mt = b.long; val sha = ByteArray(32).also { b.get(it) }
            val pLen = b.short.toInt() and 0xFFFF
            val path = PathSanitizer.validateRelativePath(strictUtf8(ByteArray(pLen).also { b.get(it) }))
            list.add(OfferFileEntry(fid, sz, mt, sha, path))
        }
        require(b.remaining() == 0)
        return OfferPayload(tid, total, list)
    }

    fun encodeAccept(p: AcceptPayload): ByteArray =
        ByteBuffer.allocate(20 + p.files.size * 44).order(ByteOrder.BIG_ENDIAN).apply {
            put(p.transferId); putInt(p.files.size)
            for (f in p.files) { putInt(f.fileId); putLong(f.resumeOffset); put(f.prefixSha256) }
        }.array()

    fun decodeAccept(raw: ByteArray): AcceptPayload {
        require(raw.size >= 20)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        val tid = ByteArray(16).also { b.get(it) }; val count = b.int
        require(count in 0..10_000 && raw.size == 20 + count * 44)
        return AcceptPayload(tid, List(count) { AcceptFileEntry(b.int, b.long, ByteArray(32).also { b.get(it) }) })
    }

    fun encodeDecline(p: DeclinePayload): ByteArray =
        ByteBuffer.allocate(18).order(ByteOrder.BIG_ENDIAN).apply { put(p.transferId); putShort(p.reasonCode.toShort()) }.array()

    fun encodeChunkData(p: ChunkDataPayload): ByteArray =
        ByteBuffer.allocate(64 + p.data.size).order(ByteOrder.BIG_ENDIAN).apply {
            put(p.transferId); putInt(p.fileId); putLong(p.offset); putInt(p.data.size); put(p.chunkSha256); put(p.data)
        }.array()

    fun decodeChunkData(raw: ByteArray): ChunkDataPayload {
        require(raw.size >= 65)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        val tid = ByteArray(16).also { b.get(it) }; val fid = b.int; val off = b.long; val len = b.int
        require(len in 1..ProtocolConstants.MAX_CHUNK_SIZE && raw.size == 64 + len)
        return ChunkDataPayload(tid, fid, off, ByteArray(32).also { b.get(it) }, ByteArray(len).also { b.get(it) })
    }

    fun encodeChunkAck(p: ChunkAckPayload): ByteArray =
        ByteBuffer.allocate(29).order(ByteOrder.BIG_ENDIAN).apply { put(p.transferId); putInt(p.fileId); putLong(p.ackedOffset); put(p.status.code) }.array()

    fun decodeChunkAck(raw: ByteArray): ChunkAckPayload {
        require(raw.size == 29)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        return ChunkAckPayload(ByteArray(16).also { b.get(it) }, b.int, b.long, ChunkAckStatus.fromCode(b.get()))
    }

    fun encodeFileComplete(p: FileCompletePayload): ByteArray =
        ByteBuffer.allocate(60).order(ByteOrder.BIG_ENDIAN).apply { put(p.transferId); putInt(p.fileId); putLong(p.totalBytes); put(p.fileSha256) }.array()

    fun decodeFileComplete(raw: ByteArray): FileCompletePayload {
        require(raw.size == 60)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        return FileCompletePayload(ByteArray(16).also { b.get(it) }, b.int, b.long, ByteArray(32).also { b.get(it) })
    }

    fun encodeFileVerified(p: FileVerifiedPayload): ByteArray =
        ByteBuffer.allocate(21).order(ByteOrder.BIG_ENDIAN).apply { put(p.transferId); putInt(p.fileId); put(p.status.code) }.array()

    fun decodeFileVerified(raw: ByteArray): FileVerifiedPayload {
        require(raw.size == 21)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        return FileVerifiedPayload(ByteArray(16).also { b.get(it) }, b.int, FileVerifyStatus.fromCode(b.get()))
    }

    fun encodeTransferComplete(p: TransferCompletePayload): ByteArray =
        ByteBuffer.allocate(24).order(ByteOrder.BIG_ENDIAN).apply { put(p.transferId); putInt(p.verifiedFiles); putInt(p.failedFiles) }.array()

    fun decodeTransferComplete(raw: ByteArray): TransferCompletePayload {
        require(raw.size == 24)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        return TransferCompletePayload(ByteArray(16).also { b.get(it) }, b.int, b.int)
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

    fun createMutualTls13Context(onPeerCertificate: (X509Certificate, ByteArray) -> Unit): SSLContext {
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
                c[0].checkValidity()
                c[0].verify(c[0].publicKey)
                onPeerCertificate(c[0], computeSpkiSha256(c[0]))
            }
        }
        return SSLContext.getInstance("TLSv1.3").apply { init(kmf.keyManagers, arrayOf<TrustManager>(tm), SecureRandom()) }
    }

    companion object {
        fun createEphemeral(displayName: String = "KitDrop-Android"): DeviceIdentity {
            val id = UUID.randomUUID()
            val kp = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1"), SecureRandom()) }.generateKeyPair()
            return DeviceIdentity(id, displayName, kp, SelfSignedX509Generator.generate(kp, id))
        }

        fun computeSpkiSha256(certificate: X509Certificate): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(certificate.publicKey.encoded)
    }
}

internal object SelfSignedX509Generator {
    fun generate(keyPair: KeyPair, deviceId: UUID): X509Certificate {
        val now = System.currentTimeMillis()
        val serial = ByteArray(16).also { SecureRandom().nextBytes(it) }
        serial[0] = ((serial[0].toInt() and 0x7F) or 0x01).toByte()
        val shortId = deviceId.toString().replace("-", "").take(8)
        val cn = der(0x30, der(0x31, der(0x30, derOid(2, 5, 4, 3), der(0x0C, "KitDrop-$shortId".toByteArray()))))
        val alg = der(0x30, derOid(1, 2, 840, 10045, 4, 3, 2))
        val valSeq = der(0x30, utc(Date(now - 300_000L)), utc(Date(now + 315_360_000_000L)))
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

class TrustStore(private val clockMs: () -> Long = { System.currentTimeMillis() }) {
    private val map = LinkedHashMap<UUID, TrustEntry>()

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
        val entry = TrustEntry(deviceId, displayName, norm, verifiedVia, policy, if (policy == AutoAcceptPolicy.SESSION_ONLY) clockMs() + sessionDurationMs else null)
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
                val ok = e.sessionExpiryEpochMs != null && clockMs() <= e.sessionExpiryEpochMs
                if (!ok) map[deviceId] = e.copy(autoAcceptPolicy = AutoAcceptPolicy.ALWAYS_ASK, sessionExpiryEpochMs = null)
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

KOTLIN_MDNS_AND_DISCOVERY = r"""package dev.kitdrop.protocol

import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID

data class MdnsAnnouncement(
    val deviceId: UUID,
    val fingerprintHex: String,
    val platform: String,
    val displayName: String,
    val port: Int,
    val address: InetAddress,
)

object MdnsCodec {
    fun encodeServiceAnnouncement(a: MdnsAnnouncement, ttlSeconds: Long = 120): ByteArray {
        val shortId = a.deviceId.toString().replace("-", "").take(8)
        val label = a.displayName.map { if (it.isLetterOrDigit() || it == '-') it else '-' }.joinToString("").trim('-').ifEmpty { "kitdrop" }
        val instFqdn = "${label.take(40)}-$shortId.${ProtocolConstants.MDNS_SERVICE_TYPE}"
        val hostFqdn = "kitdrop-$shortId.local."

        val out = ByteArrayOutputStream()
        out.write(ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN).putShort(0).putShort(0x8400.toShort()).putShort(0).putShort(4).putShort(0).putShort(0).array())
        writeRecord(out, ProtocolConstants.MDNS_SERVICE_TYPE, 0x000C, 0x0001, ttlSeconds, encodeName(instFqdn))
        writeRecord(out, instFqdn, 0x0021, 0x8001, ttlSeconds, encodeSrv(a.port, hostFqdn))
        writeRecord(out, instFqdn, 0x0010, 0x8001, ttlSeconds, encodeTxt(listOf("v=1", "id=${a.deviceId}", "fp=${a.fingerprintHex.lowercase()}", "platform=${a.platform}", "name=${a.displayName}", "port=${a.port}")))
        val ipBytes = a.address.address.let { if (it.size == 4) it else byteArrayOf(127, 0, 0, 1) }
        writeRecord(out, hostFqdn, 0x0001, 0x8001, ttlSeconds, ipBytes)
        return out.toByteArray()
    }

    fun tryDecodeAnnouncement(packet: ByteArray, fallbackAddr: InetAddress): MdnsAnnouncement? {
        if (packet.size < 12) return null
        val buf = ByteBuffer.wrap(packet).order(ByteOrder.BIG_ENDIAN)
        buf.short
        val flags = buf.short.toInt() and 0xFFFF
        if ((flags and 0x8000) == 0) return null
        val qCount = buf.short.toInt() and 0xFFFF
        val rrCount = (buf.short.toInt() and 0xFFFF) + (buf.short.toInt() and 0xFFFF) + (buf.short.toInt() and 0xFFFF)
        if (rrCount > 64) return null

        var offset = 12
        repeat(qCount) {
            val next = readName(packet, offset) ?: return null
            offset = next.second + 4
            if (offset > packet.size) return null
        }

        var port = 0
        var address: InetAddress? = null
        val txt = LinkedHashMap<String, String>()

        repeat(rrCount) {
            val namePair = readName(packet, offset) ?: return null
            val rrName = namePair.first
            offset = namePair.second
            if (offset + 10 > packet.size) return null
            val rrType = ((packet[offset].toInt() and 0xFF) shl 8) or (packet[offset + 1].toInt() and 0xFF)
            val rdLen = ((packet[offset + 8].toInt() and 0xFF) shl 8) or (packet[offset + 9].toInt() and 0xFF)
            offset += 10
            if (offset + rdLen > packet.size) return null

            if (rrType == 0x0021 && rdLen >= 6 && rrName.endsWith(ProtocolConstants.MDNS_SERVICE_TYPE, true)) {
                port = ((packet[offset + 4].toInt() and 0xFF) shl 8) or (packet[offset + 5].toInt() and 0xFF)
            } else if (rrType == 0x0010 && rrName.endsWith(ProtocolConstants.MDNS_SERVICE_TYPE, true)) {
                var p = offset
                val end = offset + rdLen
                while (p < end) {
                    val l = packet[p++].toInt() and 0xFF
                    if (p + l > end) break
                    val kv = String(packet, p, l, Charsets.UTF_8)
                    p += l
                    val eq = kv.indexOf('=')
                    if (eq > 0) txt[kv.substring(0, eq)] = kv.substring(eq + 1)
                }
            } else if (rrType == 0x0001 && rdLen == 4) {
                address = InetAddress.getByAddress(packet.copyOfRange(offset, offset + 4))
            }
            offset += rdLen
        }

        if (txt["v"] != "1") return null
        val id = runCatching { UUID.fromString(txt["id"] ?: "") }.getOrNull() ?: return null
        val fp = txt["fp"]?.lowercase()?.takeIf { it.length == 64 } ?: return null
        val resolvedPort = if (port != 0) port else (txt["port"]?.toIntOrNull() ?: ProtocolConstants.TRANSFER_TCP_PORT)
        return MdnsAnnouncement(id, fp, txt["platform"] ?: "unknown", txt["name"] ?: "KitDrop Peer", resolvedPort, address ?: fallbackAddr)
    }

    private fun writeRecord(out: ByteArrayOutputStream, name: String, type: Int, cls: Int, ttl: Long, data: ByteArray) {
        out.write(encodeName(name))
        out.write(ByteBuffer.allocate(10).order(ByteOrder.BIG_ENDIAN).putShort(type.toShort()).putShort(cls.toShort()).putInt(ttl.toInt()).putShort(data.size.toShort()).array())
        out.write(data)
    }

    private fun encodeName(fqdn: String): ByteArray {
        val out = ByteArrayOutputStream()
        for (lbl in fqdn.trimEnd('.').split('.').filter { it.isNotEmpty() }) {
            val b = lbl.toByteArray(Charsets.UTF_8)
            val l = minOf(b.size, 63)
            out.write(l); out.write(b, 0, l)
        }
        out.write(0)
        return out.toByteArray()
    }

    private fun encodeSrv(port: Int, target: String): ByteArray =
        ByteArrayOutputStream().apply {
            write(ByteBuffer.allocate(6).order(ByteOrder.BIG_ENDIAN).putShort(0).putShort(0).putShort(port.toShort()).array())
            write(encodeName(target))
        }.toByteArray()

    private fun encodeTxt(entries: List<String>): ByteArray =
        ByteArrayOutputStream().apply {
            for (e in entries) {
                val b = e.toByteArray(Charsets.UTF_8)
                val l = minOf(b.size, 255)
                write(l); write(b, 0, l)
            }
        }.toByteArray()

    private fun readName(packet: ByteArray, startOffset: Int): Pair<String, Int>? {
        val sb = StringBuilder()
        var cur = startOffset
        var jumpedEnd = -1
        var steps = 0
        while (cur < packet.size && ++steps <= 64) {
            val len = packet[cur].toInt() and 0xFF
            if (len == 0) {
                cur++
                return sb.toString() to (if (jumpedEnd < 0) cur else jumpedEnd)
            }
            if ((len and 0xC0) == 0xC0) {
                if (cur + 1 >= packet.size) return null
                val ptr = ((len and 0x3F) shl 8) or (packet[cur + 1].toInt() and 0xFF)
                if (ptr >= packet.size) return null
                if (jumpedEnd < 0) jumpedEnd = cur + 2
                cur = ptr
                continue
            }
            if ((len and 0xC0) != 0) return null
            cur++
            if (cur + len > packet.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(packet, cur, len, Charsets.UTF_8))
            cur += len
        }
        return null
    }
}
"""

KOTLIN_TRANSFER_ENGINE = r"""package dev.kitdrop.protocol

import java.io.File
import java.io.FileInputStream
import java.io.InputStream
import java.io.RandomAccessFile
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Properties
import java.util.UUID
import javax.net.ssl.SSLServerSocket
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
        val ssl = (ctx.socketFactory.createSocket(rawClient, rawClient.inetAddress.hostAddress, rawClient.port, true) as SSLSocket).apply {
            useClientMode = false
            needClientAuth = true
            enabledProtocols = arrayOf("TLSv1.3")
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
                            val ok = mgr.verifyAndWriteChunk(c.offset, c.data, c.chunkSha256)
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
            for (a in accept.files) {
                val (src, oe) = sourceMap.getValue(a.fileId)
                var (off, truncFirst) = plan.getValue(a.fileId)
                if (oe.sizeBytes > 0L) {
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
                        while (off < oe.sizeBytes) {
                            val maxRead = minOf(buf.size.toLong(), oe.sizeBytes - off).toInt()
                            var read = 0
                            while (read < maxRead) {
                                val r = stream.read(buf, read, maxRead - read)
                                if (r <= 0) break
                                read += r
                            }
                            if (read == 0) break
                            val chunk = buf.copyOf(read)
                            val chunkSha = MessageDigest.getInstance("SHA-256").digest(chunk)
                            val flags = if (truncFirst && off == 0L) ProtocolConstants.FLAG_TRUNCATE_PART else ProtocolConstants.FLAG_NONE
                            FrameStreamIo.writeFrame(output, FrameType.CHUNK_DATA, WirePayloadCodec.encodeChunkData(ChunkDataPayload(tid, a.fileId, off, chunkSha, chunk)), flags)
                            val ackChunk = WirePayloadCodec.decodeChunkAck(FrameStreamIo.readFrame(input).payload)
                            if (ackChunk.status != ChunkAckStatus.OK) error("Receiver rejected chunk.")
                            off += read
                            truncFirst = false
                            meter.recordBytes(read.toLong())
                            onProgress(meter.snapshot(txHex, oe.relativePath))
                        }
                    }
                }
                FrameStreamIo.writeFrame(output, FrameType.FILE_COMPLETE, WirePayloadCodec.encodeFileComplete(FileCompletePayload(tid, a.fileId, oe.sizeBytes, oe.fileSha256)))
                val fv = WirePayloadCodec.decodeFileVerified(FrameStreamIo.readFrame(input).payload)
                if (fv.status != FileVerifyStatus.VERIFIED_OK) error("Receiver verification failed for ${oe.relativePath}")
            }

            val done = WirePayloadCodec.decodeTransferComplete(FrameStreamIo.readFrame(input).payload)
            return TransferSummary(bytesToUuid(tid), ack.displayName, done.verifiedFiles, totalBytes, meter.bytesPerSecond(), emptyList())
        }
    }
}
"""

KOTLIN_TRANSFER_INTEGRATION_TEST = r"""package dev.kitdrop.protocol

import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.Executors
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class TransferIntegrationTest {
    @Test
    fun `tls 1_3 loopback multi-chunk transfer and sha256 verification succeed`() {
        val tmp = Files.createTempDirectory("kitdrop_kt_e2e_").toFile()
        val srcDir = File(tmp, "src").apply { mkdirs() }
        val rxDir = File(tmp, "rx").apply { mkdirs() }
        try {
            val largeData = ByteArray(ProtocolConstants.MAX_CHUNK_SIZE * 2 + 32_768).also { SecureRandom().nextBytes(it) }
            val largeFile = File(srcDir, "movie.bin").apply { writeBytes(largeData) }
            val emptyFile = File(srcDir, "empty.txt").apply { writeBytes(ByteArray(0)) }

            val senderId = DeviceIdentity.createEphemeral("Sender-Android")
            val receiverId = DeviceIdentity.createEphemeral("Receiver-Android")
            val ss = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
            val pool = Executors.newSingleThreadExecutor()
            var rxSas: String? = null
            var txSas: String? = null

            val rxFuture = pool.submit<TransferSummary> {
                TransferEngine(receiverId, TrustStore()).acceptSingleSession(
                    rxDir,
                    ss,
                    defaultPolicy = AutoAcceptPolicy.TRUSTED_PEERS,
                    confirmSas = { _, sas -> rxSas = sas; true },
                    confirmOffer = { _, _, _ -> true },
                )
            }

            val txSummary = TransferEngine(senderId, TrustStore()).sendFiles(
                InetAddress.getLoopbackAddress().hostAddress,
                ss.localPort,
                listOf(
                    FilePayloadSource(largeFile, "media/movie.bin"),
                    FilePayloadSource(emptyFile, "empty.txt"),
                ),
                confirmSas = { _, sas -> txSas = sas; true },
            )
            val rxSummary = rxFuture.get()
            ss.close()
            pool.shutdown()

            assertNotNull(txSas)
            assertEquals(txSas, rxSas)
            assertEquals(2, txSummary.filesCompleted)
            assertEquals(2, rxSummary.filesCompleted)
            assertContentEquals(largeData, File(rxDir, "media/movie.bin").readBytes())
            assertEquals(0, File(rxDir, "empty.txt").readBytes().size)
            assertFalse(File(rxDir, "media/movie.bin.part").exists())
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun `part staging resume skips verified prefix chunk`() {
        val tmp = Files.createTempDirectory("kitdrop_kt_resume_").toFile()
        val srcDir = File(tmp, "src").apply { mkdirs() }
        val rxDir = File(tmp, "rx").apply { mkdirs() }
        try {
            val payload = ByteArray(ProtocolConstants.MAX_CHUNK_SIZE * 2 + 2048).also { SecureRandom().nextBytes(it) }
            val srcFile = File(srcDir, "pack.bin").apply { writeBytes(payload) }
            val fileSha = MessageDigest.getInstance("SHA-256").digest(payload)

            PartStagingManager(rxDir, "pack.bin", payload.size.toLong(), fileSha).use { seed ->
                seed.prepareStaging()
                val chunk1 = payload.copyOfRange(0, ProtocolConstants.MAX_CHUNK_SIZE)
                assertTrue(seed.verifyAndWriteChunk(0L, chunk1, MessageDigest.getInstance("SHA-256").digest(chunk1)))
            }

            val senderId = DeviceIdentity.createEphemeral("S")
            val receiverId = DeviceIdentity.createEphemeral("R")
            val sTrust = TrustStore().apply { pinPeer(receiverId.deviceId, "R", receiverId.fingerprintHex, "qr", AutoAcceptPolicy.TRUSTED_PEERS) }
            val rTrust = TrustStore().apply { pinPeer(senderId.deviceId, "S", senderId.fingerprintHex, "qr", AutoAcceptPolicy.TRUSTED_PEERS) }

            val ss = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
            val pool = Executors.newSingleThreadExecutor()
            val rxFuture = pool.submit<TransferSummary> { TransferEngine(receiverId, rTrust).acceptSingleSession(rxDir, ss) }

            var chunkEvents = 0
            TransferEngine(senderId, sTrust).sendFiles(
                InetAddress.getLoopbackAddress().hostAddress,
                ss.localPort,
                listOf(FilePayloadSource(srcFile, "pack.bin")),
                onProgress = { chunkEvents++ },
            )
            rxFuture.get()
            ss.close()
            pool.shutdown()

            assertEquals(2, chunkEvents)
            assertContentEquals(payload, File(rxDir, "pack.bin").readBytes())
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun `trust store blocks fingerprint mismatch and expires session policy`() {
        var now = 1_000_000L
        val trust = TrustStore { now }
        val id = DeviceIdentity.createEphemeral("Device")
        val fpA = "a".repeat(64)
        val fpB = "b".repeat(64)

        trust.pinPeer(id.deviceId, "Device", fpA, "sas", AutoAcceptPolicy.SESSION_ONLY, sessionDurationMs = 5_000L)
        assertEquals(TrustEvaluation.FINGERPRINT_MISMATCH, trust.evaluatePeer(id.deviceId, fpB))
        assertFailsWith<SecurityException> { trust.pinPeer(id.deviceId, "Device", fpB, "sas") }
        assertTrue(trust.shouldAutoAccept(id.deviceId, fpA))
        now += 6_000L
        assertFalse(trust.shouldAutoAccept(id.deviceId, fpA))
    }

    @Test
    fun `mdns codec qr uri and throughput meter work`() {
        val id = DeviceIdentity.createEphemeral("Pixel-8")
        val token = ByteArray(16) { it.toByte() }
        val parsed = QrPairingPayload.parse(id.buildQrPairingUri("192.168.1.42", 53319, token))
        assertEquals(id.deviceId, parsed.deviceId)
        assertContentEquals(token, parsed.pairToken)

        val pkt = MdnsCodec.encodeServiceAnnouncement(
            MdnsAnnouncement(id.deviceId, id.fingerprintHex, "android", "Pixel-8", 53319, InetAddress.getByName("192.168.1.42")),
        )
        val dec = MdnsCodec.tryDecodeAnnouncement(pkt, InetAddress.getLoopbackAddress())
        assertNotNull(dec)
        assertEquals(id.deviceId, dec.deviceId)

        var clockNs = 0L
        val meter = ThroughputMeter(10_000_000L, nanoClock = { clockNs })
        clockNs += 1_000_000_000L
        meter.recordBytes(2_000_000L)
        clockNs += 1_000_000_000L
        meter.recordBytes(2_000_000L)
        assertTrue(meter.bytesPerSecond() > 1_900_000.0)
        assertNotNull(meter.estimatedRemainingSeconds())
    }
}
"""

ANDROID_APP_BUILD_GRADLE_KTS = r"""plugins {
    id("com.android.application")
    kotlin("android")
}

android {
    namespace = "dev.kitdrop.android"
    compileSdk = 34

    defaultConfig {
        applicationId = "dev.kitdrop.android"
        minSdk = 26
        targetSdk = 34
        versionCode = 1
        versionName = "0.1.0"
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    implementation(project(":core-protocol"))
    testImplementation("junit:junit:4.13.2")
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

    <application
        android:allowBackup="false"
        android:label="@string/app_name">

        <service
            android:name=".service.TransferForegroundService"
            android:exported="false"
            android:foregroundServiceType="dataSync" />
    </application>
</manifest>
"""

ANDROID_STRINGS_XML = r"""<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">KitDrop</string>
</resources>
"""

ANDROID_CONTENT_RESOLVER_SOURCE = r"""package dev.kitdrop.android.io

import android.content.ContentResolver
import android.net.Uri
import android.provider.OpenableColumns
import dev.kitdrop.protocol.PathSanitizer
import dev.kitdrop.protocol.PayloadSource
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
        relativePath = PathSanitizer.validateRelativePath(queriedName)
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
                        name = sanitizeLeafName(cursor.getString(nameIdx), fallbackName)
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
        fun sanitizeLeafName(rawName: String?, fallback: String): String {
            val trimmed = rawName?.trim()?.replace('\\', '/')?.substringAfterLast('/') ?: ""
            return if (trimmed.isEmpty()) fallback else trimmed
        }
    }
}
"""

ANDROID_LOCK_MANAGER = r"""package dev.kitdrop.android.service

import android.content.Context
import android.net.wifi.WifiManager
import android.os.Build
import android.os.PowerManager

interface TransferLockBackend {
    fun acquireWifiLock()
    fun releaseWifiLock()
    fun acquireWakeLock(timeoutMs: Long)
    fun releaseWakeLock()
    fun acquireMulticastLock()
    fun releaseMulticastLock()
}

class AndroidTransferLockBackend(context: Context) : TransferLockBackend {
    private val appContext = context.applicationContext
    private val wifiManager = appContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
    private val powerManager = appContext.getSystemService(Context.POWER_SERVICE) as PowerManager

    private val wifiLock: WifiManager.WifiLock by lazy {
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            WifiManager.WIFI_MODE_FULL_LOW_LATENCY
        } else {
            @Suppress("DEPRECATION")
            WifiManager.WIFI_MODE_FULL_HIGH_PERF
        }
        wifiManager.createWifiLock(mode, "KitDrop:TransferWifiLock").apply { setReferenceCounted(false) }
    }

    private val multicastLock: WifiManager.MulticastLock by lazy {
        wifiManager.createMulticastLock("KitDrop:DiscoveryMulticastLock").apply { setReferenceCounted(false) }
    }

    private val wakeLock: PowerManager.WakeLock by lazy {
        powerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "KitDrop:TransferWakeLock").apply {
            setReferenceCounted(false)
        }
    }

    override fun acquireWifiLock() {
        if (!wifiLock.isHeld) wifiLock.acquire()
    }

    override fun releaseWifiLock() {
        if (wifiLock.isHeld) wifiLock.release()
    }

    override fun acquireWakeLock(timeoutMs: Long) {
        if (!wakeLock.isHeld) wakeLock.acquire(timeoutMs)
    }

    override fun releaseWakeLock() {
        if (wakeLock.isHeld) wakeLock.release()
    }

    override fun acquireMulticastLock() {
        if (!multicastLock.isHeld) multicastLock.acquire()
    }

    override fun releaseMulticastLock() {
        if (multicastLock.isHeld) multicastLock.release()
    }
}

class TransferLockCoordinator(
    private val backend: TransferLockBackend,
    private val wakeTimeoutMs: Long = 60L * 60L * 1000L,
) {
    private var activeTransfers = 0
    private var discoveryActive = false

    @Synchronized
    fun beginTransfer(): Int {
        if (activeTransfers == 0) {
            backend.acquireWifiLock()
            backend.acquireWakeLock(wakeTimeoutMs)
        }
        activeTransfers++
        return activeTransfers
    }

    @Synchronized
    fun endTransfer(): Int {
        if (activeTransfers == 0) return 0
        activeTransfers--
        if (activeTransfers == 0) {
            backend.releaseWakeLock()
            backend.releaseWifiLock()
        }
        return activeTransfers
    }

    @Synchronized
    fun setDiscoveryEnabled(enabled: Boolean) {
        if (enabled && !discoveryActive) {
            backend.acquireMulticastLock()
            discoveryActive = true
        } else if (!enabled && discoveryActive) {
            backend.releaseMulticastLock()
            discoveryActive = false
        }
    }

    @Synchronized
    fun releaseAll() {
        if (activeTransfers > 0) {
            activeTransfers = 0
            backend.releaseWakeLock()
            backend.releaseWifiLock()
        }
        if (discoveryActive) {
            discoveryActive = false
            backend.releaseMulticastLock()
        }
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
    private lateinit var notificationManager: NotificationManager
    private lateinit var identity: DeviceIdentity
    private val trustStore = TrustStore()
    @Volatile
    private var receiverSocket: ServerSocket? = null

    override fun onCreate() {
        super.onCreate()
        notificationManager = getSystemService(NotificationManager::class.java)
        lockCoordinator = TransferLockCoordinator(AndroidTransferLockBackend(this))
        identity = DeviceIdentity.createEphemeral(Build.MODEL ?: "Android")
        ensureChannel()
    }

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START_RECEIVER -> {
                val port = intent.getIntExtra(EXTRA_PORT, ProtocolConstants.TRANSFER_TCP_PORT)
                startReceiverLoop(port)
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
            }
            ACTION_STOP -> {
                stopReceiverAndService()
            }
        }
        return START_NOT_STICKY
    }

    fun startReceiverLoop(port: Int = ProtocolConstants.TRANSFER_TCP_PORT) {
        if (receiverSocket != null) return
        promoteForeground("KitDrop ready", "Listening on TLS 1.3 port $port", progressPercent = null)
        lockCoordinator.setDiscoveryEnabled(true)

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
        lockCoordinator.releaseAll()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        runCatching { receiverSocket?.close() }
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

ANDROID_SERVICE_TEST = r"""package dev.kitdrop.android

import dev.kitdrop.android.io.ContentResolverPayloadSource
import dev.kitdrop.android.service.TransferLockBackend
import dev.kitdrop.android.service.TransferLockCoordinator
import dev.kitdrop.android.service.TransferNotificationFormatter
import dev.kitdrop.protocol.PathSanitizer
import dev.kitdrop.protocol.TransferProgressSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

private class FakeLockBackend : TransferLockBackend {
    var wifiAcquireCalls = 0
    var wifiReleaseCalls = 0
    var wakeAcquireCalls = 0
    var wakeReleaseCalls = 0
    var multicastAcquireCalls = 0
    var multicastReleaseCalls = 0

    override fun acquireWifiLock() { wifiAcquireCalls++ }
    override fun releaseWifiLock() { wifiReleaseCalls++ }
    override fun acquireWakeLock(timeoutMs: Long) { wakeAcquireCalls++ }
    override fun releaseWakeLock() { wakeReleaseCalls++ }
    override fun acquireMulticastLock() { multicastAcquireCalls++ }
    override fun releaseMulticastLock() { multicastReleaseCalls++ }
}

class TransferServiceTest {
    @Test
    fun lockCoordinatorRefCountsNestedTransfersAndReleasesCleanly() {
        val backend = FakeLockBackend()
        val coordinator = TransferLockCoordinator(backend)

        assertEquals(1, coordinator.beginTransfer())
        assertEquals(2, coordinator.beginTransfer())
        assertEquals(1, backend.wifiAcquireCalls)
        assertEquals(1, backend.wakeAcquireCalls)

        assertEquals(1, coordinator.endTransfer())
        assertEquals(0, backend.wifiReleaseCalls)
        assertEquals(0, backend.wakeReleaseCalls)

        assertEquals(0, coordinator.endTransfer())
        assertEquals(1, backend.wifiReleaseCalls)
        assertEquals(1, backend.wakeReleaseCalls)

        assertEquals(0, coordinator.endTransfer())
        assertEquals(1, backend.wifiReleaseCalls)

        coordinator.setDiscoveryEnabled(true)
        coordinator.setDiscoveryEnabled(true)
        assertEquals(1, backend.multicastAcquireCalls)
        coordinator.releaseAll()
        assertEquals(1, backend.multicastReleaseCalls)
    }

    @Test
    fun notificationFormatterRendersAsciiProgressRateAndEta() {
        val snap = TransferProgressSnapshot(
            transferId = "abc",
            currentFile = "photo.jpg",
            bytesCompleted = 5_242_880L,
            totalBytes = 10_485_760L,
            fraction = 0.5,
            bytesPerSecond = 2.0 * 1024.0 * 1024.0,
            estimatedRemainingSeconds = 65L,
        )
        val text = TransferNotificationFormatter.formatStatusText(snap)
        assertTrue(text.contains("photo.jpg"))
        assertTrue(text.contains("50.0%"))
        assertTrue(text.contains("2.00 MiB/s"))
        assertTrue(text.contains("ETA 01:05"))
        assertFalse(text.any { it.code > 127 })
    }

    @Test
    fun contentResolverLeafNameSanitizesDirectoriesBeforePathValidation() {
        val leaf = ContentResolverPayloadSource.sanitizeLeafName("C:\\fakepath\\clip.mp4", "fallback.bin")
        assertEquals("clip.mp4", PathSanitizer.validateRelativePath(leaf))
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


def write_step3_files(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    for rel_dir in MONOREPO_DIRS:
        dir_path = safe_child_path(repo_dir, rel_dir)
        if dir_path.exists() and not dir_path.is_dir():
            raise ValueError(f"Expected directory at {dir_path}, found non-directory.")
        dir_path.mkdir(parents=True, exist_ok=True)

    managed_files: tuple[tuple[str, str], ...] = (
        ("windows/KitDrop.sln", WINDOWS_SLN),
        ("windows/src/KitDrop.Core/KitDrop.Core.csproj", WINDOWS_CORE_CSPROJ),
        ("windows/src/KitDrop.Core/Protocol/ProtocolConstants.cs", CS_PROTOCOL_CONSTANTS),
        ("windows/src/KitDrop.Core/Protocol/WirePayloads.cs", CS_WIRE_PAYLOADS),
        ("windows/src/KitDrop.Core/Security/DeviceIdentity.cs", CS_DEVICE_IDENTITY),
        ("windows/src/KitDrop.Core/Security/TrustStore.cs", CS_TRUST_STORE),
        ("windows/src/KitDrop.Core/Discovery/LanDiscoveryService.cs", CS_MDNS_AND_DISCOVERY),
        ("windows/src/KitDrop.Core/Transfer/TransferEngine.cs", CS_TRANSFER_ENGINE),
        ("windows/src/KitDrop.Cli/KitDrop.Cli.csproj", WINDOWS_CLI_CSPROJ),
        ("windows/src/KitDrop.Cli/Program.cs", CS_CLI_PROGRAM),
        ("windows/tests/KitDrop.Core.Tests/KitDrop.Core.Tests.csproj", WINDOWS_TESTS_CSPROJ),
        ("windows/tests/KitDrop.Core.Tests/TransferEngineIntegrationTests.cs", CS_INTEGRATION_TESTS),
        ("android/settings.gradle.kts", ANDROID_SETTINGS_GRADLE_KTS),
        ("android/build.gradle.kts", ANDROID_ROOT_BUILD_GRADLE_KTS),
        ("android/core-protocol/src/main/kotlin/dev/kitdrop/protocol/ProtocolConstants.kt", KOTLIN_PROTOCOL_CONSTANTS),
        ("android/core-protocol/src/main/kotlin/dev/kitdrop/protocol/WirePayloads.kt", KOTLIN_WIRE_PAYLOADS),
        ("android/core-protocol/src/main/kotlin/dev/kitdrop/protocol/CryptoAndTrust.kt", KOTLIN_CRYPTO_AND_TRUST),
        ("android/core-protocol/src/main/kotlin/dev/kitdrop/protocol/MdnsAndDiscovery.kt", KOTLIN_MDNS_AND_DISCOVERY),
        ("android/core-protocol/src/main/kotlin/dev/kitdrop/protocol/TransferEngine.kt", KOTLIN_TRANSFER_ENGINE),
        ("android/core-protocol/src/test/kotlin/dev/kitdrop/protocol/TransferIntegrationTest.kt", KOTLIN_TRANSFER_INTEGRATION_TEST),
        ("android/app/build.gradle.kts", ANDROID_APP_BUILD_GRADLE_KTS),
        ("android/app/src/main/AndroidManifest.xml", ANDROID_MANIFEST_XML),
        ("android/app/src/main/res/values/strings.xml", ANDROID_STRINGS_XML),
        ("android/app/src/main/kotlin/dev/kitdrop/android/io/ContentResolverPayloadSource.kt", ANDROID_CONTENT_RESOLVER_SOURCE),
        ("android/app/src/main/kotlin/dev/kitdrop/android/service/TransferLockManager.kt", ANDROID_LOCK_MANAGER),
        ("android/app/src/main/kotlin/dev/kitdrop/android/service/TransferForegroundService.kt", ANDROID_FOREGROUND_SERVICE),
        ("android/app/src/test/kotlin/dev/kitdrop/android/TransferServiceTest.kt", ANDROID_SERVICE_TEST),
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
        "Implement Windows .NET 8 core/CLI and Android Kotlin core + TransferForegroundService"
        if has_head
        else "Bootstrap KitDrop core transfer engines and tests"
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
        prog="step3_core.py",
        description="Create/update KitDrop Windows .NET 8 and Android Kotlin core engines, then push.",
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
        write_step3_files(repo_dir)
        ensure_git_repository(repo_dir)
        configure_remote(repo_dir, remote)
        stage_all(repo_dir)
        commit_if_changed(repo_dir)
        push_main(repo_dir)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"KitDrop Step 3 core engines synchronized at {repo_dir} (origin -> {remote}, branch -> main).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())