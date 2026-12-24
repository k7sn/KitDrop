using System.Buffers.Binary;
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
