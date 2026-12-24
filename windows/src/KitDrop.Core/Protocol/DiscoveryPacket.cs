using System.Buffers.Binary;
using System.Text;

namespace KitDrop.Core.Protocol;

public enum DiscoveryMessageType : byte
{
    Announce = 0x01,
    Probe = 0x02,
    Goodbye = 0x03,
}

public enum PeerPlatform : byte
{
    Android = 0x01,
    Windows = 0x02,
}

public sealed record DiscoveryPacket(
    DiscoveryMessageType MessageType,
    byte Flags,
    ushort TransferPort,
    byte[] DeviceId,
    byte[] SpkiSha256,
    PeerPlatform Platform,
    string DisplayName)
{
    public bool Equals(DiscoveryPacket? other)
    {
        if (other is null) return false;
        if (ReferenceEquals(this, other)) return true;
        return MessageType == other.MessageType &&
               Flags == other.Flags &&
               TransferPort == other.TransferPort &&
               DeviceId.AsSpan().SequenceEqual(other.DeviceId) &&
               SpkiSha256.AsSpan().SequenceEqual(other.SpkiSha256) &&
               Platform == other.Platform &&
               string.Equals(DisplayName, other.DisplayName, StringComparison.Ordinal);
    }

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(MessageType);
        hash.Add(Flags);
        hash.Add(TransferPort);
        hash.AddBytes(DeviceId);
        hash.AddBytes(SpkiSha256);
        hash.Add(Platform);
        hash.Add(DisplayName, StringComparer.Ordinal);
        return hash.ToHashCode();
    }
}

public static class DiscoveryCodec
{
    private const int FixedHeaderSize = 58;
    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static byte[] Encode(DiscoveryPacket packet)
    {
        ArgumentNullException.ThrowIfNull(packet);
        if (packet.TransferPort == 0)
        {
            throw new ArgumentOutOfRangeException(nameof(packet), "TransferPort must be in 1..65535.");
        }
        if (packet.DeviceId is null || packet.DeviceId.Length != 16)
        {
            throw new ArgumentException("DeviceId must be 16 bytes.", nameof(packet));
        }
        if (packet.SpkiSha256 is null || packet.SpkiSha256.Length != 32)
        {
            throw new ArgumentException("SpkiSha256 must be 32 bytes.", nameof(packet));
        }
        if (ContainsControlChars(packet.DisplayName))
        {
            throw new ArgumentException("DisplayName must not contain control characters.", nameof(packet));
        }

        byte[] nameBytes = StrictUtf8.GetBytes(packet.DisplayName);
        if (nameBytes.Length > ProtocolConstants.MaxDisplayNameBytes)
        {
            throw new ArgumentException("DisplayName exceeds 64 UTF-8 bytes.", nameof(packet));
        }

        byte[] buffer = new byte[FixedHeaderSize + nameBytes.Length];
        ProtocolConstants.DiscoveryMagic.CopyTo(buffer.AsSpan(0, 4));
        buffer[4] = (byte)packet.MessageType;
        buffer[5] = packet.Flags;
        BinaryPrimitives.WriteUInt16BigEndian(buffer.AsSpan(6, 2), packet.TransferPort);
        packet.DeviceId.CopyTo(buffer.AsSpan(8, 16));
        packet.SpkiSha256.CopyTo(buffer.AsSpan(24, 32));
        buffer[56] = (byte)packet.Platform;
        buffer[57] = (byte)nameBytes.Length;
        nameBytes.CopyTo(buffer.AsSpan(58));
        return buffer;
    }

    public static DiscoveryPacket Decode(ReadOnlySpan<byte> raw)
    {
        if (raw.Length < FixedHeaderSize)
        {
            throw new ArgumentException("Discovery packet shorter than 58 bytes.", nameof(raw));
        }
        if (!raw[..4].SequenceEqual(ProtocolConstants.DiscoveryMagic))
        {
            throw new ArgumentException("Invalid discovery magic.", nameof(raw));
        }

        var msgType = (DiscoveryMessageType)raw[4];
        if (!Enum.IsDefined(msgType))
        {
            throw new ArgumentException($"Unknown discovery message type: {raw[4]}", nameof(raw));
        }

        byte flags = raw[5];
        ushort transferPort = BinaryPrimitives.ReadUInt16BigEndian(raw.Slice(6, 2));
        if (transferPort == 0)
        {
            throw new ArgumentException("TransferPort must be in 1..65535.", nameof(raw));
        }

        byte[] deviceId = raw.Slice(8, 16).ToArray();
        byte[] spkiSha256 = raw.Slice(24, 32).ToArray();

        var platform = (PeerPlatform)raw[56];
        if (!Enum.IsDefined(platform))
        {
            throw new ArgumentException($"Unknown platform code: {raw[56]}", nameof(raw));
        }

        int nameLen = raw[57];
        if (nameLen > ProtocolConstants.MaxDisplayNameBytes)
        {
            throw new ArgumentException("DisplayName length exceeds 64 bytes.", nameof(raw));
        }
        if (raw.Length != FixedHeaderSize + nameLen)
        {
            throw new ArgumentException("Discovery packet length mismatch.", nameof(raw));
        }

        string displayName = StrictUtf8.GetString(raw.Slice(58, nameLen));
        if (ContainsControlChars(displayName))
        {
            throw new ArgumentException("DisplayName contains control characters.", nameof(raw));
        }

        return new DiscoveryPacket(msgType, flags, transferPort, deviceId, spkiSha256, platform, displayName);
    }

    private static bool ContainsControlChars(string value)
    {
        foreach (char ch in value)
        {
            if (ch < 0x20 || ch == 0x7F)
            {
                return true;
            }
        }
        return false;
    }
}
