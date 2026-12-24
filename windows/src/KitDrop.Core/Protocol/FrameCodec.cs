using System.Buffers.Binary;

namespace KitDrop.Core.Protocol;

public enum FrameType : byte
{
    Hello = 0x01,
    HelloAck = 0x02,
    PairRequest = 0x03,
    PairResponse = 0x04,
    Offer = 0x10,
    Accept = 0x11,
    Decline = 0x12,
    ChunkData = 0x20,
    ChunkAck = 0x21,
    FileComplete = 0x22,
    FileVerified = 0x23,
    TransferComplete = 0x30,
    Cancel = 0x31,
    Ping = 0x32,
    Pong = 0x33,
    Error = 0x7F,
}

public readonly record struct FrameHeader(FrameType Type, byte Flags, uint PayloadLength);

public static class FrameCodec
{
    public static byte[] EncodeHeader(FrameHeader header)
    {
        if (header.PayloadLength > ProtocolConstants.MaxFramePayload)
        {
            throw new ArgumentOutOfRangeException(nameof(header), "PayloadLength exceeds MaxFramePayload.");
        }

        byte[] buffer = new byte[ProtocolConstants.FrameHeaderSize];
        ProtocolConstants.FrameMagic.CopyTo(buffer.AsSpan(0, 2));
        buffer[2] = ProtocolConstants.ProtocolVersion;
        buffer[3] = (byte)header.Type;
        buffer[4] = header.Flags;
        buffer[5] = 0x00;
        buffer[6] = 0x00;
        buffer[7] = 0x00;
        BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(8, 4), header.PayloadLength);
        return buffer;
    }

    public static FrameHeader DecodeHeader(ReadOnlySpan<byte> raw)
    {
        if (raw.Length != ProtocolConstants.FrameHeaderSize)
        {
            throw new ArgumentException("Frame header must be exactly 12 bytes.", nameof(raw));
        }
        if (!raw[..2].SequenceEqual(ProtocolConstants.FrameMagic))
        {
            throw new ArgumentException("Invalid frame magic.", nameof(raw));
        }
        if (raw[2] != ProtocolConstants.ProtocolVersion)
        {
            throw new ArgumentException($"Unsupported protocol version: {raw[2]}", nameof(raw));
        }

        var frameType = (FrameType)raw[3];
        if (!Enum.IsDefined(frameType))
        {
            throw new ArgumentException($"Unknown frame opcode: {raw[3]}", nameof(raw));
        }

        byte flags = raw[4];
        uint payloadLength = BinaryPrimitives.ReadUInt32BigEndian(raw.Slice(8, 4));
        if (payloadLength > ProtocolConstants.MaxFramePayload)
        {
            throw new ArgumentException("PayloadLength exceeds MaxFramePayload.", nameof(raw));
        }

        return new FrameHeader(frameType, flags, payloadLength);
    }
}
