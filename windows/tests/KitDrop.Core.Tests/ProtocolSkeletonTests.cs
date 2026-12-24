using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text.RegularExpressions;
using KitDrop.Core.Protocol;
using Xunit;

namespace KitDrop.Core.Tests;

public sealed class ProtocolSkeletonTests
{
    [Fact]
    public void ConstantsAndEmptySha256MatchSpecification()
    {
        Assert.Equal((byte)0x01, ProtocolConstants.ProtocolVersion);
        Assert.Equal((ushort)53318, ProtocolConstants.DiscoveryUdpPort);
        Assert.Equal((ushort)53319, ProtocolConstants.TransferTcpPort);
        Assert.Equal(2_097_152, ProtocolConstants.MaxChunkSize);
        Assert.Equal(2_162_688, ProtocolConstants.MaxFramePayload);

        string emptyHex = Convert.ToHexString(SHA256.HashData(ReadOnlySpan<byte>.Empty)).ToLowerInvariant();
        Assert.Equal(ProtocolConstants.EmptySha256Hex, emptyHex);
    }

    [Fact]
    public void DiscoveryPacketRoundTripsCleanly()
    {
        byte[] deviceId = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
        byte[] fp = Enumerable.Range(16, 32).Select(i => (byte)i).ToArray();
        var packet = new DiscoveryPacket(
            DiscoveryMessageType.Announce,
            0x03,
            ProtocolConstants.TransferTcpPort,
            deviceId,
            fp,
            PeerPlatform.Windows,
            "Desktop-Node");

        byte[] encoded = DiscoveryCodec.Encode(packet);
        Assert.True(encoded.AsSpan(0, 4).SequenceEqual(ProtocolConstants.DiscoveryMagic));
        Assert.Equal(packet, DiscoveryCodec.Decode(encoded));
    }

    [Fact]
    public void FrameHeaderRoundTripsAndRejectsOversizedPayloads()
    {
        var header = new FrameHeader(FrameType.ChunkData, 0x01, ProtocolConstants.MaxChunkSize);
        byte[] encoded = FrameCodec.EncodeHeader(header);
        Assert.Equal(12, encoded.Length);
        Assert.Equal(header, FrameCodec.DecodeHeader(encoded));

        byte[] oversized = (byte[])encoded.Clone();
        BinaryPrimitives.WriteUInt32BigEndian(
            oversized.AsSpan(8, 4),
            (uint)(ProtocolConstants.MaxFramePayload + 1));
        Assert.Throws<ArgumentException>(() => FrameCodec.DecodeHeader(oversized));
    }

    [Fact]
    public void SasDerivationIsDeterministicRoleBoundAndSixDigits()
    {
        byte[] fpClient = Enumerable.Range(0, 32).Select(i => (byte)i).ToArray();
        byte[] fpServer = Enumerable.Range(32, 32).Select(i => (byte)i).ToArray();
        byte[] clientNonce = Enumerable.Range(64, 32).Select(i => (byte)i).ToArray();
        byte[] serverNonce = Enumerable.Range(96, 32).Select(i => (byte)i).ToArray();

        string code1 = SasCalculator.Derive6DigitCode(fpClient, fpServer, clientNonce, serverNonce);
        string code2 = SasCalculator.Derive6DigitCode(fpClient, fpServer, clientNonce, serverNonce);
        Assert.Equal(code1, code2);
        Assert.Matches(new Regex("^[0-9]{6}$"), code1);

        string swapped = SasCalculator.Derive6DigitCode(fpServer, fpClient, clientNonce, serverNonce);
        Assert.NotEqual(code1, swapped);
    }

    [Theory]
    [InlineData("")]
    [InlineData("/etc/passwd")]
    [InlineData("../escape.txt")]
    [InlineData("a/../b.txt")]
    [InlineData("a/./b.txt")]
    [InlineData("dir\\file.txt")]
    [InlineData("C:file.txt")]
    [InlineData("CON")]
    [InlineData("sub/nul.txt")]
    [InlineData("trailing.")]
    [InlineData("trailing ")]
    [InlineData("bad\0name")]
    [InlineData("file.part")]
    [InlineData("file.part.kdmeta")]
    public void PathSanitizerRejectsUnsafePaths(string candidate)
    {
        Assert.Throws<ArgumentException>(() => PathSanitizer.ValidateRelativePath(candidate));
    }

    [Fact]
    public void PathSanitizerAcceptsValidRelativePath()
    {
        Assert.Equal("folder/file.bin", PathSanitizer.ValidateRelativePath("folder/file.bin"));
    }
}
