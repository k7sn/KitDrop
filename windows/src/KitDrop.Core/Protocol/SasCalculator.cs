using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;

namespace KitDrop.Core.Protocol;

public static class SasCalculator
{
    private static ReadOnlySpan<byte> DomainSeparator => "KitDrop-SAS-v1"u8;

    public static string Derive6DigitCode(
        ReadOnlySpan<byte> fpClient,
        ReadOnlySpan<byte> fpServer,
        ReadOnlySpan<byte> clientNonce,
        ReadOnlySpan<byte> serverNonce)
    {
        if (fpClient.Length != 32) throw new ArgumentException("fpClient must be 32 bytes.", nameof(fpClient));
        if (fpServer.Length != 32) throw new ArgumentException("fpServer must be 32 bytes.", nameof(fpServer));
        if (clientNonce.Length != 32) throw new ArgumentException("clientNonce must be 32 bytes.", nameof(clientNonce));
        if (serverNonce.Length != 32) throw new ArgumentException("serverNonce must be 32 bytes.", nameof(serverNonce));

        Span<byte> input = stackalloc byte[14 + 32 * 4];
        DomainSeparator.CopyTo(input);
        fpClient.CopyTo(input.Slice(14, 32));
        fpServer.CopyTo(input.Slice(46, 32));
        clientNonce.CopyTo(input.Slice(78, 32));
        serverNonce.CopyTo(input.Slice(110, 32));

        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(input, digest);
        ulong value = BinaryPrimitives.ReadUInt64BigEndian(digest[..8]);
        ulong code = value % 1_000_000UL;
        return code.ToString("D6", CultureInfo.InvariantCulture);
    }
}
