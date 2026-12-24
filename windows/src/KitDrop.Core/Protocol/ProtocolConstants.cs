namespace KitDrop.Core.Protocol;

public static class ProtocolConstants
{
    public const byte ProtocolVersion = 0x01;
    public const ushort DiscoveryUdpPort = 53318;
    public const ushort TransferTcpPort = 53319;
    public const string DiscoveryIpv4Multicast = "239.255.77.77";
    public const string DiscoveryIpv6Multicast = "ff02::4b44";
    public const string MdnsServiceType = "_kitdrop._tcp.local.";
    public const string TlsAlpn = "kitdrop/1";

    public const int MaxChunkSize = 2 * 1024 * 1024;
    public const int MaxFramePayload = MaxChunkSize + 64 * 1024;
    public const int InFlightChunkWindow = 4;
    public const int FrameHeaderSize = 12;
    public const int MaxDisplayNameBytes = 64;

    public const string PartSuffix = ".part";
    public const string MetaSuffix = ".part.kdmeta";
    public const string EmptySha256Hex =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    public static ReadOnlySpan<byte> DiscoveryMagic => "KDD1"u8;
    public static ReadOnlySpan<byte> FrameMagic => "KD"u8;
}
