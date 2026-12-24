namespace KitDrop.Core.Protocol;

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
