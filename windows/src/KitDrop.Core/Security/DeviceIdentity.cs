using System.Net;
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
