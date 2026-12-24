using System.Buffers.Binary;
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
    private static readonly string ServiceTypeNoTrailingDot = ProtocolConstants.MdnsServiceType.TrimEnd('.');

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
            string rrNorm = rrName.TrimEnd('.');
            ushort type = BinaryPrimitives.ReadUInt16BigEndian(pkt.Slice(off, 2));
            ushort rdLen = BinaryPrimitives.ReadUInt16BigEndian(pkt.Slice(off + 8, 2));
            off += 10;
            if (off + rdLen > pkt.Length) return null;
            ReadOnlySpan<byte> rd = pkt.Slice(off, rdLen);

            if (type == 0x0021 && rdLen >= 6 && rrNorm.EndsWith(ServiceTypeNoTrailingDot, StringComparison.OrdinalIgnoreCase))
            {
                port = BinaryPrimitives.ReadUInt16BigEndian(rd.Slice(4, 2));
            }
            else if (type == 0x0010 && rrNorm.EndsWith(ServiceTypeNoTrailingDot, StringComparison.OrdinalIgnoreCase))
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

    public async Task SendProbeAsync(IPEndPoint? unicastTarget = null, CancellationToken cancellationToken = default)
    {
        if (_udpClient is null) return;
        byte[] probe = BuildUdp(DiscoveryMessageType.Probe);
        if (unicastTarget is not null) { await _udpClient.SendAsync(probe, unicastTarget, cancellationToken); return; }
        await BroadcastAsync(probe, cancellationToken);
        if (_mdnsClient is not null && _enableMulticast)
        {
            await TrySend(_mdnsClient, MdnsCodec.EncodePtrQuery(), new IPEndPoint(IPAddress.Parse(ProtocolConstants.MdnsIpv4Multicast), ProtocolConstants.MdnsPort), cancellationToken);
        }
    }

    public async Task SendAnnounceAsync(IPEndPoint? unicastTarget = null, CancellationToken cancellationToken = default)
    {
        if (_udpClient is null) return;
        byte[] ann = BuildUdp(DiscoveryMessageType.Announce);
        if (unicastTarget is not null) { await _udpClient.SendAsync(ann, unicastTarget, cancellationToken); return; }
        await BroadcastAsync(ann, cancellationToken);
        if (_mdnsClient is not null && _enableMulticast)
        {
            foreach (IPAddress ip in GetActiveLanIpv4Addresses())
            {
                byte[] mdns = MdnsCodec.EncodeServiceAnnouncement(new MdnsAnnouncement(_identity.DeviceId, _identity.FingerprintHex, "windows", _identity.DisplayName, _transferPort, ip));
                await TrySend(_mdnsClient, mdns, new IPEndPoint(IPAddress.Parse(ProtocolConstants.MdnsIpv4Multicast), ProtocolConstants.MdnsPort), cancellationToken);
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

    private async Task BroadcastAsync(byte[] payload, CancellationToken cancellationToken)
    {
        if (_udpClient is null) return;
        ushort port = _udpPort == 0 ? BoundUdpPort : _udpPort;
        if (_enableMulticast)
        {
            await TrySend(_udpClient, payload, new IPEndPoint(IPAddress.Parse(ProtocolConstants.DiscoveryIpv4Multicast), port), cancellationToken);
            foreach (IPAddress bcast in GetSubnetDirectedBroadcasts())
            {
                await TrySend(_udpClient, payload, new IPEndPoint(bcast, port), cancellationToken);
            }
            await TrySend(_udpClient, payload, new IPEndPoint(IPAddress.Broadcast, port), cancellationToken);
        }
        else
        {
            await TrySend(_udpClient, payload, new IPEndPoint(IPAddress.Loopback, port), cancellationToken);
        }
    }

    private async Task ReceiveLoop(UdpClient client, bool isMdns, CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                UdpReceiveResult res = await client.ReceiveAsync(cancellationToken);
                if (isMdns) { IngestMdnsDatagram(res.Buffer, res.RemoteEndPoint.Address); }
                else
                {
                    DiscoveryPacket p = DiscoveryCodec.Decode(res.Buffer);
                    if (new Guid(p.DeviceId) == _identity.DeviceId) continue;
                    IngestUdpDatagram(res.Buffer, res.RemoteEndPoint.Address);
                    if (p.MessageType == DiscoveryMessageType.Probe) await SendAnnounceAsync(res.RemoteEndPoint, cancellationToken);
                }
            }
            catch (OperationCanceledException) { break; }
            catch { }
        }
    }

    private async Task PeriodicLoop(CancellationToken cancellationToken)
    {
        try
        {
            await SendAnnounceAsync(cancellationToken: cancellationToken);
            await SendProbeAsync(cancellationToken: cancellationToken);
            using var timer = new PeriodicTimer(TimeSpan.FromSeconds(10));
            while (await timer.WaitForNextTickAsync(cancellationToken))
            {
                PruneExpiredPeers(TimeSpan.FromSeconds(30));
                await SendAnnounceAsync(cancellationToken: cancellationToken);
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

    private static async Task TrySend(UdpClient c, byte[] d, IPEndPoint ep, CancellationToken cancellationToken)
    {
        try { await c.SendAsync(d, ep, cancellationToken); } catch (SocketException) { }
    }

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
