#!/usr/bin/env python3
"""Fix mDNS FQDN trailing-dot matching in C# and Kotlin MdnsCodec, restore
ContentResolverPayloadSource.sanitizeLeafName compatibility alias, and push to origin main.

Usage:
    python fix_ci_tests.py
    python fix_ci_tests.py --dir <path-to-repo> --remote <git-remote-url>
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
    private val SERVICE_TYPE_NO_DOT = ProtocolConstants.MDNS_SERVICE_TYPE.trimEnd('.')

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
            val rrNorm = namePair.first.trimEnd('.')
            offset = namePair.second
            if (offset + 10 > packet.size) return null
            val rrType = ((packet[offset].toInt() and 0xFF) shl 8) or (packet[offset + 1].toInt() and 0xFF)
            val rdLen = ((packet[offset + 8].toInt() and 0xFF) shl 8) or (packet[offset + 9].toInt() and 0xFF)
            offset += 10
            if (offset + rdLen > packet.size) return null

            if (rrType == 0x0021 && rdLen >= 6 && rrNorm.endsWith(SERVICE_TYPE_NO_DOT, true)) {
                port = ((packet[offset + 4].toInt() and 0xFF) shl 8) or (packet[offset + 5].toInt() and 0xFF)
            } else if (rrType == 0x0010 && rrNorm.endsWith(SERVICE_TYPE_NO_DOT, true)) {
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

ANDROID_CONTENT_RESOLVER_SOURCE = r"""package dev.kitdrop.android.io

import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import dev.kitdrop.protocol.PathSanitizer
import dev.kitdrop.protocol.PayloadSource
import java.io.File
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
        relativePath = PathSanitizer.validateRelativePath(normalizeSafeFileName(queriedName, fallbackName))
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
                        name = cursor.getString(nameIdx) ?: fallbackName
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
        private val RESERVED_NAMES = setOf(
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        )

        fun sanitizeLeafName(rawName: String?, fallback: String): String =
            normalizeSafeFileName(rawName, fallback)

        fun normalizeSafeFileName(rawName: String?, fallback: String): String {
            val leaf = rawName?.trim()?.replace('\\', '/')?.substringAfterLast('/') ?: ""
            val stripped = buildString(leaf.length) {
                for (ch in leaf) {
                    if (ch.code >= 0x20 && ch.code != 0x7F && ch !in "<>:\"/\\|?*") {
                        append(ch)
                    } else {
                        append('_')
                    }
                }
            }.trimEnd('.', ' ')
            if (stripped.isEmpty()) return fallback
            val stem = stripped.substringBefore('.').uppercase()
            val safe = if (stem in RESERVED_NAMES) "_$stripped" else stripped
            val lower = safe.lowercase()
            return if (lower.endsWith(".part") || lower.endsWith(".kdmeta")) "${safe}_file" else safe
        }
    }
}

class SafDestinationManager(private val contentResolver: ContentResolver) {
    fun exportVerifiedFileToTree(
        verifiedSourceFile: File,
        treeUri: Uri,
        relativeName: String,
        mimeType: String = "application/octet-stream",
    ): Uri {
        val safeName = PathSanitizer.validateRelativePath(
            ContentResolverPayloadSource.normalizeSafeFileName(relativeName, "received.bin"),
        )
        val treeDocId = DocumentsContract.getTreeDocumentId(treeUri)
        val parentDocUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, treeDocId)
        val tempDocUri = DocumentsContract.createDocument(contentResolver, parentDocUri, mimeType, "$safeName.part")
            ?: error("Unable to create SAF staging document for $safeName")

        try {
            contentResolver.openOutputStream(tempDocUri, "w")?.use { out ->
                verifiedSourceFile.inputStream().use { inp ->
                    inp.copyTo(out, 64 * 1024)
                }
                out.flush()
            } ?: error("Unable to open SAF output stream.")

            return DocumentsContract.renameDocument(contentResolver, tempDocUri, safeName) ?: tempDocUri
        } catch (t: Throwable) {
            runCatching { DocumentsContract.deleteDocument(contentResolver, tempDocUri) }
            throw t
        }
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


def write_fixes(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    files: tuple[tuple[str, str], ...] = (
        ("windows/src/KitDrop.Core/Discovery/LanDiscoveryService.cs", CS_MDNS_AND_DISCOVERY),
        ("android/core-protocol/src/main/kotlin/dev/kitdrop/protocol/MdnsAndDiscovery.kt", KOTLIN_MDNS_AND_DISCOVERY),
        ("android/app/src/main/kotlin/dev/kitdrop/android/io/ContentResolverPayloadSource.kt", ANDROID_CONTENT_RESOLVER_SOURCE),
    )
    for rel_path, content in files:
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

    commit_args.extend(["commit", "-m", "Fix mDNS trailing-dot matching and restore sanitizeLeafName alias"])
    run_git(commit_args, cwd=repo_dir, check=True)
    return True


def push_main(repo_dir: Path) -> None:
    has_head = run_git(["rev-parse", "--verify", "HEAD"], cwd=repo_dir, check=False).returncode == 0
    if not has_head:
        raise RuntimeError("Cannot push 'main': repository has no commits.")
    run_git(["push", "-u", "origin", "main"], cwd=repo_dir, check=True, capture=False)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="fix_ci_tests.py",
        description="Fix mDNS trailing-dot comparison and SAF sanitizeLeafName alias, then push.",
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
        write_fixes(repo_dir)
        ensure_git_repository(repo_dir)
        configure_remote(repo_dir, remote)
        stage_all(repo_dir)
        commit_if_changed(repo_dir)
        push_main(repo_dir)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"KitDrop mDNS and SAF fixes pushed at {repo_dir} (origin -> {remote}, branch -> main).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())