#!/usr/bin/env python3
"""Fix AndroidX gradle.properties and Windows LanDiscoveryService parameter mismatch,
refine pre-flight .part disk check and UI polish, then stage, commit, and push to origin main.

Usage:
    python fix_ci.py
    python fix_ci.py --dir <path-to-repo> --remote <git-remote-url>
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

ANDROID_GRADLE_PROPERTIES = r"""org.gradle.jvmargs=-Xmx2048m -Dfile.encoding=UTF-8
kotlin.code.style=official
android.useAndroidX=true
android.nonTransitiveRClass=true
"""

ANDROID_STRINGS_XML = r"""<?xml version="1.0" encoding="utf-8"?>
<resources>
    <string name="app_name">KitDrop</string>
</resources>
"""

ANDROID_COMPOSE_SCREENS = r"""package dev.kitdrop.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import dev.kitdrop.protocol.AutoAcceptPolicy
import dev.kitdrop.protocol.TrustEvaluation

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun KitDropAppShell(
    uiState: KitDropUiState,
    onSelectTab: (KitDropTab) -> Unit,
    onToggleReceiver: (Boolean) -> Unit,
    onScanPeers: () -> Unit,
    onSendFilesToPeer: (PeerRowUi) -> Unit,
    onPairByQrUri: (String) -> Unit,
    onUpdateDisplayName: (String) -> Unit,
    onUpdatePolicy: (AutoAcceptPolicy) -> Unit,
    onResolveSas: (Boolean) -> Unit,
) {
    Scaffold(
        containerColor = MaterialTheme.colorScheme.background,
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("KitDrop", fontWeight = FontWeight.SemiBold)
                        Text(
                            uiState.statusBanner,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = MaterialTheme.colorScheme.surface,
                    titleContentColor = MaterialTheme.colorScheme.onSurface,
                ),
            )
        },
        bottomBar = {
            Column {
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                NavigationBar(
                    containerColor = MaterialTheme.colorScheme.surface,
                    tonalElevation = 0.dp,
                ) {
                    KitDropTab.entries.forEach { tab ->
                        NavigationBarItem(
                            selected = uiState.selectedTab == tab,
                            onClick = { onSelectTab(tab) },
                            icon = { FlatTabGlyph(tab, MaterialTheme.colorScheme.onSurface) },
                            label = { Text(tab.label) },
                        )
                    }
                }
            }
        },
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
            when (uiState.selectedTab) {
                KitDropTab.RADAR -> RadarScreen(
                    uiState = uiState,
                    onToggleReceiver = onToggleReceiver,
                    onScanPeers = onScanPeers,
                    onSendFilesToPeer = onSendFilesToPeer,
                    onPairByQrUri = onPairByQrUri,
                )
                KitDropTab.TRANSFERS -> ActiveTransfersScreen(uiState = uiState)
                KitDropTab.SETTINGS -> SettingsScreen(
                    uiState = uiState,
                    onUpdateDisplayName = onUpdateDisplayName,
                    onUpdatePolicy = onUpdatePolicy,
                )
            }
        }
    }

    val sasPrompt = uiState.pendingSasPrompt
    if (sasPrompt != null) {
        AlertDialog(
            onDismissRequest = { onResolveSas(false) },
            containerColor = MaterialTheme.colorScheme.surface,
            tonalElevation = 0.dp,
            title = { Text("Verify Pairing Code") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Compare this 6-digit SAS code with ${sasPrompt.peerName}:")
                    Text(
                        sasPrompt.sasCode,
                        style = MaterialTheme.typography.headlineMedium,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.Bold,
                    )
                }
            },
            confirmButton = {
                Button(onClick = { onResolveSas(true) }) { Text("Confirm Match") }
            },
            dismissButton = {
                OutlinedButton(onClick = { onResolveSas(false) }) { Text("Reject") }
            },
        )
    }
}

@Composable
private fun RadarScreen(
    uiState: KitDropUiState,
    onToggleReceiver: (Boolean) -> Unit,
    onScanPeers: () -> Unit,
    onSendFilesToPeer: (PeerRowUi) -> Unit,
    onPairByQrUri: (String) -> Unit,
) {
    var showQrDialog by remember { mutableStateOf(false) }
    var qrInput by remember { mutableStateOf("") }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(6.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                tonalElevation = 0.dp,
                shadowElevation = 0.dp,
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(uiState.localDisplayName, fontWeight = FontWeight.SemiBold)
                            Text(
                                "Fingerprint: ${uiState.localFingerprintHex.take(16)}",
                                style = MaterialTheme.typography.bodySmall,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Switch(checked = uiState.receiverEnabled, onCheckedChange = onToggleReceiver)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Button(onClick = onScanPeers, enabled = !uiState.scanning) {
                            Text(if (uiState.scanning) "Scanning" else "Scan LAN")
                        }
                        OutlinedButton(onClick = { showQrDialog = true }) {
                            Text("Pair URI")
                        }
                    }
                }
            }
        }

        if (uiState.peers.isEmpty()) {
            item {
                Text(
                    "No LAN peers discovered yet. Ensure devices share the same Wi-Fi or hotspot.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        } else {
            items(uiState.peers, key = { it.deviceId.toString() }) { peer ->
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(6.dp),
                    color = MaterialTheme.colorScheme.surface,
                    border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                    tonalElevation = 0.dp,
                    shadowElevation = 0.dp,
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(14.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                            Text(peer.displayName, fontWeight = FontWeight.Medium)
                            Text(
                                "${peer.platformLabel} | ${peer.host}:${peer.port}",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Text(
                                when (peer.trustEvaluation) {
                                    TrustEvaluation.TRUSTED -> "Pinned"
                                    TrustEvaluation.UNTRUSTED -> "First contact (SAS/QR)"
                                    TrustEvaluation.FINGERPRINT_MISMATCH -> "Key mismatch"
                                },
                                style = MaterialTheme.typography.labelSmall,
                                color = if (peer.trustEvaluation == TrustEvaluation.FINGERPRINT_MISMATCH) {
                                    MaterialTheme.colorScheme.error
                                } else {
                                    MaterialTheme.colorScheme.onSurfaceVariant
                                },
                            )
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        OutlinedButton(
                            onClick = { onSendFilesToPeer(peer) },
                            enabled = peer.trustEvaluation != TrustEvaluation.FINGERPRINT_MISMATCH,
                        ) {
                            Text("Send Files")
                        }
                    }
                }
            }
        }
    }

    if (showQrDialog) {
        AlertDialog(
            onDismissRequest = { showQrDialog = false },
            containerColor = MaterialTheme.colorScheme.surface,
            tonalElevation = 0.dp,
            title = { Text("Pair by KitDrop URI") },
            text = {
                OutlinedTextField(
                    value = qrInput,
                    onValueChange = { qrInput = it },
                    label = { Text("kitdrop://pair?v=1&id=...") },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            },
            confirmButton = {
                Button(onClick = {
                    if (qrInput.isNotBlank()) onPairByQrUri(qrInput.trim())
                    showQrDialog = false
                }) { Text("Pin Peer") }
            },
            dismissButton = {
                TextButton(onClick = { showQrDialog = false }) { Text("Cancel") }
            },
        )
    }
}

@Composable
private fun ActiveTransfersScreen(uiState: KitDropUiState) {
    if (uiState.transfers.isEmpty()) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(16.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            Text("No active or recent transfers.", color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        return
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        items(uiState.transfers, key = { it.transferId }) { item ->
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(6.dp),
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.outlineVariant),
                tonalElevation = 0.dp,
                shadowElevation = 0.dp,
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(item.fileName, fontWeight = FontWeight.Medium)
                        Text(item.status.label, style = MaterialTheme.typography.labelMedium)
                    }
                    Text(
                        "${item.direction.label} | ${item.peerName}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    LinearProgressIndicator(
                        progress = { item.fraction },
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(6.dp),
                        trackColor = MaterialTheme.colorScheme.surfaceVariant,
                        color = MaterialTheme.colorScheme.primary,
                    )
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(
                            "${item.rateLabel} | ETA ${item.etaLabel}",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                        )
                        Text(
                            "${(item.fraction * 100f).toInt()}%",
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun SettingsScreen(
    uiState: KitDropUiState,
    onUpdateDisplayName: (String) -> Unit,
    onUpdatePolicy: (AutoAcceptPolicy) -> Unit,
) {
    var nameInput by remember(uiState.localDisplayName) { mutableStateOf(uiState.localDisplayName) }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        item {
            Text("Device Identity", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            Spacer(modifier = Modifier.height(6.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedTextField(
                    value = nameInput,
                    onValueChange = { nameInput = it },
                    label = { Text("Display Name") },
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                OutlinedButton(onClick = { onUpdateDisplayName(nameInput) }) {
                    Text("Save")
                }
            }
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                "ID: ${uiState.localDeviceId}",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Text(
                "SPKI SHA-256: ${uiState.localFingerprintHex}",
                style = MaterialTheme.typography.bodySmall,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }

        item {
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        }

        item {
            Text("Auto-Accept Policy", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            val policies = listOf(
                AutoAcceptPolicy.ALWAYS_ASK to "Always ask before receiving",
                AutoAcceptPolicy.TRUSTED_PEERS to "Auto-accept pinned trusted peers",
                AutoAcceptPolicy.SESSION_ONLY to "Session only (10 min window)",
            )
            policies.forEach { (policy, description) ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    RadioButton(
                        selected = uiState.defaultAutoAcceptPolicy == policy,
                        onClick = { onUpdatePolicy(policy) },
                    )
                    Text(description, modifier = Modifier.padding(start = 6.dp))
                }
            }
        }

        item {
            HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
        }

        item {
            Text("Protocol Defaults", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            Spacer(modifier = Modifier.height(4.dp))
            Text("Transport: TLS 1.3 mutual authentication on TCP port 53319", style = MaterialTheme.typography.bodySmall)
            Text("Discovery: mDNS (_kitdrop._tcp.local.) + UDP port 53318", style = MaterialTheme.typography.bodySmall)
            Text("Integrity: 2 MiB chunks, .part resume, SHA-256 verification", style = MaterialTheme.typography.bodySmall)
        }
    }
}

@Composable
private fun FlatTabGlyph(tab: KitDropTab, strokeColor: Color) {
    Canvas(modifier = Modifier.size(18.dp)) {
        val stroke = Stroke(width = 1.5.dp.toPx())
        when (tab) {
            KitDropTab.RADAR -> {
                drawCircle(color = strokeColor, radius = size.minDimension * 0.42f, style = stroke)
                drawCircle(color = strokeColor, radius = size.minDimension * 0.16f)
            }
            KitDropTab.TRANSFERS -> {
                val x1 = size.width * 0.35f
                val x2 = size.width * 0.65f
                drawLine(strokeColor, Offset(x1, size.height * 0.8f), Offset(x1, size.height * 0.2f), stroke.width)
                drawLine(strokeColor, Offset(x2, size.height * 0.2f), Offset(x2, size.height * 0.8f), stroke.width)
            }
            KitDropTab.SETTINGS -> {
                drawRect(color = strokeColor, style = stroke)
                drawCircle(color = strokeColor, radius = size.minDimension * 0.16f, style = stroke)
            }
        }
    }
}
"""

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
            ushort type = BinaryPrimitives.ReadUInt16BigEndian(pkt.Slice(off, 2));
            ushort rdLen = BinaryPrimitives.ReadUInt16BigEndian(pkt.Slice(off + 8, 2));
            off += 10;
            if (off + rdLen > pkt.Length) return null;
            ReadOnlySpan<byte> rd = pkt.Slice(off, rdLen);

            if (type == 0x0021 && rdLen >= 6 && rrName.EndsWith(ProtocolConstants.MdnsServiceType, StringComparison.OrdinalIgnoreCase))
            {
                port = BinaryPrimitives.ReadUInt16BigEndian(rd.Slice(4, 2));
            }
            else if (type == 0x0010 && rrName.EndsWith(ProtocolConstants.MdnsServiceType, StringComparison.OrdinalIgnoreCase))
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

CS_TRANSFER_ENGINE = r"""using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using KitDrop.Core.Protocol;
using KitDrop.Core.Security;

namespace KitDrop.Core.Transfer;

public sealed record TransferProgressSnapshot(string TransferId, string CurrentFile, long BytesCompleted, long TotalBytes, double Fraction, double BytesPerSecond, TimeSpan? EstimatedRemaining);
public sealed record TransferFileInput(string SourcePath, string RelativePath);
public sealed record TransferSummary(Guid TransferId, string PeerDeviceName, Guid PeerDeviceId, string PeerFingerprintHex, int FilesCompleted, long TotalBytes, double AverageBytesPerSecond, IReadOnlyList<string> OutputPaths);
public sealed record PartResumePlan(ulong ResumeOffset, byte[] PrefixSha256);

public sealed class ThroughputMeter
{
    private readonly TimeProvider _tp;
    private readonly TimeSpan _window;
    private readonly Queue<(long Ticks, long Delta)> _samples = new();
    private readonly long _startTicks;
    private long _windowBytes;
    private long _wireBytes;

    public long TotalBytes { get; }
    public long CompletedBytes { get; private set; }

    public ThroughputMeter(long totalBytes, long initialCompleted = 0, TimeSpan? window = null, TimeProvider? timeProvider = null)
    {
        TotalBytes = totalBytes;
        CompletedBytes = initialCompleted;
        _tp = timeProvider ?? TimeProvider.System;
        _window = window ?? TimeSpan.FromSeconds(3);
        _startTicks = _tp.GetTimestamp();
    }

    public void RecordBytes(long delta)
    {
        if (delta <= 0) return;
        long now = _tp.GetTimestamp();
        CompletedBytes = Math.Min(TotalBytes, CompletedBytes + delta);
        _wireBytes += delta;
        _samples.Enqueue((now, delta));
        _windowBytes += delta;
        Prune(now);
    }

    public double GetBytesPerSecond()
    {
        long now = _tp.GetTimestamp();
        Prune(now);
        if (_samples.Count > 0)
        {
            double winSec = _tp.GetElapsedTime(_samples.Peek().Ticks, now).TotalSeconds;
            if (winSec >= 0.05) return _windowBytes / winSec;
        }
        double totalSec = _tp.GetElapsedTime(_startTicks, now).TotalSeconds;
        return totalSec > 0.001 ? _wireBytes / totalSec : 0.0;
    }

    public TimeSpan? GetEstimatedRemaining()
    {
        long rem = TotalBytes - CompletedBytes;
        if (rem <= 0) return TimeSpan.Zero;
        double rate = GetBytesPerSecond();
        return rate > 1.0 ? TimeSpan.FromSeconds(Math.Min(rem / rate, TimeSpan.MaxValue.TotalSeconds - 1)) : null;
    }

    public TransferProgressSnapshot CreateSnapshot(string transferId, string currentFile) =>
        new(transferId, currentFile, CompletedBytes, TotalBytes, TotalBytes == 0 ? 1.0 : Math.Clamp((double)CompletedBytes / TotalBytes, 0.0, 1.0), GetBytesPerSecond(), GetEstimatedRemaining());

    public static string FormatRate(double bps) =>
        bps >= 1024 * 1024 ? $"{bps / (1024 * 1024):F2} MiB/s" : bps >= 1024 ? $"{bps / 1024:F1} KiB/s" : $"{bps:F0} B/s";

    private void Prune(long now)
    {
        while (_samples.Count > 0 && _tp.GetElapsedTime(_samples.Peek().Ticks, now) > _window)
        {
            _windowBytes -= _samples.Dequeue().Delta;
        }
    }
}

public sealed class PartFileManager : IDisposable
{
    private sealed record PartMeta(string TransferIdHex, string FileSha256Hex, ulong TotalSize, ulong VerifiedOffset, string PrefixSha256Hex);
    private readonly string _finalTarget;
    private readonly string _partPath;
    private readonly string _metaPath;
    private readonly string _transferIdHex;
    private readonly ulong _expectedSize;
    private readonly byte[] _expectedSha;
    private FileStream? _stream;
    private ulong _verifiedOffset;

    public string PartPath => _partPath;
    public ulong ExpectedOffset => _verifiedOffset;

    public PartFileManager(string receiveRoot, string relativePath, byte[] transferId, ulong expectedSize, byte[] expectedSha256)
    {
        Directory.CreateDirectory(receiveRoot);
        string rootFull = Path.GetFullPath(receiveRoot).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        string rel = PathSanitizer.ValidateRelativePath(relativePath);
        string candidate = Path.GetFullPath(Path.Combine(receiveRoot, rel.Replace('/', Path.DirectorySeparatorChar)));
        if (!candidate.StartsWith(rootFull, StringComparison.Ordinal)) throw new InvalidOperationException($"Destination escapes root: {relativePath}");

        string cur = Path.GetFullPath(receiveRoot);
        foreach (string seg in rel.Split('/'))
        {
            cur = Path.Combine(cur, seg);
            if (Directory.Exists(cur))
            {
                var di = new DirectoryInfo(cur);
                if (di.LinkTarget is not null || (di.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    throw new InvalidOperationException($"Refusing reparse/symlink directory in path: {cur}");
                }
            }
            else if (File.Exists(cur))
            {
                var fi = new FileInfo(cur);
                if (fi.LinkTarget is not null || (fi.Attributes & FileAttributes.ReparsePoint) != 0)
                {
                    throw new InvalidOperationException($"Refusing reparse/symlink file in path: {cur}");
                }
            }
        }

        _finalTarget = candidate;
        _partPath = candidate + ProtocolConstants.PartSuffix;
        _metaPath = candidate + ProtocolConstants.MetaSuffix;
        _transferIdHex = Convert.ToHexString(transferId).ToLowerInvariant();
        _expectedSize = expectedSize;
        _expectedSha = (byte[])expectedSha256.Clone();
    }

    public ulong InspectResumableBytes()
    {
        string shaHex = Convert.ToHexString(_expectedSha).ToLowerInvariant();
        if (!File.Exists(_partPath) || !File.Exists(_metaPath)) return 0;
        try
        {
            PartMeta? m = JsonSerializer.Deserialize<PartMeta>(File.ReadAllText(_metaPath));
            var fi = new FileInfo(_partPath);
            if (m is not null &&
                m.FileSha256Hex.Equals(shaHex, StringComparison.OrdinalIgnoreCase) &&
                m.TotalSize == _expectedSize &&
                m.VerifiedOffset > 0 &&
                m.VerifiedOffset <= (ulong)fi.Length &&
                m.VerifiedOffset <= _expectedSize &&
                m.VerifiedOffset % (ulong)ProtocolConstants.MaxChunkSize == 0)
            {
                return m.VerifiedOffset;
            }
        }
        catch { }
        return 0;
    }

    public PartResumePlan PrepareStaging()
    {
        string? dir = Path.GetDirectoryName(_partPath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        string shaHex = Convert.ToHexString(_expectedSha).ToLowerInvariant();

        if (File.Exists(_partPath) && File.Exists(_metaPath))
        {
            try
            {
                PartMeta? m = JsonSerializer.Deserialize<PartMeta>(File.ReadAllText(_metaPath));
                var fi = new FileInfo(_partPath);
                if (m is not null &&
                    m.FileSha256Hex.Equals(shaHex, StringComparison.OrdinalIgnoreCase) &&
                    m.TotalSize == _expectedSize &&
                    m.VerifiedOffset > 0 &&
                    m.VerifiedOffset <= (ulong)fi.Length &&
                    m.VerifiedOffset <= _expectedSize &&
                    m.VerifiedOffset % (ulong)ProtocolConstants.MaxChunkSize == 0)
                {
                    _stream = new FileStream(_partPath, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                    _stream.SetLength((long)m.VerifiedOffset);
                    byte[] prefixHash = HashPrefix(_stream, (long)m.VerifiedOffset);
                    if (Convert.ToHexString(prefixHash).Equals(m.PrefixSha256Hex, StringComparison.OrdinalIgnoreCase))
                    {
                        _verifiedOffset = m.VerifiedOffset;
                        _stream.Position = (long)_verifiedOffset;
                        return new PartResumePlan(_verifiedOffset, prefixHash);
                    }
                    _stream.Dispose();
                    _stream = null;
                }
            }
            catch { _stream?.Dispose(); _stream = null; }
        }

        _stream = new FileStream(_partPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None);
        _verifiedOffset = 0;
        WriteMeta(0, new byte[32]);
        return new PartResumePlan(0, new byte[32]);
    }

    public void TruncateToZero()
    {
        _stream!.SetLength(0);
        _stream.Position = 0;
        _stream.Flush(true);
        _verifiedOffset = 0;
        WriteMeta(0, new byte[32]);
    }

    public bool VerifyAndWriteChunk(ulong offset, ReadOnlySpan<byte> data, ReadOnlySpan<byte> expectedChunkSha)
    {
        if (offset != _verifiedOffset || offset + (ulong)data.Length > _expectedSize) return false;
        Span<byte> actual = stackalloc byte[32];
        SHA256.HashData(data, actual);
        if (!actual.SequenceEqual(expectedChunkSha)) return false;

        _stream!.Position = (long)offset;
        _stream.Write(data);
        _stream.Flush(false);
        _verifiedOffset = offset + (ulong)data.Length;
        if (_verifiedOffset % (ulong)ProtocolConstants.MaxChunkSize == 0 || _verifiedOffset == _expectedSize)
        {
            WriteMeta(_verifiedOffset, HashPrefix(_stream, (long)_verifiedOffset));
        }
        return true;
    }

    public (bool Verified, string? FinalPath) VerifyFullFileAndPromote(ulong totalBytes, ReadOnlySpan<byte> fileSha)
    {
        if (totalBytes != _expectedSize || _verifiedOffset != _expectedSize || !fileSha.SequenceEqual(_expectedSha))
        {
            PurgeCorruptedStaging();
            return (false, null);
        }
        _stream!.Flush(true);
        byte[] actual = HashPrefix(_stream, (long)_expectedSize);
        if (!actual.AsSpan().SequenceEqual(_expectedSha))
        {
            PurgeCorruptedStaging();
            return (false, null);
        }
        _stream.Dispose();
        _stream = null;

        string finalPath = _finalTarget;
        if (File.Exists(finalPath))
        {
            string d = Path.GetDirectoryName(finalPath) ?? string.Empty;
            string s = Path.GetFileNameWithoutExtension(finalPath);
            string e = Path.GetExtension(finalPath);
            int n = 1;
            while (File.Exists(finalPath = Path.Combine(d, $"{s} ({n}){e}"))) n++;
        }
        File.Move(_partPath, finalPath, overwrite: false);
        if (File.Exists(_metaPath)) File.Delete(_metaPath);
        return (true, finalPath);
    }

    public void PurgeCorruptedStaging()
    {
        _stream?.Dispose();
        _stream = null;
        if (File.Exists(_partPath)) File.Delete(_partPath);
        if (File.Exists(_metaPath)) File.Delete(_metaPath);
    }

    public void Dispose() { _stream?.Dispose(); _stream = null; }

    private void WriteMeta(ulong verified, byte[] prefixHash)
    {
        var meta = new PartMeta(_transferIdHex, Convert.ToHexString(_expectedSha).ToLowerInvariant(), _expectedSize, verified, Convert.ToHexString(prefixHash).ToLowerInvariant());
        string tmp = $"{_metaPath}.{Guid.NewGuid():N}.tmp";
        File.WriteAllBytes(tmp, JsonSerializer.SerializeToUtf8Bytes(meta));
        File.Move(tmp, _metaPath, overwrite: true);
    }

    private static byte[] HashPrefix(Stream s, long len)
    {
        s.Position = 0;
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buf = new byte[64 * 1024];
        long rem = len;
        while (rem > 0)
        {
            int r = s.Read(buf, 0, (int)Math.Min(buf.Length, rem));
            if (r <= 0) throw new EndOfStreamException();
            sha.AppendData(buf, 0, r);
            rem -= r;
        }
        return sha.GetHashAndReset();
    }
}

public sealed class TransferServerOptions
{
    public required string ReceiveDirectory { get; init; }
    public AutoAcceptPolicy DefaultPolicyForUntrusted { get; init; } = AutoAcceptPolicy.AlwaysAsk;
    public TimeSpan FrameTimeout { get; init; } = TimeSpan.FromSeconds(30);
    public Func<string, long>? AvailableDiskBytesProvider { get; init; }
    public Func<string, string, Task<bool>>? ConfirmSasAsync { get; init; }
    public Func<Guid, string, OfferPayload, Task<bool>>? ConfirmOfferAsync { get; init; }
    public Func<byte[], bool>? ValidateQrToken { get; init; }
    public Action<TransferProgressSnapshot>? OnProgress { get; init; }
}

public sealed class TransferClientOptions
{
    public string? ExpectedFingerprintHex { get; init; }
    public byte[]? QrPairToken { get; init; }
    public TimeSpan FrameTimeout { get; init; } = TimeSpan.FromSeconds(30);
    public Func<string, string, Task<bool>>? ConfirmSasAsync { get; init; }
    public Action<TransferProgressSnapshot>? OnProgress { get; init; }
}

public sealed class TransferEngine
{
    private readonly DeviceIdentity _identity;
    private readonly TrustStore _trustStore;
    private readonly TimeProvider _tp;

    public TransferEngine(DeviceIdentity identity, TrustStore trustStore, TimeProvider? timeProvider = null)
    {
        _identity = identity;
        _trustStore = trustStore;
        _tp = timeProvider ?? TimeProvider.System;
    }

    public async Task<TransferSummary> AcceptSingleSessionAsync(TcpListener listener, TransferServerOptions opts, CancellationToken ct = default)
    {
        using TcpClient client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
        client.NoDelay = true;
        return await HandleInboundClientAsync(client, opts, ct).ConfigureAwait(false);
    }

    public async Task<TransferSummary> HandleInboundClientAsync(TcpClient tcpClient, TransferServerOptions opts, CancellationToken ct = default)
    {
        byte[]? peerFp = null;
        using var ssl = new SslStream(tcpClient.GetStream(), false, (_, cert, _, _) =>
        {
            if (cert is null) return false;
            var x = cert as X509Certificate2 ?? new X509Certificate2(cert);
            if (!DeviceIdentity.VerifySelfSignedCertificate(x, DeviceIdentity.DefaultClockSkewTolerance, _tp)) return false;
            peerFp = DeviceIdentity.ComputeSpkiSha256(x);
            return true;
        });

        await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
        {
            ServerCertificate = _identity.Certificate,
            ClientCertificateRequired = true,
            EnabledSslProtocols = SslProtocols.Tls13,
            EncryptionPolicy = EncryptionPolicy.RequireEncryption,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            ApplicationProtocols = new List<SslApplicationProtocol> { new(ProtocolConstants.TlsAlpn) },
        }, ct).ConfigureAwait(false);

        if (ssl.SslProtocol != SslProtocols.Tls13 || peerFp is null) throw new AuthenticationException("Mutual TLS 1.3 failed.");
        string peerFpHex = Convert.ToHexString(peerFp).ToLowerInvariant();

        (FrameHeader h1, byte[] p1) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, ct).ConfigureAwait(false);
        if (h1.Type != FrameType.Hello) throw new InvalidOperationException("Expected HELLO.");
        HelloPayload hello = WirePayloadCodec.DecodeHello(p1);
        var peerId = new Guid(hello.DeviceId);
        byte[] serverNonce = RandomNumberGenerator.GetBytes(32);

        TrustEvaluation eval = _trustStore.EvaluatePeer(peerId, peerFpHex);
        if (eval == TrustEvaluation.FingerprintMismatch)
        {
            await WriteFrameAsync(ssl, FrameType.HelloAck, WirePayloadCodec.EncodeHelloAck(new HelloAckPayload(1, PeerPlatform.Windows, 1, _identity.DeviceId.ToByteArray(), serverNonce, TrustStatusCode.FingerprintMismatch, _identity.DisplayName)), ct: ct).ConfigureAwait(false);
            throw new AuthenticationException($"Fingerprint mismatch for {peerId}.");
        }

        await WriteFrameAsync(ssl, FrameType.HelloAck, WirePayloadCodec.EncodeHelloAck(new HelloAckPayload(1, PeerPlatform.Windows, 1, _identity.DeviceId.ToByteArray(), serverNonce, eval == TrustEvaluation.Trusted ? TrustStatusCode.TrustedVerified : TrustStatusCode.Untrusted, _identity.DisplayName)), ct: ct).ConfigureAwait(false);

        if (eval == TrustEvaluation.Untrusted)
        {
            (FrameHeader hp, byte[] pp) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, ct).ConfigureAwait(false);
            if (hp.Type != FrameType.PairRequest) throw new AuthenticationException("Expected PAIR_REQUEST.");
            PairRequestPayload req = WirePayloadCodec.DecodePairRequest(pp);
            bool ok = false;
            string via = "sas";
            if (req.Action == PairingAction.Confirm)
            {
                if (req.Method == PairingMethod.QrOob)
                {
                    ok = opts.ValidateQrToken is not null && opts.ValidateQrToken(req.Token);
                    via = "qr";
                }
                else
                {
                    string sas = SasCalculator.Derive6DigitCode(peerFp, _identity.SpkiSha256, hello.ClientNonce, serverNonce);
                    ok = opts.ConfirmSasAsync is not null && await opts.ConfirmSasAsync(hello.DisplayName, sas).ConfigureAwait(false);
                }
            }
            if (!ok)
            {
                await WriteFrameAsync(ssl, FrameType.PairResponse, WirePayloadCodec.EncodePairResponse(new PairResponsePayload(PairingResponseStatus.Rejected, (ushort)ProtocolErrorCode.PairingFailed)), ct: ct).ConfigureAwait(false);
                throw new AuthenticationException("Pairing rejected.");
            }
            _trustStore.PinPeer(peerId, hello.DisplayName, peerFpHex, via, opts.DefaultPolicyForUntrusted);
            await WriteFrameAsync(ssl, FrameType.PairResponse, WirePayloadCodec.EncodePairResponse(new PairResponsePayload(PairingResponseStatus.Accepted, 0)), ct: ct).ConfigureAwait(false);
        }

        (FrameHeader ho, byte[] po) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, ct).ConfigureAwait(false);
        if (ho.Type != FrameType.Offer) throw new InvalidOperationException("Expected OFFER.");
        OfferPayload offer = WirePayloadCodec.DecodeOffer(po);

        bool approved = _trustStore.ShouldAutoAccept(peerId, peerFpHex) || (opts.ConfirmOfferAsync is not null && await opts.ConfirmOfferAsync(peerId, hello.DisplayName, offer).ConfigureAwait(false));
        if (!approved)
        {
            await WriteFrameAsync(ssl, FrameType.Decline, WirePayloadCodec.EncodeDecline(new DeclinePayload(offer.TransferId, (ushort)ProtocolErrorCode.UserDeclined)), ct: ct).ConfigureAwait(false);
            throw new OperationCanceledException("Offer declined.");
        }

        var staging = new Dictionary<uint, (OfferFileEntry Offer, PartFileManager Mgr)>();
        var acceptEntries = new List<AcceptFileEntry>(offer.Files.Count);
        ulong initialBytes = 0;

        try
        {
            ulong estimatedStagedBytes = 0;
            foreach (OfferFileEntry f in offer.Files)
            {
                var mgr = new PartFileManager(opts.ReceiveDirectory, f.RelativePath, offer.TransferId, f.SizeBytes, f.FileSha256);
                staging[f.FileId] = (f, mgr);
                estimatedStagedBytes += mgr.InspectResumableBytes();
            }

            try
            {
                DiskSpaceGuard.EnsureSufficientSpace(
                    opts.ReceiveDirectory,
                    offer.TotalBytes,
                    estimatedStagedBytes,
                    availableBytesProvider: opts.AvailableDiskBytesProvider);
            }
            catch (IOException)
            {
                await WriteFrameAsync(ssl, FrameType.Decline, WirePayloadCodec.EncodeDecline(new DeclinePayload(offer.TransferId, (ushort)ProtocolErrorCode.InsufficientSpace)), ct: ct).ConfigureAwait(false);
                throw;
            }

            foreach (OfferFileEntry f in offer.Files)
            {
                PartResumePlan plan = staging[f.FileId].Mgr.PrepareStaging();
                acceptEntries.Add(new AcceptFileEntry(f.FileId, plan.ResumeOffset, plan.PrefixSha256));
                initialBytes += plan.ResumeOffset;
            }

            await WriteFrameAsync(ssl, FrameType.Accept, WirePayloadCodec.EncodeAccept(new AcceptPayload(offer.TransferId, acceptEntries)), ct: ct).ConfigureAwait(false);
            var meter = new ThroughputMeter((long)offer.TotalBytes, (long)initialBytes, timeProvider: _tp);
            string txHex = Convert.ToHexString(offer.TransferId).ToLowerInvariant();
            var outPaths = new List<string>(offer.Files.Count);
            uint verified = 0;

            while (verified < offer.Files.Count)
            {
                (FrameHeader fh, byte[] fp) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, ct).ConfigureAwait(false);
                if (fh.Type == FrameType.ChunkData)
                {
                    ChunkDataPayload c = WirePayloadCodec.DecodeChunkData(fp);
                    (OfferFileEntry fo, PartFileManager mgr) = staging[c.FileId];
                    if ((fh.Flags & FrameFlags.TruncatePart) != 0 && c.Offset == 0) mgr.TruncateToZero();

                    bool ok;
                    try
                    {
                        ok = mgr.VerifyAndWriteChunk(c.Offset, c.Data, c.ChunkSha256);
                    }
                    catch (IOException ioEx) when (DiskSpaceGuard.IsDiskFullException(ioEx))
                    {
                        await WriteFrameAsync(ssl, FrameType.ChunkAck, WirePayloadCodec.EncodeChunkAck(new ChunkAckPayload(offer.TransferId, c.FileId, mgr.ExpectedOffset, ChunkAckStatus.IoError)), ct: ct).ConfigureAwait(false);
                        await WriteFrameAsync(ssl, FrameType.Error, WirePayloadCodec.EncodeError(new ErrorPayload(ProtocolErrorCode.InsufficientSpace, "Receiver disk full.")), ct: ct).ConfigureAwait(false);
                        throw;
                    }

                    await WriteFrameAsync(ssl, FrameType.ChunkAck, WirePayloadCodec.EncodeChunkAck(new ChunkAckPayload(offer.TransferId, c.FileId, mgr.ExpectedOffset, ok ? ChunkAckStatus.Ok : ChunkAckStatus.ChunkHashMismatch)), ct: ct).ConfigureAwait(false);
                    if (!ok) { mgr.PurgeCorruptedStaging(); throw new InvalidDataException($"Chunk SHA-256 mismatch for {fo.RelativePath}."); }
                    meter.RecordBytes(c.Data.Length);
                    opts.OnProgress?.Invoke(meter.CreateSnapshot(txHex, fo.RelativePath));
                }
                else if (fh.Type == FrameType.FileComplete)
                {
                    FileCompletePayload fc = WirePayloadCodec.DecodeFileComplete(fp);
                    (OfferFileEntry fo, PartFileManager mgr) = staging[fc.FileId];
                    (bool ok, string? finalPath) = mgr.VerifyFullFileAndPromote(fc.TotalBytes, fc.FileSha256);
                    await WriteFrameAsync(ssl, FrameType.FileVerified, WirePayloadCodec.EncodeFileVerified(new FileVerifiedPayload(offer.TransferId, fc.FileId, ok ? FileVerifyStatus.VerifiedOk : FileVerifyStatus.Sha256Mismatch)), ct: ct).ConfigureAwait(false);
                    if (!ok || finalPath is null) throw new InvalidDataException($"File SHA-256 mismatch for {fo.RelativePath}.");
                    verified++;
                    outPaths.Add(finalPath);
                    opts.OnProgress?.Invoke(meter.CreateSnapshot(txHex, fo.RelativePath));
                }
                else if (fh.Type == FrameType.Ping)
                {
                    await WriteFrameAsync(ssl, FrameType.Pong, fp, ct: ct).ConfigureAwait(false);
                }
                else
                {
                    throw new InvalidOperationException($"Unexpected frame {fh.Type}.");
                }
            }

            await WriteFrameAsync(ssl, FrameType.TransferComplete, WirePayloadCodec.EncodeTransferComplete(new TransferCompletePayload(offer.TransferId, verified, 0)), ct: ct).ConfigureAwait(false);
            return new TransferSummary(new Guid(offer.TransferId), hello.DisplayName, peerId, peerFpHex, (int)verified, (long)offer.TotalBytes, meter.GetBytesPerSecond(), outPaths);
        }
        finally
        {
            foreach ((_, PartFileManager m) in staging.Values) m.Dispose();
        }
    }

    public async Task<TransferSummary> SendFilesAsync(string host, ushort port, IReadOnlyList<TransferFileInput> inputs, TransferClientOptions opts, CancellationToken ct = default)
    {
        using var tcp = new TcpClient { NoDelay = true };
        await tcp.ConnectAsync(host, port, ct).ConfigureAwait(false);

        byte[]? serverFp = null;
        using var ssl = new SslStream(tcp.GetStream(), false, (_, cert, _, _) =>
        {
            if (cert is null) return false;
            var x = cert as X509Certificate2 ?? new X509Certificate2(cert);
            if (!DeviceIdentity.VerifySelfSignedCertificate(x, DeviceIdentity.DefaultClockSkewTolerance, _tp)) return false;
            serverFp = DeviceIdentity.ComputeSpkiSha256(x);
            return true;
        });

        await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
        {
            TargetHost = "kitdrop.local",
            EnabledSslProtocols = SslProtocols.Tls13,
            EncryptionPolicy = EncryptionPolicy.RequireEncryption,
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            ClientCertificates = new X509Certificate2Collection(_identity.Certificate),
            LocalCertificateSelectionCallback = (_, _, _, _, _) => _identity.Certificate,
            ApplicationProtocols = new List<SslApplicationProtocol> { new(ProtocolConstants.TlsAlpn) },
        }, ct).ConfigureAwait(false);

        if (ssl.SslProtocol != SslProtocols.Tls13 || serverFp is null) throw new AuthenticationException("Mutual TLS 1.3 failed.");
        string serverFpHex = Convert.ToHexString(serverFp).ToLowerInvariant();
        if (!string.IsNullOrWhiteSpace(opts.ExpectedFingerprintHex) && !serverFpHex.Equals(opts.ExpectedFingerprintHex, StringComparison.OrdinalIgnoreCase))
        {
            throw new AuthenticationException("Server fingerprint mismatch.");
        }

        byte[] clientNonce = RandomNumberGenerator.GetBytes(32);
        await WriteFrameAsync(ssl, FrameType.Hello, WirePayloadCodec.EncodeHello(new HelloPayload(1, PeerPlatform.Windows, 1, _identity.DeviceId.ToByteArray(), clientNonce, _identity.DisplayName)), ct: ct).ConfigureAwait(false);

        (FrameHeader ha, byte[] pa) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, ct).ConfigureAwait(false);
        if (ha.Type != FrameType.HelloAck) throw new InvalidOperationException("Expected HELLO_ACK.");
        HelloAckPayload ack = WirePayloadCodec.DecodeHelloAck(pa);
        var serverId = new Guid(ack.DeviceId);
        if (ack.TrustStatus == TrustStatusCode.FingerprintMismatch || _trustStore.EvaluatePeer(serverId, serverFpHex) == TrustEvaluation.FingerprintMismatch)
        {
            throw new AuthenticationException("Pinned fingerprint mismatch.");
        }

        if (ack.TrustStatus == TrustStatusCode.Untrusted || _trustStore.EvaluatePeer(serverId, serverFpHex) == TrustEvaluation.Untrusted)
        {
            PairingMethod method = opts.QrPairToken is { Length: > 0 } ? PairingMethod.QrOob : PairingMethod.Sas6Digit;
            bool confirm = true;
            if (method == PairingMethod.Sas6Digit)
            {
                string sas = SasCalculator.Derive6DigitCode(_identity.SpkiSha256, serverFp, clientNonce, ack.ServerNonce);
                confirm = opts.ConfirmSasAsync is not null && await opts.ConfirmSasAsync(ack.DisplayName, sas).ConfigureAwait(false);
            }
            await WriteFrameAsync(ssl, FrameType.PairRequest, WirePayloadCodec.EncodePairRequest(new PairRequestPayload(method, confirm ? PairingAction.Confirm : PairingAction.Reject, method == PairingMethod.QrOob ? opts.QrPairToken! : Array.Empty<byte>())), ct: ct).ConfigureAwait(false);
            if (!confirm) throw new AuthenticationException("SAS rejected.");
            (FrameHeader hpr, byte[] ppr) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, ct).ConfigureAwait(false);
            if (hpr.Type != FrameType.PairResponse || WirePayloadCodec.DecodePairResponse(ppr).Status != PairingResponseStatus.Accepted)
            {
                throw new AuthenticationException("Pairing failed.");
            }
            _trustStore.PinPeer(serverId, ack.DisplayName, serverFpHex, method == PairingMethod.QrOob ? "qr" : "sas");
        }

        byte[] transferId = RandomNumberGenerator.GetBytes(16);
        var offers = new List<OfferFileEntry>(inputs.Count);
        var sources = new Dictionary<uint, (string Path, OfferFileEntry Offer)>();
        ulong totalBytes = 0;

        for (int i = 0; i < inputs.Count; i++)
        {
            var fi = new FileInfo(inputs[i].SourcePath);
            string rel = PathSanitizer.ValidateRelativePath(inputs[i].RelativePath);
            byte[] sha = HashFilePrefix(fi.FullName, (ulong)fi.Length);
            uint fid = (uint)(i + 1);
            var entry = new OfferFileEntry(fid, (ulong)fi.Length, new DateTimeOffset(fi.LastWriteTimeUtc).ToUnixTimeMilliseconds(), sha, rel);
            offers.Add(entry);
            sources[fid] = (fi.FullName, entry);
            totalBytes += (ulong)fi.Length;
        }

        await WriteFrameAsync(ssl, FrameType.Offer, WirePayloadCodec.EncodeOffer(new OfferPayload(transferId, totalBytes, offers)), ct: ct).ConfigureAwait(false);
        (FrameHeader hd, byte[] pd) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, ct).ConfigureAwait(false);
        if (hd.Type == FrameType.Decline)
        {
            ushort reason = pd.Length >= 18 ? (ushort)((pd[16] << 8) | pd[17]) : (ushort)0;
            throw new OperationCanceledException($"Offer declined (reason 0x{reason:X4}).");
        }
        if (hd.Type != FrameType.Accept) throw new InvalidOperationException("Expected ACCEPT.");
        AcceptPayload accept = WirePayloadCodec.DecodeAccept(pd);

        long skipped = 0;
        var plan = new Dictionary<uint, (ulong Offset, bool Truncate)>();
        foreach (AcceptFileEntry a in accept.Files)
        {
            (string path, OfferFileEntry oe) = sources[a.FileId];
            ulong off = 0;
            bool trunc = false;
            if (a.ResumeOffset > 0 && a.ResumeOffset <= oe.SizeBytes)
            {
                if (HashFilePrefix(path, a.ResumeOffset).AsSpan().SequenceEqual(a.PrefixSha256)) { off = a.ResumeOffset; skipped += (long)off; }
                else trunc = true;
            }
            plan[a.FileId] = (off, trunc);
        }

        var meter = new ThroughputMeter((long)totalBytes, skipped, timeProvider: _tp);
        string txHex = Convert.ToHexString(transferId).ToLowerInvariant();
        byte[] chunkBuf = new byte[ProtocolConstants.MaxChunkSize];

        foreach (AcceptFileEntry a in accept.Files)
        {
            (string path, OfferFileEntry oe) = sources[a.FileId];
            (ulong off, bool truncFirst) = plan[a.FileId];

            if (oe.SizeBytes > off)
            {
                ulong remainingBytes = oe.SizeBytes - off;
                long expectedChunks = (long)((remainingBytes + (ulong)ProtocolConstants.MaxChunkSize - 1) / (ulong)ProtocolConstants.MaxChunkSize);

                using var window = new SemaphoreSlim(ProtocolConstants.InFlightChunkWindow, ProtocolConstants.InFlightChunkWindow);
                using var fileCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                var chunkSizes = new System.Collections.Concurrent.ConcurrentQueue<int>();

                Task ackTask = Task.Run(async () =>
                {
                    try
                    {
                        for (long acked = 0; acked < expectedChunks; acked++)
                        {
                            (FrameHeader hAck, byte[] pAck) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, fileCts.Token).ConfigureAwait(false);
                            if (hAck.Type == FrameType.Ping)
                            {
                                acked--;
                                continue;
                            }
                            if (hAck.Type == FrameType.Error)
                            {
                                throw new InvalidDataException("Receiver reported transfer error.");
                            }
                            if (hAck.Type != FrameType.ChunkAck || WirePayloadCodec.DecodeChunkAck(pAck).Status != ChunkAckStatus.Ok)
                            {
                                throw new InvalidDataException("Chunk rejected by receiver.");
                            }
                            if (chunkSizes.TryDequeue(out int chunkLen))
                            {
                                meter.RecordBytes(chunkLen);
                                opts.OnProgress?.Invoke(meter.CreateSnapshot(txHex, oe.RelativePath));
                            }
                            window.Release();
                        }
                    }
                    catch
                    {
                        fileCts.Cancel();
                        throw;
                    }
                }, CancellationToken.None);

                try
                {
                    await using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
                    fs.Position = (long)off;
                    while (off < oe.SizeBytes)
                    {
                        int r = await ReadFullOrEofAsync(fs, chunkBuf.AsMemory(0, (int)Math.Min((ulong)chunkBuf.Length, oe.SizeBytes - off)), fileCts.Token).ConfigureAwait(false);
                        if (r == 0) break;
                        await window.WaitAsync(fileCts.Token).ConfigureAwait(false);
                        byte[] data = chunkBuf.AsSpan(0, r).ToArray();
                        byte flags = truncFirst && off == 0 ? FrameFlags.TruncatePart : FrameFlags.None;
                        chunkSizes.Enqueue(r);
                        await WriteFrameAsync(ssl, FrameType.ChunkData, WirePayloadCodec.EncodeChunkData(new ChunkDataPayload(transferId, a.FileId, off, SHA256.HashData(data), data)), flags, fileCts.Token).ConfigureAwait(false);
                        off += (ulong)r;
                        truncFirst = false;
                    }
                }
                catch
                {
                    fileCts.Cancel();
                    try { await ackTask.ConfigureAwait(false); } catch { }
                    throw;
                }

                await ackTask.ConfigureAwait(false);
            }

            await WriteFrameAsync(ssl, FrameType.FileComplete, WirePayloadCodec.EncodeFileComplete(new FileCompletePayload(transferId, a.FileId, oe.SizeBytes, oe.FileSha256)), ct: ct).ConfigureAwait(false);
            (FrameHeader hv, byte[] pv) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, ct).ConfigureAwait(false);
            if (hv.Type != FrameType.FileVerified || WirePayloadCodec.DecodeFileVerified(pv).Status != FileVerifyStatus.VerifiedOk)
            {
                throw new InvalidDataException($"Receiver verification failed for {oe.RelativePath}.");
            }
        }

        (FrameHeader hDone, byte[] pDone) = await ReadFrameWithTimeoutAsync(ssl, opts.FrameTimeout, ct).ConfigureAwait(false);
        if (hDone.Type != FrameType.TransferComplete) throw new InvalidOperationException("Expected TRANSFER_COMPLETE.");
        TransferCompletePayload done = WirePayloadCodec.DecodeTransferComplete(pDone);
        return new TransferSummary(new Guid(transferId), ack.DisplayName, serverId, serverFpHex, (int)done.VerifiedFiles, (long)totalBytes, meter.GetBytesPerSecond(), Array.Empty<string>());
    }

    private static async Task WriteFrameAsync(Stream s, FrameType type, ReadOnlyMemory<byte> payload, byte flags = FrameFlags.None, CancellationToken ct = default)
    {
        await s.WriteAsync(FrameCodec.EncodeHeader(new FrameHeader(type, flags, (uint)payload.Length)), ct).ConfigureAwait(false);
        if (!payload.IsEmpty) await s.WriteAsync(payload, ct).ConfigureAwait(false);
        await s.FlushAsync(ct).ConfigureAwait(false);
    }

    private static async Task<(FrameHeader Header, byte[] Payload)> ReadFrameWithTimeoutAsync(Stream s, TimeSpan timeout, CancellationToken ct)
    {
        using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        readCts.CancelAfter(timeout);
        byte[] hdr = new byte[ProtocolConstants.FrameHeaderSize];
        await s.ReadExactlyAsync(hdr, readCts.Token).ConfigureAwait(false);
        FrameHeader h = FrameCodec.DecodeHeader(hdr);
        byte[] body = h.PayloadLength == 0 ? Array.Empty<byte>() : new byte[h.PayloadLength];
        if (body.Length > 0) await s.ReadExactlyAsync(body, readCts.Token).ConfigureAwait(false);
        return (h, body);
    }

    private static byte[] HashFilePrefix(string path, ulong len)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buf = new byte[64 * 1024];
        ulong rem = len;
        while (rem > 0)
        {
            int r = fs.Read(buf, 0, (int)Math.Min((ulong)buf.Length, rem));
            if (r <= 0) throw new EndOfStreamException();
            sha.AppendData(buf, 0, r);
            rem -= (ulong)r;
        }
        return sha.GetHashAndReset();
    }

    private static async Task<int> ReadFullOrEofAsync(Stream s, Memory<byte> dst, CancellationToken ct)
    {
        int total = 0;
        while (total < dst.Length)
        {
            int n = await s.ReadAsync(dst[total..], ct).ConfigureAwait(false);
            if (n == 0) break;
            total += n;
        }
        return total;
    }
}
"""

WINDOWS_APP_DROPZONE_FORM = r"""using System.Drawing;
using KitDrop.Core.Discovery;
using KitDrop.Core.Security;
using KitDrop.Core.UI;

namespace KitDrop.App;

public sealed class DropzoneForm : Form
{
    private static readonly Color BgSurface = Color.FromArgb(248, 250, 252);
    private static readonly Color CardSurface = Color.White;
    private static readonly Color BorderHairline = Color.FromArgb(203, 213, 225);
    private static readonly Color TextPrimary = Color.FromArgb(15, 23, 42);
    private static readonly Color TextMuted = Color.FromArgb(71, 85, 105);

    private readonly DesktopUiController _controller;
    private readonly Button _tabDropzone;
    private readonly Button _tabTransfers;
    private readonly Button _tabSettings;
    private readonly Panel _panelDropzone;
    private readonly Panel _panelTransfers;
    private readonly Panel _panelSettings;
    private readonly ComboBox _peerCombo;
    private readonly ListView _transferList;
    private readonly TextBox _receiveDirBox;
    private readonly ComboBox _policyCombo;
    private readonly Label _statusLabel;
    private List<DiscoveredPeer> _cachedPeers = new();

    public DropzoneForm(DesktopUiController controller)
    {
        _controller = controller;
        Text = "KitDrop";
        ClientSize = new Size(560, 400);
        MinimumSize = new Size(520, 360);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = BgSurface;
        ForeColor = TextPrimary;
        FormBorderStyle = FormBorderStyle.FixedSingle;
        MaximizeBox = false;

        var navBar = new Panel { Dock = DockStyle.Top, Height = 44, BackColor = CardSurface, Padding = new Padding(12, 8, 12, 8) };
        _tabDropzone = CreateFlatTabButton("Dropzone", 12);
        _tabTransfers = CreateFlatTabButton("Transfers", 116);
        _tabSettings = CreateFlatTabButton("Settings", 220);
        _tabDropzone.Click += (_, _) => SwitchView(0);
        _tabTransfers.Click += (_, _) => SwitchView(1);
        _tabSettings.Click += (_, _) => SwitchView(2);
        navBar.Controls.AddRange(new Control[] { _tabDropzone, _tabTransfers, _tabSettings });
        navBar.Paint += (_, e) =>
        {
            using var pen = new Pen(BorderHairline);
            e.Graphics.DrawLine(pen, 0, navBar.Height - 1, navBar.Width, navBar.Height - 1);
        };

        _statusLabel = new Label
        {
            Dock = DockStyle.Bottom,
            Height = 28,
            TextAlign = ContentAlignment.MiddleLeft,
            Padding = new Padding(12, 0, 12, 0),
            BackColor = CardSurface,
            ForeColor = TextMuted,
            Text = "TLS 1.3 port 53319 | mDNS + UDP 53318",
        };

        _panelDropzone = BuildDropzonePanel();
        _panelTransfers = BuildTransfersPanel();
        _panelSettings = BuildSettingsPanel();
        Controls.AddRange(new Control[] { _panelDropzone, _panelTransfers, _panelSettings, navBar, _statusLabel });

        _peerCombo = (ComboBox)_panelDropzone.Controls["peerCombo"]!;
        _transferList = (ListView)_panelTransfers.Controls["transferList"]!;
        _receiveDirBox = (TextBox)_panelSettings.Controls["receiveDirBox"]!;
        _policyCombo = (ComboBox)_panelSettings.Controls["policyCombo"]!;

        SwitchView(0);
        RefreshUi();
    }

    public void ShowSection(int index)
    {
        SwitchView(index);
        if (!Visible) Show();
        Activate();
    }

    public void RefreshUi()
    {
        _cachedPeers = _controller.GetPeers().ToList();
        object? selectedItem = _peerCombo.SelectedItem;
        _peerCombo.Items.Clear();
        foreach (DiscoveredPeer p in _cachedPeers)
        {
            _peerCombo.Items.Add($"{p.DisplayName} ({p.Address}:{p.TransferPort})");
        }
        if (_peerCombo.Items.Count > 0 && _peerCombo.SelectedIndex < 0)
        {
            _peerCombo.SelectedIndex = 0;
        }
        else if (selectedItem is not null && _peerCombo.Items.Contains(selectedItem))
        {
            _peerCombo.SelectedItem = selectedItem;
        }

        _transferList.BeginUpdate();
        _transferList.Items.Clear();
        foreach (DesktopTransferRow row in _controller.GetTransfers())
        {
            var lvi = new ListViewItem(row.FileName);
            lvi.SubItems.Add(row.PeerName);
            lvi.SubItems.Add(row.Direction);
            lvi.SubItems.Add($"{row.Fraction * 100:F0}%");
            lvi.SubItems.Add(row.RateText);
            lvi.SubItems.Add(row.EtaText);
            lvi.SubItems.Add(row.StateText);
            _transferList.Items.Add(lvi);
        }
        _transferList.EndUpdate();

        _receiveDirBox.Text = _controller.ReceiveDirectory;
        int targetPolicyIndex = (int)_controller.DefaultPolicy;
        if (_policyCombo.SelectedIndex != targetPolicyIndex && targetPolicyIndex >= 0 && targetPolicyIndex < _policyCombo.Items.Count)
        {
            _policyCombo.SelectedIndex = targetPolicyIndex;
        }
    }

    private Panel BuildDropzonePanel()
    {
        var panel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(16), BackColor = BgSurface };
        var peerLabel = new Label { Text = "Target Peer", Left = 16, Top = 14, Width = 90, ForeColor = TextMuted };
        var peerCombo = new ComboBox { Name = "peerCombo", Left = 110, Top = 10, Width = 310, DropDownStyle = ComboBoxStyle.DropDownList, FlatStyle = FlatStyle.Flat };
        var scanBtn = CreateFlatButton("Scan", 432, 9, 100, 28);
        scanBtn.Click += async (_, _) =>
        {
            _statusLabel.Text = "Scanning LAN via mDNS and UDP 53318";
            await _controller.ScanNetworkAsync();
            RefreshUi();
            _statusLabel.Text = $"Found {_cachedPeers.Count} peer(s)";
        };

        var dropTarget = new Panel
        {
            Left = 16,
            Top = 52,
            Width = 516,
            Height = 200,
            BackColor = CardSurface,
            AllowDrop = true,
        };
        dropTarget.Paint += (_, e) =>
        {
            using var pen = new Pen(BorderHairline, 1);
            e.Graphics.DrawRectangle(pen, 0, 0, dropTarget.Width - 1, dropTarget.Height - 1);
        };
        var dropHint = new Label
        {
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleCenter,
            ForeColor = TextMuted,
            Text = "Drop files here to send over mutual TLS 1.3",
        };
        dropTarget.Controls.Add(dropHint);
        dropTarget.DragEnter += (_, e) =>
        {
            if (e.Data?.GetDataPresent(DataFormats.FileDrop) == true) e.Effect = DragDropEffects.Copy;
        };
        dropTarget.DragDrop += async (_, e) =>
        {
            if (e.Data?.GetData(DataFormats.FileDrop) is string[] files && files.Length > 0)
            {
                await SendPathsAsync(files);
            }
        };

        var browseBtn = CreateFlatButton("Browse Files", 16, 266, 130, 30);
        browseBtn.Click += async (_, _) =>
        {
            using var dlg = new OpenFileDialog { Multiselect = true, Title = "Select files to send via KitDrop" };
            if (dlg.ShowDialog(this) == DialogResult.OK && dlg.FileNames.Length > 0)
            {
                await SendPathsAsync(dlg.FileNames);
            }
        };

        panel.Controls.AddRange(new Control[] { peerLabel, peerCombo, scanBtn, dropTarget, browseBtn });
        return panel;
    }

    private Panel BuildTransfersPanel()
    {
        var panel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(16), BackColor = BgSurface };
        var list = new ListView
        {
            Name = "transferList",
            Dock = DockStyle.Fill,
            View = View.Details,
            FullRowSelect = true,
            GridLines = true,
            BorderStyle = BorderStyle.FixedSingle,
            BackColor = CardSurface,
        };
        list.Columns.Add("File", 130);
        list.Columns.Add("Peer", 90);
        list.Columns.Add("Direction", 70);
        list.Columns.Add("Done", 48);
        list.Columns.Add("Rate", 75);
        list.Columns.Add("ETA", 52);
        list.Columns.Add("Status", 72);
        panel.Controls.Add(list);
        return panel;
    }

    private Panel BuildSettingsPanel()
    {
        var panel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(16), BackColor = BgSurface };
        var idLbl = new Label { Left = 16, Top = 16, Width = 110, Text = "Device ID", ForeColor = TextMuted };
        var idBox = new TextBox { Left = 132, Top = 13, Width = 400, ReadOnly = true, BorderStyle = BorderStyle.FixedSingle, BackColor = CardSurface, Text = _controller.Identity.DeviceId.ToString("D") };

        var fpLbl = new Label { Left = 16, Top = 48, Width = 110, Text = "SPKI SHA-256", ForeColor = TextMuted };
        var fpBox = new TextBox { Left = 132, Top = 45, Width = 400, ReadOnly = true, BorderStyle = BorderStyle.FixedSingle, BackColor = CardSurface, Text = _controller.Identity.FingerprintHex };

        var rxLbl = new Label { Left = 16, Top = 84, Width = 110, Text = "Save Folder", ForeColor = TextMuted };
        var rxBox = new TextBox { Name = "receiveDirBox", Left = 132, Top = 81, Width = 310, ReadOnly = true, BorderStyle = BorderStyle.FixedSingle, BackColor = CardSurface, Text = _controller.ReceiveDirectory };
        var rxBtn = CreateFlatButton("Change", 448, 80, 84, 25);
        rxBtn.Click += (_, _) =>
        {
            using var dlg = new FolderBrowserDialog { SelectedPath = _controller.ReceiveDirectory };
            if (dlg.ShowDialog(this) == DialogResult.OK && !string.IsNullOrWhiteSpace(dlg.SelectedPath))
            {
                _controller.ReceiveDirectory = dlg.SelectedPath;
                rxBox.Text = dlg.SelectedPath;
            }
        };

        var polLbl = new Label { Left = 16, Top = 120, Width = 110, Text = "Auto-Accept", ForeColor = TextMuted };
        var polCombo = new ComboBox { Name = "policyCombo", Left = 132, Top = 117, Width = 220, DropDownStyle = ComboBoxStyle.DropDownList, FlatStyle = FlatStyle.Flat };
        polCombo.Items.AddRange(new object[] { "AlwaysAsk", "TrustedPeers", "SessionOnly" });
        polCombo.SelectedIndex = 0;
        polCombo.SelectedIndexChanged += (_, _) =>
        {
            _controller.DefaultPolicy = polCombo.SelectedIndex switch
            {
                1 => AutoAcceptPolicy.TrustedPeers,
                2 => AutoAcceptPolicy.SessionOnly,
                _ => AutoAcceptPolicy.AlwaysAsk,
            };
        };

        var defaultsLbl = new Label
        {
            Left = 16,
            Top = 164,
            Width = 516,
            Height = 48,
            ForeColor = TextMuted,
            Text = "Defaults: TLS 1.3 port 53319 | mDNS + UDP 53318 | 2 MiB chunks | .part resume + SHA-256",
        };

        panel.Controls.AddRange(new Control[] { idLbl, idBox, fpLbl, fpBox, rxLbl, rxBox, rxBtn, polLbl, polCombo, defaultsLbl });
        return panel;
    }

    private async Task SendPathsAsync(string[] paths)
    {
        if (_peerCombo.SelectedIndex < 0 || _peerCombo.SelectedIndex >= _cachedPeers.Count)
        {
            _statusLabel.Text = "Select or scan for a target peer before sending.";
            return;
        }
        DiscoveredPeer target = _cachedPeers[_peerCombo.SelectedIndex];
        SwitchView(1);
        try
        {
            await _controller.SendFilesToPeerAsync(target, paths);
            _statusLabel.Text = $"Sent {paths.Length} file(s) to {target.DisplayName}";
        }
        catch (Exception ex)
        {
            _statusLabel.Text = $"Send error: {ex.Message}";
        }
    }

    private void SwitchView(int idx)
    {
        _panelDropzone.Visible = idx == 0;
        _panelTransfers.Visible = idx == 1;
        _panelSettings.Visible = idx == 2;
    }

    private static Button CreateFlatTabButton(string text, int left) => CreateFlatButton(text, left, 8, 96, 28);

    private static Button CreateFlatButton(string text, int left, int top, int width, int height)
    {
        var btn = new Button
        {
            Text = text,
            Left = left,
            Top = top,
            Width = width,
            Height = height,
            FlatStyle = FlatStyle.Flat,
            BackColor = CardSurface,
            ForeColor = TextPrimary,
        };
        btn.FlatAppearance.BorderSize = 1;
        btn.FlatAppearance.BorderColor = BorderHairline;
        return btn;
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


def write_ci_fix_files(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    files: tuple[tuple[str, str], ...] = (
        ("android/gradle.properties", ANDROID_GRADLE_PROPERTIES),
        ("android/app/src/main/res/values/strings.xml", ANDROID_STRINGS_XML),
        ("android/app/src/main/kotlin/dev/kitdrop/android/ui/KitDropScreens.kt", ANDROID_COMPOSE_SCREENS),
        ("windows/src/KitDrop.Core/Discovery/LanDiscoveryService.cs", CS_MDNS_AND_DISCOVERY),
        ("windows/src/KitDrop.Core/Transfer/TransferEngine.cs", CS_TRANSFER_ENGINE),
        ("windows/src/KitDrop.App/DropzoneForm.cs", WINDOWS_APP_DROPZONE_FORM),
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

    commit_args.extend(["commit", "-m", "Enable AndroidX in gradle.properties and fix SendProbeAsync parameter name"])
    run_git(commit_args, cwd=repo_dir, check=True)
    return True


def push_main(repo_dir: Path) -> None:
    has_head = run_git(["rev-parse", "--verify", "HEAD"], cwd=repo_dir, check=False).returncode == 0
    if not has_head:
        raise RuntimeError("Cannot push 'main': repository has no commits.")
    run_git(["push", "-u", "origin", "main"], cwd=repo_dir, check=True, capture=False)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="fix_ci.py",
        description="Fix AndroidX gradle.properties and Windows LanDiscoveryService signature, then push.",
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
        write_ci_fix_files(repo_dir)
        ensure_git_repository(repo_dir)
        configure_remote(repo_dir, remote)
        stage_all(repo_dir)
        commit_if_changed(repo_dir)
        push_main(repo_dir)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"KitDrop CI fixes pushed at {repo_dir} (origin -> {remote}, branch -> main).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
