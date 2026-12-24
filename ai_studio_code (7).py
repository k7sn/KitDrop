#!/usr/bin/env python3
"""Create/update KitDrop Step 4: Android Compose/Material 3 UI (Radar, Active Transfers,
Settings) and Windows flat tray/dropzone/notification UI wired to the core, then stage,
commit, and push to origin main.

Usage:
    python step4_ui.py
    python step4_ui.py --dir <path-to-repo> --remote <git-remote-url>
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

MONOREPO_DIRS: tuple[str, ...] = (
    "docs",
    "shared-spec",
    "android",
    "windows",
    "tools/sim",
    "scripts",
)

# ---------------------------------------------------------------------------
# Android Compose / Material 3 UI + ViewModel/Controller + Unit Tests
# ---------------------------------------------------------------------------

ANDROID_ROOT_BUILD_GRADLE_KTS = r"""plugins {
    kotlin("jvm") version "2.0.21" apply false
    kotlin("android") version "2.0.21" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.0.21" apply false
    id("com.android.application") version "8.7.3" apply false
}
"""

ANDROID_APP_BUILD_GRADLE_KTS = r"""plugins {
    id("com.android.application")
    kotlin("android")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "dev.kitdrop.android"
    compileSdk = 34

    defaultConfig {
        applicationId = "dev.kitdrop.android"
        minSdk = 26
        targetSdk = 34
        versionCode = 1
        versionName = "0.1.0"
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

dependencies {
    implementation(project(":core-protocol"))
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.activity:activity-compose:1.9.2")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.6")

    val composeBom = platform("androidx.compose:compose-bom:2024.09.03")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui-tooling-preview")

    testImplementation("junit:junit:4.13.2")
}
"""

ANDROID_MANIFEST_XML = r"""<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">

    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
    <uses-permission android:name="android.permission.ACCESS_WIFI_STATE" />
    <uses-permission android:name="android.permission.CHANGE_WIFI_MULTICAST_STATE" />
    <uses-permission android:name="android.permission.WAKE_LOCK" />
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE" />
    <uses-permission android:name="android.permission.FOREGROUND_SERVICE_DATA_SYNC" />
    <uses-permission android:name="android.permission.POST_NOTIFICATIONS" />

    <application
        android:allowBackup="false"
        android:label="@string/app_name"
        android:theme="@android:style/Theme.Material.Light.NoActionBar">

        <activity
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>

        <service
            android:name=".service.TransferForegroundService"
            android:exported="false"
            android:foregroundServiceType="dataSync" />
    </application>
</manifest>
"""

ANDROID_UI_STATE = r"""package dev.kitdrop.android.ui

import dev.kitdrop.android.service.TransferNotificationFormatter
import dev.kitdrop.protocol.AutoAcceptPolicy
import dev.kitdrop.protocol.DeviceIdentity
import dev.kitdrop.protocol.DiscoveryCodec
import dev.kitdrop.protocol.DiscoveryMessageType
import dev.kitdrop.protocol.DiscoveryPacket
import dev.kitdrop.protocol.PeerPlatform
import dev.kitdrop.protocol.ProtocolConstants
import dev.kitdrop.protocol.QrPairingPayload
import dev.kitdrop.protocol.TransferProgressSnapshot
import dev.kitdrop.protocol.TrustEvaluation
import dev.kitdrop.protocol.TrustStore
import dev.kitdrop.protocol.bytesToUuid
import dev.kitdrop.protocol.toHexLower
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executors

enum class KitDropTab(val label: String) {
    RADAR("Radar"),
    TRANSFERS("Transfers"),
    SETTINGS("Settings"),
}

enum class TransferDirection(val label: String) {
    SENDING("Sending"),
    RECEIVING("Receiving"),
}

enum class TransferItemStatus(val label: String) {
    IN_PROGRESS("Transferring"),
    VERIFYING("Verifying SHA-256"),
    COMPLETED("Verified"),
    FAILED("Failed"),
    CANCELLED("Cancelled"),
}

data class PeerRowUi(
    val deviceId: UUID,
    val displayName: String,
    val platformLabel: String,
    val host: String,
    val port: Int,
    val fingerprintHex: String,
    val trustEvaluation: TrustEvaluation,
)

data class TransferRowUi(
    val transferId: String,
    val fileName: String,
    val peerName: String,
    val direction: TransferDirection,
    val fraction: Float,
    val bytesCompleted: Long,
    val totalBytes: Long,
    val rateLabel: String,
    val etaLabel: String,
    val status: TransferItemStatus,
)

data class SasPromptUi(
    val peerName: String,
    val sasCode: String,
)

data class KitDropUiState(
    val selectedTab: KitDropTab = KitDropTab.RADAR,
    val localDisplayName: String = "Android Device",
    val localDeviceId: String = "",
    val localFingerprintHex: String = "",
    val receiverEnabled: Boolean = false,
    val scanning: Boolean = false,
    val defaultAutoAcceptPolicy: AutoAcceptPolicy = AutoAcceptPolicy.ALWAYS_ASK,
    val peers: List<PeerRowUi> = emptyList(),
    val transfers: List<TransferRowUi> = emptyList(),
    val pendingSasPrompt: SasPromptUi? = null,
    val statusBanner: String = "Offline LAN ready (TLS 1.3 port 53319)",
)

class KitDropUiController(
    initialIdentity: DeviceIdentity = DeviceIdentity.createEphemeral("Android"),
    val trustStore: TrustStore = TrustStore(),
    private val clockMs: () -> Long = { System.currentTimeMillis() },
) {
    private val listeners = CopyOnWriteArrayList<(KitDropUiState) -> Unit>()
    private val discoveryExecutor = Executors.newSingleThreadExecutor()
    private val peerMap = LinkedHashMap<UUID, PeerRowUi>()
    private val transferMap = LinkedHashMap<String, TransferRowUi>()
    private var sasDecisionCallback: ((Boolean) -> Unit)? = null

    @Volatile
    var identity: DeviceIdentity = initialIdentity
        private set

    @Volatile
    var state: KitDropUiState = KitDropUiState(
        localDisplayName = initialIdentity.displayName,
        localDeviceId = initialIdentity.deviceId.toString(),
        localFingerprintHex = initialIdentity.fingerprintHex,
    )
        private set

    fun addListener(listener: (KitDropUiState) -> Unit) {
        listeners.add(listener)
        listener(state)
    }

    fun removeListener(listener: (KitDropUiState) -> Unit) {
        listeners.remove(listener)
    }

    @Synchronized
    fun selectTab(tab: KitDropTab) {
        updateState(state.copy(selectedTab = tab))
    }

    @Synchronized
    fun setReceiverEnabled(enabled: Boolean) {
        val banner = if (enabled) {
            "Receiver active on TLS 1.3 port ${ProtocolConstants.TRANSFER_TCP_PORT}"
        } else {
            "Receiver paused"
        }
        updateState(state.copy(receiverEnabled = enabled, statusBanner = banner))
    }

    @Synchronized
    fun updateDisplayName(newName: String) {
        val clean = newName.trim().take(48)
        if (clean.isEmpty()) return
        identity = DeviceIdentity(identity.deviceId, clean, identity.keyPair, identity.certificate)
        updateState(state.copy(localDisplayName = clean, statusBanner = "Display name updated to $clean"))
    }

    @Synchronized
    fun updateDefaultPolicy(policy: AutoAcceptPolicy) {
        updateState(state.copy(defaultAutoAcceptPolicy = policy, statusBanner = "Policy set to ${policy.name}"))
    }

    @Synchronized
    fun upsertDiscoveredPeer(
        deviceId: UUID,
        displayName: String,
        platform: PeerPlatform,
        host: String,
        port: Int,
        fingerprintHex: String,
    ) {
        if (deviceId == identity.deviceId) return
        val trust = trustStore.evaluatePeer(deviceId, fingerprintHex)
        val platformLabel = if (platform == PeerPlatform.ANDROID) "Android" else "Windows"
        peerMap[deviceId] = PeerRowUi(deviceId, displayName, platformLabel, host, port, fingerprintHex.lowercase(), trust)
        updateState(state.copy(peers = peerMap.values.toList()))
    }

    @Synchronized
    fun pinPeerByQrUri(uriText: String): PeerRowUi {
        val parsed = QrPairingPayload.parse(uriText)
        trustStore.pinPeer(parsed.deviceId, parsed.displayName, parsed.fingerprintHex, "qr", state.defaultAutoAcceptPolicy)
        val row = PeerRowUi(
            parsed.deviceId,
            parsed.displayName,
            "Peer",
            parsed.host,
            parsed.port,
            parsed.fingerprintHex,
            TrustEvaluation.TRUSTED,
        )
        peerMap[parsed.deviceId] = row
        updateState(state.copy(peers = peerMap.values.toList(), statusBanner = "Pinned ${parsed.displayName} via QR"))
        return row
    }

    @Synchronized
    fun recordTransferProgress(
        snapshot: TransferProgressSnapshot,
        peerName: String,
        direction: TransferDirection,
    ) {
        val etaText = snapshot.estimatedRemainingSeconds?.let { sec ->
            String.format(java.util.Locale.US, "%02d:%02d", sec / 60L, sec % 60L)
        } ?: "--:--"
        val status = if (snapshot.bytesCompleted >= snapshot.totalBytes && snapshot.totalBytes > 0L) {
            TransferItemStatus.VERIFYING
        } else {
            TransferItemStatus.IN_PROGRESS
        }
        transferMap[snapshot.transferId] = TransferRowUi(
            transferId = snapshot.transferId,
            fileName = snapshot.currentFile,
            peerName = peerName,
            direction = direction,
            fraction = snapshot.fraction.toFloat().coerceIn(0f, 1f),
            bytesCompleted = snapshot.bytesCompleted,
            totalBytes = snapshot.totalBytes,
            rateLabel = TransferNotificationFormatter.formatRate(snapshot.bytesPerSecond),
            etaLabel = etaText,
            status = status,
        )
        updateState(state.copy(transfers = transferMap.values.reversed()))
    }

    @Synchronized
    fun markTransferCompleted(transferId: String, status: TransferItemStatus, message: String) {
        val existing = transferMap[transferId]
        if (existing != null) {
            transferMap[transferId] = existing.copy(
                fraction = if (status == TransferItemStatus.COMPLETED) 1f else existing.fraction,
                status = status,
                etaLabel = "00:00",
            )
        }
        updateState(state.copy(transfers = transferMap.values.reversed(), statusBanner = message))
    }

    @Synchronized
    fun requestSasConfirmation(peerName: String, sasCode: String, onDecision: (Boolean) -> Unit) {
        sasDecisionCallback = onDecision
        updateState(state.copy(pendingSasPrompt = SasPromptUi(peerName, sasCode)))
    }

    @Synchronized
    fun resolveSasConfirmation(accepted: Boolean) {
        val cb = sasDecisionCallback
        sasDecisionCallback = null
        updateState(state.copy(pendingSasPrompt = null))
        cb?.invoke(accepted)
    }

    fun triggerLanProbe() {
        updateState(state.copy(scanning = true, statusBanner = "Scanning LAN via mDNS and UDP 53318"))
        discoveryExecutor.execute {
            runCatching {
                val probe = DiscoveryCodec.encode(
                    DiscoveryPacket(
                        DiscoveryMessageType.PROBE,
                        ProtocolConstants.DISCOVERY_FLAGS_DEFAULT,
                        ProtocolConstants.TRANSFER_TCP_PORT,
                        identity.deviceIdBytes(),
                        identity.spkiSha256,
                        PeerPlatform.ANDROID,
                        identity.displayName,
                    ),
                )
                DatagramSocket().use { sock ->
                    sock.broadcast = true
                    sock.soTimeout = 1500
                    sock.send(DatagramPacket(probe, probe.size, InetAddress.getByName("255.255.255.255"), ProtocolConstants.DISCOVERY_UDP_PORT))
                    sock.send(DatagramPacket(probe, probe.size, InetAddress.getByName(ProtocolConstants.DISCOVERY_IPV4_MULTICAST), ProtocolConstants.DISCOVERY_UDP_PORT))
                    val rxBuf = ByteArray(512)
                    val deadline = clockMs() + 1400L
                    while (clockMs() < deadline) {
                        val dp = DatagramPacket(rxBuf, rxBuf.size)
                        sock.receive(dp)
                        val pkt = DiscoveryCodec.decode(dp.data.copyOf(dp.length))
                        val remoteId = bytesToUuid(pkt.deviceId)
                        if (pkt.messageType == DiscoveryMessageType.ANNOUNCE && remoteId != identity.deviceId) {
                            val ep = dp.socketAddress as? InetSocketAddress
                            upsertDiscoveredPeer(
                                remoteId,
                                pkt.displayName,
                                pkt.platform,
                                ep?.address?.hostAddress ?: dp.address.hostAddress ?: "",
                                pkt.transferPort,
                                pkt.spkiSha256.toHexLower(),
                            )
                        }
                    }
                }
            }
            updateState(state.copy(scanning = false, statusBanner = "LAN scan complete (${peerMap.size} peer(s))"))
        }
    }

    fun shutdown() {
        discoveryExecutor.shutdownNow()
    }

    private fun updateState(next: KitDropUiState) {
        state = next
        for (listener in listeners) {
            listener(next)
        }
    }
}
"""

ANDROID_COMPOSE_THEME = r"""package dev.kitdrop.android.ui

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Typography
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val KitDropLightColors = lightColorScheme(
    primary = Color(0xFF1F2937),
    onPrimary = Color(0xFFFFFFFF),
    secondary = Color(0xFF475569),
    onSecondary = Color(0xFFFFFFFF),
    background = Color(0xFFF8FAFC),
    onBackground = Color(0xFF0F172A),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFF1F5F9),
    onSurfaceVariant = Color(0xFF475569),
    outline = Color(0xFFCBD5E1),
    outlineVariant = Color(0xFFE2E8F0),
    error = Color(0xFFB91C1C),
    onError = Color(0xFFFFFFFF),
)

@Composable
fun KitDropTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = KitDropLightColors,
        typography = Typography(),
        content = content,
    )
}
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
                            Text(if (uiState.scanning) "Scanning..." else "Scan LAN")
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
            items(uiState.peers, key = { it.deviceId }) { peer ->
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
                    label = { Text("kitdrop://pair?v=1&...") },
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

ANDROID_MAIN_ACTIVITY = r"""package dev.kitdrop.android

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import dev.kitdrop.android.service.TransferForegroundService
import dev.kitdrop.android.ui.KitDropAppShell
import dev.kitdrop.android.ui.KitDropTheme
import dev.kitdrop.android.ui.KitDropUiController
import dev.kitdrop.android.ui.PeerRowUi
import dev.kitdrop.protocol.DeviceIdentity

class MainActivity : ComponentActivity() {
    private lateinit var controller: KitDropUiController
    private var pendingTargetPeer: PeerRowUi? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        controller = KitDropUiController(DeviceIdentity.createEphemeral(Build.MODEL ?: "Android"))

        setContent {
            var uiState by remember { mutableStateOf(controller.state) }

            DisposableEffect(controller) {
                val listener: (dev.kitdrop.android.ui.KitDropUiState) -> Unit = { updated ->
                    runOnUiThread { uiState = updated }
                }
                controller.addListener(listener)
                onDispose { controller.removeListener(listener) }
            }

            val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenMultipleDocuments()) { uris ->
                val target = pendingTargetPeer
                pendingTargetPeer = null
                if (target != null && uris.isNotEmpty()) {
                    dispatchSendService(target, uris)
                }
            }

            KitDropTheme {
                KitDropAppShell(
                    uiState = uiState,
                    onSelectTab = controller::selectTab,
                    onToggleReceiver = { enabled ->
                        controller.setReceiverEnabled(enabled)
                        val intent = Intent(this, TransferForegroundService::class.java).apply {
                            action = if (enabled) {
                                TransferForegroundService.ACTION_START_RECEIVER
                            } else {
                                TransferForegroundService.ACTION_STOP
                            }
                        }
                        if (enabled) startForegroundService(intent) else startService(intent)
                    },
                    onScanPeers = controller::triggerLanProbe,
                    onSendFilesToPeer = { peer ->
                        pendingTargetPeer = peer
                        picker.launch(arrayOf("*/*"))
                    },
                    onPairByQrUri = { uri ->
                        runCatching { controller.pinPeerByQrUri(uri) }
                    },
                    onUpdateDisplayName = controller::updateDisplayName,
                    onUpdatePolicy = controller::updateDefaultPolicy,
                    onResolveSas = controller::resolveSasConfirmation,
                )
            }
        }
    }

    override fun onDestroy() {
        controller.shutdown()
        super.onDestroy()
    }

    private fun dispatchSendService(peer: PeerRowUi, uris: List<Uri>) {
        val intent = Intent(this, TransferForegroundService::class.java).apply {
            action = TransferForegroundService.ACTION_SEND_URIS
            putExtra(TransferForegroundService.EXTRA_HOST, peer.host)
            putExtra(TransferForegroundService.EXTRA_PORT, peer.port)
            putExtra(TransferForegroundService.EXTRA_EXPECTED_FP, peer.fingerprintHex)
            putParcelableArrayListExtra(TransferForegroundService.EXTRA_URIS, ArrayList(uris))
        }
        startForegroundService(intent)
    }
}
"""

ANDROID_UI_STATE_TEST = r"""package dev.kitdrop.android

import dev.kitdrop.android.ui.KitDropTab
import dev.kitdrop.android.ui.KitDropUiController
import dev.kitdrop.android.ui.TransferDirection
import dev.kitdrop.android.ui.TransferItemStatus
import dev.kitdrop.protocol.AutoAcceptPolicy
import dev.kitdrop.protocol.DeviceIdentity
import dev.kitdrop.protocol.PeerPlatform
import dev.kitdrop.protocol.TransferProgressSnapshot
import dev.kitdrop.protocol.TrustEvaluation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class KitDropUiStateTest {
    @Test
    fun uiControllerUpdatesTabsPeersTransfersAndSasCleanly() {
        val local = DeviceIdentity.createEphemeral("Pixel-8")
        val remote = DeviceIdentity.createEphemeral("Desktop-Win")
        val controller = KitDropUiController(local)

        controller.selectTab(KitDropTab.TRANSFERS)
        assertEquals(KitDropTab.TRANSFERS, controller.state.selectedTab)

        controller.upsertDiscoveredPeer(
            remote.deviceId,
            remote.displayName,
            PeerPlatform.WINDOWS,
            "192.168.1.50",
            53319,
            remote.fingerprintHex,
        )
        assertEquals(1, controller.state.peers.size)
        assertEquals(TrustEvaluation.UNTRUSTED, controller.state.peers[0].trustEvaluation)

        val uri = remote.buildQrPairingUri("192.168.1.50", 53319, ByteArray(16) { 0x42 })
        val pinned = controller.pinPeerByQrUri(uri)
        assertEquals(TrustEvaluation.TRUSTED, pinned.trustEvaluation)

        controller.recordTransferProgress(
            TransferProgressSnapshot("tx-1", "clip.mp4", 2_097_152L, 4_194_304L, 0.5, 2_097_152.0, 1L),
            "Desktop-Win",
            TransferDirection.SENDING,
        )
        assertEquals(1, controller.state.transfers.size)
        assertEquals("00:01", controller.state.transfers[0].etaLabel)

        controller.markTransferCompleted("tx-1", TransferItemStatus.COMPLETED, "Verified clip.mp4")
        assertEquals(TransferItemStatus.COMPLETED, controller.state.transfers[0].status)

        var sasOutcome: Boolean? = null
        controller.requestSasConfirmation("Desktop-Win", "123456") { sasOutcome = it }
        assertNotNull(controller.state.pendingSasPrompt)
        controller.resolveSasConfirmation(true)
        assertNull(controller.state.pendingSasPrompt)
        assertEquals(true, sasOutcome)

        controller.updateDefaultPolicy(AutoAcceptPolicy.TRUSTED_PEERS)
        assertEquals(AutoAcceptPolicy.TRUSTED_PEERS, controller.state.defaultAutoAcceptPolicy)
        assertFalse(controller.state.statusBanner.any { it.code > 127 })
        assertTrue(KitDropTab.entries.all { tab -> tab.label.all { it.code <= 127 } })
        controller.shutdown()
    }
}
"""

# ---------------------------------------------------------------------------
# Windows Tray / Dropzone / Notification UI + Core Controller + Tests
# ---------------------------------------------------------------------------

WINDOWS_SLN = r"""
Microsoft Visual Studio Solution File, Format Version 12.00
# Visual Studio Version 17
VisualStudioVersion = 17.0.31903.59
MinimumVisualStudioVersion = 10.0.40219.1
Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "KitDrop.Core", "src\KitDrop.Core\KitDrop.Core.csproj", "{B4C1A101-7D2E-4E6B-9A11-000000000001}"
EndProject
Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "KitDrop.Core.Tests", "tests\KitDrop.Core.Tests\KitDrop.Core.Tests.csproj", "{B4C1A101-7D2E-4E6B-9A11-000000000002}"
EndProject
Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "KitDrop.Cli", "src\KitDrop.Cli\KitDrop.Cli.csproj", "{B4C1A101-7D2E-4E6B-9A11-000000000003}"
EndProject
Project("{FAE04EC0-301F-11D3-BF4B-00C04F79EFBC}") = "KitDrop.App", "src\KitDrop.App\KitDrop.App.csproj", "{B4C1A101-7D2E-4E6B-9A11-000000000004}"
EndProject
Global
	GlobalSection(SolutionConfigurationPlatforms) = preSolution
		Debug|Any CPU = Debug|Any CPU
		Release|Any CPU = Release|Any CPU
	EndGlobalSection
	GlobalSection(ProjectConfigurationPlatforms) = postSolution
		{B4C1A101-7D2E-4E6B-9A11-000000000001}.Debug|Any CPU.ActiveCfg = Debug|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000001}.Debug|Any CPU.Build.0 = Debug|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000001}.Release|Any CPU.ActiveCfg = Release|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000001}.Release|Any CPU.Build.0 = Release|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000002}.Debug|Any CPU.ActiveCfg = Debug|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000002}.Debug|Any CPU.Build.0 = Debug|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000002}.Release|Any CPU.ActiveCfg = Release|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000002}.Release|Any CPU.Build.0 = Release|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000003}.Debug|Any CPU.ActiveCfg = Debug|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000003}.Debug|Any CPU.Build.0 = Debug|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000003}.Release|Any CPU.ActiveCfg = Release|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000003}.Release|Any CPU.Build.0 = Release|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000004}.Debug|Any CPU.ActiveCfg = Debug|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000004}.Debug|Any CPU.Build.0 = Debug|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000004}.Release|Any CPU.ActiveCfg = Release|Any CPU
		{B4C1A101-7D2E-4E6B-9A11-000000000004}.Release|Any CPU.Build.0 = Release|Any CPU
	EndGlobalSection
	GlobalSection(SolutionProperties) = preSolution
		HideSolutionNode = FALSE
	EndGlobalSection
EndGlobal
"""

CS_DESKTOP_UI_CONTROLLER = r"""using System.Net;
using System.Net.Sockets;
using KitDrop.Core.Discovery;
using KitDrop.Core.Protocol;
using KitDrop.Core.Security;
using KitDrop.Core.Transfer;

namespace KitDrop.Core.UI;

public enum DesktopNotificationKind { Info, Offer, Completed, Error }

public sealed record DesktopNotification(string Title, string Body, DesktopNotificationKind Kind);

public sealed record DesktopTransferRow(
    string TransferId,
    string FileName,
    string PeerName,
    string Direction,
    double Fraction,
    string RateText,
    string EtaText,
    string StateText);

public sealed class DesktopUiController : IAsyncDisposable
{
    private readonly object _sync = new();
    private readonly DeviceIdentity _identity;
    private readonly TrustStore _trustStore;
    private readonly TransferEngine _engine;
    private readonly LanDiscoveryService _discovery;
    private readonly Dictionary<string, DesktopTransferRow> _transfers = new(StringComparer.Ordinal);
    private TcpListener? _listener;
    private CancellationTokenSource? _receiverCts;
    private Task? _receiverTask;

    public string ReceiveDirectory { get; set; }
    public AutoAcceptPolicy DefaultPolicy { get; set; } = AutoAcceptPolicy.AlwaysAsk;
    public Func<string, string, Task<bool>>? ConfirmSasAsync { get; set; }
    public Func<Guid, string, OfferPayload, Task<bool>>? ConfirmOfferAsync { get; set; }

    public event Action? StateChanged;
    public event Action<DesktopNotification>? NotificationRaised;

    public DeviceIdentity Identity => _identity;

    public DesktopUiController(
        DeviceIdentity identity,
        TrustStore trustStore,
        string receiveDirectory,
        LanDiscoveryService? discoveryService = null)
    {
        _identity = identity;
        _trustStore = trustStore;
        ReceiveDirectory = receiveDirectory;
        _engine = new TransferEngine(identity, trustStore);
        _discovery = discoveryService ?? new LanDiscoveryService(identity);
    }

    public IReadOnlyList<DiscoveredPeer> GetPeers() => _discovery.GetActivePeers();

    public IReadOnlyList<DesktopTransferRow> GetTransfers()
    {
        lock (_sync)
        {
            return _transfers.Values.Reverse().ToList();
        }
    }

    public void StartBackgroundServices(ushort listenPort = ProtocolConstants.TransferTcpPort)
    {
        _discovery.Start();
        if (_listener is not null) return;

        _receiverCts = new CancellationTokenSource();
        _listener = new TcpListener(IPAddress.Any, listenPort);
        _listener.Start();
        _receiverTask = Task.Run(() => ReceiveLoopAsync(_receiverCts.Token));
        RaiseNotification("KitDrop Ready", $"Listening on TLS 1.3 port {listenPort}", DesktopNotificationKind.Info);
    }

    public async Task ScanNetworkAsync(CancellationToken ct = default)
    {
        await _discovery.SendProbeAsync(cancellationToken: ct).ConfigureAwait(false);
        StateChanged?.Invoke();
    }

    public async Task<TransferSummary> SendFilesToPeerAsync(
        DiscoveredPeer peer,
        IReadOnlyList<string> filePaths,
        CancellationToken ct = default)
    {
        if (filePaths.Count == 0) throw new ArgumentException("No files selected.", nameof(filePaths));
        var inputs = filePaths.Select(p => new TransferFileInput(Path.GetFullPath(p), Path.GetFileName(p))).ToList();
        string txKey = Guid.NewGuid().ToString("N");
        UpsertTransfer(new DesktopTransferRow(txKey, inputs[0].RelativePath, peer.DisplayName, "Sending", 0.0, "0 B/s", "--:--", "Connecting"));

        try
        {
            TransferSummary summary = await _engine.SendFilesAsync(
                peer.Address.ToString(),
                peer.TransferPort,
                inputs,
                new TransferClientOptions
                {
                    ExpectedFingerprintHex = peer.FingerprintHex,
                    ConfirmSasAsync = ConfirmSasAsync,
                    OnProgress = snap =>
                    {
                        string eta = snap.EstimatedRemaining.HasValue ? $"{snap.EstimatedRemaining.Value:mm\\:ss}" : "--:--";
                        UpsertTransfer(new DesktopTransferRow(
                            snap.TransferId,
                            snap.CurrentFile,
                            peer.DisplayName,
                            "Sending",
                            snap.Fraction,
                            ThroughputMeter.FormatRate(snap.BytesPerSecond),
                            eta,
                            "Transferring"));
                    },
                },
                ct).ConfigureAwait(false);

            string doneKey = summary.TransferId.ToString("N");
            UpsertTransfer(new DesktopTransferRow(
                doneKey,
                inputs[0].RelativePath,
                peer.DisplayName,
                "Sending",
                1.0,
                ThroughputMeter.FormatRate(summary.AverageBytesPerSecond),
                "00:00",
                "Verified"));
            RaiseNotification("Send Complete", $"Sent {summary.FilesCompleted} file(s) to {peer.DisplayName}", DesktopNotificationKind.Completed);
            return summary;
        }
        catch (Exception ex)
        {
            UpsertTransfer(new DesktopTransferRow(txKey, inputs[0].RelativePath, peer.DisplayName, "Sending", 0.0, "0 B/s", "--:--", "Failed"));
            RaiseNotification("Send Failed", ex.Message, DesktopNotificationKind.Error);
            throw;
        }
    }

    public void RecordExternalProgress(TransferProgressSnapshot snap, string peerName, string direction, string stateText)
    {
        string eta = snap.EstimatedRemaining.HasValue ? $"{snap.EstimatedRemaining.Value:mm\\:ss}" : "--:--";
        UpsertTransfer(new DesktopTransferRow(snap.TransferId, snap.CurrentFile, peerName, direction, snap.Fraction, ThroughputMeter.FormatRate(snap.BytesPerSecond), eta, stateText));
    }

    private async Task ReceiveLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _listener is not null)
        {
            try
            {
                TransferSummary summary = await _engine.AcceptSingleSessionAsync(
                    _listener,
                    new TransferServerOptions
                    {
                        ReceiveDirectory = ReceiveDirectory,
                        DefaultPolicyForUntrusted = DefaultPolicy,
                        ConfirmSasAsync = ConfirmSasAsync,
                        ConfirmOfferAsync = ConfirmOfferAsync,
                        OnProgress = snap => RecordExternalProgress(snap, "LAN Peer", "Receiving", "Transferring"),
                    },
                    ct).ConfigureAwait(false);

                string txId = summary.TransferId.ToString("N");
                UpsertTransfer(new DesktopTransferRow(
                    txId,
                    summary.OutputPaths.FirstOrDefault() is string p ? Path.GetFileName(p) : "Batch",
                    summary.PeerDeviceName,
                    "Receiving",
                    1.0,
                    ThroughputMeter.FormatRate(summary.AverageBytesPerSecond),
                    "00:00",
                    "Verified"));
                RaiseNotification("Transfer Received", $"Verified {summary.FilesCompleted} file(s) from {summary.PeerDeviceName}", DesktopNotificationKind.Completed);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                RaiseNotification("Receive Error", ex.Message, DesktopNotificationKind.Error);
            }
        }
    }

    private void UpsertTransfer(DesktopTransferRow row)
    {
        lock (_sync)
        {
            _transfers[row.TransferId] = row;
        }
        StateChanged?.Invoke();
    }

    private void RaiseNotification(string title, string body, DesktopNotificationKind kind)
    {
        NotificationRaised?.Invoke(new DesktopNotification(title, body, kind));
    }

    public async ValueTask DisposeAsync()
    {
        _receiverCts?.Cancel();
        _listener?.Stop();
        if (_receiverTask is not null)
        {
            await _receiverTask.ConfigureAwait(false);
        }
        await _discovery.DisposeAsync().ConfigureAwait(false);
        _receiverCts?.Dispose();
    }
}
"""

WINDOWS_APP_CSPROJ = r"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>WinExe</OutputType>
    <TargetFramework>net8.0-windows</TargetFramework>
    <UseWindowsForms>true</UseWindowsForms>
    <EnableWindowsTargeting>true</EnableWindowsTargeting>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <LangVersion>12</LangVersion>
    <AssemblyName>KitDrop.App</AssemblyName>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="..\KitDrop.Core\KitDrop.Core.csproj" />
  </ItemGroup>
</Project>
"""

WINDOWS_APP_PROGRAM = r"""using KitDrop.Core.Security;
using KitDrop.Core.UI;

namespace KitDrop.App;

internal static class Program
{
    [STAThread]
    private static void Main()
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);

        string dataDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "KitDrop");
        string receiveDir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            "Downloads",
            "KitDrop");

        using DeviceIdentity identity = DeviceIdentity.LoadOrCreate(dataDir);
        var trustStore = new TrustStore(Path.Combine(dataDir, "trust_store.json"));
        var controller = new DesktopUiController(identity, trustStore, receiveDir);

        using var trayContext = new TrayApplicationContext(controller);
        Application.Run(trayContext);
    }
}
"""

WINDOWS_APP_DROPZONE_FORM = r"""using System.Drawing;
using KitDrop.Core.Discovery;
using KitDrop.Core.Protocol;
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
        navBar.Paint += (_, e) => e.Graphics.DrawLine(new Pen(BorderHairline), 0, navBar.Height - 1, navBar.Width, navBar.Height - 1);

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
    }

    private Panel BuildDropzonePanel()
    {
        var panel = new Panel { Dock = DockStyle.Fill, Padding = new Padding(16), BackColor = BgSurface };
        var peerLabel = new Label { Text = "Target Peer", Left = 16, Top = 14, Width = 90, ForeColor = TextMuted };
        var peerCombo = new ComboBox { Name = "peerCombo", Left = 110, Top = 10, Width = 310, DropDownStyle = ComboBoxStyle.DropDownList, FlatStyle = FlatStyle.Flat };
        var scanBtn = CreateFlatButton("Scan", 432, 9, 100, 28);
        scanBtn.Click += async (_, _) =>
        {
            _statusLabel.Text = "Scanning LAN via mDNS and UDP 53318...";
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

        var browseBtn = CreateFlatButton("Browse Files...", 16, 266, 130, 30);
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
        var rxBtn = CreateFlatButton("Change...", 448, 80, 84, 25);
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

WINDOWS_APP_TRAY_CONTEXT = r"""using System.Drawing;
using KitDrop.Core.Protocol;
using KitDrop.Core.UI;

namespace KitDrop.App;

public sealed class TrayApplicationContext : ApplicationContext
{
    private readonly DesktopUiController _controller;
    private readonly Control _uiInvoker;
    private readonly NotifyIcon _notifyIcon;
    private readonly Icon _trayIcon;
    private readonly DropzoneForm _dropzoneForm;

    public TrayApplicationContext(DesktopUiController controller)
    {
        _controller = controller;
        _uiInvoker = new Control();
        _ = _uiInvoker.Handle;

        _trayIcon = CreateFlatTrayIcon();
        _dropzoneForm = new DropzoneForm(_controller);
        _dropzoneForm.FormClosing += (_, e) =>
        {
            if (e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                _dropzoneForm.Hide();
            }
        };

        var menu = new ContextMenuStrip();
        menu.Items.Add("Open Dropzone", null, (_, _) => _dropzoneForm.ShowSection(0));
        menu.Items.Add("Active Transfers", null, (_, _) => _dropzoneForm.ShowSection(1));
        menu.Items.Add("Settings", null, (_, _) => _dropzoneForm.ShowSection(2));
        menu.Items.Add(new ToolStripSeparator());
        menu.Items.Add("Exit", null, (_, _) => ExitApplication());

        _notifyIcon = new NotifyIcon
        {
            Icon = _trayIcon,
            Text = "KitDrop (Offline LAN)",
            ContextMenuStrip = menu,
            Visible = true,
        };
        _notifyIcon.DoubleClick += (_, _) => _dropzoneForm.ShowSection(0);

        _controller.ConfirmSasAsync = PromptSasOnUiThreadAsync;
        _controller.ConfirmOfferAsync = PromptOfferOnUiThreadAsync;
        _controller.StateChanged += () => MarshalToUi(() => _dropzoneForm.RefreshUi());
        _controller.NotificationRaised += evt => MarshalToUi(() =>
        {
            ToolTipIcon tip = evt.Kind == DesktopNotificationKind.Error ? ToolTipIcon.Error : ToolTipIcon.Info;
            _notifyIcon.ShowBalloonTip(4000, evt.Title, evt.Body, tip);
        });

        _controller.StartBackgroundServices();
    }

    private Task<bool> PromptSasOnUiThreadAsync(string peerName, string sas)
    {
        var tcs = new TaskCompletionSource<bool>();
        MarshalToUi(() =>
        {
            DialogResult res = MessageBox.Show(
                _dropzoneForm,
                $"Verify 6-digit SAS code for {peerName}:\n\n{sas}\n\nAccept pairing?",
                "KitDrop SAS Verification",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);
            tcs.TrySetResult(res == DialogResult.Yes);
        });
        return tcs.Task;
    }

    private Task<bool> PromptOfferOnUiThreadAsync(Guid _, string peerName, OfferPayload offer)
    {
        var tcs = new TaskCompletionSource<bool>();
        MarshalToUi(() =>
        {
            DialogResult res = MessageBox.Show(
                _dropzoneForm,
                $"Accept {offer.Files.Count} file(s) ({offer.TotalBytes} bytes) from {peerName}?",
                "Incoming KitDrop Transfer",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question);
            tcs.TrySetResult(res == DialogResult.Yes);
        });
        return tcs.Task;
    }

    private void MarshalToUi(Action action)
    {
        if (_uiInvoker.IsDisposed) return;
        if (_uiInvoker.InvokeRequired) _uiInvoker.BeginInvoke(action);
        else action();
    }

    private void ExitApplication()
    {
        _notifyIcon.Visible = false;
        _controller.DisposeAsync().AsTask().GetAwaiter().GetResult();
        _dropzoneForm.Dispose();
        _notifyIcon.Dispose();
        _trayIcon.Dispose();
        _uiInvoker.Dispose();
        ExitThread();
    }

    private static Icon CreateFlatTrayIcon()
    {
        using var bmp = new Bitmap(16, 16);
        using var g = Graphics.FromImage(bmp);
        g.Clear(Color.FromArgb(15, 23, 42));
        using var pen = new Pen(Color.White, 1.5f);
        g.DrawRectangle(pen, 1, 1, 13, 13);
        g.DrawLine(pen, 5, 11, 5, 5);
        g.DrawLine(pen, 10, 5, 10, 11);
        return Icon.FromHandle(bmp.GetHicon());
    }
}
"""

WINDOWS_UI_CONTROLLER_TESTS = r"""using System.Net;
using KitDrop.Core.Discovery;
using KitDrop.Core.Protocol;
using KitDrop.Core.Security;
using KitDrop.Core.Transfer;
using KitDrop.Core.UI;
using Xunit;

namespace KitDrop.Core.Tests;

public sealed class DesktopUiControllerTests
{
    [Fact]
    public async Task DesktopControllerTracksProgressNotificationsAndCleanAsciiLabels()
    {
        string rxDir = Directory.CreateTempSubdirectory("kitdrop_ui_").FullName;
        try
        {
            using DeviceIdentity localId = DeviceIdentity.CreateEphemeral("Win-UI");
            using DeviceIdentity peerId = DeviceIdentity.CreateEphemeral("Android-UI");
            var trust = new TrustStore();
            var disc = new LanDiscoveryService(localId, enableMdns: false, enableMulticast: false);

            var controller = new DesktopUiController(localId, trust, rxDir, disc);
            var notifications = new List<DesktopNotification>();
            controller.NotificationRaised += notifications.Add;

            byte[] udp = DiscoveryCodec.Encode(new DiscoveryPacket(
                DiscoveryMessageType.Announce,
                DiscoveryFlags.Default,
                53319,
                peerId.DeviceId.ToByteArray(),
                peerId.SpkiSha256,
                PeerPlatform.Android,
                "Pixel-8"));
            disc.IngestUdpDatagram(udp, IPAddress.Parse("192.168.1.44"));

            IReadOnlyList<DiscoveredPeer> peers = controller.GetPeers();
            Assert.Single(peers);
            Assert.Equal("Pixel-8", peers[0].DisplayName);

            controller.RecordExternalProgress(
                new TransferProgressSnapshot("tx-9", "archive.zip", 1_048_576, 2_097_152, 0.5, 1_048_576.0, TimeSpan.FromSeconds(1)),
                "Pixel-8",
                "Receiving",
                "Transferring");

            IReadOnlyList<DesktopTransferRow> rows = controller.GetTransfers();
            Assert.Single(rows);
            Assert.Equal("archive.zip", rows[0].FileName);
            Assert.Equal("00:01", rows[0].EtaText);
            Assert.All(rows[0].StateText, c => Assert.True(c <= 127));

            await Assert.ThrowsAsync<ArgumentException>(() => controller.SendFilesToPeerAsync(peers[0], Array.Empty<string>()));
            await controller.DisposeAsync();
            Assert.All(notifications, n => Assert.True(n.Title.All(c => c <= 127) && n.Body.All(c => c <= 127)));
        }
        finally
        {
            Directory.Delete(rxDir, recursive: true);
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


def write_step4_files(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    for rel_dir in MONOREPO_DIRS:
        dir_path = safe_child_path(repo_dir, rel_dir)
        if dir_path.exists() and not dir_path.is_dir():
            raise ValueError(f"Expected directory at {dir_path}, found non-directory.")
        dir_path.mkdir(parents=True, exist_ok=True)

    managed_files: tuple[tuple[str, str], ...] = (
        ("android/build.gradle.kts", ANDROID_ROOT_BUILD_GRADLE_KTS),
        ("android/app/build.gradle.kts", ANDROID_APP_BUILD_GRADLE_KTS),
        ("android/app/src/main/AndroidManifest.xml", ANDROID_MANIFEST_XML),
        ("android/app/src/main/kotlin/dev/kitdrop/android/ui/KitDropUiState.kt", ANDROID_UI_STATE),
        ("android/app/src/main/kotlin/dev/kitdrop/android/ui/KitDropTheme.kt", ANDROID_COMPOSE_THEME),
        ("android/app/src/main/kotlin/dev/kitdrop/android/ui/KitDropScreens.kt", ANDROID_COMPOSE_SCREENS),
        ("android/app/src/main/kotlin/dev/kitdrop/android/MainActivity.kt", ANDROID_MAIN_ACTIVITY),
        ("android/app/src/test/kotlin/dev/kitdrop/android/KitDropUiStateTest.kt", ANDROID_UI_STATE_TEST),
        ("windows/KitDrop.sln", WINDOWS_SLN),
        ("windows/src/KitDrop.Core/UI/DesktopUiController.cs", CS_DESKTOP_UI_CONTROLLER),
        ("windows/src/KitDrop.App/KitDrop.App.csproj", WINDOWS_APP_CSPROJ),
        ("windows/src/KitDrop.App/Program.cs", WINDOWS_APP_PROGRAM),
        ("windows/src/KitDrop.App/DropzoneForm.cs", WINDOWS_APP_DROPZONE_FORM),
        ("windows/src/KitDrop.App/TrayApplicationContext.cs", WINDOWS_APP_TRAY_CONTEXT),
        ("windows/tests/KitDrop.Core.Tests/DesktopUiControllerTests.cs", WINDOWS_UI_CONTROLLER_TESTS),
    )

    for rel_path, content in managed_files:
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
    has_head = run_git(["rev-parse", "--verify", "HEAD"], cwd=repo_dir, check=False).returncode == 0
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

    message = (
        "Add Android Compose/Material 3 UI and Windows tray/dropzone/notification UI"
        if has_head
        else "Bootstrap KitDrop UI layer"
    )
    commit_args.extend(["commit", "-m", message])
    run_git(commit_args, cwd=repo_dir, check=True)
    return True


def push_main(repo_dir: Path) -> None:
    has_head = run_git(["rev-parse", "--verify", "HEAD"], cwd=repo_dir, check=False).returncode == 0
    if not has_head:
        raise RuntimeError("Cannot push 'main': repository has no commits.")
    run_git(["push", "-u", "origin", "main"], cwd=repo_dir, check=True, capture=False)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="step4_ui.py",
        description="Create/update KitDrop Android Compose and Windows Tray/Dropzone UI, then push.",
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
        write_step4_files(repo_dir)
        ensure_git_repository(repo_dir)
        configure_remote(repo_dir, remote)
        stage_all(repo_dir)
        commit_if_changed(repo_dir)
        push_main(repo_dir)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    print(f"KitDrop Step 4 UI synchronized at {repo_dir} (origin -> {remote}, branch -> main).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())