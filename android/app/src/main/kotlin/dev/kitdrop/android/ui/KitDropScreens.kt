package dev.kitdrop.android.ui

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
