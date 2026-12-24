package dev.kitdrop.android.ui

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
