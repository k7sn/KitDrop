package dev.kitdrop.android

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
