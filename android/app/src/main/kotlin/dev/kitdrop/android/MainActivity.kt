package dev.kitdrop.android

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
