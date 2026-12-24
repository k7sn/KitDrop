package dev.kitdrop.android.service

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.Uri
import android.os.Binder
import android.os.Build
import android.os.IBinder
import dev.kitdrop.android.io.ContentResolverPayloadSource
import dev.kitdrop.protocol.DeviceIdentity
import dev.kitdrop.protocol.ProtocolConstants
import dev.kitdrop.protocol.TransferEngine
import dev.kitdrop.protocol.TransferProgressSnapshot
import dev.kitdrop.protocol.TrustStore
import java.io.File
import java.net.ServerSocket
import java.util.Locale
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

object TransferNotificationFormatter {
    fun formatStatusText(snapshot: TransferProgressSnapshot): String {
        val pct = (snapshot.fraction * 100.0).coerceIn(0.0, 100.0)
        val rate = formatRate(snapshot.bytesPerSecond)
        val eta = snapshot.estimatedRemainingSeconds?.let { sec ->
            val mins = sec / 60L
            val rem = sec % 60L
            String.format(Locale.US, "%02d:%02d", mins, rem)
        } ?: "--:--"
        return String.format(Locale.US, "%s - %.1f%% - %s - ETA %s", snapshot.currentFile, pct, rate, eta)
    }

    fun formatRate(bps: Double): String = when {
        bps >= 1024.0 * 1024.0 -> String.format(Locale.US, "%.2f MiB/s", bps / (1024.0 * 1024.0))
        bps >= 1024.0 -> String.format(Locale.US, "%.1f KiB/s", bps / 1024.0)
        else -> String.format(Locale.US, "%.0f B/s", bps)
    }
}

class TransferForegroundService : Service() {
    inner class LocalBinder : Binder() {
        fun service(): TransferForegroundService = this@TransferForegroundService
    }

    private val binder = LocalBinder()
    private val executor: ExecutorService = Executors.newCachedThreadPool()
    private lateinit var lockCoordinator: TransferLockCoordinator
    private lateinit var networkMonitor: WifiNetworkMonitor
    private lateinit var notificationManager: NotificationManager
    private lateinit var identity: DeviceIdentity
    private val trustStore = TrustStore()
    @Volatile
    private var receiverSocket: ServerSocket? = null

    override fun onCreate() {
        super.onCreate()
        notificationManager = getSystemService(NotificationManager::class.java)
        lockCoordinator = TransferLockCoordinator(AndroidTransferLockBackend(this))
        networkMonitor = WifiNetworkMonitor(this) { available ->
            if (!available && receiverSocket != null) {
                updateNotification("KitDrop waiting for Wi-Fi", "No active LAN network", null)
            }
        }
        identity = DeviceIdentity.createEphemeral(Build.MODEL ?: "Android")
        ensureChannel()
    }

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_START_RECEIVER -> {
                val port = intent.getIntExtra(EXTRA_PORT, ProtocolConstants.TRANSFER_TCP_PORT)
                startReceiverLoop(port)
                return START_STICKY
            }
            ACTION_SEND_URIS -> {
                val host = intent.getStringExtra(EXTRA_HOST) ?: return START_NOT_STICKY
                val port = intent.getIntExtra(EXTRA_PORT, ProtocolConstants.TRANSFER_TCP_PORT)
                val expectedFp = intent.getStringExtra(EXTRA_EXPECTED_FP)
                @Suppress("DEPRECATION")
                val uris = intent.getParcelableArrayListExtra<Uri>(EXTRA_URIS) ?: arrayListOf()
                if (uris.isNotEmpty()) {
                    sendUris(host, port, uris, expectedFp)
                }
                return START_NOT_STICKY
            }
            ACTION_STOP -> {
                stopReceiverAndService()
                return START_NOT_STICKY
            }
        }
        return START_NOT_STICKY
    }

    fun startReceiverLoop(port: Int = ProtocolConstants.TRANSFER_TCP_PORT) {
        if (receiverSocket != null) return
        promoteForeground("KitDrop ready", "Listening on TLS 1.3 port $port", progressPercent = null)
        lockCoordinator.setDiscoveryEnabled(true)
        networkMonitor.start()

        executor.execute {
            try {
                val ss = ServerSocket(port)
                receiverSocket = ss
                val engine = TransferEngine(identity, trustStore)
                val receiveDir = File(filesDir, "received").apply { mkdirs() }
                while (!ss.isClosed) {
                    lockCoordinator.beginTransfer()
                    try {
                        engine.acceptSingleSession(
                            receiveDir,
                            ss,
                            onProgress = { snap ->
                                val pct = (snap.fraction * 100.0).toInt().coerceIn(0, 100)
                                updateNotification("Receiving via KitDrop", TransferNotificationFormatter.formatStatusText(snap), pct)
                            },
                        )
                    } finally {
                        lockCoordinator.endTransfer()
                    }
                }
            } catch (_: Exception) {
                // Socket closed during shutdown.
            }
        }
    }

    fun sendUris(host: String, port: Int, uris: List<Uri>, expectedFp: String? = null) {
        promoteForeground("Sending via KitDrop", "Preparing ${uris.size} file(s)", progressPercent = 0)
        executor.execute {
            lockCoordinator.beginTransfer()
            try {
                val sources = uris.mapIndexed { idx, uri ->
                    ContentResolverPayloadSource(contentResolver, uri, "file_${idx + 1}.bin")
                }
                TransferEngine(identity, trustStore).sendFiles(
                    host,
                    port,
                    sources,
                    expectedFingerprintHex = expectedFp,
                    onProgress = { snap ->
                        val pct = (snap.fraction * 100.0).toInt().coerceIn(0, 100)
                        updateNotification("Sending via KitDrop", TransferNotificationFormatter.formatStatusText(snap), pct)
                    },
                )
            } finally {
                lockCoordinator.endTransfer()
            }
        }
    }

    fun stopReceiverAndService() {
        runCatching { receiverSocket?.close() }
        receiverSocket = null
        networkMonitor.stop()
        lockCoordinator.releaseAll()
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        runCatching { receiverSocket?.close() }
        networkMonitor.stop()
        lockCoordinator.releaseAll()
        executor.shutdownNow()
        super.onDestroy()
    }

    private fun ensureChannel() {
        val channel = NotificationChannel(CHANNEL_ID, "KitDrop Transfers", NotificationManager.IMPORTANCE_LOW)
        notificationManager.createNotificationChannel(channel)
    }

    private fun promoteForeground(title: String, body: String, progressPercent: Int?) {
        val notification = buildNotification(title, body, progressPercent)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun updateNotification(title: String, body: String, progressPercent: Int?) {
        notificationManager.notify(NOTIFICATION_ID, buildNotification(title, body, progressPercent))
    }

    private fun buildNotification(title: String, body: String, progressPercent: Int?): Notification {
        val builder = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(body)
            .setSmallIcon(android.R.drawable.stat_sys_upload)
            .setOnlyAlertOnce(true)
            .setOngoing(true)
        if (progressPercent != null) {
            builder.setProgress(100, progressPercent, false)
        }
        return builder.build()
    }

    companion object {
        const val CHANNEL_ID = "kitdrop_transfers"
        const val NOTIFICATION_ID = 53319
        const val ACTION_START_RECEIVER = "dev.kitdrop.android.action.START_RECEIVER"
        const val ACTION_SEND_URIS = "dev.kitdrop.android.action.SEND_URIS"
        const val ACTION_STOP = "dev.kitdrop.android.action.STOP"
        const val EXTRA_HOST = "extra_host"
        const val EXTRA_PORT = "extra_port"
        const val EXTRA_EXPECTED_FP = "extra_expected_fp"
        const val EXTRA_URIS = "extra_uris"
    }
}
