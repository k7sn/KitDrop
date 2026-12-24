package dev.kitdrop.android.service

import android.content.Context
import android.net.wifi.WifiManager
import android.os.Build
import android.os.PowerManager

interface TransferLockBackend {
    fun acquireWifiLock()
    fun releaseWifiLock()
    fun acquireWakeLock(timeoutMs: Long)
    fun releaseWakeLock()
    fun acquireMulticastLock()
    fun releaseMulticastLock()
}

class AndroidTransferLockBackend(context: Context) : TransferLockBackend {
    private val appContext = context.applicationContext
    private val wifiManager = appContext.getSystemService(Context.WIFI_SERVICE) as WifiManager
    private val powerManager = appContext.getSystemService(Context.POWER_SERVICE) as PowerManager

    private val wifiLock: WifiManager.WifiLock by lazy {
        val mode = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            WifiManager.WIFI_MODE_FULL_LOW_LATENCY
        } else {
            @Suppress("DEPRECATION")
            WifiManager.WIFI_MODE_FULL_HIGH_PERF
        }
        wifiManager.createWifiLock(mode, "KitDrop:TransferWifiLock").apply { setReferenceCounted(false) }
    }

    private val multicastLock: WifiManager.MulticastLock by lazy {
        wifiManager.createMulticastLock("KitDrop:DiscoveryMulticastLock").apply { setReferenceCounted(false) }
    }

    private val wakeLock: PowerManager.WakeLock by lazy {
        powerManager.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "KitDrop:TransferWakeLock").apply {
            setReferenceCounted(false)
        }
    }

    override fun acquireWifiLock() {
        if (!wifiLock.isHeld) wifiLock.acquire()
    }

    override fun releaseWifiLock() {
        if (wifiLock.isHeld) wifiLock.release()
    }

    override fun acquireWakeLock(timeoutMs: Long) {
        if (!wakeLock.isHeld) wakeLock.acquire(timeoutMs)
    }

    override fun releaseWakeLock() {
        if (wakeLock.isHeld) wakeLock.release()
    }

    override fun acquireMulticastLock() {
        if (!multicastLock.isHeld) multicastLock.acquire()
    }

    override fun releaseMulticastLock() {
        if (multicastLock.isHeld) multicastLock.release()
    }
}

class TransferLockCoordinator(
    private val backend: TransferLockBackend,
    private val wakeTimeoutMs: Long = 60L * 60L * 1000L,
) {
    private var activeTransfers = 0
    private var discoveryActive = false

    @Synchronized
    fun beginTransfer(): Int {
        if (activeTransfers == 0) {
            backend.acquireWifiLock()
            backend.acquireWakeLock(wakeTimeoutMs)
        }
        activeTransfers++
        return activeTransfers
    }

    @Synchronized
    fun endTransfer(): Int {
        if (activeTransfers == 0) return 0
        activeTransfers--
        if (activeTransfers == 0) {
            backend.releaseWakeLock()
            backend.releaseWifiLock()
        }
        return activeTransfers
    }

    @Synchronized
    fun setDiscoveryEnabled(enabled: Boolean) {
        if (enabled && !discoveryActive) {
            backend.acquireMulticastLock()
            discoveryActive = true
        } else if (!enabled && discoveryActive) {
            backend.releaseMulticastLock()
            discoveryActive = false
        }
    }

    @Synchronized
    fun releaseAll() {
        if (activeTransfers > 0) {
            activeTransfers = 0
            backend.releaseWakeLock()
            backend.releaseWifiLock()
        }
        if (discoveryActive) {
            discoveryActive = false
            backend.releaseMulticastLock()
        }
    }
}
