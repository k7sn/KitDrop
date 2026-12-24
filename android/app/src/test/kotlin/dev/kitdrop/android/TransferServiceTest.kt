package dev.kitdrop.android

import dev.kitdrop.android.io.ContentResolverPayloadSource
import dev.kitdrop.android.service.TransferLockBackend
import dev.kitdrop.android.service.TransferLockCoordinator
import dev.kitdrop.android.service.TransferNotificationFormatter
import dev.kitdrop.protocol.PathSanitizer
import dev.kitdrop.protocol.TransferProgressSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

private class FakeLockBackend : TransferLockBackend {
    var wifiAcquireCalls = 0
    var wifiReleaseCalls = 0
    var wakeAcquireCalls = 0
    var wakeReleaseCalls = 0
    var multicastAcquireCalls = 0
    var multicastReleaseCalls = 0

    override fun acquireWifiLock() { wifiAcquireCalls++ }
    override fun releaseWifiLock() { wifiReleaseCalls++ }
    override fun acquireWakeLock(timeoutMs: Long) { wakeAcquireCalls++ }
    override fun releaseWakeLock() { wakeReleaseCalls++ }
    override fun acquireMulticastLock() { multicastAcquireCalls++ }
    override fun releaseMulticastLock() { multicastReleaseCalls++ }
}

class TransferServiceTest {
    @Test
    fun lockCoordinatorRefCountsNestedTransfersAndReleasesCleanly() {
        val backend = FakeLockBackend()
        val coordinator = TransferLockCoordinator(backend)

        assertEquals(1, coordinator.beginTransfer())
        assertEquals(2, coordinator.beginTransfer())
        assertEquals(1, backend.wifiAcquireCalls)
        assertEquals(1, backend.wakeAcquireCalls)

        assertEquals(1, coordinator.endTransfer())
        assertEquals(0, backend.wifiReleaseCalls)
        assertEquals(0, backend.wakeReleaseCalls)

        assertEquals(0, coordinator.endTransfer())
        assertEquals(1, backend.wifiReleaseCalls)
        assertEquals(1, backend.wakeReleaseCalls)

        assertEquals(0, coordinator.endTransfer())
        assertEquals(1, backend.wifiReleaseCalls)

        coordinator.setDiscoveryEnabled(true)
        coordinator.setDiscoveryEnabled(true)
        assertEquals(1, backend.multicastAcquireCalls)
        coordinator.releaseAll()
        assertEquals(1, backend.multicastReleaseCalls)
    }

    @Test
    fun notificationFormatterRendersAsciiProgressRateAndEta() {
        val snap = TransferProgressSnapshot(
            transferId = "abc",
            currentFile = "photo.jpg",
            bytesCompleted = 5_242_880L,
            totalBytes = 10_485_760L,
            fraction = 0.5,
            bytesPerSecond = 2.0 * 1024.0 * 1024.0,
            estimatedRemainingSeconds = 65L,
        )
        val text = TransferNotificationFormatter.formatStatusText(snap)
        assertTrue(text.contains("photo.jpg"))
        assertTrue(text.contains("50.0%"))
        assertTrue(text.contains("2.00 MiB/s"))
        assertTrue(text.contains("ETA 01:05"))
        assertFalse(text.any { it.code > 127 })
    }

    @Test
    fun contentResolverLeafNameSanitizesDirectoriesBeforePathValidation() {
        val leaf = ContentResolverPayloadSource.sanitizeLeafName("C:\\fakepath\\clip.mp4", "fallback.bin")
        assertEquals("clip.mp4", PathSanitizer.validateRelativePath(leaf))
    }
}
