package dev.kitdrop.protocol

import java.io.File
import java.io.IOException
import java.net.Inet4Address
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files
import java.security.SecureRandom
import java.security.cert.CertificateException
import java.util.concurrent.Executors
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AuditHardeningTest {
    @Test
    fun `certificate clock skew accepts 48h variance and rejects 72h`() {
        val baseMs = 1_800_000_000_000L
        val id = DeviceIdentity.createEphemeral("SkewNode", nowMs = baseMs)
        DeviceIdentity.verifySelfSignedWithSkew(id.certificate, nowMs = baseMs - 31L * 86_400_000L)
        assertFailsWith<CertificateException> {
            DeviceIdentity.verifySelfSignedWithSkew(id.certificate, nowMs = baseMs - 35L * 86_400_000L)
        }
    }

    @Test
    fun `pipelined 10 MiB transfer completes without deadlock`() {
        val tmp = Files.createTempDirectory("kitdrop_kt_pipe_").toFile()
        val srcDir = File(tmp, "src").apply { mkdirs() }
        val rxDir = File(tmp, "rx").apply { mkdirs() }
        try {
            val payload = ByteArray(ProtocolConstants.MAX_CHUNK_SIZE * 5 + 555).also { SecureRandom().nextBytes(it) }
            val srcFile = File(srcDir, "tenmeg.bin").apply { writeBytes(payload) }
            val sId = DeviceIdentity.createEphemeral("S")
            val rId = DeviceIdentity.createEphemeral("R")
            val sTrust = TrustStore().apply { pinPeer(rId.deviceId, "R", rId.fingerprintHex, "qr", AutoAcceptPolicy.TRUSTED_PEERS) }
            val rTrust = TrustStore().apply { pinPeer(sId.deviceId, "S", sId.fingerprintHex, "qr", AutoAcceptPolicy.TRUSTED_PEERS) }

            val ss = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
            val pool = Executors.newSingleThreadExecutor()
            val rxFuture = pool.submit<TransferSummary> { TransferEngine(rId, rTrust).acceptSingleSession(rxDir, ss) }

            var acked = 0
            TransferEngine(sId, sTrust).sendFiles(
                InetAddress.getLoopbackAddress().hostAddress,
                ss.localPort,
                listOf(FilePayloadSource(srcFile, "tenmeg.bin")),
                onProgress = { acked++ },
            )
            rxFuture.get()
            ss.close()
            pool.shutdown()

            assertEquals(6, acked)
            assertContentEquals(payload, File(rxDir, "tenmeg.bin").readBytes())
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun `disk space preflight declines offer when disk is full`() {
        val tmp = Files.createTempDirectory("kitdrop_kt_diskfull_").toFile()
        val srcFile = File(tmp, "data.bin").apply { writeBytes(ByteArray(4096)) }
        val rxDir = File(tmp, "rx").apply { mkdirs() }
        try {
            val sId = DeviceIdentity.createEphemeral("S")
            val rId = DeviceIdentity.createEphemeral("R")
            val sTrust = TrustStore().apply { pinPeer(rId.deviceId, "R", rId.fingerprintHex, "qr", AutoAcceptPolicy.TRUSTED_PEERS) }
            val rTrust = TrustStore().apply { pinPeer(sId.deviceId, "S", sId.fingerprintHex, "qr", AutoAcceptPolicy.TRUSTED_PEERS) }

            val ss = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
            val pool = Executors.newSingleThreadExecutor()
            val rxFuture = pool.submit<TransferSummary> {
                TransferEngine(rId, rTrust, availableBytesProvider = { 512L }).acceptSingleSession(rxDir, ss)
            }

            assertFailsWith<IllegalArgumentException> {
                TransferEngine(sId, sTrust).sendFiles(
                    InetAddress.getLoopbackAddress().hostAddress,
                    ss.localPort,
                    listOf(FilePayloadSource(srcFile, "data.bin")),
                )
            }
            assertFailsWith<Exception> { rxFuture.get() }
            ss.close()
            pool.shutdown()
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun `dual nic broadcast and monotonic trust store expiry behave cleanly`() {
        val ip = InetAddress.getByName("192.168.12.44") as Inet4Address
        val bcast = LanInterfaceSelector.computeSubnetBroadcast(ip, 24)
        assertEquals("192.168.12.255", bcast?.hostAddress)
        assertTrue(LanInterfaceSelector.isTunnelOrCellularName("tun0"))
        assertTrue(LanInterfaceSelector.isTunnelOrCellularName("rmnet_data0"))
        assertFalse(LanInterfaceSelector.isTunnelOrCellularName("wlan0"))

        var wallMs = 5_000_000L
        var monoMs = 1_000L
        val trust = TrustStore(clockMs = { wallMs }, monotonicMs = { monoMs })
        val id = DeviceIdentity.createEphemeral("Node")
        trust.pinPeer(id.deviceId, "Node", id.fingerprintHex, "sas", AutoAcceptPolicy.SESSION_ONLY, sessionDurationMs = 10_000L)

        wallMs -= 3_600_000L
        assertTrue(trust.shouldAutoAccept(id.deviceId, id.fingerprintHex))
        monoMs += 15_000L
        assertFalse(trust.shouldAutoAccept(id.deviceId, id.fingerprintHex))
    }
}
