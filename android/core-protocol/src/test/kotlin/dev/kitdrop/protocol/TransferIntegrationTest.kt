package dev.kitdrop.protocol

import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.Executors
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

class TransferIntegrationTest {
    @Test
    fun `tls 1_3 loopback multi-chunk transfer and sha256 verification succeed`() {
        val tmp = Files.createTempDirectory("kitdrop_kt_e2e_").toFile()
        val srcDir = File(tmp, "src").apply { mkdirs() }
        val rxDir = File(tmp, "rx").apply { mkdirs() }
        try {
            val largeData = ByteArray(ProtocolConstants.MAX_CHUNK_SIZE * 2 + 32_768).also { SecureRandom().nextBytes(it) }
            val largeFile = File(srcDir, "movie.bin").apply { writeBytes(largeData) }
            val emptyFile = File(srcDir, "empty.txt").apply { writeBytes(ByteArray(0)) }

            val senderId = DeviceIdentity.createEphemeral("Sender-Android")
            val receiverId = DeviceIdentity.createEphemeral("Receiver-Android")
            val ss = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
            val pool = Executors.newSingleThreadExecutor()
            var rxSas: String? = null
            var txSas: String? = null

            val rxFuture = pool.submit<TransferSummary> {
                TransferEngine(receiverId, TrustStore()).acceptSingleSession(
                    rxDir,
                    ss,
                    defaultPolicy = AutoAcceptPolicy.TRUSTED_PEERS,
                    confirmSas = { _, sas -> rxSas = sas; true },
                    confirmOffer = { _, _, _ -> true },
                )
            }

            val txSummary = TransferEngine(senderId, TrustStore()).sendFiles(
                InetAddress.getLoopbackAddress().hostAddress,
                ss.localPort,
                listOf(
                    FilePayloadSource(largeFile, "media/movie.bin"),
                    FilePayloadSource(emptyFile, "empty.txt"),
                ),
                confirmSas = { _, sas -> txSas = sas; true },
            )
            val rxSummary = rxFuture.get()
            ss.close()
            pool.shutdown()

            assertNotNull(txSas)
            assertEquals(txSas, rxSas)
            assertEquals(2, txSummary.filesCompleted)
            assertEquals(2, rxSummary.filesCompleted)
            assertContentEquals(largeData, File(rxDir, "media/movie.bin").readBytes())
            assertEquals(0, File(rxDir, "empty.txt").readBytes().size)
            assertFalse(File(rxDir, "media/movie.bin.part").exists())
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun `part staging resume skips verified prefix chunk`() {
        val tmp = Files.createTempDirectory("kitdrop_kt_resume_").toFile()
        val srcDir = File(tmp, "src").apply { mkdirs() }
        val rxDir = File(tmp, "rx").apply { mkdirs() }
        try {
            val payload = ByteArray(ProtocolConstants.MAX_CHUNK_SIZE * 2 + 2048).also { SecureRandom().nextBytes(it) }
            val srcFile = File(srcDir, "pack.bin").apply { writeBytes(payload) }
            val fileSha = MessageDigest.getInstance("SHA-256").digest(payload)

            PartStagingManager(rxDir, "pack.bin", payload.size.toLong(), fileSha).use { seed ->
                seed.prepareStaging()
                val chunk1 = payload.copyOfRange(0, ProtocolConstants.MAX_CHUNK_SIZE)
                assertTrue(seed.verifyAndWriteChunk(0L, chunk1, MessageDigest.getInstance("SHA-256").digest(chunk1)))
            }

            val senderId = DeviceIdentity.createEphemeral("S")
            val receiverId = DeviceIdentity.createEphemeral("R")
            val sTrust = TrustStore().apply { pinPeer(receiverId.deviceId, "R", receiverId.fingerprintHex, "qr", AutoAcceptPolicy.TRUSTED_PEERS) }
            val rTrust = TrustStore().apply { pinPeer(senderId.deviceId, "S", senderId.fingerprintHex, "qr", AutoAcceptPolicy.TRUSTED_PEERS) }

            val ss = ServerSocket(0, 1, InetAddress.getLoopbackAddress())
            val pool = Executors.newSingleThreadExecutor()
            val rxFuture = pool.submit<TransferSummary> { TransferEngine(receiverId, rTrust).acceptSingleSession(rxDir, ss) }

            var chunkEvents = 0
            TransferEngine(senderId, sTrust).sendFiles(
                InetAddress.getLoopbackAddress().hostAddress,
                ss.localPort,
                listOf(FilePayloadSource(srcFile, "pack.bin")),
                onProgress = { chunkEvents++ },
            )
            rxFuture.get()
            ss.close()
            pool.shutdown()

            assertEquals(2, chunkEvents)
            assertContentEquals(payload, File(rxDir, "pack.bin").readBytes())
        } finally {
            tmp.deleteRecursively()
        }
    }

    @Test
    fun `trust store blocks fingerprint mismatch and expires session policy`() {
        var now = 1_000_000L
        val trust = TrustStore { now }
        val id = DeviceIdentity.createEphemeral("Device")
        val fpA = "a".repeat(64)
        val fpB = "b".repeat(64)

        trust.pinPeer(id.deviceId, "Device", fpA, "sas", AutoAcceptPolicy.SESSION_ONLY, sessionDurationMs = 5_000L)
        assertEquals(TrustEvaluation.FINGERPRINT_MISMATCH, trust.evaluatePeer(id.deviceId, fpB))
        assertFailsWith<SecurityException> { trust.pinPeer(id.deviceId, "Device", fpB, "sas") }
        assertTrue(trust.shouldAutoAccept(id.deviceId, fpA))
        now += 6_000L
        assertFalse(trust.shouldAutoAccept(id.deviceId, fpA))
    }

    @Test
    fun `mdns codec qr uri and throughput meter work`() {
        val id = DeviceIdentity.createEphemeral("Pixel-8")
        val token = ByteArray(16) { it.toByte() }
        val parsed = QrPairingPayload.parse(id.buildQrPairingUri("192.168.1.42", 53319, token))
        assertEquals(id.deviceId, parsed.deviceId)
        assertContentEquals(token, parsed.pairToken)

        val pkt = MdnsCodec.encodeServiceAnnouncement(
            MdnsAnnouncement(id.deviceId, id.fingerprintHex, "android", "Pixel-8", 53319, InetAddress.getByName("192.168.1.42")),
        )
        val dec = MdnsCodec.tryDecodeAnnouncement(pkt, InetAddress.getLoopbackAddress())
        assertNotNull(dec)
        assertEquals(id.deviceId, dec.deviceId)

        var clockNs = 0L
        val meter = ThroughputMeter(10_000_000L, nanoClock = { clockNs })
        clockNs += 1_000_000_000L
        meter.recordBytes(2_000_000L)
        clockNs += 1_000_000_000L
        meter.recordBytes(2_000_000L)
        assertTrue(meter.bytesPerSecond() > 1_900_000.0)
        assertNotNull(meter.estimatedRemainingSeconds())
    }
}
