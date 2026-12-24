package dev.kitdrop.protocol

import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

class ProtocolSkeletonTest {
    @Test
    fun `protocol constants and empty sha256 match specification`() {
        assertEquals(1.toByte(), ProtocolConstants.PROTOCOL_VERSION)
        assertEquals(53318, ProtocolConstants.DISCOVERY_UDP_PORT)
        assertEquals(53319, ProtocolConstants.TRANSFER_TCP_PORT)
        assertEquals(2_097_152, ProtocolConstants.MAX_CHUNK_SIZE)
        assertEquals(2_162_688, ProtocolConstants.MAX_FRAME_PAYLOAD)

        val emptyHash = MessageDigest.getInstance("SHA-256")
            .digest(ByteArray(0))
            .joinToString("") { "%02x".format(it) }
        assertEquals(ProtocolConstants.EMPTY_SHA256_HEX, emptyHash)
    }

    @Test
    fun `discovery packet round trips cleanly`() {
        val packet = DiscoveryPacket(
            messageType = DiscoveryMessageType.ANNOUNCE,
            flags = 0x03,
            transferPort = ProtocolConstants.TRANSFER_TCP_PORT,
            deviceId = ByteArray(16) { it.toByte() },
            spkiSha256 = ByteArray(32) { (it + 16).toByte() },
            platform = PeerPlatform.ANDROID,
            displayName = "Pixel-Test",
        )
        val encoded = DiscoveryCodec.encode(packet)
        assertContentEquals(ProtocolConstants.DISCOVERY_MAGIC, encoded.copyOfRange(0, 4))
        assertEquals(packet, DiscoveryCodec.decode(encoded))
    }

    @Test
    fun `frame header round trips and rejects oversized payloads`() {
        val header = FrameHeader(
            frameType = FrameType.CHUNK_DATA,
            flags = 0x01,
            payloadLength = ProtocolConstants.MAX_CHUNK_SIZE,
        )
        val encoded = FrameCodec.encodeHeader(header)
        assertEquals(12, encoded.size)
        assertEquals(header, FrameCodec.decodeHeader(encoded))

        val oversized = encoded.copyOf()
        val tooLarge = ProtocolConstants.MAX_FRAME_PAYLOAD + 1
        oversized[8] = (tooLarge ushr 24).toByte()
        oversized[9] = (tooLarge ushr 16).toByte()
        oversized[10] = (tooLarge ushr 8).toByte()
        oversized[11] = tooLarge.toByte()
        assertFailsWith<IllegalArgumentException> {
            FrameCodec.decodeHeader(oversized)
        }
    }

    @Test
    fun `sas derivation is deterministic role-bound and 6 digits`() {
        val fpClient = ByteArray(32) { it.toByte() }
        val fpServer = ByteArray(32) { (it + 32).toByte() }
        val clientNonce = ByteArray(32) { (it + 64).toByte() }
        val serverNonce = ByteArray(32) { (it + 96).toByte() }

        val code1 = SasCalculator.derive6DigitCode(fpClient, fpServer, clientNonce, serverNonce)
        val code2 = SasCalculator.derive6DigitCode(fpClient, fpServer, clientNonce, serverNonce)
        assertEquals(code1, code2)
        assertTrue(Regex("^[0-9]{6}$").matches(code1))

        val swapped = SasCalculator.derive6DigitCode(fpServer, fpClient, clientNonce, serverNonce)
        assertNotEquals(code1, swapped)
    }

    @Test
    fun `path sanitizer accepts valid paths and rejects unsafe paths`() {
        assertEquals("folder/file.bin", PathSanitizer.validateRelativePath("folder/file.bin"))

        val unsafePaths = listOf(
            "",
            "/abs/path",
            "../escape.txt",
            "a/../b.txt",
            "a/./b.txt",
            "dir\\file.txt",
            "C:file.txt",
            "CON",
            "sub/nul.txt",
            "trailing.",
            "trailing ",
            "bad\u0000name",
            "file.part",
            "file.part.kdmeta",
        )
        for (candidate in unsafePaths) {
            assertFailsWith<IllegalArgumentException> {
                PathSanitizer.validateRelativePath(candidate)
            }
        }
    }
}
