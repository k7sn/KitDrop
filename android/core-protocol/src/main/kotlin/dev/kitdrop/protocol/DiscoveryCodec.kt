package dev.kitdrop.protocol

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CodingErrorAction

enum class DiscoveryMessageType(val code: Byte) {
    ANNOUNCE(0x01),
    PROBE(0x02),
    GOODBYE(0x03);

    companion object {
        fun fromCode(code: Byte): DiscoveryMessageType {
            return entries.firstOrNull { it.code == code }
                ?: throw IllegalArgumentException("Unknown discovery message type: $code")
        }
    }
}

enum class PeerPlatform(val code: Byte) {
    ANDROID(0x01),
    WINDOWS(0x02);

    companion object {
        fun fromCode(code: Byte): PeerPlatform {
            return entries.firstOrNull { it.code == code }
                ?: throw IllegalArgumentException("Unknown peer platform: $code")
        }
    }
}

data class DiscoveryPacket(
    val messageType: DiscoveryMessageType,
    val flags: Byte,
    val transferPort: Int,
    val deviceId: ByteArray,
    val spkiSha256: ByteArray,
    val platform: PeerPlatform,
    val displayName: String,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DiscoveryPacket) return false
        return messageType == other.messageType &&
            flags == other.flags &&
            transferPort == other.transferPort &&
            deviceId.contentEquals(other.deviceId) &&
            spkiSha256.contentEquals(other.spkiSha256) &&
            platform == other.platform &&
            displayName == other.displayName
    }

    override fun hashCode(): Int {
        var result = messageType.hashCode()
        result = 31 * result + flags.hashCode()
        result = 31 * result + transferPort
        result = 31 * result + deviceId.contentHashCode()
        result = 31 * result + spkiSha256.contentHashCode()
        result = 31 * result + platform.hashCode()
        result = 31 * result + displayName.hashCode()
        return result
    }
}

object DiscoveryCodec {
    private const val FIXED_HEADER_SIZE = 58

    fun encode(packet: DiscoveryPacket): ByteArray {
        require(packet.transferPort in 1..65535) { "Transfer port must be in 1..65535." }
        require(packet.deviceId.size == 16) { "deviceId must be 16 bytes." }
        require(packet.spkiSha256.size == 32) { "spkiSha256 must be 32 bytes." }
        require(packet.displayName.none { it.code < 0x20 || it.code == 0x7F }) {
            "displayName must not contain control characters."
        }

        val nameBytes = packet.displayName.toByteArray(Charsets.UTF_8)
        require(nameBytes.size <= ProtocolConstants.MAX_DISPLAY_NAME_BYTES) {
            "displayName exceeds 64 UTF-8 bytes."
        }

        val buffer = ByteBuffer.allocate(FIXED_HEADER_SIZE + nameBytes.size)
            .order(ByteOrder.BIG_ENDIAN)
        buffer.put(ProtocolConstants.DISCOVERY_MAGIC)
        buffer.put(packet.messageType.code)
        buffer.put(packet.flags)
        buffer.putShort(packet.transferPort.toShort())
        buffer.put(packet.deviceId)
        buffer.put(packet.spkiSha256)
        buffer.put(packet.platform.code)
        buffer.put(nameBytes.size.toByte())
        buffer.put(nameBytes)
        return buffer.array()
    }

    fun decode(raw: ByteArray): DiscoveryPacket {
        require(raw.size >= FIXED_HEADER_SIZE) { "Discovery packet shorter than 58 bytes." }

        val buffer = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        val magic = ByteArray(4)
        buffer.get(magic)
        require(magic.contentEquals(ProtocolConstants.DISCOVERY_MAGIC)) {
            "Invalid discovery magic."
        }

        val msgType = DiscoveryMessageType.fromCode(buffer.get())
        val flags = buffer.get()
        val transferPort = buffer.short.toInt() and 0xFFFF
        require(transferPort in 1..65535) { "Invalid transfer port in discovery packet." }

        val deviceId = ByteArray(16)
        buffer.get(deviceId)
        val spkiSha256 = ByteArray(32)
        buffer.get(spkiSha256)

        val platform = PeerPlatform.fromCode(buffer.get())
        val nameLen = buffer.get().toInt() and 0xFF
        require(nameLen <= ProtocolConstants.MAX_DISPLAY_NAME_BYTES) {
            "Display name exceeds 64 bytes."
        }
        require(raw.size == FIXED_HEADER_SIZE + nameLen) {
            "Discovery packet byte length mismatch."
        }

        val nameBytes = ByteArray(nameLen)
        buffer.get(nameBytes)
        val decoder = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        val displayName = decoder.decode(ByteBuffer.wrap(nameBytes)).toString()
        require(displayName.none { it.code < 0x20 || it.code == 0x7F }) {
            "Display name contains control characters."
        }

        return DiscoveryPacket(
            messageType = msgType,
            flags = flags,
            transferPort = transferPort,
            deviceId = deviceId,
            spkiSha256 = spkiSha256,
            platform = platform,
            displayName = displayName,
        )
    }
}
