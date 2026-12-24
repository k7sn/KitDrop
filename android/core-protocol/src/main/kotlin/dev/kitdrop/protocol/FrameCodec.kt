package dev.kitdrop.protocol

import java.nio.ByteBuffer
import java.nio.ByteOrder

enum class FrameType(val code: Byte) {
    HELLO(0x01),
    HELLO_ACK(0x02),
    PAIR_REQUEST(0x03),
    PAIR_RESPONSE(0x04),
    OFFER(0x10),
    ACCEPT(0x11),
    DECLINE(0x12),
    CHUNK_DATA(0x20),
    CHUNK_ACK(0x21),
    FILE_COMPLETE(0x22),
    FILE_VERIFIED(0x23),
    TRANSFER_COMPLETE(0x30),
    CANCEL(0x31),
    PING(0x32),
    PONG(0x33),
    ERROR(0x7F);

    companion object {
        fun fromCode(code: Byte): FrameType {
            return entries.firstOrNull { it.code == code }
                ?: throw IllegalArgumentException("Unknown frame opcode: $code")
        }
    }
}

data class FrameHeader(
    val frameType: FrameType,
    val flags: Byte,
    val payloadLength: Int,
)

object FrameCodec {
    fun encodeHeader(header: FrameHeader): ByteArray {
        require(header.payloadLength in 0..ProtocolConstants.MAX_FRAME_PAYLOAD) {
            "payloadLength exceeds MAX_FRAME_PAYLOAD."
        }

        val buffer = ByteBuffer.allocate(ProtocolConstants.FRAME_HEADER_SIZE)
            .order(ByteOrder.BIG_ENDIAN)
        buffer.put(ProtocolConstants.FRAME_MAGIC)
        buffer.put(ProtocolConstants.PROTOCOL_VERSION)
        buffer.put(header.frameType.code)
        buffer.put(header.flags)
        buffer.put(0x00)
        buffer.put(0x00)
        buffer.put(0x00)
        buffer.putInt(header.payloadLength)
        return buffer.array()
    }

    fun decodeHeader(raw: ByteArray): FrameHeader {
        require(raw.size == ProtocolConstants.FRAME_HEADER_SIZE) {
            "Frame header must be exactly 12 bytes."
        }

        val buffer = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        val magic = ByteArray(2)
        buffer.get(magic)
        require(magic.contentEquals(ProtocolConstants.FRAME_MAGIC)) {
            "Invalid frame magic."
        }

        val version = buffer.get()
        require(version == ProtocolConstants.PROTOCOL_VERSION) {
            "Unsupported protocol version: $version"
        }

        val frameType = FrameType.fromCode(buffer.get())
        val flags = buffer.get()
        buffer.get()
        buffer.get()
        buffer.get()

        val payloadLenUnsigned = buffer.int.toLong() and 0xFFFFFFFFL
        require(payloadLenUnsigned <= ProtocolConstants.MAX_FRAME_PAYLOAD.toLong()) {
            "Frame payload length exceeds MAX_FRAME_PAYLOAD."
        }

        return FrameHeader(
            frameType = frameType,
            flags = flags,
            payloadLength = payloadLenUnsigned.toInt(),
        )
    }
}
