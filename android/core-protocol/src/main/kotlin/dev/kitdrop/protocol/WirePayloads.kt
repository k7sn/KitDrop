package dev.kitdrop.protocol

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.CodingErrorAction

data class WireFrame(val header: FrameHeader, val payload: ByteArray)
data class HelloPayload(val version: Byte, val platform: PeerPlatform, val capabilities: Int, val deviceId: ByteArray, val clientNonce: ByteArray, val displayName: String)
data class HelloAckPayload(val version: Byte, val platform: PeerPlatform, val capabilities: Int, val deviceId: ByteArray, val serverNonce: ByteArray, val trustStatus: TrustStatusCode, val displayName: String)
data class PairRequestPayload(val method: PairingMethod, val action: PairingAction, val token: ByteArray)
data class PairResponsePayload(val status: PairingResponseStatus, val reasonCode: Int)
data class OfferFileEntry(val fileId: Int, val sizeBytes: Long, val mtimeUnixMs: Long, val fileSha256: ByteArray, val relativePath: String)
data class OfferPayload(val transferId: ByteArray, val totalBytes: Long, val files: List<OfferFileEntry>)
data class AcceptFileEntry(val fileId: Int, val resumeOffset: Long, val prefixSha256: ByteArray)
data class AcceptPayload(val transferId: ByteArray, val files: List<AcceptFileEntry>)
data class DeclinePayload(val transferId: ByteArray, val reasonCode: Int)
data class ChunkDataPayload(val transferId: ByteArray, val fileId: Int, val offset: Long, val chunkSha256: ByteArray, val data: ByteArray)
data class ChunkAckPayload(val transferId: ByteArray, val fileId: Int, val ackedOffset: Long, val status: ChunkAckStatus)
data class FileCompletePayload(val transferId: ByteArray, val fileId: Int, val totalBytes: Long, val fileSha256: ByteArray)
data class FileVerifiedPayload(val transferId: ByteArray, val fileId: Int, val status: FileVerifyStatus)
data class TransferCompletePayload(val transferId: ByteArray, val verifiedFiles: Int, val failedFiles: Int)

object FrameStreamIo {
    fun writeFrame(output: OutputStream, type: FrameType, payload: ByteArray = ByteArray(0), flags: Byte = ProtocolConstants.FLAG_NONE) {
        output.write(FrameCodec.encodeHeader(FrameHeader(type, flags, payload.size)))
        if (payload.isNotEmpty()) output.write(payload)
        output.flush()
    }

    fun readFrame(input: InputStream): WireFrame {
        val dis = DataInputStream(input)
        val hdrBytes = ByteArray(ProtocolConstants.FRAME_HEADER_SIZE)
        dis.readFully(hdrBytes)
        val hdr = FrameCodec.decodeHeader(hdrBytes)
        val body = ByteArray(hdr.payloadLength)
        if (body.isNotEmpty()) dis.readFully(body)
        return WireFrame(hdr, body)
    }
}

object WirePayloadCodec {
    private fun strictUtf8(bytes: ByteArray): String =
        Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes)).toString()

    fun encodeHello(p: HelloPayload): ByteArray {
        val n = p.displayName.toByteArray(Charsets.UTF_8)
        require(p.deviceId.size == 16 && p.clientNonce.size == 32 && n.size <= ProtocolConstants.MAX_DISPLAY_NAME_BYTES)
        return ByteBuffer.allocate(55 + n.size).order(ByteOrder.BIG_ENDIAN).apply {
            put(p.version); put(p.platform.code); putInt(p.capabilities); put(p.deviceId); put(p.clientNonce); put(n.size.toByte()); put(n)
        }.array()
    }

    fun decodeHello(raw: ByteArray): HelloPayload {
        require(raw.size >= 55)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        val ver = b.get(); val plat = PeerPlatform.fromCode(b.get()); val caps = b.int
        val id = ByteArray(16).also { b.get(it) }; val nonce = ByteArray(32).also { b.get(it) }
        val nLen = b.get().toInt() and 0xFF
        require(nLen <= ProtocolConstants.MAX_DISPLAY_NAME_BYTES && raw.size == 55 + nLen)
        return HelloPayload(ver, plat, caps, id, nonce, strictUtf8(ByteArray(nLen).also { b.get(it) }))
    }

    fun encodeHelloAck(p: HelloAckPayload): ByteArray {
        val n = p.displayName.toByteArray(Charsets.UTF_8)
        require(p.deviceId.size == 16 && p.serverNonce.size == 32 && n.size <= ProtocolConstants.MAX_DISPLAY_NAME_BYTES)
        return ByteBuffer.allocate(56 + n.size).order(ByteOrder.BIG_ENDIAN).apply {
            put(p.version); put(p.platform.code); putInt(p.capabilities); put(p.deviceId); put(p.serverNonce); put(p.trustStatus.code); put(n.size.toByte()); put(n)
        }.array()
    }

    fun decodeHelloAck(raw: ByteArray): HelloAckPayload {
        require(raw.size >= 56)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        val ver = b.get(); val plat = PeerPlatform.fromCode(b.get()); val caps = b.int
        val id = ByteArray(16).also { b.get(it) }; val nonce = ByteArray(32).also { b.get(it) }
        val trust = TrustStatusCode.fromCode(b.get()); val nLen = b.get().toInt() and 0xFF
        require(nLen <= ProtocolConstants.MAX_DISPLAY_NAME_BYTES && raw.size == 56 + nLen)
        return HelloAckPayload(ver, plat, caps, id, nonce, trust, strictUtf8(ByteArray(nLen).also { b.get(it) }))
    }

    fun encodePairRequest(p: PairRequestPayload): ByteArray =
        ByteBuffer.allocate(3 + p.token.size).apply { put(p.method.code); put(p.action.code); put(p.token.size.toByte()); put(p.token) }.array()

    fun decodePairRequest(raw: ByteArray): PairRequestPayload {
        require(raw.size >= 3)
        val len = raw[2].toInt() and 0xFF
        require(raw.size == 3 + len)
        return PairRequestPayload(PairingMethod.fromCode(raw[0]), PairingAction.fromCode(raw[1]), raw.copyOfRange(3, raw.size))
    }

    fun encodePairResponse(p: PairResponsePayload): ByteArray =
        ByteBuffer.allocate(3).order(ByteOrder.BIG_ENDIAN).apply { put(p.status.code); putShort(p.reasonCode.toShort()) }.array()

    fun decodePairResponse(raw: ByteArray): PairResponsePayload {
        require(raw.size == 3)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        return PairResponsePayload(PairingResponseStatus.fromCode(b.get()), b.short.toInt() and 0xFFFF)
    }

    fun encodeOffer(p: OfferPayload): ByteArray {
        require(p.transferId.size == 16)
        val baos = ByteArrayOutputStream()
        baos.write(p.transferId)
        baos.write(ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN).putLong(p.totalBytes).putInt(p.files.size).array())
        for (f in p.files) {
            val pb = PathSanitizer.validateRelativePath(f.relativePath).toByteArray(Charsets.UTF_8)
            baos.write(ByteBuffer.allocate(54 + pb.size).order(ByteOrder.BIG_ENDIAN).apply {
                putInt(f.fileId); putLong(f.sizeBytes); putLong(f.mtimeUnixMs); put(f.fileSha256); putShort(pb.size.toShort()); put(pb)
            }.array())
        }
        return baos.toByteArray()
    }

    fun decodeOffer(raw: ByteArray): OfferPayload {
        require(raw.size >= 28)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        val tid = ByteArray(16).also { b.get(it) }; val total = b.long; val count = b.int
        require(count in 0..10_000)
        val list = ArrayList<OfferFileEntry>(count)
        repeat(count) {
            val fid = b.int; val sz = b.long; val mt = b.long; val sha = ByteArray(32).also { b.get(it) }
            val pLen = b.short.toInt() and 0xFFFF
            val path = PathSanitizer.validateRelativePath(strictUtf8(ByteArray(pLen).also { b.get(it) }))
            list.add(OfferFileEntry(fid, sz, mt, sha, path))
        }
        require(b.remaining() == 0)
        return OfferPayload(tid, total, list)
    }

    fun encodeAccept(p: AcceptPayload): ByteArray =
        ByteBuffer.allocate(20 + p.files.size * 44).order(ByteOrder.BIG_ENDIAN).apply {
            put(p.transferId); putInt(p.files.size)
            for (f in p.files) { putInt(f.fileId); putLong(f.resumeOffset); put(f.prefixSha256) }
        }.array()

    fun decodeAccept(raw: ByteArray): AcceptPayload {
        require(raw.size >= 20)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        val tid = ByteArray(16).also { b.get(it) }; val count = b.int
        require(count in 0..10_000 && raw.size == 20 + count * 44)
        return AcceptPayload(tid, List(count) { AcceptFileEntry(b.int, b.long, ByteArray(32).also { b.get(it) }) })
    }

    fun encodeDecline(p: DeclinePayload): ByteArray =
        ByteBuffer.allocate(18).order(ByteOrder.BIG_ENDIAN).apply { put(p.transferId); putShort(p.reasonCode.toShort()) }.array()

    fun encodeChunkData(p: ChunkDataPayload): ByteArray =
        ByteBuffer.allocate(64 + p.data.size).order(ByteOrder.BIG_ENDIAN).apply {
            put(p.transferId); putInt(p.fileId); putLong(p.offset); putInt(p.data.size); put(p.chunkSha256); put(p.data)
        }.array()

    fun decodeChunkData(raw: ByteArray): ChunkDataPayload {
        require(raw.size >= 65)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        val tid = ByteArray(16).also { b.get(it) }; val fid = b.int; val off = b.long; val len = b.int
        require(len in 1..ProtocolConstants.MAX_CHUNK_SIZE && raw.size == 64 + len)
        return ChunkDataPayload(tid, fid, off, ByteArray(32).also { b.get(it) }, ByteArray(len).also { b.get(it) })
    }

    fun encodeChunkAck(p: ChunkAckPayload): ByteArray =
        ByteBuffer.allocate(29).order(ByteOrder.BIG_ENDIAN).apply { put(p.transferId); putInt(p.fileId); putLong(p.ackedOffset); put(p.status.code) }.array()

    fun decodeChunkAck(raw: ByteArray): ChunkAckPayload {
        require(raw.size == 29)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        return ChunkAckPayload(ByteArray(16).also { b.get(it) }, b.int, b.long, ChunkAckStatus.fromCode(b.get()))
    }

    fun encodeFileComplete(p: FileCompletePayload): ByteArray =
        ByteBuffer.allocate(60).order(ByteOrder.BIG_ENDIAN).apply { put(p.transferId); putInt(p.fileId); putLong(p.totalBytes); put(p.fileSha256) }.array()

    fun decodeFileComplete(raw: ByteArray): FileCompletePayload {
        require(raw.size == 60)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        return FileCompletePayload(ByteArray(16).also { b.get(it) }, b.int, b.long, ByteArray(32).also { b.get(it) })
    }

    fun encodeFileVerified(p: FileVerifiedPayload): ByteArray =
        ByteBuffer.allocate(21).order(ByteOrder.BIG_ENDIAN).apply { put(p.transferId); putInt(p.fileId); put(p.status.code) }.array()

    fun decodeFileVerified(raw: ByteArray): FileVerifiedPayload {
        require(raw.size == 21)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        return FileVerifiedPayload(ByteArray(16).also { b.get(it) }, b.int, FileVerifyStatus.fromCode(b.get()))
    }

    fun encodeTransferComplete(p: TransferCompletePayload): ByteArray =
        ByteBuffer.allocate(24).order(ByteOrder.BIG_ENDIAN).apply { put(p.transferId); putInt(p.verifiedFiles); putInt(p.failedFiles) }.array()

    fun decodeTransferComplete(raw: ByteArray): TransferCompletePayload {
        require(raw.size == 24)
        val b = ByteBuffer.wrap(raw).order(ByteOrder.BIG_ENDIAN)
        return TransferCompletePayload(ByteArray(16).also { b.get(it) }, b.int, b.int)
    }
}
