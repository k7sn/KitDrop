package dev.kitdrop.protocol

import java.io.File
import java.io.FileInputStream
import java.io.IOException
import java.io.InputStream
import java.io.RandomAccessFile
import java.net.ServerSocket
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Properties
import java.util.UUID
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.Executors
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLSocket

interface PayloadSource {
    val relativePath: String
    val sizeBytes: Long
    val mtimeUnixMs: Long
    fun openStream(): InputStream
    fun computeSha256(maxBytes: Long = sizeBytes): ByteArray
}

class FilePayloadSource(
    private val file: File,
    rawRelativePath: String = file.name,
) : PayloadSource {
    override val relativePath: String = PathSanitizer.validateRelativePath(rawRelativePath)
    override val sizeBytes: Long = file.length()
    override val mtimeUnixMs: Long = file.lastModified()

    override fun openStream(): InputStream = FileInputStream(file)

    override fun computeSha256(maxBytes: Long): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(64 * 1024)
        var rem = maxBytes
        openStream().use { input ->
            while (rem > 0) {
                val r = input.read(buf, 0, minOf(buf.size.toLong(), rem).toInt())
                if (r <= 0) error("Unexpected EOF hashing $relativePath")
                md.update(buf, 0, r)
                rem -= r
            }
        }
        return md.digest()
    }
}

data class TransferProgressSnapshot(
    val transferId: String,
    val currentFile: String,
    val bytesCompleted: Long,
    val totalBytes: Long,
    val fraction: Double,
    val bytesPerSecond: Double,
    val estimatedRemainingSeconds: Long?,
)

class ThroughputMeter(
    val totalBytes: Long,
    initialCompleted: Long = 0L,
    private val windowNs: Long = 3_000_000_000L,
    private val nanoClock: () -> Long = { System.nanoTime() },
) {
    private val samples = ArrayDeque<Pair<Long, Long>>()
    private val startNs = nanoClock()
    private var windowBytes = 0L
    private var wireBytes = 0L
    var completedBytes: Long = initialCompleted
        private set

    fun recordBytes(delta: Long) {
        if (delta <= 0L) return
        val now = nanoClock()
        completedBytes = minOf(totalBytes, completedBytes + delta)
        wireBytes += delta
        samples.addLast(now to delta)
        windowBytes += delta
        prune(now)
    }

    fun bytesPerSecond(): Double {
        val now = nanoClock()
        prune(now)
        if (samples.isNotEmpty()) {
            val elapsedSec = (now - samples.first().first) / 1_000_000_000.0
            if (elapsedSec >= 0.05) return windowBytes / elapsedSec
        }
        val totalSec = (now - startNs) / 1_000_000_000.0
        return if (totalSec > 0.001) wireBytes / totalSec else 0.0
    }

    fun estimatedRemainingSeconds(): Long? {
        val rem = totalBytes - completedBytes
        if (rem <= 0L) return 0L
        val rate = bytesPerSecond()
        return if (rate > 1.0) (rem / rate).toLong() else null
    }

    fun snapshot(transferId: String, currentFile: String): TransferProgressSnapshot {
        val frac = if (totalBytes == 0L) 1.0 else (completedBytes.toDouble() / totalBytes).coerceIn(0.0, 1.0)
        return TransferProgressSnapshot(transferId, currentFile, completedBytes, totalBytes, frac, bytesPerSecond(), estimatedRemainingSeconds())
    }

    private fun prune(now: Long) {
        while (samples.isNotEmpty() && (now - samples.first().first) > windowNs) {
            windowBytes -= samples.removeFirst().second
        }
    }
}

class PartStagingManager(
    receiveRoot: File,
    relativePath: String,
    private val expectedSize: Long,
    private val expectedSha256: ByteArray,
) : AutoCloseable {
    private val finalTarget: File
    val partFile: File
    private val metaFile: File
    private var raf: RandomAccessFile? = null
    var expectedOffset: Long = 0L
        private set

    init {
        receiveRoot.mkdirs()
        val rootPath = receiveRoot.toPath().toRealPath()
        val sanitized = PathSanitizer.validateRelativePath(relativePath)
        val targetPath = rootPath.resolve(sanitized).normalize()
        require(targetPath.startsWith(rootPath)) { "Destination escapes receive root: $relativePath" }
        var cur = rootPath
        for (seg in sanitized.split('/')) {
            cur = cur.resolve(seg)
            require(!Files.isSymbolicLink(cur)) { "Refusing symlink inside receive root: $cur" }
        }
        finalTarget = targetPath.toFile()
        partFile = File(finalTarget.parentFile, finalTarget.name + ProtocolConstants.PART_SUFFIX)
        metaFile = File(finalTarget.parentFile, finalTarget.name + ProtocolConstants.META_SUFFIX)
    }

    fun prepareStaging(): Pair<Long, ByteArray> {
        partFile.parentFile?.mkdirs()
        val expectedHex = expectedSha256.toHexLower()
        if (partFile.exists() && metaFile.exists()) {
            val props = Properties().apply { metaFile.inputStream().use { load(it) } }
            val metaSize = props.getProperty("total_size")?.toLongOrNull() ?: -1L
            val metaOffset = props.getProperty("verified_offset")?.toLongOrNull() ?: 0L
            val metaSha = props.getProperty("file_sha256") ?: ""
            val metaPrefix = props.getProperty("prefix_sha256") ?: ""
            if (metaSha.equals(expectedHex, true) &&
                metaSize == expectedSize &&
                metaOffset > 0L &&
                metaOffset <= partFile.length() &&
                metaOffset <= expectedSize &&
                metaOffset % ProtocolConstants.MAX_CHUNK_SIZE == 0L
            ) {
                val r = RandomAccessFile(partFile, "rw")
                r.setLength(metaOffset)
                val prefixHash = hashPrefix(r, metaOffset)
                if (prefixHash.toHexLower().equals(metaPrefix, true)) {
                    raf = r
                    expectedOffset = metaOffset
                    return metaOffset to prefixHash
                }
                r.close()
            }
        }
        raf = RandomAccessFile(partFile, "rw").apply { setLength(0L) }
        expectedOffset = 0L
        writeMeta(0L, ByteArray(32))
        return 0L to ByteArray(32)
    }

    fun truncateToZero() {
        val r = checkNotNull(raf)
        r.setLength(0L)
        r.seek(0L)
        expectedOffset = 0L
        writeMeta(0L, ByteArray(32))
    }

    fun verifyAndWriteChunk(offset: Long, data: ByteArray, expectedChunkSha: ByteArray): Boolean {
        val r = checkNotNull(raf)
        if (offset != expectedOffset || offset + data.size > expectedSize) return false
        val actual = MessageDigest.getInstance("SHA-256").digest(data)
        if (!actual.contentEquals(expectedChunkSha)) return false
        r.seek(offset)
        r.write(data)
        expectedOffset = offset + data.size
        if (expectedOffset % ProtocolConstants.MAX_CHUNK_SIZE == 0L || expectedOffset == expectedSize) {
            writeMeta(expectedOffset, hashPrefix(r, expectedOffset))
        }
        return true
    }

    fun verifyFullFileAndPromote(reportedSize: Long, reportedSha: ByteArray): File? {
        val r = checkNotNull(raf)
        if (reportedSize != expectedSize || expectedOffset != expectedSize || !reportedSha.contentEquals(expectedSha256)) {
            purge()
            return null
        }
        r.fd.sync()
        val actual = hashPrefix(r, expectedSize)
        if (!actual.contentEquals(expectedSha256)) {
            purge()
            return null
        }
        r.close()
        raf = null
        val dest = resolveNonColliding(finalTarget)
        Files.move(partFile.toPath(), dest.toPath(), StandardCopyOption.REPLACE_EXISTING)
        metaFile.delete()
        return dest
    }

    fun purge() {
        raf?.close()
        raf = null
        partFile.delete()
        metaFile.delete()
    }

    override fun close() {
        raf?.close()
        raf = null
    }

    private fun writeMeta(offset: Long, prefixHash: ByteArray) {
        val props = Properties().apply {
            setProperty("file_sha256", expectedSha256.toHexLower())
            setProperty("total_size", expectedSize.toString())
            setProperty("verified_offset", offset.toString())
            setProperty("prefix_sha256", prefixHash.toHexLower())
        }
        val tmp = File(metaFile.parentFile, "${metaFile.name}.${UUID.randomUUID()}.tmp")
        tmp.outputStream().use { props.store(it, "KitDrop") }
        Files.move(tmp.toPath(), metaFile.toPath(), StandardCopyOption.REPLACE_EXISTING)
    }

    private fun hashPrefix(r: RandomAccessFile, len: Long): ByteArray {
        r.seek(0L)
        val md = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(64 * 1024)
        var rem = len
        while (rem > 0L) {
            val n = r.read(buf, 0, minOf(buf.size.toLong(), rem).toInt())
            if (n <= 0) error("Unexpected EOF hashing .part")
            md.update(buf, 0, n)
            rem -= n
        }
        return md.digest()
    }

    private fun resolveNonColliding(desired: File): File {
        if (!desired.exists()) return desired
        val name = desired.name
        val dot = name.lastIndexOf('.')
        val stem = if (dot > 0) name.substring(0, dot) else name
        val ext = if (dot > 0) name.substring(dot) else ""
        var n = 1
        while (true) {
            val cand = File(desired.parentFile, "$stem ($n)$ext")
            if (!cand.exists()) return cand
            n++
        }
    }
}

data class TransferSummary(
    val transferId: UUID,
    val peerDisplayName: String,
    val filesCompleted: Int,
    val totalBytes: Long,
    val averageBytesPerSecond: Double,
    val outputFiles: List<File>,
)

class TransferEngine(
    private val identity: DeviceIdentity,
    private val trustStore: TrustStore,
    private val socketTimeoutMs: Int = 30_000,
    private val availableBytesProvider: (File) -> Long = { dir -> dir.usableSpace },
) {
    fun acceptSingleSession(
        receiveDir: File,
        serverSocket: ServerSocket,
        defaultPolicy: AutoAcceptPolicy = AutoAcceptPolicy.ALWAYS_ASK,
        confirmSas: (String, String) -> Boolean = { _, _ -> false },
        confirmOffer: (UUID, String, OfferPayload) -> Boolean = { _, _, _ -> false },
        onProgress: (TransferProgressSnapshot) -> Unit = {},
    ): TransferSummary {
        var observedFp: ByteArray? = null
        val ctx = identity.createMutualTls13Context { _, fp -> observedFp = fp }
        val rawClient = serverSocket.accept()
        rawClient.tcpNoDelay = true
        rawClient.soTimeout = socketTimeoutMs
        val ssl = (ctx.socketFactory.createSocket(rawClient, rawClient.inetAddress.hostAddress, rawClient.port, true) as SSLSocket).apply {
            useClientMode = false
            needClientAuth = true
            enabledProtocols = arrayOf("TLSv1.3")
            soTimeout = socketTimeoutMs
            startHandshake()
        }
        ssl.use { sock ->
            val peerFp = requireNotNull(observedFp) { "Missing client certificate." }
            val peerFpHex = peerFp.toHexLower()
            val input = sock.inputStream
            val output = sock.outputStream

            val helloFrame = FrameStreamIo.readFrame(input)
            require(helloFrame.header.frameType == FrameType.HELLO)
            val hello = WirePayloadCodec.decodeHello(helloFrame.payload)
            val peerId = bytesToUuid(hello.deviceId)
            val serverNonce = ByteArray(32).also { SecureRandom().nextBytes(it) }

            val eval = trustStore.evaluatePeer(peerId, peerFpHex)
            if (eval == TrustEvaluation.FINGERPRINT_MISMATCH) {
                FrameStreamIo.writeFrame(output, FrameType.HELLO_ACK, WirePayloadCodec.encodeHelloAck(
                    HelloAckPayload(1, PeerPlatform.ANDROID, 1, identity.deviceIdBytes(), serverNonce, TrustStatusCode.FINGERPRINT_MISMATCH, identity.displayName)))
                throw SecurityException("Pinned fingerprint mismatch for $peerId")
            }

            val status = if (eval == TrustEvaluation.TRUSTED) TrustStatusCode.TRUSTED_VERIFIED else TrustStatusCode.UNTRUSTED
            FrameStreamIo.writeFrame(output, FrameType.HELLO_ACK, WirePayloadCodec.encodeHelloAck(
                HelloAckPayload(1, PeerPlatform.ANDROID, 1, identity.deviceIdBytes(), serverNonce, status, identity.displayName)))

            if (eval == TrustEvaluation.UNTRUSTED) {
                val pf = FrameStreamIo.readFrame(input)
                require(pf.header.frameType == FrameType.PAIR_REQUEST)
                val pr = WirePayloadCodec.decodePairRequest(pf.payload)
                val sas = SasCalculator.derive6DigitCode(peerFp, identity.spkiSha256, hello.clientNonce, serverNonce)
                val ok = pr.action == PairingAction.CONFIRM && confirmSas(hello.displayName, sas)
                if (!ok) {
                    FrameStreamIo.writeFrame(output, FrameType.PAIR_RESPONSE, WirePayloadCodec.encodePairResponse(PairResponsePayload(PairingResponseStatus.REJECTED, 0x0012)))
                    throw SecurityException("Pairing rejected.")
                }
                trustStore.pinPeer(peerId, hello.displayName, peerFpHex, "sas", defaultPolicy)
                FrameStreamIo.writeFrame(output, FrameType.PAIR_RESPONSE, WirePayloadCodec.encodePairResponse(PairResponsePayload(PairingResponseStatus.ACCEPTED, 0)))
            }

            val offerFrame = FrameStreamIo.readFrame(input)
            require(offerFrame.header.frameType == FrameType.OFFER)
            val offer = WirePayloadCodec.decodeOffer(offerFrame.payload)
            if (!trustStore.shouldAutoAccept(peerId, peerFpHex) && !confirmOffer(peerId, hello.displayName, offer)) {
                FrameStreamIo.writeFrame(output, FrameType.DECLINE, WirePayloadCodec.encodeDecline(DeclinePayload(offer.transferId, 0x0024)))
                error("Offer declined.")
            }

            val staging = LinkedHashMap<Int, Pair<OfferFileEntry, PartStagingManager>>()
            val accepts = ArrayList<AcceptFileEntry>(offer.files.size)
            var skipped = 0L
            try {
                for (f in offer.files) {
                    val mgr = PartStagingManager(receiveDir, f.relativePath, f.sizeBytes, f.fileSha256)
                    val (resumeOff, prefixSha) = mgr.prepareStaging()
                    staging[f.fileId] = f to mgr
                    accepts.add(AcceptFileEntry(f.fileId, resumeOff, prefixSha))
                    skipped += resumeOff
                }

                receiveDir.mkdirs()
                val netAdditional = maxOf(0L, offer.totalBytes - skipped)
                val freeBytes = availableBytesProvider(receiveDir)
                if (freeBytes < netAdditional + 64L * 1024L * 1024L) {
                    FrameStreamIo.writeFrame(output, FrameType.DECLINE, WirePayloadCodec.encodeDecline(DeclinePayload(offer.transferId, 0x0021)))
                    throw IOException("Insufficient disk space on receiver.")
                }

                FrameStreamIo.writeFrame(output, FrameType.ACCEPT, WirePayloadCodec.encodeAccept(AcceptPayload(offer.transferId, accepts)))
                val meter = ThroughputMeter(offer.totalBytes, skipped)
                val txHex = offer.transferId.toHexLower()
                val outputs = ArrayList<File>()
                var done = 0

                while (done < offer.files.size) {
                    val f = FrameStreamIo.readFrame(input)
                    when (f.header.frameType) {
                        FrameType.CHUNK_DATA -> {
                            val c = WirePayloadCodec.decodeChunkData(f.payload)
                            val (entry, mgr) = staging.getValue(c.fileId)
                            if ((f.header.flags.toInt() and ProtocolConstants.FLAG_TRUNCATE_PART.toInt()) != 0 && c.offset == 0L) {
                                mgr.truncateToZero()
                            }
                            val ok = try {
                                mgr.verifyAndWriteChunk(c.offset, c.data, c.chunkSha256)
                            } catch (ioEx: IOException) {
                                FrameStreamIo.writeFrame(output, FrameType.CHUNK_ACK, WirePayloadCodec.encodeChunkAck(
                                    ChunkAckPayload(offer.transferId, c.fileId, mgr.expectedOffset, ChunkAckStatus.IO_ERROR)))
                                throw ioEx
                            }
                            FrameStreamIo.writeFrame(output, FrameType.CHUNK_ACK, WirePayloadCodec.encodeChunkAck(
                                ChunkAckPayload(offer.transferId, c.fileId, mgr.expectedOffset, if (ok) ChunkAckStatus.OK else ChunkAckStatus.CHUNK_HASH_MISMATCH)))
                            if (!ok) {
                                mgr.purge()
                                error("Chunk digest mismatch for ${entry.relativePath}")
                            }
                            meter.recordBytes(c.data.size.toLong())
                            onProgress(meter.snapshot(txHex, entry.relativePath))
                        }
                        FrameType.FILE_COMPLETE -> {
                            val fc = WirePayloadCodec.decodeFileComplete(f.payload)
                            val (entry, mgr) = staging.getValue(fc.fileId)
                            val dest = mgr.verifyFullFileAndPromote(fc.totalBytes, fc.fileSha256)
                            FrameStreamIo.writeFrame(output, FrameType.FILE_VERIFIED, WirePayloadCodec.encodeFileVerified(
                                FileVerifiedPayload(offer.transferId, fc.fileId, if (dest != null) FileVerifyStatus.VERIFIED_OK else FileVerifyStatus.SHA256_MISMATCH)))
                            if (dest == null) error("Final SHA-256 verification failed for ${entry.relativePath}")
                            outputs.add(dest)
                            done++
                        }
                        FrameType.PING -> {
                            FrameStreamIo.writeFrame(output, FrameType.PONG, f.payload)
                        }
                        else -> error("Unexpected frame: ${f.header.frameType}")
                    }
                }
                FrameStreamIo.writeFrame(output, FrameType.TRANSFER_COMPLETE, WirePayloadCodec.encodeTransferComplete(TransferCompletePayload(offer.transferId, done, 0)))
                return TransferSummary(bytesToUuid(offer.transferId), hello.displayName, done, offer.totalBytes, meter.bytesPerSecond(), outputs)
            } finally {
                staging.values.forEach { it.second.close() }
            }
        }
    }

    fun sendFiles(
        host: String,
        port: Int,
        sources: List<PayloadSource>,
        expectedFingerprintHex: String? = null,
        confirmSas: (String, String) -> Boolean = { _, _ -> false },
        onProgress: (TransferProgressSnapshot) -> Unit = {},
    ): TransferSummary {
        var observedFp: ByteArray? = null
        val ctx = identity.createMutualTls13Context { _, fp -> observedFp = fp }
        val sock = (ctx.socketFactory.createSocket(host, port) as SSLSocket).apply {
            tcpNoDelay = true
            soTimeout = socketTimeoutMs
            enabledProtocols = arrayOf("TLSv1.3")
            startHandshake()
        }
        sock.use { s ->
            val serverFp = requireNotNull(observedFp)
            val serverFpHex = serverFp.toHexLower()
            if (expectedFingerprintHex != null && !serverFpHex.equals(expectedFingerprintHex, true)) {
                throw SecurityException("Server fingerprint mismatch.")
            }

            val input = s.inputStream
            val output = s.outputStream
            val clientNonce = ByteArray(32).also { SecureRandom().nextBytes(it) }
            FrameStreamIo.writeFrame(output, FrameType.HELLO, WirePayloadCodec.encodeHello(
                HelloPayload(1, PeerPlatform.ANDROID, 1, identity.deviceIdBytes(), clientNonce, identity.displayName)))

            val ackFrame = FrameStreamIo.readFrame(input)
            require(ackFrame.header.frameType == FrameType.HELLO_ACK)
            val ack = WirePayloadCodec.decodeHelloAck(ackFrame.payload)
            val serverId = bytesToUuid(ack.deviceId)
            if (ack.trustStatus == TrustStatusCode.FINGERPRINT_MISMATCH || trustStore.evaluatePeer(serverId, serverFpHex) == TrustEvaluation.FINGERPRINT_MISMATCH) {
                throw SecurityException("Pinned fingerprint mismatch.")
            }

            if (ack.trustStatus == TrustStatusCode.UNTRUSTED || trustStore.evaluatePeer(serverId, serverFpHex) == TrustEvaluation.UNTRUSTED) {
                val sas = SasCalculator.derive6DigitCode(identity.spkiSha256, serverFp, clientNonce, ack.serverNonce)
                val ok = confirmSas(ack.displayName, sas)
                FrameStreamIo.writeFrame(output, FrameType.PAIR_REQUEST, WirePayloadCodec.encodePairRequest(
                    PairRequestPayload(PairingMethod.SAS_6DIGIT, if (ok) PairingAction.CONFIRM else PairingAction.REJECT, ByteArray(0))))
                if (!ok) throw SecurityException("SAS rejected.")
                val pr = WirePayloadCodec.decodePairResponse(FrameStreamIo.readFrame(input).payload)
                if (pr.status != PairingResponseStatus.ACCEPTED) throw SecurityException("Pairing failed.")
                trustStore.pinPeer(serverId, ack.displayName, serverFpHex, "sas")
            }

            val tid = uuidToBytes(UUID.randomUUID())
            val offers = ArrayList<OfferFileEntry>(sources.size)
            val sourceMap = LinkedHashMap<Int, Pair<PayloadSource, OfferFileEntry>>()
            var totalBytes = 0L
            sources.forEachIndexed { idx, src ->
                val fid = idx + 1
                val entry = OfferFileEntry(fid, src.sizeBytes, src.mtimeUnixMs, src.computeSha256(), src.relativePath)
                offers.add(entry)
                sourceMap[fid] = src to entry
                totalBytes += src.sizeBytes
            }

            FrameStreamIo.writeFrame(output, FrameType.OFFER, WirePayloadCodec.encodeOffer(OfferPayload(tid, totalBytes, offers)))
            val dec = FrameStreamIo.readFrame(input)
            require(dec.header.frameType == FrameType.ACCEPT) { "Offer was not accepted: ${dec.header.frameType}" }
            val accept = WirePayloadCodec.decodeAccept(dec.payload)

            var skipped = 0L
            val plan = LinkedHashMap<Int, Pair<Long, Boolean>>()
            for (a in accept.files) {
                val (src, oe) = sourceMap.getValue(a.fileId)
                var off = 0L
                var trunc = false
                if (a.resumeOffset in 1..oe.sizeBytes) {
                    if (src.computeSha256(a.resumeOffset).contentEquals(a.prefixSha256)) {
                        off = a.resumeOffset
                        skipped += off
                    } else {
                        trunc = true
                    }
                }
                plan[a.fileId] = off to trunc
            }

            val meter = ThroughputMeter(totalBytes, skipped)
            val txHex = tid.toHexLower()
            val buf = ByteArray(ProtocolConstants.MAX_CHUNK_SIZE)
            val ackExecutor = Executors.newSingleThreadExecutor()

            try {
                for (a in accept.files) {
                    val (src, oe) = sourceMap.getValue(a.fileId)
                    var (off, truncFirst) = plan.getValue(a.fileId)
                    if (oe.sizeBytes > off) {
                        val remBytes = oe.sizeBytes - off
                        val expectedChunks = (remBytes + ProtocolConstants.MAX_CHUNK_SIZE - 1L) / ProtocolConstants.MAX_CHUNK_SIZE
                        val window = Semaphore(ProtocolConstants.IN_FLIGHT_CHUNK_WINDOW)
                        val chunkSizes = ConcurrentLinkedQueue<Int>()
                        val aborted = AtomicBoolean(false)
                        val ackError = AtomicReference<Throwable?>(null)

                        val ackFuture = ackExecutor.submit {
                            try {
                                var acked = 0L
                                while (acked < expectedChunks && !aborted.get()) {
                                    val frame = FrameStreamIo.readFrame(input)
                                    if (frame.header.frameType == FrameType.PING) continue
                                    if (frame.header.frameType != FrameType.CHUNK_ACK) {
                                        error("Expected CHUNK_ACK, got ${frame.header.frameType}")
                                    }
                                    val ackChunk = WirePayloadCodec.decodeChunkAck(frame.payload)
                                    if (ackChunk.status != ChunkAckStatus.OK) error("Receiver rejected chunk.")
                                    chunkSizes.poll()?.let { sz ->
                                        meter.recordBytes(sz.toLong())
                                        onProgress(meter.snapshot(txHex, oe.relativePath))
                                    }
                                    window.release()
                                    acked++
                                }
                            } catch (t: Throwable) {
                                ackError.compareAndSet(null, t)
                                aborted.set(true)
                                window.release(ProtocolConstants.IN_FLIGHT_CHUNK_WINDOW)
                            }
                        }

                        try {
                            src.openStream().use { stream ->
                                var remSkip = off
                                while (remSkip > 0L) {
                                    val sBytes = stream.skip(remSkip)
                                    if (sBytes <= 0L) {
                                        if (stream.read() < 0) error("Unexpected EOF skipping")
                                        remSkip--
                                    } else {
                                        remSkip -= sBytes
                                    }
                                }
                                while (off < oe.sizeBytes && !aborted.get()) {
                                    val maxRead = minOf(buf.size.toLong(), oe.sizeBytes - off).toInt()
                                    var read = 0
                                    while (read < maxRead) {
                                        val r = stream.read(buf, read, maxRead - read)
                                        if (r <= 0) break
                                        read += r
                                    }
                                    if (read == 0) break
                                    window.acquire()
                                    if (aborted.get()) break
                                    val chunk = buf.copyOf(read)
                                    val chunkSha = MessageDigest.getInstance("SHA-256").digest(chunk)
                                    val flags = if (truncFirst && off == 0L) ProtocolConstants.FLAG_TRUNCATE_PART else ProtocolConstants.FLAG_NONE
                                    chunkSizes.add(read)
                                    FrameStreamIo.writeFrame(output, FrameType.CHUNK_DATA, WirePayloadCodec.encodeChunkData(ChunkDataPayload(tid, a.fileId, off, chunkSha, chunk)), flags)
                                    off += read
                                    truncFirst = false
                                }
                            }
                        } catch (t: Throwable) {
                            aborted.set(true)
                            runCatching { s.close() }
                            ackFuture.get()
                            throw t
                        }

                        ackFuture.get()
                        ackError.get()?.let { throw it }
                    }
                    FrameStreamIo.writeFrame(output, FrameType.FILE_COMPLETE, WirePayloadCodec.encodeFileComplete(FileCompletePayload(tid, a.fileId, oe.sizeBytes, oe.fileSha256)))
                    val fv = WirePayloadCodec.decodeFileVerified(FrameStreamIo.readFrame(input).payload)
                    if (fv.status != FileVerifyStatus.VERIFIED_OK) error("Receiver verification failed for ${oe.relativePath}")
                }
            } finally {
                ackExecutor.shutdownNow()
            }

            val done = WirePayloadCodec.decodeTransferComplete(FrameStreamIo.readFrame(input).payload)
            return TransferSummary(bytesToUuid(tid), ack.displayName, done.verifiedFiles, totalBytes, meter.bytesPerSecond(), emptyList())
        }
    }
}
