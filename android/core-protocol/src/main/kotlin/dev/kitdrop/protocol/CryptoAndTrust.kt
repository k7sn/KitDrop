package dev.kitdrop.protocol

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateException
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.UUID
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

class DeviceIdentity(
    val deviceId: UUID,
    val displayName: String,
    val keyPair: KeyPair,
    val certificate: X509Certificate,
) {
    val spkiSha256: ByteArray = computeSpkiSha256(certificate)
    val fingerprintHex: String = spkiSha256.toHexLower()

    fun deviceIdBytes(): ByteArray = uuidToBytes(deviceId)

    fun buildQrPairingUri(host: String, port: Int, pairToken: ByteArray): String {
        val enc = URLEncoder.encode(displayName, Charsets.UTF_8.name()).replace("+", "%20")
        return "kitdrop://pair?v=1&id=$deviceId&fp=$fingerprintHex&host=$host&port=$port&token=${pairToken.toHexLower()}&name=$enc"
    }

    fun createMutualTls13Context(
        clockSkewMs: Long = DEFAULT_CLOCK_SKEW_MS,
        nowClockMs: () -> Long = { System.currentTimeMillis() },
        onPeerCertificate: (X509Certificate, ByteArray) -> Unit,
    ): SSLContext {
        val pwd = CharArray(0)
        val ks = KeyStore.getInstance("PKCS12").apply {
            load(null, pwd)
            setKeyEntry("kitdrop", keyPair.private, pwd, arrayOf(certificate))
        }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, pwd) }
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(c: Array<out X509Certificate>?, authType: String?) = check(c)
            override fun checkServerTrusted(c: Array<out X509Certificate>?, authType: String?) = check(c)
            override fun getAcceptedIssuers(): Array<X509Certificate> = emptyArray()
            private fun check(c: Array<out X509Certificate>?) {
                if (c.isNullOrEmpty()) throw CertificateException("Empty certificate chain.")
                verifySelfSignedWithSkew(c[0], clockSkewMs, nowClockMs())
                onPeerCertificate(c[0], computeSpkiSha256(c[0]))
            }
        }
        return SSLContext.getInstance("TLSv1.3").apply { init(kmf.keyManagers, arrayOf<TrustManager>(tm), SecureRandom()) }
    }

    companion object {
        const val DEFAULT_CLOCK_SKEW_MS: Long = 48L * 60L * 60L * 1000L

        fun createEphemeral(displayName: String = "KitDrop-Android", nowMs: Long = System.currentTimeMillis()): DeviceIdentity {
            val id = UUID.randomUUID()
            val kp = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1"), SecureRandom()) }.generateKeyPair()
            return DeviceIdentity(id, displayName, kp, SelfSignedX509Generator.generate(kp, id, nowMs))
        }

        fun computeSpkiSha256(certificate: X509Certificate): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(certificate.publicKey.encoded)

        fun verifySelfSignedWithSkew(
            certificate: X509Certificate,
            clockSkewMs: Long = DEFAULT_CLOCK_SKEW_MS,
            nowMs: Long = System.currentTimeMillis(),
        ) {
            val notBefore = certificate.notBefore.time
            val notAfter = certificate.notAfter.time
            if (nowMs + clockSkewMs < notBefore || nowMs - clockSkewMs > notAfter) {
                throw CertificateException("Certificate outside clock-skew tolerance window.")
            }
            certificate.verify(certificate.publicKey)
        }
    }
}

internal object SelfSignedX509Generator {
    private const val THIRTY_DAYS_MS = 30L * 24L * 60L * 60L * 1000L
    private const val TEN_YEARS_MS = 3650L * 24L * 60L * 60L * 1000L

    fun generate(keyPair: KeyPair, deviceId: UUID, nowMs: Long = System.currentTimeMillis()): X509Certificate {
        val serial = ByteArray(16).also { SecureRandom().nextBytes(it) }
        serial[0] = ((serial[0].toInt() and 0x7F) or 0x01).toByte()
        val shortId = deviceId.toString().replace("-", "").take(8)
        val cn = der(0x30, der(0x31, der(0x30, derOid(2, 5, 4, 3), der(0x0C, "KitDrop-$shortId".toByteArray()))))
        val alg = der(0x30, derOid(1, 2, 840, 10045, 4, 3, 2))
        val valSeq = der(0x30, utc(Date(nowMs - THIRTY_DAYS_MS)), utc(Date(nowMs + TEN_YEARS_MS)))
        val exts = der(0xA3, der(0x30,
            der(0x30, derOid(2, 5, 29, 19), byteArrayOf(1, 1, 0xFF.toByte()), der(0x04, der(0x30))),
            der(0x30, derOid(2, 5, 29, 15), byteArrayOf(1, 1, 0xFF.toByte()), der(0x04, byteArrayOf(3, 2, 7, 0x80.toByte()))),
            der(0x30, derOid(2, 5, 29, 37), der(0x04, der(0x30, derOid(1, 3, 6, 1, 5, 5, 7, 3, 1), derOid(1, 3, 6, 1, 5, 5, 7, 3, 2)))),
            der(0x30, derOid(2, 5, 29, 17), der(0x04, der(0x30, der(0x86, "urn:kitdrop:device:$deviceId".toByteArray(Charsets.US_ASCII))))),
        ))
        val tbs = der(0x30, der(0xA0, der(0x02, BigInteger.valueOf(2).toByteArray())), der(0x02, BigInteger(1, serial).toByteArray()), alg, cn, valSeq, cn, keyPair.public.encoded, exts)
        val sig = Signature.getInstance("SHA256withECDSA").run { initSign(keyPair.private); update(tbs); sign() }
        val full = der(0x30, tbs, alg, der(0x03, byteArrayOf(0) + sig))
        return CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(full)) as X509Certificate
    }

    private fun der(tag: Int, vararg parts: ByteArray): ByteArray {
        val body = ByteArrayOutputStream().apply { parts.forEach { write(it) } }.toByteArray()
        return ByteArrayOutputStream().apply {
            write(tag)
            if (body.size < 128) write(body.size)
            else {
                val lenBytes = BigInteger.valueOf(body.size.toLong()).toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
                write(0x80 or lenBytes.size)
                write(lenBytes)
            }
            write(body)
        }.toByteArray()
    }

    private fun utc(d: Date): ByteArray {
        val fmt = SimpleDateFormat("yyMMddHHmmss'Z'", Locale.US).apply { timeZone = TimeZone.getTimeZone("UTC") }
        return der(0x17, fmt.format(d).toByteArray(Charsets.US_ASCII))
    }

    private fun derOid(vararg arc: Int): ByteArray {
        val out = ByteArrayOutputStream().apply { write(arc[0] * 40 + arc[1]) }
        for (i in 2 until arc.size) {
            var v = arc[i]
            val stack = ArrayList<Int>()
            do { stack.add(v and 0x7F); v = v ushr 7 } while (v > 0)
            for (j in stack.size - 1 downTo 0) out.write(stack[j] or if (j > 0) 0x80 else 0)
        }
        return der(0x06, out.toByteArray())
    }
}

enum class AutoAcceptPolicy { ALWAYS_ASK, TRUSTED_PEERS, SESSION_ONLY }
enum class TrustEvaluation { UNTRUSTED, TRUSTED, FINGERPRINT_MISMATCH }

data class TrustEntry(
    val deviceId: UUID,
    val displayName: String,
    val pinnedFingerprintHex: String,
    val verifiedVia: String,
    val autoAcceptPolicy: AutoAcceptPolicy,
    val sessionExpiryEpochMs: Long?,
)

data class QrPairingPayload(
    val deviceId: UUID,
    val fingerprintHex: String,
    val host: String,
    val port: Int,
    val pairToken: ByteArray,
    val displayName: String,
) {
    companion object {
        fun parse(uriText: String): QrPairingPayload {
            val uri = URI(uriText)
            require(uri.scheme.equals("kitdrop", true) && uri.host.equals("pair", true))
            val q = (uri.rawQuery ?: "").split('&').filter { '=' in it }.associate {
                val i = it.indexOf('=')
                URLDecoder.decode(it.substring(0, i), "UTF-8") to URLDecoder.decode(it.substring(i + 1), "UTF-8")
            }
            require(q["v"] == "1")
            val fp = requireNotNull(q["fp"]).lowercase()
            require(fp.length == 64)
            return QrPairingPayload(UUID.fromString(requireNotNull(q["id"])), fp, requireNotNull(q["host"]), requireNotNull(q["port"]).toInt(), requireNotNull(q["token"]).hexToBytes(), q["name"] ?: "KitDrop Peer")
        }
    }
}

class TrustStore(
    private val clockMs: () -> Long = { System.currentTimeMillis() },
    private val monotonicMs: () -> Long = clockMs,
) {
    private val map = LinkedHashMap<UUID, TrustEntry>()
    private val monotonicExpiry = LinkedHashMap<UUID, Long>()

    @Synchronized
    fun evaluatePeer(deviceId: UUID, fpHex: String): TrustEvaluation {
        val e = map[deviceId] ?: return TrustEvaluation.UNTRUSTED
        return if (e.pinnedFingerprintHex.equals(fpHex, true)) TrustEvaluation.TRUSTED else TrustEvaluation.FINGERPRINT_MISMATCH
    }

    @Synchronized
    fun pinPeer(
        deviceId: UUID,
        displayName: String,
        fpHex: String,
        verifiedVia: String,
        policy: AutoAcceptPolicy = AutoAcceptPolicy.ALWAYS_ASK,
        sessionDurationMs: Long = 600_000L,
        allowReplaceMismatch: Boolean = false,
    ): TrustEntry {
        val norm = fpHex.lowercase()
        val prev = map[deviceId]
        if (prev != null && !prev.pinnedFingerprintHex.equals(norm, true) && !allowReplaceMismatch) {
            throw SecurityException("Fingerprint mismatch for peer $deviceId")
        }
        val expiryWall = if (policy == AutoAcceptPolicy.SESSION_ONLY) clockMs() + sessionDurationMs else null
        if (policy == AutoAcceptPolicy.SESSION_ONLY) {
            monotonicExpiry[deviceId] = monotonicMs() + sessionDurationMs
        } else {
            monotonicExpiry.remove(deviceId)
        }
        val entry = TrustEntry(deviceId, displayName, norm, verifiedVia, policy, expiryWall)
        map[deviceId] = entry
        return entry
    }

    @Synchronized
    fun shouldAutoAccept(deviceId: UUID, fpHex: String): Boolean {
        val e = map[deviceId] ?: return false
        if (!e.pinnedFingerprintHex.equals(fpHex, true)) return false
        return when (e.autoAcceptPolicy) {
            AutoAcceptPolicy.ALWAYS_ASK -> false
            AutoAcceptPolicy.TRUSTED_PEERS -> true
            AutoAcceptPolicy.SESSION_ONLY -> {
                val exp = monotonicExpiry[deviceId]
                val ok = exp != null && monotonicMs() <= exp
                if (!ok) {
                    monotonicExpiry.remove(deviceId)
                    map[deviceId] = e.copy(autoAcceptPolicy = AutoAcceptPolicy.ALWAYS_ASK, sessionExpiryEpochMs = null)
                }
                ok
            }
        }
    }
}

fun uuidToBytes(uuid: UUID): ByteArray = ByteBuffer.allocate(16).order(ByteOrder.BIG_ENDIAN).putLong(uuid.mostSignificantBits).putLong(uuid.leastSignificantBits).array()
fun bytesToUuid(bytes: ByteArray): UUID = ByteBuffer.wrap(bytes).order(ByteOrder.BIG_ENDIAN).let { UUID(it.long, it.long) }
fun ByteArray.toHexLower(): String = joinToString("") { "%02x".format(Locale.US, it) }
fun String.hexToBytes(): ByteArray = ByteArray(length / 2) { i -> substring(i * 2, i * 2 + 2).toInt(16).toByte() }
