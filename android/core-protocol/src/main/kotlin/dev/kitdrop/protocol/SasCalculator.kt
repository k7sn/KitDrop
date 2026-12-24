package dev.kitdrop.protocol

import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.Locale

object SasCalculator {
    private val DOMAIN_SEPARATOR = "KitDrop-SAS-v1".toByteArray(Charsets.US_ASCII)

    fun derive6DigitCode(
        fpClient: ByteArray,
        fpServer: ByteArray,
        clientNonce: ByteArray,
        serverNonce: ByteArray,
    ): String {
        require(fpClient.size == 32) { "fpClient must be 32 bytes." }
        require(fpServer.size == 32) { "fpServer must be 32 bytes." }
        require(clientNonce.size == 32) { "clientNonce must be 32 bytes." }
        require(serverNonce.size == 32) { "serverNonce must be 32 bytes." }

        val digest = MessageDigest.getInstance("SHA-256")
        digest.update(DOMAIN_SEPARATOR)
        digest.update(fpClient)
        digest.update(fpServer)
        digest.update(clientNonce)
        digest.update(serverNonce)

        val hash = digest.digest()
        val rawValue = ByteBuffer.wrap(hash, 0, 8).order(ByteOrder.BIG_ENDIAN).long
        val code = java.lang.Long.remainderUnsigned(rawValue, 1_000_000L)
        return "%06d".format(Locale.US, code)
    }
}
