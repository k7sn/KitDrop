package dev.kitdrop.protocol

import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.UUID

data class MdnsAnnouncement(
    val deviceId: UUID,
    val fingerprintHex: String,
    val platform: String,
    val displayName: String,
    val port: Int,
    val address: InetAddress,
)

object MdnsCodec {
    private val SERVICE_TYPE_NO_DOT = ProtocolConstants.MDNS_SERVICE_TYPE.trimEnd('.')

    fun encodeServiceAnnouncement(a: MdnsAnnouncement, ttlSeconds: Long = 120): ByteArray {
        val shortId = a.deviceId.toString().replace("-", "").take(8)
        val label = a.displayName.map { if (it.isLetterOrDigit() || it == '-') it else '-' }.joinToString("").trim('-').ifEmpty { "kitdrop" }
        val instFqdn = "${label.take(40)}-$shortId.${ProtocolConstants.MDNS_SERVICE_TYPE}"
        val hostFqdn = "kitdrop-$shortId.local."

        val out = ByteArrayOutputStream()
        out.write(ByteBuffer.allocate(12).order(ByteOrder.BIG_ENDIAN).putShort(0).putShort(0x8400.toShort()).putShort(0).putShort(4).putShort(0).putShort(0).array())
        writeRecord(out, ProtocolConstants.MDNS_SERVICE_TYPE, 0x000C, 0x0001, ttlSeconds, encodeName(instFqdn))
        writeRecord(out, instFqdn, 0x0021, 0x8001, ttlSeconds, encodeSrv(a.port, hostFqdn))
        writeRecord(out, instFqdn, 0x0010, 0x8001, ttlSeconds, encodeTxt(listOf("v=1", "id=${a.deviceId}", "fp=${a.fingerprintHex.lowercase()}", "platform=${a.platform}", "name=${a.displayName}", "port=${a.port}")))
        val ipBytes = a.address.address.let { if (it.size == 4) it else byteArrayOf(127, 0, 0, 1) }
        writeRecord(out, hostFqdn, 0x0001, 0x8001, ttlSeconds, ipBytes)
        return out.toByteArray()
    }

    fun tryDecodeAnnouncement(packet: ByteArray, fallbackAddr: InetAddress): MdnsAnnouncement? {
        if (packet.size < 12) return null
        val buf = ByteBuffer.wrap(packet).order(ByteOrder.BIG_ENDIAN)
        buf.short
        val flags = buf.short.toInt() and 0xFFFF
        if ((flags and 0x8000) == 0) return null
        val qCount = buf.short.toInt() and 0xFFFF
        val rrCount = (buf.short.toInt() and 0xFFFF) + (buf.short.toInt() and 0xFFFF) + (buf.short.toInt() and 0xFFFF)
        if (rrCount > 64) return null

        var offset = 12
        repeat(qCount) {
            val next = readName(packet, offset) ?: return null
            offset = next.second + 4
            if (offset > packet.size) return null
        }

        var port = 0
        var address: InetAddress? = null
        val txt = LinkedHashMap<String, String>()

        repeat(rrCount) {
            val namePair = readName(packet, offset) ?: return null
            val rrNorm = namePair.first.trimEnd('.')
            offset = namePair.second
            if (offset + 10 > packet.size) return null
            val rrType = ((packet[offset].toInt() and 0xFF) shl 8) or (packet[offset + 1].toInt() and 0xFF)
            val rdLen = ((packet[offset + 8].toInt() and 0xFF) shl 8) or (packet[offset + 9].toInt() and 0xFF)
            offset += 10
            if (offset + rdLen > packet.size) return null

            if (rrType == 0x0021 && rdLen >= 6 && rrNorm.endsWith(SERVICE_TYPE_NO_DOT, true)) {
                port = ((packet[offset + 4].toInt() and 0xFF) shl 8) or (packet[offset + 5].toInt() and 0xFF)
            } else if (rrType == 0x0010 && rrNorm.endsWith(SERVICE_TYPE_NO_DOT, true)) {
                var p = offset
                val end = offset + rdLen
                while (p < end) {
                    val l = packet[p++].toInt() and 0xFF
                    if (p + l > end) break
                    val kv = String(packet, p, l, Charsets.UTF_8)
                    p += l
                    val eq = kv.indexOf('=')
                    if (eq > 0) txt[kv.substring(0, eq)] = kv.substring(eq + 1)
                }
            } else if (rrType == 0x0001 && rdLen == 4) {
                address = InetAddress.getByAddress(packet.copyOfRange(offset, offset + 4))
            }
            offset += rdLen
        }

        if (txt["v"] != "1") return null
        val id = runCatching { UUID.fromString(txt["id"] ?: "") }.getOrNull() ?: return null
        val fp = txt["fp"]?.lowercase()?.takeIf { it.length == 64 } ?: return null
        val resolvedPort = if (port != 0) port else (txt["port"]?.toIntOrNull() ?: ProtocolConstants.TRANSFER_TCP_PORT)
        return MdnsAnnouncement(id, fp, txt["platform"] ?: "unknown", txt["name"] ?: "KitDrop Peer", resolvedPort, address ?: fallbackAddr)
    }

    private fun writeRecord(out: ByteArrayOutputStream, name: String, type: Int, cls: Int, ttl: Long, data: ByteArray) {
        out.write(encodeName(name))
        out.write(ByteBuffer.allocate(10).order(ByteOrder.BIG_ENDIAN).putShort(type.toShort()).putShort(cls.toShort()).putInt(ttl.toInt()).putShort(data.size.toShort()).array())
        out.write(data)
    }

    private fun encodeName(fqdn: String): ByteArray {
        val out = ByteArrayOutputStream()
        for (lbl in fqdn.trimEnd('.').split('.').filter { it.isNotEmpty() }) {
            val b = lbl.toByteArray(Charsets.UTF_8)
            val l = minOf(b.size, 63)
            out.write(l); out.write(b, 0, l)
        }
        out.write(0)
        return out.toByteArray()
    }

    private fun encodeSrv(port: Int, target: String): ByteArray =
        ByteArrayOutputStream().apply {
            write(ByteBuffer.allocate(6).order(ByteOrder.BIG_ENDIAN).putShort(0).putShort(0).putShort(port.toShort()).array())
            write(encodeName(target))
        }.toByteArray()

    private fun encodeTxt(entries: List<String>): ByteArray =
        ByteArrayOutputStream().apply {
            for (e in entries) {
                val b = e.toByteArray(Charsets.UTF_8)
                val l = minOf(b.size, 255)
                write(l); write(b, 0, l)
            }
        }.toByteArray()

    private fun readName(packet: ByteArray, startOffset: Int): Pair<String, Int>? {
        val sb = StringBuilder()
        var cur = startOffset
        var jumpedEnd = -1
        var steps = 0
        while (cur < packet.size && ++steps <= 64) {
            val len = packet[cur].toInt() and 0xFF
            if (len == 0) {
                cur++
                return sb.toString() to (if (jumpedEnd < 0) cur else jumpedEnd)
            }
            if ((len and 0xC0) == 0xC0) {
                if (cur + 1 >= packet.size) return null
                val ptr = ((len and 0x3F) shl 8) or (packet[cur + 1].toInt() and 0xFF)
                if (ptr >= packet.size) return null
                if (jumpedEnd < 0) jumpedEnd = cur + 2
                cur = ptr
                continue
            }
            if ((len and 0xC0) != 0) return null
            cur++
            if (cur + len > packet.size) return null
            if (sb.isNotEmpty()) sb.append('.')
            sb.append(String(packet, cur, len, Charsets.UTF_8))
            cur += len
        }
        return null
    }
}
