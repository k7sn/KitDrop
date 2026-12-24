package dev.kitdrop.protocol

import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface

data class LanInterfaceTarget(
    val interfaceName: String,
    val localAddress: Inet4Address,
    val broadcastAddress: Inet4Address?,
)

object LanInterfaceSelector {
    private val VIRTUAL_TUNNEL_PREFIXES = listOf("tun", "tap", "ppp", "wg", "utun", "rmnet")

    fun computeSubnetBroadcast(ipv4: Inet4Address, prefixLength: Short): Inet4Address? {
        if (prefixLength !in 1..32) return null
        val mask = if (prefixLength.toInt() == 32) -1 else (-1 shl (32 - prefixLength.toInt()))
        val raw = ipv4.address
        val ipInt = ((raw[0].toInt() and 0xFF) shl 24) or
            ((raw[1].toInt() and 0xFF) shl 16) or
            ((raw[2].toInt() and 0xFF) shl 8) or
            (raw[3].toInt() and 0xFF)
        val bcastInt = ipInt or mask.inv()
        val out = byteArrayOf(
            ((bcastInt ushr 24) and 0xFF).toByte(),
            ((bcastInt ushr 16) and 0xFF).toByte(),
            ((bcastInt ushr 8) and 0xFF).toByte(),
            (bcastInt and 0xFF).toByte(),
        )
        return InetAddress.getByAddress(out) as Inet4Address
    }

    fun isTunnelOrCellularName(name: String): Boolean {
        val lower = name.lowercase()
        return VIRTUAL_TUNNEL_PREFIXES.any { lower.startsWith(it) }
    }

    fun enumerateLanTargets(): List<LanInterfaceTarget> {
        val targets = ArrayList<LanInterfaceTarget>()
        val nics = NetworkInterface.getNetworkInterfaces() ?: return targets
        while (nics.hasMoreElements()) {
            val ni = nics.nextElement()
            if (!ni.isUp || ni.isLoopback || ni.isPointToPoint || isTunnelOrCellularName(ni.name)) {
                continue
            }
            for (ia in ni.interfaceAddresses) {
                val addr = ia.address as? Inet4Address ?: continue
                val bcast = (ia.broadcast as? Inet4Address) ?: computeSubnetBroadcast(addr, ia.networkPrefixLength)
                targets.add(LanInterfaceTarget(ni.name, addr, bcast))
            }
        }
        return targets
    }
}
