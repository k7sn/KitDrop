package dev.kitdrop.protocol

object ProtocolConstants {
    const val PROTOCOL_VERSION: Byte = 0x01
    const val DISCOVERY_UDP_PORT: Int = 53318
    const val TRANSFER_TCP_PORT: Int = 53319
    const val DISCOVERY_IPV4_MULTICAST: String = "239.255.77.77"
    const val DISCOVERY_IPV6_MULTICAST: String = "ff02::4b44"
    const val MDNS_SERVICE_TYPE: String = "_kitdrop._tcp.local."
    const val TLS_ALPN: String = "kitdrop/1"

    const val MAX_CHUNK_SIZE: Int = 2 * 1024 * 1024
    const val MAX_FRAME_PAYLOAD: Int = MAX_CHUNK_SIZE + 64 * 1024
    const val IN_FLIGHT_CHUNK_WINDOW: Int = 4
    const val FRAME_HEADER_SIZE: Int = 12
    const val MAX_DISPLAY_NAME_BYTES: Int = 64

    val DISCOVERY_MAGIC: ByteArray = byteArrayOf(0x4B, 0x44, 0x44, 0x31)
    val FRAME_MAGIC: ByteArray = byteArrayOf(0x4B, 0x44)

    const val PART_SUFFIX: String = ".part"
    const val META_SUFFIX: String = ".part.kdmeta"
    const val EMPTY_SHA256_HEX: String =
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
}
