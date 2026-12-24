package dev.kitdrop.android.io

import android.content.ContentResolver
import android.net.Uri
import android.provider.OpenableColumns
import dev.kitdrop.protocol.PathSanitizer
import dev.kitdrop.protocol.PayloadSource
import java.io.InputStream
import java.security.MessageDigest

class ContentResolverPayloadSource(
    private val contentResolver: ContentResolver,
    private val uri: Uri,
    fallbackName: String = "shared_file.bin",
) : PayloadSource {
    override val relativePath: String
    override val sizeBytes: Long
    override val mtimeUnixMs: Long = System.currentTimeMillis()

    init {
        val (queriedName, queriedSize) = queryMetadata(fallbackName)
        relativePath = PathSanitizer.validateRelativePath(queriedName)
        sizeBytes = if (queriedSize >= 0L) queriedSize else measureStreamLength()
    }

    override fun openStream(): InputStream =
        contentResolver.openInputStream(uri) ?: error("Unable to open input stream for $uri")

    override fun computeSha256(maxBytes: Long): ByteArray {
        val md = MessageDigest.getInstance("SHA-256")
        val buf = ByteArray(64 * 1024)
        var rem = maxBytes
        openStream().use { input ->
            while (rem > 0L) {
                val r = input.read(buf, 0, minOf(buf.size.toLong(), rem).toInt())
                if (r <= 0) error("Unexpected EOF hashing $uri")
                md.update(buf, 0, r)
                rem -= r
            }
        }
        return md.digest()
    }

    private fun queryMetadata(fallbackName: String): Pair<String, Long> {
        var name = fallbackName
        var size = -1L
        contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)
            ?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                    if (nameIdx >= 0 && !cursor.isNull(nameIdx)) {
                        name = sanitizeLeafName(cursor.getString(nameIdx), fallbackName)
                    }
                    if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) {
                        size = cursor.getLong(sizeIdx)
                    }
                }
            }
        return name to size
    }

    private fun measureStreamLength(): Long {
        val buf = ByteArray(32 * 1024)
        var total = 0L
        openStream().use { input ->
            while (true) {
                val r = input.read(buf)
                if (r <= 0) break
                total += r
            }
        }
        return total
    }

    companion object {
        fun sanitizeLeafName(rawName: String?, fallback: String): String {
            val trimmed = rawName?.trim()?.replace('\\', '/')?.substringAfterLast('/') ?: ""
            return if (trimmed.isEmpty()) fallback else trimmed
        }
    }
}
