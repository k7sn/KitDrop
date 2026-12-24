package dev.kitdrop.android.io

import android.content.ContentResolver
import android.net.Uri
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import dev.kitdrop.protocol.PathSanitizer
import dev.kitdrop.protocol.PayloadSource
import java.io.File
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
        relativePath = PathSanitizer.validateRelativePath(normalizeSafeFileName(queriedName, fallbackName))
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
                        name = cursor.getString(nameIdx) ?: fallbackName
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
        private val RESERVED_NAMES = setOf(
            "CON", "PRN", "AUX", "NUL",
            "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
            "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        )

        fun sanitizeLeafName(rawName: String?, fallback: String): String =
            normalizeSafeFileName(rawName, fallback)

        fun normalizeSafeFileName(rawName: String?, fallback: String): String {
            val leaf = rawName?.trim()?.replace('\\', '/')?.substringAfterLast('/') ?: ""
            val stripped = buildString(leaf.length) {
                for (ch in leaf) {
                    if (ch.code >= 0x20 && ch.code != 0x7F && ch !in "<>:\"/\\|?*") {
                        append(ch)
                    } else {
                        append('_')
                    }
                }
            }.trimEnd('.', ' ')
            if (stripped.isEmpty()) return fallback
            val stem = stripped.substringBefore('.').uppercase()
            val safe = if (stem in RESERVED_NAMES) "_$stripped" else stripped
            val lower = safe.lowercase()
            return if (lower.endsWith(".part") || lower.endsWith(".kdmeta")) "${safe}_file" else safe
        }
    }
}

class SafDestinationManager(private val contentResolver: ContentResolver) {
    fun exportVerifiedFileToTree(
        verifiedSourceFile: File,
        treeUri: Uri,
        relativeName: String,
        mimeType: String = "application/octet-stream",
    ): Uri {
        val safeName = PathSanitizer.validateRelativePath(
            ContentResolverPayloadSource.normalizeSafeFileName(relativeName, "received.bin"),
        )
        val treeDocId = DocumentsContract.getTreeDocumentId(treeUri)
        val parentDocUri = DocumentsContract.buildDocumentUriUsingTree(treeUri, treeDocId)
        val tempDocUri = DocumentsContract.createDocument(contentResolver, parentDocUri, mimeType, "$safeName.part")
            ?: error("Unable to create SAF staging document for $safeName")

        try {
            contentResolver.openOutputStream(tempDocUri, "w")?.use { out ->
                verifiedSourceFile.inputStream().use { inp ->
                    inp.copyTo(out, 64 * 1024)
                }
                out.flush()
            } ?: error("Unable to open SAF output stream.")

            return DocumentsContract.renameDocument(contentResolver, tempDocUri, safeName) ?: tempDocUri
        } catch (t: Throwable) {
            runCatching { DocumentsContract.deleteDocument(contentResolver, tempDocUri) }
            throw t
        }
    }
}
