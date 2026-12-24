package dev.kitdrop.protocol

import java.text.Normalizer

object PathSanitizer {
    private val WINDOWS_RESERVED_STEMS = setOf(
        "CON", "PRN", "AUX", "NUL",
        "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
    )
    private val WINDOWS_ILLEGAL_CHARS = setOf('<', '>', ':', '"', '/', '\\', '|', '?', '*')

    fun validateRelativePath(rawPath: String): String {
        require(rawPath.isNotEmpty()) { "Relative path must not be empty." }
        require(rawPath.none { it.code < 0x20 || it.code == 0x7F }) {
            "Relative path contains control characters."
        }

        val normalized = Normalizer.normalize(rawPath, Normalizer.Form.NFC)
        require(normalized.toByteArray(Charsets.UTF_8).size <= 1024) {
            "Relative path exceeds 1024 UTF-8 bytes."
        }
        require(!normalized.contains('\\') && !normalized.contains(':') && !normalized.startsWith("/")) {
            "Relative path contains disallowed separators or drive prefix."
        }

        val segments = normalized.split('/')
        for (segment in segments) {
            require(segment.isNotEmpty() && segment != "." && segment != "..") {
                "Relative path contains invalid segment."
            }
            require(segment.length <= 255) {
                "Path segment exceeds 255 characters."
            }
            require(!segment.endsWith('.') && !segment.endsWith(' ')) {
                "Path segment must not end with dot or space."
            }
            require(segment.none { it in WINDOWS_ILLEGAL_CHARS }) {
                "Path segment contains illegal characters."
            }
            val stem = segment.substringBefore('.').uppercase()
            require(stem !in WINDOWS_RESERVED_STEMS) {
                "Path segment uses reserved Windows device name."
            }
        }

        val lower = normalized.lowercase()
        require(!lower.endsWith(ProtocolConstants.PART_SUFFIX) && !lower.endsWith(".kdmeta")) {
            "Relative path must not end with staging or metadata suffix."
        }

        return segments.joinToString("/")
    }
}
