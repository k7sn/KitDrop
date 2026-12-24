package dev.kitdrop.android

import dev.kitdrop.android.io.ContentResolverPayloadSource
import dev.kitdrop.android.service.BatteryOptimizationHelper
import dev.kitdrop.protocol.PathSanitizer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidHardeningTest {
    @Test
    fun safFilenameNormalizationSanitizesReservedAndStagingNames() {
        assertEquals(
            "report.pdf",
            PathSanitizer.validateRelativePath(ContentResolverPayloadSource.normalizeSafeFileName("C:\\tmp\\report.pdf", "fallback.bin")),
        )
        assertEquals(
            "_CON.txt",
            PathSanitizer.validateRelativePath(ContentResolverPayloadSource.normalizeSafeFileName("CON.txt", "fallback.bin")),
        )
        assertEquals(
            "archive.part_file",
            PathSanitizer.validateRelativePath(ContentResolverPayloadSource.normalizeSafeFileName("archive.part", "fallback.bin")),
        )
        assertEquals(
            "fallback.bin",
            PathSanitizer.validateRelativePath(ContentResolverPayloadSource.normalizeSafeFileName("   ", "fallback.bin")),
        )
    }

    @Test
    fun oemBatteryGuidanceContainsNoEmojisAndCoversMajorVendors() {
        val xiaomi = BatteryOptimizationHelper.getOemGuidance("Xiaomi")
        val samsung = BatteryOptimizationHelper.getOemGuidance("Samsung")
        val generic = BatteryOptimizationHelper.getOemGuidance("Google")
        assertTrue(xiaomi.contains("Autostart"))
        assertTrue(samsung.contains("Sleeping Apps"))
        assertTrue(generic.contains("Doze"))
        assertFalse((xiaomi + samsung + generic).any { it.code > 127 })
    }
}
