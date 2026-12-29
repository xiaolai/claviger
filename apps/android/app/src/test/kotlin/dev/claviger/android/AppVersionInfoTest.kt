package dev.claviger.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AppVersionInfoTest {
    @Test
    fun formatDisplayHandlesWithAndWithoutGitSha() {
        assertEquals(
            "Version 0.4.0 (2)",
            AppVersionInfo.formatDisplay("0.4.0", 2),
        )
        assertEquals(
            "Version 0.4.0 (298 · 07e1f94)",
            AppVersionInfo.formatDisplay("0.4.0", 298, "07e1f94"),
        )
    }

    @Test
    fun formatDisplayAppliesFallbacksForBlankOrNonPositiveValues() {
        assertEquals(
            "Version 1.0.10 (1)",
            AppVersionInfo.formatDisplay("   ", 0, "  "),
        )
    }

    @Test
    fun formatCopyablePrefixesClaviger() {
        assertEquals(
            "Claviger Version 0.4.0 (2 · abc1234)",
            AppVersionInfo.formatCopyable("0.4.0", 2, "abc1234"),
        )
    }

    @Test
    fun currentDisplayReflectsBuildConfigVersion() {
        assertTrue(AppVersionInfo.currentDisplay.startsWith("Version ${BuildConfig.VERSION_NAME} (${BuildConfig.VERSION_CODE}"))
    }

    @Test
    fun exposesCanonicalAuthorAndRepositoryMetadata() {
        assertEquals("1.0.10", AppVersionInfo.FALLBACK_VERSION_NAME)
        assertEquals("@xiaolai", AppVersionInfo.AUTHOR_HANDLE)
        assertEquals("https://lixiaolai.com", AppVersionInfo.AUTHOR_URL)
        assertEquals("@xiaolai (https://lixiaolai.com)", AppVersionInfo.AUTHOR_DISPLAY)
        assertEquals("https://github.com/xiaolai/claviger", AppVersionInfo.REPOSITORY_URL)
        assertEquals("github.com/xiaolai/claviger", AppVersionInfo.REPOSITORY_DISPLAY)
    }
}
