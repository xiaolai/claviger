package dev.claviger.android

/**
 * Formats Claviger Android app version, build number, and optional git SHA for Settings & diagnostics.
 */
object AppVersionInfo {
    const val FALLBACK_VERSION_NAME = "1.0.10"
    const val AUTHOR_HANDLE = "@xiaolai"
    const val AUTHOR_URL = "https://lixiaolai.com"
    const val AUTHOR_DISPLAY = "@xiaolai (https://lixiaolai.com)"
    const val REPOSITORY_URL = "https://github.com/xiaolai/claviger"
    const val REPOSITORY_DISPLAY = "github.com/xiaolai/claviger"

    fun formatDisplay(versionName: String, versionCode: Int, gitSha: String = ""): String {
        val cleanName = versionName.trim().ifEmpty { FALLBACK_VERSION_NAME }
        val cleanCode = versionCode.coerceAtLeast(1)
        val cleanSha = gitSha.trim()
        return if (cleanSha.isEmpty()) {
            "Version $cleanName ($cleanCode)"
        } else {
            "Version $cleanName ($cleanCode · $cleanSha)"
        }
    }

    fun formatCopyable(versionName: String, versionCode: Int, gitSha: String = ""): String =
        "Claviger ${formatDisplay(versionName, versionCode, gitSha)}"

    val currentDisplay: String
        get() = formatDisplay(BuildConfig.VERSION_NAME, BuildConfig.VERSION_CODE, BuildConfig.GIT_SHA)

    val currentCopyable: String
        get() = formatCopyable(BuildConfig.VERSION_NAME, BuildConfig.VERSION_CODE, BuildConfig.GIT_SHA)
}
