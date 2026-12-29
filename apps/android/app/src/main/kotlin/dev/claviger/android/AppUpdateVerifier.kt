package dev.claviger.android

import java.io.BufferedInputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.net.URI
import java.security.MessageDigest
import java.util.Locale
import java.util.zip.ZipInputStream

/**
 * Pure-JVM security verifier for Claviger Android GitHub self-updates.
 *
 * Enforces:
 * - Strict stable SemVer comparison (rejects malformed strings and prereleases)
 * - Strict HTTPS allowlist for GitHub release downloads and CDN redirects
 * - SHA256SUMS.txt parsing and constant-time streaming SHA-256 verification
 * - Safe ZIP extraction (verifies ZIP digest first, requires exactly 1 flat .apk entry,
 *   blocks ZIP-slip path traversal, caps decompressed size at 200 MiB, verifies extracted APK digest)
 * - APK packageName equality, versionCode monotonic upgrade, and signing-certificate SHA-256 match
 */
object AppUpdateVerifier {

    const val REPOSITORY_OWNER = "xiaolai"
    const val REPOSITORY_NAME = "claviger"
    const val LATEST_RELEASE_API_URL =
        "https://api.github.com/repos/$REPOSITORY_OWNER/$REPOSITORY_NAME/releases/latest"
    const val MAX_EXTRACTED_APK_BYTES: Long = 200L * 1024L * 1024L
    const val MAX_CHECKSUMS_BYTES: Long = 1024L * 1024L

    private val STABLE_SEMVER_REGEX = Regex("^(0|[1-9]\\d*)\\.(0|[1-9]\\d*)\\.(0|[1-9]\\d*)$")
    private val SHA256_HEX_REGEX = Regex("^[0-9a-fA-F]{64}$")
    private val CHECKSUM_LINE_REGEX = Regex("^([0-9a-fA-F]{64})\\s+\\*?(.+)$")

    private val ALLOWED_CDN_HOSTS = setOf(
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
        "github-releases.githubusercontent.com",
    )

    data class SemVer(val major: Int, val minor: Int, val patch: Int) : Comparable<SemVer> {
        override fun compareTo(other: SemVer): Int {
            if (major != other.major) return major.compareTo(other.major)
            if (minor != other.minor) return minor.compareTo(other.minor)
            return patch.compareTo(other.patch)
        }

        override fun toString(): String = "$major.$minor.$patch"
    }

    data class ApkIdentity(
        val packageName: String,
        val longVersionCode: Long,
        val signingCertSha256Digests: Set<String>,
    )

    /**
     * Parses a strict stable semantic version (`MAJOR.MINOR.PATCH`), optionally prefixed with `v` or `V`.
     * Rejects prereleases (`1.0.10-rc1`), build metadata (`1.0.10+1`), leading zeros, and malformed strings.
     */
    fun parseStableSemVer(raw: String): SemVer? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        val normalized = if (trimmed.startsWith("v") || trimmed.startsWith("V")) {
            trimmed.substring(1)
        } else {
            trimmed
        }
        val match = STABLE_SEMVER_REGEX.matchEntire(normalized) ?: return null
        val major = match.groupValues[1].toIntOrNull() ?: return null
        val minor = match.groupValues[2].toIntOrNull() ?: return null
        val patch = match.groupValues[3].toIntOrNull() ?: return null
        return SemVer(major, minor, patch)
    }

    /**
     * Returns true iff both [candidate] and [current] are valid stable SemVer strings and [candidate] > [current].
     */
    fun isNewerVersion(candidate: String, current: String): Boolean {
        val candidateVer = parseStableSemVer(candidate) ?: return false
        val currentVer = parseStableSemVer(current) ?: return false
        return candidateVer > currentVer
    }

    /**
     * Validates an initial GitHub Release asset download URL.
     * Must be HTTPS on `github.com` under `/xiaolai/claviger/releases/download/`.
     */
    fun isAllowedReleaseAssetUrl(rawUrl: String): Boolean {
        val uri = parseStrictHttpsUri(rawUrl) ?: return false
        val host = uri.host?.lowercase(Locale.US) ?: return false
        val path = uri.rawPath ?: return false
        if (host != "github.com") return false
        if (!path.startsWith("/$REPOSITORY_OWNER/$REPOSITORY_NAME/releases/download/")) return false
        if (path.contains("..") || path.contains("\\")) return false
        return path.length > "/$REPOSITORY_OWNER/$REPOSITORY_NAME/releases/download/".length
    }

    /**
     * Validates a download or redirect URL.
     * Allows [isAllowedReleaseAssetUrl] and GitHub's official HTTPS release asset CDN hosts.
     */
    fun isAllowedDownloadUrl(rawUrl: String): Boolean {
        if (isAllowedReleaseAssetUrl(rawUrl)) return true
        val uri = parseStrictHttpsUri(rawUrl) ?: return false
        val host = uri.host?.lowercase(Locale.US) ?: return false
        val path = uri.rawPath ?: return false
        if (host !in ALLOWED_CDN_HOSTS) return false
        if (path.isBlank() || path == "/" || path.contains("..") || path.contains("\\")) return false
        return true
    }

    private fun parseStrictHttpsUri(rawUrl: String): URI? {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) return null
        val uri = runCatching { URI(trimmed) }.getOrNull() ?: return null
        if (!uri.scheme.equals("https", ignoreCase = true)) return null
        if (uri.userInfo != null) return null
        if (uri.port != -1 && uri.port != 443) return null
        if (uri.host.isNullOrBlank()) return null
        return uri
    }

    /**
     * Parses a `SHA256SUMS.txt` file into a map of `filename -> lowercase 64-char sha256 hex`.
     * Rejects path-traversal filenames and conflicting duplicate entries.
     */
    fun parseSha256Sums(content: String): Map<String, String> {
        val result = LinkedHashMap<String, String>()
        for (rawLine in content.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val match = CHECKSUM_LINE_REGEX.matchEntire(line) ?: continue
            val digest = match.groupValues[1].lowercase(Locale.US)
            var fileName = match.groupValues[2].trim()
            if (fileName.startsWith("./")) {
                fileName = fileName.substring(2)
            }
            if (!isSafeFlatFileName(fileName)) continue
            val existing = result[fileName]
            if (existing != null && existing != digest) {
                throw IllegalArgumentException("Conflicting SHA-256 entries for $fileName")
            }
            result[fileName] = digest
        }
        return result
    }

    fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return bytesToHex(digest)
    }

    fun sha256Hex(file: File): String =
        BufferedInputStream(FileInputStream(file)).use { sha256Hex(it) }

    fun sha256Hex(input: InputStream): String {
        val md = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(8192)
        while (true) {
            val read = input.read(buffer)
            if (read <= 0) break
            md.update(buffer, 0, read)
        }
        return bytesToHex(md.digest())
    }

    fun verifySha256(file: File, expectedHex: String): Boolean {
        if (!file.isFile) return false
        val normalizedExpected = normalizeSha256Hex(expectedHex) ?: return false
        val actual = sha256Hex(file)
        return MessageDigest.isEqual(
            actual.toByteArray(Charsets.US_ASCII),
            normalizedExpected.toByteArray(Charsets.US_ASCII),
        )
    }

    /**
     * Verifies [zipFile] against [expectedZipSha256], extracts its single flat `.apk` entry
     * safely into [destDir] with a [maxExtractedBytes] cap, and verifies the extracted APK
     * against [expectedApkSha256].
     *
     * Deletes any partial output on failure and throws [SecurityException].
     */
    fun extractAndVerifyApkZip(
        zipFile: File,
        expectedZipSha256: String,
        expectedApkSha256: String,
        destDir: File,
        expectedApkFileName: String? = null,
        maxExtractedBytes: Long = MAX_EXTRACTED_APK_BYTES,
    ): File {
        if (!verifySha256(zipFile, expectedZipSha256)) {
            throw SecurityException("ZIP archive SHA-256 mismatch")
        }
        val normalizedApkSha = normalizeSha256Hex(expectedApkSha256)
            ?: throw SecurityException("Invalid expected APK SHA-256 digest")

        if (!destDir.exists() && !destDir.mkdirs()) {
            throw SecurityException("Unable to create extraction directory")
        }
        val canonicalDest = destDir.canonicalFile

        var extractedFile: File? = null
        var entryCount = 0

        try {
            ZipInputStream(BufferedInputStream(FileInputStream(zipFile))).use { zis ->
                while (true) {
                    val entry = zis.nextEntry ?: break
                    entryCount += 1
                    if (entryCount > 1) {
                        throw SecurityException("ZIP archive must contain exactly 1 APK entry")
                    }
                    if (entry.isDirectory) {
                        throw SecurityException("ZIP archive must not contain directories")
                    }
                    val entryName = entry.name
                    if (!isSafeFlatFileName(entryName)) {
                        throw SecurityException("Unsafe ZIP entry path: $entryName")
                    }
                    if (!entryName.endsWith(".apk", ignoreCase = true)) {
                        throw SecurityException("ZIP entry is not an APK: $entryName")
                    }
                    if (expectedApkFileName != null && entryName != expectedApkFileName) {
                        throw SecurityException("Unexpected APK entry name: $entryName")
                    }

                    val targetFile = File(canonicalDest, entryName).canonicalFile
                    if (targetFile.parentFile != canonicalDest) {
                        throw SecurityException("ZIP entry escapes destination directory: $entryName")
                    }
                    extractedFile = targetFile

                    val md = MessageDigest.getInstance("SHA-256")
                    val buffer = ByteArray(8192)
                    var totalBytes = 0L

                    FileOutputStream(targetFile).use { fos ->
                        while (true) {
                            val read = zis.read(buffer)
                            if (read <= 0) break
                            totalBytes += read
                            if (totalBytes > maxExtractedBytes) {
                                throw SecurityException(
                                    "Extracted APK exceeds maximum allowed size ($maxExtractedBytes bytes)"
                                )
                            }
                            md.update(buffer, 0, read)
                            fos.write(buffer, 0, read)
                        }
                    }
                    zis.closeEntry()

                    if (totalBytes == 0L) {
                        throw SecurityException("Extracted APK is empty")
                    }

                    val actualApkSha = bytesToHex(md.digest())
                    if (!MessageDigest.isEqual(
                            actualApkSha.toByteArray(Charsets.US_ASCII),
                            normalizedApkSha.toByteArray(Charsets.US_ASCII),
                        )
                    ) {
                        throw SecurityException("Extracted APK SHA-256 mismatch")
                    }
                }
            }

            if (entryCount != 1 || extractedFile == null) {
                throw SecurityException("ZIP archive contains no APK entry")
            }
            return extractedFile!!
        } catch (t: Throwable) {
            extractedFile?.delete()
            if (t is SecurityException) throw t
            throw SecurityException("Failed to extract and verify APK ZIP: ${t.message}", t)
        }
    }

    /**
     * Verifies that a downloaded candidate APK matches the installed app's package name and
     * signing certificate fingerprints, and strictly increases `longVersionCode`.
     */
    fun verifyApkUpgradeIdentity(
        candidate: ApkIdentity,
        installed: ApkIdentity,
    ): Result<Unit> {
        if (installed.packageName.isBlank() || candidate.packageName != installed.packageName) {
            return Result.failure(
                SecurityException(
                    "APK packageName mismatch: expected ${installed.packageName}, got ${candidate.packageName}"
                )
            )
        }
        if (candidate.longVersionCode <= installed.longVersionCode) {
            return Result.failure(
                SecurityException(
                    "APK versionCode downgrade or replay blocked: candidate=${candidate.longVersionCode}, installed=${installed.longVersionCode}"
                )
            )
        }
        val installedDigests = normalizeDigestSet(installed.signingCertSha256Digests)
            ?: return Result.failure(SecurityException("Installed app signing certificate digest missing or invalid"))
        val candidateDigests = normalizeDigestSet(candidate.signingCertSha256Digests)
            ?: return Result.failure(SecurityException("Candidate APK signing certificate digest missing or invalid"))

        if (candidateDigests != installedDigests) {
            return Result.failure(SecurityException("Candidate APK signing certificate mismatch"))
        }
        return Result.success(Unit)
    }

    fun formatByteSize(bytes: Long): String {
        if (bytes <= 0L) return "0 B"
        val kb = 1024.0
        val mb = kb * 1024.0
        val gb = mb * 1024.0
        return when {
            bytes >= gb -> String.format(Locale.US, "%.1f GB", bytes / gb)
            bytes >= mb -> String.format(Locale.US, "%.1f MB", bytes / mb)
            bytes >= kb -> String.format(Locale.US, "%.0f KB", bytes / kb)
            else -> "$bytes B"
        }
    }

    private fun isSafeFlatFileName(name: String): Boolean {
        if (name.isBlank()) return false
        if (name.startsWith("/") || name.startsWith("\\")) return false
        if (name.contains("/") || name.contains("\\") || name.contains("..")) return false
        if (name == "." || name == "..") return false
        return true
    }

    private fun normalizeSha256Hex(hex: String): String? {
        val trimmed = hex.trim()
        if (!SHA256_HEX_REGEX.matches(trimmed)) return null
        return trimmed.lowercase(Locale.US)
    }

    private fun normalizeDigestSet(digests: Set<String>): Set<String>? {
        if (digests.isEmpty()) return null
        val out = LinkedHashSet<String>(digests.size)
        for (raw in digests) {
            val normalized = normalizeSha256Hex(raw) ?: return null
            out.add(normalized)
        }
        return out
    }

    private fun bytesToHex(bytes: ByteArray): String {
        val chars = CharArray(bytes.size * 2)
        val hexDigits = "0123456789abcdef"
        for (i in bytes.indices) {
            val v = bytes[i].toInt() and 0xFF
            chars[i * 2] = hexDigits[v ushr 4]
            chars[i * 2 + 1] = hexDigits[v and 0x0F]
        }
        return String(chars)
    }
}
