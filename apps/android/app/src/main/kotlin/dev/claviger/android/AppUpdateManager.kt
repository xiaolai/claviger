package dev.claviger.android

import android.content.Context
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.core.content.FileProvider
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.net.HttpURLConnection
import java.net.URL
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * Manual-only self-updater for the GitHub distribution flavor of Claviger Android.
 *
 * Play Store builds compile with `BuildConfig.ENABLE_SELF_UPDATE = false` and omit
 * `REQUEST_INSTALL_PACKAGES`. As defense-in-depth, [isSelfUpdateEnabled] also checks the
 * runtime installing package name and disables self-update if installed via Google Play.
 */
object AppUpdateManager {

    private const val PLAY_STORE_PACKAGE = "com.android.vending"
    private const val CONNECT_TIMEOUT_MS = 15_000
    private const val READ_TIMEOUT_MS = 15_000
    private const val DOWNLOAD_READ_TIMEOUT_MS = 30_000
    private const val MAX_REDIRECTS = 5
    private const val UPDATES_SUBDIR = "updates"

    data class UpdateReleaseInfo(
        val version: String,
        val tagName: String,
        val releaseNotes: String,
        val downloadUrl: String,
        val assetName: String,
        val isZipArchive: Boolean,
        val apkFileName: String,
        val downloadSizeBytes: Long,
        val sha256SumsUrl: String,
    )

    sealed interface UpdateCheckResult {
        data class UpToDate(val currentVersion: String) : UpdateCheckResult
        data class UpdateAvailable(val release: UpdateReleaseInfo) : UpdateCheckResult
    }

    sealed interface AppUpdateUiState {
        data object Idle : AppUpdateUiState
        data object Checking : AppUpdateUiState
        data class UpToDate(val currentVersion: String) : AppUpdateUiState
        data class UpdateAvailable(val release: UpdateReleaseInfo) : AppUpdateUiState
        data class Downloading(
            val release: UpdateReleaseInfo,
            val downloadedBytes: Long,
            val totalBytes: Long,
        ) : AppUpdateUiState
        data class Verifying(val release: UpdateReleaseInfo) : AppUpdateUiState
        data class NeedsInstallPermission(
            val release: UpdateReleaseInfo,
            val verifiedApkPath: String,
        ) : AppUpdateUiState
        data class Error(
            val message: String,
            val release: UpdateReleaseInfo? = null,
        ) : AppUpdateUiState
    }

    fun isSelfUpdateEnabled(context: Context): Boolean {
        if (!BuildConfig.ENABLE_SELF_UPDATE) return false
        val installer = getInstallingPackageName(context)
        return installer != PLAY_STORE_PACKAGE
    }

    fun canRequestPackageInstalls(context: Context): Boolean =
        runCatching { context.packageManager.canRequestPackageInstalls() }.getOrDefault(false)

    fun buildUnknownSourcesSettingsIntent(context: Context): Intent =
        Intent(
            Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES,
            Uri.parse("package:${context.packageName}"),
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

    fun cleanupUpdatesDir(context: Context) {
        val dir = File(context.cacheDir, UPDATES_SUBDIR)
        if (dir.exists()) {
            dir.listFiles()?.forEach { child -> runCatching { child.deleteRecursively() } }
        }
    }

    suspend fun checkForUpdate(
        context: Context,
        currentVersion: String = BuildConfig.VERSION_NAME,
    ): Result<UpdateCheckResult> = withContext(Dispatchers.IO) {
        runCatching {
            if (!isSelfUpdateEnabled(context)) {
                throw SecurityException("Self-update is disabled for this distribution")
            }
            val body = fetchText(
                url = AppUpdateVerifier.LATEST_RELEASE_API_URL,
                accept = "application/vnd.github+json",
                maxBytes = AppUpdateVerifier.MAX_CHECKSUMS_BYTES,
                validateUrl = { it == AppUpdateVerifier.LATEST_RELEASE_API_URL },
            )
            parseLatestReleaseResponse(body, currentVersion)
        }
    }

    internal fun parseLatestReleaseResponse(
        jsonBody: String,
        currentVersion: String,
    ): UpdateCheckResult {
        val root = JSONObject(jsonBody)
        if (root.optBoolean("draft", false) || root.optBoolean("prerelease", false)) {
            return UpdateCheckResult.UpToDate(currentVersion)
        }
        val tagName = root.optString("tag_name", "").trim()
        val candidateSemVer = AppUpdateVerifier.parseStableSemVer(tagName)
            ?: return UpdateCheckResult.UpToDate(currentVersion)
        if (!AppUpdateVerifier.isNewerVersion(tagName, currentVersion)) {
            return UpdateCheckResult.UpToDate(currentVersion)
        }

        val version = candidateSemVer.toString()
        val expectedZipName = "Claviger-$version-android.apk.zip"
        val expectedApkName = "Claviger-$version-android.apk"
        val assets = root.optJSONArray("assets")
            ?: throw IOException("Release $tagName has no downloadable assets")

        var zipAssetUrl: String? = null
        var zipAssetSize = 0L
        var apkAssetUrl: String? = null
        var apkAssetSize = 0L
        var shaSumsUrl: String? = null

        for (i in 0 until assets.length()) {
            val asset = assets.optJSONObject(i) ?: continue
            val name = asset.optString("name", "")
            val url = asset.optString("browser_download_url", "")
            val size = asset.optLong("size", 0L)
            when (name) {
                expectedZipName -> if (AppUpdateVerifier.isAllowedReleaseAssetUrl(url)) {
                    zipAssetUrl = url
                    zipAssetSize = size
                }
                expectedApkName -> if (AppUpdateVerifier.isAllowedReleaseAssetUrl(url)) {
                    apkAssetUrl = url
                    apkAssetSize = size
                }
                "SHA256SUMS.txt" -> if (AppUpdateVerifier.isAllowedReleaseAssetUrl(url)) {
                    shaSumsUrl = url
                }
            }
        }

        val verifiedShaSumsUrl = shaSumsUrl
            ?: throw SecurityException("Release $tagName is missing SHA256SUMS.txt")

        val chosenUrl: String
        val chosenAssetName: String
        val chosenIsZip: Boolean
        val chosenSize: Long

        if (zipAssetUrl != null) {
            chosenUrl = zipAssetUrl
            chosenAssetName = expectedZipName
            chosenIsZip = true
            chosenSize = zipAssetSize
        } else if (apkAssetUrl != null) {
            chosenUrl = apkAssetUrl
            chosenAssetName = expectedApkName
            chosenIsZip = false
            chosenSize = apkAssetSize
        } else {
            throw IOException("Release $tagName does not include an Android APK asset")
        }

        val releaseNotes = root.optString("body", "").trim()
        return UpdateCheckResult.UpdateAvailable(
            UpdateReleaseInfo(
                version = version,
                tagName = tagName,
                releaseNotes = releaseNotes,
                downloadUrl = chosenUrl,
                assetName = chosenAssetName,
                isZipArchive = chosenIsZip,
                apkFileName = expectedApkName,
                downloadSizeBytes = chosenSize,
                sha256SumsUrl = verifiedShaSumsUrl,
            )
        )
    }

    suspend fun downloadAndVerifyUpdate(
        context: Context,
        release: UpdateReleaseInfo,
        onProgress: (downloadedBytes: Long, totalBytes: Long) -> Unit,
        onVerifying: () -> Unit,
    ): Result<File> = withContext(Dispatchers.IO) {
        if (!isSelfUpdateEnabled(context)) {
            return@withContext Result.failure(SecurityException("Self-update is disabled for this distribution"))
        }

        cleanupUpdatesDir(context)
        val updatesDir = File(context.cacheDir, UPDATES_SUBDIR)
        if (!updatesDir.exists() && !updatesDir.mkdirs()) {
            return@withContext Result.failure(IOException("Unable to create update cache directory"))
        }

        try {
            val sumsText = fetchText(
                url = release.sha256SumsUrl,
                accept = "text/plain",
                maxBytes = AppUpdateVerifier.MAX_CHECKSUMS_BYTES,
                validateUrl = AppUpdateVerifier::isAllowedDownloadUrl,
            )
            val checksums = AppUpdateVerifier.parseSha256Sums(sumsText)
            val expectedAssetSha = checksums[release.assetName]
                ?: throw SecurityException("SHA256SUMS.txt does not list ${release.assetName}")
            val expectedApkSha = checksums[release.apkFileName]
                ?: throw SecurityException("SHA256SUMS.txt does not list ${release.apkFileName}")

            val downloadedFile = File(updatesDir, release.assetName)
            downloadFile(
                url = release.downloadUrl,
                destFile = downloadedFile,
                maxBytes = AppUpdateVerifier.MAX_EXTRACTED_APK_BYTES,
                fallbackTotalBytes = release.downloadSizeBytes,
                onProgress = onProgress,
            )

            onVerifying()

            val verifiedApkFile = if (release.isZipArchive) {
                val extracted = AppUpdateVerifier.extractAndVerifyApkZip(
                    zipFile = downloadedFile,
                    expectedZipSha256 = expectedAssetSha,
                    expectedApkSha256 = expectedApkSha,
                    destDir = updatesDir,
                    expectedApkFileName = release.apkFileName,
                )
                downloadedFile.delete()
                extracted
            } else {
                if (!AppUpdateVerifier.verifySha256(downloadedFile, expectedApkSha)) {
                    throw SecurityException("Downloaded APK SHA-256 mismatch")
                }
                downloadedFile
            }

            verifyApkPackageAndSignature(context, verifiedApkFile).getOrThrow()
            Result.success(verifiedApkFile)
        } catch (t: Throwable) {
            cleanupUpdatesDir(context)
            Result.failure(t)
        }
    }

    fun launchApkInstaller(context: Context, verifiedApkFile: File): Result<Unit> = runCatching {
        if (!isSelfUpdateEnabled(context)) {
            throw SecurityException("Self-update is disabled for this distribution")
        }
        if (!verifiedApkFile.isFile) {
            throw IOException("Verified APK file is no longer available")
        }
        val authority = "${context.packageName}.updateprovider"
        val apkUri = FileProvider.getUriForFile(context, authority, verifiedApkFile)
        val intent = Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(apkUri, "application/vnd.android.package-archive")
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION or Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
    }

    private fun verifyApkPackageAndSignature(context: Context, apkFile: File): Result<Unit> {
        val pm = context.packageManager
        val installedInfo = getInstalledPackageInfo(pm, context.packageName)
            ?: return Result.failure(SecurityException("Unable to inspect installed package signing info"))
        val candidateInfo = getArchivePackageInfo(pm, apkFile.absolutePath)
            ?: return Result.failure(SecurityException("Unable to parse downloaded APK package info"))

        val installedIdentity = AppUpdateVerifier.ApkIdentity(
            packageName = installedInfo.packageName,
            longVersionCode = installedInfo.longVersionCode,
            signingCertSha256Digests = extractSigningCertDigests(installedInfo),
        )
        val candidateIdentity = AppUpdateVerifier.ApkIdentity(
            packageName = candidateInfo.packageName,
            longVersionCode = candidateInfo.longVersionCode,
            signingCertSha256Digests = extractSigningCertDigests(candidateInfo),
        )
        return AppUpdateVerifier.verifyApkUpgradeIdentity(candidateIdentity, installedIdentity)
    }

    private fun getInstalledPackageInfo(pm: PackageManager, packageName: String): PackageInfo? =
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(
                    packageName,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            }
        }.getOrNull()

    private fun getArchivePackageInfo(pm: PackageManager, apkPath: String): PackageInfo? =
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageArchiveInfo(
                    apkPath,
                    PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()),
                )
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageArchiveInfo(apkPath, PackageManager.GET_SIGNING_CERTIFICATES)
            }
        }.getOrNull()

    private fun extractSigningCertDigests(pkgInfo: PackageInfo): Set<String> {
        val signingInfo = pkgInfo.signingInfo ?: return emptySet()
        val signers = signingInfo.apkContentsSigners ?: return emptySet()
        return signers.map { sig -> AppUpdateVerifier.sha256Hex(sig.toByteArray()) }.toSet()
    }

    private fun getInstallingPackageName(context: Context): String? = runCatching {
        val pm = context.packageManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            pm.getInstallSourceInfo(context.packageName).installingPackageName
        } else {
            @Suppress("DEPRECATION")
            pm.getInstallerPackageName(context.packageName)
        }
    }.getOrNull()

    private fun openValidatedConnection(
        initialUrl: String,
        accept: String?,
        readTimeoutMs: Int,
        validateUrl: (String) -> Boolean,
    ): HttpURLConnection {
        var currentUrl = initialUrl
        for (hop in 0..MAX_REDIRECTS) {
            if (!validateUrl(currentUrl)) {
                throw SecurityException("Blocked disallowed update URL: $currentUrl")
            }
            val conn = (URL(currentUrl).openConnection() as HttpURLConnection).apply {
                instanceFollowRedirects = false
                requestMethod = "GET"
                connectTimeout = CONNECT_TIMEOUT_MS
                readTimeout = readTimeoutMs
                setRequestProperty("User-Agent", "Claviger-Android/${BuildConfig.VERSION_NAME}")
                if (accept != null) {
                    setRequestProperty("Accept", accept)
                }
            }
            val code = conn.responseCode
            if (code in 301..308 && code != 304) {
                val location = conn.getHeaderField("Location")
                conn.disconnect()
                if (location.isNullOrBlank()) {
                    throw IOException("Redirect response missing Location header")
                }
                currentUrl = URL(URL(currentUrl), location).toString()
                continue
            }
            if (code !in 200..299) {
                conn.disconnect()
                throw IOException("HTTP $code while fetching update")
            }
            return conn
        }
        throw IOException("Too many redirects while fetching update")
    }

    private fun fetchText(
        url: String,
        accept: String?,
        maxBytes: Long,
        validateUrl: (String) -> Boolean,
    ): String {
        val conn = openValidatedConnection(url, accept, READ_TIMEOUT_MS, validateUrl)
        try {
            val out = ByteArrayOutputStream()
            val buffer = ByteArray(8192)
            var total = 0L
            conn.inputStream.use { input ->
                while (true) {
                    val read = input.read(buffer)
                    if (read <= 0) break
                    total += read
                    if (total > maxBytes) {
                        throw SecurityException("Update metadata response exceeded size limit")
                    }
                    out.write(buffer, 0, read)
                }
            }
            return out.toString(Charsets.UTF_8.name())
        } finally {
            conn.disconnect()
        }
    }

    private fun downloadFile(
        url: String,
        destFile: File,
        maxBytes: Long,
        fallbackTotalBytes: Long,
        onProgress: (downloadedBytes: Long, totalBytes: Long) -> Unit,
    ) {
        val conn = openValidatedConnection(
            initialUrl = url,
            accept = "application/octet-stream",
            readTimeoutMs = DOWNLOAD_READ_TIMEOUT_MS,
            validateUrl = AppUpdateVerifier::isAllowedDownloadUrl,
        )
        try {
            val contentLength = conn.contentLengthLong.takeIf { it > 0L } ?: fallbackTotalBytes
            val buffer = ByteArray(16384)
            var downloaded = 0L
            var lastReported = 0L
            conn.inputStream.use { input ->
                FileOutputStream(destFile).use { fos ->
                    while (true) {
                        val read = input.read(buffer)
                        if (read <= 0) break
                        downloaded += read
                        if (downloaded > maxBytes) {
                            throw SecurityException("Downloaded update exceeded maximum allowed size")
                        }
                        fos.write(buffer, 0, read)
                        if (downloaded - lastReported >= 65_536L || (contentLength > 0L && downloaded >= contentLength)) {
                            lastReported = downloaded
                            onProgress(downloaded, contentLength)
                        }
                    }
                }
            }
            onProgress(downloaded, if (contentLength > 0L) contentLength else downloaded)
        } finally {
            conn.disconnect()
        }
    }
}
