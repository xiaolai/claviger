package dev.claviger.android

import java.io.File
import java.io.FileOutputStream
import java.util.zip.Deflater
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class AppUpdateVerifierTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private fun appDir(): File {
        val cwd = File(System.getProperty("user.dir") ?: ".")
        return if (File(cwd, "build.gradle.kts").exists() && cwd.name == "app") {
            cwd
        } else {
            File(cwd, "app")
        }
    }

    private fun createZip(
        file: File,
        entries: List<Pair<String, ByteArray>>,
        compressionLevel: Int = Deflater.DEFAULT_COMPRESSION,
    ) {
        ZipOutputStream(FileOutputStream(file)).use { zos ->
            zos.setLevel(compressionLevel)
            for ((name, data) in entries) {
                zos.putNextEntry(ZipEntry(name))
                zos.write(data)
                zos.closeEntry()
            }
        }
    }

    @Test
    fun semVerStrictCompareAndPrereleaseRejection() {
        assertEquals(AppUpdateVerifier.SemVer(1, 0, 7), AppUpdateVerifier.parseStableSemVer("1.0.7"))
        assertEquals(AppUpdateVerifier.SemVer(1, 0, 7), AppUpdateVerifier.parseStableSemVer("v1.0.7"))
        assertEquals(AppUpdateVerifier.SemVer(1, 0, 7), AppUpdateVerifier.parseStableSemVer(" V1.0.7 "))

        assertTrue(AppUpdateVerifier.isNewerVersion("1.0.7", "1.0.6"))
        assertTrue(AppUpdateVerifier.isNewerVersion("v1.0.7", "1.0.6"))
        assertTrue(AppUpdateVerifier.isNewerVersion("1.10.0", "1.9.9"))
        assertTrue(AppUpdateVerifier.isNewerVersion("2.0.0", "1.99.99"))

        assertFalse(AppUpdateVerifier.isNewerVersion("1.0.6", "1.0.6"))
        assertFalse(AppUpdateVerifier.isNewerVersion("1.0.5", "1.0.6"))
        assertFalse(AppUpdateVerifier.isNewerVersion("1.0.7-rc1", "1.0.6"))
        assertFalse(AppUpdateVerifier.isNewerVersion("v1.0.7-beta.1", "1.0.6"))
        assertFalse(AppUpdateVerifier.isNewerVersion("1.0.7+build.1", "1.0.6"))
        assertFalse(AppUpdateVerifier.isNewerVersion("1.0", "1.0.6"))
        assertFalse(AppUpdateVerifier.isNewerVersion("01.0.7", "1.0.6"))
        assertFalse(AppUpdateVerifier.isNewerVersion("not-a-version", "1.0.6"))
        assertNull(AppUpdateVerifier.parseStableSemVer("1.0.7-alpha"))
    }

    @Test
    fun urlAllowlistEnforcesHttpsAndGitHubReleaseHosts() {
        assertTrue(
            AppUpdateVerifier.isAllowedReleaseAssetUrl(
                "https://github.com/xiaolai/claviger/releases/download/v1.0.7/Claviger-1.0.7-android.apk.zip"
            )
        )
        assertTrue(
            AppUpdateVerifier.isAllowedDownloadUrl(
                "https://objects.githubusercontent.com/github-production-release-asset-2e65be/12345"
            )
        )
        assertTrue(
            AppUpdateVerifier.isAllowedDownloadUrl(
                "https://release-assets.githubusercontent.com/github-production-release-asset-2e65be/12345"
            )
        )

        // Reject HTTP
        assertFalse(
            AppUpdateVerifier.isAllowedReleaseAssetUrl(
                "http://github.com/xiaolai/claviger/releases/download/v1.0.7/Claviger-1.0.7-android.apk.zip"
            )
        )
        assertFalse(
            AppUpdateVerifier.isAllowedDownloadUrl(
                "http://objects.githubusercontent.com/asset/123"
            )
        )
        // Reject wrong repo or untrusted host
        assertFalse(
            AppUpdateVerifier.isAllowedReleaseAssetUrl(
                "https://github.com/attacker/claviger/releases/download/v1.0.7/Claviger-1.0.7-android.apk.zip"
            )
        )
        assertFalse(
            AppUpdateVerifier.isAllowedDownloadUrl("https://evil.example.com/Claviger-1.0.7-android.apk.zip")
        )
        // Reject userinfo, non-443 port, path traversal
        assertFalse(
            AppUpdateVerifier.isAllowedReleaseAssetUrl(
                "https://user:pass@github.com/xiaolai/claviger/releases/download/v1.0.7/a.apk"
            )
        )
        assertFalse(
            AppUpdateVerifier.isAllowedReleaseAssetUrl(
                "https://github.com:8443/xiaolai/claviger/releases/download/v1.0.7/a.apk"
            )
        )
        assertFalse(
            AppUpdateVerifier.isAllowedReleaseAssetUrl(
                "https://github.com/xiaolai/claviger/releases/download/../../other/repo/a.apk"
            )
        )
    }

    @Test
    fun parseSha256SumsParsesValidEntriesAndRejectsTraversalOrConflicts() {
        val digestA = "a".repeat(64)
        val digestB = "b".repeat(64)
        val text = """
            # Release checksums
            $digestA  Claviger-1.0.7-android.apk.zip
            ${digestB.uppercase()} *./Claviger-1.0.7-android.apk
            $digestA  ../evil.apk
            $digestA  subdir/evil.apk
        """.trimIndent()

        val parsed = AppUpdateVerifier.parseSha256Sums(text)
        assertEquals(2, parsed.size)
        assertEquals(digestA, parsed["Claviger-1.0.7-android.apk.zip"])
        assertEquals(digestB, parsed["Claviger-1.0.7-android.apk"])
        assertNull(parsed["../evil.apk"])
        assertNull(parsed["subdir/evil.apk"])

        val conflicting = """
            $digestA  Claviger-1.0.7-android.apk
            $digestB  Claviger-1.0.7-android.apk
        """.trimIndent()
        try {
            AppUpdateVerifier.parseSha256Sums(conflicting)
            fail("Expected IllegalArgumentException on conflicting SHA-256 entries")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }

    @Test
    fun happyPathApkZipExtractsAndVerifiesBothDigests() {
        val apkBytes = "PK\u0003\u0004fake-claviger-apk-payload-1.0.7".toByteArray(Charsets.UTF_8)
        val expectedApkSha = AppUpdateVerifier.sha256Hex(apkBytes)
        val zipFile = tempFolder.newFile("Claviger-1.0.7-android.apk.zip")
        createZip(zipFile, listOf("Claviger-1.0.7-android.apk" to apkBytes))
        val expectedZipSha = AppUpdateVerifier.sha256Hex(zipFile)
        val destDir = tempFolder.newFolder("out-happy")

        val extracted = AppUpdateVerifier.extractAndVerifyApkZip(
            zipFile = zipFile,
            expectedZipSha256 = expectedZipSha,
            expectedApkSha256 = expectedApkSha,
            destDir = destDir,
            expectedApkFileName = "Claviger-1.0.7-android.apk",
        )

        assertTrue(extracted.isFile)
        assertEquals("Claviger-1.0.7-android.apk", extracted.name)
        assertArrayEquals(apkBytes, extracted.readBytes())
    }

    @Test
    fun rejectsZipSlipPathTraversal() {
        val apkBytes = "evil-apk".toByteArray()
        val apkSha = AppUpdateVerifier.sha256Hex(apkBytes)
        val destDir = tempFolder.newFolder("out-slip")

        for (badEntry in listOf("../evil.apk", "/tmp/evil.apk", "nested/evil.apk", "sub\\evil.apk")) {
            val zipFile = File(tempFolder.root, "slip-${badEntry.hashCode()}.zip")
            createZip(zipFile, listOf(badEntry to apkBytes))
            val zipSha = AppUpdateVerifier.sha256Hex(zipFile)

            try {
                AppUpdateVerifier.extractAndVerifyApkZip(
                    zipFile = zipFile,
                    expectedZipSha256 = zipSha,
                    expectedApkSha256 = apkSha,
                    destDir = destDir,
                )
                fail("Expected SecurityException for ZIP-slip entry: $badEntry")
            } catch (_: SecurityException) {
                // expected
            }
        }
        assertEquals(0, destDir.listFiles()?.size ?: 0)
    }

    @Test
    fun rejectsZipBombExceeding200MiB() {
        // Compress 201 MiB of zeros into a small ~200 KiB zip to exercise the real 200 MiB cap.
        val zipFile = tempFolder.newFile("bomb.apk.zip")
        val chunk = ByteArray(1024 * 1024) // 1 MiB of zeros
        val totalMiB = 201
        ZipOutputStream(FileOutputStream(zipFile)).use { zos ->
            zos.setLevel(Deflater.BEST_COMPRESSION)
            zos.putNextEntry(ZipEntry("Claviger-1.0.7-android.apk"))
            repeat(totalMiB) { zos.write(chunk) }
            zos.closeEntry()
        }
        val zipSha = AppUpdateVerifier.sha256Hex(zipFile)
        val destDir = tempFolder.newFolder("out-bomb")

        try {
            AppUpdateVerifier.extractAndVerifyApkZip(
                zipFile = zipFile,
                expectedZipSha256 = zipSha,
                expectedApkSha256 = "0".repeat(64),
                destDir = destDir,
            )
            fail("Expected SecurityException for >200 MiB ZIP bomb")
        } catch (e: SecurityException) {
            assertTrue(e.message.orEmpty().contains("maximum allowed size"))
        }
        assertEquals("Partial bomb output must be deleted", 0, destDir.listFiles()?.size ?: 0)
    }

    @Test
    fun rejectsMultiEntryAndEmptyZip() {
        val apkBytes = "apk-content".toByteArray()
        val apkSha = AppUpdateVerifier.sha256Hex(apkBytes)
        val destDir = tempFolder.newFolder("out-multi")

        // 2 entries
        val multiZip = tempFolder.newFile("multi.apk.zip")
        createZip(
            multiZip,
            listOf(
                "Claviger-1.0.7-android.apk" to apkBytes,
                "extra.txt" to "sneaky".toByteArray(),
            ),
        )
        try {
            AppUpdateVerifier.extractAndVerifyApkZip(
                zipFile = multiZip,
                expectedZipSha256 = AppUpdateVerifier.sha256Hex(multiZip),
                expectedApkSha256 = apkSha,
                destDir = destDir,
            )
            fail("Expected SecurityException for multi-entry ZIP")
        } catch (_: SecurityException) {
            // expected
        }
        assertEquals(0, destDir.listFiles()?.size ?: 0)

        // 0 entries
        val emptyZip = tempFolder.newFile("empty.apk.zip")
        createZip(emptyZip, emptyList())
        try {
            AppUpdateVerifier.extractAndVerifyApkZip(
                zipFile = emptyZip,
                expectedZipSha256 = AppUpdateVerifier.sha256Hex(emptyZip),
                expectedApkSha256 = apkSha,
                destDir = destDir,
            )
            fail("Expected SecurityException for empty ZIP")
        } catch (_: SecurityException) {
            // expected
        }
    }

    @Test
    fun rejectsZipAndExtractedApkSha256Mismatch() {
        val apkBytes = "real-apk-bytes".toByteArray()
        val apkSha = AppUpdateVerifier.sha256Hex(apkBytes)
        val zipFile = tempFolder.newFile("mismatch.apk.zip")
        createZip(zipFile, listOf("Claviger-1.0.7-android.apk" to apkBytes))
        val zipSha = AppUpdateVerifier.sha256Hex(zipFile)
        val destDir = tempFolder.newFolder("out-mismatch")

        // Wrong ZIP SHA-256
        try {
            AppUpdateVerifier.extractAndVerifyApkZip(
                zipFile = zipFile,
                expectedZipSha256 = "f".repeat(64),
                expectedApkSha256 = apkSha,
                destDir = destDir,
            )
            fail("Expected SecurityException for ZIP SHA-256 mismatch")
        } catch (_: SecurityException) {
            // expected
        }

        // Right ZIP SHA-256, wrong extracted APK SHA-256
        try {
            AppUpdateVerifier.extractAndVerifyApkZip(
                zipFile = zipFile,
                expectedZipSha256 = zipSha,
                expectedApkSha256 = "e".repeat(64),
                destDir = destDir,
            )
            fail("Expected SecurityException for extracted APK SHA-256 mismatch")
        } catch (_: SecurityException) {
            // expected
        }
        assertEquals("Extracted file with bad SHA-256 must be deleted", 0, destDir.listFiles()?.size ?: 0)
    }

    @Test
    fun verifiesApkIdentityAndBlocksCertPackageOrVersionDowngrade() {
        val certA = "1".repeat(64)
        val certB = "2".repeat(64)
        val installed = AppUpdateVerifier.ApkIdentity(
            packageName = "pro.claviger.android",
            longVersionCode = 10L,
            signingCertSha256Digests = setOf(certA),
        )

        // Valid upgrade
        assertTrue(
            AppUpdateVerifier.verifyApkUpgradeIdentity(
                candidate = installed.copy(longVersionCode = 11L, signingCertSha256Digests = setOf(certA.uppercase())),
                installed = installed,
            ).isSuccess
        )

        // Signing cert mismatch
        assertTrue(
            AppUpdateVerifier.verifyApkUpgradeIdentity(
                candidate = installed.copy(longVersionCode = 11L, signingCertSha256Digests = setOf(certB)),
                installed = installed,
            ).isFailure
        )

        // Package name mismatch
        assertTrue(
            AppUpdateVerifier.verifyApkUpgradeIdentity(
                candidate = installed.copy(packageName = "com.evil.claviger", longVersionCode = 11L),
                installed = installed,
            ).isFailure
        )

        // Version code downgrade & replay
        assertTrue(
            AppUpdateVerifier.verifyApkUpgradeIdentity(
                candidate = installed.copy(longVersionCode = 10L),
                installed = installed,
            ).isFailure
        )
        assertTrue(
            AppUpdateVerifier.verifyApkUpgradeIdentity(
                candidate = installed.copy(longVersionCode = 9L),
                installed = installed,
            ).isFailure
        )
    }

    @Test
    fun parseLatestReleasePrefersCompressedApkZipAndRequiresSha256Sums() {
        val json = """
            {
              "tag_name": "v1.0.7",
              "draft": false,
              "prerelease": false,
              "body": "Security fixes and smaller APK.",
              "assets": [
                {
                  "name": "Claviger-1.0.7-android.apk",
                  "size": 18000000,
                  "browser_download_url": "https://github.com/xiaolai/claviger/releases/download/v1.0.7/Claviger-1.0.7-android.apk"
                },
                {
                  "name": "Claviger-1.0.7-android.apk.zip",
                  "size": 12000000,
                  "browser_download_url": "https://github.com/xiaolai/claviger/releases/download/v1.0.7/Claviger-1.0.7-android.apk.zip"
                },
                {
                  "name": "SHA256SUMS.txt",
                  "size": 1024,
                  "browser_download_url": "https://github.com/xiaolai/claviger/releases/download/v1.0.7/SHA256SUMS.txt"
                }
              ]
            }
        """.trimIndent()

        val result = AppUpdateManager.parseLatestReleaseResponse(json, "1.0.6")
        assertTrue(result is AppUpdateManager.UpdateCheckResult.UpdateAvailable)
        val release = (result as AppUpdateManager.UpdateCheckResult.UpdateAvailable).release
        assertEquals("1.0.7", release.version)
        assertTrue(release.isZipArchive)
        assertEquals("Claviger-1.0.7-android.apk.zip", release.assetName)
        assertEquals("Claviger-1.0.7-android.apk", release.apkFileName)
        assertEquals(12000000L, release.downloadSizeBytes)
        assertNotNull(release.sha256SumsUrl)

        // Missing SHA256SUMS.txt must fail closed
        val missingSumsJson = """
            {
              "tag_name": "v1.0.7",
              "draft": false,
              "prerelease": false,
              "assets": [
                {
                  "name": "Claviger-1.0.7-android.apk.zip",
                  "size": 12000000,
                  "browser_download_url": "https://github.com/xiaolai/claviger/releases/download/v1.0.7/Claviger-1.0.7-android.apk.zip"
                }
              ]
            }
        """.trimIndent()
        try {
            AppUpdateManager.parseLatestReleaseResponse(missingSumsJson, "1.0.6")
            fail("Expected SecurityException when SHA256SUMS.txt is missing")
        } catch (_: SecurityException) {
            // expected
        }
    }

    @Test
    fun manifestFlavorIsolationKeepsRequestInstallPackagesOutOfBaseAndPlay() {
        val androidDir = appDir().parentFile
        val baseManifest = File(androidDir, "AndroidManifest.xml").readText()
        assertFalse(
            "Base AndroidManifest.xml must NEVER declare REQUEST_INSTALL_PACKAGES",
            baseManifest.contains("REQUEST_INSTALL_PACKAGES"),
        )
        assertTrue(
            "Base AndroidManifest.xml must declare FileProvider with updateprovider authority",
            baseManifest.contains("\${applicationId}.updateprovider"),
        )

        val githubManifest = File(appDir(), "src/github/AndroidManifest.xml")
        assertTrue("Expected github flavor manifest to exist", githubManifest.isFile)
        assertTrue(
            "github flavor manifest must declare REQUEST_INSTALL_PACKAGES",
            githubManifest.readText().contains("android.permission.REQUEST_INSTALL_PACKAGES"),
        )

        val playManifest = File(appDir(), "src/play/AndroidManifest.xml")
        if (playManifest.isFile) {
            assertFalse(
                "play flavor manifest must NEVER declare REQUEST_INSTALL_PACKAGES",
                playManifest.readText().contains("REQUEST_INSTALL_PACKAGES"),
            )
        }

        val pathsXml = File(androidDir, "res/xml/update_file_paths.xml")
        assertTrue("Expected res/xml/update_file_paths.xml to exist", pathsXml.isFile)
        assertTrue(
            "update_file_paths.xml must scope FileProvider to cache updates/ dir",
            pathsXml.readText().contains("path=\"updates/\""),
        )

        // Verify current flavor's BuildConfig matches FLAVOR
        when (BuildConfig.FLAVOR) {
            "github" -> assertTrue("github flavor must enable self-update", BuildConfig.ENABLE_SELF_UPDATE)
            "play" -> assertFalse("play flavor must disable self-update", BuildConfig.ENABLE_SELF_UPDATE)
            else -> fail("Unexpected flavor: ${BuildConfig.FLAVOR}")
        }
    }
}
