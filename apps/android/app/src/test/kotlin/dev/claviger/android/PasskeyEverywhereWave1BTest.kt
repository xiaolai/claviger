package dev.claviger.android

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.net.URI
import java.nio.file.Files
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64
import java.util.UUID

class PasskeyEverywhereWave1BTest {

    private fun testKeyDeriver(password: String, effectiveSaltB64: String, kdf: LocalVaultKdf): DerivedLocalKeys {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("$password|$effectiveSaltB64|${kdf.type}|${kdf.iterations}".toByteArray(Charsets.UTF_8))
        return DerivedLocalKeys(
            envelopeKeyBytes = digest.copyOf(),
            masterKeyB64 = Base64.getEncoder().encodeToString(digest),
        )
    }

    @Test
    fun privilegedBrowserAllowlistCoversAllMajorBrowsersWithValidFingerprints() {
        val root = JSONObject(PrivilegedBrowsers.PRIVILEGED_BROWSERS_JSON)
        val apps = root.getJSONArray("apps")
        assertTrue("Expected >= 20 privileged browser entries", apps.length() >= 20)

        val expectedPackages = listOf(
            "com.android.chrome",
            "com.microsoft.emmx",
            "org.mozilla.firefox",
            "org.mozilla.fenix",
            "com.brave.browser",
            "com.vivaldi.browser",
            "com.opera.browser",
            "com.sec.android.app.sbrowser",
            "com.duckduckgo.mobile.android",
            "company.thebrowser.arc",
            "org.chromium.chrome",
        )
        for (pkg in expectedPackages) {
            assertTrue("Missing privileged browser $pkg", PrivilegedBrowsers.containsPackage(pkg))
        }

        val fpRegex = Regex("^([0-9A-F]{2}:){31}[0-9A-F]{2}$")
        for (i in 0 until apps.length()) {
            val info = apps.getJSONObject(i).getJSONObject("info")
            val sigs = info.getJSONArray("signatures")
            assertTrue(sigs.length() >= 1)
            val fp = sigs.getJSONObject(0).getString("cert_fingerprint_sha256")
            assertTrue("Invalid SHA-256 fingerprint for ${info.getString("package_name")}: $fp", fpRegex.matches(fp))
        }
    }

    @Test
    fun resolvesVerifiedOriginsForChromeFirefoxEdgeAndBrave() {
        val browsers = listOf(
            "com.android.chrome" to "https://github.com",
            "org.mozilla.firefox" to "https://login.microsoftonline.com:443/",
            "com.microsoft.emmx" to "https://accounts.google.com",
            "com.brave.browser" to "https://vault.example.org:8443",
        )
        val expected = listOf(
            "https://github.com",
            "https://login.microsoftonline.com",
            "https://accounts.google.com",
            "https://vault.example.org:8443",
        )

        browsers.forEachIndexed { idx, (pkg, rawOrigin) ->
            val officialFingerprint = PrivilegedBrowsers.allowlistedFingerprints(pkg).first()
            val resolved = PrivilegedBrowsers.resolvePrivilegedBrowserOrigin(
                pkg,
                rawOrigin,
                officialFingerprint,
            )
            assertNotNull("Expected valid origin for $pkg", resolved)
            assertEquals(expected[idx], resolved!!.toASCIIString())
        }
    }

    @Test
    fun derivesCanonicalAndroidApkKeyHashOriginForNativeApps() {
        val fakeCert = "claviger-native-app-signing-certificate-der".toByteArray(Charsets.UTF_8)
        val expectedHash = Base64.getUrlEncoder().withoutPadding()
            .encodeToString(MessageDigest.getInstance("SHA-256").digest(fakeCert))
        val expectedOrigin = "android:apk-key-hash:$expectedHash"

        val resolved = PrivilegedBrowsers.resolveOrigin(
            "com.example.banking",
            null,
            listOf(fakeCert),
            false,
        )
        assertNotNull(resolved)
        assertEquals(expectedOrigin, resolved!!.toASCIIString())
        assertTrue(CredentialMatch.isAndroidAppOrigin(resolved))

        // Native android:apk-key-hash origin accepts canonical lowercase rpId and rejects malformed rpId
        assertTrue(WebsitePasskey.matchesRelyingParty(resolved, "example.com"))
        assertTrue(WebsitePasskey.matchesRelyingParty(resolved, "auth.example.com"))
        assertFalse(WebsitePasskey.matchesRelyingParty(resolved, "EXAMPLE.COM"))
        assertFalse(WebsitePasskey.matchesRelyingParty(resolved, "example.com/path"))
    }

    @Test
    fun rejectsSpoofedUnverifiedAndAmbiguousCallersFailClosed() {
        val fakeCert = "attacker-cert".toByteArray(Charsets.UTF_8)
        val chromeOfficialFp = PrivilegedBrowsers.allowlistedFingerprints("com.android.chrome").first()

        // 1. Re-signed / spoofed Chrome claiming web origin with wrong signing cert -> rejected fail-closed
        assertNull(
            PrivilegedBrowsers.resolveOrigin(
                "com.android.chrome",
                "https://github.com",
                listOf(fakeCert),
                false,
            ),
        )

        // 2. Unlisted app attempting to claim a web origin -> rejected fail-closed
        assertNull(
            PrivilegedBrowsers.resolveOrigin(
                "com.evil.spoofed.browser",
                "https://bank.example.com",
                listOf(fakeCert),
                false,
            ),
        )

        // 3. Multi-signer APK rejected fail-closed
        assertNull(
            PrivilegedBrowsers.resolveOrigin(
                "com.example.multisigner",
                null,
                listOf(fakeCert, "second-cert".toByteArray()),
                true,
            ),
        )

        // 4. Unsigned / missing certificates rejected fail-closed
        assertNull(
            PrivilegedBrowsers.resolveOrigin(
                "com.example.unsigned",
                null,
                emptyList(),
                false,
            ),
        )

        // 5. Non-HTTPS or path-bearing browser origin rejected even with official fingerprint
        assertNull(
            PrivilegedBrowsers.resolvePrivilegedBrowserOrigin(
                "com.android.chrome",
                "http://github.com",
                chromeOfficialFp,
            ),
        )
        assertNull(
            PrivilegedBrowsers.resolvePrivilegedBrowserOrigin(
                "com.android.chrome",
                "https://github.com/login",
                chromeOfficialFp,
            ),
        )
    }

    @Test
    fun resolvesPasskeyWriteModesForLocalPatchedAndStockVaultwarden() {
        assertEquals(
            PasskeyWriteSupport.Mode.LOCAL,
            PasskeyWriteSupport.resolveWriteMode("local://vault", null),
        )

        val patchedConfig = JSONObject().put(
            "featureStates",
            JSONObject().put("claviger-passkey-write", true),
        )
        assertEquals(
            PasskeyWriteSupport.Mode.PATCHED,
            PasskeyWriteSupport.resolveWriteMode("https://vault.example.com", patchedConfig),
        )

        // Stock Vaultwarden without claviger-passkey-write flag falls back to STANDARD
        val stockConfig = JSONObject().put(
            "featureStates",
            JSONObject().put("other-feature", true),
        )
        assertEquals(
            PasskeyWriteSupport.Mode.STANDARD,
            PasskeyWriteSupport.resolveWriteMode("https://vault.example.com", stockConfig),
        )
        assertEquals(
            PasskeyWriteSupport.Mode.STANDARD,
            PasskeyWriteSupport.resolveWriteMode("https://vault.example.com", null),
        )
    }

    @Test
    fun stockVaultwardenCreateAndUpdateStandardCipherStagingAndReceiptVerification() {
        val encCredId = "2.encCredId==|cipher==|mac=="
        val itemId = UUID.randomUUID()
        val standardBodyCreate = JSONObject()
            .put("type", 1)
            .put("name", "2.encName")
            .put("key", "2.wrappedItemKey")
            .put(
                "login",
                JSONObject()
                    .put("username", "2.encUser")
                    .put(
                        "fido2Credentials",
                        JSONArray().put(JSONObject().put("credentialId", encCredId)),
                    ),
            )
        val sdkCreate = JSONObject()
            .put(
                "response",
                JSONObject()
                    .put("credentialId", "AAAAAAAAAAAAAAAAAAAAAA")
                    .put("attestationObject", "o2NmbXRkbm9uZQ")
                    .put("authenticatorData", "SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2M")
                    .put("publicKey", "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE"),
            )
            .put(
                "standardCipher",
                JSONObject()
                    .put("mode", "create")
                    .put("itemId", JSONObject.NULL)
                    .put("lastKnownRevisionDate", JSONObject.NULL)
                    .put("encryptedCredentialId", encCredId)
                    .put("body", standardBodyCreate),
            )

        val stagedCreate = PasskeyWriteSupport.buildStagedEntry(
            PasskeyWriteSupport.Mode.STANDARD,
            sdkCreate,
            null,
            "acct-1",
            "key-1",
            null,
        )
        assertEquals("standard", stagedCreate.getString("writeMode"))
        assertEquals(encCredId, stagedCreate.getString("encryptedCredentialId"))

        // Verify POST /api/ciphers receipt
        val createReceipt = JSONObject(standardBodyCreate.toString()).put("id", itemId.toString())
        assertEquals(itemId, PasskeyWriteSupport.verifyStandardReceipt(createReceipt, null, encCredId))

        // Verify PUT /api/ciphers/{id} multi-passkey update staging & receipt
        val secondCredId = "2.encCredId2==|cipher2==|mac2=="
        val standardBodyUpdate = JSONObject(standardBodyCreate.toString())
        standardBodyUpdate.getJSONObject("login").getJSONArray("fido2Credentials")
            .put(JSONObject().put("credentialId", secondCredId))
        val sdkUpdate = JSONObject()
            .put("response", sdkCreate.getJSONObject("response"))
            .put(
                "standardCipher",
                JSONObject()
                    .put("mode", "update")
                    .put("itemId", itemId.toString())
                    .put("lastKnownRevisionDate", "2026-12-09T01:00:00Z")
                    .put("encryptedCredentialId", secondCredId)
                    .put("body", standardBodyUpdate),
            )

        val stagedUpdate = PasskeyWriteSupport.buildStagedEntry(
            PasskeyWriteSupport.Mode.STANDARD,
            sdkUpdate,
            itemId,
            "acct-1",
            "key-1",
            "2026-12-09T01:00:00Z",
        )
        val updateBody = JSONObject(stagedUpdate.getString("body"))
        assertEquals("2026-12-09T01:00:00Z", updateBody.getString("lastKnownRevisionDate"))
        val updateReceipt = JSONObject(standardBodyUpdate.toString()).put("id", itemId.toString())
        assertEquals(itemId, PasskeyWriteSupport.verifyStandardReceipt(updateReceipt, itemId, secondCredId))
    }

    @Test
    fun localClavigerPasskeyCreateUpdateAndAtomicEnvelopeResealRoundTrip() {
        val existingId = UUID.randomUUID()
        val initialSnapshot = JSONObject()
            .put("server", LocalVaultImport.DEFAULT_LOCAL_ORIGIN)
            .put("email", "alice@example.com")
            .put("account", UUID.randomUUID().toString())
            .put("wrappedKey", "2.wrappedUserKey")
            .put(
                "sync",
                JSONObject()
                    .put("profile", JSONObject().put("id", UUID.randomUUID().toString()).put("email", "alice@example.com").put("key", "2.wrappedUserKey"))
                    .put(
                        "ciphers",
                        JSONArray().put(
                            JSONObject()
                                .put("id", existingId.toString())
                                .put("type", 1)
                                .put("name", "2.existingLogin")
                                .put("edit", true)
                                .put("viewPassword", true)
                                .put("reprompt", 1)
                                .put("favorite", true)
                                .put("Permissions", JSONObject().put("Delete", false).put("Restore", true))
                                .put("creationDate", "2026-01-01T00:00:00Z")
                                .put("revisionDate", "2026-01-01T00:00:00Z")
                                .put("login", JSONObject().put("username", "2.alice").put("fido2Credentials", JSONArray())),
                        ),
                    )
                    .put("folders", JSONArray()),
            )

        // 1. Create a brand-new passkey-only login locally
        val cred1 = "2.localCred1"
        val newBody = JSONObject()
            .put("type", 1)
            .put("reprompt", 0)
            .put("name", "2.github")
            .put("login", JSONObject().put("fido2Credentials", JSONArray().put(JSONObject().put("credentialId", cred1))))
        val created = PasskeyWriteSupport.applyStandardCipherToSnapshot(
            initialSnapshot,
            newBody,
            null,
            cred1,
            Instant.parse("2026-12-09T02:00:00Z"),
        )
        assertEquals(1, initialSnapshot.getJSONObject("sync").getJSONArray("ciphers").length()) // original immutable
        val ciphersAfterCreate = created.updatedSnapshot.getJSONObject("sync").getJSONArray("ciphers")
        assertEquals(2, ciphersAfterCreate.length())
        assertEquals(created.cipherId.toString(), ciphersAfterCreate.getJSONObject(1).getString("id"))

        // 2. Attach a passkey to the existing login locally (preserves creationDate, updates revisionDate)
        val cred2 = "2.localCred2"
        val updateBody = JSONObject()
            .put("type", 1)
            .put("name", "2.existingLogin")
            .put("lastKnownRevisionDate", "2026-01-01T00:00:00Z")
            .put("login", JSONObject().put("username", "2.alice").put("fido2Credentials", JSONArray().put(JSONObject().put("credentialId", cred2))))
        val updated = PasskeyWriteSupport.applyStandardCipherToSnapshot(
            created.updatedSnapshot,
            updateBody,
            existingId,
            cred2,
            Instant.parse("2026-12-09T02:05:00Z"),
        )
        val updatedExisting = updated.updatedSnapshot.getJSONObject("sync").getJSONArray("ciphers").getJSONObject(0)
        assertEquals("2026-01-01T00:00:00Z", updatedExisting.getString("creationDate"))
        assertEquals("2026-12-09T02:05:00Z", updatedExisting.getString("revisionDate"))
        assertTrue(PasskeyWriteSupport.containsEncryptedCredentialId(updatedExisting.getJSONObject("login"), cred2))

        // 3. Re-seal into canonical CLAVIGER_VAULT AES-256-GCM envelope atomically on disk & decrypt back
        val kdf = LocalVaultKdf(type = 0, iterations = 600_000)
        val syncJson = updated.updatedSnapshot.getJSONObject("sync").toString()
        val sealedBytes = LocalVaultImport.sealEnvelope(
            plaintextJson = syncJson,
            masterPassword = "correct-horse-battery-staple",
            kdf = kdf,
            keyDeriver = ::testKeyDeriver,
        )
        val tempDir = Files.createTempDirectory("claviger-local-passkey-test").toFile()
        val vaultFile = File(tempDir, "local-vault.claviger")
        try {
            LocalVaultImport.writeEnvelopeAtomic0600(vaultFile, sealedBytes)
            assertTrue(vaultFile.isFile)
            val diskBytes = vaultFile.readBytes()
            assertTrue(LocalVaultImport.isAppleEncryptedVault(diskBytes))
            val parsedEnv = LocalVaultImport.parseEnvelope(diskBytes)
            LocalVaultImport.decryptEnvelope(
                envelope = parsedEnv,
                masterPassword = "correct-horse-battery-staple",
                keyDeriver = ::testKeyDeriver,
            ).use { decrypted ->
                val restoredSync = JSONObject(decrypted.plaintextJson)
                val restoredCiphers = restoredSync.getJSONArray("ciphers")
                assertEquals(2, restoredCiphers.length())
                val existing = restoredCiphers.getJSONObject(0)
                assertEquals(1, existing.getInt("reprompt"))
                assertTrue(existing.getBoolean("favorite"))
                assertEquals(false, existing.getJSONObject("Permissions").get("Delete"))
                assertEquals(true, existing.getJSONObject("Permissions").get("Restore"))
                val createdPermissions = restoredCiphers.getJSONObject(1).getJSONObject("permissions")
                assertEquals(2, createdPermissions.length())
                assertEquals(true, createdPermissions.get("delete"))
                assertEquals(true, createdPermissions.get("restore"))
                assertEquals(0, restoredCiphers.getJSONObject(1).getInt("reprompt"))
                assertTrue(
                    PasskeyWriteSupport.containsEncryptedCredentialId(
                        restoredCiphers.getJSONObject(0).getJSONObject("login"),
                        cred2,
                    ),
                )
                assertTrue(
                    PasskeyWriteSupport.containsEncryptedCredentialId(
                        restoredCiphers.getJSONObject(1).getJSONObject("login"),
                        cred1,
                    ),
                )
            }
        } finally {
            vaultFile.delete()
            tempDir.delete()
        }
    }
}
