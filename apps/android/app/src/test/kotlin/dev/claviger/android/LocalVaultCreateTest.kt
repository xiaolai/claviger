package dev.claviger.android

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.io.FileOutputStream
import java.nio.file.Files
import java.util.Base64
import java.util.UUID

class LocalVaultCreateTest {
    private val encode = Base64.getEncoder()

    @Test
    fun createsAnEncryptedEmptyVaultAcceptedByExistingImporter() {
        val password = "test password"
        val salt = encode.encodeToString(ByteArray(32) { it.toByte() })
        val key = ByteArray(32) { 5 }
        val wrappedKey = "fixture-wrapped-key"
        val defaults = LocalVaultKdf(type = 1, iterations = 3, memory = 64, parallelism = 4)

        val sealed = LocalVaultCreate.createEncryptedBytes(password) { request ->
            assertEquals("create-local-vault", request.getString("op"))
            assertEquals(password, request.getString("password"))
            val requestedKdf = request.getJSONObject("kdf")
            assertEquals(1, requestedKdf.getInt("type"))
            assertEquals(3, requestedKdf.getInt("iterations"))
            assertEquals(64, requestedKdf.getInt("memory"))
            assertEquals(4, requestedKdf.getInt("parallelism"))
            assertFalse(request.has("salt")) // The native engine generates a fresh salt.
            JSONObject().put("salt", salt).put("envelopeKey", encode.encodeToString(key)).put("wrappedKey", wrappedKey)
        }

        val pending = LocalVaultImport.parseAndValidate(sealed, LocalVaultCreate.DEFAULT_FILE_NAME)
        val envelope = requireNotNull(pending.encryptedEnvelope)
        assertEquals(defaults, envelope.kdf)
        assertEquals(salt, envelope.salt)
        assertFalse(pending.requiresKeyfile)
        assertFalse(sealed.toString(Charsets.UTF_8).contains(wrappedKey))
        assertThrows(IllegalArgumentException::class.java) {
            LocalVaultImport.decryptEnvelope(envelope, "wrong password") { _, _, _ ->
                DerivedLocalKeys(ByteArray(32), "not-the-key")
            }
        }
        LocalVaultImport.decryptEnvelope(envelope, password) { _, _, _ ->
            DerivedLocalKeys(key.copyOf(), "fixture-master-key")
        }.use { opened ->
            val snapshot = LocalVaultImport.buildSnapshotFromDecryptedEnvelope(opened)
            assertEquals("local://vault", snapshot.getString("server"))
            assertEquals(wrappedKey, snapshot.getString("wrappedKey"))
            assertEquals(LocalVaultImport.decodeSaltHex(salt), snapshot.getString("localSaltHex"))
            val sync = snapshot.getJSONObject("sync")
            assertEquals(0, sync.getJSONArray("ciphers").length())
            assertEquals(0, sync.getJSONArray("folders").length())
            val profile = sync.getJSONObject("profile")
            assertEquals(UUID.fromString(profile.getString("id")).toString(), snapshot.getString("account"))
        }
    }

    @Test
    fun rejectsBlankPasswordsBeforeCallingTheEngine() {
        assertThrows(IllegalArgumentException::class.java) {
            LocalVaultCreate.createEncryptedBytes("  ") { error("Vault engine must not be called.") }
        }
    }

    @Test
    fun writeSealedBytesPrefersTruncatingWtModeAndSyncs() {
        val modes = mutableListOf<String>()
        val captured = ByteArrayOutputStream()
        var synced = false
        val payload = "{\"version\":1}".toByteArray(Charsets.UTF_8)

        writeSealedBytesToStream(
            sealed = payload,
            openStream = { mode ->
                modes += mode
                captured
            },
            syncStream = { synced = true },
        )

        assertEquals(listOf("wt"), modes)
        assertArrayEquals(payload, captured.toByteArray())
        assertTrue(synced)
    }

    @Test
    fun writeSealedBytesFallsBackFromWtToTruncatedFileOutputStreamWithoutTrailingGarbage() {
        val tempFile = Files.createTempFile("claviger-saf-trunc-", ".claviger").toFile()
        try {
            tempFile.writeBytes(ByteArray(2048) { 'X'.code.toByte() })
            val payload = "{\"version\":1,\"cipher\":\"short\"}".toByteArray(Charsets.UTF_8)
            val modes = mutableListOf<String>()

            writeSealedBytesToStream(
                sealed = payload,
                openStream = { mode ->
                    modes += mode
                    if (mode == "wt") throw UnsupportedOperationException("wt unsupported")
                    // Open with append=true so only explicit channel.truncate(0) can clear prior bytes.
                    FileOutputStream(tempFile, true)
                },
            )

            assertEquals(listOf("wt", "w"), modes)
            assertArrayEquals(payload, tempFile.readBytes())
        } finally {
            tempFile.delete()
        }
    }

    @Test
    fun requireEmptyNewVaultDocumentRejectsExistingNonEmptyEvenWhenProviderReportsZeroBytes() {
        assertThrows(ExistingLocalVaultFileException::class.java) {
            requireEmptyNewVaultDocument(reportedSize = 128L, peekFirstByte = { -1 })
        }
        assertThrows(ExistingLocalVaultFileException::class.java) {
            requireEmptyNewVaultDocument(reportedSize = 0L, peekFirstByte = { '{'.code })
        }
        assertThrows(ExistingLocalVaultFileException::class.java) {
            requireEmptyNewVaultDocument(reportedSize = null, peekFirstByte = { '{'.code })
        }
        assertThrows(ExistingLocalVaultFileException::class.java) {
            requireEmptyNewVaultDocument(reportedSize = -1L, peekFirstByte = { 0 })
        }
        // Fail closed when emptiness cannot be verified from the stream (even if reportedSize == 0).
        assertThrows(IllegalStateException::class.java) {
            requireEmptyNewVaultDocument(reportedSize = 0L, peekFirstByte = { null })
        }
        assertThrows(IllegalStateException::class.java) {
            requireEmptyNewVaultDocument(reportedSize = null, peekFirstByte = { null })
        }
        assertThrows(IllegalStateException::class.java) {
            requireEmptyNewVaultDocument(reportedSize = -1L, peekFirstByte = { throw SecurityException("unreadable") })
        }
        // Empty new documents pass only when stream peek confirms EOF (-1).
        requireEmptyNewVaultDocument(reportedSize = 0L, peekFirstByte = { -1 })
        requireEmptyNewVaultDocument(reportedSize = null, peekFirstByte = { -1 })
    }

    @Test
    fun writeSealedBytesPropagatesPersistenceSyncFailures() {
        assertThrows(java.io.SyncFailedException::class.java) {
            writeSealedBytesToStream(
                sealed = "{\"version\":1}".toByteArray(Charsets.UTF_8),
                openStream = { ByteArrayOutputStream() },
                syncStream = { throw java.io.SyncFailedException("disk full") },
            )
        }
    }

    @Test
    fun authoritativeLocalExportPrefersFreshStoredSnapshotAndFailsClosedWhenUnavailableOrMismatched() {
        val accountId = UUID.randomUUID().toString()
        val kdf = JSONObject().put("type", 1).put("iterations", 3).put("memory", 64).put("parallelism", 4)
        val sessionSnapshot = JSONObject()
            .put("server", "local://vault")
            .put("account", accountId)
            .put("email", "local@claviger")
            .put("wrappedKey", "wrapped-1")
            .put("localSaltHex", "aa".repeat(32))
            .put("localKeyfileRequired", false)
            .put("kdf", JSONObject(kdf.toString()))
            .put("sync", JSONObject().put("ciphers", JSONArray()))

        val updatedStoredSnapshot = JSONObject(sessionSnapshot.toString()).apply {
            getJSONObject("sync").getJSONArray("ciphers").put(JSONObject().put("id", UUID.randomUUID().toString()))
        }
        val resolved = resolveAuthoritativeLocalExportSnapshot(sessionSnapshot) { updatedStoredSnapshot }
        assertEquals(1, resolved.getJSONObject("sync").getJSONArray("ciphers").length())

        // Missing, unreadable, or mismatched stored snapshot must fail closed instead of exporting stale session data.
        assertThrows(SecurityException::class.java) {
            resolveAuthoritativeLocalExportSnapshot(sessionSnapshot) { null }
        }
        val otherVaultSnapshot = JSONObject(updatedStoredSnapshot.toString()).put("account", UUID.randomUUID().toString())
        assertThrows(SecurityException::class.java) {
            resolveAuthoritativeLocalExportSnapshot(sessionSnapshot) { otherVaultSnapshot }
        }
        assertThrows(IllegalStateException::class.java) {
            resolveAuthoritativeLocalExportSnapshot(sessionSnapshot) { throw IllegalStateException("keystore read failed") }
        }

        // Keyfile-protected snapshot remains blocked by requiresKeyfile and sealSnapshotBytes.
        val keyfileSnapshot = JSONObject(sessionSnapshot.toString()).put("localKeyfileRequired", true)
        assertTrue(LocalVaultImport.requiresKeyfile(keyfileSnapshot))
        assertThrows(SecurityException::class.java) {
            LocalVaultMutationSupport.sealSnapshotBytes(
                snapshot = keyfileSnapshot,
                masterPassword = "master-password",
                keyDeriver = { _, _, _ -> error("Keyfile vault must never derive keys for reseal") },
            )
        }
    }

    @Test
    fun activeLocalVaultRequiresExplicitSignOutBeforeImportOrOnlineSignIn() {
        val accountId = UUID.randomUUID().toString()
        val kdf = JSONObject().put("type", 1).put("iterations", 3).put("memory", 64).put("parallelism", 4)
        val existingLocal = JSONObject()
            .put("server", "local://vault")
            .put("account", accountId)
            .put("email", "local@claviger")
            .put("wrappedKey", "wrapped-1")
            .put("localSaltHex", "bb".repeat(32))
            .put("localKeyfileRequired", false)
            .put("kdf", JSONObject(kdf.toString()))
            .put("sync", JSONObject().put("ciphers", JSONArray()))
        val staleSetupFile = JSONObject(existingLocal.toString())
        val newerSameVaultBackup = JSONObject(existingLocal.toString()).apply {
            getJSONObject("sync").getJSONArray("ciphers").put(JSONObject().put("id", UUID.randomUUID().toString()))
        }
        val differentLocalVault = JSONObject(existingLocal.toString()).put("account", UUID.randomUUID().toString())
        val keyfileVault = JSONObject(existingLocal.toString()).put("localKeyfileRequired", true)

        // All local import attempts over an active local:// vault require explicit Sign Out first.
        for (candidate in listOf(staleSetupFile, newerSameVaultBackup, differentLocalVault, keyfileVault)) {
            val plan = resolveLocalImportForDevice(existing = existingLocal, imported = candidate)
            assertTrue(plan.requireSignOut)
            assertFalse(plan.clearStore)
        }
        // Online sign-in over an active local:// vault also requires explicit Sign Out.
        assertThrows(IllegalStateException::class.java) {
            requireCanReplaceCachedVaultForOnlineSignIn(existingLocal)
        }

        // When no snapshot exists or only a remote server cache exists, import and online sign-in are allowed.
        val remoteCache = JSONObject(existingLocal.toString()).put("server", "https://vault.example.com")
        for (existing in listOf<JSONObject?>(null, remoteCache)) {
            requireCanReplaceCachedVaultForOnlineSignIn(existing)
            val writablePlan = resolveLocalImportForDevice(existing = existing, imported = differentLocalVault)
            assertFalse(writablePlan.requireSignOut)
            assertFalse(writablePlan.clearStore)
            assertEquals(differentLocalVault.getString("account"), writablePlan.snapshot.getString("account"))

            val keyfilePlan = resolveLocalImportForDevice(existing = existing, imported = keyfileVault)
            assertFalse(keyfilePlan.requireSignOut)
            assertTrue(keyfilePlan.clearStore)
        }
    }

    @Test
    fun validateExportedLocalVaultBytesEnforcesSizeLimitAndParseability() {
        val salt = encode.encodeToString(ByteArray(32) { 3 })
        val key = ByteArray(32) { 5 }
        val validSealed = LocalVaultCreate.createEncryptedBytes("test-pw") {
            JSONObject().put("salt", salt).put("envelopeKey", encode.encodeToString(key)).put("wrappedKey", "wk")
        }

        // Valid archive passes up to 32 MiB.
        validateExportedLocalVaultBytes(validSealed, LocalVaultImport.MAX_LOCAL_VAULT_BYTES)

        // Over-limit archive must fail closed before picker/save.
        assertThrows(IllegalStateException::class.java) {
            validateExportedLocalVaultBytes(validSealed, maxBytes = validSealed.size - 1)
        }
        assertThrows(IllegalStateException::class.java) {
            validateExportedLocalVaultBytes(ByteArray(0), maxBytes = 1024)
        }
        // Corrupt non-vault bytes must be rejected by parseAndValidate.
        assertThrows(IllegalArgumentException::class.java) {
            validateExportedLocalVaultBytes("not-a-vault".toByteArray(Charsets.UTF_8), maxBytes = 1024)
        }
    }

    @Test
    fun emailSaltedSnapshotExportRewrapsToAppleCompatibleCanonicalSyncJson() {
        val accountId = UUID.randomUUID().toString()
        val emailSalted = JSONObject()
            .put("server", "local://vault")
            .put("account", accountId)
            .put("email", "Alice@Example.com")
            .put("wrappedKey", "email-salted-wrapped-key")
            .put("kdf", JSONObject().put("type", 0).put("iterations", 600_000))
            .put(
                "sync",
                JSONObject()
                    .put(
                        "Profile",
                        JSONObject()
                            .put("Id", accountId)
                            .put("Email", "Alice@Example.com")
                            .put("Key", "email-salted-wrapped-key"),
                    )
                    .put("ciphers", JSONArray())
                    .put("folders", JSONArray()),
            )

        val envKey = ByteArray(32) { 9 }
        var capturedOldSalt: String? = null
        var capturedNewSalt: String? = null
        val exported = LocalVaultMutationSupport.sealSnapshotBytes(
            snapshot = emailSalted,
            masterPassword = "test-password",
            localKeyRewrapper = { pw, oldSalt, newSaltB64, kdf, wk ->
                assertEquals("test-password", pw)
                // Must pass the exact stored snapshot email verbatim (matching VaultClient.keyRequest).
                assertEquals("Alice@Example.com", oldSalt)
                assertEquals("email-salted-wrapped-key", wk)
                assertEquals(0, kdf.type)
                capturedOldSalt = oldSalt
                capturedNewSalt = newSaltB64
                RewrappedLocalKey(
                    saltB64 = newSaltB64,
                    wrappedKey = "salt-rewrapped-user-key",
                    envelopeKeyBytes = envKey.copyOf(),
                    masterKeyB64 = "new-master-key",
                )
            },
        )
        assertEquals("Alice@Example.com", capturedOldSalt)
        val expectedSaltB64 = requireNotNull(capturedNewSalt)

        val pending = LocalVaultImport.parseAndValidate(exported, "backup.claviger")
        val envelope = requireNotNull(pending.encryptedEnvelope)
        assertEquals(expectedSaltB64, envelope.salt)
        val derive: (String, String, LocalVaultKdf) -> DerivedLocalKeys = { _, _, _ ->
            DerivedLocalKeys(envKey.copyOf(), "new-master-key")
        }
        LocalVaultImport.decryptEnvelope(envelope, "test-password", keyDeriver = derive).use { decrypted ->
            val rawInner = JSONObject(decrypted.plaintextJson)
            // Pure top-level Bitwarden sync JSON (zero emailSaltedKey or nested sync wrapper) for Apple parity.
            assertFalse(rawInner.has("emailSaltedKey"))
            assertFalse(rawInner.has("sync"))
            assertFalse(rawInner.has("Profile"))
            val innerProfile = rawInner.getJSONObject("profile")
            assertEquals(accountId, innerProfile.getString("id"))
            assertEquals("alice@example.com", innerProfile.getString("email"))
            assertEquals("salt-rewrapped-user-key", innerProfile.getString("key"))
            assertFalse(innerProfile.has("Id"))
            assertFalse(innerProfile.has("Email"))
            assertFalse(innerProfile.has("Key"))

            val reopened = LocalVaultImport.buildSnapshotFromDecryptedEnvelope(decrypted)
            assertEquals(LocalVaultImport.decodeSaltHex(expectedSaltB64), reopened.getString("localSaltHex"))
            assertEquals("salt-rewrapped-user-key", reopened.getString("wrappedKey"))
            assertEquals("alice@example.com", reopened.getString("email"))
            assertEquals(accountId, reopened.getString("account"))
        }
    }

    @Test
    fun importerPreservesReadCompatForPascalCaseProfilesAndLegacyEmailSaltedArchives() {
        val accountId = UUID.randomUUID().toString()
        val kdf = LocalVaultKdf(type = 0, iterations = 600_000)
        val saltHex = "dd".repeat(32)

        // Legacy PascalCase Profile/Id/Email/Key inside top-level sync payload restores cleanly.
        val pascalPayload = JSONObject()
            .put(
                "Profile",
                JSONObject()
                    .put("Id", accountId)
                    .put("Email", "Legacy@Example.com")
                    .put("Key", "wrapped-legacy-key"),
            )
            .put("Ciphers", JSONArray())
            .toString()
        DecryptedLocalEnvelope(pascalPayload, saltHex, kdf, "master-key").use { decrypted ->
            val snapshot = LocalVaultImport.buildSnapshotFromDecryptedEnvelope(decrypted)
            assertEquals(accountId, snapshot.getString("account"))
            assertEquals("legacy@example.com", snapshot.getString("email"))
            assertEquals("wrapped-legacy-key", snapshot.getString("wrappedKey"))
            assertEquals(saltHex, snapshot.getString("localSaltHex"))
        }

        // Earlier emailSaltedKey-marked archives still unlock without overwriting localSaltHex.
        val legacyEmailSaltedPayload = JSONObject()
            .put("server", "local://vault")
            .put("account", accountId)
            .put("email", "alice@example.com")
            .put("wrappedKey", "email-wrapped-key")
            .put("emailSaltedKey", true)
            .put("sync", JSONObject().put("ciphers", JSONArray()))
            .toString()
        DecryptedLocalEnvelope(legacyEmailSaltedPayload, saltHex, kdf, "master-key").use { decrypted ->
            val snapshot = LocalVaultImport.buildSnapshotFromDecryptedEnvelope(decrypted)
            assertEquals("", snapshot.optString("localSaltHex", ""))
            assertEquals("email-wrapped-key", snapshot.getString("wrappedKey"))
            assertEquals("alice@example.com", snapshot.getString("email"))
        }
    }

    @Test
    fun lockScreenSignOutFailsClosedForLocalVaultsAndTransientReadErrors() {
        val localSnap = JSONObject().put("server", "local://vault")
        val remoteSnap = JSONObject().put("server", "https://vault.example.com")

        // UI gate: only known remote server caches expose Lock-Screen Sign Out.
        assertFalse(canSignOutFromLockScreen(hasPersistedVault = true, cachedServerUrl = "local://vault"))
        assertFalse(canSignOutFromLockScreen(hasPersistedVault = true, cachedServerUrl = ""))
        assertFalse(canSignOutFromLockScreen(hasPersistedVault = false, cachedServerUrl = "https://vault.example.com"))
        assertTrue(canSignOutFromLockScreen(hasPersistedVault = true, cachedServerUrl = "https://vault.example.com"))

        // Handler defense-in-depth gate: locked local:// vault and transient read errors on local/unknown fail closed.
        assertFalse(canClearPersistedVaultOnSignOut(unlocked = false, cachedServerUrl = "local://vault") { localSnap })
        assertFalse(canClearPersistedVaultOnSignOut(unlocked = false, cachedServerUrl = "local://vault") { throw SecurityException("transient keystore error") })
        assertFalse(canClearPersistedVaultOnSignOut(unlocked = false, cachedServerUrl = "") { throw SecurityException("transient keystore error") })
        // Unreadable remote server cache allows recovery sign-out.
        assertTrue(canClearPersistedVaultOnSignOut(unlocked = false, cachedServerUrl = "https://vault.example.com") { throw SecurityException("corrupted remote cache") })
        // Unlocked local:// vault, locked remote cache, or empty store CAN be cleared.
        assertTrue(canClearPersistedVaultOnSignOut(unlocked = true, cachedServerUrl = "local://vault") { localSnap })
        assertTrue(canClearPersistedVaultOnSignOut(unlocked = false, cachedServerUrl = "https://vault.example.com") { remoteSnap })
        assertTrue(canClearPersistedVaultOnSignOut(unlocked = false, cachedServerUrl = "local://vault") { null })
    }

    @Test
    fun sealEnvelopeWithKeyDoesNotEscapeBase64SlashesAndPreservesActiveMutationBusyFlagOnRefresh() {
        // Salt containing '/' in Base64 (0xFF bytes encode to "////...=") must not be escaped as '\/'.
        val slashSaltB64 = encode.encodeToString(ByteArray(32) { 0xFF.toByte() })
        assertTrue(slashSaltB64.contains('/'))
        val sealed = LocalVaultImport.sealEnvelopeWithKey(
            plaintextJson = """{"ciphers":[],"folders":[]}""",
            kdf = LocalVaultKdf(type = 1, iterations = 3, memory = 64, parallelism = 4),
            saltB64 = slashSaltB64,
            hasKeyfile = false,
            envelopeKey = ByteArray(32) { 7 },
        )
        val jsonText = sealed.toString(Charsets.UTF_8)
        assertFalse("Sealed envelope must not escape '/' as '\\/'", jsonText.contains("\\/"))
        val parsed = LocalVaultImport.parseEnvelope(sealed)
        assertEquals(slashSaltB64, parsed.salt)

        // Non-mutating background refresh (clearMutating = false) must never clear an active mutation's busy flag.
        val vm = VaultViewModel()
        vm.attachSessionHandle(
            newSession = object : VaultSessionHandle {
                override fun close() = Unit
            },
            initialItems = emptyList(),
            syncedLocalVaultRevision = 10L,
        )
        vm.setMutating(true)
        vm.replaceItems(
            newItems = emptyList(),
            expectedEpoch = vm.currentSessionEpoch(),
            syncedLocalVaultRevision = 11L,
            clearMutating = false,
        )
        assertTrue("Background refresh must preserve active isMutating=true", vm.uiState.value.isMutating)
        assertEquals("Background refresh must skip publishing while isMutating=true", 10L, vm.syncedLocalVaultRevision())
    }

    @Test
    fun pendingLocalPasskeyDestinationUsabilityRejectsArchivedTrashedDeletedOrReadOnlyLogins() {
        val id = UUID.randomUUID()
        fun snap(
            deletedDate: Any = JSONObject.NULL,
            archivedDate: Any = JSONObject.NULL,
            edit: Boolean = true,
            organizationId: Any = JSONObject.NULL,
            revisionDate: Any? = "2026-12-13T00:00:00Z",
            include: Boolean = true,
        ): JSONObject {
            val ciphers = JSONArray().apply {
                if (include) {
                    put(
                        JSONObject()
                            .put("id", id.toString())
                            .put("type", 1)
                            .put("organizationId", organizationId)
                            .put("deletedDate", deletedDate)
                            .put("archivedDate", archivedDate)
                            .put("edit", edit)
                            .put("viewPassword", true)
                            .apply { if (revisionDate != null) put("revisionDate", revisionDate) },
                    )
                }
            }
            return JSONObject().put("sync", JSONObject().put("ciphers", ciphers))
        }

        assertTrue(VaultClient.isPendingLocalDestinationUsable(snap(), null))
        assertTrue(VaultClient.isPendingLocalDestinationUsable(snap(), id))
        assertFalse(VaultClient.isPendingLocalDestinationUsable(snap(archivedDate = "2026-12-13T00:00:00Z"), id))
        assertFalse(VaultClient.isPendingLocalDestinationUsable(snap(deletedDate = "2026-12-13T00:00:00Z"), id))
        assertFalse(VaultClient.isPendingLocalDestinationUsable(snap(edit = false), id))
        assertFalse(VaultClient.isPendingLocalDestinationUsable(snap(organizationId = UUID.randomUUID().toString()), id))
        assertFalse(VaultClient.isPendingLocalDestinationUsable(snap(revisionDate = null), id))
        assertFalse(VaultClient.isPendingLocalDestinationUsable(snap(revisionDate = "  "), id))
        assertFalse(VaultClient.isPendingLocalDestinationUsable(snap(revisionDate = " 2026-12-13T00:00:00Z "), id))
        assertFalse(VaultClient.isPendingLocalDestinationUsable(snap(include = false), id))

        // Local passkey picker and append guard uniformly exclude missing, blank, and whitespace-padded revisions.
        val padded = JSONObject().put("id", UUID.randomUUID().toString()).put("revisionDate", " 2026-12-13T00:00:00Z ")
        assertThrows(VaultClient.EditConflict::class.java) {
            PasskeyWriteSupport.requireLocalAppendRevision(padded)
        }
        val mixed = JSONArray()
            .put(JSONObject().put("id", UUID.randomUUID().toString()).put("revisionDate", "2026-12-13T00:00:00Z"))
            .put(JSONObject().put("id", UUID.randomUUID().toString()))
            .put(JSONObject().put("id", UUID.randomUUID().toString()).put("revisionDate", "  "))
            .put(padded)
            .put(JSONObject().put("id", UUID.randomUUID().toString()).put("RevisionDate", "2026-12-13T01:00:00Z"))
        val filtered = VaultClient.filterLocalPasskeyPickerCiphers(mixed)
        assertEquals(2, filtered.length())
    }

    @Test
    fun localPasskeyCommitValidationFastPathsExactCommitAndVerifiesActiveDestinationOnConcurrentWrite() {
        val accountId = UUID.randomUUID().toString()
        val cipherId = UUID.randomUUID()
        val kdf = JSONObject().put("type", 1).put("iterations", 3).put("memory", 64).put("parallelism", 4)
        val encryptedCredId = "2.encrypted-cred-id"
        fun snapshotWithCipher(
            deletedDate: Any = JSONObject.NULL,
            archivedDate: Any = JSONObject.NULL,
            includeCredential: Boolean = true,
            includeCipher: Boolean = true,
        ): JSONObject {
            val creds = JSONArray().apply {
                if (includeCredential) put(JSONObject().put("credentialId", encryptedCredId))
            }
            val ciphers = JSONArray().apply {
                if (includeCipher) {
                    put(
                        JSONObject()
                            .put("id", cipherId.toString())
                            .put("type", 1)
                            .put("organizationId", JSONObject.NULL)
                            .put("deletedDate", deletedDate)
                            .put("archivedDate", archivedDate)
                            .put("viewPassword", true)
                            .put("login", JSONObject().put("fido2Credentials", creds)),
                    )
                }
            }
            return JSONObject()
                .put("server", "local://vault")
                .put("account", accountId)
                .put("email", "local@claviger")
                .put("wrappedKey", "wrapped-1")
                .put("localSaltHex", "cc".repeat(32))
                .put("kdf", JSONObject(kdf.toString()))
                .put("sync", JSONObject().put("ciphers", ciphers))
        }

        val committed = snapshotWithCipher()
        val afterUnrelatedEdit = snapshotWithCipher()
        val switchedVault = snapshotWithCipher().put("account", UUID.randomUUID().toString())

        // Fast path: exact committedRevision (and fallback issuedRevision + 1) succeeds without storage.read().
        assertTrue(
            CredentialService.isLocalRegistrationValidAfterCommit(
                "proc-1", "proc-1", 3L, 3L, 10L, 11L, 11L, 0L, 0L,
                committed, null, cipherId, encryptedCredId,
            ),
        )
        assertTrue(
            CredentialService.isLocalRegistrationValidAfterCommit(
                "proc-1", "proc-1", 3L, 3L, 10L, -1L, 11L, 0L, 0L,
                committed, null, cipherId, encryptedCredId,
            ),
        )

        // Concurrent unrelated edit on the same vault with active cipher + passkey still present succeeds.
        assertTrue(
            CredentialService.isLocalRegistrationValidAfterCommit(
                "proc-1", "proc-1", 3L, 3L, 10L, 11L, 12L, 0L, 0L,
                committed, afterUnrelatedEdit, cipherId, encryptedCredId,
            ),
        )

        // Concurrent archive, trash, delete, or credential removal MUST be rejected.
        assertFalse(
            CredentialService.isLocalRegistrationValidAfterCommit(
                "proc-1", "proc-1", 3L, 3L, 10L, 11L, 12L, 0L, 0L,
                committed, snapshotWithCipher(archivedDate = "2026-12-13T00:00:00Z"), cipherId, encryptedCredId,
            ),
        )
        assertFalse(
            CredentialService.isLocalRegistrationValidAfterCommit(
                "proc-1", "proc-1", 3L, 3L, 10L, 11L, 12L, 0L, 0L,
                committed, snapshotWithCipher(deletedDate = "2026-12-13T00:00:00Z"), cipherId, encryptedCredId,
            ),
        )
        assertFalse(
            CredentialService.isLocalRegistrationValidAfterCommit(
                "proc-1", "proc-1", 3L, 3L, 10L, 11L, 12L, 0L, 0L,
                committed, snapshotWithCipher(includeCipher = false), cipherId, encryptedCredId,
            ),
        )
        assertFalse(
            CredentialService.isLocalRegistrationValidAfterCommit(
                "proc-1", "proc-1", 3L, 3L, 10L, 11L, 12L, 0L, 0L,
                committed, snapshotWithCipher(includeCredential = false), cipherId, encryptedCredId,
            ),
        )
        // Concurrent advance with unreadable latest snapshot fails closed.
        assertFalse(
            CredentialService.isLocalRegistrationValidAfterCommit(
                "proc-1", "proc-1", 3L, 3L, 10L, 11L, 12L, 0L, 0L,
                committed, null, cipherId, encryptedCredId,
            ),
        )
        // Store clear/discard (resetEpoch changed), vault switch, or cleared credentialState must be rejected.
        assertFalse(
            CredentialService.isLocalRegistrationValidAfterCommit(
                "proc-1", "proc-1", 3L, 3L, 10L, 11L, 11L, 0L, 1L,
                committed, afterUnrelatedEdit, cipherId, encryptedCredId,
            ),
        )
        assertFalse(
            CredentialService.isLocalRegistrationValidAfterCommit(
                "proc-1", "proc-1", 3L, 3L, 10L, 11L, 12L, 0L, 0L,
                committed, switchedVault, cipherId, encryptedCredId,
            ),
        )
        assertFalse(
            CredentialService.isLocalRegistrationValidAfterCommit(
                "proc-1", "proc-1", 4L, 3L, 10L, 11L, 11L, 0L, 0L,
                committed, afterUnrelatedEdit, cipherId, encryptedCredId,
            ),
        )
    }

    @Test
    fun reloadFromStoreDetectsNegativeOrAdvancedRevisionAndViewModelRetainsRevisionAcrossRecreation() {
        assertTrue(
            shouldReloadLocalVaultFromStore(
                unlocked = true,
                isMutating = false,
                serverOrigin = "local://vault",
                requiresKeyfile = false,
                syncedRevision = -1L,
                currentStoreRevision = 5L,
            ),
        )
        assertTrue(
            shouldReloadLocalVaultFromStore(
                unlocked = true,
                isMutating = false,
                serverOrigin = "local://vault",
                requiresKeyfile = false,
                syncedRevision = 5L,
                currentStoreRevision = 6L,
            ),
        )
        assertFalse(
            shouldReloadLocalVaultFromStore(
                unlocked = true,
                isMutating = false,
                serverOrigin = "local://vault",
                requiresKeyfile = false,
                syncedRevision = 5L,
                currentStoreRevision = 5L,
            ),
        )
        assertFalse(
            shouldReloadLocalVaultFromStore(
                unlocked = true,
                isMutating = false,
                serverOrigin = "https://vault.example.com",
                requiresKeyfile = false,
                syncedRevision = -1L,
                currentStoreRevision = 6L,
            ),
        )
        assertFalse(
            shouldReloadLocalVaultFromStore(
                unlocked = true,
                isMutating = false,
                serverOrigin = "local://vault",
                requiresKeyfile = true,
                syncedRevision = -1L,
                currentStoreRevision = 6L,
            ),
        )

        val vm = VaultViewModel()
        assertEquals(-1L, vm.syncedLocalVaultRevision())
        vm.attachSessionHandle(
            newSession = object : VaultSessionHandle {
                override fun close() = Unit
            },
            initialItems = emptyList(),
            syncedLocalVaultRevision = 42L,
        )
        assertEquals(42L, vm.syncedLocalVaultRevision())
        vm.replaceItems(
            newItems = emptyList(),
            expectedEpoch = vm.currentSessionEpoch(),
            syncedLocalVaultRevision = 43L,
        )
        assertEquals(43L, vm.syncedLocalVaultRevision())
        vm.lock("Locked")
        assertEquals(-1L, vm.syncedLocalVaultRevision())
        vm.signOut()
        assertEquals(-1L, vm.syncedLocalVaultRevision())
    }

    @Test
    fun pendingLocalVaultBytesSurviveLockButZeroAndClearOnSignOutAndReplace() {
        val vm = VaultViewModel()
        val firstCreate = byteArrayOf(1, 2, 3, 4)
        val secondCreate = byteArrayOf(5, 6, 7, 8)
        val exportBytes = byteArrayOf(9, 10, 11, 12)

        vm.prepareLocalVaultCreation(firstCreate)
        vm.prepareLocalVaultCreation(secondCreate)
        assertTrue("Replaced pending creation bytes must be zeroed", firstCreate.all { it == 0.toByte() })

        vm.prepareLocalVaultExport(exportBytes)
        // Normal SAF auto-lock must preserve encrypted bytes across picker recreation.
        vm.lock("Vault locked in background")
        assertArrayEquals(byteArrayOf(5, 6, 7, 8), vm.takeLocalVaultCreation())
        assertNull(vm.takeLocalVaultCreation())

        // Re-stage and verify signOut zeroes and clears both slots.
        val afterSignOutCreate = byteArrayOf(13, 14, 15)
        vm.prepareLocalVaultCreation(afterSignOutCreate)
        vm.signOut()
        assertTrue(afterSignOutCreate.all { it == 0.toByte() })
        assertTrue(exportBytes.all { it == 0.toByte() })
        assertNull(vm.takeLocalVaultCreation())
        assertNull(vm.takeLocalVaultExport())
    }
}
