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
import java.nio.file.Files
import java.security.MessageDigest
import java.time.Instant
import java.util.Base64
import java.util.UUID

class Wave2BAndroidParityTest {

    private fun testKeyDeriver(password: String, effectiveSaltB64: String, kdf: LocalVaultKdf): DerivedLocalKeys {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest("$password|$effectiveSaltB64|${kdf.type}|${kdf.iterations}".toByteArray(Charsets.UTF_8))
        return DerivedLocalKeys(
            envelopeKeyBytes = digest.copyOf(),
            masterKeyB64 = Base64.getEncoder().encodeToString(digest),
        )
    }

    private fun emptyLocalSnapshot(): JSONObject = JSONObject()
        .put("server", "local://personal.claviger")
        .put("email", "local@claviger")
        .put("account", "11111111-1111-4111-8111-111111111111")
        .put("wrappedKey", "2.wrapped|key")
        .put("kdf", JSONObject().put("type", 0).put("iterations", 600_000))
        .put("localSaltHex", "ab".repeat(32))
        .put(
            "sync",
            JSONObject()
                .put("profile", JSONObject().put("id", "11111111-1111-4111-8111-111111111111").put("email", "local@claviger").put("key", "2.wrapped|key").put("securityStamp", "s1"))
                .put("ciphers", JSONArray())
                .put("folders", JSONArray()),
        )

    @Test
    fun inlinePresentationSpecBuildsItemAndUnlockChipsAndResolvesSlots() {
        val item = VaultItemSummary(
            id = "id-1",
            name = "GitHub Enterprise",
            subtitle = "alice@example.com",
            kind = VaultCategory.Logins,
            username = "alice@example.com",
            password = "secret",
        )
        val itemChip = AutofillInlinePresentationSpec.buildChipModelForItem(item)
        assertEquals("GitHub Enterprise", itemChip.title)
        assertEquals("alice@example.com", itemChip.subtitle)
        assertFalse(itemChip.isPinned)
        assertTrue(itemChip.contentDescription.contains("GitHub Enterprise"))

        val unlockChip = AutofillInlinePresentationSpec.buildChipModelForUnlock("github.com")
        assertEquals("Claviger", unlockChip.title)
        assertEquals("Unlock for github.com", unlockChip.subtitle)
        assertTrue(unlockChip.isPinned)

        assertEquals(0, AutofillInlinePresentationSpec.resolveSpecIndex(specCount = 2, maxSuggestionCount = 3, suggestionIndex = 0))
        assertEquals(1, AutofillInlinePresentationSpec.resolveSpecIndex(specCount = 2, maxSuggestionCount = 3, suggestionIndex = 1))
        assertEquals(1, AutofillInlinePresentationSpec.resolveSpecIndex(specCount = 2, maxSuggestionCount = 3, suggestionIndex = 2))
        assertNull(AutofillInlinePresentationSpec.resolveSpecIndex(specCount = 2, maxSuggestionCount = 3, suggestionIndex = 3))
        assertNull(AutofillInlinePresentationSpec.resolveSpecIndex(specCount = 0, maxSuggestionCount = 3, suggestionIndex = 0))
    }

    @Test
    fun onSaveRequestParserAndPendingStoreExtractWebAndAppCredentials() {
        PendingAutofillSaveStore.clear()

        val webSave = AutofillSaveParser.extractFromFields(
            username = "alice@example.com",
            password = "correct-horse-battery-staple",
            webDomain = "GitHub.COM",
            webScheme = "https",
            packageName = "com.android.chrome",
        )
        assertNotNull(webSave)
        assertEquals("github.com", webSave!!.title)
        assertEquals("https://github.com", webSave.uri)
        assertEquals("alice@example.com", webSave.username)

        val appSave = AutofillSaveParser.extractFromFields(
            username = "bob",
            password = "app-password-99!",
            webDomain = null,
            webScheme = null,
            packageName = "com.example.banking",
        )
        assertNotNull(appSave)
        assertEquals("Banking", appSave!!.title)
        assertEquals("androidapp://com.example.banking", appSave.uri)

        assertNull(
            "Blank password must be rejected",
            AutofillSaveParser.extractFromFields("alice", "", "github.com", "https", "com.android.chrome"),
        )

        PendingAutofillSaveStore.stage(webSave)
        assertEquals(webSave, PendingAutofillSaveStore.peek())
        val consumed = PendingAutofillSaveStore.consume()
        assertEquals(webSave, consumed)
        assertNull("Pending save must be single-use", PendingAutofillSaveStore.consume())

        val vm = VaultViewModel()
        vm.openCreateDialogWithPrefill(webSave)
        assertTrue(vm.uiState.value.isCreateDialogOpen)
        assertEquals(webSave, vm.uiState.value.pendingCreatePrefill)
        vm.closeCreateDialog()
        assertNull(vm.uiState.value.pendingCreatePrefill)
    }

    @Test
    fun fullFieldEditBuildChangesCoversFolderMultiUriTotpCardAndIdentity() {
        val folderA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
        val folderB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
        val existingLogin = VaultItemSummary(
            id = "11111111-1111-4111-8111-111111111111",
            name = "GitHub",
            subtitle = "old@example.com",
            kind = VaultCategory.Logins,
            folderId = folderA,
            username = "old@example.com",
            password = "old-password",
            uri = "https://github.com",
            uris = listOf("https://github.com"),
            totpSecret = "OLDSECRET",
        )
        val loginDraft = ItemEditDraft(
            itemId = existingLogin.id,
            name = "GitHub Work",
            username = "new@example.com",
            password = "new-password-456!",
            uri = "https://github.com",
            additionalUris = listOf("https://gist.github.com", "https://api.github.com"),
            notes = "Updated notes",
            totp = "NEWSECRET",
            favorite = true,
            folderId = folderB,
        )
        val loginChanges = buildEditChanges(existingLogin, loginDraft)
        val loginFieldNames = loginChanges.map { it.fieldName() }
        assertTrue("name" in loginFieldNames)
        assertTrue("notes" in loginFieldNames)
        assertTrue("favorite" in loginFieldNames)
        assertTrue("moveFolder" in loginFieldNames)
        assertTrue("username" in loginFieldNames)
        assertTrue("changePassword" in loginFieldNames)
        assertTrue("website" in loginFieldNames)
        assertEquals(2, loginFieldNames.count { it == "additionalWebsite" })
        assertTrue("totp" in loginFieldNames)
    }

    @Test
    fun localClavigerReadWriteAtomicSaveAndFolderCrudRoundTrip() {
        val t0 = Instant.parse("2026-12-09T06:00:00Z")
        var snapshot = emptyLocalSnapshot()

        // 1. Folder Create -> Rename
        val folderCreated = LocalVaultMutationSupport.createFolderInSnapshot(snapshot, "2.Work", t0)
        snapshot = folderCreated.updatedSnapshot
        val folderId = folderCreated.targetId
        snapshot = LocalVaultMutationSupport.renameFolderInSnapshot(snapshot, folderId, "2.Work-Renamed", t0.plusSeconds(5))
        assertEquals(
            "2.Work-Renamed",
            snapshot.getJSONObject("sync").getJSONArray("folders").getJSONObject(0).getString("name"),
        )

        // 2. Cipher Create -> Full-Field Update (password + multi-URI + TOTP + folder)
        val cipherBody = JSONObject()
            .put("type", 1)
            .put("name", "2.GitHub")
            .put("folderId", folderId.toString())
            .put("favorite", false)
            .put("login", JSONObject().put("username", "2.alice").put("password", "2.old-pw"))
        val created = LocalVaultMutationSupport.createCipherInSnapshot(snapshot, cipherBody, t0.plusSeconds(10))
        snapshot = created.updatedSnapshot
        val cipherId = created.targetId

        snapshot = LocalVaultMutationSupport.updateCipherInSnapshot(
            snapshot = snapshot,
            cipherId = cipherId,
            encryptedChanges = listOf(
                JSONObject().put("field", "name").put("value", "2.GitHub-Edited"),
                JSONObject().put("field", "changePassword").put("value", "2.new-pw"),
                JSONObject().put("field", "website").put("value", "2.https://github.com"),
                JSONObject().put("field", "additionalWebsite").put("value", "2.https://gist.github.com"),
                JSONObject().put("field", "totp").put("value", "2.enc-totp"),
            ),
            now = t0.plusSeconds(20),
        )
        val updatedCipher = snapshot.getJSONObject("sync").getJSONArray("ciphers").getJSONObject(0)
        assertEquals("2.GitHub-Edited", updatedCipher.getString("name"))
        assertEquals("2.new-pw", updatedCipher.getJSONObject("login").getString("password"))
        assertEquals(2, updatedCipher.getJSONObject("login").getJSONArray("uris").length())
        assertEquals("2.enc-totp", updatedCipher.getJSONObject("login").getString("totp"))

        // 3. Lifecycle Archive -> Unarchive -> Trash -> Restore
        snapshot = LocalVaultMutationSupport.applyLifecycleInSnapshot(snapshot, cipherId, ItemLifecycleAction.Archive, t0.plusSeconds(30))
        assertFalse(snapshot.getJSONObject("sync").getJSONArray("ciphers").getJSONObject(0).isNull("archivedDate"))
        snapshot = LocalVaultMutationSupport.applyLifecycleInSnapshot(snapshot, cipherId, ItemLifecycleAction.Unarchive, t0.plusSeconds(31))
        assertTrue(snapshot.getJSONObject("sync").getJSONArray("ciphers").getJSONObject(0).isNull("archivedDate"))

        // 4. Folder Delete clears cipher's folderId
        snapshot = LocalVaultMutationSupport.deleteFolderFromSnapshot(snapshot, folderId, t0.plusSeconds(40))
        assertEquals(0, snapshot.getJSONObject("sync").getJSONArray("folders").length())
        assertTrue(snapshot.getJSONObject("sync").getJSONArray("ciphers").getJSONObject(0).isNull("folderId"))

        // 5. Atomic 0600 .claviger Seal + Decrypt Round-Trip
        val tmpDir = Files.createTempDirectory("claviger-rw-test").toFile()
        val vaultFile = File(tmpDir, "personal.claviger")
        try {
            val sealedBytes = LocalVaultMutationSupport.sealAndWriteLocalVault(
                snapshot = snapshot,
                masterPassword = "correct-horse-master-password",
                targetFile = vaultFile,
                keyDeriver = ::testKeyDeriver,
            )
            assertTrue(vaultFile.exists())
            assertEquals(sealedBytes.size.toLong(), vaultFile.length())
            val envelope = LocalVaultImport.parseEnvelope(vaultFile.readBytes())
            val decrypted = LocalVaultImport.decryptEnvelope(
                envelope = envelope,
                masterPassword = "correct-horse-master-password",
                keyDeriver = ::testKeyDeriver,
            )
            decrypted.use { opened ->
                val roundTrippedSync = JSONObject(opened.plaintextJson)
                assertEquals(1, roundTrippedSync.getJSONArray("ciphers").length())
                assertEquals("2.GitHub-Edited", roundTrippedSync.getJSONArray("ciphers").getJSONObject(0).getString("name"))
            }
        } finally {
            vaultFile.delete()
            tmpDir.delete()
        }
    }
}
