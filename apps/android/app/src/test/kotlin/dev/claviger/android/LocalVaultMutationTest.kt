package dev.claviger.android

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files
import java.time.Instant
import java.util.Base64
import java.util.UUID

class LocalVaultMutationTest {

    @Test
    fun newLoginPersistsThePermissionShapeRequiredByTheVaultReader() {
        val snapshot = JSONObject().put("sync", JSONObject().put("ciphers", JSONArray()))
        val prepared = JSONObject()
            .put("name", "encrypted-name")
            .put("username", "encrypted-username")
            .put("password", "encrypted-password")
        val request = StandardVaultWriteSupport.toStandardCreatePayload(prepared)

        val mutation = LocalVaultMutationSupport.createCipherInSnapshot(snapshot, request)
        val stored = JSONObject(mutation.updatedSnapshot.toString())
            .getJSONObject("sync").getJSONArray("ciphers").getJSONObject(0)

        assertEquals(mutation.targetId.toString(), stored.getString("id"))
        assertEquals(1, stored.getInt("type"))
        assertEquals("encrypted-username", stored.getJSONObject("login").getString("username"))
        assertTrue(stored.getBoolean("edit"))
        assertTrue(stored.getBoolean("viewPassword"))
        val permissions = stored.getJSONObject("permissions")
        assertEquals(setOf("delete", "restore"), permissions.keys().asSequence().toSet())
        assertEquals(true, permissions.get("delete"))
        assertEquals(true, permissions.get("restore"))
        assertFalse(request.has("permissions"))
        assertEquals(0, snapshot.getJSONObject("sync").getJSONArray("ciphers").length())
    }

    @Test
    fun favoriteAndTrashSurviveReopeningTheEncryptedVault() {
        val timestamp = Instant.parse("2026-12-11T10:00:00Z")
        val created = LocalVaultMutationSupport.createCipherInSnapshot(
            JSONObject().put("sync", JSONObject().put("ciphers", JSONArray())),
            StandardVaultWriteSupport.toStandardCreatePayload(
                JSONObject().put("name", "2.ciphertext").put("password", "2.test-password"),
            ),
            timestamp.minusSeconds(1),
        )
        val id = created.targetId
        val favorited = LocalVaultMutationSupport.setFavoriteInSnapshot(created.updatedSnapshot, id, true, timestamp)
        val trashed = LocalVaultMutationSupport.applyLifecycleInSnapshot(
            favorited, id, ItemLifecycleAction.Trash, timestamp.plusSeconds(1),
        )
        val reopenedTrash = reopen(trashed)
        assertFalse(cipher(created.updatedSnapshot).getBoolean("favorite"))
        assertTrue(cipher(favorited).isNull("deletedDate"))
        assertTrue(cipher(reopenedTrash).getBoolean("favorite"))
        assertEquals(timestamp.plusSeconds(1).toString(), cipher(reopenedTrash).getString("deletedDate"))
        assertEquals(timestamp.plusSeconds(1).toString(), cipher(reopenedTrash).getString("revisionDate"))
        assertEquals("2.ciphertext", cipher(reopenedTrash).getString("name"))
        assertThrows(IllegalStateException::class.java) {
            LocalVaultMutationSupport.setFavoriteInSnapshot(reopenedTrash, id, false)
        }

        val restored = LocalVaultMutationSupport.applyLifecycleInSnapshot(reopenedTrash, id, ItemLifecycleAction.Restore)
        val reopenedRestore = reopen(restored)
        assertTrue(cipher(reopenedRestore).isNull("deletedDate"))
        assertTrue(cipher(reopenedRestore).getBoolean("favorite"))
        val unfavorited = LocalVaultMutationSupport.setFavoriteInSnapshot(reopenedRestore, id, false)
        assertFalse(cipher(reopen(unfavorited)).getBoolean("favorite"))
    }

    @Test
    fun lifecycleAcceptsLegacyFieldsAndPreservesArchiveStateOnRestore() {
        val id = UUID.randomUUID()
        val timestamp = Instant.parse("2026-12-11T10:00:00Z")
        val legacy = JSONObject()
            .put("Id", id.toString()).put("Edit", true).put("ViewPassword", true)
            .put("Favorite", false).put("ArchivedDate", JSONObject.NULL).put("DeletedDate", JSONObject.NULL)
            .put("RevisionDate", timestamp.minusSeconds(1).toString())
            .put("Permissions", JSONObject().put("Delete", true).put("Restore", true))
        val original = JSONObject().put("sync", JSONObject().put("Ciphers", JSONArray().put(legacy)))
        val favorite = LocalVaultMutationSupport.setFavoriteInSnapshot(original, id, true, timestamp)
        assertFalse(cipher(favorite, "Ciphers").has("Favorite"))
        assertFalse(cipher(favorite, "Ciphers").has("RevisionDate"))
        val archived = LocalVaultMutationSupport.applyLifecycleInSnapshot(favorite, id, ItemLifecycleAction.Archive, timestamp)
        val trashed = LocalVaultMutationSupport.applyLifecycleInSnapshot(archived, id, ItemLifecycleAction.Trash, timestamp)
        val restored = LocalVaultMutationSupport.applyLifecycleInSnapshot(trashed, id, ItemLifecycleAction.Restore, timestamp)
        assertEquals(timestamp.toString(), cipher(restored, "Ciphers").getString("archivedDate"))
        assertFalse(cipher(restored, "Ciphers").has("DeletedDate"))
        val unarchived = LocalVaultMutationSupport.applyLifecycleInSnapshot(restored, id, ItemLifecycleAction.Unarchive, timestamp)
        assertTrue(cipher(unarchived, "Ciphers").isNull("archivedDate"))
        assertThrows(IllegalStateException::class.java) {
            LocalVaultMutationSupport.applyLifecycleInSnapshot(unarchived, id, ItemLifecycleAction.Restore)
        }
    }

    @Test
    fun localMutationsRespectReadOnlyAndTrashPermissions() {
        val id = UUID.randomUUID()
        val record = JSONObject().put("id", id.toString()).put("edit", false).put("viewPassword", true)
            .put("permissions", JSONObject().put("delete", false).put("restore", true))
        val snapshot = JSONObject().put("sync", JSONObject().put("ciphers", JSONArray().put(record)))
        assertThrows(IllegalStateException::class.java) {
            LocalVaultMutationSupport.setFavoriteInSnapshot(snapshot, id, true)
        }
        record.put("edit", true)
        assertThrows(IllegalStateException::class.java) {
            LocalVaultMutationSupport.applyLifecycleInSnapshot(snapshot, id, ItemLifecycleAction.Trash)
        }
        assertTrue(record.isNull("deletedDate"))
    }

    @Test
    fun updateDeleteAndFolderHelpersAvoidAmbiguousAliasesOnLegacyPascalCaseSnapshots() {
        val cipherId = UUID.randomUUID()
        val folderId = UUID.randomUUID()
        val t0 = Instant.parse("2026-12-11T10:00:00Z")
        val t1 = t0.plusSeconds(5)
        val legacyCipher = JSONObject()
            .put("Id", cipherId.toString())
            .put("OrganizationId", JSONObject.NULL)
            .put("Edit", true)
            .put("ViewPassword", true)
            .put("FolderId", folderId.toString())
            .put("Name", "2.old-name")
            .put("RevisionDate", t0.toString())
            .put("Login", JSONObject().put("Password", "2.old-pass"))
        val legacyFolder = JSONObject()
            .put("Id", folderId.toString())
            .put("Name", "2.old-folder")
            .put("RevisionDate", t0.toString())
        val snapshot = JSONObject().put(
            "sync",
            JSONObject()
                .put("Ciphers", JSONArray().put(legacyCipher))
                .put("Folders", JSONArray().put(legacyFolder)),
        )

        // Lookup via findCipherInSnapshot accepts legacy PascalCase Ciphers and Id.
        val found = LocalVaultMutationSupport.findCipherInSnapshot(snapshot, cipherId)
        assertEquals("2.old-name", VaultClient.field(found, "name"))

        // Update cipher on legacy PascalCase snapshot must not create ambiguous duplicate keys.
        val edited = LocalVaultMutationSupport.updateCipherInSnapshot(
            snapshot = snapshot,
            cipherId = cipherId,
            encryptedChanges = listOf(
                JSONObject().put("field", "name").put("value", "2.new-name"),
                JSONObject().put("field", "password").put("value", "2.new-pass"),
            ),
            now = t1,
        )
        val editedCipher = (VaultClient.field(edited.getJSONObject("sync"), "ciphers") as JSONArray).getJSONObject(0)
        assertEquals("2.new-name", VaultClient.field(editedCipher, "name"))
        assertFalse(editedCipher.has("Name"))
        assertFalse(editedCipher.has("RevisionDate"))
        assertFalse(editedCipher.has("Login"))
        assertEquals(t1.toString(), VaultClient.field(editedCipher, "revisionDate"))
        val editedLogin = VaultClient.field(editedCipher, "login") as JSONObject
        assertEquals("2.new-pass", VaultClient.field(editedLogin, "password"))
        assertFalse(editedLogin.has("Password"))

        // Read-only cipher must be rejected by updateCipherInSnapshot.
        val readOnlySnapshot = JSONObject(edited.toString()).apply {
            val c = (VaultClient.field(getJSONObject("sync"), "ciphers") as JSONArray).getJSONObject(0)
            c.remove("Edit")
            c.put("edit", false)
        }
        assertThrows(IllegalStateException::class.java) {
            LocalVaultMutationSupport.updateCipherInSnapshot(
                snapshot = readOnlySnapshot,
                cipherId = cipherId,
                encryptedChanges = listOf(JSONObject().put("field", "name").put("value", "2.blocked")),
                now = t1.plusSeconds(1),
            )
        }

        // Rename folder on legacy PascalCase snapshot canonicalizes Name and RevisionDate.
        val renamed = LocalVaultMutationSupport.renameFolderInSnapshot(edited, folderId, "2.renamed-folder", t1)
        val renamedFolder = (VaultClient.field(renamed.getJSONObject("sync"), "folders") as JSONArray).getJSONObject(0)
        assertEquals("2.renamed-folder", VaultClient.field(renamedFolder, "name"))
        assertFalse(renamedFolder.has("Name"))
        assertFalse(renamedFolder.has("RevisionDate"))

        // Create folder appends onto existing legacy Folders array without creating duplicate keys.
        val addedFolder = LocalVaultMutationSupport.createFolderInSnapshot(renamed, "2.second-folder", t1.plusSeconds(1))
        assertEquals(2, (VaultClient.field(addedFolder.updatedSnapshot.getJSONObject("sync"), "folders") as JSONArray).length())

        // Delete folder removes folder cleanly and clears legacy FolderId + bumps cipher revisionDate.
        val folderDeleted = LocalVaultMutationSupport.deleteFolderFromSnapshot(
            addedFolder.updatedSnapshot,
            folderId,
            t1.plusSeconds(2),
        )
        assertFalse(folderDeleted.getJSONObject("sync").has("Folders"))
        assertEquals(1, (VaultClient.field(folderDeleted.getJSONObject("sync"), "folders") as JSONArray).length())
        val unfolderedCipher = (VaultClient.field(folderDeleted.getJSONObject("sync"), "ciphers") as JSONArray).getJSONObject(0)
        assertFalse(unfolderedCipher.has("FolderId"))
        assertEquals(JSONObject.NULL, VaultClient.field(unfolderedCipher, "folderId"))
        assertEquals(t1.plusSeconds(2).toString(), VaultClient.field(unfolderedCipher, "revisionDate"))

        // Delete cipher canonicalizes Ciphers array cleanly.
        val cipherDeleted = LocalVaultMutationSupport.deleteCipherFromSnapshot(folderDeleted, cipherId)
        assertFalse(cipherDeleted.getJSONObject("sync").has("Ciphers"))
        assertEquals(0, (VaultClient.field(cipherDeleted.getJSONObject("sync"), "ciphers") as JSONArray).length())
    }

    @Test
    fun localWebsiteEditPreservesNeverMatchRuleDuplicateEntriesAndChecksumsForUnchangedUris() {
        val dupFirst = JSONObject()
            .put("uri", "2.enc-dup-1")
            .put("match", 3) // Exact match
            .put("uriChecksum", "checksum-dup-1")
        val dupSecond = JSONObject()
            .put("uri", "2.enc-dup-2")
            .put("match", 5) // Never autofill on the same URL string
            .put("uriChecksum", "checksum-dup-2")
        val neverUri = JSONObject()
            .put("uri", "2.enc-never")
            .put("match", 5)
            .put("uriChecksum", "checksum-never")
        val baseCipher = JSONObject()
            .put("id", UUID.randomUUID().toString())
            .put("type", 1)
            .put("organizationId", JSONObject.NULL)
            .put("edit", true)
            .put("viewPassword", true)
            .put("login", JSONObject().put("uris", JSONArray().put(dupFirst).put(dupSecond).put(neverUri)))

        // Editor deduplicates identical plaintext URLs into one row; adding another site must
        // preserve BOTH duplicate entries and their distinct match rules & checksums.
        val rebuilt = LocalVaultMutationSupport.buildPreservedLocalUriEntries(
            baseCipher = baseCipher,
            decryptedUriByIndex = mapOf(
                0 to "https://kept.example/login",
                1 to "https://kept.example/login",
                2 to "https://never.example",
            ),
            desiredUris = listOf("https://kept.example/login", "https://never.example", "https://added.example/signin"),
            encryptUri = { plain -> "2.enc-$plain" },
        )

        assertEquals(4, rebuilt.length())
        assertEquals("2.enc-dup-1", rebuilt.getJSONObject(0).getString("uri"))
        assertEquals(3, rebuilt.getJSONObject(0).getInt("match"))
        assertEquals("checksum-dup-1", rebuilt.getJSONObject(0).getString("uriChecksum"))

        assertEquals("2.enc-dup-2", rebuilt.getJSONObject(1).getString("uri"))
        assertEquals(5, rebuilt.getJSONObject(1).getInt("match"))
        assertEquals("checksum-dup-2", rebuilt.getJSONObject(1).getString("uriChecksum"))

        assertEquals("2.enc-never", rebuilt.getJSONObject(2).getString("uri"))
        assertEquals(5, rebuilt.getJSONObject(2).getInt("match"))
        assertEquals("checksum-never", rebuilt.getJSONObject(2).getString("uriChecksum"))

        // Newly added website uses Bitwarden default match = null (compatible with Android Autofill).
        assertEquals("2.enc-https://added.example/signin", rebuilt.getJSONObject(3).getString("uri"))
        assertTrue(rebuilt.getJSONObject(3).isNull("match"))

        val applied = StandardVaultWriteSupport.applyEncryptedEditToCipher(
            baseCipher,
            JSONObject().put("field", "replaceUris").put("value", rebuilt),
            Instant.parse("2026-12-13T10:00:00Z"),
        )
        assertEquals(5, applied.getJSONObject("login").getJSONArray("uris").getJSONObject(2).getInt("match"))
    }

    @Test
    fun locallyCreatedLoginUsesDefaultNullMatchForAutofillAndPasskeyOnlyLoginUsesPasswordField() {
        val snapshot = JSONObject().put("sync", JSONObject().put("ciphers", JSONArray()))
        val prepared = JSONObject()
            .put("name", "2.enc-name")
            .put("username", "2.enc-user")
            .put("password", "2.enc-pass")
            .put("website", JSONObject().put("uri", "2.enc-uri").put("uriChecksum", "chk"))
        val request = StandardVaultWriteSupport.toStandardCreatePayload(prepared)
        val created = LocalVaultMutationSupport.createCipherInSnapshot(snapshot, request)
        val stored = created.updatedSnapshot.getJSONObject("sync").getJSONArray("ciphers").getJSONObject(0)
        val uriEntry = stored.getJSONObject("login").getJSONArray("uris").getJSONObject(0)
        assertTrue(uriEntry.isNull("match"))

        // Android Autofill matches the newly created local login on its verified HTTPS host.
        val projected = VaultItemSummary(
            id = created.targetId.toString(),
            name = "Example",
            subtitle = "alice",
            username = "alice",
            password = "secret",
            uri = "https://example.com/sign-in",
            uris = listOf("https://example.com/sign-in"),
            uriRules = listOf(VaultUriRule(uri = "https://example.com/sign-in", matchType = null)),
            kind = VaultCategory.Logins,
        )
        val autofillMatches = AutofillCredentialMatcher.match(
            items = listOf(projected),
            webDomain = "example.com",
            packageName = "com.android.chrome",
            webScheme = "https",
        )
        assertEquals(1, autofillMatches.size)

        // Passkey-only login (no existing password) maps changePassword -> password for NativeSdk.
        val passkeyOnlyCipher = JSONObject()
            .put("type", 1)
            .put("login", JSONObject().put("password", JSONObject.NULL))
        assertFalse(LocalVaultMutationSupport.hasExistingEncryptedPassword(passkeyOnlyCipher))
        assertEquals("password", resolveLocalNativeEditField(passkeyOnlyCipher, "changePassword"))

        // Login with existing encrypted password keeps changePassword.
        val withPasswordCipher = JSONObject()
            .put("type", 1)
            .put("login", JSONObject().put("password", "2.existing-pw"))
        assertTrue(LocalVaultMutationSupport.hasExistingEncryptedPassword(withPasswordCipher))
        assertEquals("changePassword", resolveLocalNativeEditField(withPasswordCipher, "changePassword"))
    }

    @Test
    fun emptyTrashRemovesOnlyTrashedItemsPreservesActiveAndArchivedAndPersistsAcrossReload() {
        val t0 = Instant.parse("2026-12-13T10:00:00Z")
        val initial = JSONObject().put(
            "sync",
            JSONObject()
                .put("profile", JSONObject().put("email", "local@claviger.invalid"))
                .put("folders", JSONArray())
                .put("ciphers", JSONArray()),
        )
        val activeCreated = LocalVaultMutationSupport.createCipherInSnapshot(
            initial,
            JSONObject().put("type", 1).put("name", "2.active-login"),
            t0,
        )
        val archivedCreated = LocalVaultMutationSupport.createCipherInSnapshot(
            activeCreated.updatedSnapshot,
            JSONObject().put("type", 2).put("name", "2.archived-note"),
            t0.plusSeconds(1),
        )
        val trashedOneCreated = LocalVaultMutationSupport.createCipherInSnapshot(
            archivedCreated.updatedSnapshot,
            JSONObject().put("type", 1).put("name", "2.trashed-one"),
            t0.plusSeconds(2),
        )
        val trashedTwoCreated = LocalVaultMutationSupport.createCipherInSnapshot(
            trashedOneCreated.updatedSnapshot,
            JSONObject().put("type", 3).put("name", "2.trashed-two"),
            t0.plusSeconds(3),
        )

        var snapshot = LocalVaultMutationSupport.applyLifecycleInSnapshot(
            trashedTwoCreated.updatedSnapshot,
            archivedCreated.targetId,
            ItemLifecycleAction.Archive,
            t0.plusSeconds(4),
        )
        snapshot = LocalVaultMutationSupport.applyLifecycleInSnapshot(
            snapshot,
            trashedOneCreated.targetId,
            ItemLifecycleAction.Trash,
            t0.plusSeconds(5),
        )
        snapshot = LocalVaultMutationSupport.applyLifecycleInSnapshot(
            snapshot,
            trashedTwoCreated.targetId,
            ItemLifecycleAction.Trash,
            t0.plusSeconds(6),
        )

        // Targeted Empty Trash deletes ONLY the confirmed ID set (leaves newly trashed items untouched).
        val partialEmpty = LocalVaultMutationSupport.emptyTrashInSnapshot(
            snapshot,
            targetIds = setOf(trashedOneCreated.targetId.toString()),
        )
        assertEquals(listOf(trashedOneCreated.targetId.toString()), partialEmpty.removedIds)
        assertEquals(3, partialEmpty.snapshot.getJSONObject("sync").getJSONArray("ciphers").length())

        val emptied = LocalVaultMutationSupport.emptyTrashInSnapshot(snapshot)
        assertEquals(
            setOf(trashedOneCreated.targetId.toString(), trashedTwoCreated.targetId.toString()),
            emptied.removedIds.toSet(),
        )

        // Persist to an encrypted local .claviger file and reload offline.
        val reopened = reopen(emptied.snapshot)
        val remaining = reopened.getJSONObject("sync").getJSONArray("ciphers")
        assertEquals(2, remaining.length())
        val byId = (0 until remaining.length())
            .map { remaining.getJSONObject(it) }
            .associateBy { it.getString("id") }

        val activeAfter = byId[activeCreated.targetId.toString()]
        assertNotNull("Active item must remain untouched after Empty Trash", activeAfter)
        assertEquals(JSONObject.NULL, VaultClient.field(activeAfter!!, "deletedDate"))
        assertEquals(JSONObject.NULL, VaultClient.field(activeAfter, "archivedDate"))

        val archivedAfter = byId[archivedCreated.targetId.toString()]
        assertNotNull("Archived item must remain untouched after Empty Trash", archivedAfter)
        assertEquals(JSONObject.NULL, VaultClient.field(archivedAfter!!, "deletedDate"))
        assertNotEquals(JSONObject.NULL, VaultClient.field(archivedAfter, "archivedDate"))

        // Second Empty Trash call when Trash is already empty is a clean no-op.
        val noop = LocalVaultMutationSupport.emptyTrashInSnapshot(reopened)
        assertTrue("Empty Trash on empty Trash must remove zero items", noop.removedIds.isEmpty())
        assertEquals(2, noop.snapshot.getJSONObject("sync").getJSONArray("ciphers").length())
    }

    private fun cipher(snapshot: JSONObject, key: String = "ciphers") =
        snapshot.getJSONObject("sync").getJSONArray(key).getJSONObject(0)

    private fun reopen(snapshot: JSONObject): JSONObject {
        val dir = Files.createTempDirectory("claviger-local-mutation-test").toFile()
        try {
            val file = dir.resolve("vault.claviger")
            val derive: (String, String, LocalVaultKdf) -> DerivedLocalKeys = { _, _, _ ->
                DerivedLocalKeys(ByteArray(32) { 7 }, Base64.getEncoder().encodeToString(ByteArray(32) { 13 }))
            }
            LocalVaultMutationSupport.sealAndWriteLocalVault(snapshot, "test-only", file, keyDeriver = derive)
            val envelope = LocalVaultImport.parseEnvelope(file.readBytes())
            return LocalVaultImport.decryptEnvelope(envelope, "test-only", keyDeriver = derive).use {
                JSONObject().put("sync", JSONObject(it.plaintextJson))
            }
        } finally {
            dir.deleteRecursively()
        }
    }
}
