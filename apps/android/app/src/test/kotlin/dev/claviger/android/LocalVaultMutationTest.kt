package dev.claviger.android

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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
