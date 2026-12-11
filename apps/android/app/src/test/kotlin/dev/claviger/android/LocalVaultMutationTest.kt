package dev.claviger.android

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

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
}
