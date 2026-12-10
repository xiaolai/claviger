package dev.claviger.android

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Test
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
}
