package dev.claviger.android

import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64
import java.util.UUID

internal object LocalVaultCreate {
    const val DEFAULT_FILE_NAME = "Claviger Vault.claviger"

    fun createEncryptedBytes(
        masterPassword: String,
        createKeyMaterial: (JSONObject) -> JSONObject = { NativeSdk.execute(it, null) as JSONObject },
    ): ByteArray {
        require(masterPassword.isNotBlank()) { "Enter a master password for your vault." }
        // Use the same Argon2id parameters and empty sync structure as Apple.
        val kdf = LocalVaultKdf(type = 1, iterations = 3, memory = 64, parallelism = 4)
        val material = createKeyMaterial(
            JSONObject().put("op", "create-local-vault").put("password", masterPassword)
                .put("kdf", kdf.toJsonObject()),
        )
        val salt = material.getString("salt")
        require(Base64.getDecoder().decode(salt).size == 32) { "Invalid local vault salt length." }
        val profile = JSONObject()
            .put("id", UUID.randomUUID().toString())
            .put("email", "local@claviger.invalid")
            .put("key", material.getString("wrappedKey"))
            .put("securityStamp", UUID.randomUUID().toString())
            .put("organizations", JSONArray())
        val payload = JSONObject()
            .put("profile", profile)
            .put("folders", JSONArray())
            .put("collections", JSONArray())
            .put("ciphers", JSONArray())
            .put("policies", JSONArray())
            .put("localAttachments", JSONObject())
        val envelopeKey = Base64.getDecoder().decode(material.getString("envelopeKey"))
        return try {
            LocalVaultImport.sealEnvelopeWithKey(payload.toString(), kdf, salt, false, envelopeKey)
        } finally {
            envelopeKey.fill(0)
        }
    }
}
