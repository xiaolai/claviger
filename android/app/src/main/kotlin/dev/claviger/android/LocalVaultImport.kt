package dev.claviger.android

import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.InputStream

internal data class PendingLocalVault(
    val fileName: String,
    val server: String,
    val email: String,
    val snapshot: JSONObject,
)

internal object LocalVaultImport {
    const val MAX_LOCAL_VAULT_BYTES = 8 * 1024 * 1024
    const val DEFAULT_LOCAL_ORIGIN = "local://vault"
    private val APPLE_VAULT_MAGIC = "CLAVIGER_VAULT".toByteArray(Charsets.US_ASCII)

    fun isAppleEncryptedVault(rawBytes: ByteArray): Boolean {
        if (rawBytes.size < APPLE_VAULT_MAGIC.size) return false
        for (i in APPLE_VAULT_MAGIC.indices) {
            if (rawBytes[i] != APPLE_VAULT_MAGIC[i]) return false
        }
        return true
    }

    internal data class SnapshotMetadata(
        val hasSync: Boolean,
        val wrappedKey: String,
        val server: String,
        val email: String,
    )

    fun readBoundedBytes(
        stream: InputStream,
        maxBytes: Int = MAX_LOCAL_VAULT_BYTES,
    ): ByteArray {
        val cap = maxBytes + 1
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        var total = 0
        while (total < cap) {
            val toRead = minOf(buffer.size, cap - total)
            val read = stream.read(buffer, 0, toRead)
            if (read <= 0) break
            out.write(buffer, 0, read)
            total += read
        }
        if (total > maxBytes) {
            throw IllegalArgumentException("Local vault file exceeds 8 MB limit.")
        }
        return out.toByteArray()
    }

    fun parseAndValidate(
        rawBytes: ByteArray,
        displayName: String,
        maxBytes: Int = MAX_LOCAL_VAULT_BYTES,
        metadataExtractor: (JSONObject) -> SnapshotMetadata = { snapshot ->
            SnapshotMetadata(
                hasSync = snapshot.optJSONObject("sync") != null,
                wrappedKey = snapshot.optString("wrappedKey", "").orEmpty(),
                server = snapshot.optString("server", "").orEmpty(),
                email = snapshot.optString("email", "").orEmpty(),
            )
        },
    ): PendingLocalVault {
        if (rawBytes.size > maxBytes) {
            throw IllegalArgumentException("Local vault file exceeds 8 MB limit.")
        }
        if (isAppleEncryptedVault(rawBytes)) {
            throw IllegalArgumentException(
                "Apple CLAVIGER_VAULT AES-GCM backup files are not yet supported on Android. " +
                    "Export a Claviger JSON vault snapshot instead.",
            )
        }
        val snapshot = try {
            JSONObject(String(rawBytes, Charsets.UTF_8))
        } catch (_: JSONException) {
            throw IllegalArgumentException("Selected file is not a valid Claviger vault snapshot.")
        }
        val meta = metadataExtractor(snapshot)
        if (!meta.hasSync || meta.wrappedKey.isBlank()) {
            throw IllegalArgumentException("Selected file is not a valid Claviger vault snapshot.")
        }
        val rawServer = meta.server.trim()
        val normalizedServer = rawServer.ifEmpty { DEFAULT_LOCAL_ORIGIN }
        VaultClient.snapshotOrigin(normalizedServer)
        if (rawServer.isEmpty()) {
            snapshot.put("server", normalizedServer)
        }
        return PendingLocalVault(
            fileName = displayName.ifBlank { "vault-backup.dat" },
            server = normalizedServer,
            email = meta.email.trim(),
            snapshot = snapshot,
        )
    }

    fun matchesCredentials(
        pending: PendingLocalVault,
        serverUrl: String,
        email: String,
    ): Boolean {
        val serverMatches = serverUrl.isBlank() || pending.server.equals(serverUrl.trim(), ignoreCase = true)
        val emailMatches = email.isBlank() || pending.email.equals(email.trim(), ignoreCase = true)
        return serverMatches && emailMatches
    }
}
