package dev.claviger.android

import org.json.JSONException
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.GeneralSecurityException
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

internal data class LocalVaultKdf(
    val type: Int,
    val iterations: Int,
    val memory: Int? = null,
    val parallelism: Int? = null,
) {
    fun toJsonObject(): JSONObject = JSONObject().apply {
        put("type", type)
        put("iterations", iterations)
        if (memory != null) put("memory", memory)
        if (parallelism != null) put("parallelism", parallelism)
    }
}

internal data class LocalVaultEnvelopeData(
    val magic: String,
    val version: Int,
    val kdf: LocalVaultKdf,
    val salt: String,
    val iv: String,
    val ciphertext: String,
    val hasKeyfile: Boolean = false,
) {
    /**
     * Canonical AAD matching apple/ClavigerCore/LocalVaultEnvelope.swift byte-for-byte.
     */
    fun canonicalAAD(): ByteArray {
        val mem = kdf.memory?.toString().orEmpty()
        val par = kdf.parallelism?.toString().orEmpty()
        val kf = if (hasKeyfile) "\u0000kf1" else ""
        val header = "${LocalVaultImport.MAGIC}\u0000v$version\u0000${kdf.type}:${kdf.iterations}:$mem:$par\u0000$salt\u0000$iv$kf"
        return header.toByteArray(Charsets.UTF_8)
    }
}

internal data class DerivedLocalKeys(
    val envelopeKeyBytes: ByteArray,
    val masterKeyB64: String,
)

internal class DecryptedLocalEnvelope(
    private var plaintextChars: CharArray,
    val effectiveSaltHex: String,
    val kdf: LocalVaultKdf,
    private var masterKeyChars: CharArray,
    val requiresKeyfile: Boolean,
) : AutoCloseable {
    constructor(
        plaintextJson: String,
        effectiveSaltHex: String,
        kdf: LocalVaultKdf,
        masterKeyB64: String,
    ) : this(
        plaintextChars = plaintextJson.toCharArray(),
        effectiveSaltHex = effectiveSaltHex,
        kdf = kdf,
        masterKeyChars = masterKeyB64.toCharArray(),
        requiresKeyfile = false,
    )

    val plaintextJson: String
        get() = String(plaintextChars)

    val masterKeyB64: String
        get() = String(masterKeyChars)

    fun zeroize() {
        plaintextChars.fill('\u0000')
        masterKeyChars.fill('\u0000')
    }

    override fun close() {
        zeroize()
    }
}

internal data class PendingLocalVault(
    val fileName: String,
    val server: String,
    val email: String,
    val snapshot: JSONObject? = null,
    val encryptedEnvelope: LocalVaultEnvelopeData? = null,
    val keyfileBytes: ByteArray? = null,
    val keyfileName: String? = null,
) {
    val isEncryptedEnvelope: Boolean
        get() = encryptedEnvelope != null

    val requiresKeyfile: Boolean
        get() = encryptedEnvelope?.hasKeyfile == true
}

internal object LocalVaultImport {
    const val MAX_LOCAL_VAULT_BYTES = 32 * 1024 * 1024
    // Base64 expands AES-GCM ciphertext (plaintext + 16-byte tag) by 4/3 plus the JSON envelope
    // header (~300 bytes). Cap serialized local `sync` bytes so committed writes always export
    // within MAX_LOCAL_VAULT_BYTES.
    const val MAX_LOCAL_SYNC_PLAINTEXT_BYTES = ((MAX_LOCAL_VAULT_BYTES - 4096) / 4) * 3
    const val DEFAULT_LOCAL_ORIGIN = "local://vault"
    const val MAGIC = "CLAVIGER_VAULT"
    const val EXPECTED_VERSION = 1
    private val APPLE_VAULT_MAGIC = MAGIC.toByteArray(Charsets.US_ASCII)
    private const val KEYFILE_REQUIRED = "localKeyfileRequired"
    const val KEYFILE_READ_ONLY = "Keyfile-protected vaults are read-only on Android. Editing and export are unavailable."

    @JvmStatic
    fun requiresKeyfile(snapshot: JSONObject): Boolean =
        snapshot.has(KEYFILE_REQUIRED) && snapshot.opt(KEYFILE_REQUIRED) != false

    @JvmStatic
    fun requireWritableSnapshot(snapshot: JSONObject) {
        if (requiresKeyfile(snapshot)) throw SecurityException(KEYFILE_READ_ONLY)
    }

    @JvmStatic
    fun requireLocalExportableSize(snapshot: JSONObject) {
        if (!VaultClient.isLocalOrigin(snapshot.optString("server", ""))) return
        val sync = snapshot.optJSONObject("sync") ?: return
        val syncBytes = sync.toString().toByteArray(Charsets.UTF_8).size
        if (syncBytes > MAX_LOCAL_SYNC_PLAINTEXT_BYTES) {
            throw IllegalStateException("Local vault exceeds the maximum exportable backup size.")
        }
    }

    private fun decodeUtf8StripBom(rawBytes: ByteArray): String {
        val offset = if (
            rawBytes.size >= 3 &&
            rawBytes[0] == 0xEF.toByte() &&
            rawBytes[1] == 0xBB.toByte() &&
            rawBytes[2] == 0xBF.toByte()
        ) 3 else 0
        return String(rawBytes, offset, rawBytes.size - offset, Charsets.UTF_8)
            .trimStart { it.isWhitespace() || it == '\uFEFF' }
    }

    fun isAppleEncryptedVault(rawBytes: ByteArray): Boolean {
        if (hasRawMagicPrefix(rawBytes)) return true
        val text = decodeUtf8StripBom(rawBytes)
        if (!text.startsWith("{")) return false
        return extractJsonString(text, "magic") == MAGIC
    }

    private fun hasRawMagicPrefix(rawBytes: ByteArray): Boolean {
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

    private fun formatSizeLimit(maxBytes: Int): String =
        if (maxBytes >= 1024 * 1024) "${maxBytes / (1024 * 1024)} MB" else "$maxBytes bytes"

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
            throw IllegalArgumentException("Local vault file exceeds ${formatSizeLimit(maxBytes)} limit.")
        }
        return out.toByteArray()
    }

    fun parseEnvelope(rawBytes: ByteArray): LocalVaultEnvelopeData {
        val text = decodeUtf8StripBom(rawBytes).trimEnd()
        if (!text.startsWith("{")) {
            throw IllegalArgumentException(
                "Invalid CLAVIGER_VAULT envelope format. Expected a JSON AES-GCM vault envelope.",
            )
        }
        val magic = extractJsonString(text, "magic")
        val version = extractJsonInt(text, "version")
        val salt = extractJsonString(text, "salt")
        val iv = extractJsonString(text, "iv")
        val ciphertext = extractJsonString(text, "ciphertext")
        val hasKeyfile = extractJsonBoolean(text, "hasKeyfile") ?: false
        val kdfBlock = extractJsonObject(text, "kdf")
            ?: throw IllegalArgumentException("Invalid CLAVIGER_VAULT envelope: missing kdf.")
        val kdfType = extractJsonInt(kdfBlock, "type")
            ?: throw IllegalArgumentException("Invalid CLAVIGER_VAULT envelope: missing kdf.type.")
        val kdfIterations = extractJsonInt(kdfBlock, "iterations")
            ?: throw IllegalArgumentException("Invalid CLAVIGER_VAULT envelope: missing kdf.iterations.")
        val kdfMemory = extractJsonInt(kdfBlock, "memory")
        val kdfParallelism = extractJsonInt(kdfBlock, "parallelism")

        if (magic != MAGIC || version != EXPECTED_VERSION) {
            throw IllegalArgumentException("Unsupported CLAVIGER_VAULT version.")
        }
        if (kdfType !in 0..1 || kdfIterations !in 1..2_000_000) {
            throw IllegalArgumentException("Invalid CLAVIGER_VAULT KDF parameters.")
        }
        if (kdfMemory != null && kdfMemory !in 1..1024) {
            throw IllegalArgumentException("Invalid CLAVIGER_VAULT KDF memory parameter.")
        }
        if (kdfParallelism != null && kdfParallelism !in 1..16) {
            throw IllegalArgumentException("Invalid CLAVIGER_VAULT KDF parallelism parameter.")
        }
        if (salt.isNullOrBlank() || iv.isNullOrBlank() || ciphertext.isNullOrBlank()) {
            throw IllegalArgumentException("Invalid CLAVIGER_VAULT envelope: missing encrypted payload fields.")
        }
        val saltBytes = decodeBase64Strict(salt)
            ?: throw IllegalArgumentException("Invalid CLAVIGER_VAULT envelope: malformed salt.")
        val ivBytes = decodeBase64Strict(iv)
            ?: throw IllegalArgumentException("Invalid CLAVIGER_VAULT envelope: malformed iv.")
        val ctBytes = decodeBase64Strict(ciphertext)
            ?: throw IllegalArgumentException("Invalid CLAVIGER_VAULT envelope: malformed ciphertext.")
        if (saltBytes.size != 32 || ivBytes.size != 12 || ctBytes.size < 16) {
            throw IllegalArgumentException("Invalid CLAVIGER_VAULT envelope: invalid cryptographic parameter length.")
        }
        return LocalVaultEnvelopeData(
            magic = magic,
            version = version,
            kdf = LocalVaultKdf(
                type = kdfType,
                iterations = kdfIterations,
                memory = kdfMemory,
                parallelism = kdfParallelism,
            ),
            salt = salt,
            iv = iv,
            ciphertext = ciphertext,
            hasKeyfile = hasKeyfile,
        )
    }

    fun effectiveSaltB64(saltB64: String, keyfileData: ByteArray?): String {
        if (keyfileData == null) return saltB64
        val saltBytes = decodeBase64Strict(saltB64)
            ?: throw IllegalArgumentException("Invalid CLAVIGER_VAULT salt.")
        if (saltBytes.size != 32) {
            throw IllegalArgumentException("Invalid CLAVIGER_VAULT salt.")
        }
        val kfDigest = MessageDigest.getInstance("SHA-256").apply {
            update("claviger-keyfile-v1\u0000".toByteArray(Charsets.UTF_8))
            update(keyfileData)
        }.digest()
        val mixed = MessageDigest.getInstance("SHA-256").apply {
            update(saltBytes)
            update(kfDigest)
        }.digest()
        return Base64.getEncoder().encodeToString(mixed)
    }

    fun decodeSaltHex(saltB64: String): String {
        val bytes = decodeBase64Strict(saltB64)
            ?: throw IllegalArgumentException("Invalid CLAVIGER_VAULT salt.")
        return bytes.joinToString("") { "%02x".format(it) }
    }

    fun deriveLocalKeysViaNativeSdk(
        masterPassword: String,
        effectiveSaltB64: String,
        kdf: LocalVaultKdf,
    ): DerivedLocalKeys {
        val request = JSONObject()
            .put("op", "derive-local-keys")
            .put("password", masterPassword)
            .put("salt", effectiveSaltB64)
            .put("kdf", kdf.toJsonObject())
        val response = NativeSdk.execute(request, null) as? JSONObject
            ?: throw IllegalStateException("Vault engine returned an unexpected local key response.")
        val envelopeKeyB64 = response.optString("envelopeKey", "")
        val masterKeyB64 = response.optString("masterKey", "")
        val envelopeKeyBytes = decodeBase64Strict(envelopeKeyB64)
            ?: throw IllegalStateException("Vault engine returned an invalid envelope key.")
        if (envelopeKeyBytes.size != 32 || masterKeyB64.isBlank()) {
            envelopeKeyBytes.fill(0)
            throw IllegalStateException("Vault engine returned invalid local key material.")
        }
        return DerivedLocalKeys(
            envelopeKeyBytes = envelopeKeyBytes,
            masterKeyB64 = masterKeyB64,
        )
    }

    fun decryptEnvelope(
        envelope: LocalVaultEnvelopeData,
        masterPassword: String,
        keyfileData: ByteArray? = null,
        keyDeriver: (password: String, effectiveSaltB64: String, kdf: LocalVaultKdf) -> DerivedLocalKeys =
            ::deriveLocalKeysViaNativeSdk,
    ): DecryptedLocalEnvelope {
        if (masterPassword.isEmpty()) {
            throw IllegalArgumentException("Enter your master password.")
        }
        if (envelope.hasKeyfile && keyfileData == null) {
            throw IllegalArgumentException("This CLAVIGER_VAULT file requires its keyfile to unlock.")
        }
        val effectiveSalt = effectiveSaltB64(envelope.salt, keyfileData)
        val effectiveSaltHex = decodeSaltHex(effectiveSalt)
        val derived = keyDeriver(masterPassword, effectiveSalt, envelope.kdf)
        val ivBytes = decodeBase64Strict(envelope.iv)
            ?: throw IllegalArgumentException("Invalid CLAVIGER_VAULT envelope IV.")
        val combinedCiphertext = decodeBase64Strict(envelope.ciphertext)
            ?: throw IllegalArgumentException("Invalid CLAVIGER_VAULT envelope ciphertext.")
        if (ivBytes.size != 12 || combinedCiphertext.size < 16) {
            derived.envelopeKeyBytes.fill(0)
            throw IllegalArgumentException("Invalid CLAVIGER_VAULT envelope ciphertext.")
        }
        val plaintextBytes = try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.DECRYPT_MODE,
                SecretKeySpec(derived.envelopeKeyBytes, "AES"),
                GCMParameterSpec(128, ivBytes),
            )
            cipher.updateAAD(envelope.canonicalAAD())
            cipher.doFinal(combinedCiphertext)
        } catch (_: GeneralSecurityException) {
            throw IllegalArgumentException("The master password was not accepted for this local vault.")
        } finally {
            derived.envelopeKeyBytes.fill(0)
        }
        val plaintextChars = try {
            Charsets.UTF_8.decode(java.nio.ByteBuffer.wrap(plaintextBytes)).let { cb ->
                val chars = CharArray(cb.remaining())
                cb.get(chars)
                if (cb.hasArray()) cb.array().fill('\u0000')
                chars
            }
        } finally {
            plaintextBytes.fill(0)
        }
        return DecryptedLocalEnvelope(
            plaintextChars = plaintextChars,
            effectiveSaltHex = effectiveSaltHex,
            kdf = envelope.kdf,
            masterKeyChars = derived.masterKeyB64.toCharArray(),
            requiresKeyfile = envelope.hasKeyfile,
        )
    }

    /**
     * Seals a plaintext local vault JSON payload into a canonical `CLAVIGER_VAULT` v1
     * AES-256-GCM envelope byte-for-byte compatible with `apple/ClavigerCore/LocalVaultEnvelope.swift`.
     */
    fun sealEnvelope(
        plaintextJson: String,
        masterPassword: String,
        kdf: LocalVaultKdf,
        saltB64: String? = null,
        keyfileData: ByteArray? = null,
        keyDeriver: (password: String, effectiveSaltB64: String, kdf: LocalVaultKdf) -> DerivedLocalKeys =
            ::deriveLocalKeysViaNativeSdk,
    ): ByteArray {
        if (masterPassword.isEmpty()) {
            throw IllegalArgumentException("Master password is required to seal local vault.")
        }
        val rng = SecureRandom()
        val finalSaltB64 = if (!saltB64.isNullOrBlank()) {
            val decoded = decodeBase64Strict(saltB64)
                ?: throw IllegalArgumentException("Invalid CLAVIGER_VAULT salt.")
            if (decoded.size != 32) {
                throw IllegalArgumentException("Invalid CLAVIGER_VAULT salt.")
            }
            saltB64.trim()
        } else {
            ByteArray(32).also { rng.nextBytes(it) }.let { Base64.getEncoder().encodeToString(it) }
        }
        val effectiveSalt = effectiveSaltB64(finalSaltB64, keyfileData)
        val derived = keyDeriver(masterPassword, effectiveSalt, kdf)
        return try {
            sealEnvelopeWithKey(plaintextJson, kdf, finalSaltB64, keyfileData != null, derived.envelopeKeyBytes)
        } finally {
            derived.envelopeKeyBytes.fill(0)
        }
    }

    /** Uses an already-derived envelope key. The caller owns and clears the key bytes. */
    internal fun sealEnvelopeWithKey(
        plaintextJson: String,
        kdf: LocalVaultKdf,
        saltB64: String,
        hasKeyfile: Boolean,
        envelopeKey: ByteArray,
    ): ByteArray {
        require(envelopeKey.size == 32) { "Invalid local vault envelope key length." }
        val ivBytes = ByteArray(12).also { SecureRandom().nextBytes(it) }
        val ivB64 = Base64.getEncoder().encodeToString(ivBytes)
        val draftEnvelope = LocalVaultEnvelopeData(
            magic = MAGIC,
            version = EXPECTED_VERSION,
            kdf = kdf,
            salt = saltB64,
            iv = ivB64,
            ciphertext = "",
            hasKeyfile = hasKeyfile,
        )
        val plaintextBytes = plaintextJson.toByteArray(Charsets.UTF_8)
        val combinedCiphertext = try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(
                Cipher.ENCRYPT_MODE,
                SecretKeySpec(envelopeKey, "AES"),
                GCMParameterSpec(128, ivBytes),
            )
            cipher.updateAAD(draftEnvelope.canonicalAAD())
            cipher.doFinal(plaintextBytes)
        } finally {
            plaintextBytes.fill(0)
        }
        val ctB64 = Base64.getEncoder().encodeToString(combinedCiphertext)
        require(saltB64.isNotEmpty() && saltB64.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '+' || it == '/' || it == '=' }) {
            "Invalid CLAVIGER_VAULT salt."
        }
        // Serialize canonical JSON directly so Base64 '/' characters are never escaped as '\/',
        // matching Apple/Rust/Web envelopes and keeping envelope sizes exact.
        val sb = StringBuilder(ctB64.length + 256)
        sb.append("{\"magic\":\"").append(MAGIC)
            .append("\",\"version\":").append(EXPECTED_VERSION)
            .append(",\"kdf\":{\"type\":").append(kdf.type)
            .append(",\"iterations\":").append(kdf.iterations)
        if (kdf.memory != null) sb.append(",\"memory\":").append(kdf.memory)
        if (kdf.parallelism != null) sb.append(",\"parallelism\":").append(kdf.parallelism)
        sb.append("},\"salt\":\"").append(saltB64)
            .append("\",\"iv\":\"").append(ivB64)
            .append("\",\"ciphertext\":\"").append(ctB64).append('"')
        if (hasKeyfile) {
            sb.append(",\"hasKeyfile\":true")
        }
        sb.append('}')
        return sb.toString().toByteArray(Charsets.UTF_8)
    }

    /**
     * Atomically writes sealed `.claviger` envelope bytes to [targetFile] with owner-only
     * `0600` permissions, `fsync`, and atomic rename so crashes never leave a truncated vault.
     */
    fun writeEnvelopeAtomic0600(targetFile: File, envelopeBytes: ByteArray) {
        val parent = targetFile.parentFile
        if (parent != null && !parent.exists()) {
            parent.mkdirs()
        }
        val tmp = File(parent, ".${targetFile.name}.${System.nanoTime()}.tmp")
        try {
            FileOutputStream(tmp).use { out ->
                out.write(envelopeBytes)
                out.flush()
                out.fd.sync()
            }
            applyOwnerOnlyPermissions(tmp)
            try {
                Files.move(
                    tmp.toPath(),
                    targetFile.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
            } catch (_: Exception) {
                Files.move(
                    tmp.toPath(),
                    targetFile.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                )
            }
            applyOwnerOnlyPermissions(targetFile)
        } catch (error: Exception) {
            tmp.delete()
            throw error
        }
    }

    private fun applyOwnerOnlyPermissions(file: File) {
        runCatching {
            file.setReadable(false, false)
            file.setWritable(false, false)
            file.setExecutable(false, false)
            file.setReadable(true, true)
            file.setWritable(true, true)
        }
        runCatching {
            android.system.Os.chmod(file.absolutePath, 0x180) // 0600 octal
        }
    }

    /**
     * Converts a decrypted CLAVIGER_VAULT plaintext payload (either a raw Bitwarden/Claviger
     * sync payload with `profile`/`ciphers` or a pre-wrapped snapshot) into the snapshot JSON
     * structure expected by [VaultClient.unlock].
     */
    fun buildSnapshotFromDecryptedEnvelope(
        decrypted: DecryptedLocalEnvelope,
        serverOrigin: String = DEFAULT_LOCAL_ORIGIN,
    ): JSONObject {
        val payload = try {
            JSONObject(decrypted.plaintextJson)
        } catch (_: JSONException) {
            throw IllegalArgumentException("Decrypted local vault payload is not valid JSON.")
        }
        val snapshot = buildEnvelopeSnapshot(payload, decrypted, serverOrigin)
        // The authenticated envelope, not its inner payload or the pending UI state,
        // is the authority on keyfile protection. Never downgrade an existing marker.
        if (decrypted.requiresKeyfile) snapshot.put(KEYFILE_REQUIRED, true)
        return snapshot
    }

    private fun buildEnvelopeSnapshot(
        payload: JSONObject,
        decrypted: DecryptedLocalEnvelope,
        serverOrigin: String,
    ): JSONObject {
        if (payload.optJSONObject("sync") != null && payload.optString("wrappedKey", "").isNotBlank()) {
            if (payload.optString("server", "").isBlank()) {
                payload.put("server", serverOrigin)
            }
            if (payload.optBoolean("emailSaltedKey", false)) {
                payload.remove("localSaltHex")
            } else if (payload.optString("localSaltHex", "").isBlank()) {
                payload.put("localSaltHex", decrypted.effectiveSaltHex)
            }
            if (payload.optJSONObject("kdf") == null) {
                payload.put("kdf", decrypted.kdf.toJsonObject())
            }
            return payload
        }
        val profile = VaultClient.field(payload, "profile") as? JSONObject
        if (profile == null) {
            // HarmonyOS / portable plaintext-inner CLAVIGER_VAULT format (ciphers array without Bitwarden profile.key)
            val ciphers = VaultClient.field(payload, "ciphers") as? org.json.JSONArray
                ?: throw IllegalArgumentException("Decrypted local vault is missing profile metadata.")
            val folders = VaultClient.field(payload, "folders") as? org.json.JSONArray ?: org.json.JSONArray()
            return JSONObject()
                .put("server", serverOrigin)
                .put("email", "local@claviger")
                .put("account", "00000000-0000-0000-0000-000000000000")
                .put("kdf", decrypted.kdf.toJsonObject())
                .put("wrappedKey", "")
                .put("plaintextInnerVault", true)
                .put("localSaltHex", decrypted.effectiveSaltHex)
                .put("sync", JSONObject().put("ciphers", ciphers).put("folders", folders))
        }
        val email = (VaultClient.field(profile, "email") as? String)?.trim()?.lowercase().orEmpty()
        val account = (VaultClient.field(profile, "id") as? String)?.trim().orEmpty()
        val wrappedKey = (VaultClient.field(profile, "key") as? String)?.trim().orEmpty()
        if (email.isBlank() || account.isBlank()) {
            throw IllegalArgumentException("Decrypted local vault profile is incomplete.")
        }
        return JSONObject()
            .put("server", serverOrigin)
            .put("email", email)
            .put("account", account)
            .put("kdf", decrypted.kdf.toJsonObject())
            .put("wrappedKey", wrappedKey)
            .put("plaintextInnerVault", wrappedKey.isBlank())
            .put("localSaltHex", decrypted.effectiveSaltHex)
            .put("sync", payload)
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
            throw IllegalArgumentException("Local vault file exceeds ${formatSizeLimit(maxBytes)} limit.")
        }
        if (isAppleEncryptedVault(rawBytes)) {
            val envelope = parseEnvelope(rawBytes)
            return PendingLocalVault(
                fileName = displayName.ifBlank { "vault-backup.claviger" },
                server = DEFAULT_LOCAL_ORIGIN,
                email = "",
                snapshot = null,
                encryptedEnvelope = envelope,
            )
        }
        val snapshot = try {
            JSONObject(decodeUtf8StripBom(rawBytes))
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
            encryptedEnvelope = null,
        )
    }

    fun matchesCredentials(
        pending: PendingLocalVault,
        serverUrl: String,
        email: String,
    ): Boolean {
        val serverMatches = serverUrl.isBlank() || pending.server.equals(serverUrl.trim(), ignoreCase = true)
        val emailMatches = pending.email.isBlank() || email.isBlank() || pending.email.equals(email.trim(), ignoreCase = true)
        return serverMatches && emailMatches
    }

    private fun decodeBase64Strict(value: String): ByteArray? =
        runCatching { Base64.getDecoder().decode(value.trim()) }.getOrNull()

    /**
     * Linear O(n) RFC 8259 JSON string field extractor supporting full escape sequences
     * (`\"`, `\\`, `\/`, `\b`, `\f`, `\n`, `\r`, `\t`, `\uXXXX`) without regex backtracking
     * on multi-megabyte Base64 ciphertext fields up to [MAX_LOCAL_VAULT_BYTES].
     */
    internal fun extractJsonString(json: String, key: String): String? {
        val keyRegex = Regex(""""${Regex.escape(key)}"\s*:\s*"""")
        val match = keyRegex.find(json) ?: return null
        val sb = StringBuilder()
        var i = match.range.last + 1
        while (i < json.length) {
            val ch = json[i]
            if (ch == '\\' && i + 1 < json.length) {
                val next = json[i + 1]
                when (next) {
                    '"' -> { sb.append('"'); i += 2 }
                    '\\' -> { sb.append('\\'); i += 2 }
                    '/' -> { sb.append('/'); i += 2 }
                    'b' -> { sb.append('\b'); i += 2 }
                    'f' -> { sb.append('\u000C'); i += 2 }
                    'n' -> { sb.append('\n'); i += 2 }
                    'r' -> { sb.append('\r'); i += 2 }
                    't' -> { sb.append('\t'); i += 2 }
                    'u' -> {
                        if (i + 5 >= json.length) return null
                        val code = json.substring(i + 2, i + 6).toIntOrNull(16) ?: return null
                        sb.append(code.toChar())
                        i += 6
                    }
                    else -> { sb.append(next); i += 2 }
                }
            } else if (ch == '"') {
                return sb.toString()
            } else {
                sb.append(ch)
                i += 1
            }
        }
        return null
    }

    private fun extractJsonInt(json: String, key: String): Int? {
        val regex = Regex(""""${Regex.escape(key)}"\s*:\s*(-?\d+)""")
        return regex.find(json)?.groupValues?.get(1)?.toIntOrNull()
    }

    private fun extractJsonBoolean(json: String, key: String): Boolean? {
        val regex = Regex(""""${Regex.escape(key)}"\s*:\s*(true|false)""")
        return regex.find(json)?.groupValues?.get(1)?.toBooleanStrictOrNull()
    }

    /** Quote- and escape-aware JSON object extractor (ignores `{`/`}` inside string literals). */
    internal fun extractJsonObject(json: String, key: String): String? {
        val regex = Regex(""""${Regex.escape(key)}"\s*:\s*\{""")
        val match = regex.find(json) ?: return null
        var depth = 0
        var inString = false
        var escaped = false
        val start = match.range.last
        for (i in start until json.length) {
            val ch = json[i]
            if (inString) {
                if (escaped) {
                    escaped = false
                } else if (ch == '\\') {
                    escaped = true
                } else if (ch == '"') {
                    inString = false
                }
            } else {
                when (ch) {
                    '"' -> inString = true
                    '{' -> depth += 1
                    '}' -> {
                        depth -= 1
                        if (depth == 0) return json.substring(start, i + 1)
                    }
                }
            }
        }
        return null
    }
}
