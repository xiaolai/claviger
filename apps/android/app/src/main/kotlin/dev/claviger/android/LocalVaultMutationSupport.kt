package dev.claviger.android

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.time.Instant
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.UUID

internal data class LocalSnapshotMutation(
    val updatedSnapshot: JSONObject,
    val targetId: UUID,
)

/**
 * Pure-Kotlin R/W mutation and atomic `0600` persistence helpers for standalone
 * `.claviger` local vault snapshots (ciphers, lifecycle, folders, and envelope export).
 */
internal object LocalVaultMutationSupport {

    fun createCipherInSnapshot(
        snapshot: JSONObject,
        standardCipherBody: JSONObject,
        now: Instant = Instant.now(),
    ): LocalSnapshotMutation {
        val copy = JSONObject(snapshot.toString())
        val sync = copy.getJSONObject("sync")
        val ciphers = when (val existing = VaultClient.field(sync, "ciphers")) {
            is JSONArray -> existing
            JSONObject.NULL -> JSONArray().also {
                sync.remove("Ciphers")
                sync.put("ciphers", it)
            }
            else -> error("Local vault has an invalid cipher list.")
        }
        val timestamp = DateTimeFormatter.ISO_INSTANT.format(now)
        val newId = UUID.randomUUID()
        val stored = JSONObject(standardCipherBody.toString()).apply {
            remove("lastKnownRevisionDate")
            put("id", newId.toString())
            if (!has("organizationId")) put("organizationId", JSONObject.NULL)
            put("edit", true)
            put("viewPassword", true)
            put("permissions", JSONObject().put("delete", true).put("restore", true))
            put("archivedDate", JSONObject.NULL)
            put("deletedDate", JSONObject.NULL)
            put("creationDate", timestamp)
            put("revisionDate", timestamp)
        }
        ciphers.put(stored)
        return LocalSnapshotMutation(copy, newId)
    }

    fun updateCipherInSnapshot(
        snapshot: JSONObject,
        cipherId: UUID,
        encryptedChanges: List<JSONObject>,
        now: Instant = Instant.now(),
    ): JSONObject {
        val copy = JSONObject(snapshot.toString())
        val sync = copy.getJSONObject("sync")
        val ciphers = ensureArray(sync, "ciphers")
        val idx = findIndexById(ciphers, cipherId.toString())
            ?: throw IllegalStateException("The selected item no longer exists in the local vault.")
        var updated = ciphers.getJSONObject(idx)
        for (change in encryptedChanges) {
            updated = StandardVaultWriteSupport.applyEncryptedEditToCipher(updated, change, now)
        }
        bumpCipherRevision(updated, now)
        ciphers.put(idx, updated)
        return copy
    }

    fun setFavoriteInSnapshot(
        snapshot: JSONObject,
        cipherId: UUID,
        favorite: Boolean,
        now: Instant = Instant.now(),
    ): JSONObject = mutatePersonalCipher(snapshot, cipherId, now) { target ->
        check(VaultClient.field(target, "deletedDate") == JSONObject.NULL &&
            VaultClient.field(target, "archivedDate") == JSONObject.NULL) { "Only active items can be favorited." }
        replaceWireField(target, "favorite", "Favorite", favorite)
    }

    fun applyLifecycleInSnapshot(
        snapshot: JSONObject,
        cipherId: UUID,
        action: ItemLifecycleAction,
        now: Instant = Instant.now(),
    ): JSONObject = mutatePersonalCipher(snapshot, cipherId, now) { target ->
        val trashed = VaultClient.field(target, "deletedDate") != JSONObject.NULL
        val archived = VaultClient.field(target, "archivedDate") != JSONObject.NULL
        val permissions = VaultClient.field(target, "permissions") as? JSONObject
        val timestamp = DateTimeFormatter.ISO_INSTANT.format(now)
        when (action) {
            ItemLifecycleAction.Trash -> {
                check(!trashed && permissions != null && VaultClient.field(permissions, "delete") == true &&
                    VaultClient.field(permissions, "restore") == true) { "This item cannot be moved to Trash." }
                replaceWireField(target, "deletedDate", "DeletedDate", timestamp)
            }
            ItemLifecycleAction.Restore -> {
                check(trashed && permissions != null && VaultClient.field(permissions, "restore") == true) {
                    "This item cannot be restored."
                }
                replaceWireField(target, "deletedDate", "DeletedDate", JSONObject.NULL)
            }
            ItemLifecycleAction.Archive -> {
                check(!trashed && !archived) { "Only active items can be archived." }
                replaceWireField(target, "archivedDate", "ArchivedDate", timestamp)
            }
            ItemLifecycleAction.Unarchive -> {
                check(!trashed && archived) { "Only archived items can be unarchived." }
                replaceWireField(target, "archivedDate", "ArchivedDate", JSONObject.NULL)
            }
        }
    }

    private fun mutatePersonalCipher(
        snapshot: JSONObject,
        cipherId: UUID,
        now: Instant,
        mutate: (JSONObject) -> Unit,
    ): JSONObject {
        val copy = JSONObject(snapshot.toString())
        val ciphers = VaultClient.field(copy.getJSONObject("sync"), "ciphers") as? JSONArray
            ?: error("Local vault has no cipher list.")
        val id = cipherId.toString()
        val matches = (0 until ciphers.length()).mapNotNull { ciphers.optJSONObject(it) }
            .filter { id.equals(VaultClient.field(it, "id") as? String, ignoreCase = true) }
        val target = matches.singleOrNull() ?: error("Cannot identify the selected local item.")
        check(VaultClient.field(target, "organizationId") == JSONObject.NULL &&
            VaultClient.field(target, "edit") == true && VaultClient.field(target, "viewPassword") == true) {
            "This item is read only."
        }
        mutate(target)
        bumpCipherRevision(target, now)
        return copy
    }

    // A local record revision must change even when two writes share a clock tick,
    // and must not go back to an earlier value if the wall clock was adjusted.
    fun bumpCipherRevision(cipher: JSONObject, now: Instant) {
        val previous = VaultClient.field(cipher, "revisionDate") as? String
        val previousTime = previous?.let { runCatching { Instant.parse(it) }.getOrNull() }
        val next = if (previousTime != null && !now.isAfter(previousTime)) previousTime.plusNanos(1) else now
        replaceWireField(cipher, "revisionDate", "RevisionDate", DateTimeFormatter.ISO_INSTANT.format(next))
    }

    private fun replaceWireField(target: JSONObject, key: String, legacyKey: String, value: Any) {
        VaultClient.field(target, key) // Reject ambiguous aliases before changing the record.
        target.remove(legacyKey)
        target.put(key, value)
    }

    fun deleteCipherFromSnapshot(
        snapshot: JSONObject,
        cipherId: UUID,
    ): JSONObject {
        val copy = JSONObject(snapshot.toString())
        val sync = copy.getJSONObject("sync")
        val ciphers = ensureArray(sync, "ciphers")
        val next = JSONArray()
        for (i in 0 until ciphers.length()) {
            val item = ciphers.optJSONObject(i) ?: continue
            val id = item.optString("id", item.optString("Id", ""))
            if (!cipherId.toString().equals(id, ignoreCase = true)) {
                next.put(item)
            }
        }
        sync.put("ciphers", next)
        return copy
    }

    fun createFolderInSnapshot(
        snapshot: JSONObject,
        encryptedName: String,
        now: Instant = Instant.now(),
    ): LocalSnapshotMutation {
        if (encryptedName.isBlank()) {
            throw IllegalArgumentException("Encrypted folder name is required.")
        }
        val copy = JSONObject(snapshot.toString())
        val sync = copy.getJSONObject("sync")
        val folders = ensureArray(sync, "folders")
        val folderId = UUID.randomUUID()
        val timestamp = DateTimeFormatter.ISO_INSTANT.format(now)
        folders.put(
            JSONObject()
                .put("id", folderId.toString())
                .put("name", encryptedName)
                .put("revisionDate", timestamp),
        )
        return LocalSnapshotMutation(copy, folderId)
    }

    fun renameFolderInSnapshot(
        snapshot: JSONObject,
        folderId: UUID,
        encryptedName: String,
        now: Instant = Instant.now(),
    ): JSONObject {
        if (encryptedName.isBlank()) {
            throw IllegalArgumentException("Encrypted folder name is required.")
        }
        val copy = JSONObject(snapshot.toString())
        val sync = copy.getJSONObject("sync")
        val folders = ensureArray(sync, "folders")
        val idx = findIndexById(folders, folderId.toString())
            ?: throw IllegalStateException("Folder not found in local vault.")
        val updated = JSONObject(folders.getJSONObject(idx).toString())
            .put("name", encryptedName)
            .put("revisionDate", DateTimeFormatter.ISO_INSTANT.format(now))
        folders.put(idx, updated)
        return copy
    }

    fun deleteFolderFromSnapshot(
        snapshot: JSONObject,
        folderId: UUID,
        now: Instant = Instant.now(),
    ): JSONObject {
        val copy = JSONObject(snapshot.toString())
        val sync = copy.getJSONObject("sync")
        val folders = ensureArray(sync, "folders")
        val nextFolders = JSONArray()
        for (i in 0 until folders.length()) {
            val f = folders.optJSONObject(i) ?: continue
            val id = f.optString("id", f.optString("Id", ""))
            if (!folderId.toString().equals(id, ignoreCase = true)) {
                nextFolders.put(f)
            }
        }
        sync.put("folders", nextFolders)

        val ciphers = sync.optJSONArray("ciphers")
        if (ciphers != null) {
            for (i in 0 until ciphers.length()) {
                val c = ciphers.optJSONObject(i) ?: continue
                val assigned = c.optString("folderId", "")
                if (folderId.toString().equals(assigned, ignoreCase = true)) {
                    c.put("folderId", JSONObject.NULL)
                    bumpCipherRevision(c, now)
                }
            }
        }
        return copy
    }

    /**
     * Seals [snapshot]'s `sync` payload into a canonical `CLAVIGER_VAULT` v1 AES-256-GCM
     * envelope and writes it atomically to [targetFile] with owner-only `0600` permissions.
     */
    fun sealAndWriteLocalVault(
        snapshot: JSONObject,
        masterPassword: String,
        targetFile: File,
        keyDeriver: (password: String, effectiveSaltB64: String, kdf: LocalVaultKdf) -> DerivedLocalKeys =
            LocalVaultImport::deriveLocalKeysViaNativeSdk,
    ): ByteArray {
        val sealed = sealSnapshotBytes(snapshot, masterPassword, keyDeriver)
        LocalVaultImport.writeEnvelopeAtomic0600(targetFile, sealed)
        return sealed
    }

    fun sealSnapshotBytes(
        snapshot: JSONObject,
        masterPassword: String,
        keyDeriver: (password: String, effectiveSaltB64: String, kdf: LocalVaultKdf) -> DerivedLocalKeys =
            LocalVaultImport::deriveLocalKeysViaNativeSdk,
    ): ByteArray {
        LocalVaultImport.requireWritableSnapshot(snapshot)
        val kdfObj = snapshot.optJSONObject("kdf")
        val kdf = if (kdfObj != null) {
            LocalVaultKdf(
                type = kdfObj.optInt("type", 0),
                iterations = kdfObj.optInt("iterations", 600_000),
                memory = if (kdfObj.isNull("memory")) null else kdfObj.optInt("memory"),
                parallelism = if (kdfObj.isNull("parallelism")) null else kdfObj.optInt("parallelism"),
            )
        } else {
            LocalVaultKdf(type = 0, iterations = 600_000)
        }
        val saltHex = snapshot.optString("localSaltHex", "")
        val saltB64 = if (saltHex.length == 64) {
            val bytes = ByteArray(32) { i ->
                saltHex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            }
            Base64.getEncoder().encodeToString(bytes)
        } else {
            null
        }
        return LocalVaultImport.sealEnvelope(
            plaintextJson = snapshot.getJSONObject("sync").toString(),
            masterPassword = masterPassword,
            kdf = kdf,
            saltB64 = saltB64,
            keyDeriver = keyDeriver,
        )
    }

    private fun ensureArray(parent: JSONObject, key: String): JSONArray {
        val existing = parent.optJSONArray(key)
        if (existing != null) return existing
        val created = JSONArray()
        parent.put(key, created)
        return created
    }

    private fun findIndexById(array: JSONArray, targetId: String): Int? {
        for (i in 0 until array.length()) {
            val obj = array.optJSONObject(i) ?: continue
            val id = obj.optString("id", obj.optString("Id", ""))
            if (targetId.equals(id, ignoreCase = true)) {
                return i
            }
        }
        return null
    }
}
