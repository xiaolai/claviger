package dev.claviger.android

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.SecureRandom
import java.time.Instant
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.Locale
import java.util.UUID

internal data class LocalSnapshotMutation(
    val updatedSnapshot: JSONObject,
    val targetId: UUID,
)

data class BulkMoveFailure(
    val id: String,
    val code: String,
)

data class BulkMoveResult(
    val ok: Boolean,
    val movedCount: Int,
    val skippedCount: Int,
    val failedCount: Int,
    val movedIds: List<String>,
    val skippedIds: List<String>,
    val failed: List<BulkMoveFailure>,
) {
    fun toJsonObject(): JSONObject = JSONObject()
        .put("ok", ok)
        .put("moved_count", movedCount)
        .put("skipped_count", skippedCount)
        .put("failed_count", failedCount)
        .put("moved_ids", JSONArray(movedIds))
        .put("skipped_ids", JSONArray(skippedIds))
        .put(
            "failed",
            JSONArray().apply {
                for (entry in failed) {
                    put(JSONObject().put("id", entry.id).put("code", entry.code))
                }
            },
        )
}

internal data class BulkMoveSnapshotOutcome(
    val snapshot: JSONObject,
    val result: BulkMoveResult,
)

internal data class RewrappedLocalKey(
    val saltB64: String,
    val wrappedKey: String,
    val envelopeKeyBytes: ByteArray,
    val masterKeyB64: String,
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

    /**
     * Builds the replacement `login.uris` array for a local login edit, preserving every
     * original encrypted URI entry (including duplicate URL entries with distinct `match` rules
     * such as `Never` and `uriChecksum`) for unchanged websites, and encrypting only newly added
     * or modified entries with Bitwarden default `match = null` (compatible with Android Autofill).
     */
    fun buildPreservedLocalUriEntries(
        baseCipher: JSONObject,
        decryptedUriByIndex: Map<Int, String>,
        desiredUris: List<String>,
        encryptUri: (String) -> String,
    ): JSONArray {
        val originalByPlaintext = mutableMapOf<String, ArrayDeque<JSONObject>>()
        val login = VaultClient.field(baseCipher, "login") as? JSONObject
        val existingArray = login?.let { VaultClient.field(it, "uris") as? JSONArray }
        if (existingArray != null) {
            for (i in 0 until existingArray.length()) {
                val entry = existingArray.optJSONObject(i) ?: continue
                val plaintext = decryptedUriByIndex[i]?.trim().orEmpty()
                if (plaintext.isNotEmpty()) {
                    originalByPlaintext.getOrPut(plaintext) { ArrayDeque() }.addLast(entry)
                }
            }
        }
        val normalizedDesired = desiredUris.map { it.trim() }.filter { it.isNotEmpty() }
        val remainingCounts = mutableMapOf<String, Int>()
        for (uri in normalizedDesired) {
            remainingCounts[uri] = (remainingCounts[uri] ?: 0) + 1
        }
        val result = JSONArray()
        for (trimmed in normalizedDesired) {
            val remainingAfter = (remainingCounts[trimmed] ?: 1) - 1
            remainingCounts[trimmed] = remainingAfter
            val queue = originalByPlaintext[trimmed]
            if (queue != null && queue.isNotEmpty()) {
                if (remainingAfter == 0) {
                    while (queue.isNotEmpty()) {
                        result.put(JSONObject(queue.removeFirst().toString()))
                    }
                } else {
                    result.put(JSONObject(queue.removeFirst().toString()))
                }
            } else {
                result.put(
                    JSONObject()
                        .put("uri", encryptUri(trimmed))
                        .put("match", JSONObject.NULL),
                )
            }
        }
        return result
    }

    fun hasExistingEncryptedPassword(baseCipher: JSONObject): Boolean {
        val login = VaultClient.field(baseCipher, "login") as? JSONObject ?: return false
        val raw = VaultClient.field(login, "password") as? String ?: return false
        return raw.isNotBlank()
    }

    fun findCipherInSnapshot(
        snapshot: JSONObject,
        cipherId: UUID,
    ): JSONObject {
        val ciphers = VaultClient.field(snapshot.getJSONObject("sync"), "ciphers") as? JSONArray
            ?: throw IllegalStateException("Local vault has no cipher list.")
        val id = cipherId.toString()
        val matches = (0 until ciphers.length()).mapNotNull { ciphers.optJSONObject(it) }
            .filter { id.equals(VaultClient.field(it, "id") as? String, ignoreCase = true) }
        return matches.singleOrNull()
            ?: throw IllegalStateException("Selected item no longer exists in local vault.")
    }

    fun updateCipherInSnapshot(
        snapshot: JSONObject,
        cipherId: UUID,
        encryptedChanges: List<JSONObject>,
        now: Instant = Instant.now(),
    ): JSONObject {
        val copy = JSONObject(snapshot.toString())
        val ciphers = VaultClient.field(copy.getJSONObject("sync"), "ciphers") as? JSONArray
            ?: error("Local vault has no cipher list.")
        val id = cipherId.toString()
        val matchingIndices = (0 until ciphers.length()).filter { idx ->
            val obj = ciphers.optJSONObject(idx) ?: return@filter false
            id.equals(VaultClient.field(obj, "id") as? String, ignoreCase = true)
        }
        val idx = matchingIndices.singleOrNull()
            ?: throw IllegalStateException("The selected item no longer exists in the local vault.")
        val target = ciphers.getJSONObject(idx)
        check(
            VaultClient.field(target, "organizationId") == JSONObject.NULL &&
                VaultClient.field(target, "edit") == true &&
                VaultClient.field(target, "viewPassword") == true,
        ) {
            "This item is read only."
        }
        var updated = target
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

    data class EmptyTrashSnapshotResult(
        val snapshot: JSONObject,
        val removedIds: List<String>,
    )

    fun emptyTrashInSnapshot(
        snapshot: JSONObject,
        targetIds: Set<String>? = null,
    ): EmptyTrashSnapshotResult {
        val copy = JSONObject(snapshot.toString())
        val sync = copy.getJSONObject("sync")
        val ciphers = when (val existing = VaultClient.field(sync, "ciphers")) {
            is JSONArray -> existing
            JSONObject.NULL -> return EmptyTrashSnapshotResult(copy, emptyList())
            else -> error("Local vault has an invalid cipher list.")
        }
        val normalizedTargets = targetIds?.map { it.lowercase() }?.toSet()
        val next = JSONArray()
        val removedIds = mutableListOf<String>()
        var removedCount = 0
        for (i in 0 until ciphers.length()) {
            val raw = ciphers.opt(i)
            val item = raw as? JSONObject
            if (item == null) {
                next.put(raw)
                continue
            }
            val orgId = VaultClient.field(item, "organizationId")
            val deletedDate = VaultClient.field(item, "deletedDate")
            val id = VaultClient.field(item, "id") as? String
            val writablePersonal = orgId == JSONObject.NULL &&
                VaultClient.field(item, "edit") == true &&
                VaultClient.field(item, "viewPassword") == true
            val isTrashed = deletedDate != JSONObject.NULL &&
                !(deletedDate is String && deletedDate.isBlank())
            val matchesTarget = normalizedTargets == null ||
                (!id.isNullOrBlank() && normalizedTargets.contains(id.lowercase()))
            if (writablePersonal && isTrashed && matchesTarget) {
                removedCount += 1
                if (!id.isNullOrBlank()) {
                    removedIds.add(id)
                }
            } else {
                next.put(item)
            }
        }
        if (removedCount > 0) {
            replaceWireField(sync, "ciphers", "Ciphers", next)
        }
        return EmptyTrashSnapshotResult(copy, removedIds)
    }

    fun deleteCipherFromSnapshot(
        snapshot: JSONObject,
        cipherId: UUID,
    ): JSONObject {
        val copy = JSONObject(snapshot.toString())
        val sync = copy.getJSONObject("sync")
        val ciphers = when (val existing = VaultClient.field(sync, "ciphers")) {
            is JSONArray -> existing
            JSONObject.NULL -> return copy
            else -> error("Local vault has an invalid cipher list.")
        }
        val next = JSONArray()
        for (i in 0 until ciphers.length()) {
            val item = ciphers.optJSONObject(i) ?: continue
            val id = VaultClient.field(item, "id") as? String ?: ""
            if (!cipherId.toString().equals(id, ignoreCase = true)) {
                next.put(item)
            }
        }
        replaceWireField(sync, "ciphers", "Ciphers", next)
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
        val folders = when (val existing = VaultClient.field(sync, "folders")) {
            is JSONArray -> existing
            JSONObject.NULL -> JSONArray().also {
                sync.remove("Folders")
                sync.put("folders", it)
            }
            else -> error("Local vault has an invalid folder list.")
        }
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
        val folders = VaultClient.field(sync, "folders") as? JSONArray
            ?: throw IllegalStateException("Folder not found in local vault.")
        val targetId = folderId.toString()
        val matchingIndices = (0 until folders.length()).filter { idx ->
            val obj = folders.optJSONObject(idx) ?: return@filter false
            targetId.equals(VaultClient.field(obj, "id") as? String, ignoreCase = true)
        }
        val idx = matchingIndices.singleOrNull()
            ?: throw IllegalStateException("Folder not found in local vault.")
        val updated = JSONObject(folders.getJSONObject(idx).toString())
        replaceWireField(updated, "name", "Name", encryptedName)
        bumpCipherRevision(updated, now)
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
        when (val existingFolders = VaultClient.field(sync, "folders")) {
            is JSONArray -> {
                val nextFolders = JSONArray()
                for (i in 0 until existingFolders.length()) {
                    val f = existingFolders.optJSONObject(i) ?: continue
                    val id = VaultClient.field(f, "id") as? String ?: ""
                    if (!folderId.toString().equals(id, ignoreCase = true)) {
                        nextFolders.put(f)
                    }
                }
                replaceWireField(sync, "folders", "Folders", nextFolders)
            }
            JSONObject.NULL -> Unit
            else -> error("Local vault has an invalid folder list.")
        }

        val ciphers = when (val existingCiphers = VaultClient.field(sync, "ciphers")) {
            is JSONArray -> existingCiphers
            JSONObject.NULL -> null
            else -> error("Local vault has an invalid cipher list.")
        }
        if (ciphers != null) {
            for (i in 0 until ciphers.length()) {
                val c = ciphers.optJSONObject(i) ?: continue
                val assigned = VaultClient.field(c, "folderId") as? String ?: ""
                if (folderId.toString().equals(assigned, ignoreCase = true)) {
                    replaceWireField(c, "folderId", "FolderId", JSONObject.NULL)
                    bumpCipherRevision(c, now)
                }
            }
        }
        return copy
    }

    /**
     * Atomically moves active personal items into [targetFolderId] (or clears `folderId` when null)
     * inside a single snapshot copy, matching Wave 1 Rust `local_bulk_move_folder` semantics:
     * - Validates [targetFolderId] exists in `sync.folders` when non-null (rejects blank/missing).
     * - Deduplicates IDs preserving input order.
     * - Skips blank, missing, inactive (archived/trashed), org-shared, or already-in-target items.
     * - Records `edit_unavailable` when `edit == false` or `viewPassword == false`.
     * - Records `reprompt_required` for reprompt-protected items when [allowReprompt] is false.
     */
    fun bulkMoveFolderInSnapshot(
        snapshot: JSONObject,
        ids: List<String>,
        targetFolderId: String?,
        allowReprompt: Boolean = false,
        now: Instant = Instant.now(),
    ): BulkMoveSnapshotOutcome {
        val copy = JSONObject(snapshot.toString())
        val sync = copy.getJSONObject("sync")

        val requestedFolderId = when (targetFolderId) {
            null -> null
            else -> targetFolderId.trim().also {
                if (it.isEmpty()) {
                    throw IllegalArgumentException("Target folder ID cannot be blank.")
                }
            }
        }

        val canonicalFolderId: String? = if (requestedFolderId == null) {
            null
        } else {
            val folders = when (val existing = VaultClient.field(sync, "folders")) {
                is JSONArray -> existing
                else -> throw IllegalArgumentException("Target folder does not exist in local vault.")
            }
            var matched: String? = null
            for (i in 0 until folders.length()) {
                val f = folders.optJSONObject(i) ?: continue
                val fid = (VaultClient.field(f, "id") as? String)?.trim().orEmpty()
                if (fid.isNotEmpty() && fid.equals(requestedFolderId, ignoreCase = true)) {
                    matched = fid
                    break
                }
            }
            matched ?: throw IllegalArgumentException("Target folder does not exist in local vault.")
        }

        val ciphers = when (val existing = VaultClient.field(sync, "ciphers")) {
            is JSONArray -> existing
            else -> error("Local vault has an invalid cipher list.")
        }

        val idToPos = HashMap<String, Int>(ciphers.length())
        for (pos in 0 until ciphers.length()) {
            val obj = ciphers.optJSONObject(pos) ?: continue
            val cid = (VaultClient.field(obj, "id") as? String)?.trim().orEmpty()
            if (cid.isNotEmpty()) {
                idToPos.putIfAbsent(cid.lowercase(Locale.ROOT), pos)
            }
        }

        val seen = HashSet<String>()
        val movedIds = mutableListOf<String>()
        val skippedIds = mutableListOf<String>()
        val failed = mutableListOf<BulkMoveFailure>()

        for (rawId in ids) {
            val id = rawId.trim()
            if (!seen.add(id.lowercase(Locale.ROOT))) {
                continue
            }
            if (id.isEmpty()) {
                skippedIds.add(rawId)
                continue
            }
            val pos = idToPos[id.lowercase(Locale.ROOT)]
            if (pos == null) {
                skippedIds.add(id)
                continue
            }
            val obj = ciphers.optJSONObject(pos)
            if (obj == null) {
                failed.add(BulkMoveFailure(id = id, code = "invalid_item"))
                continue
            }

            if (isNonEmptyWireValue(VaultClient.field(obj, "deletedDate")) ||
                isNonEmptyWireValue(VaultClient.field(obj, "archivedDate"))
            ) {
                skippedIds.add(id)
                continue
            }

            val hasOrg = isNonEmptyWireValue(VaultClient.field(obj, "organizationId"))
            val collectionIds = VaultClient.field(obj, "collectionIds") as? JSONArray
            val hasCol = collectionIds != null && collectionIds.length() > 0
            if (hasOrg || hasCol) {
                skippedIds.add(id)
                continue
            }

            if (VaultClient.field(obj, "edit") == false || VaultClient.field(obj, "viewPassword") == false) {
                failed.add(BulkMoveFailure(id = id, code = "edit_unavailable"))
                continue
            }

            val currentFolder = (VaultClient.field(obj, "folderId") as? String)?.trim()?.takeIf { it.isNotEmpty() }
            val alreadyInTarget = if (canonicalFolderId == null) {
                currentFolder == null
            } else {
                currentFolder != null && currentFolder.equals(canonicalFolderId, ignoreCase = true)
            }
            if (alreadyInTarget) {
                skippedIds.add(id)
                continue
            }

            val repromptRaw = VaultClient.field(obj, "reprompt")
            val needsReprompt = when (repromptRaw) {
                is Boolean -> repromptRaw
                is Number -> repromptRaw.toLong() != 0L
                else -> false
            }
            if (needsReprompt && !allowReprompt) {
                failed.add(BulkMoveFailure(id = id, code = "reprompt_required"))
                continue
            }

            replaceWireField(obj, "folderId", "FolderId", canonicalFolderId ?: JSONObject.NULL)
            bumpCipherRevision(obj, now)
            movedIds.add(id)
        }

        val result = BulkMoveResult(
            ok = failed.isEmpty(),
            movedCount = movedIds.size,
            skippedCount = skippedIds.size,
            failedCount = failed.size,
            movedIds = movedIds,
            skippedIds = skippedIds,
            failed = failed,
        )
        return BulkMoveSnapshotOutcome(snapshot = copy, result = result)
    }

    private fun isNonEmptyWireValue(value: Any?): Boolean = when (value) {
        null, JSONObject.NULL -> false
        is String -> value.isNotBlank()
        else -> true
    }

    fun rewrapLocalKeyViaNativeSdk(
        password: String,
        oldSalt: String,
        newSaltB64: String,
        kdf: LocalVaultKdf,
        wrappedKey: String,
    ): RewrappedLocalKey {
        val request = JSONObject()
            .put("op", "rewrap-local-key")
            .put("password", password)
            .put("oldSalt", oldSalt)
            .put("newSalt", newSaltB64)
            .put("kdf", kdf.toJsonObject())
            .put("wrappedKey", wrappedKey)
        val response = NativeSdk.execute(request, null) as? JSONObject
            ?: throw IllegalStateException("Unexpected rewrap-local-key response from native vault engine.")
        val salt = response.optString("salt", "").trim()
        val rewrappedKey = response.optString("wrappedKey", "").trim()
        val envelopeKeyB64 = response.optString("envelopeKey", "").trim()
        val masterKeyB64 = response.optString("masterKey", "").trim()
        val envelopeKeyBytes = Base64.getDecoder().decode(envelopeKeyB64)
        require(salt.isNotBlank() && rewrappedKey.isNotBlank() && envelopeKeyBytes.size == 32 && masterKeyB64.isNotBlank()) {
            "Invalid rewrap-local-key output from native vault engine."
        }
        return RewrappedLocalKey(
            saltB64 = salt,
            wrappedKey = rewrappedKey,
            envelopeKeyBytes = envelopeKeyBytes,
            masterKeyB64 = masterKeyB64,
        )
    }

    /**
     * Seals [snapshot]'s `sync` payload into a canonical `CLAVIGER_VAULT` v1 AES-256-GCM
     * envelope and writes it atomically to [targetFile] with owner-only `0600` permissions.
     */
    @JvmOverloads
    fun sealAndWriteLocalVault(
        snapshot: JSONObject,
        masterPassword: String,
        targetFile: File,
        keyDeriver: (password: String, effectiveSaltB64: String, kdf: LocalVaultKdf) -> DerivedLocalKeys =
            LocalVaultImport::deriveLocalKeysViaNativeSdk,
        localKeyRewrapper: (
            password: String,
            oldSalt: String,
            newSaltB64: String,
            kdf: LocalVaultKdf,
            wrappedKey: String,
        ) -> RewrappedLocalKey = ::rewrapLocalKeyViaNativeSdk,
    ): ByteArray {
        val sealed = sealSnapshotBytes(snapshot, masterPassword, keyDeriver, localKeyRewrapper)
        LocalVaultImport.writeEnvelopeAtomic0600(targetFile, sealed)
        return sealed
    }

    @JvmOverloads
    fun sealSnapshotBytes(
        snapshot: JSONObject,
        masterPassword: String,
        keyDeriver: (password: String, effectiveSaltB64: String, kdf: LocalVaultKdf) -> DerivedLocalKeys =
            LocalVaultImport::deriveLocalKeysViaNativeSdk,
        localKeyRewrapper: (
            password: String,
            oldSalt: String,
            newSaltB64: String,
            kdf: LocalVaultKdf,
            wrappedKey: String,
        ) -> RewrappedLocalKey = ::rewrapLocalKeyViaNativeSdk,
    ): ByteArray {
        LocalVaultImport.requireWritableSnapshot(snapshot)
        if (masterPassword.isEmpty()) {
            throw IllegalArgumentException("Master password is required to seal local vault.")
        }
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
        val saltHex = snapshot.optString("localSaltHex", "").trim()
        val saltB64 = when {
            saltHex.isEmpty() -> null
            saltHex.length == 64 && saltHex.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' } -> {
                val bytes = ByteArray(32) { i ->
                    saltHex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
                }
                Base64.getEncoder().encodeToString(bytes)
            }
            else -> throw IllegalArgumentException("Invalid local vault salt.")
        }
        val rawEmail = snapshot.optString("email", "")
        val wrappedKey = snapshot.optString("wrappedKey", "").trim()
        val isEmailSalted = saltB64 == null && wrappedKey.isNotEmpty() && rawEmail.isNotEmpty()
        if (isEmailSalted) {
            // Re-wrap profile.key from the exact email salt used by VaultClient.keyRequest to the
            // random 32-byte envelope salt so the exported .claviger archive contains pure top-level
            // Bitwarden sync JSON compatible with Apple, Web, Desktop, HarmonyOS, and Android.
            val newSaltB64 = ByteArray(32).also { SecureRandom().nextBytes(it) }
                .let { Base64.getEncoder().encodeToString(it) }
            val rewrapped = localKeyRewrapper(
                masterPassword,
                rawEmail,
                newSaltB64,
                kdf,
                wrappedKey,
            )
            return try {
                val syncCopy = JSONObject(snapshot.getJSONObject("sync").toString())
                val profile = VaultClient.field(syncCopy, "profile") as? JSONObject
                    ?: throw IllegalStateException("Local vault is missing profile metadata.")
                syncCopy.remove("Profile")
                syncCopy.put("profile", profile)
                val profileId = (VaultClient.field(profile, "id") as? String)?.trim().orEmpty()
                    .ifEmpty { snapshot.optString("account", "").trim() }
                val profileEmail = (VaultClient.field(profile, "email") as? String)?.trim()?.lowercase(Locale.ROOT).orEmpty()
                    .ifEmpty { rawEmail.trim().lowercase(Locale.ROOT) }
                if (profileId.isEmpty() || profileEmail.isEmpty()) {
                    throw IllegalStateException("Local vault profile is incomplete.")
                }
                replaceWireField(profile, "id", "Id", profileId)
                replaceWireField(profile, "email", "Email", profileEmail)
                replaceWireField(profile, "key", "Key", rewrapped.wrappedKey)
                LocalVaultImport.sealEnvelopeWithKey(
                    plaintextJson = syncCopy.toString(),
                    kdf = kdf,
                    saltB64 = rewrapped.saltB64,
                    hasKeyfile = false,
                    envelopeKey = rewrapped.envelopeKeyBytes,
                )
            } finally {
                rewrapped.envelopeKeyBytes.fill(0)
            }
        }
        return LocalVaultImport.sealEnvelope(
            plaintextJson = snapshot.getJSONObject("sync").toString(),
            masterPassword = masterPassword,
            kdf = kdf,
            saltB64 = saltB64,
            keyDeriver = keyDeriver,
        )
    }
}
