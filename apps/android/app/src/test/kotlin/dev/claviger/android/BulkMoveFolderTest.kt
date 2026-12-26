package dev.claviger.android

import java.time.Instant
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class BulkMoveFolderTest {

    private val workFolderId = "11111111-1111-1111-1111-111111111111"
    private val personalFolderId = "22222222-2222-2222-2222-222222222222"
    private val baseTime: Instant = Instant.parse("2026-12-26T00:00:00Z")

    private fun makeCipher(
        id: String,
        folderId: String? = null,
        orgId: String? = null,
        collectionIds: List<String> = emptyList(),
        deletedDate: String? = null,
        archivedDate: String? = null,
        edit: Boolean = true,
        viewPassword: Boolean = true,
        reprompt: Any = false,
        revisionDate: String = "2026-12-25T10:00:00Z",
    ): JSONObject = JSONObject()
        .put("id", id)
        .put("type", 1)
        .put("name", "2.enc-$id")
        .put("folderId", folderId ?: JSONObject.NULL)
        .put("organizationId", orgId ?: JSONObject.NULL)
        .put("collectionIds", JSONArray(collectionIds))
        .put("deletedDate", deletedDate ?: JSONObject.NULL)
        .put("archivedDate", archivedDate ?: JSONObject.NULL)
        .put("edit", edit)
        .put("viewPassword", viewPassword)
        .put("reprompt", reprompt)
        .put("revisionDate", revisionDate)

    private fun makeLocalSnapshot(ciphers: List<JSONObject>): JSONObject = JSONObject()
        .put("server", "local://vault")
        .put("account", "acct-1")
        .put("email", "local@example.test")
        .put(
            "sync",
            JSONObject()
                .put(
                    "folders",
                    JSONArray()
                        .put(JSONObject().put("id", workFolderId).put("name", "2.work"))
                        .put(JSONObject().put("id", personalFolderId).put("name", "2.personal")),
                )
                .put("ciphers", JSONArray(ciphers)),
        )

    private fun cipherFolderById(snapshot: JSONObject, id: String): Any? {
        val ciphers = snapshot.getJSONObject("sync").getJSONArray("ciphers")
        for (i in 0 until ciphers.length()) {
            val c = ciphers.getJSONObject(i)
            if (c.getString("id") == id) return c.opt("folderId")
        }
        return null
    }

    private fun cipherRevisionById(snapshot: JSONObject, id: String): String {
        val ciphers = snapshot.getJSONObject("sync").getJSONArray("ciphers")
        for (i in 0 until ciphers.length()) {
            val c = ciphers.getJSONObject(i)
            if (c.getString("id") == id) return c.getString("revisionDate")
        }
        throw AssertionError("Missing cipher $id")
    }

    @Test
    fun bulkMoveHandlesEmptyInvalidFolderPartialSkipRepromptIdempotencyAndRemove() {
        val snap = makeLocalSnapshot(
            listOf(
                makeCipher("i-active-1"),
                makeCipher("i-active-2", folderId = personalFolderId),
                makeCipher("i-already", folderId = workFolderId),
                makeCipher("i-archived", archivedDate = "2026-12-20T00:00:00Z"),
                makeCipher("i-trashed", deletedDate = "2026-12-21T00:00:00Z"),
                makeCipher("i-org", orgId = "org-99"),
                makeCipher("i-col", collectionIds = listOf("col-1")),
                makeCipher("i-noedit", edit = false),
                makeCipher("i-noview", viewPassword = false),
                makeCipher("i-missing-edit").apply { remove("edit") },
                makeCipher("i-missing-view").apply { remove("viewPassword") },
                makeCipher("i-reprompt", reprompt = 1),
            ),
        )
        val originalJson = snap.toString()

        // Empty batch
        val emptyOutcome = LocalVaultMutationSupport.bulkMoveFolderInSnapshot(
            snapshot = snap,
            ids = emptyList(),
            targetFolderId = workFolderId,
            allowReprompt = false,
            now = baseTime,
        )
        assertTrue(emptyOutcome.result.ok)
        assertEquals(0, emptyOutcome.result.movedCount)
        assertEquals(0, emptyOutcome.result.skippedCount)
        assertEquals(0, emptyOutcome.result.failedCount)

        // Invalid / blank folders fail closed without mutating source snapshot
        for (badFolder in listOf("", "   ", "99999999-9999-9999-9999-999999999999")) {
            try {
                LocalVaultMutationSupport.bulkMoveFolderInSnapshot(
                    snapshot = snap,
                    ids = listOf("i-active-1"),
                    targetFolderId = badFolder,
                    now = baseTime,
                )
                fail("Expected IllegalArgumentException for folderId='$badFolder'")
            } catch (_: IllegalArgumentException) {
                // expected
            }
        }
        assertEquals(originalJson, snap.toString())

        // Mixed batch with allowReprompt=false
        val batch = listOf(
            "i-active-1",
            "i-active-1", // duplicate ignored
            "i-active-2",
            "i-already",
            "i-missing",
            "   ",
            "i-archived",
            "i-trashed",
            "i-org",
            "i-col",
            "i-noedit",
            "i-noview",
            "i-missing-edit",
            "i-missing-view",
            "i-reprompt",
        )
        val movedOutcome = LocalVaultMutationSupport.bulkMoveFolderInSnapshot(
            snapshot = snap,
            ids = batch,
            targetFolderId = workFolderId,
            allowReprompt = false,
            now = baseTime,
        )
        val res = movedOutcome.result
        assertFalse(res.ok)
        assertEquals(listOf("i-active-1", "i-active-2"), res.movedIds)
        assertEquals(2, res.movedCount)
        assertEquals(7, res.skippedCount)
        assertEquals(
            setOf(
                BulkMoveFailure("i-noedit", "edit_unavailable"),
                BulkMoveFailure("i-noview", "edit_unavailable"),
                BulkMoveFailure("i-missing-edit", "edit_unavailable"),
                BulkMoveFailure("i-missing-view", "edit_unavailable"),
                BulkMoveFailure("i-reprompt", "reprompt_required"),
            ),
            res.failed.toSet(),
        )
        assertEquals(5, res.failedCount)
        assertEquals(workFolderId, cipherFolderById(movedOutcome.snapshot, "i-active-1"))
        assertEquals(workFolderId, cipherFolderById(movedOutcome.snapshot, "i-active-2"))
        assertEquals("2026-12-26T00:00:00Z", cipherRevisionById(movedOutcome.snapshot, "i-active-1"))
        assertEquals(JSONObject.NULL, cipherFolderById(movedOutcome.snapshot, "i-archived"))
        assertEquals(JSONObject.NULL, cipherFolderById(movedOutcome.snapshot, "i-org"))
        assertEquals(JSONObject.NULL, cipherFolderById(movedOutcome.snapshot, "i-reprompt"))

        // Verify canonical BulkMoveResult JSON schema keys
        val json = res.toJsonObject()
        assertEquals(false, json.getBoolean("ok"))
        assertEquals(2, json.getInt("moved_count"))
        assertEquals(7, json.getInt("skipped_count"))
        assertEquals(5, json.getInt("failed_count"))
        assertEquals(2, json.getJSONArray("moved_ids").length())
        assertEquals(7, json.getJSONArray("skipped_ids").length())
        assertEquals(5, json.getJSONArray("failed").length())

        // Idempotent retry moves 0
        val retryOutcome = LocalVaultMutationSupport.bulkMoveFolderInSnapshot(
            snapshot = movedOutcome.snapshot,
            ids = listOf("i-active-1", "i-active-2"),
            targetFolderId = workFolderId,
            allowReprompt = false,
            now = baseTime.plusSeconds(10),
        )
        assertTrue(retryOutcome.result.ok)
        assertEquals(0, retryOutcome.result.movedCount)
        assertEquals(2, retryOutcome.result.skippedCount)

        // Blank password proof fails closed in VaultClient.verifyMasterPassword, and VaultActivity must
        // verify master password proof before setting allowReprompt = true (never silently bypassing reprompt).
        try {
            VaultClient.verifyMasterPassword(snap, "")
            fail("Expected IllegalArgumentException for blank master password proof")
        } catch (_: IllegalArgumentException) {
            // expected
        }
        val activitySrc = java.io.File("app/src/main/kotlin/dev/claviger/android/VaultActivity.kt")
            .takeIf { it.exists() }
            ?: java.io.File("src/main/kotlin/dev/claviger/android/VaultActivity.kt")
        if (activitySrc.exists()) {
            val txt = activitySrc.readText()
            assertTrue(txt.contains("VaultClient.verifyMasterPassword(session.snapshot, masterPasswordProof)"))
            assertTrue(txt.contains("val allowReprompt = verifiedProof != null"))
        }

        // allowReprompt=true moves reprompt item after explicit verification
        val rpOutcome = LocalVaultMutationSupport.bulkMoveFolderInSnapshot(
            snapshot = movedOutcome.snapshot,
            ids = listOf("i-reprompt"),
            targetFolderId = workFolderId,
            allowReprompt = true,
            now = baseTime.plusSeconds(20),
        )
        assertTrue(rpOutcome.result.ok)
        assertEquals(listOf("i-reprompt"), rpOutcome.result.movedIds)
        assertEquals(workFolderId, cipherFolderById(rpOutcome.snapshot, "i-reprompt"))

        // Remove from folder clears folderId to JSONObject.NULL
        val clearedOutcome = LocalVaultMutationSupport.bulkMoveFolderInSnapshot(
            snapshot = rpOutcome.snapshot,
            ids = listOf("i-active-1", "i-active-2", "i-reprompt"),
            targetFolderId = null,
            allowReprompt = true,
            now = baseTime.plusSeconds(30),
        )
        assertTrue(clearedOutcome.result.ok)
        assertEquals(3, clearedOutcome.result.movedCount)
        assertEquals(JSONObject.NULL, cipherFolderById(clearedOutcome.snapshot, "i-active-1"))
        assertEquals(JSONObject.NULL, cipherFolderById(clearedOutcome.snapshot, "i-active-2"))
        assertEquals(JSONObject.NULL, cipherFolderById(clearedOutcome.snapshot, "i-reprompt"))
        assertEquals("2026-12-26T00:00:30Z", cipherRevisionById(clearedOutcome.snapshot, "i-active-1"))
    }

    @Test
    fun viewModelManagesSelectionModeCrossVaultGuardPruningAndReset() {
        val vm = VaultViewModel()
        val item1 = VaultItemSummary(
            id = "p-1",
            name = "Alpha Bank",
            subtitle = "alice",
            kind = VaultCategory.Logins,
            folderId = workFolderId,
        )
        val item2 = VaultItemSummary(
            id = "p-2",
            name = "Beta Mail",
            subtitle = "alice",
            kind = VaultCategory.Logins,
        )
        val secondaryItem = VaultItemSummary(
            id = "s-1",
            name = "Local Secret",
            subtitle = "note",
            kind = VaultCategory.Notes,
            vaultId = "local-2",
            vaultLabel = "Local",
        )

        vm.attachSession(
            VaultClient.Session(JSONObject(), JSONObject(), null, null),
            listOf(item1, item2),
            folders = listOf(VaultFolderSummary(workFolderId, "Work")),
        )
        vm.mountSecondaryVault(
            MountedVault(
                id = "local-2",
                label = "Personal (.claviger)",
                kind = VaultSourceKind.LocalClaviger,
                items = listOf(secondaryItem),
            ),
        )

        // Enter via long-press on p-1
        vm.enterSelectionMode("p-1")
        assertTrue(vm.uiState.value.isSelectionMode)
        assertEquals(setOf("p-1"), vm.uiState.value.selectedItemIds)
        assertTrue(vm.uiState.value.selectedHasFolder)
        assertFalse(vm.uiState.value.isCrossVaultSelection)
        assertTrue(vm.uiState.value.canBulkMoveSelected)

        // Toggle p-2 on, then select cross-vault item s-1
        vm.toggleItemSelection("p-2")
        assertEquals(setOf("p-1", "p-2"), vm.uiState.value.selectedItemIds)
        vm.toggleItemSelection("s-1")
        assertTrue(vm.uiState.value.isCrossVaultSelection)
        assertFalse(vm.uiState.value.canBulkMoveSelected)

        // Deselect secondary item restores single-vault eligibility
        vm.toggleItemSelection("s-1")
        assertFalse(vm.uiState.value.isCrossVaultSelection)
        assertTrue(vm.uiState.value.canBulkMoveSelected)

        // Select All selects filtered items only
        vm.updateQuery("Beta")
        vm.selectAllVisibleItems()
        assertEquals(setOf("p-2"), vm.uiState.value.selectedItemIds)
        assertFalse(vm.uiState.value.selectedHasFolder)
        vm.updateQuery("")

        // Partial bulk-move retains failed IDs; empty set exits selection mode;
        // mismatched submittedSelection, stale epoch, content version, or locked state must not overwrite selection.
        vm.applySelectionAfterBulkMove(setOf("p-1"))
        assertTrue(vm.uiState.value.isSelectionMode)
        assertEquals(setOf("p-1"), vm.uiState.value.selectedItemIds)

        val currentEpoch = vm.currentSessionEpoch()
        vm.applySelectionAfterBulkMove(
            remainingFailedIds = emptySet(),
            expectedEpoch = currentEpoch,
            submittedSelection = setOf("different"),
        )
        assertEquals(setOf("p-1"), vm.uiState.value.selectedItemIds)

        vm.applySelectionAfterBulkMove(
            remainingFailedIds = emptySet(),
            expectedEpoch = currentEpoch + 99,
            submittedSelection = setOf("p-1"),
        )
        assertEquals(setOf("p-1"), vm.uiState.value.selectedItemIds)

        vm.applySelectionAfterBulkMove(
            remainingFailedIds = emptySet(),
            expectedEpoch = currentEpoch,
            submittedSelection = setOf("p-1"),
            expectedContentVersion = AutofillSessionCache.currentContentVersion() + 99,
        )
        assertEquals(setOf("p-1"), vm.uiState.value.selectedItemIds)

        vm.applySelectionAfterBulkMove(
            remainingFailedIds = emptySet(),
            expectedEpoch = currentEpoch,
            submittedSelection = setOf("p-1"),
            expectedContentVersion = AutofillSessionCache.currentContentVersion(),
        )
        assertFalse(vm.uiState.value.isSelectionMode)
        assertTrue(vm.uiState.value.selectedItemIds.isEmpty())

        // replaceItems prunes removed IDs
        vm.enterSelectionMode("p-1")
        vm.toggleItemSelection("p-2")
        vm.replaceItems(listOf(item2))
        assertEquals(setOf("p-2"), vm.uiState.value.selectedItemIds)
        vm.replaceItems(emptyList())
        assertFalse(vm.uiState.value.isSelectionMode)
        assertTrue(vm.uiState.value.selectedItemIds.isEmpty())

        // Lock clears selection state completely and applySelectionAfterBulkMove while locked keeps it empty
        vm.replaceItems(listOf(item2))
        vm.enterSelectionMode("p-2")
        vm.lock("locked")
        assertFalse(vm.uiState.value.isSelectionMode)
        assertTrue(vm.uiState.value.selectedItemIds.isEmpty())
        vm.applySelectionAfterBulkMove(setOf("p-2"))
        assertFalse(vm.uiState.value.isSelectionMode)
        assertTrue(vm.uiState.value.selectedItemIds.isEmpty())
    }
}
