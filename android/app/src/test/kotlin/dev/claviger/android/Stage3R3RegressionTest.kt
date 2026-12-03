package dev.claviger.android

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class Stage3R3RegressionTest {

    private class FakeSessionHandle : VaultSessionHandle {
        var closed = false
        override fun close() {
            closed = true
        }
    }

    @Test
    fun pendingLocalVaultStagingOwnedByViewModelSurvivesRecreationWithoutOverwritingCachedDefaults() {
        val vm = VaultViewModel()
        vm.setAuthDefaults(
            serverUrl = "https://vault.cached.example",
            email = "cached@example.com",
            hasCachedVault = true,
        )
        vm.setLocalVaultName("cached-local.json")

        val staged = PendingLocalVault(
            fileName = "staged-backup.json",
            server = "https://vault.staged.example",
            email = "staged@example.com",
            snapshot = JSONObject(),
        )
        vm.stagePendingLocalVault(staged)

        // Cached defaults must remain intact while effective UI values reflect staged vault
        assertEquals(staged, vm.pendingLocalVault())
        assertTrue(vm.uiState.value.hasPendingLocalVault)
        assertEquals("https://vault.cached.example", vm.uiState.value.serverUrl)
        assertEquals("cached@example.com", vm.uiState.value.email)
        assertEquals("cached-local.json", vm.uiState.value.localVaultName)
        assertEquals("https://vault.staged.example", vm.uiState.value.effectiveServerUrl)
        assertEquals("staged@example.com", vm.uiState.value.effectiveEmail)
        assertEquals("staged-backup.json", vm.uiState.value.effectiveLocalVaultName)

        // Simulate Activity recreation (onCreate re-hydrating prefs + lock)
        vm.setAuthDefaults(
            serverUrl = "https://vault.cached.example",
            email = "cached@example.com",
            hasCachedVault = true,
        )
        vm.setLocalVaultName("cached-local.json")
        vm.lock("Recreated")

        assertEquals(staged, vm.pendingLocalVault())
        assertTrue(vm.uiState.value.hasPendingLocalVault)
        assertEquals("https://vault.staged.example", vm.uiState.value.effectiveServerUrl)
        assertEquals("staged@example.com", vm.uiState.value.effectiveEmail)
        assertEquals("staged-backup.json", vm.uiState.value.effectiveLocalVaultName)
    }

    @Test
    fun backToCachedVaultClearsStagingAndRestoresCachedAccountDefaults() {
        val vm = VaultViewModel()
        vm.setAuthDefaults(
            serverUrl = "https://vault.cached.example",
            email = "cached@example.com",
            hasCachedVault = true,
        )
        val staged = PendingLocalVault(
            fileName = "staged-backup.json",
            server = "https://vault.staged.example",
            email = "staged@example.com",
            snapshot = JSONObject(),
        )
        vm.stagePendingLocalVault(staged)
        assertTrue(vm.uiState.value.hasPendingLocalVault)

        // Simulate clicking "Back to Cached Vault"
        vm.clearPendingLocalVault()
        val reset = resetUnlockFieldsForCachedVault(
            initialServerUrl = vm.uiState.value.serverUrl,
            initialEmail = vm.uiState.value.email,
        )

        assertNull(vm.pendingLocalVault())
        assertFalse(vm.uiState.value.hasPendingLocalVault)
        assertEquals("https://vault.cached.example", vm.uiState.value.effectiveServerUrl)
        assertEquals("cached@example.com", vm.uiState.value.effectiveEmail)
        assertEquals("https://vault.cached.example", reset.serverUrl)
        assertEquals("cached@example.com", reset.email)
    }

    @Test
    fun repromptPostAsyncRecheckRejectsLockedReunlockedOrReplacedPrompt() {
        val vm = VaultViewModel()
        val req1 = PendingRepromptRequest("item-1", "Bank", RepromptActionKind.CopyPassword)
        val req2 = PendingRepromptRequest("item-2", "Email", RepromptActionKind.RevealPassword)

        // Locked: cannot capture context
        vm.requestReprompt(req1)
        assertNull(vm.captureRepromptContext())

        // Attach session and request reprompt
        vm.attachSessionHandle(FakeSessionHandle(), emptyList())
        vm.requestReprompt(req1)
        val ctx1 = vm.captureRepromptContext()
        assertNotNull(ctx1)
        val (epoch1, token1) = ctx1!!
        assertTrue(vm.canCompleteReprompt(epoch1, token1, req1))

        // Case 1: dismissed mid-flight -> rejected
        vm.dismissReprompt()
        assertFalse(vm.canCompleteReprompt(epoch1, token1, req1))

        // Case 2: replaced with another prompt -> old token rejected, new token accepted
        vm.requestReprompt(req2)
        assertFalse(vm.canCompleteReprompt(epoch1, token1, req1))
        val (epoch2, token2) = vm.captureRepromptContext()!!
        assertEquals(epoch1, epoch2)
        assertTrue(token2 > token1)
        assertTrue(vm.canCompleteReprompt(epoch2, token2, req2))

        // Case 3: locked mid-flight -> rejected
        vm.lock("Backgrounded")
        assertFalse(vm.canCompleteReprompt(epoch2, token2, req2))

        // Case 4: re-unlocked with new session and same request -> old epoch still rejected
        vm.attachSessionHandle(FakeSessionHandle(), emptyList())
        vm.requestReprompt(req2)
        assertFalse(vm.canCompleteReprompt(epoch2, token2, req2))
        val (epoch3, token3) = vm.captureRepromptContext()!!
        assertTrue(epoch3 > epoch2)
        assertTrue(vm.canCompleteReprompt(epoch3, token3, req2))
    }

    @Test
    fun cachedOnlyWithStagedLocalVaultUnlocksStagedSnapshotAndPreservesOnWrongPassword() {
        val vm = VaultViewModel()
        vm.setAuthDefaults(
            serverUrl = "https://vault.cached.example",
            email = "cached@example.com",
            hasCachedVault = true,
        )
        val stagedSnapshot = JSONObject()
        val staged = PendingLocalVault(
            fileName = "staged-backup.json",
            server = "https://vault.staged.example",
            email = "staged@example.com",
            snapshot = stagedSnapshot,
        )
        vm.stagePendingLocalVault(staged)

        // Even when cachedOnly credentials carry stale/mismatched server or email,
        // staged pendingLocalVault must be selected instead of falling back to disk cached vault.
        val cachedOnlyCreds = AuthCredentials(
            serverUrl = "https://vault.cached.example",
            email = "cached@example.com",
            masterPassword = "wrong-password",
            cachedOnly = true,
        )
        assertTrue(shouldUnlockPendingLocalVault(vm.pendingLocalVault(), cachedOnlyCreds))

        // Simulate failed unlock (wrong password): error is set and staged selection is preserved.
        vm.setAuthenticating(authenticating = true, error = null)
        vm.setAuthenticating(authenticating = false, error = "Invalid master password")
        assertEquals(staged, vm.pendingLocalVault())
        assertTrue(vm.uiState.value.hasPendingLocalVault)
        assertEquals("staged-backup.json", vm.uiState.value.effectiveLocalVaultName)

        // Non-cachedOnly credentials for a different account must NOT use the staged snapshot.
        val switchAccountCreds = AuthCredentials(
            serverUrl = "https://vault.other.example",
            email = "other@example.com",
            masterPassword = "secret",
            cachedOnly = false,
        )
        assertFalse(shouldUnlockPendingLocalVault(vm.pendingLocalVault(), switchAccountCreds))
    }

    @Test
    fun stagingBackupBOverBackupAIncrementsPendingLocalVaultVersion() {
        val vm = VaultViewModel()
        assertEquals(0L, vm.uiState.value.pendingLocalVaultVersion)

        val backupA = PendingLocalVault(
            fileName = "backup-a.json",
            server = "https://vault-a.example",
            email = "a@example.com",
            snapshot = JSONObject(),
        )
        vm.stagePendingLocalVault(backupA)
        assertEquals(1L, vm.uiState.value.pendingLocalVaultVersion)
        assertTrue(vm.uiState.value.hasPendingLocalVault)
        assertEquals("backup-a.json", vm.uiState.value.effectiveLocalVaultName)

        val backupB = PendingLocalVault(
            fileName = "backup-b.json",
            server = "https://vault-b.example",
            email = "b@example.com",
            snapshot = JSONObject(),
        )
        vm.stagePendingLocalVault(backupB)
        assertEquals(2L, vm.uiState.value.pendingLocalVaultVersion)
        assertTrue(vm.uiState.value.hasPendingLocalVault)
        assertEquals("backup-b.json", vm.uiState.value.effectiveLocalVaultName)
        assertEquals("https://vault-b.example", vm.uiState.value.effectiveServerUrl)
        assertEquals("b@example.com", vm.uiState.value.effectiveEmail)
    }
}
