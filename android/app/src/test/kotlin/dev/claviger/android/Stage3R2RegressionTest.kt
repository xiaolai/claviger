package dev.claviger.android

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class Stage3R2RegressionTest {

    @Test
    fun lockPreservesPendingLocalVaultStateWithoutDesync() {
        val vm = VaultViewModel()
        vm.setBiometricEnabled(true)
        vm.setPinState(enabled = true, length = 6, failedAttempts = 0)
        vm.setLocalVaultName("staged-backup.json")
        vm.stagePendingLocalVault(
            PendingLocalVault(
                fileName = "staged-backup.json",
                server = "https://vault.staged.example",
                email = "staged@example.com",
                snapshot = JSONObject(),
            ),
        )

        assertTrue(vm.uiState.value.hasPendingLocalVault)
        assertFalse(vm.uiState.value.effectiveBiometricEnabled)
        assertFalse(vm.uiState.value.effectivePinEnabled)

        vm.lock("Vault locked in background")

        assertFalse(vm.uiState.value.unlocked)
        assertTrue(vm.uiState.value.hasPendingLocalVault)
        assertEquals("staged-backup.json", vm.uiState.value.localVaultName)
        assertFalse(vm.uiState.value.effectiveBiometricEnabled)
        assertFalse(vm.uiState.value.effectivePinEnabled)
    }

    @Test
    fun backToCachedVaultClearsDirtyStagedLoginFields() {
        val reset = resetUnlockFieldsForCachedVault(
            initialServerUrl = "https://vault.cached.example",
            initialEmail = "cached@example.com",
        )

        assertEquals("https://vault.cached.example", reset.serverUrl)
        assertEquals("cached@example.com", reset.email)
        assertEquals("", reset.masterPassword)
        assertEquals("", reset.otpCode)
        assertFalse(reset.showTwoFactorField)
        assertFalse(reset.useMasterPasswordFallback)
    }

    @Test
    fun repromptVerifiesAgainstActiveSessionSnapshotOnly() {
        var invokedWith: Pair<String, String>? = null
        val ok = verifyRepromptWithActiveSession("active-session-snapshot", "correct-pw") { snapshot, pw ->
            invokedWith = snapshot to pw
            pw == "correct-pw"
        }
        assertTrue(ok)
        assertEquals("active-session-snapshot" to "correct-pw", invokedWith)

        var calledForNull = false
        val nullSession = verifyRepromptWithActiveSession<String>(null, "correct-pw") { _, _ ->
            calledForNull = true
            true
        }
        assertFalse(nullSession)
        assertFalse(calledForNull)

        var calledForEmpty = false
        val emptyPw = verifyRepromptWithActiveSession("active-session-snapshot", "") { _, _ ->
            calledForEmpty = true
            true
        }
        assertFalse(emptyPw)
        assertFalse(calledForEmpty)

        val failed = verifyRepromptWithActiveSession("active-session-snapshot", "wrong-pw") { _, _ ->
            throw IllegalStateException("bad password")
        }
        assertFalse(failed)
    }
}
