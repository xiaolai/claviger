package dev.claviger.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

private class TestVaultSessionHandle : VaultSessionHandle {
    override fun close() = Unit
}

class MobbinPolishStateTest {

    @Test
    fun evaluatePasswordStrength_scoresAcrossAllFourTiers() {
        assertEquals(PasswordStrength.Weak, evaluatePasswordStrength("12345"))
        assertEquals(PasswordStrength.Fair, evaluatePasswordStrength("password1234"))
        assertEquals(PasswordStrength.Good, evaluatePasswordStrength("StrongPass12"))
        assertEquals(PasswordStrength.Strong, evaluatePasswordStrength("Tr0ub4dor&3!Extra"))
    }

    @Test
    fun generateConfiguredPassword_respectsAvoidAmbiguousAndPassphraseOptions() {
        val randomOpts = GeneratorOptions(
            passphraseMode = false,
            length = 32,
            useUpper = true,
            useLower = true,
            useDigits = true,
            useSymbols = false,
            avoidAmbiguous = true,
        )
        val generated = generateConfiguredPassword(randomOpts)
        assertEquals(32, generated.length)
        assertTrue(generated.none { it in setOf('O', '0', 'I', 'l', '1') })

        val phraseOpts = GeneratorOptions(
            passphraseMode = true,
            wordCount = 5,
            passphraseSeparator = "_",
            passphraseCapitalize = true,
        )
        val phrase = generateConfiguredPassword(phraseOpts)
        val parts = phrase.split("_")
        assertEquals(5, parts.size)
        assertTrue(parts.all { it.first().isUpperCase() })
    }

    @Test
    fun vaultViewModel_generatorHistoryCappedAndClearedOnLockWhilePreservingPreferences() {
        val vm = VaultViewModel()
        vm.attachSessionHandle(TestVaultSessionHandle(), emptyList())
        vm.setAutofillEnabled(true)
        vm.setLocalVaultName("family.claviger")
        val customOptions = GeneratorOptions(length = 28, avoidAmbiguous = true)
        vm.updateGeneratorOptions(customOptions)

        repeat(15) { idx ->
            vm.recordGeneratedPassword("pw-$idx")
        }
        assertEquals(10, vm.uiState.value.generatedHistory.size)
        assertEquals("pw-14", vm.uiState.value.generatedHistory.first())

        vm.lock("User locked")
        val locked = vm.uiState.value
        assertFalse(locked.unlocked)
        assertTrue(locked.generatedHistory.isEmpty())
        assertTrue(locked.autofillEnabled)
        assertEquals("family.claviger", locked.localVaultName)
        assertEquals(customOptions, locked.generatorOptions)
    }

    @Test
    fun totpRevealKey_isolatesTotpRevealFromPasswordReveal() {
        val vm = VaultViewModel()
        vm.attachSessionHandle(TestVaultSessionHandle(), emptyList())
        vm.revealSecret(totpRevealKey("item-42"), "123 456")

        assertEquals("123 456", vm.uiState.value.revealedSecrets[totpRevealKey("item-42")])
        assertFalse(vm.uiState.value.revealedSecrets.containsKey("item-42"))
    }

    @Test
    fun startEdit_requiresRepromptBeforeCreatingDraftForProtectedItem() {
        val vm = VaultViewModel()
        val protectedItem = VaultItemSummary(
            id = "item-protected",
            name = "Prod Root",
            subtitle = "root",
            kind = VaultCategory.Logins,
            username = "root",
            password = "super-secret-password",
            reprompt = true,
        )
        val regularItem = protectedItem.copy(id = "item-regular", reprompt = false)
        vm.attachSessionHandle(TestVaultSessionHandle(), listOf(protectedItem, regularItem))

        vm.startEdit(protectedItem)
        assertEquals(null, vm.uiState.value.editDraft)
        assertEquals(RepromptActionKind.EditItem, vm.uiState.value.pendingReprompt?.action)
        assertEquals("item-protected", vm.uiState.value.pendingReprompt?.itemId)

        vm.dismissReprompt()
        vm.startEdit(protectedItem, repromptVerified = true)
        assertEquals("item-protected", vm.uiState.value.editDraft?.itemId)
        assertEquals("super-secret-password", vm.uiState.value.editDraft?.password)

        vm.startEdit(regularItem)
        assertEquals("item-regular", vm.uiState.value.editDraft?.itemId)
    }

    @Test
    fun pendingLocalVault_suppressesBiometricAndPinQuickUnlock() {
        val vm = VaultViewModel()
        vm.setBiometricEnabled(true)
        vm.setPinState(enabled = true, length = 6, failedAttempts = 0)
        assertTrue(vm.uiState.value.effectiveBiometricEnabled)
        assertTrue(vm.uiState.value.effectivePinEnabled)

        vm.stagePendingLocalVault(
            PendingLocalVault(
                fileName = "staged-backup.json",
                server = "https://vault.staged.example",
                email = "staged@example.com",
                snapshot = org.json.JSONObject(),
            ),
        )
        assertFalse(vm.uiState.value.effectiveBiometricEnabled)
        assertFalse(vm.uiState.value.effectivePinEnabled)

        vm.clearPendingLocalVault()
        assertTrue(vm.uiState.value.effectiveBiometricEnabled)
        assertTrue(vm.uiState.value.effectivePinEnabled)
    }
}
