package dev.claviger.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import org.json.JSONObject

class BiometricVaultUnlockTest {

    @Test
    fun biometricEnvelope_roundTripsIvAndCiphertext() {
        val iv = ByteArray(12) { (it + 1).toByte() }
        val ciphertext = byteArrayOf(10, 20, 30, 40, 50, 60)

        val blob = BiometricEnvelope.encode(iv, ciphertext)
        val decoded = BiometricEnvelope.decode(blob)

        assertNotNull(decoded)
        assertArrayEquals(iv, decoded!!.first)
        assertArrayEquals(ciphertext, decoded.second)
    }

    @Test
    fun biometricEnvelope_rejectsTruncatedOrInvalidBlobs() {
        assertNull(BiometricEnvelope.decode(ByteArray(0)))
        assertNull(BiometricEnvelope.decode(ByteArray(13)))
        val wrongIvLen = ByteArray(20).apply { this[0] = 16 }
        assertNull(BiometricEnvelope.decode(wrongIvLen))
    }

    @Test(expected = IllegalArgumentException::class)
    fun biometricEnvelope_rejectsNon12ByteIv() {
        BiometricEnvelope.encode(ByteArray(16), byteArrayOf(1, 2, 3))
    }

    @Test
    fun credentialPromptCanBorrowOnlyWhileVaultSessionIsUnlockedAndWithinDeadline() {
        var elapsed = 10_000L
        val vm = VaultViewModel(clockElapsedMs = { elapsed })
        val session = VaultClient.Session(JSONObject(), JSONObject(), null, null)

        assertNull(vm.clientSessionForCredentialPrompt())
        vm.setAutoLockTimeoutSeconds(5)
        vm.attachSession(session, emptyList())
        assertSame(session, vm.clientSessionForCredentialPrompt())

        vm.onAppBackgrounded()
        elapsed += 4_999
        assertSame(session, vm.clientSessionForCredentialPrompt())
        elapsed++
        assertNull(vm.clientSessionForCredentialPrompt())

        vm.onAppForegrounded()
        assertFalse(vm.uiState.value.unlocked)
        vm.attachSession(VaultClient.Session(JSONObject(), JSONObject(), null, null), emptyList())
        vm.lock()
        assertNull(vm.clientSessionForCredentialPrompt())
    }

    @Test
    fun vaultViewModel_exportsRealUnlockKeyOnlyWhenUnlockedAndWipesOnLock() {
        val vm = VaultViewModel()
        assertNull(vm.exportUnlockKeyCopy())
        assertFalse(vm.hasActiveSession())

        val realKey = ByteArray(32) { (it + 7).toByte() }
        val session = object : VaultSessionHandle {
            override fun close() {}
        }
        vm.setBiometricAvailability(true)
        vm.setBiometricEnabled(true)
        vm.attachSessionHandle(newSession = session, initialItems = emptyList(), unlockKey = realKey)

        assertTrue(vm.uiState.value.unlocked)
        assertTrue(vm.hasActiveSession())
        assertArrayEquals(realKey, vm.exportUnlockKeyCopy())

        vm.lock("Locked by user")
        assertFalse(vm.uiState.value.unlocked)
        assertFalse(vm.hasActiveSession())
        assertNull(vm.exportUnlockKeyCopy())
        assertTrue(vm.uiState.value.biometricAvailable)
        assertTrue(vm.uiState.value.biometricEnabled)
        assertEquals("Locked by user", vm.uiState.value.statusMessage)
    }
}
