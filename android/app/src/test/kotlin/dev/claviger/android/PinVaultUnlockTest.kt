package dev.claviger.android

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

private class InMemoryPinStorage : PinStorage {
    private val strings = mutableMapOf<String, String>()
    private val ints = mutableMapOf<String, Int>()

    override fun getString(key: String): String? = strings[key]
    override fun getInt(key: String, defaultValue: Int): Int = ints[key] ?: defaultValue
    override fun putString(key: String, value: String) {
        strings[key] = value
    }
    override fun putInt(key: String, value: Int) {
        ints[key] = value
    }
    override fun remove(key: String) {
        strings.remove(key)
        ints.remove(key)
    }
}

class PinVaultUnlockTest {

    @Test
    fun pinUnlock_4DigitRoundTripSucceeds() {
        val storage = InMemoryPinStorage()
        val pinUnlock = PinVaultUnlock(storage, iterations = 1_000)
        val unlockKey = ByteArray(32) { (it + 3).toByte() }

        pinUnlock.enrollPin(pin = "2468", pinLength = 4, unlockKey = unlockKey)
        assertTrue(pinUnlock.isEnrolled())
        assertEquals(4, pinUnlock.pinLength())

        val result = pinUnlock.unlockWithPin("2468")
        assertTrue(result is PinUnlockResult.Success)
        assertArrayEquals(unlockKey, (result as PinUnlockResult.Success).unlockKey)
        assertEquals(0, pinUnlock.failedAttempts())
    }

    @Test
    fun pinUnlock_6DigitDefaultRoundTripSucceeds() {
        val storage = InMemoryPinStorage()
        val pinUnlock = PinVaultUnlock(storage, iterations = 1_000)
        val unlockKey = ByteArray(32) { (it + 9).toByte() }

        assertEquals(6, pinUnlock.pinLength())
        pinUnlock.enrollPin(pin = "135790", unlockKey = unlockKey)
        assertTrue(pinUnlock.isEnrolled())
        assertEquals(6, pinUnlock.pinLength())

        val result = pinUnlock.unlockWithPin("135790")
        assertTrue(result is PinUnlockResult.Success)
        assertArrayEquals(unlockKey, (result as PinUnlockResult.Success).unlockKey)
    }

    @Test
    fun pinUnlock_hardFiveAttemptWipeDeletesBlobAndRequiresMasterPassword() {
        val storage = InMemoryPinStorage()
        val pinUnlock = PinVaultUnlock(storage, iterations = 1_000)
        val unlockKey = ByteArray(32) { (it + 11).toByte() }

        pinUnlock.enrollPin(pin = "654321", pinLength = 6, unlockKey = unlockKey)

        // Attempts 1..4 decrement remaining attempts while keeping blob enrolled
        for (attempt in 1..4) {
            val res = pinUnlock.unlockWithPin("000000")
            assertEquals(PinUnlockResult.InvalidPin(remainingAttempts = 5 - attempt), res)
            assertTrue(pinUnlock.isEnrolled())
            assertEquals(attempt, pinUnlock.failedAttempts())
        }

        // 5th wrong attempt triggers hard wipe
        val fifth = pinUnlock.unlockWithPin("000000")
        assertEquals(PinUnlockResult.WipedRequireMasterPassword, fifth)
        assertFalse(pinUnlock.isEnrolled())
        assertEquals(0, pinUnlock.failedAttempts())

        // Even the original correct PIN is now rejected as NotEnrolled
        assertEquals(PinUnlockResult.NotEnrolled, pinUnlock.unlockWithPin("654321"))
    }

    @Test
    fun pinUnlock_defaultsTo200kPbkdf2Iterations() {
        assertEquals(200_000, PinVaultUnlock.PBKDF2_ITERATIONS)
        assertEquals(16, PinVaultUnlock.SALT_LENGTH_BYTES)
        assertEquals(5, PinVaultUnlock.MAX_FAILED_ATTEMPTS)
    }

    @Test
    fun pinSetupState_initial4DigitSetupDoesNotRequire6Digits() {
        // Starts at default 6 digits, user selects 4 digits on initial setup
        var state = PinSetupState(selectedLength = PinVaultUnlock.DEFAULT_PIN_LENGTH)
        assertEquals(6, state.selectedLength)

        state = state.selectLength(4)
        assertEquals(4, state.selectedLength)
        assertFalse(state.canSubmit)

        // Extra digits and non-digits are stripped/clamped to 4
        state = state.updatePin("12a3456")
        assertEquals("1234", state.pinInput)
        assertTrue(state.pinComplete)
        assertFalse(state.canSubmit)

        // Mismatching confirm blocks submit and flags error
        state = state.updateConfirm("9999")
        assertTrue(state.hasMismatch)
        assertFalse(state.canSubmit)

        // Matching 4-digit confirm enables submit and produces exact (pin, 4)
        state = state.updateConfirm("1234")
        assertFalse(state.hasMismatch)
        assertTrue(state.canSubmit)
        val validated = state.validatedPin()
        assertEquals("1234" to 4, validated)

        // End-to-end enroll + unlock with the 4-digit PIN
        val storage = InMemoryPinStorage()
        val pinUnlock = PinVaultUnlock(storage, iterations = 1_000)
        val unlockKey = ByteArray(32) { (it + 7).toByte() }
        pinUnlock.enrollPin(validated!!.first, validated.second, unlockKey)
        assertEquals(4, pinUnlock.pinLength())

        val result = pinUnlock.unlockWithPin("1234")
        assertTrue(result is PinUnlockResult.Success)
        assertArrayEquals(unlockKey, (result as PinUnlockResult.Success).unlockKey)
    }

    @Test
    fun pinSetupState_initial6DigitSetupAndSwitchClearsInputs() {
        var state = PinSetupState(selectedLength = 4)
            .updatePin("1234")
            .updateConfirm("1234")
        assertTrue(state.canSubmit)

        // Switching to 6 digits clears previous inputs
        state = state.selectLength(6)
        assertEquals(6, state.selectedLength)
        assertEquals("", state.pinInput)
        assertEquals("", state.confirmInput)
        assertFalse(state.canSubmit)

        state = state.updatePin("123456").updateConfirm("123456")
        assertTrue(state.canSubmit)
        val validated = state.validatedPin()
        assertEquals("123456" to 6, validated)

        val storage = InMemoryPinStorage()
        val pinUnlock = PinVaultUnlock(storage, iterations = 1_000)
        val unlockKey = ByteArray(32) { (it + 13).toByte() }
        pinUnlock.enrollPin(validated!!.first, validated.second, unlockKey)
        assertEquals(6, pinUnlock.pinLength())

        val result = pinUnlock.unlockWithPin("123456")
        assertTrue(result is PinUnlockResult.Success)
        assertArrayEquals(unlockKey, (result as PinUnlockResult.Success).unlockKey)
    }

    @Test
    fun setPreferredPinLength_doesNotCorruptAlreadyEnrolledPinLength() {
        val storage = InMemoryPinStorage()
        val pinUnlock = PinVaultUnlock(storage, iterations = 1_000)
        val unlockKey = ByteArray(32) { (it + 21).toByte() }

        pinUnlock.enrollPin(pin = "654321", pinLength = 6, unlockKey = unlockKey)
        assertEquals(6, pinUnlock.pinLength())

        // Attempting to change preferred length without re-enrolling must NOT break unlock
        pinUnlock.setPreferredPinLength(4)
        assertEquals(6, pinUnlock.pinLength())

        val result = pinUnlock.unlockWithPin("654321")
        assertTrue(result is PinUnlockResult.Success)
        assertArrayEquals(unlockKey, (result as PinUnlockResult.Success).unlockKey)
    }
}
