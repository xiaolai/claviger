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
}
