package dev.claviger.android

import android.content.Context
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

interface PinStorage {
    fun getString(key: String): String?
    fun getInt(key: String, defaultValue: Int): Int
    fun putString(key: String, value: String)
    fun putInt(key: String, value: Int)
    fun remove(key: String)
}

class SharedPreferencesPinStorage(context: Context) : PinStorage {
    private val prefs = context.getSharedPreferences("claviger_pin_store", Context.MODE_PRIVATE)
    override fun getString(key: String): String? = prefs.getString(key, null)
    override fun getInt(key: String, defaultValue: Int): Int = prefs.getInt(key, defaultValue)
    override fun putString(key: String, value: String) {
        prefs.edit().putString(key, value).apply()
    }
    override fun putInt(key: String, value: Int) {
        prefs.edit().putInt(key, value).apply()
    }
    override fun remove(key: String) {
        prefs.edit().remove(key).apply()
    }
}

sealed interface PinUnlockResult {
    data class Success(val unlockKey: ByteArray) : PinUnlockResult
    data class InvalidPin(val remainingAttempts: Int) : PinUnlockResult
    data object WipedRequireMasterPassword : PinUnlockResult
    data object NotEnrolled : PinUnlockResult
}

/**
 * Local PIN unlock using PBKDF2WithHmacSHA256 (200,000 iterations) + 16-byte random salt
 * -> AES-256-GCM wrap of the vault unlock key.
 *
 * Supports 4-digit or 6-digit user choice (default 6) with a hard 5-attempt wipe.
 */
class PinVaultUnlock(
    private val storage: PinStorage,
    private val iterations: Int = PBKDF2_ITERATIONS,
    private val random: SecureRandom = SecureRandom(),
) {
    companion object {
        const val PBKDF2_ITERATIONS = 200_000
        const val SALT_LENGTH_BYTES = 16
        const val GCM_IV_LENGTH_BYTES = 12
        const val GCM_TAG_BITS = 128
        const val KEY_BITS = 256
        const val MAX_FAILED_ATTEMPTS = 5
        const val DEFAULT_PIN_LENGTH = 6
        val SUPPORTED_PIN_LENGTHS = setOf(4, 6)

        private const val KEY_SALT = "pin_salt"
        private const val KEY_BLOB = "pin_wrapped_blob"
        private const val KEY_LENGTH = "pin_length"
        private const val KEY_FAILED_ATTEMPTS = "pin_failed_attempts"
    }

    fun isEnrolled(): Boolean =
        !storage.getString(KEY_BLOB).isNullOrBlank() && !storage.getString(KEY_SALT).isNullOrBlank()

    fun pinLength(): Int = storage.getInt(KEY_LENGTH, DEFAULT_PIN_LENGTH)
        .takeIf { it in SUPPORTED_PIN_LENGTHS } ?: DEFAULT_PIN_LENGTH

    fun failedAttempts(): Int = storage.getInt(KEY_FAILED_ATTEMPTS, 0)

    fun setPreferredPinLength(length: Int) {
        require(length in SUPPORTED_PIN_LENGTHS) { "PIN length must be 4 or 6" }
        // Never overwrite the persisted length of an already-enrolled PIN blob;
        // changing length requires re-enrolling via enrollPin().
        if (!isEnrolled()) {
            storage.putInt(KEY_LENGTH, length)
        }
    }

    fun enrollPin(pin: String, pinLength: Int = DEFAULT_PIN_LENGTH, unlockKey: ByteArray) {
        require(pinLength in SUPPORTED_PIN_LENGTHS) { "PIN length must be 4 or 6" }
        require(pin.length == pinLength && pin.all { it.isDigit() }) {
            "PIN must be exactly $pinLength numeric digits"
        }
        require(unlockKey.isNotEmpty()) { "Unlock key must not be empty" }

        val salt = ByteArray(SALT_LENGTH_BYTES).also { random.nextBytes(it) }
        val iv = ByteArray(GCM_IV_LENGTH_BYTES).also { random.nextBytes(it) }
        val derivedKey = deriveAesKey(pin, salt)
        try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, derivedKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            }
            val ciphertext = cipher.doFinal(unlockKey)
            val blob = BiometricEnvelope.encode(iv, ciphertext)
            val encoder = Base64.getEncoder()
            storage.putString(KEY_SALT, encoder.encodeToString(salt))
            storage.putString(KEY_BLOB, encoder.encodeToString(blob))
            storage.putInt(KEY_LENGTH, pinLength)
            storage.putInt(KEY_FAILED_ATTEMPTS, 0)
        } finally {
            derivedKey.encoded?.fill(0)
        }
    }

    fun unlockWithPin(pin: String): PinUnlockResult {
        val saltB64 = storage.getString(KEY_SALT)
        val blobB64 = storage.getString(KEY_BLOB)
        if (saltB64.isNullOrBlank() || blobB64.isNullOrBlank()) {
            return PinUnlockResult.NotEnrolled
        }
        val expectedLength = pinLength()
        if (pin.length != expectedLength || !pin.all { it.isDigit() }) {
            return recordFailedAttempt()
        }

        val decoder = Base64.getDecoder()
        val salt = runCatching { decoder.decode(saltB64) }.getOrNull() ?: return wipeAndReturn()
        val blob = runCatching { decoder.decode(blobB64) }.getOrNull() ?: return wipeAndReturn()
        val (iv, ciphertext) = BiometricEnvelope.decode(blob) ?: return wipeAndReturn()

        val derivedKey = deriveAesKey(pin, salt)
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, derivedKey, GCMParameterSpec(GCM_TAG_BITS, iv))
            }
            val plaintext = cipher.doFinal(ciphertext)
            storage.putInt(KEY_FAILED_ATTEMPTS, 0)
            PinUnlockResult.Success(plaintext)
        } catch (_: Exception) {
            recordFailedAttempt()
        } finally {
            derivedKey.encoded?.fill(0)
        }
    }

    fun wipePin() {
        storage.remove(KEY_SALT)
        storage.remove(KEY_BLOB)
        storage.putInt(KEY_FAILED_ATTEMPTS, 0)
    }

    private fun recordFailedAttempt(): PinUnlockResult {
        val next = failedAttempts() + 1
        return if (next >= MAX_FAILED_ATTEMPTS) {
            wipeAndReturn()
        } else {
            storage.putInt(KEY_FAILED_ATTEMPTS, next)
            PinUnlockResult.InvalidPin(remainingAttempts = MAX_FAILED_ATTEMPTS - next)
        }
    }

    private fun wipeAndReturn(): PinUnlockResult {
        wipePin()
        return PinUnlockResult.WipedRequireMasterPassword
    }

    private fun deriveAesKey(pin: String, salt: ByteArray): SecretKeySpec {
        val spec = PBEKeySpec(pin.toCharArray(), salt, iterations, KEY_BITS)
        return try {
            val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
            SecretKeySpec(factory.generateSecret(spec).encoded, "AES")
        } finally {
            spec.clearPassword()
        }
    }
}

/**
 * Pure UI state model for PIN setup / change dialogs.
 * Owns the user-selected PIN length (4 or 6) locally so tapping a length chip
 * immediately updates validation, dot indicators, and confirmation without
 * mutating persisted PIN metadata before confirmation.
 */
data class PinSetupState(
    val selectedLength: Int = PinVaultUnlock.DEFAULT_PIN_LENGTH,
    val pinInput: String = "",
    val confirmInput: String = "",
) {
    init {
        require(selectedLength in PinVaultUnlock.SUPPORTED_PIN_LENGTHS) {
            "PIN length must be 4 or 6"
        }
    }

    val pinComplete: Boolean
        get() = pinInput.length == selectedLength && pinInput.all { it.isDigit() }

    val confirmComplete: Boolean
        get() = confirmInput.length == selectedLength && confirmInput.all { it.isDigit() }

    val hasMismatch: Boolean
        get() = pinComplete && confirmComplete && pinInput != confirmInput

    val canSubmit: Boolean
        get() = pinComplete && confirmComplete && pinInput == confirmInput

    /** Active dot count shown in the indicator strip (tracks confirm once primary PIN is complete). */
    val activeDotCount: Int
        get() = if (pinComplete && confirmInput.isNotEmpty()) confirmInput.length else pinInput.length

    fun selectLength(length: Int): PinSetupState {
        val normalized = length.takeIf { it in PinVaultUnlock.SUPPORTED_PIN_LENGTHS }
            ?: PinVaultUnlock.DEFAULT_PIN_LENGTH
        if (normalized == selectedLength) return this
        return copy(selectedLength = normalized, pinInput = "", confirmInput = "")
    }

    fun updatePin(raw: String): PinSetupState =
        copy(pinInput = raw.filter { it.isDigit() }.take(selectedLength))

    fun updateConfirm(raw: String): PinSetupState =
        copy(confirmInput = raw.filter { it.isDigit() }.take(selectedLength))

    fun validatedPin(): Pair<String, Int>? =
        if (canSubmit) pinInput to selectedLength else null
}
