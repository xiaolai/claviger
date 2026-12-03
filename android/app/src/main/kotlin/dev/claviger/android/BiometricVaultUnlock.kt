package dev.claviger.android

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Pure serialization format for an AES/GCM/NoPadding wrapped unlock key:
 * `[ivLength (1 byte)][iv bytes][ciphertext+tag bytes]`.
 */
object BiometricEnvelope {
    private const val GCM_IV_LENGTH = 12

    fun encode(iv: ByteArray, ciphertext: ByteArray): ByteArray {
        require(iv.size == GCM_IV_LENGTH) { "GCM IV must be 12 bytes" }
        require(ciphertext.isNotEmpty()) { "Ciphertext must not be empty" }
        val out = ByteArray(1 + iv.size + ciphertext.size)
        out[0] = iv.size.toByte()
        System.arraycopy(iv, 0, out, 1, iv.size)
        System.arraycopy(ciphertext, 0, out, 1 + iv.size, ciphertext.size)
        return out
    }

    fun decode(blob: ByteArray): Pair<ByteArray, ByteArray>? {
        if (blob.size <= 1 + GCM_IV_LENGTH) return null
        val ivLen = blob[0].toInt() and 0xFF
        if (ivLen != GCM_IV_LENGTH || blob.size <= 1 + ivLen) return null
        val iv = blob.copyOfRange(1, 1 + ivLen)
        val ciphertext = blob.copyOfRange(1 + ivLen, blob.size)
        return iv to ciphertext
    }
}

/**
 * Hardware-backed AndroidKeyStore + BiometricPrompt vault key wrapper.
 *
 * Uses AES/GCM/NoPadding with `setUserAuthenticationRequired(true)` so the keystore
 * key can only be unlocked after a fresh BIOMETRIC_STRONG authentication.
 */
class BiometricVaultUnlock(private val context: Context) {
    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "dev.claviger.android.biometric_unlock_key"
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val GCM_TAG_BITS = 128
        private const val PREFS_NAME = "claviger_biometric_store"
        private const val KEY_WRAPPED_BLOB = "wrapped_unlock_key"
        const val PREF_BIOMETRIC_ENABLED = "pref_biometric_unlock"
    }

    private val prefs by lazy {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    }

    fun isBiometricAvailable(): Boolean {
        val manager = BiometricManager.from(context)
        return manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS ||
            isDeviceCredentialFallbackAvailable()
    }

    fun isDeviceCredentialFallbackAvailable(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return false
        val manager = BiometricManager.from(context)
        val authenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG or
            BiometricManager.Authenticators.DEVICE_CREDENTIAL
        return manager.canAuthenticate(authenticators) == BiometricManager.BIOMETRIC_SUCCESS
    }

    private fun resolvedAuthenticators(): Int {
        val manager = BiometricManager.from(context)
        if (manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
        ) {
            return BiometricManager.Authenticators.BIOMETRIC_STRONG
        }
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            BiometricManager.Authenticators.BIOMETRIC_STRONG or
                BiometricManager.Authenticators.DEVICE_CREDENTIAL
        } else {
            BiometricManager.Authenticators.BIOMETRIC_STRONG
        }
    }

    fun hasEnrolledWrappedKey(): Boolean = !prefs.getString(KEY_WRAPPED_BLOB, null).isNullOrBlank()

    fun clearEnrolledKey() {
        prefs.edit().remove(KEY_WRAPPED_BLOB).apply()
        runCatching {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
        }
    }

    private fun getOrCreateSecretKey(): SecretKey {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            val authTypes = if (resolvedAuthenticators() == BiometricManager.Authenticators.BIOMETRIC_STRONG) {
                KeyProperties.AUTH_BIOMETRIC_STRONG
            } else {
                KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL
            }
            builder.setUserAuthenticationParameters(0, authTypes)
        }
        generator.init(builder.build())
        return generator.generateKey()
    }

    fun enrollUnlockKey(
        activity: FragmentActivity,
        unlockKey: ByteArray,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) {
        val cipher = runCatching {
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, getOrCreateSecretKey())
            }
        }.getOrElse {
            onError(it.message ?: "Failed to initialize keystore cipher")
            return
        }

        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = result.cryptoObject?.cipher ?: run {
                        onError("Missing authenticated cipher")
                        return
                    }
                    runCatching {
                        val encrypted = authedCipher.doFinal(unlockKey)
                        val blob = BiometricEnvelope.encode(authedCipher.iv, encrypted)
                        prefs.edit()
                            .putString(KEY_WRAPPED_BLOB, Base64.encodeToString(blob, Base64.NO_WRAP))
                            .apply()
                    }.onSuccess {
                        onSuccess()
                    }.onFailure {
                        onError(it.message ?: "Failed to wrap unlock key")
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError(errString.toString())
                }
            },
        )

        val authenticators = resolvedAuthenticators()
        val infoBuilder = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Enable Fingerprint / Biometric Unlock")
            .setSubtitle("Authenticate to protect your Claviger unlock key")
            .setAllowedAuthenticators(authenticators)
        if (authenticators and BiometricManager.Authenticators.DEVICE_CREDENTIAL == 0) {
            infoBuilder.setNegativeButtonText("Cancel")
        }
        val info = infoBuilder.build()

        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    fun unlockWithBiometrics(
        activity: FragmentActivity,
        onUnlocked: (ByteArray) -> Unit,
        onError: (String) -> Unit,
    ) {
        val encoded = prefs.getString(KEY_WRAPPED_BLOB, null)
        if (encoded.isNullOrBlank()) {
            onError("No biometric key enrolled")
            return
        }
        val decoded = runCatching { Base64.decode(encoded, Base64.NO_WRAP) }.getOrNull()
        val (iv, ciphertext) = decoded?.let { BiometricEnvelope.decode(it) } ?: run {
            onError("Corrupted biometric envelope")
            return
        }

        val cipher = runCatching {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            val key = ks.getKey(KEY_ALIAS, null) as? SecretKey
                ?: error("Keystore key invalidated or missing")
            Cipher.getInstance(TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(GCM_TAG_BITS, iv))
            }
        }.getOrElse {
            onError(it.message ?: "Failed to initialize decrypt cipher")
            return
        }

        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val authedCipher = result.cryptoObject?.cipher ?: run {
                        onError("Missing authenticated cipher")
                        return
                    }
                    runCatching {
                        authedCipher.doFinal(ciphertext)
                    }.onSuccess { plaintext ->
                        onUnlocked(plaintext)
                    }.onFailure {
                        onError(it.message ?: "Failed to unwrap unlock key")
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    onError(errString.toString())
                }
            },
        )

        val authenticators = resolvedAuthenticators()
        val infoBuilder = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock Claviger")
            .setSubtitle("Use your fingerprint, biometrics, or device credential to unlock")
            .setAllowedAuthenticators(authenticators)
        if (authenticators and BiometricManager.Authenticators.DEVICE_CREDENTIAL == 0) {
            infoBuilder.setNegativeButtonText("Use Master Password")
        }
        val info = infoBuilder.build()

        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }
}
