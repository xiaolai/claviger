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

    fun decode(blob: ByteArray): Pair<ByteArray, ByteArray>? =
        BiometricKeyStore.decodeEnvelope(blob)?.let { (iv, ciphertext) -> iv to ciphertext }
}

/**
 * Hardware-backed AndroidKeyStore + BiometricPrompt vault key wrapper.
 *
 * Uses AES/GCM/NoPadding with `setUserAuthenticationRequired(true)` so the keystore
 * key can only be unlocked after a fresh BIOMETRIC_STRONG authentication.
 */
class BiometricVaultUnlock(private val context: Context) {
    companion object {
        const val PREF_BIOMETRIC_ENABLED = BiometricKeyStore.UNLOCK_ENABLED
    }

    private val prefs by lazy {
        context.getSharedPreferences(BiometricKeyStore.PREFS_NAME, Context.MODE_PRIVATE)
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

    fun hasEnrolledWrappedKey(): Boolean = !prefs.getString(BiometricKeyStore.KEY_WRAPPED_BLOB, null).isNullOrBlank()

    fun clearEnrolledKey() {
        prefs.edit().remove(BiometricKeyStore.KEY_WRAPPED_BLOB).apply()
        runCatching {
            val ks = KeyStore.getInstance(BiometricKeyStore.PROVIDER).apply { load(null) }
            if (ks.containsAlias(BiometricKeyStore.KEY_ALIAS)) {
                ks.deleteEntry(BiometricKeyStore.KEY_ALIAS)
            }
        }
    }

    private fun getOrCreateSecretKey(): SecretKey {
        val ks = KeyStore.getInstance(BiometricKeyStore.PROVIDER).apply { load(null) }
        (ks.getKey(BiometricKeyStore.KEY_ALIAS, null) as? SecretKey)?.let { return it }

        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, BiometricKeyStore.PROVIDER)
        val builder = KeyGenParameterSpec.Builder(
            BiometricKeyStore.KEY_ALIAS,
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
            Cipher.getInstance(BiometricKeyStore.TRANSFORMATION).apply {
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
                            .putString(BiometricKeyStore.KEY_WRAPPED_BLOB, Base64.encodeToString(blob, Base64.NO_WRAP))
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
            .setTitle(activity.getString(R.string.biometric_enroll_title))
            .setSubtitle(activity.getString(R.string.biometric_enroll_subtitle))
            .setAllowedAuthenticators(authenticators)
        if (authenticators and BiometricManager.Authenticators.DEVICE_CREDENTIAL == 0) {
            infoBuilder.setNegativeButtonText(activity.getString(R.string.common_cancel))
        }
        val info = infoBuilder.build()

        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    fun unlockWithBiometrics(
        activity: FragmentActivity,
        onUnlocked: (ByteArray) -> Unit,
        onError: (String) -> Unit,
    ) {
        val unlock = runCatching { BiometricKeyStore.prepareUnlock(context) }.getOrElse {
            onError(it.message ?: "Failed to initialize decrypt cipher")
            return
        }

        val prompt = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    runCatching {
                        unlock.unwrap(result.cryptoObject?.cipher)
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
            .setTitle(activity.getString(R.string.biometric_unlock_title))
            .setSubtitle(activity.getString(R.string.biometric_unlock_subtitle))
            .setAllowedAuthenticators(authenticators)
        if (authenticators and BiometricManager.Authenticators.DEVICE_CREDENTIAL == 0) {
            infoBuilder.setNegativeButtonText(activity.getString(R.string.biometric_use_master_password))
        }
        val info = infoBuilder.build()

        prompt.authenticate(info, BiometricPrompt.CryptoObject(unlock.cipher))
    }
}
