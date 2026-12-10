package dev.claviger.android;

import android.content.Context;
import android.util.Base64;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

final class BiometricKeyStore {
    static final String PROVIDER = "AndroidKeyStore";
    static final String KEY_ALIAS = "dev.claviger.android.biometric_unlock_key";
    static final String TRANSFORMATION = "AES/GCM/NoPadding";
    static final String PREFS_NAME = "claviger_biometric_store";
    static final String KEY_WRAPPED_BLOB = "wrapped_unlock_key";
    static final String UNLOCK_ENABLED = "pref_biometric_unlock";

    final Cipher cipher;
    private final byte[] ciphertext;

    private BiometricKeyStore(Cipher cipher, byte[] ciphertext) {
        this.cipher = cipher;
        this.ciphertext = ciphertext;
    }

    static byte[][] decodeEnvelope(byte[] blob) {
        if (blob.length <= 13 || blob[0] != 12) return null;
        return new byte[][] { Arrays.copyOfRange(blob, 1, 13), Arrays.copyOfRange(blob, 13, blob.length) };
    }

    static BiometricKeyStore prepareUnlock(Context context) throws Exception {
        String encoded = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(KEY_WRAPPED_BLOB, null);
        if (encoded == null || encoded.trim().isEmpty()) throw new IllegalStateException("No biometric key enrolled");
        byte[][] envelope = decodeEnvelope(Base64.decode(encoded, Base64.NO_WRAP));
        if (envelope == null) throw new IllegalArgumentException("Corrupted biometric envelope");
        KeyStore keyStore = KeyStore.getInstance(PROVIDER);
        keyStore.load(null);
        SecretKey key = (SecretKey)keyStore.getKey(KEY_ALIAS, null);
        if (key == null) throw new IllegalStateException("Keystore key invalidated or missing");
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, envelope[0]));
        return new BiometricKeyStore(cipher, envelope[1]);
    }

    byte[] unwrap(Cipher authenticatedCipher) throws Exception {
        if (authenticatedCipher == null) throw new IllegalStateException("Missing authenticated cipher");
        return authenticatedCipher.doFinal(ciphertext);
    }
}
