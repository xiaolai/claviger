package dev.claviger.android;

import java.security.SecureRandom;
import org.json.JSONObject;

final class VaultGenerator {
    private static final SecureRandom random = new SecureRandom();
    private static final String[] groups = {
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789", "!@#$%^&*()-_=+?"
    };

    private VaultGenerator() {}

    static String password(int length, int options) {
        if (length < 8 || length > 128 || options < 1 || options > 15) {
            throw new IllegalArgumentException("Choose 8 to 128 characters and at least one character group.");
        }
        StringBuilder alphabet = new StringBuilder();
        int[] memberships = new int[128];
        for (int group = 0; group < groups.length; group++) {
            int bit = 1 << group;
            if ((options & bit) == 0) continue;
            String characters = groups[group];
            alphabet.append(characters);
            for (int i = 0; i < characters.length(); i++) memberships[characters.charAt(i)] = bit;
        }
        StringBuilder candidate = new StringBuilder(length);
        int used;
        do {
            used = 0;
            candidate.setLength(0);
            for (int i = 0; i < length; i++) {
                char character = alphabet.charAt(random.nextInt(alphabet.length()));
                candidate.append(character);
                used |= memberships[character];
            }
        } while (used != options);
        return candidate.toString();
    }

    static String passphrase(int words) throws Exception {
        if (words < 4 || words > 12) throw new IllegalArgumentException("Choose 4 to 12 words.");
        return (String)NativeSdk.execute(new JSONObject().put("op", "passphrase").put("words", words), null);
    }
}
