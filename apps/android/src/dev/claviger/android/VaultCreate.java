package dev.claviger.android;

import android.util.Base64;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Map;
import java.util.UUID;
import org.json.JSONObject;

final class VaultCreate {
    enum Kind {
        NOTE("Secure note", "secureNote"), LOGIN("Login", "login"),
        CARD("Card", "card"), IDENTITY("Identity", "identity"),
        SSH_KEY("SSH Key", "sshKey");

        final String label;
        final String wire;

        Kind(String label, String wire) {
            this.label = label;
            this.wire = wire;
        }
    }

    private VaultCreate() {}

    static Object keyId(VaultClient.Session session) throws Exception {
        JSONObject snapshot = session.snapshot.getJSONObject("sync");
        Object settings = VaultClient.field(snapshot, "userDecryption");
        return settings instanceof JSONObject ? VaultClient.field((JSONObject)settings, "userKeyId") : JSONObject.NULL;
    }

    static JSONObject prepare(VaultClient.Session session, Kind kind, String name, Map<String, String> fields) throws Exception {
        String title = name.trim();
        if (title.isEmpty()) throw new IllegalArgumentException("Enter an item title.");
        UUID operation = UUID.randomUUID();
        JSONObject input = new JSONObject().put("op", "encrypt-item").put("name", title)
                .put("operation", operation.toString()).put("notes", kind == Kind.NOTE ? value(fields, "notes") : "");
        if (kind == Kind.LOGIN) {
            String password = value(fields, "password");
            if (password.isEmpty()) throw new IllegalArgumentException("Enter a login password.");
            JSONObject login = new JSONObject().put("username", value(fields, "username")).put("password", password);
            String address = value(fields, "website");
            if (!address.isEmpty()) {
                URI uri;
                try { uri = new URI(address); }
                catch (Exception invalid) { throw new IllegalArgumentException("Enter an exact HTTPS website address."); }
                if (!"https".equalsIgnoreCase(uri.getScheme()) || uri.getHost() == null || uri.getRawFragment() != null ||
                        uri.getRawUserInfo() != null || uri.getPort() == 0 || uri.getPort() > 65535) {
                    throw new IllegalArgumentException("Enter an exact HTTPS website address.");
                }
                byte[] checksum = MessageDigest.getInstance("SHA-256").digest(address.getBytes(StandardCharsets.UTF_8));
                login.put("website", address).put("checksum", Base64.encodeToString(checksum, Base64.NO_WRAP));
            }
            input.put("login", login);
        } else if (kind == Kind.SSH_KEY) {
            // Encrypt SSH key fields via encryptText below after name encryption
        } else if (kind != Kind.NOTE) {
            if (kind == Kind.CARD) validateCard(fields);
            JSONObject personal = new JSONObject();
            for (Map.Entry<String, String> entry : fields.entrySet()) {
                if (!entry.getValue().isEmpty()) personal.put(entry.getKey(), entry.getValue());
            }
            if (personal.length() == 0) throw new IllegalArgumentException("Enter at least one item field.");
            input.put("personal", new JSONObject().put("kind", kind.wire).put("fields", personal));
        }
        JSONObject encrypted = (JSONObject)NativeSdk.execute(input, session.key);
        JSONObject request = new JSONObject().put("operation", operation.toString())
                .put("encryptedFor", session.snapshot.getString("account")).put("encryptedByKeyId", keyId(session))
                .put("key", JSONObject.NULL).put("name", encrypted.getString("name"));
        if (kind == Kind.SSH_KEY) {
            JSONObject encSsh = new JSONObject();
            for (Map.Entry<String, String> entry : fields.entrySet()) {
                if (!entry.getValue().isEmpty()) {
                    encSsh.put(entry.getKey(), encryptText(session, entry.getValue()));
                }
            }
            if (encSsh.length() == 0) throw new IllegalArgumentException("Enter at least one SSH key field.");
            return request.put("item", new JSONObject().put("type", kind.wire).put("fields", encSsh));
        }
        if (kind == Kind.LOGIN) {
            JSONObject login = encrypted.getJSONObject("login");
            Object website = login.isNull("website") ? JSONObject.NULL : new JSONObject()
                    .put("uri", login.getString("website")).put("uriChecksum", login.getString("checksum"));
            request.put("username", login.getString("username")).put("password", login.getString("password"))
                    .put("website", website);
            String totp = value(fields, "totp").trim();
            if (!totp.isEmpty()) {
                JSONObject encryptedTotp = (JSONObject)NativeSdk.execute(
                        new JSONObject().put("op", "encrypt-item").put("name", totp)
                                .put("operation", UUID.randomUUID().toString()).put("notes", ""),
                        session.key);
                request.put("totp", encryptedTotp.getString("name"));
            }
            return request;
        }
        JSONObject encryptedFields = kind == Kind.NOTE ? new JSONObject().put("notes", encrypted.getString("notes"))
                : encrypted.getJSONObject("personal").getJSONObject("fields");
        return request.put("item", new JSONObject().put("type", kind.wire).put("fields", encryptedFields));
    }

    private static void validateCard(Map<String, String> fields) {
        String number = value(fields, "number");
        String month = value(fields, "expMonth");
        String year = value(fields, "expYear");
        String code = value(fields, "code");
        if (!number.matches("(?:[0-9]{12,19})?") || !month.matches("(?:0?[1-9]|1[0-2])?") ||
                !year.matches("(?:[0-9]{4})?") || !code.matches("(?:[0-9]{3,4})?")) {
            throw new IllegalArgumentException("Check the card number, expiration and security code.");
        }
    }

    static String encryptText(VaultClient.Session session, String plaintext) throws Exception {
        JSONObject enc = (JSONObject)NativeSdk.execute(
                new JSONObject().put("op", "encrypt-item").put("name", plaintext)
                        .put("operation", UUID.randomUUID().toString()).put("notes", ""),
                session.key);
        return enc.getString("name");
    }

    private static String value(Map<String, String> fields, String key) { return fields.getOrDefault(key, ""); }
}
