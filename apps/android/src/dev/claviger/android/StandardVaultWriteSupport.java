package dev.claviger.android;

import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.Iterator;
import java.util.UUID;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Pure-Java stock Vaultwarden / Bitwarden standard write support:
 * capability resolution, payload conversion for {@code POST /api/ciphers},
 * in-place encrypted cipher mutation for {@code PUT /api/ciphers/{id}},
 * folder payload builders for {@code POST/PUT/DELETE /api/folders},
 * and receipt validation.
 *
 * <p>Zero Android framework dependencies so every branch is deterministically
 * verified in JVM unit tests.
 */
final class StandardVaultWriteSupport {
    private static final int MAX_PASSWORD_HISTORY = 5;
    private static final String[] READ_ONLY_CIPHER_KEYS = {
            "object", "attachments", "revisionDate", "creationDate", "deletedDate",
            "archivedDate", "edit", "viewPassword", "organizationUseTotp", "data",
            "permissions", "Object", "Attachments", "RevisionDate", "CreationDate",
            "DeletedDate", "ArchivedDate", "Edit", "ViewPassword", "OrganizationUseTotp",
            "Data", "Permissions"
    };

    enum Mode {
        PATCHED("patched"),
        STANDARD("standard");

        final String wireName;

        Mode(String wireName) {
            this.wireName = wireName;
        }
    }

    private StandardVaultWriteSupport() {}

    /**
     * Resolves item-create write mode from {@code GET /api/config}:
     * returns {@link Mode#PATCHED} only when the server explicitly advertises
     * patched create capabilities; otherwise {@link Mode#STANDARD} for stock Vaultwarden.
     */
    static Mode resolveCreateMode(JSONObject configResponse) {
        if (configResponse == null) return Mode.STANDARD;
        JSONObject features = configResponse.optJSONObject("featureStates");
        if (features != null && (Boolean.TRUE.equals(features.opt("claviger-personal-creates")) ||
                Boolean.TRUE.equals(features.opt("claviger-create-v1")))) {
            return Mode.PATCHED;
        }
        return Mode.STANDARD;
    }

    /**
     * Resolves item-edit write mode from {@code GET /api/config}:
     * returns {@link Mode#PATCHED} only when the server explicitly advertises
     * patched conditional-edit capabilities; otherwise {@link Mode#STANDARD}.
     */
    static Mode resolveEditMode(JSONObject configResponse) {
        if (configResponse == null) return Mode.STANDARD;
        JSONObject features = configResponse.optJSONObject("featureStates");
        if (features != null && (Boolean.TRUE.equals(features.opt("claviger-conditional-edits")) ||
                Boolean.TRUE.equals(features.opt("claviger-edit-v1")))) {
            return Mode.PATCHED;
        }
        return Mode.STANDARD;
    }

    /**
     * Converts a {@link VaultCreate#prepare} request into a stock Vaultwarden
     * {@code POST /api/ciphers} JSON payload.
     */
    static JSONObject toStandardCreatePayload(JSONObject preparedRequest) throws Exception {
        if (preparedRequest == null) {
            throw new IllegalArgumentException("Create request is required.");
        }
        JSONObject cipher = new JSONObject();
        cipher.put("organizationId", JSONObject.NULL);
        cipher.put("folderId", preparedRequest.has("folderId") && !preparedRequest.isNull("folderId")
                ? preparedRequest.get("folderId") : JSONObject.NULL);
        cipher.put("name", preparedRequest.getString("name"));
        cipher.put("notes", JSONObject.NULL);
        cipher.put("favorite", preparedRequest.optBoolean("favorite", false));
        cipher.put("reprompt", 0);
        JSONArray customFields = preparedRequest.optJSONArray("fields");
        if (customFields != null && customFields.length() > 0) {
            cipher.put("fields", new JSONArray(customFields.toString()));
        }

        JSONObject item = preparedRequest.optJSONObject("item");
        if (item == null) {
            // Login item (Bitwarden type 1)
            cipher.put("type", 1);
            JSONObject login = new JSONObject();
            String username = preparedRequest.optString("username", "");
            login.put("username", username.isEmpty() ? JSONObject.NULL : username);
            login.put("password", preparedRequest.getString("password"));
            String totp = preparedRequest.optString("totp", "");
            login.put("totp", totp.isEmpty() ? JSONObject.NULL : totp);
            JSONArray uris = new JSONArray();
            JSONArray preparedUris = preparedRequest.optJSONArray("uris");
            if (preparedUris != null && preparedUris.length() > 0) {
                for (int i = 0; i < preparedUris.length(); i++) {
                    JSONObject src = preparedUris.optJSONObject(i);
                    if (src == null || src.isNull("uri")) continue;
                    JSONObject uriEntry = new JSONObject();
                    uriEntry.put("uri", src.getString("uri"));
                    if (src.has("uriChecksum") && !src.isNull("uriChecksum")) {
                        uriEntry.put("uriChecksum", src.getString("uriChecksum"));
                    }
                    uriEntry.put("match", src.has("match") && !src.isNull("match") ? src.getInt("match") : JSONObject.NULL);
                    uris.put(uriEntry);
                }
            } else {
                JSONObject website = preparedRequest.optJSONObject("website");
                if (website != null && !website.isNull("uri")) {
                    JSONObject uriEntry = new JSONObject();
                    uriEntry.put("uri", website.getString("uri"));
                    if (website.has("uriChecksum") && !website.isNull("uriChecksum")) {
                        uriEntry.put("uriChecksum", website.getString("uriChecksum"));
                    }
                    uriEntry.put("match", website.has("match") && !website.isNull("match") ? website.getInt("match") : JSONObject.NULL);
                    uris.put(uriEntry);
                }
            }
            login.put("uris", uris);
            cipher.put("login", login);
            return cipher;
        }

        String wireType = item.getString("type");
        JSONObject fields = item.getJSONObject("fields");
        switch (wireType) {
            case "secureNote": {
                cipher.put("type", 2);
                String notes = fields.optString("notes", "");
                cipher.put("notes", notes.isEmpty() ? JSONObject.NULL : notes);
                cipher.put("secureNote", new JSONObject().put("type", 0));
                return cipher;
            }
            case "card": {
                cipher.put("type", 3);
                cipher.put("card", copyJsonObject(fields));
                return cipher;
            }
            case "identity": {
                cipher.put("type", 4);
                cipher.put("identity", copyJsonObject(fields));
                return cipher;
            }
            case "sshKey": {
                cipher.put("type", 5);
                cipher.put("sshKey", copyJsonObject(fields));
                return cipher;
            }
            default:
                throw new IllegalArgumentException("Unsupported item type: " + wireType);
        }
    }

    /**
     * Strips standard-only fields (such as {@code totp}) before sending a prepared request
     * to the patched {@code /api/ciphers/claviger-create-v1} endpoint.
     */
    static JSONObject toPatchedCreatePayload(JSONObject preparedRequest) throws Exception {
        JSONObject copy = new JSONObject(preparedRequest.toString());
        copy.remove("totp");
        return copy;
    }

    /**
     * Applies an encrypted edit change (produced by {@code NativeSdk} {@code encrypt-item-edit}
     * or metadata change) onto a deep copy of {@code baseCipher} for {@code PUT /api/ciphers/{id}}.
     */
    static JSONObject applyEncryptedEditToCipher(JSONObject baseCipher, JSONObject encryptedChange) throws Exception {
        return applyEncryptedEditToCipher(baseCipher, encryptedChange, Instant.now());
    }

    static JSONObject applyEncryptedEditToCipher(JSONObject baseCipher, JSONObject encryptedChange, Instant now) throws Exception {
        if (baseCipher == null || encryptedChange == null) {
            throw new IllegalArgumentException("Base cipher and change are required.");
        }
        JSONObject updated = new JSONObject(baseCipher.toString());
        String changeField = encryptedChange.getString("field");
        switch (changeField) {
            case "name":
                putWireField(updated, "name", encryptedChange.getString("value"));
                break;
            case "notes":
                putWireField(updated, "notes", encryptedChange.getString("value"));
                break;
            case "clearNotes":
                putWireField(updated, "notes", JSONObject.NULL);
                break;
            case "favorite":
                putWireField(updated, "favorite", encryptedChange.getBoolean("value"));
                break;
            case "moveFolder":
                putWireField(updated, "folderId", encryptedChange.getString("value"));
                break;
            case "removeFolder":
                putWireField(updated, "folderId", JSONObject.NULL);
                break;
            case "changePassword":
            case "password": {
                JSONObject login = ensureChildObject(updated, "login");
                Object prevObj = VaultClient.field(login, "password");
                String previous = prevObj instanceof String ? (String) prevObj : "";
                if (previous.startsWith("2.")) {
                    Object histObj = VaultClient.field(updated, "passwordHistory");
                    JSONArray history = histObj instanceof JSONArray ? (JSONArray) histObj : null;
                    JSONArray nextHistory = new JSONArray();
                    nextHistory.put(new JSONObject()
                            .put("password", previous)
                            .put("lastUsedDate", DateTimeFormatter.ISO_INSTANT.format(now == null ? Instant.now() : now)));
                    if (history != null) {
                        for (int i = 0; i < history.length() && nextHistory.length() < MAX_PASSWORD_HISTORY; i++) {
                            nextHistory.put(history.get(i));
                        }
                    }
                    putWireField(updated, "passwordHistory", nextHistory);
                }
                putWireField(login, "password", encryptedChange.getString("value"));
                break;
            }
            case "username": {
                JSONObject login = ensureChildObject(updated, "login");
                putWireField(login, "username", encryptedChange.getString("value"));
                break;
            }
            case "totp": {
                JSONObject login = ensureChildObject(updated, "login");
                putWireField(login, "totp", encryptedChange.getString("value"));
                break;
            }
            case "clearTotp": {
                JSONObject login = ensureChildObject(updated, "login");
                putWireField(login, "totp", JSONObject.NULL);
                break;
            }
            case "website": {
                JSONObject login = ensureChildObject(updated, "login");
                JSONArray uris = ensureChildArray(login, "uris");
                JSONObject entry = new JSONObject()
                        .put("uri", encryptedChange.getString("value"))
                        .put("match", JSONObject.NULL);
                if (uris.length() == 0) {
                    uris.put(entry);
                } else {
                    uris.put(0, entry);
                }
                break;
            }
            case "clearWebsite": {
                JSONObject login = ensureChildObject(updated, "login");
                putWireField(login, "uris", new JSONArray());
                break;
            }
            case "additionalWebsite": {
                JSONObject login = ensureChildObject(updated, "login");
                JSONArray uris = ensureChildArray(login, "uris");
                uris.put(new JSONObject()
                        .put("uri", encryptedChange.getString("value"))
                        .put("match", JSONObject.NULL));
                break;
            }
            case "replaceUris": {
                JSONObject login = ensureChildObject(updated, "login");
                putWireField(login, "uris", new JSONArray(encryptedChange.getJSONArray("value").toString()));
                break;
            }
            case "replaceFields": {
                JSONArray nextFields = new JSONArray(encryptedChange.getJSONArray("value").toString());
                putWireField(updated, "fields", nextFields.length() == 0 ? JSONObject.NULL : nextFields);
                break;
            }
            default:
                if (changeField.startsWith("card.")) {
                    JSONObject card = ensureChildObject(updated, "card");
                    putWireField(card, changeField.substring(5), encryptedChange.getString("value"));
                } else if (changeField.startsWith("identity.")) {
                    JSONObject identity = ensureChildObject(updated, "identity");
                    putWireField(identity, changeField.substring(9), encryptedChange.getString("value"));
                } else if (changeField.startsWith("sshKey.")) {
                    JSONObject sshKey = ensureChildObject(updated, "sshKey");
                    putWireField(sshKey, changeField.substring(7), encryptedChange.getString("value"));
                } else {
                    throw new IllegalArgumentException("Unsupported standard edit field: " + changeField);
                }
                break;
        }
        return updated;
    }

    /**
     * Prepares a cipher JSON object for stock Vaultwarden {@code PUT /api/ciphers/{id}}:
     * sets {@code lastKnownRevisionDate} from {@code revisionDate} (if present) and removes
     * read-only server metadata keys.
     */
    static JSONObject prepareStandardCipherPutPayload(JSONObject cipher) throws Exception {
        JSONObject payload = new JSONObject(cipher.toString());
        String rev = payload.optString("revisionDate", payload.optString("RevisionDate", ""));
        if (!rev.isEmpty()) {
            payload.put("lastKnownRevisionDate", rev);
        }
        for (String key : READ_ONLY_CIPHER_KEYS) {
            payload.remove(key);
        }
        return payload;
    }

    /**
     * Builds a stock Vaultwarden {@code POST /api/folders} or {@code PUT /api/folders/{id}} body.
     */
    static JSONObject buildFolderPayload(String encryptedName) throws Exception {
        if (encryptedName == null || encryptedName.isEmpty()) {
            throw new IllegalArgumentException("Encrypted folder name is required.");
        }
        return new JSONObject().put("name", encryptedName);
    }

    /**
     * Validates a stock Vaultwarden {@code POST /api/ciphers} receipt and returns its non-nil UUID.
     */
    static UUID verifyStandardCreateReceipt(JSONObject receipt) throws Exception {
        if (receipt == null) {
            throw new IllegalStateException("Invalid create receipt.");
        }
        UUID id = UUID.fromString(String.valueOf(VaultClient.field(receipt, "id")));
        if (id.equals(new UUID(0, 0))) {
            throw new IllegalStateException("Invalid create receipt.");
        }
        return id;
    }

    /**
     * Validates a stock Vaultwarden {@code POST /api/folders} receipt and returns its non-nil UUID.
     */
    static UUID verifyStandardFolderReceipt(JSONObject receipt) throws Exception {
        if (receipt == null) {
            throw new IllegalStateException("Invalid folder receipt.");
        }
        UUID id = UUID.fromString(String.valueOf(VaultClient.field(receipt, "id")));
        if (id.equals(new UUID(0, 0))) {
            throw new IllegalStateException("Invalid folder receipt.");
        }
        return id;
    }

    private static void putWireField(JSONObject parent, String key, Object value) throws Exception {
        VaultClient.field(parent, key);
        String legacy = Character.toUpperCase(key.charAt(0)) + key.substring(1);
        if (!legacy.equals(key)) {
            parent.remove(legacy);
        }
        parent.put(key, value);
    }

    private static JSONObject ensureChildObject(JSONObject parent, String key) throws Exception {
        Object existing = VaultClient.field(parent, key);
        JSONObject child = existing instanceof JSONObject ? (JSONObject) existing : new JSONObject();
        putWireField(parent, key, child);
        return child;
    }

    private static JSONArray ensureChildArray(JSONObject parent, String key) throws Exception {
        Object existing = VaultClient.field(parent, key);
        JSONArray child = existing instanceof JSONArray ? (JSONArray) existing : new JSONArray();
        putWireField(parent, key, child);
        return child;
    }

    private static JSONObject copyJsonObject(JSONObject source) throws Exception {
        JSONObject copy = new JSONObject();
        Iterator<String> keys = source.keys();
        while (keys.hasNext()) {
            String key = keys.next();
            copy.put(key, source.get(key));
        }
        return copy;
    }
}
