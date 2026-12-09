package dev.claviger.android;

import java.time.Instant;
import java.time.format.DateTimeFormatter;
import java.util.UUID;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Shared passkey-write mode resolution, Contract A {@code standardCipher} staging/receipt
 * validation, and atomic local {@code .claviger} snapshot mutation helpers.
 *
 * <p>Designed as pure Java with zero Android framework dependencies so every branch
 * (stock Vaultwarden {@code POST /api/ciphers} &amp; {@code PUT /api/ciphers/{id}},
 * patched Vaultwarden, and local {@code .claviger} offline storage) is deterministically
 * verified in JVM unit tests.
 */
final class PasskeyWriteSupport {
    static final int MAX_PASSKEYS_PER_LOGIN = 10;

    enum Mode {
        LOCAL("local"),
        PATCHED("patched"),
        STANDARD("standard");

        final String wireName;

        Mode(String wireName) {
            this.wireName = wireName;
        }

        static Mode fromWireName(String raw) {
            if ("local".equals(raw)) return LOCAL;
            if ("standard".equals(raw)) return STANDARD;
            return PATCHED;
        }
    }

    static final class LocalMutationResult {
        final JSONObject updatedSnapshot;
        final UUID cipherId;

        LocalMutationResult(JSONObject updatedSnapshot, UUID cipherId) {
            this.updatedSnapshot = updatedSnapshot;
            this.cipherId = cipherId;
        }
    }

    private PasskeyWriteSupport() {}

    /**
     * Determines remote server passkey write mode from {@code GET /api/config}:
     * returns {@link Mode#PATCHED} when {@code featureStates["claviger-passkey-write"] == true},
     * otherwise {@link Mode#STANDARD} for stock Vaultwarden / Bitwarden servers.
     */
    static Mode resolveRemoteWriteMode(JSONObject configResponse) {
        if (configResponse == null) return Mode.STANDARD;
        JSONObject features = configResponse.optJSONObject("featureStates");
        if (features != null && Boolean.TRUE.equals(features.opt("claviger-passkey-write"))) {
            return Mode.PATCHED;
        }
        return Mode.STANDARD;
    }

    /**
     * Resolves passkey write mode for a vault snapshot server origin + optional remote {@code /api/config}.
     */
    static Mode resolveWriteMode(String serverOrigin, JSONObject remoteConfigResponse) {
        if (VaultClient.isLocalOrigin(serverOrigin)) {
            return Mode.LOCAL;
        }
        return resolveRemoteWriteMode(remoteConfigResponse);
    }

    /**
     * Stages a {@code website-passkey-registration} SDK result into a uniform pending entry
     * for {@link Mode#PATCHED}, {@link Mode#STANDARD}, or {@link Mode#LOCAL}.
     */
    static JSONObject buildStagedEntry(
            Mode mode,
            JSONObject prepared,
            UUID destination,
            String accountId,
            Object keyID,
            String baseRevision
    ) throws Exception {
        JSONObject response = prepared.getJSONObject("response");
        JSONObject entry = new JSONObject()
                .put("keyId", keyID)
                .put("writeMode", mode.wireName)
                .put("response", response);

        if (mode == Mode.PATCHED) {
            JSONObject mutation = prepared.getJSONObject("mutation");
            JSONObject body;
            if (destination == null) {
                body = new JSONObject(mutation.toString())
                        .put("encryptedFor", accountId)
                        .put("encryptedByKeyId", keyID);
            } else {
                if (!destination.toString().equals(mutation.getString("itemId"))) {
                    throw new SecurityException("The selected login changed.");
                }
                JSONObject change = mutation.getJSONObject("change");
                body = new JSONObject()
                        .put("operation", mutation.getString("operation"))
                        .put("revision", baseRevision)
                        .put("encryptedByKeyId", keyID)
                        .put("change", change);
                entry.put("destination", destination.toString())
                        .put("revision", baseRevision)
                        .put("encryptedCredentialId", change.getJSONObject("value").getString("credentialId"));
            }
            return entry.put("body", body.toString());
        }

        // STANDARD (stock Vaultwarden) or LOCAL (.claviger) mode uses Contract A `standardCipher`.
        JSONObject standardCipher = prepared.optJSONObject("standardCipher");
        if (standardCipher == null) {
            throw new IllegalStateException(
                    "Passkey standard cipher payload is unavailable in this native SDK build. Rebuild native-sdk.");
        }
        String cipherMode = standardCipher.getString("mode");
        JSONObject body = new JSONObject(standardCipher.getJSONObject("body").toString());
        String encryptedCredentialId = standardCipher.getString("encryptedCredentialId");
        if (encryptedCredentialId.isEmpty()) {
            throw new SecurityException("Standard cipher payload is missing encryptedCredentialId.");
        }

        if (destination == null) {
            if (!"create".equals(cipherMode)) {
                throw new SecurityException("Expected create standardCipher payload for new passkey login.");
            }
            entry.put("encryptedCredentialId", encryptedCredentialId);
        } else {
            if (!"update".equals(cipherMode)) {
                throw new SecurityException("Expected update standardCipher payload for existing login.");
            }
            String itemId = standardCipher.optString("itemId", "");
            if (!destination.toString().equalsIgnoreCase(itemId)) {
                throw new SecurityException("The selected login changed.");
            }
            String lastKnownRevision = standardCipher.isNull("lastKnownRevisionDate")
                    ? baseRevision
                    : standardCipher.optString("lastKnownRevisionDate", baseRevision);
            if (lastKnownRevision != null && !lastKnownRevision.isEmpty() && !body.has("lastKnownRevisionDate")) {
                body.put("lastKnownRevisionDate", lastKnownRevision);
            }
            entry.put("destination", destination.toString())
                    .put("revision", lastKnownRevision == null ? "" : lastKnownRevision)
                    .put("encryptedCredentialId", encryptedCredentialId);
        }
        return entry.put("body", body.toString());
    }

    /**
     * Verifies a stock Vaultwarden {@code POST /api/ciphers} or {@code PUT /api/ciphers/{id}} receipt.
     */
    static UUID verifyStandardReceipt(
            JSONObject receipt,
            UUID destination,
            String encryptedCredentialId
    ) throws Exception {
        if (receipt == null) {
            throw new SecurityException("Vaultwarden returned an empty passkey receipt.");
        }
        String rawId = String.valueOf(VaultClient.field(receipt, "id"));
        UUID returnedId = UUID.fromString(rawId);
        if (destination != null && !destination.equals(returnedId)) {
            throw new SecurityException("Vaultwarden returned a different item identifier.");
        }
        if (encryptedCredentialId != null && !encryptedCredentialId.isEmpty()) {
            Object loginObj = VaultClient.field(receipt, "login");
            if (!(loginObj instanceof JSONObject)) {
                throw new SecurityException("Vaultwarden passkey receipt is missing login data.");
            }
            if (!containsEncryptedCredentialId((JSONObject) loginObj, encryptedCredentialId)) {
                throw new SecurityException("Vaultwarden receipt did not include the saved passkey.");
            }
        }
        return returnedId;
    }

    /**
     * Checks that a cipher's {@code login.fido2Credentials} array contains {@code encryptedCredentialId}
     * within the bounded passkey limit (1..10 credentials per login).
     */
    static boolean containsEncryptedCredentialId(JSONObject login, String encryptedCredentialId) {
        if (login == null || encryptedCredentialId == null || encryptedCredentialId.isEmpty()) return false;
        JSONArray credentials = login.optJSONArray("fido2Credentials");
        if (credentials == null) credentials = login.optJSONArray("Fido2Credentials");
        if (credentials == null || credentials.length() == 0 || credentials.length() > MAX_PASSKEYS_PER_LOGIN) {
            return false;
        }
        for (int i = 0; i < credentials.length(); i++) {
            JSONObject cred = credentials.optJSONObject(i);
            if (cred == null) continue;
            String id = cred.has("credentialId")
                    ? cred.optString("credentialId", "")
                    : cred.optString("CredentialId", "");
            if (encryptedCredentialId.equals(id)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Applies a Contract A {@code standardCipher} body directly to a local {@code .claviger}
     * vault snapshot's {@code sync.ciphers} array without mutating the caller's original JSONObject.
     */
    static LocalMutationResult applyStandardCipherToSnapshot(
            JSONObject snapshot,
            JSONObject standardCipherBody,
            UUID destination,
            String encryptedCredentialId,
            Instant now
    ) throws Exception {
        if (snapshot == null || standardCipherBody == null) {
            throw new IllegalArgumentException("Snapshot and cipher payload are required.");
        }
        JSONObject copy = new JSONObject(snapshot.toString());
        JSONObject sync = copy.getJSONObject("sync");
        JSONArray ciphers = sync.optJSONArray("ciphers");
        if (ciphers == null) ciphers = sync.optJSONArray("Ciphers");
        if (ciphers == null) {
            ciphers = new JSONArray();
            sync.put("ciphers", ciphers);
        }

        String timestamp = DateTimeFormatter.ISO_INSTANT.format(now == null ? Instant.now() : now);
        JSONObject storedCipher = new JSONObject(standardCipherBody.toString());
        storedCipher.remove("lastKnownRevisionDate");

        JSONObject login = storedCipher.optJSONObject("login");
        if (encryptedCredentialId != null && !encryptedCredentialId.isEmpty() &&
                !containsEncryptedCredentialId(login, encryptedCredentialId)) {
            throw new SecurityException("Local passkey cipher payload is missing the new credential.");
        }

        if (destination == null) {
            UUID newId = UUID.randomUUID();
            storedCipher.put("id", newId.toString());
            storedCipher.put("organizationId", JSONObject.NULL);
            storedCipher.put("edit", true);
            storedCipher.put("viewPassword", true);
            storedCipher.put("archivedDate", JSONObject.NULL);
            storedCipher.put("deletedDate", JSONObject.NULL);
            storedCipher.put("creationDate", timestamp);
            storedCipher.put("revisionDate", timestamp);
            ciphers.put(storedCipher);
            return new LocalMutationResult(copy, newId);
        }

        int targetIndex = -1;
        JSONObject existing = null;
        for (int i = 0; i < ciphers.length(); i++) {
            JSONObject candidate = ciphers.optJSONObject(i);
            if (candidate == null) continue;
            String id = String.valueOf(VaultClient.field(candidate, "id"));
            if (destination.toString().equalsIgnoreCase(id)) {
                if (targetIndex != -1) {
                    throw new SecurityException("Duplicate vault record.");
                }
                targetIndex = i;
                existing = candidate;
            }
        }
        if (targetIndex == -1 || existing == null) {
            throw new IllegalStateException("The selected login no longer exists in the local vault.");
        }

        storedCipher.put("id", destination.toString());
        if (!storedCipher.has("organizationId")) storedCipher.put("organizationId", JSONObject.NULL);
        if (!storedCipher.has("edit")) storedCipher.put("edit", true);
        if (!storedCipher.has("viewPassword")) storedCipher.put("viewPassword", true);
        if (!storedCipher.has("archivedDate")) storedCipher.put("archivedDate", JSONObject.NULL);
        if (!storedCipher.has("deletedDate")) storedCipher.put("deletedDate", JSONObject.NULL);
        String created = existing.optString("creationDate", existing.optString("CreationDate", timestamp));
        storedCipher.put("creationDate", created.isEmpty() ? timestamp : created);
        storedCipher.put("revisionDate", timestamp);
        ciphers.put(targetIndex, storedCipher);
        return new LocalMutationResult(copy, destination);
    }
}
