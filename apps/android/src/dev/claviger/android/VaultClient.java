package dev.claviger.android;

import android.os.SystemClock;
import android.util.Base64;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.ProtocolException;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSocketFactory;

final class VaultClient {
    private static final int MAX_SYNC_BYTES = 64 * 1024 * 1024;
    private static final long RENEWAL_MARGIN_MS = 30_000;
    private final SSLSocketFactory fixtureTrust;
    private final HttpTransport transport;

    static final class HttpResponse {
        final int status;
        final String body;
        HttpResponse(int status, String body) {
            this.status = status;
            this.body = body == null ? "" : body;
        }
    }

    @FunctionalInterface
    interface HttpTransport {
        HttpResponse execute(URI origin, String path, String method, String contentType,
                             String body, String email, String token, boolean writerRoute) throws Exception;
    }

    VaultClient(SSLSocketFactory fixtureTrust) {
        this(fixtureTrust, null);
    }

    VaultClient(SSLSocketFactory fixtureTrust, HttpTransport transport) {
        this.fixtureTrust = fixtureTrust;
        this.transport = transport;
    }

    private enum Route {
        PRELOGIN("/identity/accounts/prelogin", "POST", "application/json"),
        TOKEN("/identity/connect/token", "POST", "application/x-www-form-urlencoded"),
        SYNC("/api/sync", "GET", null),
        FEATURE_CONFIG("/api/config", "GET", null),
        PASSKEY_CREATE("/api/ciphers/claviger-create-v1", "POST", "application/json"),
        CREATE("/api/ciphers/claviger-create-v1", "POST", "application/json"),
        STANDARD_CIPHER_CREATE("/api/ciphers", "POST", "application/json"),
        STANDARD_CIPHER_GET("/api/ciphers/%s", "GET", null),
        STANDARD_CIPHER_UPDATE("/api/ciphers/%s", "PUT", "application/json"),
        STANDARD_CIPHER_DELETE("/api/ciphers/%s", "DELETE", null),
        STANDARD_CIPHER_TRASH("/api/ciphers/%s/delete", "PUT", null),
        STANDARD_CIPHER_RESTORE("/api/ciphers/%s/restore", "PUT", null),
        STANDARD_CIPHER_ARCHIVE("/api/ciphers/%s/archive", "PUT", null),
        STANDARD_CIPHER_UNARCHIVE("/api/ciphers/%s/unarchive", "PUT", null),
        STANDARD_FOLDER_CREATE("/api/folders", "POST", "application/json"),
        STANDARD_FOLDER_UPDATE("/api/folders/%s", "PUT", "application/json"),
        STANDARD_FOLDER_DELETE("/api/folders/%s", "DELETE", null),
        IMPORT_CIPHERS("/api/ciphers/import", "POST", "application/json"),
        EDIT_READ("/api/ciphers/%s/claviger-edit-v1", "GET", null),
        EDIT_SAVE("/api/ciphers/%s/claviger-edit-v1", "PATCH", "application/json"),
        LIFECYCLE_READ("/api/ciphers/%s/claviger-lifecycle-v1", "GET", null),
        LIFECYCLE_SAVE("/api/ciphers/%s/claviger-lifecycle-v1", "PATCH", "application/json");

        final String path;
        final String method;
        final String contentType;
        Route(String path, String method, String contentType) {
            this.path = path;
            this.method = method;
            this.contentType = contentType;
        }
    }

    static URI origin(String server) throws Exception {
        URI value = new URI(server.trim());
        if (!"https".equalsIgnoreCase(value.getScheme()) || value.getHost() == null ||
                value.getHost().endsWith(".") || value.getPort() == 0 || value.getPort() > 65535 ||
                value.getRawUserInfo() != null || value.getRawQuery() != null || value.getRawFragment() != null ||
                !value.getRawPath().matches("/?")) {
            throw new IllegalArgumentException("Enter an HTTPS server address without a path.");
        }
        return new URI("https", null, value.getHost().toLowerCase(Locale.ROOT),
                value.getPort() == 443 ? -1 : value.getPort(), null, null, null);
    }

    static boolean isLocalOrigin(String server) {
        if (server == null) return false;
        return server.trim().toLowerCase(Locale.ROOT).startsWith("local://");
    }

    static URI snapshotOrigin(String server) throws Exception {
        if (server == null || server.trim().isEmpty()) {
            throw new IllegalArgumentException("Enter an HTTPS server address without a path.");
        }
        if (isLocalOrigin(server)) {
            URI value;
            try {
                value = new URI(server.trim());
            } catch (Exception error) {
                throw new IllegalArgumentException("Invalid local vault origin.");
            }
            boolean hasTarget = (value.getHost() != null && !value.getHost().isEmpty()) ||
                    (value.getRawPath() != null && !value.getRawPath().isEmpty() && !"/".equals(value.getRawPath()));
            if (!"local".equalsIgnoreCase(value.getScheme()) || !hasTarget ||
                    value.getRawUserInfo() != null || value.getRawQuery() != null || value.getRawFragment() != null) {
                throw new IllegalArgumentException("Invalid local vault origin.");
            }
            return value;
        }
        return origin(server);
    }

    Session signIn(String server, String email, String password, String otp, UUID device) throws Exception {
        URI origin = origin(server);
        String login = email.trim().toLowerCase(Locale.ROOT);
        if (!login.matches("[^\\s@]+@[^\\s@]+") || password.isEmpty() || !otp.matches("([0-9]{6})?")) {
            throw new IllegalArgumentException("Enter a valid email, password and optional six-digit code.");
        }

        JSONObject settings = kdf(call(origin, Route.PRELOGIN, new JSONObject().put("email", login).toString(), null, null));
        JSONObject keyInput = new JSONObject().put("salt", login).put("password", password).put("kdf", settings);
        String hash = (String)NativeSdk.execute(new JSONObject(keyInput.toString()).put("op", "hash"), null);
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "password");
        form.put("username", login);
        form.put("password", hash);
        form.put("scope", "api offline_access");
        form.put("client_id", "mobile");
        form.put("deviceType", "0");
        form.put("deviceIdentifier", device.toString());
        form.put("deviceName", "Claviger Android");
        if (!otp.isEmpty()) {
            form.put("twoFactorProvider", "0");
            form.put("twoFactorToken", otp);
            form.put("twoFactorRemember", "0");
        }
        String authEmail = Base64.encodeToString(login.getBytes(StandardCharsets.UTF_8),
                Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP);
        JSONObject token = call(origin, Route.TOKEN, encode(form), authEmail, null);
        Tokens credentials = tokens(token, null);
        JSONObject vault = call(origin, Route.SYNC, null, null, credentials.access);
        JSONObject profile = profile(vault);
        String wrapped = field(profile, "key").toString();
        Object tokenKey = field(token, "key");
        if (!login.equalsIgnoreCase(field(profile, "email").toString()) ||
                (tokenKey != JSONObject.NULL && !wrapped.equals(tokenKey))) {
            throw new IllegalStateException("Vault account did not match sign-in.");
        }
        JSONObject snapshot = new JSONObject().put("server", origin.toASCIIString()).put("email", login)
                .put("account", field(profile, "id").toString()).put("kdf", settings)
                .put("wrappedKey", wrapped).put("sync", vault);
        return open(snapshot, password, credentials);
    }

    Session unlock(JSONObject snapshot, String password) throws Exception {
        return open(snapshot, password, null);
    }

    private Session open(JSONObject snapshot, String password, Tokens credentials) throws Exception {
        JSONObject vault = snapshot.getJSONObject("sync");
        JSONObject profile = profile(vault);
        if (credentials != null) {
            origin(snapshot.getString("server"));
        } else {
            snapshotOrigin(snapshot.getString("server"));
        }
        if (!snapshot.getString("email").equalsIgnoreCase(field(profile, "email").toString()) ||
                !snapshot.getString("wrappedKey").equals(field(profile, "key")) ||
                !snapshot.getString("account").equalsIgnoreCase(field(profile, "id").toString())) {
            throw new IllegalStateException("Vault cache has no valid account.");
        }
        NativeSdk.Key key = NativeSdk.unlock(keyRequest(snapshot, password));
        try {
            return new Session(snapshot, decrypt(vault, key, credentials != null), key, credentials);
        } catch (Exception error) {
            key.close();
            throw error;
        }
    }

    JSONObject refresh(Session session) throws Exception {
        if (session.access == null) throw new IllegalStateException("Sign in again to sync.");
        URI server = origin(session.snapshot.getString("server"));
        boolean renewed = session.expiresAt <= SystemClock.elapsedRealtime() + RENEWAL_MARGIN_MS;
        if (renewed) renew(server, session);
        JSONObject next;
        try {
            next = call(server, Route.SYNC, null, null, session.access);
        } catch (HttpFailure failure) {
            if (failure.status != 401) throw failure;
            if (renewed) throw new SecurityException("The vault session was rejected. Sign in again.");
            renew(server, session);
            try {
                next = call(server, Route.SYNC, null, null, session.access);
            } catch (HttpFailure repeated) {
                if (repeated.status == 401) throw new SecurityException("The vault session was rejected. Sign in again.");
                throw repeated;
            }
        }
        JSONObject nextProfile = profile(next);
        JSONObject previousProfile = profile(session.snapshot.getJSONObject("sync"));
        for (String property : new String[] {"id", "email", "key", "securityStamp"}) {
            if (!field(previousProfile, property).equals(field(nextProfile, property))) {
                throw new SecurityException("Vault security settings changed. Sign in again.");
            }
        }
        JSONObject projection = decrypt(next, session.key, true);
        session.snapshot.put("sync", next);
        return projection;
    }

    void submitCreate(Session session, JSONObject request, BooleanSupplier current) throws Exception {
        if (!VaultWriteMode.ENABLED || session.access == null || !current.getAsBoolean()) {
            throw new IllegalStateException("Open the vault online before creating an item.");
        }
        String operation = request.getString("operation");
        UUID operationId = UUID.fromString(operation);
        if (operationId.version() != 4 || !operation.equals(operationId.toString()) ||
                !session.snapshot.getString("account").equals(request.getString("encryptedFor")) ||
                !VaultCreate.keyId(session).equals(request.get("encryptedByKeyId"))) {
            throw new SecurityException("The pending save does not match this vault key.");
        }
        URI server = origin(session.snapshot.getString("server"));
        if (session.expiresAt <= SystemClock.elapsedRealtime() + RENEWAL_MARGIN_MS) renew(server, session);
        if (!current.getAsBoolean()) throw new IllegalStateException("The vault was locked.");

        JSONObject config = null;
        try {
            config = call(server, Route.FEATURE_CONFIG, null, null, null);
        } catch (Exception ignored) {
            // Stock Vaultwarden or older servers may omit or reject /api/config; fall back to STANDARD.
        }
        StandardVaultWriteSupport.Mode mode = StandardVaultWriteSupport.resolveCreateMode(config);
        if (!current.getAsBoolean()) throw new IllegalStateException("The vault was locked.");

        if (mode == StandardVaultWriteSupport.Mode.PATCHED) {
            try {
                JSONObject patchedPayload = StandardVaultWriteSupport.toPatchedCreatePayload(request);
                JSONObject receipt = call(server, Route.CREATE, patchedPayload.toString(), null, session.access);
                StandardVaultWriteSupport.verifyStandardCreateReceipt(receipt);
                return;
            } catch (HttpFailure failure) {
                if (failure.status == 401) throw new SecurityException("Sign in again to recover the pending save.");
                if (failure.status == 404 || failure.status == 405 || failure.status == 501) {
                    // Server does not expose patched create route; fall through to stock POST /api/ciphers.
                } else if (failure.status == 409 || failure.status == 422 || failure.status == 403) {
                    throw new IllegalStateException("The server refused the pending save. It remains available for recovery.");
                } else {
                    throw new IllegalStateException("Save unconfirmed. Retry the pending save to recover its receipt.");
                }
            } catch (Exception failure) {
                throw new IllegalStateException("Save unconfirmed. Retry the pending save to recover its receipt.");
            }
        }

        try {
            JSONObject standardPayload = StandardVaultWriteSupport.toStandardCreatePayload(request);
            JSONObject receipt = call(server, Route.STANDARD_CIPHER_CREATE, standardPayload.toString(), null, session.access);
            StandardVaultWriteSupport.verifyStandardCreateReceipt(receipt);
        } catch (HttpFailure failure) {
            if (failure.status == 401) throw new SecurityException("Sign in again to recover the pending save.");
            if (failure.status == 404 || failure.status == 405 || failure.status == 501) {
                throw new IllegalStateException("This server does not support creating vault items.");
            }
            if (failure.status == 400 || failure.status == 409 || failure.status == 422 || failure.status == 403) {
                throw new IllegalStateException("The server refused the pending save. It remains available for recovery.");
            }
            throw new IllegalStateException("Save unconfirmed. Retry the pending save to recover its receipt.");
        } catch (SecurityException failure) {
            throw failure;
        } catch (Exception failure) {
            throw new IllegalStateException("Save unconfirmed. Retry the pending save to recover its receipt.");
        }
    }

    EditDraft prepareEdit(Session session, UUID id, String proof) throws Exception {
        session.pendingEdit = null;
        if (!VaultWriteMode.ENABLED || session.access == null) {
            throw new IllegalStateException("Sign in online with editing enabled.");
        }
        JSONArray items = session.vault.getJSONArray("items");
        for (int index = 0; index < items.length(); index++) {
            JSONObject item = items.getJSONObject(index);
            if (id.toString().equalsIgnoreCase(item.getString("id")) && isShared(item)) {
                throw new IllegalStateException("Shared collection items are read only.");
            }
        }
        URI server = origin(session.snapshot.getString("server"));
        if (session.expiresAt <= SystemClock.elapsedRealtime() + RENEWAL_MARGIN_MS) renew(server, session);
        EditBase base = readEdit(server, session, id);
        JSONObject projection = (JSONObject)NativeSdk.execute(new JSONObject().put("op", "decrypt")
                .put("ciphers", new JSONArray().put(base.cipher)).put("folders", new JSONArray()), session.key);
        JSONObject item = projection.getJSONArray("items").optJSONObject(0);
        if (item == null || !Boolean.TRUE.equals(field(base.cipher, "edit"))) {
            throw new IllegalStateException("This item is unavailable for editing.");
        }
        long proofExpires = 0;
        if (item.getBoolean("reprompt")) {
            verifyEditProof(session, proof);
            proofExpires = SystemClock.elapsedRealtime() + 120_000;
        }
        String notes = "";
        JSONArray fields = item.getJSONArray("fields");
        for (int i = 0; i < fields.length(); i++) {
            JSONObject detail = fields.getJSONObject(i);
            if ("notes".equals(detail.getString("id"))) notes = detail.getString("value");
        }
        boolean passwordChange = false;
        JSONObject login = base.cipher.optJSONObject("login");
        if (!base.conditional && base.cipher.optInt("type") == 1) {
            passwordChange = true;
        } else if (base.editReceipt && base.cipher.optInt("type") == 1 && login != null &&
                login.optString("password").startsWith("2.")) {
            try {
                JSONObject features = call(server, Route.FEATURE_CONFIG, null, null, null).optJSONObject("featureStates");
                passwordChange = features != null && Boolean.TRUE.equals(features.opt("claviger-password-change"));
            } catch (Exception ignored) { /* Keep other editor fields available if capability discovery fails. */ }
        }
        EditDraft draft = new EditDraft(id, item.getString("name"), notes, base, passwordChange, proofExpires);
        session.pendingEdit = draft;
        return draft;
    }

    void cancelEdit(Session session, EditDraft draft) {
        if (session.pendingEdit == draft) session.pendingEdit = null;
    }

    enum LifecycleAction {
        ARCHIVE("Archive", "active", "archived"),
        TRASH("Move to Trash", null, "trash"),
        RESTORE("Restore", "trash", null),
        UNARCHIVE("Unarchive", "archived", "active");

        final String title;
        final String from;
        final String to;

        LifecycleAction(String title, String from, String to) {
            this.title = title;
            this.from = from;
            this.to = to;
        }

        boolean applies(String state) {
            return from == null ? "active".equals(state) || "archived".equals(state) : from.equals(state);
        }

        boolean confirms(String state) {
            return to == null ? "active".equals(state) || "archived".equals(state) : to.equals(state);
        }
    }

    private static final class LifecycleReceipt {
        final String revision;
        final String state;
        final Object keyId;

        LifecycleReceipt(Session session, UUID id, JSONObject value) throws Exception {
            revision = value.getString("revision");
            state = value.getString("state");
            keyId = field(value, "userKeyId");
            Object settings = field(session.snapshot.getJSONObject("sync"), "userDecryption");
            Object expectedKey = settings instanceof JSONObject ? field((JSONObject)settings, "userKeyId") : JSONObject.NULL;
            if (!expectedKey.equals(keyId)) throw new SecurityException("Vault security settings changed. Sign in again.");
            if (!id.toString().equals(field(value, "id")) || !revision.matches("[a-f0-9]{64}") ||
                    !("active".equals(state) || "archived".equals(state) || "trash".equals(state))) {
                throw new IllegalStateException("The server returned an invalid lifecycle revision.");
            }
        }
    }

    boolean changeLifecycle(Session session, UUID id, String expected, LifecycleAction action, String password,
                            BooleanSupplier current) throws Exception {
        if (!VaultWriteMode.ENABLED || session.access == null || !current.getAsBoolean() || !action.applies(expected)) {
            throw new IllegalStateException("Open the current vault online before changing this item.");
        }
        JSONArray items = session.vault.optJSONArray("active".equals(expected) ? "items" : "inactive");
        boolean available = false;
        for (int index = 0; items != null && index < items.length(); index++) {
            JSONObject item = items.getJSONObject(index);
            if (id.toString().equals(item.optString("id")) && !isShared(item) &&
                    expected.equals(item.optString("state", "active"))) {
                available = true;
                break;
            }
        }
        if (!available) throw new EditConflict();
        URI server = origin(session.snapshot.getString("server"));
        if (session.expiresAt <= SystemClock.elapsedRealtime() + RENEWAL_MARGIN_MS) renew(server, session);
        LifecycleReceipt before = null;
        boolean standardLifecycle = false;
        try {
            before = readLifecycle(server, session, id);
        } catch (LifecycleUnsupported fallback) {
            standardLifecycle = true;
        }
        if (!standardLifecycle && !expected.equals(before.state)) throw new EditConflict();
        if (password.isEmpty()) throw new IllegalArgumentException("Enter the master password.");
        try (NativeSdk.Key verified = NativeSdk.unlock(keyRequest(session.snapshot, password))) {
            // The SDK verifies the supplied password before returning a key.
        } catch (IllegalArgumentException invalid) {
            throw new IllegalArgumentException("The master password was not accepted.");
        }
        if (!current.getAsBoolean()) throw new IllegalStateException("The vault was locked.");

        if (standardLifecycle) {
            executeStandardLifecycle(server, session, id, action);
            if (!current.getAsBoolean()) return false;
            try {
                JSONObject next = refresh(session);
                if (!current.getAsBoolean()) return false;
                session.vault = next;
                return true;
            } catch (SecurityException failure) {
                throw failure;
            } catch (Exception failure) {
                return false;
            }
        }
        JSONObject mutation = new JSONObject().put("revision", before.revision)
                .put("userKeyId", before.keyId).put("action", action.name().toLowerCase(Locale.ROOT));
        String request = mutation.put("operation", UUID.randomUUID().toString()).toString();
        LifecycleReceipt after = null;
        for (int attempt = 0; attempt < 2; attempt++) {
            if (!current.getAsBoolean()) return false;
            try {
                after = new LifecycleReceipt(session, id, call(server, Route.LIFECYCLE_SAVE, request,
                        null, session.access, id));
                break;
            } catch (HttpFailure failure) {
                if (failure.status == 409) throw new EditConflict();
                checkLifecycleAvailability(failure);
                if (failure.status == 422 && attempt == 0) {
                    // cas5 rejects the unknown operation field before evaluating the mutation.
                    mutation.remove("operation");
                    request = mutation.toString();
                    continue;
                }
                break;
            } catch (SecurityException failure) {
                throw failure;
            } catch (IOException failure) {
                // Retry the receipt-aware operation with the same ID and revision.
            } catch (Exception ignored) {
                // A malformed receipt can follow a commit. Read the record back below.
                break;
            }
        }
        if (!current.getAsBoolean()) return false;
        if (after == null || before.revision.equals(after.revision) || !action.confirms(after.state)) {
            try {
                after = readLifecycle(server, session, id);
            } catch (SecurityException failure) {
                throw failure;
            } catch (Exception ignored) {
                after = null;
            }
            if (after == null || before.revision.equals(after.revision) || !action.confirms(after.state)) {
                throw new IllegalStateException("The change could not be confirmed. Sync before trying again.");
            }
        }
        if (!current.getAsBoolean()) return false;
        try {
            JSONObject next = refresh(session);
            if (!current.getAsBoolean()) return false;
            session.vault = next;
            return true;
        } catch (SecurityException failure) {
            throw failure;
        } catch (Exception failure) {
            return false;
        }
    }

    private static final class LifecycleUnsupported extends IllegalStateException {
        LifecycleUnsupported() { super("This server does not support conditional lifecycle endpoints."); }
    }

    private void executeStandardLifecycle(URI server, Session session, UUID id, LifecycleAction action) throws Exception {
        Route route;
        switch (action) {
            case TRASH: route = Route.STANDARD_CIPHER_TRASH; break;
            case RESTORE: route = Route.STANDARD_CIPHER_RESTORE; break;
            case ARCHIVE: route = Route.STANDARD_CIPHER_ARCHIVE; break;
            case UNARCHIVE: route = Route.STANDARD_CIPHER_UNARCHIVE; break;
            default: throw new IllegalArgumentException("Unsupported lifecycle action.");
        }
        try {
            call(server, route, null, null, session.access, id);
        } catch (HttpFailure failure) {
            if (failure.status == 401) throw new SecurityException("Sign in again before changing this item.");
            if (failure.status == 404 || failure.status == 405 || failure.status == 501) {
                throw new IllegalStateException("This server does not support " + action.title + " for this item.");
            }
            if (failure.status == 409) throw new EditConflict();
            throw failure;
        }
    }

    boolean deleteCipher(Session session, UUID id, String password, BooleanSupplier current) throws Exception {
        if (!VaultWriteMode.ENABLED || session.access == null || !current.getAsBoolean()) {
            throw new IllegalStateException("Open the current vault online before deleting this item.");
        }
        if (password == null || password.isEmpty()) throw new IllegalArgumentException("Enter the master password.");
        try (NativeSdk.Key verified = NativeSdk.unlock(keyRequest(session.snapshot, password))) {
            // Verified master password before permanent deletion.
        } catch (IllegalArgumentException invalid) {
            throw new IllegalArgumentException("The master password was not accepted.");
        }
        return deleteCipherVerified(session, id, current);
    }

    boolean deleteCipherVerified(Session session, UUID id, BooleanSupplier current) throws Exception {
        if (!VaultWriteMode.ENABLED || session.access == null || !current.getAsBoolean()) {
            throw new IllegalStateException("Open the current vault online before deleting this item.");
        }
        URI server = origin(session.snapshot.getString("server"));
        if (session.expiresAt <= SystemClock.elapsedRealtime() + RENEWAL_MARGIN_MS) renew(server, session);
        if (!current.getAsBoolean()) throw new IllegalStateException("The vault was locked.");
        try {
            call(server, Route.STANDARD_CIPHER_DELETE, null, null, session.access, id);
        } catch (HttpFailure failure) {
            if (failure.status == 401) throw new SecurityException("Sign in again before deleting this item.");
            if (failure.status == 404) {
                // Already deleted on server.
            } else {
                throw new IllegalStateException("Unable to delete item on server.");
            }
        }
        if (!current.getAsBoolean()) return false;
        try {
            JSONObject next = refresh(session);
            if (!current.getAsBoolean()) return false;
            session.vault = next;
            return true;
        } catch (SecurityException failure) {
            throw failure;
        } catch (Exception failure) {
            return false;
        }
    }

    boolean emptyTrashVerified(Session session, List<UUID> ids, BooleanSupplier current) throws Exception {
        if (ids == null || ids.isEmpty()) return true;
        if (!VaultWriteMode.ENABLED || session.access == null || !current.getAsBoolean()) {
            throw new IllegalStateException("Open the current vault online before emptying Trash.");
        }
        URI server = origin(session.snapshot.getString("server"));
        // Verify live server Trash state before permanent deletion so items restored on another
        // device since the last sync are never deleted. Fail closed if preflight sync fails.
        Set<String> liveTrashedIds = new HashSet<>();
        JSONObject latest = refresh(session);
        if (!current.getAsBoolean()) throw new IllegalStateException("The vault was locked.");
        session.vault = latest;
        JSONArray inactive = latest.optJSONArray("inactive");
        if (inactive != null) {
            for (int i = 0; i < inactive.length(); i++) {
                JSONObject entry = inactive.optJSONObject(i);
                if (entry != null && "trash".equals(entry.optString("state", ""))) {
                    String entryId = entry.optString("id", "");
                    if (!entryId.isEmpty()) liveTrashedIds.add(entryId.toLowerCase(Locale.US));
                }
            }
        }

        int deletedCount = 0;
        try {
            for (UUID id : ids) {
                if (id == null) continue;
                if (!liveTrashedIds.contains(id.toString().toLowerCase(Locale.US))) {
                    continue;
                }
                if (session.expiresAt <= SystemClock.elapsedRealtime() + RENEWAL_MARGIN_MS) renew(server, session);
                if (!current.getAsBoolean()) throw new IllegalStateException("The vault was locked.");
                try {
                    call(server, Route.STANDARD_CIPHER_DELETE, null, null, session.access, id);
                    deletedCount += 1;
                } catch (HttpFailure failure) {
                    if (failure.status == 401) throw new SecurityException("Sign in again before emptying Trash.");
                    if (failure.status == 404) {
                        deletedCount += 1;
                    } else {
                        throw new IllegalStateException("Unable to permanently delete trashed items on server.");
                    }
                }
            }
        } catch (Exception failure) {
            if (deletedCount > 0 && current.getAsBoolean()) {
                try {
                    JSONObject reconciled = refresh(session);
                    if (current.getAsBoolean()) session.vault = reconciled;
                } catch (Exception ignored) {
                    // Preserve original error.
                }
            }
            throw failure;
        }
        if (!current.getAsBoolean()) return false;
        try {
            JSONObject next = refresh(session);
            if (!current.getAsBoolean()) return false;
            session.vault = next;
            return true;
        } catch (SecurityException failure) {
            throw failure;
        } catch (Exception failure) {
            return false;
        }
    }

    UUID createFolder(Session session, String name, BooleanSupplier current) throws Exception {
        if (!VaultWriteMode.ENABLED || session.access == null || !current.getAsBoolean()) {
            throw new IllegalStateException("Open the vault online before creating a folder.");
        }
        String trimmed = name == null ? "" : name.trim();
        if (trimmed.isEmpty()) throw new IllegalArgumentException("Enter a folder name.");
        JSONObject encrypted = (JSONObject)NativeSdk.execute(
                new JSONObject().put("op", "encrypt-item").put("name", trimmed)
                        .put("operation", UUID.randomUUID().toString()).put("notes", ""),
                session.key);
        return createFolderEncrypted(session, encrypted.getString("name"), current);
    }

    UUID createFolderEncrypted(Session session, String encryptedName, BooleanSupplier current) throws Exception {
        if (!VaultWriteMode.ENABLED || session.access == null || !current.getAsBoolean()) {
            throw new IllegalStateException("Open the vault online before creating a folder.");
        }
        URI server = origin(session.snapshot.getString("server"));
        if (session.expiresAt <= SystemClock.elapsedRealtime() + RENEWAL_MARGIN_MS) renew(server, session);
        if (!current.getAsBoolean()) throw new IllegalStateException("The vault was locked.");
        JSONObject payload = StandardVaultWriteSupport.buildFolderPayload(encryptedName);
        JSONObject receipt;
        try {
            receipt = call(server, Route.STANDARD_FOLDER_CREATE, payload.toString(), null, session.access);
        } catch (HttpFailure failure) {
            if (failure.status == 401) throw new SecurityException("Sign in again before creating a folder.");
            throw new IllegalStateException("Unable to create folder on server.");
        }
        return StandardVaultWriteSupport.verifyStandardFolderReceipt(receipt);
    }

    UUID createCipherEncrypted(Session session, JSONObject standardCipherBody, BooleanSupplier current) throws Exception {
        if (!VaultWriteMode.ENABLED || session.access == null || !current.getAsBoolean()) {
            throw new IllegalStateException("Open the vault online before importing items.");
        }
        URI server = origin(session.snapshot.getString("server"));
        if (session.expiresAt <= SystemClock.elapsedRealtime() + RENEWAL_MARGIN_MS) renew(server, session);
        if (!current.getAsBoolean()) throw new IllegalStateException("The vault was locked.");
        JSONObject receipt;
        try {
            receipt = call(server, Route.STANDARD_CIPHER_CREATE, standardCipherBody.toString(), null, session.access);
        } catch (HttpFailure failure) {
            if (failure.status == 401) throw new SecurityException("Sign in again before importing items.");
            throw new IllegalStateException("Unable to import item to server.");
        }
        return StandardVaultWriteSupport.verifyStandardCreateReceipt(receipt);
    }

    boolean updateFolder(Session session, UUID id, String name, BooleanSupplier current) throws Exception {
        if (!VaultWriteMode.ENABLED || session.access == null || !current.getAsBoolean()) {
            throw new IllegalStateException("Open the vault online before renaming a folder.");
        }
        String trimmed = name == null ? "" : name.trim();
        if (trimmed.isEmpty()) throw new IllegalArgumentException("Enter a folder name.");
        JSONObject encrypted = (JSONObject)NativeSdk.execute(
                new JSONObject().put("op", "encrypt-item").put("name", trimmed)
                        .put("operation", UUID.randomUUID().toString()).put("notes", ""),
                session.key);
        return updateFolderEncrypted(session, id, encrypted.getString("name"), current);
    }

    boolean updateFolderEncrypted(Session session, UUID id, String encryptedName, BooleanSupplier current) throws Exception {
        if (!VaultWriteMode.ENABLED || session.access == null || !current.getAsBoolean()) {
            throw new IllegalStateException("Open the vault online before renaming a folder.");
        }
        URI server = origin(session.snapshot.getString("server"));
        if (session.expiresAt <= SystemClock.elapsedRealtime() + RENEWAL_MARGIN_MS) renew(server, session);
        if (!current.getAsBoolean()) throw new IllegalStateException("The vault was locked.");
        JSONObject payload = StandardVaultWriteSupport.buildFolderPayload(encryptedName);
        try {
            call(server, Route.STANDARD_FOLDER_UPDATE, payload.toString(), null, session.access, id);
            return true;
        } catch (HttpFailure failure) {
            if (failure.status == 401) throw new SecurityException("Sign in again before renaming a folder.");
            throw new IllegalStateException("Unable to update folder on server.");
        }
    }

    boolean deleteFolder(Session session, UUID id, BooleanSupplier current) throws Exception {
        if (!VaultWriteMode.ENABLED || session.access == null || !current.getAsBoolean()) {
            throw new IllegalStateException("Open the vault online before deleting a folder.");
        }
        URI server = origin(session.snapshot.getString("server"));
        if (session.expiresAt <= SystemClock.elapsedRealtime() + RENEWAL_MARGIN_MS) renew(server, session);
        if (!current.getAsBoolean()) throw new IllegalStateException("The vault was locked.");
        try {
            call(server, Route.STANDARD_FOLDER_DELETE, null, null, session.access, id);
            return true;
        } catch (HttpFailure failure) {
            if (failure.status == 401) throw new SecurityException("Sign in again before deleting a folder.");
            if (failure.status == 404) return true;
            throw new IllegalStateException("Unable to delete folder on server.");
        }
    }

    private LifecycleReceipt readLifecycle(URI server, Session session, UUID id) throws Exception {
        try {
            return new LifecycleReceipt(session, id, call(server, Route.LIFECYCLE_READ, null, null, session.access, id));
        } catch (HttpFailure failure) {
            if (failure.status == 401) throw new SecurityException("Sign in again before changing this item.");
            if (failure.status == 404 || failure.status == 405 || failure.status == 501) {
                throw new LifecycleUnsupported();
            }
            throw failure;
        }
    }

    private static void checkLifecycleAvailability(HttpFailure failure) {
        if (failure.status == 401) throw new SecurityException("Sign in again before changing this item.");
        if (failure.status == 404 || failure.status == 405 || failure.status == 501) {
            throw new IllegalStateException("This server does not support Archive and Trash for this item.");
        }
    }

    boolean saveEdit(Session session, EditDraft draft, boolean editNotes, String value,
                     BooleanSupplier current) throws Exception {
        return saveEdit(session, draft, EditChange.text(editNotes, value), current);
    }

    boolean saveEdit(Session session, EditDraft draft, EditChange change,
                     BooleanSupplier current) throws Exception {
        return saveEdit(session, draft, change, null, current);
    }

    boolean saveEdit(Session session, EditDraft draft, EditChange change, String proof,
                     BooleanSupplier current) throws Exception {
        if (!VaultWriteMode.ENABLED || session.pendingEdit != draft || session.access == null || !current.getAsBoolean()) {
            throw new IllegalStateException("Reopen this item before editing.");
        }
        boolean passwordChange = "changePassword".equals(change.field);
        if (passwordChange) {
            if (!draft.passwordChange) throw new IllegalStateException("Password replacement is unavailable.");
            if (draft.passwordChangeNeedsProof()) verifyEditProof(session, proof);
        }
        JSONObject encrypted = new JSONObject().put("field", change.field).put("value", change.value);
        if (change.metadata()) {
            if (!draft.base.metadata) throw new IllegalStateException("This server does not support folder and favorite edits.");
        } else if ("replaceUris".equals(change.field)) {
            JSONArray plainUris = (JSONArray)change.value;
            JSONArray encUris = new JSONArray();
            for (int i = 0; i < plainUris.length(); i++) {
                JSONObject row = plainUris.getJSONObject(i);
                String uriPlain = row.optString("uri", "").trim();
                if (uriPlain.isEmpty()) continue;
                JSONObject enc = (JSONObject)NativeSdk.execute(new JSONObject().put("op", "encrypt-item-edit")
                        .put("item", draft.base.cipher)
                        .put("change", new JSONObject().put("field", "website").put("value", uriPlain)), session.key);
                JSONObject entry = new JSONObject()
                        .put("uri", enc.getString("value"))
                        .put("match", row.has("match") && !row.isNull("match") ? row.getInt("match") : JSONObject.NULL);
                encUris.put(entry);
            }
            encrypted = new JSONObject().put("field", "replaceUris").put("value", encUris);
        } else if ("replaceFields".equals(change.field)) {
            JSONArray plainFields = (JSONArray)change.value;
            JSONArray encFields = new JSONArray();
            for (int i = 0; i < plainFields.length(); i++) {
                JSONObject row = plainFields.getJSONObject(i);
                String namePlain = row.optString("name", "").trim();
                String valPlain = row.optString("value", "");
                int fieldType = row.optInt("type", 0);
                if (namePlain.isEmpty() && valPlain.isEmpty()) continue;
                JSONObject encName = (JSONObject)NativeSdk.execute(new JSONObject().put("op", "encrypt-item-edit")
                        .put("item", draft.base.cipher)
                        .put("change", new JSONObject().put("field", "name").put("value", namePlain.isEmpty() ? "Field" : namePlain)), session.key);
                JSONObject encVal = valPlain.isEmpty() ? null : (JSONObject)NativeSdk.execute(new JSONObject().put("op", "encrypt-item-edit")
                        .put("item", draft.base.cipher)
                        .put("change", new JSONObject().put("field", "notes").put("value", valPlain)), session.key);
                JSONObject entry = new JSONObject()
                        .put("name", encName.getString("value"))
                        .put("value", encVal != null ? encVal.getString("value") : JSONObject.NULL)
                        .put("type", fieldType)
                        .put("linkedId", row.has("linkedId") && !row.isNull("linkedId") ? row.get("linkedId") : JSONObject.NULL);
                encFields.put(entry);
            }
            encrypted = new JSONObject().put("field", "replaceFields").put("value", encFields);
        } else if (change.field.startsWith("sshKey.")) {
            String plainVal = String.valueOf(change.value);
            if (plainVal.isEmpty()) {
                encrypted = new JSONObject().put("field", change.field).put("value", "");
            } else {
                JSONObject enc = (JSONObject)NativeSdk.execute(new JSONObject().put("op", "encrypt-item-edit")
                        .put("item", draft.base.cipher)
                        .put("change", new JSONObject().put("field", "notes").put("value", plainVal)), session.key);
                encrypted = new JSONObject().put("field", change.field).put("value", enc.getString("value"));
            }
        } else {
            String nativeField = "additionalWebsite".equals(change.field) ? "website" : change.field;
            JSONObject nativeChange = new JSONObject().put("field", nativeField).put("value", change.value);
            encrypted = (JSONObject)NativeSdk.execute(new JSONObject().put("op", "encrypt-item-edit")
                    .put("item", draft.base.cipher).put("change", nativeChange), session.key);
            if ("additionalWebsite".equals(change.field)) {
                encrypted.put("field", "additionalWebsite");
            }
        }
        session.pendingEdit = null;
        URI server = origin(session.snapshot.getString("server"));
        if (!current.getAsBoolean()) throw new IllegalStateException("The vault was locked.");
        if (!draft.base.conditional) {
            sendStandardCipherEdit(server, session, draft.id, draft.base.cipher, encrypted);
        } else {
            JSONObject body = new JSONObject().put("revision", draft.base.revision)
                    .put("encryptedByKeyId", draft.base.keyId).put("change", encrypted);
            if (passwordChange) body.put("operation", UUID.randomUUID().toString());
            EditBase receipt = null;
            try {
                String payload = body.toString();
                receipt = editBase(session, draft.id, submitEdit(server, session, draft.id, payload, passwordChange, current));
            } catch (HttpFailure failure) {
                if (failure.status == 409) throw new EditConflict();
                if (failure.status == 404 || failure.status == 405 || failure.status == 501) {
                    throw new IllegalStateException("This server does not support conditional edits.");
                }
                if (failure.status == 401) throw new SecurityException("Sign in again before editing.");
            } catch (ProtocolException failure) {
                throw new IllegalStateException("Android could not send the conditional edit.");
            } catch (SecurityException failure) {
                throw failure;
            } catch (Exception ignored) {
                // A missing or malformed receipt can follow a committed save.
            }
            if (!confirmed(draft.base, receipt, encrypted)) {
                if (!current.getAsBoolean()) throw new IllegalStateException("The vault was locked.");
                EditBase readback;
                try {
                    readback = readEdit(server, session, draft.id);
                } catch (Exception failure) {
                    throw new IllegalStateException("The save could not be confirmed. Sync before editing again.");
                }
                if (!confirmed(draft.base, readback, encrypted)) {
                    throw new IllegalStateException("The save could not be confirmed. Sync before editing again.");
                }
            }
        }
        if (!current.getAsBoolean()) return false;
        try {
            JSONObject next = refresh(session);
            if (!current.getAsBoolean()) return false;
            session.vault = next;
            return true;
        } catch (SecurityException failure) {
            throw failure;
        } catch (Exception failure) {
            return false;
        }
    }

    void sendStandardCipherEdit(URI server, Session session, UUID id, JSONObject baseCipher, JSONObject encryptedChange)
            throws Exception {
        JSONObject mutated = StandardVaultWriteSupport.applyEncryptedEditToCipher(baseCipher, encryptedChange);
        JSONObject payload = StandardVaultWriteSupport.prepareStandardCipherPutPayload(mutated);
        try {
            call(server, Route.STANDARD_CIPHER_UPDATE, payload.toString(), null, session.access, id);
        } catch (HttpFailure failure) {
            if (failure.status == 409 || failure.status == 428) throw new EditConflict();
            if (failure.status == 401) throw new SecurityException("Sign in again before editing.");
            if (failure.status == 400 || failure.status == 422) {
                throw new IllegalStateException("The server rejected the item edit.");
            }
            throw new IllegalStateException("The save could not be confirmed. Sync before editing again.");
        }
    }

    private JSONObject submitEdit(URI server, Session session, UUID id, String payload,
                                  boolean replay, BooleanSupplier current) throws Exception {
        try {
            return call(server, Route.EDIT_SAVE, payload, null, session.access, id);
        } catch (HttpFailure failure) {
            if (!replay || (failure.status != 502 && failure.status != 503 && failure.status != 504)) throw failure;
        } catch (java.io.IOException failure) {
            if (!replay || failure instanceof ProtocolException) throw failure;
        }
        if (!current.getAsBoolean()) throw new IllegalStateException("The vault was locked.");
        return call(server, Route.EDIT_SAVE, payload, null, session.access, id);
    }

    EditBase readEdit(URI server, Session session, UUID id) throws Exception {
        try {
            return editBase(session, id, call(server, Route.EDIT_READ, null, null, session.access, id));
        } catch (HttpFailure failure) {
            if (failure.status == 401) throw new SecurityException("Sign in again before editing.");
            if (failure.status == 400 || failure.status == 403 || failure.status == 404 ||
                    failure.status == 405 || failure.status == 422 || failure.status == 501) {
                return readStandardEdit(server, session, id);
            }
            throw failure;
        }
    }

    private EditBase readStandardEdit(URI server, Session session, UUID id) throws Exception {
        try {
            JSONObject cipher = call(server, Route.STANDARD_CIPHER_GET, null, null, session.access, id);
            if (!id.toString().equalsIgnoreCase(String.valueOf(field(cipher, "id")))) {
                throw new IllegalStateException("The server returned an invalid item.");
            }
            String revision = cipher.optString("revisionDate", cipher.optString("RevisionDate", ""));
            return new EditBase(revision, VaultCreate.keyId(session), cipher, true, false, false);
        } catch (HttpFailure failure) {
            if (failure.status == 401) throw new SecurityException("Sign in again before editing.");
            if (failure.status == 404 || failure.status == 405 || failure.status == 501) {
                throw new IllegalStateException("This item is unavailable for editing on the server.");
            }
            throw failure;
        }
    }

    private static EditBase editBase(Session session, UUID id, JSONObject value) throws Exception {
        JSONObject cipher = value.getJSONObject("cipher");
        String revision = value.getString("revision");
        Object keyId = field(value, "userKeyId");
        Object settings = field(session.snapshot.getJSONObject("sync"), "userDecryption");
        Object expectedKey = settings instanceof JSONObject ? field((JSONObject)settings, "userKeyId") : JSONObject.NULL;
        if (!expectedKey.equals(keyId)) throw new SecurityException("Vault security settings changed. Sign in again.");
        if (!revision.matches("[a-f0-9]{64}") || !id.toString().equals(field(cipher, "id"))) {
            throw new IllegalStateException("The server returned an invalid item revision.");
        }
        boolean metadata = Boolean.TRUE.equals(field(value, "metadataEdit"));
        if (metadata) {
            Object folderId = field(cipher, "folderId");
            if (!cipher.has("folderId") || !(field(cipher, "favorite") instanceof Boolean) ||
                    (folderId != JSONObject.NULL && (!(folderId instanceof String) ||
                            !((String)folderId).matches("[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}")))) {
                throw new IllegalStateException("The server returned invalid item metadata.");
            }
        }
        return new EditBase(revision, keyId, cipher, metadata, Boolean.TRUE.equals(field(value, "editReceipt")), true);
    }

    private static boolean confirmed(EditBase base, EditBase after, JSONObject change) throws Exception {
        if (after == null || base.revision.equals(after.revision) || !base.keyId.equals(after.keyId)) return false;
        String changeField = change.getString("field");
        switch (changeField) {
            case "clearNotes": return JSONObject.NULL.equals(field(after.cipher, "notes"));
            case "clearTotp": {
                JSONObject login = after.cipher.optJSONObject("login");
                return login == null || JSONObject.NULL.equals(field(login, "totp"));
            }
            case "clearWebsite": {
                JSONObject login = after.cipher.optJSONObject("login");
                JSONArray uris = login == null ? null : login.optJSONArray("uris");
                return uris == null || uris.length() == 0;
            }
            case "removeFolder": return after.metadata && JSONObject.NULL.equals(field(after.cipher, "folderId"));
            case "moveFolder": return after.metadata && change.getString("value").equals(field(after.cipher, "folderId"));
            case "favorite": return after.metadata && change.get("value").equals(field(after.cipher, "favorite"));
            case "changePassword":
            case "password": {
                JSONObject login = after.cipher.optJSONObject("login");
                return login != null && change.getString("value").equals(field(login, "password"));
            }
            case "username":
            case "totp": {
                JSONObject login = after.cipher.optJSONObject("login");
                return login != null && change.getString("value").equals(field(login, changeField));
            }
            case "website": {
                JSONObject login = after.cipher.optJSONObject("login");
                JSONArray uris = login == null ? null : login.optJSONArray("uris");
                if (uris == null) return false;
                String expected = change.getString("value");
                for (int i = 0; i < uris.length(); i++) {
                    JSONObject entry = uris.optJSONObject(i);
                    if (entry != null && expected.equals(entry.optString("uri"))) return true;
                }
                return false;
            }
            default:
                if (changeField.startsWith("card.")) {
                    JSONObject card = after.cipher.optJSONObject("card");
                    return card != null && change.getString("value").equals(field(card, changeField.substring(5)));
                }
                if (changeField.startsWith("identity.")) {
                    JSONObject identity = after.cipher.optJSONObject("identity");
                    return identity != null && change.getString("value").equals(field(identity, changeField.substring(9)));
                }
                return change.getString("value").equals(field(after.cipher, changeField));
        }
    }

    private static JSONObject keyRequest(JSONObject snapshot, String password) throws Exception {
        String localSaltHex = snapshot.optString("localSaltHex", "");
        String salt = localSaltHex.isEmpty() ? snapshot.getString("email") : localSaltHex;
        return new JSONObject().put("password", password).put("salt", salt)
                .put("kdf", snapshot.getJSONObject("kdf")).put("wrappedKey", snapshot.getString("wrappedKey"));
    }

    private static void verifyEditProof(Session session, String proof) throws Exception {
        if (proof == null || proof.isEmpty()) throw new EditProofRequired();
        try (NativeSdk.Key verified = NativeSdk.unlock(keyRequest(session.snapshot, proof))) {
            // Unlock validates proof. The editing session retains its existing key.
        } catch (IllegalArgumentException error) {
            throw new EditProofRequired();
        }
    }

    static void verifyMasterPassword(JSONObject snapshot, String password) throws Exception {
        if (password == null || password.isEmpty()) {
            throw new IllegalArgumentException("Master password is required.");
        }
        try (NativeSdk.Key ignored = NativeSdk.unlock(keyRequest(snapshot, password))) {
            // Verified against snapshot wrappedKey.
        }
    }

    static final class EditProofRequired extends IllegalArgumentException {
        EditProofRequired() { super("The master password was not accepted."); }
    }

    static final class EditConflict extends IllegalStateException {
        EditConflict() { super("The item changed. Close this editor and reopen it before saving."); }
    }

    static final class EditDraft {
        final UUID id;
        final String name, notes;
        private final EditBase base;
        final boolean passwordChange;
        private final long proofExpires;
        EditDraft(UUID id, String name, String notes, EditBase base, boolean passwordChange, long proofExpires) {
            this.id = id;
            this.name = name;
            this.notes = notes;
            this.base = base;
            this.passwordChange = passwordChange;
            this.proofExpires = proofExpires;
        }
        boolean passwordChangeNeedsProof() { return SystemClock.elapsedRealtime() >= proofExpires; }
        boolean supportsMetadata() { return base.metadata; }
        String folderId() { return base.cipher.isNull("folderId") ? "" : base.cipher.optString("folderId"); }
        boolean favorite() { return base.cipher.optBoolean("favorite"); }
    }

    static final class EditChange {
        private final String field;
        private final Object value;
        private EditChange(String field, Object value) { this.field = field; this.value = value; }
        String fieldName() { return field; }
        Object rawValue() { return value; }
        static EditChange text(boolean notes, String value) {
            if (notes && value.isEmpty()) return new EditChange("clearNotes", null);
            return new EditChange(notes ? "notes" : "name", notes ? value : value.trim());
        }
        static EditChange folder(UUID id) {
            return id == null ? new EditChange("removeFolder", null) : new EditChange("moveFolder", id.toString());
        }
        static EditChange favorite(boolean value) { return new EditChange("favorite", value); }
        static EditChange password(String value) {
            if (value.isEmpty() || value.getBytes(StandardCharsets.UTF_8).length > 4096)
                throw new IllegalArgumentException("Enter a new password of at most 4096 UTF-8 bytes.");
            return new EditChange("changePassword", value);
        }
        static EditChange username(String value) {
            if (value.getBytes(StandardCharsets.UTF_8).length > 512)
                throw new IllegalArgumentException("Enter a username of at most 512 UTF-8 bytes.");
            return new EditChange("username", value);
        }
        static EditChange website(String value) {
            String trimmed = value == null ? "" : value.trim();
            if (trimmed.isEmpty()) return new EditChange("clearWebsite", null);
            if (trimmed.getBytes(StandardCharsets.UTF_8).length > 2048)
                throw new IllegalArgumentException("Enter a website of at most 2048 UTF-8 bytes.");
            return new EditChange("website", trimmed);
        }
        static EditChange additionalWebsite(String value) {
            String trimmed = value == null ? "" : value.trim();
            if (trimmed.isEmpty()) throw new IllegalArgumentException("Enter a non-empty website URI.");
            if (trimmed.getBytes(StandardCharsets.UTF_8).length > 2048)
                throw new IllegalArgumentException("Enter a website of at most 2048 UTF-8 bytes.");
            return new EditChange("additionalWebsite", trimmed);
        }
        static EditChange totp(String value) {
            String trimmed = value == null ? "" : value.trim();
            if (trimmed.isEmpty()) return new EditChange("clearTotp", null);
            if (trimmed.getBytes(StandardCharsets.UTF_8).length > 1024)
                throw new IllegalArgumentException("Enter a TOTP secret of at most 1024 UTF-8 bytes.");
            return new EditChange("totp", trimmed);
        }
        static EditChange cardField(String key, String value) {
            String text = value == null ? "" : value.trim();
            if (text.getBytes(StandardCharsets.UTF_8).length > 512)
                throw new IllegalArgumentException("Card field exceeds 512 UTF-8 bytes.");
            return new EditChange("card." + key, text);
        }
        static EditChange identityField(String key, String value) {
            String text = value == null ? "" : value.trim();
            if (text.getBytes(StandardCharsets.UTF_8).length > 512)
                throw new IllegalArgumentException("Identity field exceeds 512 UTF-8 bytes.");
            return new EditChange("identity." + key, text);
        }
        static EditChange sshKeyField(String key, String value) {
            String text = value == null ? "" : value.trim();
            if (text.getBytes(StandardCharsets.UTF_8).length > 16384)
                throw new IllegalArgumentException("SSH key field exceeds 16384 UTF-8 bytes.");
            return new EditChange("sshKey." + key, text);
        }
        static EditChange replaceUris(JSONArray plaintextUriRules) {
            return new EditChange("replaceUris", plaintextUriRules);
        }
        static EditChange replaceFields(JSONArray plaintextCustomFields) {
            return new EditChange("replaceFields", plaintextCustomFields);
        }
        private boolean metadata() {
            return "moveFolder".equals(field) || "removeFolder".equals(field) || "favorite".equals(field);
        }
    }

    static final class EditBase {
        final String revision;
        final Object keyId;
        final JSONObject cipher;
        final boolean metadata, editReceipt, conditional;
        EditBase(String revision, Object keyId, JSONObject cipher, boolean metadata, boolean editReceipt, boolean conditional) {
            this.revision = revision;
            this.keyId = keyId;
            this.cipher = cipher;
            this.metadata = metadata;
            this.editReceipt = editReceipt;
            this.conditional = conditional;
        }
    }

    private void renew(URI server, Session session) throws Exception {
        if (session.renewal == null) throw new SecurityException("The vault session expired. Sign in again.");
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "refresh_token");
        form.put("client_id", "mobile");
        form.put("refresh_token", session.renewal);
        JSONObject response;
        try {
            response = call(server, Route.TOKEN, encode(form), null, null);
        } catch (HttpFailure failure) {
            if (failure.status == 401 || failure.invalidGrant) {
                throw new SecurityException("The vault session was revoked. Sign in again.");
            }
            throw failure;
        }
        Object updatedKey = field(response, "key");
        if (updatedKey != JSONObject.NULL && !session.snapshot.getString("wrappedKey").equals(updatedKey)) {
            throw new SecurityException("Vault security settings changed. Sign in again.");
        }
        session.updateTokens(tokens(response, session.renewal));
    }

    private static Tokens tokens(JSONObject source, String previousRenewal) throws Exception {
        Object rawAccess = source.opt("access_token");
        Object rawRenewal = source.isNull("refresh_token") ? previousRenewal : source.opt("refresh_token");
        long seconds = source.getLong("expires_in");
        if (!(rawAccess instanceof String) || !validToken((String)rawAccess) ||
                (rawRenewal != null && (!(rawRenewal instanceof String) || !validToken((String)rawRenewal))) ||
                seconds <= 0 || seconds > 7 * 86400) {
            throw new SecurityException("The server returned an invalid session.");
        }
        return new Tokens((String)rawAccess, (String)rawRenewal, SystemClock.elapsedRealtime() + seconds * 1000);
    }

    private static boolean validToken(String token) {
        return !token.isEmpty() && token.chars().allMatch(value -> value >= 33 && value <= 126);
    }

    private static final class Tokens {
        final String access, renewal;
        final long expiresAt;
        Tokens(String access, String renewal, long expiresAt) {
            this.access = access;
            this.renewal = renewal;
            this.expiresAt = expiresAt;
        }
    }

    private static JSONObject decrypt(JSONObject vault, NativeSdk.Key key, boolean allowShared) throws Exception {
        JSONArray folders = array(vault, "folders", false);
        JSONObject request = new JSONObject().put("op", "decrypt")
                .put("includePasswordHealth", true)
                .put("ciphers", array(vault, "ciphers", true)).put("folders", folders);
        if (allowShared) {
            request.put("sharedProfile", field(vault, "profile"));
            request.put("sharedCollections", array(vault, "collections", false));
        }
        return (JSONObject)NativeSdk.execute(request, key);
    }

    static boolean isShared(JSONObject item) { return !item.isNull("organizationId"); }

    static JSONArray websitePasskeys(Session session, WebsitePasskey request) throws Exception {
        return (JSONArray)NativeSdk.execute(request.nativeRequest("website-passkey-candidates")
                .put("ciphers", array(session.snapshot.getJSONObject("sync"), "ciphers", true)), session.key);
    }

    static JSONObject assertWebsitePasskey(Session session, WebsitePasskey request, String item,
                                          String credential, String password) throws Exception {
        JSONArray records = array(session.snapshot.getJSONObject("sync"), "ciphers", true);
        JSONObject selected = byId(records, item);
        try (NativeSdk.Key verified = NativeSdk.unlock(keyRequest(session.snapshot, password))) {
            return (JSONObject)NativeSdk.execute(request.nativeRequest("website-passkey-assertion")
                    .put("item", selected).put("credentialId", credential), verified);
        }
    }

    static final class RegistrationTargets {
        final JSONArray choices;
        final boolean resume;
        final UUID destination;

        RegistrationTargets(JSONArray choices, JSONObject pending) throws Exception {
            this.choices = choices;
            resume = pending != null;
            destination = resume ? passkeyDestination(pending) : null;
        }
    }

    private static final class PasskeyWriteTarget {
        final PasskeyWriteSupport.Mode mode;
        final URI server;

        PasskeyWriteTarget(PasskeyWriteSupport.Mode mode, URI server) {
            this.mode = mode;
            this.server = server;
        }
    }

    RegistrationTargets registrationTargets(Session session, WebsitePasskeyRegistration request, VaultStore storage,
                                             BooleanSupplier current) throws Exception {
        PasskeyWriteTarget target = resolvePasskeyWriteTarget(session, current);
        JSONObject pending = storage.pendingPasskey(session, request);
        if (pending != null) {
            requirePasskeyKey(pending, VaultCreate.keyId(session));
            if (target.mode == PasskeyWriteSupport.Mode.LOCAL) {
                UUID pendingDestination = passkeyDestination(pending);
                if (pendingDestination != null && !isPendingLocalDestinationUsable(session.snapshot, pendingDestination)) {
                    storage.clearPendingPasskey(session, request);
                    pending = null;
                }
            }
            if (pending != null) {
                return new RegistrationTargets(new JSONArray(), pending);
            }
        }
        JSONArray sourceCiphers = array(session.snapshot.getJSONObject("sync"), "ciphers", true);
        JSONArray eligibleCiphers = target.mode == PasskeyWriteSupport.Mode.LOCAL
                ? filterLocalPasskeyPickerCiphers(sourceCiphers)
                : sourceCiphers;
        JSONArray choices = (JSONArray)NativeSdk.execute(new JSONObject().put("op", "website-passkey-registration-targets")
                .put("origin", request.origin.toASCIIString())
                .put("ciphers", eligibleCiphers), session.key);
        return new RegistrationTargets(choices, null);
    }

    static JSONArray filterLocalPasskeyPickerCiphers(JSONArray ciphers) {
        JSONArray eligible = new JSONArray();
        if (ciphers == null) return eligible;
        for (int i = 0; i < ciphers.length(); i++) {
            JSONObject candidate = ciphers.optJSONObject(i);
            if (candidate == null) continue;
            try {
                Object rev = field(candidate, "revisionDate");
                if (rev instanceof String) {
                    String s = (String) rev;
                    if (!s.isEmpty() && s.equals(s.trim())) {
                        eligible.put(candidate);
                    }
                }
            } catch (Exception ignored) {
                // Skip ambiguous/malformed cipher records from local picker choices.
            }
        }
        return eligible;
    }

    static boolean isPendingLocalDestinationUsable(JSONObject snapshot, UUID destination) {
        if (destination == null) return true;
        if (snapshot == null) return false;
        try {
            Object ciphersObj = field(snapshot.getJSONObject("sync"), "ciphers");
            if (!(ciphersObj instanceof JSONArray)) return false;
            JSONArray ciphers = (JSONArray) ciphersObj;
            JSONObject match = null;
            String targetId = destination.toString();
            for (int i = 0; i < ciphers.length(); i++) {
                JSONObject candidate = ciphers.optJSONObject(i);
                if (candidate == null) continue;
                Object rawId = field(candidate, "id");
                if (rawId instanceof String && targetId.equalsIgnoreCase((String) rawId)) {
                    if (match != null) return false;
                    match = candidate;
                }
            }
            if (match == null) return false;
            Object rawType = field(match, "type");
            if (!(rawType instanceof Number) || ((Number) rawType).intValue() != 1) return false;
            Object rawRev = field(match, "revisionDate");
            if (!(rawRev instanceof String)) return false;
            String revStr = (String) rawRev;
            if (revStr.isEmpty() || !revStr.equals(revStr.trim())) return false;
            return JSONObject.NULL.equals(field(match, "organizationId")) &&
                    JSONObject.NULL.equals(field(match, "deletedDate")) &&
                    JSONObject.NULL.equals(field(match, "archivedDate")) &&
                    Boolean.TRUE.equals(field(match, "edit")) &&
                    Boolean.TRUE.equals(field(match, "viewPassword"));
        } catch (Exception ignored) {
            return false;
        }
    }

    static final class PasskeyRegistrationResult {
        final JSONObject response;
        final JSONObject committedSnapshot;
        final long committedRevision;
        final UUID destinationCipherId;
        final String encryptedCredentialId;

        PasskeyRegistrationResult(
                JSONObject response,
                JSONObject committedSnapshot,
                long committedRevision,
                UUID destinationCipherId,
                String encryptedCredentialId
        ) {
            this.response = response;
            this.committedSnapshot = committedSnapshot;
            this.committedRevision = committedRevision;
            this.destinationCipherId = destinationCipherId;
            this.encryptedCredentialId = encryptedCredentialId;
        }
    }

    JSONObject registerWebsitePasskey(Session session, WebsitePasskeyRegistration request, UUID destination,
                                      String password, VaultStore storage, BooleanSupplier current) throws Exception {
        return registerWebsitePasskeyDetailed(session, request, destination, password, storage, current).response;
    }

    PasskeyRegistrationResult registerWebsitePasskeyDetailed(Session session, WebsitePasskeyRegistration request,
                                                             UUID destination, String password, VaultStore storage,
                                                             BooleanSupplier current) throws Exception {
        PasskeyWriteTarget target = resolvePasskeyWriteTarget(session, current);
        NativeSdk.Key proof;
        try {
            proof = NativeSdk.unlock(keyRequest(session.snapshot, password));
        } catch (IllegalArgumentException invalidPassword) {
            throw new PasskeyProofRequired();
        }
        try (NativeSdk.Key verified = proof) {
            if (target.mode == PasskeyWriteSupport.Mode.LOCAL) {
                return registerLocalPasskey(session, request, destination, target, storage, current, verified);
            }
            session.vault = refresh(session);
            VaultAttachment.requireCurrent(current);
            Object keyID = VaultCreate.keyId(session);
            JSONObject entry = storage.pendingPasskey(session, request);
            if (entry == null) {
                JSONObject prepared = preparePasskey(session, request, destination, target, keyID, verified);
                entry = storage.stagePasskey(session, request, prepared, current);
            }
            requirePasskeyKey(entry, keyID);
            if (!java.util.Objects.equals(passkeyDestination(entry), destination)) {
                throw new SecurityException("The pending passkey belongs to a different destination.");
            }
            PasskeyWriteSupport.Mode entryMode = entry.has("writeMode")
                    ? PasskeyWriteSupport.Mode.fromWireName(entry.optString("writeMode", "patched"))
                    : target.mode;
            String serialized = entry.getString("body");

            if (entryMode == PasskeyWriteSupport.Mode.LOCAL) {
                throw new SecurityException("A local passkey cannot be saved to an online vault.");
            }

            if (entryMode == PasskeyWriteSupport.Mode.STANDARD) {
                Route route = destination == null ? Route.STANDARD_CIPHER_CREATE : Route.STANDARD_CIPHER_UPDATE;
                VaultAttachment.requireCurrent(current);
                JSONObject receipt;
                try {
                    receipt = call(target.server, route, serialized, null, session.access, destination);
                } catch (Exception error) {
                    if (error instanceof HttpFailure && ((HttpFailure)error).status < 500) throw error;
                    VaultAttachment.requireCurrent(current);
                    receipt = call(target.server, route, serialized, null, session.access, destination);
                }
                VaultAttachment.requireCurrent(current);
                UUID cipherId = PasskeyWriteSupport.verifyStandardReceipt(
                        receipt,
                        destination,
                        entry.optString("encryptedCredentialId", ""));
                storage.clearPendingPasskey(session, request);
                return new PasskeyRegistrationResult(
                        entry.getJSONObject("response"), null, -1L, cipherId, entry.optString("encryptedCredentialId", ""));
            }

            Route route = destination == null ? Route.PASSKEY_CREATE : Route.EDIT_SAVE;
            VaultAttachment.requireCurrent(current);
            JSONObject receipt;
            try {
                receipt = call(target.server, route, serialized, null, session.access, destination);
            } catch (Exception error) {
                if (error instanceof HttpFailure && ((HttpFailure)error).status < 500) throw error;
                VaultAttachment.requireCurrent(current);
                receipt = call(target.server, route, serialized, null, session.access, destination);
            }
            VaultAttachment.requireCurrent(current);
            UUID cipherId = destination;
            if (destination == null) {
                cipherId = UUID.fromString(receipt.getString("id"));
            } else {
                EditBase saved = editBase(session, destination, receipt);
                JSONObject login = saved.cipher.getJSONObject("login");
                if (entry.getString("revision").equals(saved.revision) ||
                        !PasskeyWriteSupport.containsEncryptedCredentialId(login, entry.getString("encryptedCredentialId"))) {
                    throw new SecurityException("Vaultwarden returned an invalid passkey receipt.");
                }
            }
            storage.clearPendingPasskey(session, request);
            return new PasskeyRegistrationResult(
                    entry.getJSONObject("response"), null, -1L, cipherId, entry.optString("encryptedCredentialId", ""));
        }
    }

    private PasskeyRegistrationResult registerLocalPasskey(Session session, WebsitePasskeyRegistration request,
                                                           UUID destination, PasskeyWriteTarget target,
                                                           VaultStore storage, BooleanSupplier current,
                                                           NativeSdk.Key verified) throws Exception {
        JSONObject[] result = new JSONObject[2];
        UUID[] committedCipherId = new UUID[1];
        String[] committedCredentialId = new String[1];
        VaultStore.LocalCommitResult commitResult = storage.updateLocalWithRevision(session.snapshot, current, latest -> {
            Session base = new Session(latest, null, verified, null); // Borrows the verified key.
            Object keyId = VaultCreate.keyId(base);
            JSONObject entry = storage.pendingPasskey(base, request);
            if (entry == null) {
                entry = storage.stagePasskey(base, request,
                        preparePasskey(base, request, destination, target, keyId, verified), current);
            }
            requirePasskeyKey(entry, keyId);
            if (!PasskeyWriteSupport.Mode.LOCAL.wireName.equals(entry.optString("writeMode")) ||
                    !java.util.Objects.equals(passkeyDestination(entry), destination)) {
                throw new SecurityException("The pending passkey belongs to a different destination.");
            }
            String encryptedCredentialId = entry.getString("encryptedCredentialId");
            PasskeyWriteSupport.LocalMutationResult updated;
            try {
                updated = PasskeyWriteSupport.applyStandardCipherToSnapshot(
                        latest, new JSONObject(entry.getString("body")), destination,
                        encryptedCredentialId, java.time.Instant.now());
                LocalVaultImport.requireLocalExportableSize(updated.updatedSnapshot);
            } catch (SecurityException | IllegalStateException failure) {
                // This staged write never committed and cannot be applied safely (e.g., revision
                // changed, destination was archived/trashed/deleted, or vault exceeds export cap).
                // Clear staging so a new attempt can choose another destination instead of trapping Resume.
                storage.clearPendingPasskey(base, request);
                throw failure;
            }
            JSONObject refreshed = decryptLocalSnapshot(updated.updatedSnapshot, verified);
            PasskeyWriteSupport.requireLocalReadback(refreshed, updated.cipherId, entry.getJSONObject("response"));
            result[0] = entry.getJSONObject("response");
            result[1] = refreshed;
            committedCipherId[0] = updated.cipherId;
            committedCredentialId[0] = encryptedCredentialId;
            return updated.updatedSnapshot;
        });
        session.snapshot.put("sync", commitResult.snapshot.getJSONObject("sync"));
        session.vault = result[1];
        return new PasskeyRegistrationResult(
                result[0],
                commitResult.snapshot,
                commitResult.revision,
                committedCipherId[0],
                committedCredentialId[0]);
    }

    static JSONObject decryptLocalSnapshot(JSONObject snapshot, NativeSdk.Key key) throws Exception {
        return decrypt(snapshot.getJSONObject("sync"), key, false);
    }

    private JSONObject preparePasskey(Session session, WebsitePasskeyRegistration request, UUID destination,
                                      PasskeyWriteTarget target, Object keyID, NativeSdk.Key verified) throws Exception {
        JSONObject baseCipher = null;
        String baseRevision = null;
        JSONObject snapshot = session.snapshot.getJSONObject("sync");
        JSONArray ciphers = array(snapshot, "ciphers", true);

        if (destination != null) {
            if (target.mode == PasskeyWriteSupport.Mode.LOCAL) {
                baseCipher = byId(ciphers, destination.toString());
                baseRevision = PasskeyWriteSupport.requireLocalAppendRevision(baseCipher);
            } else if (target.mode == PasskeyWriteSupport.Mode.STANDARD) {
                baseCipher = call(target.server, Route.STANDARD_CIPHER_GET, null, null, session.access, destination);
                baseRevision = baseCipher.optString("revisionDate", baseCipher.optString("RevisionDate", ""));
            } else {
                JSONObject wire = call(target.server, Route.EDIT_READ, null, null, session.access, destination);
                if (!Boolean.TRUE.equals(field(wire, "editReceipt"))) throw new SecurityException("Item edit receipts are unavailable.");
                EditBase base = editBase(session, destination, wire);
                baseCipher = base.cipher;
                baseRevision = base.revision;
            }
        }

        JSONObject prepared = (JSONObject)NativeSdk.execute(
                request.nativeRequest(ciphers, baseCipher), verified);
        return PasskeyWriteSupport.buildStagedEntry(
                target.mode,
                prepared,
                destination,
                session.snapshot.getString("account"),
                keyID,
                baseRevision);
    }

    private static UUID passkeyDestination(JSONObject entry) throws Exception {
        return entry.has("destination") ? UUID.fromString(entry.getString("destination")) : null;
    }

    private static void requirePasskeyKey(JSONObject entry, Object keyID) throws Exception {
        if (!entry.get("keyId").equals(keyID)) throw new SecurityException("The vault key for the pending passkey changed.");
    }

    static final class PasskeyProofRequired extends Exception { }

    private PasskeyWriteTarget resolvePasskeyWriteTarget(Session session, BooleanSupplier current) throws Exception {
        if (!VaultWriteMode.ENABLED) throw new SecurityException("Passkey writing is unavailable.");
        VaultAttachment.requireCurrent(current);
        String rawServer = session.snapshot.getString("server");
        LocalVaultImport.requireWritableSnapshot(session.snapshot);
        if (isLocalOrigin(rawServer)) {
            return new PasskeyWriteTarget(PasskeyWriteSupport.Mode.LOCAL, null);
        }
        if (session.access == null) throw new SecurityException("Passkey writing is unavailable.");
        URI server = origin(rawServer);
        if (session.expiresAt <= SystemClock.elapsedRealtime() + RENEWAL_MARGIN_MS) renew(server, session);
        JSONObject config = null;
        try {
            config = call(server, Route.FEATURE_CONFIG, null, null, null);
        } catch (Exception ignored) {
            // Stock Vaultwarden / older servers may omit or reject /api/config; fall back to STANDARD.
        }
        VaultAttachment.requireCurrent(current);
        return new PasskeyWriteTarget(PasskeyWriteSupport.resolveRemoteWriteMode(config), server);
    }

    static final class PickerContinuation {
        private final JSONObject snapshot;
        private final Tokens credentials;
        private final long deadline;
        private PickerContinuation(Session session) {
            snapshot = session.snapshot;
            credentials = new Tokens(session.access, session.renewal, session.expiresAt);
            deadline = SystemClock.elapsedRealtime() + 5 * 60_000L;
        }
        boolean valid() { return deadline > SystemClock.elapsedRealtime(); }
    }

    PickerContinuation suspendForAttachmentPicker(Session session) {
        if (!VaultWriteMode.ENABLED || session.access == null) throw new IllegalStateException("Sign in online first.");
        return new PickerContinuation(session);
    }

    Session resumeAttachmentPicker(PickerContinuation state, String password) throws Exception {
        if (!state.valid()) throw new IllegalStateException("Sign in again to choose the file.");
        Session opened = open(state.snapshot, password, state.credentials);
        try {
            opened.vault = refresh(opened);
            opened.attachmentWrites = supportsAttachmentWrites(opened);
            return opened;
        } catch (Exception failure) {
            opened.close();
            throw failure;
        }
    }

    boolean supportsAttachmentWrites(Session session) throws Exception {
        if (!VaultWriteMode.ENABLED || session.access == null) return false;
        JSONObject config = call(origin(session.snapshot.getString("server")), Route.FEATURE_CONFIG, null, null, null);
        JSONObject flags = config.optJSONObject("featureStates");
        return flags != null && Boolean.TRUE.equals(flags.opt("claviger-attachment-write"));
    }

    boolean canWriteAttachment(Session session, UUID item) {
        try { return eligibleAttachmentCipher(originalAttachmentCipher(session, item)); }
        catch (Exception unavailable) { return false; }
    }

    private static JSONObject originalAttachmentCipher(Session session, UUID item) throws Exception {
        return byId(array(session.snapshot.getJSONObject("sync"), "ciphers", true), item.toString());
    }

    private static boolean eligibleAttachmentCipher(JSONObject cipher) throws Exception {
        Object kind = field(cipher, "type");
        return kind instanceof Integer && (Integer)kind >= 1 && (Integer)kind <= 4
            && Boolean.TRUE.equals(field(cipher, "edit")) && Boolean.TRUE.equals(field(cipher, "viewPassword"))
            && field(cipher, "organizationId") == JSONObject.NULL && field(cipher, "archivedDate") == JSONObject.NULL
            && field(cipher, "deletedDate") == JSONObject.NULL;
    }

    private static JSONObject checkedAttachmentReceipt(Session session, UUID item, JSONObject reply) throws Exception {
        JSONObject cipher = reply.getJSONObject("cipher");
        Object revision = field(reply, "revision");
        if (!item.toString().equals(field(cipher, "id")) || !eligibleAttachmentCipher(cipher)
                || !VaultCreate.keyId(session).equals(field(reply, "userKeyId"))
                || !(revision instanceof String) || !((String)revision).matches("[a-f0-9]{64}")) {
            throw new SecurityException("The attachment revision could not be verified.");
        }
        JSONArray attachments = array(cipher, "attachments", true);
        Set<String> ids = new HashSet<>();
        for (int i = 0; i < attachments.length(); i++) {
            Object id = field(attachments.getJSONObject(i), "id");
            if (!(id instanceof String) || !VaultAttachment.validId((String)id) || !ids.add((String)id)) {
                throw new SecurityException("The attachment list could not be verified.");
            }
        }
        return cipher;
    }

    private AttachmentWrite.Entry prepareAttachment(Session session, UUID item, String removal, android.content.ContentResolver resolver,
            android.net.Uri upload, NativeSdk.Key proof, URI server, BooleanSupplier current) throws Exception {
        JSONObject original = originalAttachmentCipher(session, item);
        if (!eligibleAttachmentCipher(original)) throw new SecurityException("This item cannot be changed.");
        JSONObject reply = attachmentCall(server, session, item, null, null, current);
        JSONObject fresh = checkedAttachmentReceipt(session, item, reply);
        if (!field(fresh, "key").equals(field(original, "key"))) throw new SecurityException("The item changed. Sync the vault.");
        JSONObject request = new JSONObject().put("revision", reply.getString("revision"))
                .put("encryptedByKeyId", VaultCreate.keyId(session)).put("operation", UUID.randomUUID().toString());
        JSONObject plan = new JSONObject().put("format", 1).put("origin", session.snapshot.getString("server"))
                .put("account", session.snapshot.getString("account")).put("item", item.toString()).put("request", request);
        if (removal != null) {
            if (!VaultAttachment.validId(removal) || !VaultAttachment.sameRecord(
                    byId(array(original, "attachments", true), removal), byId(array(fresh, "attachments", true), removal))) {
                throw new SecurityException("The attachment changed. Sync the vault.");
            }
            return new AttachmentWrite.Entry(plan.put("removal", removal), new byte[0]);
        }
        VaultAttachment.requireCurrent(current);
        AttachmentWrite.Source source = AttachmentWrite.readSource(resolver, upload, current);
        AttachmentWrite.Encrypted sealed;
        try {
            JSONObject minimal = new JSONObject(fresh.toString());
            minimal.remove("attachments");
            sealed = NativeSdk.sealAttachment(minimal, source.filename, source.bytes, proof);
        } finally {
            java.util.Arrays.fill(source.bytes, (byte)0);
        }
        JSONObject metadata = new JSONObject().put("fileName", sealed.filename).put("key", sealed.wrappedKey)
                .put("sha256", AttachmentWrite.digest(sealed.bytes));
        return new AttachmentWrite.Entry(plan.put("upload", metadata), sealed.bytes);
    }

    boolean changeAttachment(Session session, VaultStore store, UUID item, String removal, android.content.ContentResolver resolver,
            android.net.Uri upload, String password, boolean retry, BooleanSupplier current) throws Exception {
        if (!VaultWriteMode.ENABLED || session.access == null || !Boolean.TRUE.equals(session.attachmentWrites)) {
            throw new SecurityException("This server does not support attachment writes.");
        }
        VaultAttachment.requireCurrent(current);
        NativeSdk.Key proof;
        try { proof = NativeSdk.unlock(keyRequest(session.snapshot, password)); }
        catch (IllegalArgumentException invalid) { throw new IllegalArgumentException("The master password was not accepted."); }
        try (NativeSdk.Key verified = proof) {
            URI server = origin(session.snapshot.getString("server"));
            if (session.expiresAt <= SystemClock.elapsedRealtime() + RENEWAL_MARGIN_MS) renew(server, session);
            VaultAttachment.requireCurrent(current);
            AttachmentWrite.Entry entry;
            if (retry) {
                entry = store.readPendingAttachment(session, verified);
                if (entry == null) throw new IllegalStateException("There is no pending attachment change.");
            } else {
                if (store.hasPendingAttachment(session)) throw new IllegalStateException("Resolve the pending attachment change first.");
                entry = prepareAttachment(session, item, removal, resolver, upload, verified, server, current);
                store.retainAttachment(session, entry, verified, current);
            }
            JSONObject plan = entry.plan;
            JSONObject request = plan.getJSONObject("request");
            String operation = request.getString("operation");
            UUID nonce = UUID.fromString(operation);
            if (plan.getInt("format") != 1 || !server.toASCIIString().equals(plan.getString("origin"))
                    || !session.snapshot.getString("account").equals(plan.getString("account"))
                    || !VaultCreate.keyId(session).equals(request.get("encryptedByKeyId"))
                    || nonce.version() != 4 || !operation.equals(nonce.toString())) {
                throw new SecurityException("The pending operation belongs to a different vault.");
            }
            UUID target = UUID.fromString(plan.getString("item"));
            String deleting = entry.removal() ? plan.getString("removal") : null;
            AttachmentWrite.Packet packet = AttachmentWrite.packet(entry);
            try {
                JSONObject reply = attachmentCall(server, session, target, deleting, packet, current);
                JSONObject cipher = checkedAttachmentReceipt(session, target, reply);
                String changed = reply.getString("attachmentId");
                if (!VaultAttachment.validId(changed) || request.getString("revision").equals(reply.getString("revision"))) {
                    throw new SecurityException("Invalid attachment receipt.");
                }
                JSONObject record = null;
                JSONArray attachments = cipher.getJSONArray("attachments");
                for (int index = 0; index < attachments.length(); index++) {
                    JSONObject row = attachments.getJSONObject(index);
                    if (changed.equals(field(row, "id"))) record = row;
                }
                if (entry.removal()) {
                    if (record != null || !changed.equals(deleting)) throw new SecurityException("Invalid removal receipt.");
                } else {
                    JSONObject metadata = plan.getJSONObject("upload");
                    if (record == null || !field(record, "size").equals(Integer.toString(entry.bytes.length))
                        || !field(record, "key").equals(metadata.getString("key"))
                        || !field(record, "fileName").equals(metadata.getString("fileName"))) {
                        throw new SecurityException("Invalid upload receipt.");
                    }
                }
                VaultAttachment.requireCurrent(current);
                JSONObject projection = refresh(session);
                VaultAttachment.requireCurrent(current);
                session.vault = projection;
                store.discardPendingAttachment(session);
            } catch (HttpFailure failure) {
                if (failure.status == 409) throw new IllegalStateException("The attachment changed. Sync before discarding recovery.");
                if (failure.status == 401) throw new IllegalStateException("Sign in again to recover the pending attachment.");
                throw new IllegalStateException("Attachment change unconfirmed. Retry the saved operation.");
            } catch (Exception failure) {
                throw new IllegalStateException("Attachment change unconfirmed. Retry the saved operation.");
            }
            return entry.removal();
        }
    }

    private JSONObject attachmentCall(URI server, Session session, UUID item, String removal, AttachmentWrite.Packet payload,
            BooleanSupplier current) throws Exception {
        VaultAttachment.requireCurrent(current);
        if (!VaultWriteMode.ENABLED || session.access == null || !validToken(session.access)
                || (removal != null && (!VaultAttachment.validId(removal) || payload == null))) {
            throw new SecurityException("This request is outside the attachment transport policy.");
        }
        String path = "/api/ciphers/" + item + "/claviger-attachments-v1" + (removal == null ? "" : "/" + removal);
        String method = removal != null ? "DELETE" : payload != null ? "POST" : "GET";
        HttpsURLConnection connection = (HttpsURLConnection)server.resolve(path).toURL().openConnection();
        try {
            configureConnection(connection, server, method);
            setVaultHeaders(connection);
            connection.setRequestProperty("Authorization", "Bearer " + session.access);
            if (payload != null) {
                connection.setRequestProperty("Content-Type", payload.mediaType);
                connection.setDoOutput(true);
                connection.setFixedLengthStreamingMode(payload.size());
                try (OutputStream stream = connection.getOutputStream()) { payload.send(stream); }
            }
            int status = connection.getResponseCode();
            if (status != 200) throw new HttpFailure(status, false);
            try (InputStream stream = connection.getInputStream()) {
                return new JSONObject(new String(readBytes(stream, 8 * 1024 * 1024, current), StandardCharsets.UTF_8));
            }
        } finally {
            connection.disconnect();
        }
    }

    byte[] downloadAttachment(Session session, UUID item, String attachment, String proof,
                              BooleanSupplier current) throws Exception {
        if (session.access == null) throw new IllegalStateException("Sign in online to download attachments.");
        if (!VaultAttachment.validId(attachment)) throw new IllegalArgumentException("Invalid attachment.");
        VaultAttachment.requireCurrent(current);
        JSONObject selected = byId(session.vault.getJSONArray("items"), item.toString());
        if (isShared(selected)) throw new SecurityException("Shared attachments are unavailable.");
        JSONObject projected = byId(selected.getJSONArray("attachments"), attachment);
        int size = projected.getInt("encryptedSize");
        if (size <= 0 || size > VaultAttachment.LIMIT) throw new IllegalArgumentException("Attachment size is unsupported.");
        if (selected.optBoolean("reprompt")) {
            if (proof == null || proof.isEmpty()) throw new IllegalArgumentException("Enter the master password.");
            try (NativeSdk.Key ignored = NativeSdk.unlock(keyRequest(session.snapshot, proof))) {
                // Opening a new key proves the supplied password.
            } catch (IllegalArgumentException invalid) {
                throw new IllegalArgumentException("The master password was not accepted.");
            }
        }
        VaultAttachment.requireCurrent(current);
        URI server = origin(session.snapshot.getString("server"));
        if (session.expiresAt <= SystemClock.elapsedRealtime() + RENEWAL_MARGIN_MS) renew(server, session);
        JSONObject cipher = byId(array(session.snapshot.getJSONObject("sync"), "ciphers", true), item.toString());
        JSONObject record = byId(array(cipher, "attachments", true), attachment);
        if (!Integer.toString(size).equals(field(record, "size"))) throw new SecurityException("Attachment size changed.");
        VaultAttachment.requireCurrent(current);
        URI request = server.resolve("/api/ciphers/" + item + "/attachment/" + attachment);
        byte[] response = getAttachmentData(server, request, session.access, 8192, current);
        JSONObject fresh = new JSONObject(new String(response, StandardCharsets.UTF_8));
        if (!VaultAttachment.sameRecord(record, fresh)) throw new SecurityException("The attachment changed. Sync the vault.");
        Object url = field(fresh, "url");
        if (!(url instanceof String)) throw new SecurityException("The attachment download address is unavailable.");
        URI location = VaultAttachment.location(server, item, attachment, (String)url);
        byte[] encrypted = getAttachmentData(server, location, null, size, current);
        if (encrypted.length != size) throw new SecurityException("The attachment size did not match.");
        VaultAttachment.requireCurrent(current);
        return NativeSdk.openAttachment(new JSONObject().put("key", field(cipher, "key"))
                .put("attachmentKey", field(record, "key")), encrypted, session.key);
    }

    private static JSONObject byId(JSONArray records, String id) throws Exception {
        JSONObject match = null;
        for (int index = 0; index < records.length(); index++) {
            JSONObject record = records.getJSONObject(index);
            if (!id.equals(field(record, "id"))) continue;
            if (match != null) throw new SecurityException("Duplicate vault record.");
            match = record;
        }
        if (match == null) throw new IllegalStateException("The attachment is unavailable.");
        return match;
    }

    private byte[] getAttachmentData(URI origin, URI target, String token, int limit, BooleanSupplier current) throws Exception {
        VaultAttachment.requireCurrent(current);
        HttpsURLConnection connection = (HttpsURLConnection)target.toURL().openConnection();
        try {
            configureConnection(connection, origin, "GET");
            if (token != null) {
                if (!validToken(token)) throw new SecurityException("Invalid session token.");
                connection.setRequestProperty("Authorization", "Bearer " + token);
            }
            int status = connection.getResponseCode();
            if (status != 200 || connection.getContentLengthLong() > limit) {
                throw new IllegalStateException("The attachment download was rejected.");
            }
            try (InputStream stream = connection.getInputStream()) {
                return readBytes(stream, limit, current);
            }
        } finally {
            connection.disconnect();
        }
    }

    static JSONObject withoutShared(JSONObject vault) {
        JSONArray personal = new JSONArray();
        JSONArray items = vault.optJSONArray("items");
        if (items != null) {
            for (int index = 0; index < items.length(); index++) {
                JSONObject item = items.optJSONObject(index);
                if (item != null && !isShared(item)) personal.put(item);
            }
        }
        try {
            return new JSONObject().put("items", personal)
                    .put("folders", vault.optJSONArray("folders")).put("collections", new JSONArray())
                    .put("passwordHealth", vault.optJSONObject("passwordHealth"));
        } catch (org.json.JSONException invalid) { throw new IllegalStateException(invalid); }
    }

    private static JSONObject profile(JSONObject vault) throws Exception {
        JSONObject profile = (JSONObject)field(vault, "profile");
        UUID.fromString(field(profile, "id").toString());
        for (String property : new String[] {"email", "key", "securityStamp"}) {
            Object value = field(profile, property);
            if (!(value instanceof String) || ((String)value).isEmpty()) {
                throw new SecurityException("Incomplete vault profile.");
            }
        }
        for (String policyKey : new String[] {"policies", "policiesNew"}) {
            JSONArray policies = array(vault, policyKey, false);
            for (int i = 0; i < policies.length(); ++i) {
                if (!Boolean.FALSE.equals(field(policies.getJSONObject(i), "enabled"))) {
                    throw new SecurityException("Vault policy is unsupported.");
                }
            }
        }
        JSONArray records = array(vault, "ciphers", true);
        Set<UUID> ids = new HashSet<>();
        for (int i = 0; i < records.length(); ++i) {
            UUID id = UUID.fromString(field(records.getJSONObject(i), "id").toString());
            if (!ids.add(id)) throw new SecurityException("Duplicate vault record.");
        }
        return profile;
    }

    private static JSONArray array(JSONObject record, String key, boolean required) throws Exception {
        Object value = field(record, key);
        if (value instanceof JSONArray) return (JSONArray)value;
        if (!required && value == JSONObject.NULL) return new JSONArray();
        throw new SecurityException("Invalid vault data.");
    }

    private static JSONObject kdf(JSONObject response) throws Exception {
        JSONObject result = new JSONObject();
        result.put("type", field(response, "kdf"));
        result.put("iterations", field(response, "kdfIterations"));
        result.put("memory", field(response, "kdfMemory"));
        result.put("parallelism", field(response, "kdfParallelism"));
        return result;
    }

    static Object field(JSONObject record, String key) throws Exception {
        String upper = Character.toUpperCase(key.charAt(0)) + key.substring(1);
        if (record.has(key) && record.has(upper)) throw new SecurityException("Ambiguous vault data.");
        return record.opt(record.has(key) ? key : upper) == null
                ? JSONObject.NULL : record.get(record.has(key) ? key : upper);
    }

    private static String encode(Map<String, String> values) throws Exception {
        StringBuilder out = new StringBuilder();
        for (Map.Entry<String, String> value : values.entrySet()) {
            if (out.length() > 0) out.append('&');
            out.append(URLEncoder.encode(value.getKey(), "UTF-8")).append('=')
                    .append(URLEncoder.encode(value.getValue(), "UTF-8"));
        }
        return out.toString();
    }

    private JSONObject call(URI origin, Route route, String body, String email, String token) throws Exception {
        return call(origin, route, body, email, token, null);
    }

    private JSONObject call(URI origin, Route route, String body, String email, String token, UUID id) throws Exception {
        boolean itemRoute = route == Route.EDIT_READ || route == Route.EDIT_SAVE ||
                route == Route.LIFECYCLE_READ || route == Route.LIFECYCLE_SAVE ||
                route == Route.STANDARD_CIPHER_GET || route == Route.STANDARD_CIPHER_UPDATE ||
                route == Route.STANDARD_CIPHER_DELETE || route == Route.STANDARD_CIPHER_TRASH ||
                route == Route.STANDARD_CIPHER_RESTORE || route == Route.STANDARD_CIPHER_ARCHIVE ||
                route == Route.STANDARD_CIPHER_UNARCHIVE ||
                route == Route.STANDARD_FOLDER_UPDATE || route == Route.STANDARD_FOLDER_DELETE;
        boolean writerRoute = itemRoute || route == Route.CREATE || route == Route.PASSKEY_CREATE ||
                route == Route.STANDARD_CIPHER_CREATE || route == Route.STANDARD_FOLDER_CREATE;
        boolean allowsEmptyResponse = route == Route.STANDARD_CIPHER_DELETE ||
                route == Route.STANDARD_CIPHER_TRASH || route == Route.STANDARD_CIPHER_RESTORE ||
                route == Route.STANDARD_CIPHER_ARCHIVE || route == Route.STANDARD_CIPHER_UNARCHIVE ||
                route == Route.STANDARD_FOLDER_UPDATE || route == Route.STANDARD_FOLDER_DELETE;
        if (itemRoute != (id != null) || (writerRoute && (!VaultWriteMode.ENABLED || token == null)) ||
                ((route == Route.CREATE || route == Route.PASSKEY_CREATE || route == Route.STANDARD_CIPHER_CREATE ||
                        route == Route.STANDARD_CIPHER_UPDATE || route == Route.STANDARD_FOLDER_CREATE ||
                        route == Route.STANDARD_FOLDER_UPDATE) && body == null)) {
            throw new SecurityException("This request is outside the vault transport policy.");
        }
        String path = itemRoute ? String.format(Locale.ROOT, route.path, id) : route.path;
        if (transport != null) {
            if (token != null && !validToken(token)) {
                throw new SecurityException("Invalid session token.");
            }
            HttpResponse res = transport.execute(origin, path, route.method, route.contentType, body, email, token, writerRoute);
            if (res.status != 200 && res.status != 201 && res.status != 204) {
                boolean invalidGrant = false;
                if (route == Route.TOKEN && res.status == 400 && !res.body.isEmpty()) {
                    try { invalidGrant = "invalid_grant".equals(new JSONObject(res.body).optString("error")); }
                    catch (Exception ignored) {}
                }
                throw new HttpFailure(res.status, invalidGrant);
            }
            if ((res.status == 204 || res.body.trim().isEmpty()) && allowsEmptyResponse) {
                return new JSONObject();
            }
            return new JSONObject(res.body);
        }
        HttpsURLConnection connection = (HttpsURLConnection)origin.resolve(path).toURL().openConnection();
        try {
            configureConnection(connection, origin, route.method);
            setVaultHeaders(connection);
            if (email != null) connection.setRequestProperty("Auth-Email", email);
            if (token != null) {
                if (!validToken(token)) {
                    throw new SecurityException("Invalid session token.");
                }
                connection.setRequestProperty("Authorization", "Bearer " + token);
            }
            if (body != null) {
                byte[] payload = body.getBytes(StandardCharsets.UTF_8);
                connection.setDoOutput(true);
                connection.setRequestProperty("Content-Type", route.contentType);
                connection.setFixedLengthStreamingMode(payload.length);
                try (OutputStream stream = connection.getOutputStream()) { stream.write(payload); }
            }
            int status = connection.getResponseCode();
            if (status != 200 && status != 201 && status != 204) {
                boolean invalidGrant = false;
                if (route == Route.TOKEN && status == 400) {
                    try (InputStream error = connection.getErrorStream()) {
                        if (error != null) invalidGrant = "invalid_grant".equals(readJson(error, 32 * 1024).optString("error"));
                    } catch (Exception ignored) {}
                }
                throw new HttpFailure(status, invalidGrant);
            }
            if (status == 204 && allowsEmptyResponse) {
                return new JSONObject();
            }
            try (InputStream stream = connection.getInputStream()) {
                byte[] raw = readBytes(stream, writerRoute ? 4 * 1024 * 1024 : MAX_SYNC_BYTES, () -> true);
                String text = new String(raw, StandardCharsets.UTF_8).trim();
                if (text.isEmpty() && allowsEmptyResponse) {
                    return new JSONObject();
                }
                return new JSONObject(text);
            }
        } finally {
            connection.disconnect();
        }
    }

    private static void setVaultHeaders(HttpsURLConnection connection) {
            connection.setRequestProperty("Accept", "application/json");
            connection.setRequestProperty("Bitwarden-Client-Name", "mobile");
            connection.setRequestProperty("Bitwarden-Client-Version", "2026.11.1");
            connection.setRequestProperty("Device-Type", "0");
            connection.setRequestProperty("User-Agent", "Claviger Android");
    }

    private static JSONObject readJson(InputStream stream, int limit) throws Exception {
        return new JSONObject(new String(readBytes(stream, limit, () -> true), StandardCharsets.UTF_8));
    }

    private void configureConnection(HttpsURLConnection connection, URI origin, String method) throws ProtocolException {
        if (fixtureTrust != null && "localhost".equals(origin.getHost()) && origin.getPort() > 0) {
            connection.setSSLSocketFactory(fixtureTrust);
        }
        connection.setInstanceFollowRedirects(false);
        connection.setConnectTimeout(15_000);
        connection.setReadTimeout(30_000);
        connection.setRequestMethod(method);
    }

    private static byte[] readBytes(InputStream stream, int limit, BooleanSupplier current) throws IOException {
        ByteArrayOutputStream data = new ByteArrayOutputStream();
        byte[] chunk = new byte[16 * 1024];
        for (int count; (count = stream.read(chunk)) != -1; ) {
            VaultAttachment.requireCurrent(current);
            if (data.size() + count > limit) throw new IllegalStateException("Vault response is too large.");
            data.write(chunk, 0, count);
        }
        return data.toByteArray();
    }

    private static final class HttpFailure extends IllegalStateException {
        final int status;
        final boolean invalidGrant;
        HttpFailure(int status, boolean invalidGrant) {
            super(status == 401 || status == 400 ? "Sign-in was rejected. Check your credentials and authenticator code."
                    : "Vaultwarden did not return a successful response.");
            this.status = status;
            this.invalidGrant = invalidGrant;
        }
    }

    static final class Session implements AutoCloseable {
        final JSONObject snapshot;
        JSONObject vault;
        final NativeSdk.Key key;
        String access;
        private String renewal;
        long expiresAt;
        private EditDraft pendingEdit;
        Boolean attachmentWrites;
        Session(JSONObject snapshot, JSONObject vault, NativeSdk.Key key, Tokens credentials) {
            this.snapshot = snapshot;
            this.vault = vault;
            this.key = key;
            if (credentials != null) updateTokens(credentials);
        }
        private void updateTokens(Tokens credentials) {
            access = credentials.access;
            renewal = credentials.renewal;
            expiresAt = credentials.expiresAt;
        }
        static Session forTransportTest(JSONObject snapshot, JSONObject vault, String access, long expiresAt) {
            return new Session(snapshot, vault, null, new Tokens(access, null, expiresAt));
        }
        @Override public void close() {
            pendingEdit = null;
            access = null;
            renewal = null;
            expiresAt = 0;
            if (key != null) key.close();
        }
    }
}
