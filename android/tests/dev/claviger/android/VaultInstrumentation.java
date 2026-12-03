package dev.claviger.android;

import android.app.Instrumentation;
import android.content.Context;
import android.os.Bundle;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.UUID;

public final class VaultInstrumentation extends Instrumentation {
    private Bundle options;

    @Override public void onCreate(Bundle arguments) {
        options = arguments;
        start();
    }

    @Override public void onStart() {
        Bundle report = new Bundle();
        try {
            Context context = getTargetContext();
            JSONObject config = new JSONObject(new String(Files.readAllBytes(
                    new File(context.getFilesDir(), "fixture.json").toPath()), StandardCharsets.UTF_8));
            String server = config.getString("url");
            String email = config.getString("primaryEmail");
            String password = config.getString("password");
            if (!server.matches("https://localhost:[0-9]+") || !email.endsWith("@claviger.invalid")) {
                throw new IllegalArgumentException("Expected a disposable loopback vault.");
            }
            VaultStore store = new VaultStore(context);
            String stage = options.getString("stage", "");
            if ("credential-selector".equals(stage)) {
                String scenario = options.getString("scenario", "protected");
                new CredentialSelectorTest(this).run(server, email, password, scenario, config);
                report.putInt("pid", android.os.Process.myPid());
                report.putString("claviger", "PASS system credential selector " + scenario);
                finish(0, report);
                return;
            }
            if ("generator-ui".equals(stage)) {
                new VaultScreenTest(this).run(server, email, password, stage);
                report.putString("claviger", "PASS native password and passphrase generation, sensitive copy, expiry and lock");
                finish(0, report);
                return;
            }
            if ("health-ui".equals(stage)) {
                new VaultScreenTest(this).run(server, email, password, stage);
                report.putString("claviger", "PASS vault health report, navigation, lock and offline unlock");
                finish(0, report);
                return;
            }
            if (stage.startsWith("attachment-write-")) {
                new VaultScreenTest(this).run(server, email, password, stage);
                report.putInt("pid", android.os.Process.myPid());
                report.putString("claviger", "PASS " + stage);
                finish(0, report);
                return;
            }
            if ("attachment-ui".equals(stage)) {
                new VaultScreenTest(this).run(server, email, password, stage);
                report.putString("claviger", "PASS native attachment download, proof, collision and offline refusal");
                finish(0, report);
                return;
            }
            if ("create-ui".equals(stage) || "create-recovery-ui".equals(stage)) {
                new VaultScreenTest(this).run(server, email, password, stage);
                report.putString("claviger", "create-ui".equals(stage)
                        ? "PASS native item creation and unconfirmed save"
                        : "PASS native pending save recovery after Android process restart");
                finish(0, report);
                return;
            }
            if ("lifecycle-ui".equals(stage) || "lifecycle-replay-ui".equals(stage)) {
                new VaultScreenTest(this).run(server, email, password, stage);
                report.putString("claviger", "lifecycle-replay-ui".equals(stage)
                        ? "PASS Android lifecycle with lost Archive response"
                        : "PASS native Archive, Trash, Restore, Unarchive and password refusal");
                finish(0, report);
                return;
            }
            if ("password-change-ui".equals(stage)) {
                new VaultScreenTest(this).run(server, email, password, stage);
                report.putString("claviger", "PASS protected masked replacement, cancellation and replay");
                finish(0, report);
                return;
            }
            if ("ui".equals(stage) || "edit-ui".equals(stage) || "metadata-ui".equals(stage) ||
                    "shared-ui".equals(stage) || "filters-ui".equals(stage)) {
                boolean editMode = "edit-ui".equals(stage);
                new VaultScreenTest(this).run(server, email, password, stage);
                report.putString("claviger", "shared-ui".equals(stage) ?
                        "PASS shared filter, protected proof, offline omission and live permission withdrawal" :
                        "filters-ui".equals(stage) ? "PASS native folder, favorites and item types online and offline" :
                        "metadata-ui".equals(stage) ? "PASS native protected folder and favorite edits" :
                        editMode ? "PASS native editor saved and reopened multiline notes" : "PASS native sign-in, protected row and lock UI");
                finish(0, report);
                return;
            }
            if ("edit".equals(stage)) {
                exerciseEdit(context, store, server, email, password);
                report.putString("claviger", "PASS protected edit proof, stale conflict and lost-response recovery");
                finish(0, report);
                return;
            }
            if ("metadata-contract".equals(stage)) {
                exerciseMetadata(context, store, server, email, password);
                report.putString("claviger", "PASS protected metadata edits and offline readback");
                finish(0, report);
                return;
            }
            if ("shared-contract".equals(stage)) {
                sharedContract(context, store, server, email, password);
                report.putString("claviger", "PASS shared encryption, offline omission and Credential Manager exclusion");
                finish(0, report);
                return;
            }
            if ("provider".equals(stage)) {
                JSONObject login = new JSONObject().put("kind", "login").put("credentialURIs", new JSONArray()
                        .put(new JSONObject().put("uri", "https://example.test:8443/login").put("match", 1)));
                if (!CredentialMatch.matches(login, CredentialMatch.origin("https://example.test:8443")) ||
                        CredentialMatch.matches(login, CredentialMatch.origin("https://example.test")) ||
                        CredentialMatch.matches(login, CredentialMatch.origin("https://other.example.test:8443")) ||
                        CredentialMatch.origin("http://example.test:8443") != null ||
                        CredentialMatch.origin("https://known@other.example.test:8443") != null ||
                        CredentialMatch.origin("https://example.test:8443/truncated") != null) {
                    throw new IllegalStateException("Credential origin scope did not match.");
                }
                login.getJSONArray("credentialURIs").getJSONObject(0).put("match", 3);
                if (CredentialMatch.matches(login, CredentialMatch.origin("https://example.test:8443"))) {
                    throw new IllegalStateException("An exact URL rule was downgraded to an origin.");
                }
                report.putString("claviger", "PASS Credential Manager origin, port and exact-URL refusal");
                finish(0, report);
                return;
            }
            if ("mfa".equals(stage)) {
                String mfaEmail = config.getString("mfaEmail");
                if (!mfaEmail.endsWith("@claviger.invalid")) throw new IllegalArgumentException("Invalid fixture account.");
                VaultClient client = VaultBuild.client(context);
                boolean challenged = false;
                try (VaultClient.Session unexpected = client.signIn(server, mfaEmail, password, "", store.device())) {}
                catch (IllegalStateException expected) { challenged = true; }
                if (!challenged) throw new IllegalStateException("The account signed in without a second factor.");
                try (VaultClient.Session accepted = client.signIn(server, mfaEmail, password, options.getString("mfaCode"), store.device())) {
                    if (!mfaEmail.equals(accepted.snapshot.getString("email")) || accepted.access == null) {
                        throw new IllegalStateException("Authenticator sign-in did not return the expected account.");
                    }
                }
                report.putString("claviger", "PASS authenticator challenge and sign-in");
                finish(0, report);
                return;
            }
            if ("renewal".equals(stage)) {
                VaultClient client = VaultBuild.client(context);
                try (VaultClient.Session session = client.signIn(server, email, password, "", store.device())) {
                    session.expiresAt = 0;
                    session.vault = client.refresh(session);
                    if (session.expiresAt <= android.os.SystemClock.elapsedRealtime()) {
                        throw new IllegalStateException("Session did not renew before sync.");
                    }
                    session.access = "fixture-rejected-bearer";
                    session.vault = client.refresh(session);
                    if ("fixture-rejected-bearer".equals(session.access) ||
                            session.snapshot.has("refresh_token") || session.snapshot.has("access_token")) {
                        throw new IllegalStateException("Rejected session was retained or persisted.");
                    }
                    verifyVault(session, options.getString("expectedOTP"), options.getString("expectedNextOTP"));
                }
            } else if ("online".equals(stage)) {
                VaultClient client = VaultBuild.client(context);
                try (VaultClient.Session session = client.signIn(server, email, password, "", store.device())) {
                    verifyVault(session, options.getString("expectedOTP"), options.getString("expectedNextOTP"));
                    store.save(session.snapshot);
                }
                byte[] disk = Files.readAllBytes(new File(context.getNoBackupFilesDir(), "snapshot.v1").toPath());
                String bytes = new String(disk, StandardCharsets.ISO_8859_1);
                for (String secret : new String[] {email, password, "fixture-fill-password", "fixture-fill-user"}) {
                    if (bytes.contains(secret)) throw new IllegalStateException("Plaintext in encrypted snapshot.");
                }
            } else if ("offline".equals(stage)) {
                VaultClient client = new VaultClient(null);
                JSONObject snapshot = store.read();
                if (snapshot == null) throw new IllegalStateException("Offline cache did not survive process death.");
                boolean refused = false;
                try (VaultClient.Session unexpected = client.unlock(snapshot, "fixture-wrong-password")) {}
                catch (IllegalArgumentException error) { refused = true; }
                if (!refused) throw new IllegalStateException("The cache accepted the wrong password.");
                try (VaultClient.Session session = client.unlock(snapshot, password)) {
                    if (session.access != null) throw new IllegalStateException("Offline unlock had a live access token.");
                    verifyVault(session, options.getString("expectedOTP"), options.getString("expectedNextOTP"));
                }
            } else {
                throw new IllegalArgumentException("Unknown fixture stage.");
            }
            report.putString("claviger", "PASS " + stage + " six items and fixed-seed OTP");
            finish(0, report);
        } catch (Exception | AssertionError error) {
            report.putString("claviger", "FAIL " + error.getClass().getSimpleName() +
                    (error instanceof AssertionError ? " " + error.getMessage() : ""));
            finish(1, report);
        }
    }

    private static void sharedContract(Context context, VaultStore store, String server,
                                       String email, String password) throws Exception {
        VaultClient client = VaultBuild.client(context);
        try (VaultClient.Session session = client.signIn(server, email, password, "", store.device())) {
            JSONArray items = session.vault.getJSONArray("items");
            JSONObject shared = null;
            for (int index = 0; index < items.length(); index++) {
                JSONObject item = items.getJSONObject(index);
                if ("Claviger shared visible".equals(item.getString("name"))) shared = item;
                if ("Claviger shared hidden".equals(item.getString("name"))) {
                    throw new AssertionError("Restricted item appeared in the projection.");
                }
            }
            if (shared == null || !shared.getBoolean("reprompt") ||
                    !"fixture-shared-password".equals(CredentialMatch.field(shared, "password"))) {
                throw new AssertionError("Granted encrypted item did not decrypt correctly.");
            }
            JSONObject matchingOrigin = new JSONObject(shared.toString()).put("credentialURIs", new JSONArray()
                    .put(new JSONObject().put("uri", server + "/fixture/shared").put("match", 1)));
            if (CredentialMatch.matches(matchingOrigin, CredentialMatch.origin(server))) {
                throw new AssertionError("Credential Manager accepted a shared record.");
            }
            matchingOrigin.remove("organizationId");
            if (!CredentialMatch.matches(matchingOrigin, CredentialMatch.origin(server))) {
                throw new AssertionError("Credential Manager test did not use a matching origin.");
            }
            try (VaultClient.Session offline = new VaultClient(null).unlock(session.snapshot, password)) {
                if (offline.access != null || offline.vault.getJSONArray("items").length() != 6 ||
                        offline.vault.getJSONArray("collections").length() != 0) {
                    throw new AssertionError("Offline unlock restored an online collection grant.");
                }
            }
        }
    }

    private static void exerciseEdit(Context context, VaultStore store, String server,
                                     String email, String password) throws Exception {
        VaultClient client = VaultBuild.client(context);
        try (VaultClient.Session editor = client.signIn(server, email, password, "", store.device());
             VaultClient.Session concurrent = client.signIn(server, email, password, "", UUID.randomUUID())) {
            JSONObject item = null;
            JSONArray items = editor.vault.getJSONArray("items");
            for (int i = 0; i < items.length(); i++) {
                JSONObject candidate = items.getJSONObject(i);
                if ("Claviger protected fixture".equals(candidate.getString("name"))) item = candidate;
            }
            if (item == null || !item.getBoolean("reprompt")) throw new AssertionError("Missing protected fixture.");
            UUID id = UUID.fromString(item.getString("id"));
            boolean proofRefused = false;
            try { client.prepareEdit(editor, id, "wrong fixture password"); }
            catch (VaultClient.EditProofRequired expected) { proofRefused = true; }
            if (!proofRefused) throw new AssertionError("Wrong edit proof was accepted.");

            VaultClient.EditDraft stale = client.prepareEdit(editor, id, password);
            VaultClient.EditDraft current = client.prepareEdit(concurrent, id, password);
            if (!client.saveEdit(concurrent, current, true, "Concurrent Android fixture note", () -> true)) {
                throw new AssertionError("The concurrent note was not synced.");
            }
            boolean rejected = false;
            try { client.saveEdit(editor, stale, false, "Stale Android fixture name", () -> true); }
            catch (VaultClient.EditConflict expected) { rejected = true; }
            if (!rejected) throw new AssertionError("A stale save was not refused.");

            VaultClient.EditDraft fresh = client.prepareEdit(editor, id, password);
            if (!"Concurrent Android fixture note".equals(fresh.notes)) throw new AssertionError("The fresh draft lost the note.");
            VaultBuild.armLostEdit(context, server);
            if (!client.saveEdit(editor, fresh, false, "Claviger Android conditional rename", () -> true)) {
                throw new AssertionError("The committed rename was not reconciled.");
            }
            VaultClient.EditDraft saved = client.prepareEdit(editor, id, password);
            if (!"Claviger Android conditional rename".equals(saved.name) ||
                    !"Concurrent Android fixture note".equals(saved.notes)) {
                throw new AssertionError("The updated item lost its name or note.");
            }
        }
    }

    private static void exerciseMetadata(Context context, VaultStore store, String server,
                                         String email, String password) throws Exception {
        VaultClient client = VaultBuild.client(context);
        try (VaultClient.Session session = client.signIn(server, email, password, "", store.device())) {
            JSONObject target = findNamed(session.vault.getJSONArray("items"), "Claviger protected fixture");
            JSONObject folder = findNamed(session.vault.getJSONArray("folders"), "Claviger folder fixture");
            UUID id = UUID.fromString(target.getString("id"));
            UUID folderId = UUID.fromString(folder.getString("id"));
            if (!target.getBoolean("reprompt")) throw new AssertionError("Expected a protected item.");
            try {
                client.prepareEdit(session, id, "incorrect fixture proof");
                throw new AssertionError("Wrong edit proof was accepted.");
            } catch (VaultClient.EditProofRequired expected) {}
            VaultClient.EditDraft move = client.prepareEdit(session, id, password);
            if (!move.supportsMetadata() || !client.saveEdit(session, move, VaultClient.EditChange.folder(folderId), () -> true)) {
                throw new AssertionError("Folder move did not sync.");
            }
            VaultClient.EditDraft favorite = client.prepareEdit(session, id, password);
            boolean changedFavorite = !favorite.favorite();
            if (!folderId.toString().equals(favorite.folderId()) ||
                    !client.saveEdit(session, favorite, VaultClient.EditChange.favorite(changedFavorite), () -> true)) {
                throw new AssertionError("Favorite change did not sync.");
            }
            store.save(session.snapshot);
            try (VaultClient.Session offline = new VaultClient(null).unlock(store.read(), password)) {
                JSONObject cached = findNamed(offline.vault.getJSONArray("items"), "Claviger protected fixture");
                if (offline.access != null || !id.toString().equals(cached.getString("id")) ||
                        !folderId.toString().equals(cached.optString("folderId")) ||
                        cached.getBoolean("favorite") != changedFavorite ||
                        !"fixture-protected-password".equals(CredentialMatch.field(cached, "password"))) {
                    throw new AssertionError("Offline metadata or original password did not match.");
                }
            }
        }
    }

    private static JSONObject findNamed(JSONArray items, String title) throws Exception {
        for (int i = 0; i < items.length(); i++) {
            JSONObject item = items.getJSONObject(i);
            if (title.equals(item.getString("name"))) return item;
        }
        throw new AssertionError("Expected synthetic fixture record.");
    }

    private static void verifyVault(VaultClient.Session session, String expected, String nextExpected) throws Exception {
        JSONArray items = session.vault.getJSONArray("items");
        if (items.length() != 6) throw new IllegalStateException("Unexpected fixture record count.");
        for (int index = 0; index < items.length(); index++) {
            JSONObject item = items.getJSONObject(index);
            if (!"Claviger TOTP fixture".equals(item.getString("name"))) continue;
            JSONObject request = new JSONObject().put("op", "totp").put("seed", item.getString("totp"))
                    .put("time", System.currentTimeMillis() / 1000L);
            String code = ((JSONObject)NativeSdk.execute(request, null)).getString("code");
            if (!code.equals(expected) && !code.equals(nextExpected)) throw new IllegalStateException("Fixture OTP did not match the oracle.");
            return;
        }
        throw new IllegalStateException("Verification-code item missing.");
    }
}
