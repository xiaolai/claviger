package dev.claviger.android;

import android.app.Instrumentation;
import android.app.UiAutomation;
import android.content.Context;
import android.content.Intent;
import android.credentials.Credential;
import android.credentials.CredentialManager;
import android.credentials.CredentialOption;
import android.credentials.CreateCredentialException;
import android.credentials.CreateCredentialRequest;
import android.credentials.CreateCredentialResponse;
import android.credentials.GetCredentialException;
import android.credentials.GetCredentialRequest;
import android.credentials.GetCredentialResponse;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.OutcomeReceiver;
import android.os.SystemClock;
import android.util.Base64;
import android.view.accessibility.AccessibilityNodeInfo;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import org.json.JSONObject;
import org.json.JSONArray;

final class CredentialSelectorTest {
    private static final String ORIGIN = "https://selector.claviger.invalid:8443";
    private static final String OTHER_PORT = "https://selector.claviger.invalid:8444";
    private final Instrumentation driver;
    private final UiAutomation automation;

    CredentialSelectorTest(Instrumentation driver) {
        this.driver = driver;
        automation = driver.getUiAutomation();
    }

    void run(String server, String email, String master, String scenario, JSONObject config) throws Exception {
        Context context = driver.getTargetContext();
        VaultStore store = new VaultStore(context);
        JSONObject snapshot;
        try (VaultClient.Session session = VaultBuild.client(context).signIn(server, email, master, "", store.device())) {
            snapshot = session.snapshot;
            store.save(snapshot);
        }
        Intent caller = new Intent(context, CredentialSelectorActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        CredentialSelectorActivity activity = (CredentialSelectorActivity)driver.startActivitySync(caller);
        try {
            switch (scenario) {
                case "protected": verifyProtected(context, activity, master); break;
                case "wrong-port": verifyWrongPort(context, activity, master); break;
                case "stale": verifyStale(context, activity, store, snapshot); break;
                case "missing-origin": rejected(request(activity, null)); break;
                case "passkey": verifyPasskey(context, activity, master, config); break;
                case "register-passkey": verifyRegistration(context, activity, master); break;
                case "register-append-before-exit": case "register-append-after-restart":
                case "register-create-before-exit": case "register-create-after-restart":
                    verifyRegistrationRestart(context, activity, master, scenario); break;
                default: throw new IllegalArgumentException("Unknown credential selector scenario.");
            }
        } finally {
            driver.runOnMainSync(activity::finish);
        }
    }

    private void verifyRegistration(Context context, CredentialSelectorActivity activity, String master) throws Exception {
        String rp = "selector.claviger.invalid";
        CompletableFuture<CreateCredentialResponse> outside = create(activity, "outside.invalid", "Y2xhdmlnZXItZm9yZWlnbg");
        try {
            outside.get(12, TimeUnit.SECONDS);
            throw new AssertionError("A foreign RP could register a credential.");
        } catch (ExecutionException expected) {
            if (!(expected.getCause() instanceof CreateCredentialException) ||
                    !CreateCredentialException.TYPE_NO_CREATE_OPTIONS.equals(((CreateCredentialException)expected.getCause()).getType())) {
                throw expected;
            }
        }
        JSONObject first = createPasskey(context, activity, master, rp, "Y2xhdmlnZXItYXBwZW5k",
                "Claviger protected fixture", true);
        JSONObject second = createPasskey(context, activity, master, rp, "Y2xhdmlnZXItY3JlYXRl",
                "Create a passkey-only login", false);
        if (first.getString("rawId").equals(second.getString("rawId"))) throw new AssertionError("Repeated credential identifier.");
        verifyRegisteredAssertion(context, activity, master, rp, rp, second);
    }

    private void verifyRegistrationRestart(Context context, CredentialSelectorActivity activity, String master,
                                           String scenario) throws Exception {
        String rp = "selector.claviger.invalid";
        boolean append = scenario.startsWith("register-append");
        String challenge = append ? "YW5kcm9pZC1yZXN0YXJ0LWFwcGVuZA" : "YW5kcm9pZC1yZXN0YXJ0LWNyZWF0ZQ";
        System.out.println("Claviger recovery " + scenario + " PID " + android.os.Process.myPid());
        if (scenario.endsWith("before-exit")) {
            CompletableFuture<CreateCredentialResponse> saving = startPasskeySave(context, activity, master, rp, challenge);
            click(append ? "Claviger protected fixture" : "Create a passkey-only login");
            enter(master);
            click("Verify and save passkey");
            try {
                saving.get(18, TimeUnit.SECONDS);
            } catch (ExecutionException expected) {
                if (expected.getCause() instanceof CreateCredentialException &&
                        CreateCredentialException.TYPE_UNKNOWN.equals(((CreateCredentialException)expected.getCause()).getType())) return;
                throw expected;
            }
            throw new AssertionError("A registration with two dropped replies completed.");
        }
        JSONObject recovered = createPasskey(context, activity, master, rp, challenge, "Resume passkey save", true);
        verifyRegisteredAssertion(context, activity, master, rp, append ? "Claviger protected fixture" : rp, recovered);
    }

    private void verifyRegisteredAssertion(Context context, CredentialSelectorActivity activity, String master,
                                           String rp, String title, JSONObject registration) throws Exception {
        String id = registration.getString("rawId");
        byte[] hash = MessageDigest.getInstance("SHA-256").digest("Android registration assertion".getBytes(StandardCharsets.UTF_8));
        JSONObject assertionRequest = new JSONObject().put("rpId", rp).put("challenge", "QW5kcm9pZC1hc3NlcnRpb24")
                .put("allowCredentials", new JSONArray().put(new JSONObject().put("type","public-key").put("id", id)))
                .put("userVerification", "required");
        Bundle data = new Bundle();
        data.putString(WebsitePasskey.REQUEST, assertionRequest.toString());
        data.putByteArray(WebsitePasskey.HASH, hash);
        CompletableFuture<GetCredentialResponse> signature = request(activity, ORIGIN, WebsitePasskey.TYPE, data);
        chooseOffer(context, signature, "Unlock Claviger passkeys");
        unlockPasskeys(master);
        click(title + " — android-registration-fixture");
        enter(master);
        click("Verify and use passkey");
        Credential accepted = signature.get(12, TimeUnit.SECONDS).getCredential();
        JSONObject returned = new JSONObject(accepted.getData().getString(WebsitePasskey.RESPONSE));
        if (!id.equals(returned.getString("rawId"))) throw new AssertionError("Assertion used the wrong credential.");
        JSONObject response = returned.getJSONObject("response");
        byte[] bytes = Base64.decode(response.getString("authenticatorData"), Base64.URL_SAFE);
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(
                Base64.decode(registration.getJSONObject("response").getString("publicKey"), Base64.URL_SAFE))));
        verifier.update(bytes);
        verifier.update(hash);
        if (!verifier.verify(Base64.decode(response.getString("signature"), Base64.URL_SAFE))) {
            throw new AssertionError("The newly registered passkey could not sign in.");
        }
    }

    private JSONObject createPasskey(Context context, CredentialSelectorActivity activity, String master,
                                     String rp, String challenge, String destination, boolean wrongProof) throws Exception {
        CompletableFuture<CreateCredentialResponse> saving = startPasskeySave(context, activity, master, rp, challenge);
        click(destination);
        if (wrongProof) {
            enter("wrong fixture confirmation");
            click("Verify and save passkey");
            waitFor(label("The master password did not match."), "wrong registration proof refusal");
            if (saving.isDone()) throw new AssertionError("Wrong proof completed registration.");
            click(destination);
        }
        enter(master);
        click("Verify and save passkey");
        JSONObject result = new JSONObject(saving.get(18, TimeUnit.SECONDS).getData()
                .getString(WebsitePasskeyRegistration.RESPONSE));
        if (!WebsitePasskey.canonical(result.getString("rawId"), 16) ||
                !WebsitePasskey.canonical(result.getJSONObject("response").getString("attestationObject"), 1024)) {
            throw new AssertionError("Missing registration credential data.");
        }
        return result;
    }

    private CompletableFuture<CreateCredentialResponse> startPasskeySave(Context context, CredentialSelectorActivity activity,
            String master, String rp, String challenge) throws Exception {
        CompletableFuture<CreateCredentialResponse> saving = create(activity, rp, challenge);
        AccessibilityNodeInfo entry = waitFor(label("Continue"), "Android system create consent");
        if (context.getPackageName().contentEquals(entry.getPackageName())) throw new AssertionError("Missing system create selector.");
        waitFor(label("Claviger"), "Claviger as the system's save provider");
        clickNode(entry);
        enter(master);
        click("Connect to vault");
        return saving;
    }

    private CompletableFuture<CreateCredentialResponse> create(CredentialSelectorActivity activity,
                                                               String rp, String challenge) throws Exception {
        waitFor(label("Claviger Credential Manager fixture"), "fixture caller to regain focus");
        JSONObject json = new JSONObject().put("rp", new JSONObject().put("id", rp).put("name", "Disposable Claviger"))
                .put("user", new JSONObject().put("id", "AQID").put("name", "android-registration-fixture")
                        .put("displayName", "Android registration fixture"))
                .put("challenge", challenge).put("pubKeyCredParams",
                        new JSONArray().put(new JSONObject().put("type", "public-key").put("alg", -7)))
                .put("attestation", "none");
        Bundle data = new Bundle();
        data.putString(WebsitePasskey.REQUEST, json.toString());
        data.putByteArray(WebsitePasskey.HASH, MessageDigest.getInstance("SHA-256").digest(challenge.getBytes(StandardCharsets.UTF_8)));
        Bundle display = new Bundle();
        display.putString("androidx.credentials.BUNDLE_KEY_USER_ID", "android-registration-fixture");
        data.putBundle("androidx.credentials.BUNDLE_KEY_REQUEST_DISPLAY_INFO", display);
        CreateCredentialRequest request = new CreateCredentialRequest.Builder(WebsitePasskey.TYPE, data, data)
                .setOrigin(ORIGIN).setAlwaysSendAppInfoToProvider(true).build();
        CompletableFuture<CreateCredentialResponse> result = new CompletableFuture<>();
        driver.runOnMainSync(() -> activity.getSystemService(CredentialManager.class).createCredential(activity,
                request, new CancellationSignal(), activity.getMainExecutor(),
                new OutcomeReceiver<CreateCredentialResponse, CreateCredentialException>() {
                    @Override public void onResult(CreateCredentialResponse value) { result.complete(value); }
                    @Override public void onError(CreateCredentialException error) { result.completeExceptionally(error); }
                }));
        return result;
    }

    private void verifyPasskey(Context context, CredentialSelectorActivity activity, String master, JSONObject config)
            throws Exception {
        String origin = "https://localhost:19426";
        String rp = config.getString("relyingPartyID");
        String id = Base64.encodeToString(Base64.decode(config.getString("credentialID"), Base64.DEFAULT),
                Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP);
        String challenge = "Y2xhdmlnZXItYW5kcm9pZC1wYXNza2V5";
        byte[] clientData = new JSONObject().put("type", "webauthn.get").put("challenge", challenge)
                .put("origin", origin).put("crossOrigin", false).toString().getBytes(StandardCharsets.UTF_8);
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(clientData);
        JSONObject request = new JSONObject().put("rpId", rp).put("challenge", challenge)
                .put("allowCredentials", new JSONArray().put(new JSONObject().put("type", "public-key").put("id", id)))
                .put("userVerification", "required");
        Bundle data = new Bundle();
        data.putString(WebsitePasskey.REQUEST, request.toString());
        data.putByteArray(WebsitePasskey.HASH, hash);
        Bundle foreign = new Bundle(data);
        foreign.putString(WebsitePasskey.REQUEST, new JSONObject(request.toString()).put("rpId", "outside.invalid").toString());
        rejected(request(activity, origin, WebsitePasskey.TYPE, foreign));
        CompletableFuture<GetCredentialResponse> success = request(activity, origin, WebsitePasskey.TYPE, data);
        chooseOffer(context, success, "Unlock Claviger passkeys");
        unlockPasskeys(master);
        Predicate<AccessibilityNodeInfo> choice = node -> node.getText() != null &&
                node.getText().toString().startsWith("Claviger Safari login ") && node.getText().toString().endsWith("safari-passkey-user");
        clickNode(waitFor(choice, "Safari-created passkey"));
        enter("wrong fixture proof");
        click("Verify and use passkey");
        waitFor(label("The passkey could not be verified. Check the master password."), "wrong proof refusal");
        if (success.isDone()) throw new AssertionError("Wrong proof resolved the passkey request.");
        clickNode(waitFor(choice, "passkey selection after wrong proof"));
        enter(master);
        click("Verify and use passkey");
        Credential accepted = success.get(12, TimeUnit.SECONDS).getCredential();
        if (!WebsitePasskey.TYPE.equals(accepted.getType())) throw new AssertionError("Expected a public-key credential.");
        JSONObject answer = new JSONObject(accepted.getData().getString(WebsitePasskey.RESPONSE));
        JSONObject assertion = answer.getJSONObject("response");
        byte[] authenticator = Base64.decode(assertion.getString("authenticatorData"), Base64.URL_SAFE);
        if (!id.equals(answer.getString("rawId")) || authenticator.length != 37 || authenticator[32] != 0x1d ||
                !Arrays.equals(Arrays.copyOf(authenticator, 32), MessageDigest.getInstance("SHA-256")
                        .digest(rp.getBytes(StandardCharsets.UTF_8)))) throw new AssertionError("Invalid assertion binding.");
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(
                Base64.decode(config.getString("publicKey"), Base64.DEFAULT))));
        verifier.update(authenticator);
        verifier.update(hash);
        if (!verifier.verify(Base64.decode(assertion.getString("signature"), Base64.URL_SAFE))) {
            throw new AssertionError("The relying party could not verify the passkey assertion.");
        }
    }

    private void verifyProtected(Context context, CredentialSelectorActivity activity, String master) throws Exception {
        CompletableFuture<GetCredentialResponse> success = request(activity, ORIGIN);
        chooseOffer(context, success);
        unlock(master);
        click("Claviger protected fixture");
        enter("incorrect fixture confirmation");
        click("Verify and fill");
        waitFor(label("The master password did not match."), "protected proof refusal");
        if (success.isDone()) throw new AssertionError("Wrong proof resolved the credential request.");
        click("Claviger protected fixture");
        enter(master);
        click("Verify and fill");
        Credential accepted = success.get(12, TimeUnit.SECONDS).getCredential();
        if (!Credential.TYPE_PASSWORD_CREDENTIAL.equals(accepted.getType()) ||
                !"fixture-protected-user".equals(accepted.getData().getString("androidx.credentials.BUNDLE_KEY_ID")) ||
                !"fixture-protected-password".equals(accepted.getData().getString("androidx.credentials.BUNDLE_KEY_PASSWORD"))) {
            throw new AssertionError("The framework returned the wrong fixture credential.");
        }
    }

    private void verifyWrongPort(Context context, CredentialSelectorActivity activity, String master) throws Exception {
        CompletableFuture<GetCredentialResponse> wrongPort = request(activity, OTHER_PORT);
        chooseOffer(context, wrongPort);
        unlock(master);
        waitFor(label("No saved password explicitly matches this HTTPS origin."), "wrong port refusal");
        click("Done");
        rejected(wrongPort);
    }

    private void verifyStale(Context context, CredentialSelectorActivity activity, VaultStore store,
            JSONObject snapshot) throws Exception {
        CompletableFuture<GetCredentialResponse> stale = request(activity, ORIGIN);
        waitFor(label("Unlock Claviger"), "snapshot-bound offer");
        store.save(snapshot);
        chooseOffer(context, stale);
        rejected(stale);
    }

    private CompletableFuture<GetCredentialResponse> request(CredentialSelectorActivity activity, String origin) {
        return request(activity, origin, Credential.TYPE_PASSWORD_CREDENTIAL, new Bundle());
    }

    private CompletableFuture<GetCredentialResponse> request(CredentialSelectorActivity activity, String origin, String type, Bundle data) {
        waitFor(label("Claviger Credential Manager fixture"), "fixture caller to regain focus");
        CompletableFuture<GetCredentialResponse> result = new CompletableFuture<>();
        CredentialOption option = new CredentialOption.Builder(type, data, data).build();
        GetCredentialRequest.Builder request = new GetCredentialRequest.Builder(new Bundle()).addCredentialOption(option);
        if (origin != null) request.setOrigin(origin);
        driver.runOnMainSync(() -> activity.getSystemService(CredentialManager.class).getCredential(activity,
                request.build(), new CancellationSignal(), activity.getMainExecutor(),
                new OutcomeReceiver<GetCredentialResponse, GetCredentialException>() {
                    @Override public void onResult(GetCredentialResponse value) { result.complete(value); }
                    @Override public void onError(GetCredentialException error) { result.completeExceptionally(error); }
                }));
        return result;
    }

    private void unlock(String master) {
        enter(master);
        click("Unlock offline");
    }

    private void unlockPasskeys(String master) {
        waitFor(label("Master Password"), "master password label");
        enter(master);
        click("Unlock vault");
    }

    private void chooseOffer(Context context, CompletableFuture<GetCredentialResponse> request) throws Exception {
        chooseOffer(context, request, "Unlock Claviger");
    }

    private void chooseOffer(Context context, CompletableFuture<GetCredentialResponse> request, String label) throws Exception {
        if (request.isDone()) request.get();
        AccessibilityNodeInfo offer = waitFor(label(label), "Android system credential selector");
        if (context.getPackageName().contentEquals(offer.getPackageName())) {
            throw new AssertionError("A fixture window impersonated the system selector.");
        }
        clickNode(offer);
    }

    private static void rejected(CompletableFuture<GetCredentialResponse> request) throws Exception {
        try {
            request.get(12, TimeUnit.SECONDS);
            throw new AssertionError("The framework returned a credential for a refused request.");
        } catch (ExecutionException refused) {
            if (!(refused.getCause() instanceof GetCredentialException) ||
                    !GetCredentialException.TYPE_NO_CREDENTIAL.equals(((GetCredentialException)refused.getCause()).getType())) {
                throw refused;
            }
        }
    }

    private void enter(String text) {
        AccessibilityNodeInfo edit = waitFor(node -> node.isEditable() && node.isPassword(), "master password field");
        Bundle input = new Bundle();
        input.putCharSequence(AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text);
        if (!edit.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, input)) {
            throw new AssertionError("The secure field rejected fixture input.");
        }
    }

    private void click(String text) { clickNode(waitFor(label(text), text)); }

    private static void clickNode(AccessibilityNodeInfo node) {
        for (AccessibilityNodeInfo control = node; control != null; control = control.getParent()) {
            if (control.isClickable() && control.performAction(AccessibilityNodeInfo.ACTION_CLICK)) return;
        }
        throw new AssertionError("The credential control could not be activated.");
    }

    private AccessibilityNodeInfo waitFor(Predicate<AccessibilityNodeInfo> predicate, String description) {
        long deadline = SystemClock.elapsedRealtime() + 15_000L;
        while (SystemClock.elapsedRealtime() < deadline) {
            AccessibilityNodeInfo match = find(automation.getRootInActiveWindow(), predicate);
            if (match != null) return match;
            SystemClock.sleep(150);
        }
        throw new AssertionError("Timed out waiting for " + description + ".");
    }

    private static Predicate<AccessibilityNodeInfo> label(String value) {
        return node -> node.getText() != null && value.contentEquals(node.getText());
    }

    private static AccessibilityNodeInfo find(AccessibilityNodeInfo node, Predicate<AccessibilityNodeInfo> predicate) {
        if (node == null || !node.isVisibleToUser()) return null;
        if (predicate.test(node)) return node;
        for (int i = 0; i < node.getChildCount(); i++) {
            AccessibilityNodeInfo match = find(node.getChild(i), predicate);
            if (match != null) return match;
        }
        return null;
    }
}
