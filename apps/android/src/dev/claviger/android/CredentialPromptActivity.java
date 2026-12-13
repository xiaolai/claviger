package dev.claviger.android;

import android.annotation.TargetApi;
import android.app.Activity;
import android.content.Intent;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.credentials.Credential;
import android.credentials.CreateCredentialException;
import android.credentials.CreateCredentialResponse;
import android.credentials.GetCredentialException;
import android.credentials.GetCredentialResponse;
import android.service.credentials.CredentialProviderService;
import android.service.credentials.CreateCredentialRequest;
import android.service.credentials.GetCredentialRequest;
import android.os.Build;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;
import org.json.JSONArray;
import org.json.JSONObject;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

@TargetApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
public final class CredentialPromptActivity extends Activity {
    // Set by the main vault UI with a weak reference to its session owner.
    static Supplier<VaultClient.Session> unlockedVault = () -> null;

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private LinearLayout layout;
    private URI origin;
    private VaultClient.Session session;
    private VaultStore storage;
    private WebsitePasskey passkey;
    private WebsitePasskeyRegistration registration;
    private JSONArray passkeyChoices;
    private VaultClient.Session borrowedSession;
    private CancellationSignal biometricCancellation;
    private boolean startPasskeyUnlock;
    private volatile int generation;

    @Override public void onCreate(Bundle state) {
        setTheme(android.R.style.Theme_DeviceDefault_DayNight);
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        Intent intent = getIntent();
        if (intent.getBooleanExtra(CredentialService.REGISTER_PASSKEY, false)) {
            prepareRegistration(intent);
            return;
        }
        GetCredentialRequest request = intent.getParcelableExtra(
                CredentialProviderService.EXTRA_GET_CREDENTIAL_REQUEST, GetCredentialRequest.class);
        origin = request == null ? null : CredentialService.origin(this, request.getCallingAppInfo());
        if (origin == null || !origin.toASCIIString().equals(intent.getStringExtra(CredentialService.EXPECTED_ORIGIN)) ||
                !CredentialService.currentChallenge(intent) || !bindOption(intent, request)) {
            reject(GetCredentialException.TYPE_NO_CREDENTIAL);
            return;
        }
        storage = new VaultStore(this);
        if (passkey == null) {
            renderUnlock("");
        } else {
            getWindow().setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_STATE_ALWAYS_HIDDEN |
                    WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE);
            startPasskeyUnlock = true;
            render("Opening vault…");
        }
    }

    @Override public void onPostResume() {
        super.onPostResume();
        if (!startPasskeyUnlock) return;
        startPasskeyUnlock = false;
        VaultClient.Session active = unlockedVault.get();
        if (active == null) offerBiometricUnlock();
        else openForMatches(null, active);
    }

    private void prepareRegistration(Intent intent) {
        CreateCredentialRequest request = intent.getParcelableExtra(
                CredentialProviderService.EXTRA_CREATE_CREDENTIAL_REQUEST, CreateCredentialRequest.class);
        origin = request == null ? null : CredentialService.origin(this, request.getCallingAppInfo());
        registration = request == null ? null : WebsitePasskeyRegistration.parse(request.getData(), origin);
        if (!VaultWriteMode.ENABLED || request == null || !WebsitePasskey.TYPE.equals(request.getType()) ||
                registration == null || !origin.toASCIIString().equals(intent.getStringExtra(CredentialService.EXPECTED_ORIGIN)) ||
                !registration.binding.equals(intent.getStringExtra(CredentialService.PASSKEY_BINDING)) ||
                !CredentialService.currentChallenge(intent)) {
            rejectRegistration(CreateCredentialException.TYPE_NO_CREATE_OPTIONS);
            return;
        }
        storage = new VaultStore(this);
        renderRegistrationSignIn("");
    }

    private boolean bindOption(Intent intent, GetCredentialRequest request) {
        String type = intent.getStringExtra(CredentialService.EXPECTED_TYPE);
        if (Credential.TYPE_PASSWORD_CREDENTIAL.equals(type)) {
            return request.getCredentialOptions().stream().anyMatch(option -> type.equals(option.getType()));
        }
        if (!WebsitePasskey.TYPE.equals(type)) return false;
        for (android.credentials.CredentialOption option : request.getCredentialOptions()) {
            if (!type.equals(option.getType())) continue;
            WebsitePasskey candidate = WebsitePasskey.parse(option.getCredentialRetrievalData(), origin);
            if (candidate != null && candidate.binding.equals(intent.getStringExtra(CredentialService.PASSKEY_BINDING))) {
                passkey = candidate;
                return true;
            }
        }
        return false;
    }

    @Override public void onStop() {
        super.onStop();
        ++generation;
        CancellationSignal pending = biometricCancellation;
        biometricCancellation = null;
        if (pending != null) pending.cancel();
        closeSession();
        if (!isFinishing()) finish();
    }

    @Override public void onDestroy() {
        closeSession();
        worker.shutdown();
        super.onDestroy();
    }

    private void closeSession() {
        if (session != null) {
            VaultClient.Session previous = session;
            session = null;
            if (borrowedSession == null) worker.execute(previous::close);
            borrowedSession = null;
        }
    }

    private void render(String status) {
        ScrollView scroll = new ScrollView(this);
        layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        if (passkey != null) layout.setFocusableInTouchMode(true);
        int padding = (int)(24 * getResources().getDisplayMetrics().density);
        layout.setPadding(padding, padding, padding, padding);
        scroll.addView(layout);
        setContentView(scroll);
        if (passkey != null) layout.requestFocus();
        text(registration != null ? "Save a passkey for " + registration.relyingParty :
                passkey == null ? "Passwords for " + origin.toASCIIString() :
                "Passkeys for " + passkey.relyingParty).setTextSize(23);
        if (!status.isEmpty()) text(status);
    }

    private void renderRegistrationSignIn(String status) {
        render(status);
        EditText proof = secret("Master password");
        EditText otp = secret("Authenticator code (if required)");
        otp.setInputType(InputType.TYPE_CLASS_NUMBER | InputType.TYPE_NUMBER_VARIATION_PASSWORD);
        action("Connect to vault", () -> {
            String password = proof.getText().toString();
            String code = otp.getText().toString();
            if (password.isEmpty()) return;
            proof.getText().clear();
            otp.getText().clear();
            render("Connecting…");
            int version = generation;
            Intent intent = getIntent();
            BooleanSupplier current = () -> generation == version && CredentialService.currentChallenge(intent);
            worker.execute(() -> {
                VaultClient.Session opened = null;
                try {
                    VaultAttachment.requireCurrent(current);
                    JSONObject cached = storage.read();
                    if (cached == null) throw new SecurityException("No enrolled vault.");
                    VaultClient client = VaultBuild.client(this);
                    String server = cached.getString("server");
                    if (VaultClient.isLocalOrigin(server)) {
                        opened = client.unlock(cached, password);
                    } else {
                        opened = client.signIn(server, cached.getString("email"), password, code, storage.device());
                        if (!cached.getString("account").equals(opened.snapshot.getString("account")) ||
                                !cached.getString("wrappedKey").equals(opened.snapshot.getString("wrappedKey"))) {
                            throw new SecurityException("The enrolled vault changed.");
                        }
                    }
                    VaultClient.RegistrationTargets targets = client.registrationTargets(opened, registration, storage, current);
                    VaultClient.Session accepted = opened;
                    runOnUiThread(() -> {
                        if (!current.getAsBoolean() || isFinishing()) {
                            accepted.close();
                            if (version == generation && !isFinishing()) rejectRegistration(CreateCredentialException.TYPE_NO_CREATE_OPTIONS);
                            return;
                        }
                        session = accepted;
                        renderRegistrationTargets(targets, "");
                    });
                } catch (Exception error) {
                    if (opened != null) opened.close();
                    runOnUiThread(() -> {
                        if (version == generation && !isFinishing()) {
                            if (!current.getAsBoolean()) rejectRegistration(CreateCredentialException.TYPE_NO_CREATE_OPTIONS);
                            else renderRegistrationSignIn("Could not connect to a vault that supports passkey saves.");
                        }
                    });
                }
            });
        });
        action("Cancel", () -> rejectRegistration(CreateCredentialException.TYPE_USER_CANCELED));
    }

    private void renderRegistrationTargets(VaultClient.RegistrationTargets targets, String status) {
        render(status);
        if (targets.resume) {
            action("Resume passkey save", () -> confirmRegistration(targets, targets.destination, "the pending passkey save"));
        } else {
            String newLogin = "Create a passkey-only login";
            action(newLogin, () -> confirmRegistration(targets, null, newLogin));
            for (int i = 0; i < targets.choices.length(); i++) {
                JSONObject candidate = targets.choices.optJSONObject(i);
                if (candidate == null) continue;
                String label = candidate.optString("title");
                UUID id = UUID.fromString(candidate.optString("id"));
                action(label, () -> confirmRegistration(targets, id, label));
            }
        }
        action("Cancel", () -> rejectRegistration(CreateCredentialException.TYPE_USER_CANCELED));
    }

    private void confirmRegistration(VaultClient.RegistrationTargets targets, UUID item, String label) {
        render("Confirm the master password for " + label + ".");
        EditText proof = secret("Master password");
        action("Verify and save passkey", () -> {
            int length = proof.length();
            VaultClient.Session selected = session;
            if (length == 0 || selected == null) return;
            char[] passwordChars = new char[length];
            proof.getText().getChars(0, length, passwordChars, 0);
            proof.getText().clear();
            render("Saving passkey…");
            int version = generation;
            Intent intent = getIntent();
            BooleanSupplier current = () -> generation == version && CredentialService.currentChallenge(intent);
            worker.execute(() -> {
                try {
                    VaultClient client = VaultBuild.client(this);
                    VaultClient.PasskeyRegistrationResult regResult = client.registerWebsitePasskeyDetailed(
                            selected, registration, item, new String(passwordChars), storage, current);
                    Bundle answer = registration.response(regResult.response);
                    boolean local = VaultClient.isLocalOrigin(selected.snapshot.optString("server"));
                    final String committedJson = local && regResult.committedSnapshot != null
                            ? regResult.committedSnapshot.toString() : null;
                    boolean refreshed = false;
                    if (!local) {
                        try { client.refresh(selected); refreshed = true; } catch (Exception ignored) { }
                    }
                    boolean persist = refreshed;
                    runOnUiThread(() -> {
                        boolean delivered = false;
                        try {
                            synchronized (VaultStore.class) {
                                if (version != generation || isFinishing()) return;
                                if (!(local
                                        ? CredentialService.currentAfterLocalRegistration(
                                                intent,
                                                storage,
                                                regResult.committedSnapshot,
                                                regResult.committedRevision,
                                                regResult.destinationCipherId,
                                                regResult.encryptedCredentialId)
                                        : current.getAsBoolean())) {
                                    rejectRegistration(CreateCredentialException.TYPE_NO_CREATE_OPTIONS);
                                    return;
                                }
                                if (!local && persist) {
                                    try { storage.save(selected.snapshot); } catch (Exception ignored) { }
                                }
                                setResult(RESULT_OK, new Intent().putExtra(
                                        CredentialProviderService.EXTRA_CREATE_CREDENTIAL_RESPONSE,
                                        new CreateCredentialResponse(answer)));
                                delivered = true;
                                finish();
                                if (local) {
                                    // Clear local staging only after delivering RESULT_OK + finish()
                                    // so an interrupted delivery still deduplicates on retry.
                                    storage.clearPendingPasskey(selected, registration);
                                }
                            }
                            if (delivered && local && committedJson != null) {
                                storage.mirrorLocalEnvelopeBestEffortAsync(committedJson, passwordChars);
                            }
                        } finally {
                            Arrays.fill(passwordChars, '\0');
                        }
                    });
                } catch (Exception error) {
                    Arrays.fill(passwordChars, '\0');
                    runOnUiThread(() -> {
                        if (version == generation && !isFinishing()) {
                            if (!current.getAsBoolean()) rejectRegistration(CreateCredentialException.TYPE_NO_CREATE_OPTIONS);
                            else if (error instanceof VaultClient.PasskeyProofRequired) renderRegistrationTargets(targets, "The master password did not match.");
                            else rejectRegistration(CreateCredentialException.TYPE_UNKNOWN);
                        }
                    });
                }
            });
        });
        action("Cancel", () -> rejectRegistration(CreateCredentialException.TYPE_USER_CANCELED));
    }

    private void rejectRegistration(String type) {
        if (isFinishing()) return;
        setResult(RESULT_OK, new Intent().putExtra(CredentialProviderService.EXTRA_CREATE_CREDENTIAL_EXCEPTION,
                new CreateCredentialException(type)));
        finish();
    }

    private void offerBiometricUnlock() {
        if (!CredentialService.currentChallenge(getIntent())) {
            reject(GetCredentialException.TYPE_NO_CREDENTIAL);
            return;
        }
        if (!getSharedPreferences("claviger_prefs", MODE_PRIVATE)
                .getBoolean(BiometricKeyStore.UNLOCK_ENABLED, false)) {
            renderUnlock("");
            return;
        }
        try {
            BiometricManager manager = getSystemService(BiometricManager.class);
            int authenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG;
            if (manager.canAuthenticate(authenticators) != BiometricManager.BIOMETRIC_SUCCESS) {
                authenticators |= BiometricManager.Authenticators.DEVICE_CREDENTIAL;
                if (manager.canAuthenticate(authenticators) != BiometricManager.BIOMETRIC_SUCCESS) {
                    renderUnlock("");
                    return;
                }
            }
            BiometricKeyStore unlock = BiometricKeyStore.prepareUnlock(this);
            CancellationSignal cancellation = new CancellationSignal();
            BiometricPrompt.Builder prompt = new BiometricPrompt.Builder(this)
                    .setTitle("Unlock Claviger")
                    .setSubtitle("Unlock your vault to find matching passkeys")
                    .setAllowedAuthenticators(authenticators);
            if ((authenticators & BiometricManager.Authenticators.DEVICE_CREDENTIAL) == 0) {
                prompt.setNegativeButton("Use Master Password", getMainExecutor(),
                        (dialog, which) -> biometricFallback(cancellation, ""));
            }
            biometricCancellation = cancellation;
            prompt.build().authenticate(new BiometricPrompt.CryptoObject(unlock.cipher),
                    cancellation, getMainExecutor(), new BiometricPrompt.AuthenticationCallback() {
                        @Override public void onAuthenticationError(int code, CharSequence message) {
                            biometricFallback(cancellation, "");
                        }

                        @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                            if (biometricCancellation != cancellation || isFinishing()) return;
                            try {
                                BiometricPrompt.CryptoObject crypto = result.getCryptoObject();
                                byte[] password = unlock.unwrap(crypto == null ? null : crypto.getCipher());
                                try {
                                    biometricCancellation = null;
                                    openForMatches(new String(password, StandardCharsets.UTF_8), null);
                                } finally {
                                    Arrays.fill(password, (byte)0);
                                }
                            } catch (Exception error) {
                                biometricFallback(cancellation, "Enter your master password to unlock the vault.");
                            }
                        }
                    });
        } catch (Exception error) {
            biometricCancellation = null;
            renderUnlock("Enter your master password to unlock the vault.");
        }
    }

    private void biometricFallback(CancellationSignal cancellation, String status) {
        if (biometricCancellation != cancellation || isFinishing()) return;
        biometricCancellation = null;
        if (CredentialService.currentChallenge(getIntent())) renderUnlock(status);
        else reject(GetCredentialException.TYPE_NO_CREDENTIAL);
    }

    private void renderUnlock(String status) {
        render(status);
        EditText proof = passkey == null ? secret("Master password") :
                secret("Master Password", "Enter Master Password");
        action(passkey == null ? "Unlock offline" : "Unlock vault", () -> {
            String entered = proof.getText().toString();
            if (entered.isEmpty()) return;
            proof.getText().clear();
            render("Opening vault…");
            openForMatches(entered, null);
        });
        action("Cancel", () -> reject(GetCredentialException.TYPE_USER_CANCELED));
    }

    private void openForMatches(String password, VaultClient.Session active) {
        int version = generation;
        Intent intent = getIntent();
        worker.execute(() -> {
            VaultClient.Session opened = null;
            try {
                if (generation != version || !CredentialService.currentChallenge(intent)) {
                    runOnUiThread(() -> mayShowMatches(version));
                    return;
                }
                JSONObject encrypted = storage.read();
                if (encrypted == null) throw new IllegalStateException("No cached vault.");
                if (active == null) {
                    opened = new VaultClient(null).unlock(encrypted, password);
                } else {
                    if (!encrypted.getString("server").equals(active.snapshot.getString("server")) ||
                            !encrypted.getString("account").equals(active.snapshot.getString("account")) ||
                            !encrypted.getString("wrappedKey").equals(active.snapshot.getString("wrappedKey"))) {
                        throw new SecurityException("The enrolled vault changed.");
                    }
                    // Use the challenge-bound disk snapshot and borrow only the live native key.
                    opened = new VaultClient.Session(encrypted, null, active.key, null);
                }
                JSONArray available = passkey == null ? null : VaultClient.websitePasskeys(opened, passkey);
                VaultClient.Session accepted = opened;
                runOnUiThread(() -> {
                    if (!mayShowMatches(version)) {
                        if (active == null) accepted.close();
                        return;
                    }
                    if (active != null && unlockedVault.get() != active) {
                        offerBiometricUnlock();
                        return;
                    }
                    session = accepted;
                    borrowedSession = active;
                    passkeyChoices = available;
                    renderMatches();
                });
            } catch (Exception error) {
                if (active == null && opened != null) opened.close();
                runOnUiThread(() -> {
                    if (!mayShowMatches(version)) return;
                    if (active != null) offerBiometricUnlock();
                    else renderUnlock("The encrypted vault could not be unlocked.");
                });
            }
        });
    }

    private boolean mayShowMatches(int version) {
        if (version != generation || isFinishing()) return false;
        if (CredentialService.currentChallenge(getIntent())) return true;
        reject(GetCredentialException.TYPE_NO_CREDENTIAL);
        return false;
    }

    private void renderMatches() {
        if (passkey != null) {
            renderPasskeys("");
            return;
        }
        render("");
        JSONArray records = session.vault.optJSONArray("items");
        boolean found = false;
        for (int i = 0; records != null && i < records.length(); ++i) {
            JSONObject record = records.optJSONObject(i);
            if (record == null || !CredentialMatch.matches(record, origin) ||
                    CredentialMatch.field(record, "username").isEmpty() ||
                    CredentialMatch.field(record, "password").isEmpty()) continue;
            found = true;
            action(record.optString("name"), () -> select(record));
        }
        if (!found) {
            text("No saved password explicitly matches this HTTPS origin.");
            action("Done", () -> reject(GetCredentialException.TYPE_NO_CREDENTIAL));
        } else {
            action("Cancel", () -> reject(GetCredentialException.TYPE_USER_CANCELED));
        }
    }

    private void renderPasskeys(String status) {
        render(status);
        if (passkeyChoices == null || passkeyChoices.length() == 0) {
            text("No saved passkey matches this request.");
            action("Done", () -> reject(GetCredentialException.TYPE_NO_CREDENTIAL));
            return;
        }
        for (int index = 0; index < passkeyChoices.length(); index++) {
            JSONObject choice = passkeyChoices.optJSONObject(index);
            if (choice == null) continue;
            String title = choice.optString("title");
            String user = choice.isNull("userName") ? "" : choice.optString("userName");
            String label = user.isEmpty() ? title : title + " — " + user;
            action(label, () -> confirmPasskey(choice, label));
        }
        action("Cancel", () -> reject(GetCredentialException.TYPE_USER_CANCELED));
    }

    private void confirmPasskey(JSONObject choice, String label) {
        if (!borrowedSessionIsCurrent()) {
            reject(GetCredentialException.TYPE_NO_CREDENTIAL);
            return;
        }
        render("Confirm the master password for " + label + ".");
        EditText proof = secret("Master password");
        action("Verify and use passkey", () -> {
            String entered = proof.getText().toString();
            if (entered.isEmpty() || session == null) return;
            if (!borrowedSessionIsCurrent()) {
                reject(GetCredentialException.TYPE_NO_CREDENTIAL);
                return;
            }
            proof.getText().clear();
            render("Verifying…");
            VaultClient.Session current = session;
            int version = generation;
            worker.execute(() -> {
                try {
                    if (!CredentialService.currentChallenge(getIntent())) {
                        runOnUiThread(() -> reject(GetCredentialException.TYPE_NO_CREDENTIAL));
                        return;
                    }
                    String id = choice.getString("credentialId");
                    JSONObject assertion = VaultClient.assertWebsitePasskey(current, passkey,
                            choice.getString("itemId"), id, entered);
                    Bundle response = passkey.response(assertion, id);
                    runOnUiThread(() -> {
                        if (version == generation && session == current && !isFinishing()) {
                            complete(new Credential(WebsitePasskey.TYPE, response));
                        }
                    });
                } catch (Exception error) {
                    runOnUiThread(() -> {
                        if (version == generation && session == current && !isFinishing()) {
                            renderPasskeys("The passkey could not be verified. Check the master password.");
                        }
                    });
                }
            });
        });
        action("Cancel", () -> reject(GetCredentialException.TYPE_USER_CANCELED));
    }

    private void select(JSONObject record) {
        if (!record.optBoolean("reprompt", true)) {
            provide(record);
            return;
        }
        render("Confirm the master password for this protected item.");
        EditText proof = secret("Master password");
        action("Verify and fill", () -> {
            String entered = proof.getText().toString();
            proof.getText().clear();
            render("Verifying…");
            VaultClient.Session current = session;
            int version = generation;
            if (current == null) return;
            worker.execute(() -> {
                boolean valid = false;
                try (VaultClient.Session checked = new VaultClient(null).unlock(current.snapshot, entered)) { valid = true; }
                catch (Exception ignored) {}
                boolean matched = valid;
                runOnUiThread(() -> {
                    if (version != generation || session != current || isFinishing()) return;
                    if (matched) provide(record);
                    else {
                        renderMatches();
                        text("The master password did not match.");
                    }
                });
            });
        });
        action("Cancel", () -> reject(GetCredentialException.TYPE_USER_CANCELED));
    }

    private void provide(JSONObject record) {
        if (session == null || !CredentialMatch.matches(record, origin) || isFinishing()) return;
        String user = CredentialMatch.field(record, "username");
        String secret = CredentialMatch.field(record, "password");
        if (user.isEmpty() || secret.isEmpty()) return;
        Bundle data = new Bundle();
        data.putString("androidx.credentials.BUNDLE_KEY_ID", user);
        data.putString("androidx.credentials.BUNDLE_KEY_PASSWORD", secret);
        complete(new Credential(Credential.TYPE_PASSWORD_CREDENTIAL, data));
    }

    private void complete(Credential credential) {
        synchronized (VaultStore.class) {
            if (!CredentialService.currentChallenge(getIntent()) || !borrowedSessionIsCurrent()) {
                closeSession();
                reject(GetCredentialException.TYPE_NO_CREDENTIAL);
                return;
            }
            GetCredentialResponse response = new GetCredentialResponse(credential);
            setResult(RESULT_OK, new Intent().putExtra(CredentialProviderService.EXTRA_GET_CREDENTIAL_RESPONSE, response));
        }
        finish();
    }

    private boolean borrowedSessionIsCurrent() {
        return borrowedSession == null || unlockedVault.get() == borrowedSession;
    }

    private void reject(String type) {
        if (isFinishing()) return;
        setResult(RESULT_OK, new Intent().putExtra(CredentialProviderService.EXTRA_GET_CREDENTIAL_EXCEPTION,
                new GetCredentialException(type)));
        finish();
    }

    private EditText secret(String hint) {
        return secret(null, hint);
    }

    private EditText secret(String label, String hint) {
        int minHeight = (int)(48 * getResources().getDisplayMetrics().density);
        int gap = (int)(8 * getResources().getDisplayMetrics().density);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams rowParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        rowParams.topMargin = gap;
        rowParams.bottomMargin = gap;

        EditText control = new EditText(this);
        control.setSingleLine(true);
        control.setMinHeight(minHeight);
        control.setSaveEnabled(false);
        control.setImportantForAutofill(EditText.IMPORTANT_FOR_AUTOFILL_NO);
        control.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        control.setHint(hint);
        if (label != null) {
            control.setId(View.generateViewId());
            text(label).setLabelFor(control.getId());
        }
        row.addView(control, new LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f));

        Button toggle = new Button(this);
        toggle.setText("Show");
        toggle.setAllCaps(false);
        toggle.setMinHeight(minHeight);
        toggle.setMinWidth(minHeight);
        final boolean[] shown = {false};
        toggle.setOnClickListener(view -> {
            shown[0] = !shown[0];
            int cursor = control.getSelectionEnd();
            control.setInputType(shown[0]
                    ? InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                    : InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
            if (cursor >= 0) control.setSelection(Math.min(cursor, control.getText().length()));
            toggle.setText(shown[0] ? "Hide" : "Show");
        });
        row.addView(toggle, new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT, LinearLayout.LayoutParams.WRAP_CONTENT));
        layout.addView(row, rowParams);
        return control;
    }

    private TextView text(String label) {
        TextView control = new TextView(this);
        control.setText(label);
        int gap = (int)(6 * getResources().getDisplayMetrics().density);
        control.setPadding(0, gap, 0, gap);
        layout.addView(control);
        return control;
    }

    private Button action(String label, Runnable operation) {
        int minHeight = (int)(48 * getResources().getDisplayMetrics().density);
        int gap = (int)(8 * getResources().getDisplayMetrics().density);
        Button control = new Button(this);
        control.setText(label);
        control.setAllCaps(false);
        control.setMinHeight(minHeight);
        control.setOnClickListener(view -> operation.run());
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        params.topMargin = gap;
        layout.addView(control, params);
        return control;
    }
}
