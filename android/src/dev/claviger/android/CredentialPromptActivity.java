package dev.claviger.android;

import android.app.Activity;
import android.content.Intent;
import android.credentials.Credential;
import android.credentials.CreateCredentialException;
import android.credentials.CreateCredentialResponse;
import android.credentials.GetCredentialException;
import android.credentials.GetCredentialResponse;
import android.service.credentials.CredentialProviderService;
import android.service.credentials.CreateCredentialRequest;
import android.service.credentials.GetCredentialRequest;
import android.os.Bundle;
import android.text.InputType;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.net.URI;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import org.json.JSONArray;
import org.json.JSONObject;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class CredentialPromptActivity extends Activity {
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private LinearLayout layout;
    private URI origin;
    private VaultClient.Session session;
    private VaultStore storage;
    private WebsitePasskey passkey;
    private WebsitePasskeyRegistration registration;
    private JSONArray passkeyChoices;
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
        renderUnlock("");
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
            worker.execute(previous::close);
        }
    }

    private void render(String status) {
        ScrollView scroll = new ScrollView(this);
        layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        int padding = (int)(24 * getResources().getDisplayMetrics().density);
        layout.setPadding(padding, padding, padding, padding);
        scroll.addView(layout);
        setContentView(scroll);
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
            String password = proof.getText().toString();
            VaultClient.Session selected = session;
            if (password.isEmpty() || selected == null) return;
            proof.getText().clear();
            render("Saving passkey…");
            int version = generation;
            Intent intent = getIntent();
            BooleanSupplier current = () -> generation == version && CredentialService.currentChallenge(intent);
            worker.execute(() -> {
                try {
                    VaultClient client = VaultBuild.client(this);
                    Bundle answer = registration.response(client.registerWebsitePasskey(selected, registration, item, password, storage, current));
                    boolean refreshed = VaultClient.isLocalOrigin(selected.snapshot.optString("server"));
                    if (!refreshed) {
                        try { client.refresh(selected); refreshed = true; } catch (Exception ignored) { }
                    }
                    boolean persist = refreshed;
                    runOnUiThread(() -> {
                        synchronized (VaultStore.class) {
                            if (!current.getAsBoolean() || isFinishing()) return;
                            if (persist) {
                                try { storage.save(selected.snapshot); } catch (Exception ignored) { }
                            }
                            setResult(RESULT_OK, new Intent().putExtra(CredentialProviderService.EXTRA_CREATE_CREDENTIAL_RESPONSE,
                                    new CreateCredentialResponse(answer)));
                        }
                        finish();
                    });
                } catch (Exception error) {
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

    private void renderUnlock(String status) {
        render(status);
        EditText proof = secret("Master password");
        action("Unlock offline", () -> {
            String entered = proof.getText().toString();
            proof.getText().clear();
            render("Opening vault…");
            int version = generation;
            worker.execute(() -> {
                try {
                    if (!CredentialService.currentChallenge(getIntent())) {
                        runOnUiThread(() -> reject(GetCredentialException.TYPE_NO_CREDENTIAL));
                        return;
                    }
                    JSONObject encrypted = storage.read();
                    if (encrypted == null) throw new IllegalStateException();
                    VaultClient.Session opened = new VaultClient(null).unlock(encrypted, entered);
                    JSONArray available;
                    try {
                        available = passkey == null ? null : VaultClient.websitePasskeys(opened, passkey);
                    } catch (Exception error) {
                        opened.close();
                        throw error;
                    }
                    runOnUiThread(() -> {
                        if (version != generation || isFinishing()) { opened.close(); return; }
                        if (!CredentialService.currentChallenge(getIntent())) {
                            opened.close();
                            reject(GetCredentialException.TYPE_NO_CREDENTIAL);
                            return;
                        }
                        session = opened;
                        passkeyChoices = available;
                        renderMatches();
                    });
                } catch (Exception error) {
                    runOnUiThread(() -> {
                        if (version == generation && !isFinishing()) renderUnlock("The encrypted vault could not be unlocked.");
                    });
                }
            });
        });
        action("Cancel", () -> reject(GetCredentialException.TYPE_USER_CANCELED));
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
        render("Confirm the master password for " + label + ".");
        EditText proof = secret("Master password");
        action("Verify and use passkey", () -> {
            String entered = proof.getText().toString();
            if (entered.isEmpty() || session == null) return;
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
            if (!CredentialService.currentChallenge(getIntent())) {
                closeSession();
                reject(GetCredentialException.TYPE_NO_CREDENTIAL);
                return;
            }
            GetCredentialResponse response = new GetCredentialResponse(credential);
            setResult(RESULT_OK, new Intent().putExtra(CredentialProviderService.EXTRA_GET_CREDENTIAL_RESPONSE, response));
        }
        finish();
    }

    private void reject(String type) {
        if (isFinishing()) return;
        setResult(RESULT_OK, new Intent().putExtra(CredentialProviderService.EXTRA_GET_CREDENTIAL_EXCEPTION,
                new GetCredentialException(type)));
        finish();
    }

    private EditText secret(String label) {
        int minHeight = (int)(48 * getResources().getDisplayMetrics().density);
        int gap = (int)(8 * getResources().getDisplayMetrics().density);
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams rowParams = new LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT, LinearLayout.LayoutParams.WRAP_CONTENT);
        rowParams.topMargin = gap;
        rowParams.bottomMargin = gap;

        EditText control = new EditText(this);
        control.setHint(label);
        control.setSingleLine(true);
        control.setMinHeight(minHeight);
        control.setSaveEnabled(false);
        control.setImportantForAutofill(EditText.IMPORTANT_FOR_AUTOFILL_NO);
        control.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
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
