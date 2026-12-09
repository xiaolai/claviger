package dev.claviger.android;

import android.app.Activity;
import android.app.Application;
import android.app.Instrumentation;
import android.content.ClipboardManager;
import android.content.ClipDescription;
import android.content.Intent;
import android.content.ContentResolver;
import android.content.ContentUris;
import android.database.Cursor;
import android.net.Uri;
import android.os.Bundle;
import android.os.Build;
import android.os.SystemClock;
import android.provider.MediaStore;
import android.view.View;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.ViewGroup;
import android.view.inspector.WindowInspector;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Spinner;
import org.json.JSONObject;
import java.io.File;
import java.nio.file.Files;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.UUID;
import java.util.function.Predicate;

final class VaultScreenTest {
    private final Instrumentation driver;
    private volatile Activity screen;

    VaultScreenTest(Instrumentation driver) { this.driver = driver; }

    void run(String server, String email, String password, String stage) throws Exception {
        Intent launch = new Intent(driver.getTargetContext(), VaultActivity.class).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        Application app = (Application)driver.getTargetContext().getApplicationContext();
        Application.ActivityLifecycleCallbacks lifecycle = new Application.ActivityLifecycleCallbacks() {
            @Override public void onActivityResumed(Activity activity) {
                if (activity instanceof VaultActivity) screen = activity;
            }
            @Override public void onActivityDestroyed(Activity activity) {
                if (screen == activity) screen = null;
            }
            @Override public void onActivityCreated(Activity activity, Bundle saved) {}
            @Override public void onActivityStarted(Activity activity) {}
            @Override public void onActivityPaused(Activity activity) {}
            @Override public void onActivityStopped(Activity activity) {}
            @Override public void onActivitySaveInstanceState(Activity activity, Bundle saved) {}
        };
        app.registerActivityLifecycleCallbacks(lifecycle);
        driver.startActivitySync(launch);
        try {
            if ("create-recovery-ui".equals(stage)) {
                edit("Master password", password);
                click("Unlock offline");
                waitFor(text("Offline vault"));
                absent(text("New item"));
                absent(text("Pending save"));
                click("Lock");
                click("Sign in online");
            }
            if (stage.startsWith("attachment-write-") && new VaultStore(driver.getTargetContext()).hasSnapshot()) {
                click("Sign in online");
            }
            waitFor(view -> view instanceof EditText && "Server URL".contentEquals(((EditText)view).getHint()));
            edit("Server URL", server);
            edit("Email", email);
            edit("Master password", password);
            driver.runOnMainSync(() -> ((CheckBox)find(view -> view instanceof CheckBox)).setChecked(true));
            click("Sign in");
            waitFor(text("Connected vault"));
            waitFor(text("Claviger TOTP fixture"));
            if ("generator-ui".equals(stage)) {
                generator(password);
                return;
            }
            if ("health-ui".equals(stage)) {
                vaultHealth(password);
                return;
            }
            if ("create-ui".equals(stage)) {
                createItems(server);
                return;
            }
            if ("create-recovery-ui".equals(stage)) {
                click("Pending save");
                click("Retry pending save");
                waitFor(text("Item saved."));
                waitFor(text("Android created note"));
                waitFor(text("New item"));
                return;
            }
            if (stage.startsWith("attachment-write-")) {
                attachmentWrites(password, stage);
                return;
            }
            if ("attachment-ui".equals(stage)) {
                attachment(server, password);
                return;
            }
            if ("lifecycle-ui".equals(stage) || "lifecycle-replay-ui".equals(stage)) {
                lifecycle(server, password, "lifecycle-replay-ui".equals(stage));
                return;
            }
            if ("shared-ui".equals(stage)) {
                shared(password);
                return;
            }
            if ("filters-ui".equals(stage)) {
                vaultFilters(password);
                return;
            }
            if ("metadata-ui".equals(stage)) {
                metadata(server, password);
                return;
            }
            if ("password-change-ui".equals(stage)) {
                passwordChange(password);
                return;
            }
            if ("edit-ui".equals(stage)) {
                click("Claviger secure note fixture");
                click("Edit notes");
                edit("Notes", "Android editor fixture\nSecond line");
                click("Save change");
                Predicate<View> confirmed = text("Item saved.");
                Predicate<View> unconfirmed = view -> view instanceof TextView &&
                        (((TextView)view).getText().toString().startsWith("The save could not be confirmed.") ||
                         "Android could not send the conditional edit.".contentEquals(((TextView)view).getText()));
                waitFor(confirmed.or(unconfirmed));
                driver.runOnMainSync(() -> {
                    if (find(unconfirmed) != null) {
                        throw new AssertionError("Native editor did not confirm its wire save.");
                    }
                });
                click("Claviger secure note fixture");
                waitFor(text("Notes\nAndroid editor fixture\nSecond line"));
                return;
            }
            click("Claviger protected fixture");
            waitFor(text("Verify master password"));
            driver.runOnMainSync(() -> {
                if (find(text("fixture-protected-user")) != null) throw new AssertionError("Protected field appeared without proof.");
            });
            click("Back to vault");
            click("Lock");
            waitFor(text("Unlock offline"));
            edit("Master password", password);
            click("Unlock offline");
            waitFor(text("Offline vault"));
            waitFor(text("Claviger TOTP fixture"));
        } finally {
            driver.runOnMainSync(() -> {
                if (screen != null) screen.finish();
                app.unregisterActivityLifecycleCallbacks(lifecycle);
            });
        }
    }

    private void attachmentWrites(String password, String stage) throws Exception {
        final String file = "claviger-mobile-upload-proof.bin";
        click("Claviger protected fixture");
        switch (stage) {
            case "attachment-write-stock":
                absent(text("Add attachment"));
                return;
            case "attachment-write-upload":
                byte[] sample = "Claviger synthetic attachment preserved during conditional edit.".getBytes(StandardCharsets.UTF_8);
                VaultAttachment.saveToDownloads(driver.getTargetContext(), file, sample, () -> true);
                click("Add attachment");
                awaitDocuments();
                absent(text("Claviger protected fixture"));
                driver.getUiAutomation().performGlobalAction(android.accessibilityservice.AccessibilityService.GLOBAL_ACTION_BACK);
                waitFor(text("Unlock Vault"));
                absent(text("Upload attachment"));
                edit("Master password", password);
                click("Unlock Vault");
                waitFor(text("Claviger protected fixture"));

                click("Add attachment");
                awaitDocuments();
                if (!clickDocumentNode(file, 1800)) {
                    if (!clickDocumentNode("Show roots", 7000) && !clickDocumentNode("Open navigation drawer", 1500)) {
                        throw new AssertionError("Files did not expose a navigation drawer.");
                    }
                    if (!clickDocumentNode("Downloads", 12000) || !clickDocumentNode(file, 18000)) {
                        throw new AssertionError("Files did not expose the disposable download.");
                    }
                }
                waitFor(text("Upload Attachment"));
                edit("Master password", "incorrect fixture proof");
                click("Upload attachment");
                waitFor(text("The master password was not accepted."));
                absent(text("Save protected attachment"));
                edit("Master password", password);
                click("Upload attachment");
                waitFor(text("Attachment change unconfirmed. Retry the saved operation."));
                waitFor(text("Retry attachment change"));
                return;
            case "attachment-write-remove":
                click("Remove protected attachment");
                edit("Master password", password);
                click("Confirm");
                waitFor(text("Attachment change unconfirmed. Retry the saved operation."));
                waitFor(text("Retry attachment change"));
                return;
            case "attachment-write-upload-retry":
            case "attachment-write-remove-retry":
                click("Retry attachment change");
                edit("Master password", password);
                click("Confirm");
                boolean remove = stage.equals("attachment-write-remove-retry");
                waitFor(text(remove ? "Attachment removed." : "Attachment uploaded."));
                if (remove) absent(text("Save protected attachment"));
                else waitFor(text("Save protected attachment"));
                absent(text("Retry attachment change"));
                return;
            default: throw new AssertionError("Unknown attachment fixture phase.");
        }
    }

    private void awaitDocuments() {
        long deadline = SystemClock.elapsedRealtime() + 15000;
        while (SystemClock.elapsedRealtime() < deadline) {
            AccessibilityNodeInfo root = driver.getUiAutomation().getRootInActiveWindow();
            if (root != null && root.getPackageName() != null &&
                    root.getPackageName().toString().endsWith("documentsui")) return;
            SystemClock.sleep(140);
        }
        throw new AssertionError("The Android system Files surface did not open.");
    }

    private boolean clickDocumentNode(String label, long timeout) {
        long deadline = SystemClock.elapsedRealtime() + timeout;
        while (SystemClock.elapsedRealtime() < deadline) {
            AccessibilityNodeInfo node = documentNode(driver.getUiAutomation().getRootInActiveWindow(), label);
            for (; node != null; node = node.getParent()) {
                if (node.isClickable() && node.performAction(AccessibilityNodeInfo.ACTION_CLICK)) return true;
            }
            SystemClock.sleep(140);
        }
        return false;
    }

    private static AccessibilityNodeInfo documentNode(AccessibilityNodeInfo root, String label) {
        if (root == null) return null;
        if (label.contentEquals(root.getText() == null ? "" : root.getText())
                || label.contentEquals(root.getContentDescription() == null ? "" : root.getContentDescription())) return root;
        for (int index = 0; index < root.getChildCount(); index++) {
            AccessibilityNodeInfo found = documentNode(root.getChild(index), label);
            if (found != null) return found;
        }
        return null;
    }

    private void attachment(String server, String password) throws Exception {
        UUID item = UUID.randomUUID();
        String id = "0123456789abcdef0123";
        String path = "/attachments/" + item + "/" + id + "?token=fixture.signature";
        if (!VaultAttachment.location(URI.create(server), item, id, server + path).equals(URI.create(server + path))) {
            throw new AssertionError("The same-origin download address was not accepted.");
        }
        for (String untrusted : new String[] {"https://outside.claviger.invalid" + path, server + path + "&extra=1",
                server + path.replace(id, "0123456789abcdef0124")}) {
            try {
                VaultAttachment.location(URI.create(server), item, id, untrusted);
                throw new AssertionError("An unauthorized attachment address was accepted.");
            } catch (SecurityException expected) {}
        }
        String prefix = "claviger-test-" + UUID.randomUUID();
        String name = prefix + ".txt";
        byte[] original = "synthetic pre-existing file".getBytes(StandardCharsets.UTF_8);
        byte[] expected = "Claviger synthetic attachment preserved during conditional edit.".getBytes(StandardCharsets.UTF_8);
        ContentResolver resolver = driver.getTargetContext().getContentResolver();
        Uri existing = VaultAttachment.saveToDownloads(driver.getTargetContext(), name, original, () -> true);
        try {
            click("Claviger conditional note contender");
            absent(text("Save claviger-edit-proof.txt"));
            click("Save protected attachment");
            edit("File name", name);
            edit("Master password", "incorrect fixture proof");
            click("Save");
            waitFor(text("The master password was not accepted."));
            click("Save protected attachment");
            edit("File name", name);
            edit("Master password", password);
            click("Save");
            waitFor(text("Attachment saved to Downloads."));
            Uri downloads = MediaStore.Downloads.EXTERNAL_CONTENT_URI;
            String[] columns = {MediaStore.Downloads._ID, MediaStore.Downloads.DISPLAY_NAME};
            try (Cursor rows = resolver.query(downloads, columns, MediaStore.Downloads.DISPLAY_NAME + " LIKE ?",
                    new String[] {prefix + "%"}, null)) {
                if (rows == null || rows.getCount() != 2) throw new AssertionError("Downloads did not retain both files.");
                while (rows.moveToNext()) {
                    Uri entry = ContentUris.withAppendedId(downloads, rows.getLong(0));
                    boolean previous = ContentUris.parseId(entry) == ContentUris.parseId(existing);
                    if (!Arrays.equals(previous ? original : expected, contents(resolver, entry))) {
                        throw new AssertionError("Saved bytes or the pre-existing file changed.");
                    }
                }
            }
            click("Back to vault");
            click("Lock");
            edit("Master password", password);
            click("Unlock offline");
            waitFor(text("Offline vault"));
            click("Claviger conditional note contender");
            absent(text("Save protected attachment"));
        } finally {
            resolver.delete(MediaStore.Downloads.EXTERNAL_CONTENT_URI, MediaStore.Downloads.DISPLAY_NAME + " LIKE ?",
                    new String[] {prefix + "%"});
        }
    }

    private static byte[] contents(ContentResolver resolver, Uri file) throws Exception {
        try (InputStream stream = resolver.openInputStream(file)) {
            if (stream == null) throw new AssertionError("Saved file could not be reopened.");
            ByteArrayOutputStream data = new ByteArrayOutputStream();
            byte[] buffer = new byte[256];
            for (int count; (count = stream.read(buffer)) != -1;) {
                if (data.size() + count > 4096) throw new AssertionError("Unexpected fixture file size.");
                data.write(buffer, 0, count);
            }
            return data.toByteArray();
        }
    }

    private void lifecycle(String server, String password, boolean dropArchiveReply) throws Exception {
        String name = "Claviger protected fixture";
        click(name);
        lifecycleAction("Archive", "wrong fixture password");
        waitFor(text("The master password was not accepted."));
        if (dropArchiveReply) VaultBuild.armLostLifecycle(driver.getTargetContext(), server);
        lifecycleAction("Archive", password);
        waitFor(text("Connected vault"));
        absent(text(name));
        click("Archive & Trash");
        lifecycleAction("Move to Trash", password);
        lifecycleAction("Restore", password);
        lifecycleAction("Unarchive", password);
        waitFor(text("Unarchive"), false);
        absent(text(name));
        click("Back to vault");
        waitFor(text(name));
        click("Lock");
        edit("Master password", password);
        click("Unlock offline");
        waitFor(text("Offline vault"));
        waitFor(text(name));
    }

    private void lifecycleAction(String action, String password) {
        click(action);
        edit("Master password", password);
        click("Confirm");
    }

    private void metadata(String server, String password) throws Exception {
        openProtectedEditor(password);
        click("Move to folder");
        selectFolder("Claviger folder fixture");
        VaultBuild.armLostEdit(driver.getTargetContext(), server);
        click("Move");
        waitFor(text("Item saved."));

        openProtectedEditor(password);
        click("Add to favorites");
        waitFor(text("Item saved."));

        openProtectedEditor(password);
        waitFor(text("Remove from favorites"));
        click("Move to folder");
        selectFolder("No folder");
        click("Move");
        waitFor(text("Item saved."));
    }

    private void openProtectedEditor(String password) {
        click("Claviger protected fixture");
        click("Edit name");
        edit("Master password", password);
        click("Verify");
        waitFor(text("Move to folder"));
    }

    private void passwordChange(String password) {
        click("Claviger protected fixture");
        click("Edit name");
        edit("Master password", "wrong fixture password");
        click("Verify");
        waitFor(text("The master password was not accepted."));
        absent(text("Change password"));
        waitFor(text("Edit name"));
        click("Edit name");
        edit("Master password", password);
        click("Verify");
        click("Change password");
        Predicate<View> newPassword = view -> view instanceof EditText &&
                "New password".contentEquals(((EditText)view).getHint());
        waitFor(newPassword);
        driver.runOnMainSync(() -> {
            EditText field = (EditText)find(newPassword);
            if (field.length() != 0 || !(field.getTransformationMethod() instanceof
                    android.text.method.PasswordTransformationMethod)) {
                throw new AssertionError("Replacement is not blank and masked.");
            }
        });
        edit("New password", "Cancelled Android fixture replacement");
        click("Cancel");
        click("Change password");
        waitFor(newPassword);
        driver.runOnMainSync(() -> {
            if (((EditText)find(newPassword)).length() != 0) {
                throw new AssertionError("Cancelled replacement remained in the editor.");
            }
        });
        edit("New password", "Synthetic Android client password replacement");
        click("Save password");
        waitFor(text("Item saved."));
    }

    private void selectFolder(String title) {
        Predicate<View> listWithFolder = view -> view instanceof ListView && folderPosition((ListView)view, title) >= 0;
        waitFor(listWithFolder);
        driver.runOnMainSync(() -> {
            ListView choices = (ListView)find(listWithFolder);
            int position = folderPosition(choices, title);
            View row = choices.getChildAt(position - choices.getFirstVisiblePosition());
            if (row == null || !choices.performItemClick(row, position, choices.getItemIdAtPosition(position))) {
                throw new AssertionError("Could not select the metadata fixture folder.");
            }
        });
    }

    private int folderPosition(ListView choices, String title) {
        for (int i = 0; i < choices.getCount(); i++) {
            if (title.equals(choices.getItemAtPosition(i))) return i;
        }
        return -1;
    }

    private void createItems(String server) throws Exception {
        click("New item");
        chooseFilter("New item type", "Login");
        edit("Item title", "Android created login");
        edit("Username", "android-create-user");
        edit("Password", "android-fixture-create-value");
        edit("Exact HTTPS website", "http://claviger.invalid/login");
        click("Save item");
        waitFor(text("Enter an exact HTTPS website address."));
        edit("Exact HTTPS website", "https://claviger.invalid/login");
        click("Save item");
        waitFor(text("Item saved."));
        waitFor(text("Android created login"));

        click("New item");
        chooseFilter("New item type", "Card");
        edit("Item title", "Android created card");
        edit("Cardholder name", "Android Fixture");
        edit("Card number", "4111111111111111");
        click("Save item");
        waitFor(text("Android created card"));

        click("New item");
        chooseFilter("New item type", "Identity");
        edit("Item title", "Android created identity");
        edit("First name", "Android");
        edit("Last name", "Fixture");
        click("Save item");
        waitFor(text("Android created identity"));

        click("New item");
        edit("Item title", "Android created note");
        edit("Note", "Android receipt fixture\nRetain this line");
        VaultBuild.armLostCreate(driver.getTargetContext(), server);
        click("Save item");
        waitFor(text("Retry pending save"));
        absent(text("New item"));
    }

    private void vaultHealth(String password) throws Exception {
        click("Vault Health");
        waitFor(text("Passwords checked: 3"));
        waitFor(text("Health reused A"));
        waitFor(text("Health reused B"));
        waitFor(text("Health short"));
        absent(text("Health protected"));
        absent(text("claviger-duplicate-fixture-password"));
        click("Health reused A");
        waitFor(text("Show Password"));
        click("Back to vault");
        click("Vault Health");
        click("Lock");
        waitFor(text("Unlock offline"));
        absent(text("Passwords checked: 3"));
        absent(text("Vault Health"));
        edit("Master password", password);
        click("Unlock offline");
        waitFor(text("Offline vault"));
        click("Vault Health");
        waitFor(text("Passwords checked: 3"));
        waitFor(text("Using the last synced vault."));
    }

    private void vaultFilters(String password) throws Exception {
        final String favorite = "Claviger conditional note contender";
        chooseFilter("Folders", "Claviger folder fixture");
        waitFor(text(favorite));
        absent(text("Claviger TOTP fixture"));
        click("Favorites");
        waitFor(text(favorite));
        chooseFilter("Item type", "Cards");
        waitFor(text("No matching items."));
        chooseFilter("Folders", "All folders");
        click("Favorites");
        waitFor(text("Claviger card fixture"));
        absent(text("Claviger identity fixture"));
        chooseFilter("Item type", "Secure notes");
        waitFor(text("Claviger secure note fixture"));
        edit("Search vault", "protected");
        waitFor(text("No matching items."));
        edit("Search vault", "");
        chooseFilter("Item type", "Identities");
        waitFor(text("Claviger identity fixture"));
        click("Lock");
        edit("Master password", password);
        click("Unlock offline");
        waitFor(text("Offline vault"));
        waitFor(text("Claviger TOTP fixture"));
        chooseFilter("Folders", "No folder");
        chooseFilter("Item type", "Logins");
        waitFor(text("Claviger TOTP fixture"));
        absent(text(favorite));
        absent(text("Claviger card fixture"));
        edit("Search vault", "protected");
        waitFor(text("Claviger protected fixture"));
        absent(text("Claviger TOTP fixture"));
    }

    private void chooseFilter(String description, String label) throws Exception {
        Predicate<View> control = view -> view instanceof Spinner && description.contentEquals(view.getContentDescription());
        waitFor(control);
        driver.runOnMainSync(() -> {
            Spinner spinner = (Spinner)find(control);
            for (int index = 0; index < spinner.getCount(); index++) {
                if (label.equals(spinner.getItemAtPosition(index))) {
                    spinner.setSelection(index);
                    return;
                }
            }
            throw new AssertionError("The expected vault filter was missing: " + label);
        });
    }

    private void shared(String password) throws Exception {
        Predicate<View> collection = view -> view instanceof Spinner && "Collections".contentEquals(view.getContentDescription());
        waitFor(collection);
        driver.runOnMainSync(() -> {
            Spinner spinner = (Spinner)find(collection);
            if (spinner.getCount() != 2 || !"Claviger shared collection".equals(spinner.getItemAtPosition(1))) {
                throw new AssertionError("Unexpected collection choices.");
            }
            spinner.setSelection(1);
        });
        waitFor(text("Claviger shared visible"));
        absent(text("Claviger card fixture"));
        absent(text("Claviger shared hidden"));
        click("Claviger shared visible");
        absent(text("Edit name"));
        absent(text("Show Password"));
        click("Verify master password");
        edit("Master password", "incorrect fixture proof");
        click("Verify");
        waitFor(text("The master password did not match."));
        absent(text("Show Password"));
        click("Verify master password");
        edit("Master password", password);
        click("Verify");
        click("Show Password");
        waitFor(text("fixture-shared-password"));
        click("Done");
        click("Back to vault");

        VaultStore store = new VaultStore(driver.getTargetContext());
        JSONObject snapshot = store.read();
        try (VaultClient.Session offline = new VaultClient(null).unlock(snapshot, password)) {
            if (offline.access != null || offline.vault.getJSONArray("collections").length() != 0 ||
                    offline.vault.getJSONArray("items").length() != 6) {
                throw new AssertionError("Offline unlock presented a shared record.");
            }
        }
        File directory = driver.getTargetContext().getFilesDir();
        Files.write(new File(directory, "shared-ready").toPath(), new byte[0]);
        File permissionChange = new File(directory, "shared-revoked");
        long deadline = SystemClock.elapsedRealtime() + 30_000L;
        while (!permissionChange.isFile() && SystemClock.elapsedRealtime() < deadline) SystemClock.sleep(150);
        if (!permissionChange.isFile()) throw new AssertionError("The fixture did not withdraw the permission.");
        click("Sync");
        waitFor(text("Claviger card fixture"));
        absent(collection);
        absent(text("Claviger shared visible"));
        click("Lock");
        waitFor(text("Unlock offline"));
    }

    private void generator(String master) {
        click("Generator");
        edit("Password length", "7");
        click("Generate");
        waitFor(text("Choose 8 to 128 characters and at least one character group."));
        edit("Password length", "28");
        click("Generate");
        waitFor(text("Generated password"));
        Predicate<View> generatedPassword = view -> view instanceof TextView &&
                ((TextView)view).getText().toString().matches("(?=.*[A-Z])(?=.*[a-z])(?=.*[0-9])(?=.*[!@#$%^&*()_=+?\\-])[A-Za-z0-9!@#$%^&*()_=+?\\-]{28}");
        waitFor(generatedPassword);
        ClipboardManager clipboard = driver.getTargetContext().getSystemService(ClipboardManager.class);
        String[] shown = {null};
        driver.runOnMainSync(() -> shown[0] = ((TextView)find(generatedPassword)).getText().toString());
        click("Copy");
        waitFor(text("Generated password"), false);
        driver.runOnMainSync(() -> {
            ClipDescription desc = clipboard.getPrimaryClipDescription();
            if (desc == null || desc.getExtras() == null || !desc.getExtras().getBoolean(ClipDescription.EXTRA_IS_SENSITIVE) ||
                    !shown[0].contentEquals(clipboard.getPrimaryClip().getItemAt(0).getText())) {
                throw new AssertionError("The generator did not copy its sensitive value.");
            }
        });
        shown[0] = null;
        driver.runOnMainSync(() -> ((Spinner)find(view -> view instanceof Spinner &&
                "Generator mode".contentEquals(view.getContentDescription()))).setSelection(1));
        edit("Passphrase words", "5");
        click("Generate");
        waitFor(text("Generated passphrase"));
        waitFor(view -> view instanceof TextView && ((TextView)view).getText().toString().matches("[a-z]+(?:-[a-z]+){4}"));
        click("Done");
        click("Back to vault");
        click("Lock");
        absent(text("Generator"));
        edit("Master password", master);
        click("Unlock offline");
        waitFor(text("Offline vault"));
        click("Generator");
        click("Generate");
        waitFor(text("Generated password"));
        click("Done");
        long deadline = SystemClock.elapsedRealtime() + 35_000L;
        boolean[] cleared = {false};
        while (!cleared[0] && SystemClock.elapsedRealtime() < deadline) {
            driver.runOnMainSync(() -> cleared[0] = screen.hasWindowFocus() && !clipboard.hasPrimaryClip());
            if (!cleared[0]) SystemClock.sleep(250);
        }
        if (!cleared[0]) throw new AssertionError("The copied value did not clear while Claviger was focused.");
    }

    private void absent(Predicate<View> match) {
        driver.runOnMainSync(() -> {
            if (find(match) != null) throw new AssertionError("Unexpected vault content was displayed.");
        });
    }

    private void edit(String hint, String value) {
        Predicate<View> match = view -> view instanceof EditText
                && ((EditText)view).getHint() != null && hint.contentEquals(((EditText)view).getHint());
        waitFor(match);
        driver.runOnMainSync(() -> ((EditText)find(match)).setText(value));
    }

    private void click(String title) {
        Predicate<View> match = view -> view instanceof Button && text(title).test(view);
        waitFor(match);
        driver.runOnMainSync(() -> find(match).performClick());
    }

    private void waitFor(Predicate<View> match) {
        waitFor(match, true);
    }

    private void waitFor(Predicate<View> match, boolean present) {
        long deadline = SystemClock.elapsedRealtime() + 25_000L;
        boolean[] found = {false};
        while (SystemClock.elapsedRealtime() < deadline) {
            driver.runOnMainSync(() -> found[0] = find(match) != null);
            if (found[0] == present) return;
            SystemClock.sleep(150);
        }
        throw new AssertionError("The Claviger view did not reach the expected state.");
    }

    private View find(Predicate<View> match) {
        Activity active = screen;
        if (active == null || active.isDestroyed() || active.isFinishing()) return null;
        View view = find(active.getWindow().getDecorView(), match);
        if (view != null || Build.VERSION.SDK_INT < 29) return view;
        for (View window : WindowInspector.getGlobalWindowViews()) {
            View found = find(window, match);
            if (found != null) return found;
        }
        return null;
    }

    private static View find(View node, Predicate<View> match) {
        if (match.test(node)) return node;
        if (node instanceof ViewGroup) {
            ViewGroup group = (ViewGroup)node;
            for (int index = 0; index < group.getChildCount(); index++) {
                View found = find(group.getChildAt(index), match);
                if (found != null) return found;
            }
        }
        return null;
    }

    private static Predicate<View> text(String value) {
        return view -> view instanceof TextView && value.contentEquals(((TextView)view).getText());
    }
}
