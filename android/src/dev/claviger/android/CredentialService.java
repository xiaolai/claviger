package dev.claviger.android;

import android.app.PendingIntent;
import android.app.slice.Slice;
import android.app.slice.SliceSpec;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ApplicationInfo;
import android.credentials.ClearCredentialStateException;
import android.credentials.CreateCredentialException;
import android.credentials.Credential;
import android.credentials.GetCredentialException;
import android.graphics.drawable.Icon;
import android.net.Uri;
import android.os.CancellationSignal;
import android.os.OutcomeReceiver;
import android.service.credentials.BeginCreateCredentialRequest;
import android.service.credentials.BeginCreateCredentialResponse;
import android.service.credentials.BeginGetCredentialOption;
import android.service.credentials.BeginGetCredentialRequest;
import android.service.credentials.BeginGetCredentialResponse;
import android.service.credentials.CallingAppInfo;
import android.service.credentials.ClearCredentialStateRequest;
import android.service.credentials.CredentialEntry;
import android.service.credentials.CredentialProviderService;
import android.service.credentials.CreateEntry;
import java.net.URI;
import java.util.Collections;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

public final class CredentialService extends CredentialProviderService {
    private static final AtomicInteger requests = new AtomicInteger();
    private static final AtomicLong credentialState = new AtomicLong();
    private static final String process = UUID.randomUUID().toString();
    private static final String TRUSTED_BROWSER = "com.android.chrome";
    static final String EXPECTED_ORIGIN = "dev.claviger.android.credential.ORIGIN";
    static final String EXPECTED_TYPE = "dev.claviger.android.credential.TYPE";
    static final String PASSKEY_BINDING = "dev.claviger.android.credential.PASSKEY";
    static final String REGISTER_PASSKEY = "dev.claviger.android.credential.REGISTER";
    private static final String STATE = "dev.claviger.android.credential.STATE";
    private static final String PROCESS = "dev.claviger.android.credential.PROCESS";
    private static final String SNAPSHOT = "dev.claviger.android.credential.SNAPSHOT";
    private static final String SLICE_HINT = "androidx.credentials.provider.credentialEntry.SLICE_HINT_";

    @Override public void onBeginGetCredential(BeginGetCredentialRequest request, CancellationSignal cancellation,
                                                OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException> receiver) {
        BeginGetCredentialResponse.Builder result = new BeginGetCredentialResponse.Builder();
        URI site = origin(this, request.getCallingAppInfo());
        if (site != null && !cancellation.isCanceled()) {
            boolean passwordOffered = false;
            boolean passkeyOffered = false;
            for (BeginGetCredentialOption option : request.getBeginGetCredentialOptions()) {
                String type = option.getType();
                boolean passkey = WebsitePasskey.TYPE.equals(type);
                if (passkey ? passkeyOffered : passwordOffered || !Credential.TYPE_PASSWORD_CREDENTIAL.equals(type)) continue;
                WebsitePasskey parsed = passkey ? WebsitePasskey.parse(option.getCandidateQueryData(), site) : null;
                if (passkey && parsed == null) continue;
                Intent challenge = newChallenge(site);
                if (challenge == null || cancellation.isCanceled()) break;
                challenge.putExtra(EXPECTED_TYPE, type);
                if (passkey) challenge.putExtra(PASSKEY_BINDING, parsed.binding);
                PendingIntent open = PendingIntent.getActivity(this, requests.incrementAndGet(), challenge,
                        PendingIntent.FLAG_ONE_SHOT | PendingIntent.FLAG_MUTABLE);
                Slice.Builder entry = new Slice.Builder(Uri.EMPTY, new SliceSpec(option.getType(), 1));
                entry.addText(option.getId(), null, hint("OPTION_ID"));
                entry.addText(passkey ? "Claviger passkeys" : "Claviger", null, hint("DEDUPLICATION_ID"));
                entry.addText(passkey ? "Unlock Claviger passkeys" : "Unlock Claviger", null, hint("USER_NAME"));
                entry.addText(passkey ? "Passkeys" : "Saved passwords", null, hint("TYPE_DISPLAY_NAME"));
                entry.addText(site.toASCIIString(), null, hint("CREDENTIAL_TYPE_DISPLAY_NAME"));
                entry.addText("false", null, hint("AUTO_ALLOWED"));
                entry.addIcon(Icon.createWithResource(this, android.R.drawable.ic_lock_lock), null, hint("PROFILE_ICON"));
                entry.addAction(open, new Slice.Builder(entry).addHints(hint("PENDING_INTENT")).build(), null);
                result.addCredentialEntry(new CredentialEntry(option, entry.build()));
                if (passkey) passkeyOffered = true;
                else passwordOffered = true;
            }
        }
        receiver.onResult(result.build());
    }

    private Intent newChallenge(URI site) {
        synchronized (VaultStore.class) {
            if (!new VaultStore(this).hasSnapshot()) return null;
            return new Intent(this, CredentialPromptActivity.class)
                    .putExtra(EXPECTED_ORIGIN, site.toASCIIString())
                    .putExtra(STATE, credentialState.get())
                    .putExtra(PROCESS, process)
                    .putExtra(SNAPSHOT, VaultStore.revision());
        }
    }

    static boolean currentChallenge(Intent challenge) {
        synchronized (VaultStore.class) {
            return process.equals(challenge.getStringExtra(PROCESS)) &&
                    challenge.getLongExtra(STATE, -1) == credentialState.get() &&
                    challenge.getLongExtra(SNAPSHOT, -1) == VaultStore.revision();
        }
    }

    @Override public void onBeginCreateCredential(BeginCreateCredentialRequest request, CancellationSignal cancellation,
                                                   OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException> receiver) {
        BeginCreateCredentialResponse.Builder result = new BeginCreateCredentialResponse.Builder();
        if (VaultWriteMode.ENABLED && WebsitePasskey.TYPE.equals(request.getType()) && !cancellation.isCanceled()) {
            URI site = origin(this, request.getCallingAppInfo());
            WebsitePasskeyRegistration parsed = WebsitePasskeyRegistration.parse(request.getData(), site);
            Intent challenge = parsed == null ? null : newChallenge(site);
            if (challenge != null && !cancellation.isCanceled()) {
                challenge.putExtra(REGISTER_PASSKEY, true).putExtra(PASSKEY_BINDING, parsed.binding);
                PendingIntent open = PendingIntent.getActivity(this, requests.incrementAndGet(), challenge,
                        PendingIntent.FLAG_ONE_SHOT | PendingIntent.FLAG_MUTABLE);
                String prefix = "androidx.credentials.provider.createEntry.SLICE_HINT_";
                Slice.Builder entry = new Slice.Builder(Uri.EMPTY, new SliceSpec("type", 1));
                entry.addText("Claviger vault", null, Collections.singletonList(prefix + "USER_PROVIDER_ACCOUNT_NAME"));
                entry.addIcon(Icon.createWithResource(this, android.R.drawable.ic_lock_lock), null,
                        Collections.singletonList(prefix + "PROFILE_ICON"));
                entry.addAction(open, new Slice.Builder(entry).addHints(Collections.singletonList(prefix + "PENDING_INTENT")).build(), null);
                entry.addText("false", null, Collections.singletonList(prefix + "AUTO_SELECT_ALLOWED"));
                result.addCreateEntry(new CreateEntry(entry.build()));
            }
        }
        receiver.onResult(result.build());
    }

    @Override public void onClearCredentialState(ClearCredentialStateRequest request, CancellationSignal cancellation,
                                                  OutcomeReceiver<Void, ClearCredentialStateException> receiver) {
        synchronized (VaultStore.class) {
            credentialState.incrementAndGet();
        }
        receiver.onResult(null);
    }

    static URI origin(Context context, CallingAppInfo caller) {
        if (caller == null) return null;
        if (VaultBuild.isFixtureCredentialCaller(context, caller.getPackageName(), caller.getOrigin())) {
            return CredentialMatch.origin(caller.getOrigin());
        }
        if (!TRUSTED_BROWSER.equals(caller.getPackageName())) return null;
        try {
            ApplicationInfo installed = context.getPackageManager().getApplicationInfo(TRUSTED_BROWSER, 0);
            // The factory app and signed updates preserve the Android system-browser identity.
            if ((installed.flags & (ApplicationInfo.FLAG_SYSTEM | ApplicationInfo.FLAG_UPDATED_SYSTEM_APP)) == 0) return null;
            return CredentialMatch.origin(caller.getOrigin());
        } catch (android.content.pm.PackageManager.NameNotFoundException error) {
            return null;
        }
    }

    private static List<String> hint(String name) {
        return Collections.singletonList(SLICE_HINT + name);
    }
}
