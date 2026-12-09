package dev.claviger.android;

import android.content.Context;

final class VaultBuild {
    static VaultClient client(Context context) { return new VaultClient(null); }
    static boolean isFixtureCredentialCaller(Context context, String caller, String origin) { return false; }
}
