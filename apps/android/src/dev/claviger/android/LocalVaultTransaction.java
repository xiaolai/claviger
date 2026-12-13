package dev.claviger.android;

import java.util.function.BooleanSupplier;
import org.json.JSONObject;

/** Serializes local read/modify/validate/commit with the store's other writers. */
final class LocalVaultTransaction {
    @FunctionalInterface interface Read { JSONObject read() throws Exception; }
    @FunctionalInterface interface Write { void write(JSONObject snapshot) throws Exception; }
    @FunctionalInterface interface Mutation { JSONObject apply(JSONObject latest) throws Exception; }

    private LocalVaultTransaction() {}

    static JSONObject update(Object lock, JSONObject opened, BooleanSupplier current,
                             Read read, Write write, Mutation mutation) throws Exception {
        synchronized (lock) {
            requireCurrent(current);
            LocalVaultImport.requireWritableSnapshot(opened);
            JSONObject latest = read.read();
            requireSameLocalVault(opened, latest);
            LocalVaultImport.requireWritableSnapshot(latest);
            JSONObject updated = mutation.apply(new JSONObject(latest.toString()));
            requireSameLocalVault(latest, updated);
            LocalVaultImport.requireWritableSnapshot(updated);
            LocalVaultImport.requireLocalExportableSize(updated);
            requireCurrent(current);
            write.write(updated);
            return updated;
        }
    }

    private static void requireCurrent(BooleanSupplier current) {
        if (!current.getAsBoolean()) throw new IllegalStateException("The vault or selection changed. Try again.");
    }

    static boolean isSameLocalVault(JSONObject opened, JSONObject latest) {
        if (opened == null || latest == null) return false;
        try {
            requireSameLocalVault(opened, latest);
            return true;
        } catch (Exception ignored) {
            return false;
        }
    }

    private static void requireSameLocalVault(JSONObject opened, JSONObject latest) throws Exception {
        if (latest == null || !VaultClient.isLocalOrigin(opened.getString("server"))) {
            throw new SecurityException("The local vault is no longer open. Reopen it before saving.");
        }
        // Bind use of the session key to the enrolled vault, not merely to local://vault.
        for (String field : new String[] {"server", "account", "email", "wrappedKey", "localSaltHex"}) {
            if (!opened.optString(field).equals(latest.optString(field))) {
                throw new SecurityException("The local vault changed. Reopen it before saving.");
            }
        }
        JSONObject openedKdf = opened.getJSONObject("kdf");
        JSONObject latestKdf = latest.getJSONObject("kdf");
        for (String field : new String[] {"type", "iterations", "memory", "parallelism"}) {
            if (!openedKdf.optString(field).equals(latestKdf.optString(field))) {
                throw new SecurityException("The local vault key settings changed. Reopen it before saving.");
            }
        }
    }
}
