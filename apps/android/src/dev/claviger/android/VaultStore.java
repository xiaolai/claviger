package dev.claviger.android;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.system.Os;
import android.system.OsConstants;
import android.util.AtomicFile;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.File;
import java.io.FileDescriptor;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.BooleanSupplier;
import java.util.function.LongSupplier;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

final class VaultStore {
    private static final String KEY_ALIAS = "claviger.offline.vault.v1";
    private static final String CREATE_KEY_ALIAS = "claviger.item.create.v1";
    private static final byte[] DOMAIN = "claviger android snapshot v1".getBytes(StandardCharsets.UTF_8);
    private static final ExecutorService MIRROR_EXECUTOR = Executors.newSingleThreadExecutor(runnable -> {
        Thread thread = new Thread(runnable, "claviger-local-mirror");
        thread.setDaemon(true);
        return thread;
    });
    private static long revision;
    private static long resetEpoch;

    static final class SnapshotState {
        final JSONObject snapshot;
        final long revision;
        final long resetEpoch;

        SnapshotState(JSONObject snapshot, long revision, long resetEpoch) {
            this.snapshot = snapshot;
            this.revision = revision;
            this.resetEpoch = resetEpoch;
        }
    }

    static final class LocalCommitResult {
        final JSONObject snapshot;
        final long revision;

        LocalCommitResult(JSONObject snapshot, long revision) {
            this.snapshot = snapshot;
            this.revision = revision;
        }
    }
    private final AtomicFile snapshot;
    private final AtomicFile deviceFile;
    private final File directory;

    VaultStore(Context context) {
        directory = context.getNoBackupFilesDir();
        snapshot = new AtomicFile(new File(directory, "snapshot.v1"));
        deviceFile = new AtomicFile(new File(directory, "device.v1"));
    }

    UUID device() throws Exception {
        if (deviceFile.getBaseFile().exists()) {
            return UUID.fromString(new String(deviceFile.readFully(), StandardCharsets.UTF_8));
        }
        UUID device = UUID.randomUUID();
        write(deviceFile, device.toString().getBytes(StandardCharsets.UTF_8));
        return device;
    }

    static synchronized long revision() { return revision; }

    static synchronized long resetEpoch() { return resetEpoch; }

    boolean hasSnapshot() { return snapshot.getBaseFile().exists(); }

    JSONObject read() throws Exception {
        synchronized (VaultStore.class) {
            if (!hasSnapshot()) return null;
            return readSealed(snapshot, KEY_ALIAS, DOMAIN);
        }
    }

    SnapshotState readWithState() throws Exception {
        synchronized (VaultStore.class) {
            JSONObject current = hasSnapshot() ? readSealed(snapshot, KEY_ALIAS, DOMAIN) : null;
            return new SnapshotState(current, revision, resetEpoch);
        }
    }

    private JSONObject readSealed(AtomicFile file, String alias, byte[] domain) throws Exception {
        byte[] bytes = file.readFully();
        if (bytes.length < 29 || bytes[0] != 1) throw new SecurityException("Invalid encrypted vault state.");
        ByteBuffer wire = (ByteBuffer) ByteBuffer.wrap(bytes).position(1);
        byte[] iv = new byte[12];
        wire.get(iv);
        SecretKey key = key(alias, false);
        if (key == null) throw new SecurityException("The device cannot open this vault state.");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(128, iv));
        cipher.updateAAD(domain);
        byte[] plain = cipher.doFinal(bytes, wire.position(), wire.remaining());
        try {
            return new JSONObject(new String(plain, StandardCharsets.UTF_8));
        } finally {
            Arrays.fill(plain, (byte)0);
        }
    }

    void save(JSONObject value) throws Exception {
        saveAndReturnRevision(value);
    }

    long saveAndReturnRevision(JSONObject value) throws Exception {
        synchronized (VaultStore.class) {
            LocalVaultImport.requireWritableSnapshot(value);
            writeSealed(snapshot, KEY_ALIAS, DOMAIN, value);
            ++revision;
            return revision;
        }
    }

    JSONObject updateLocal(JSONObject opened, BooleanSupplier current, LocalVaultTransaction.Mutation mutation)
            throws Exception {
        return updateLocalWithRevision(opened, current, mutation).snapshot;
    }

    LocalCommitResult updateLocalWithRevision(
            JSONObject opened,
            BooleanSupplier current,
            LocalVaultTransaction.Mutation mutation
    ) throws Exception {
        // Use the same process-wide lock as enrollment, sign-out and other snapshot writes,
        // and capture the committed revision atomically before releasing VaultStore.class.
        return commitWithAtomicRevision(
                VaultStore.class,
                opened,
                current,
                this::read,
                this::save,
                VaultStore::revision,
                mutation);
    }

    static LocalCommitResult commitWithAtomicRevision(
            Object lock,
            JSONObject opened,
            BooleanSupplier current,
            LocalVaultTransaction.Read read,
            LocalVaultTransaction.Write write,
            LongSupplier revisionReader,
            LocalVaultTransaction.Mutation mutation
    ) throws Exception {
        synchronized (lock) {
            JSONObject committed = LocalVaultTransaction.update(lock, opened, current, read, write, mutation);
            return new LocalCommitResult(committed, revisionReader.getAsLong());
        }
    }

    void mirrorLocalEnvelopeBestEffortAsync(JSONObject committed, char[] passwordChars) {
        if (committed == null || passwordChars == null || passwordChars.length == 0
                || LocalVaultImport.requiresKeyfile(committed)) {
            return;
        }
        final String serialized;
        try {
            serialized = committed.toString();
        } catch (Exception ignored) {
            return;
        }
        mirrorLocalEnvelopeBestEffortAsync(serialized, passwordChars);
    }

    void mirrorLocalEnvelopeBestEffortAsync(String committedJson, char[] passwordChars) {
        if (committedJson == null || committedJson.isEmpty()
                || passwordChars == null || passwordChars.length == 0) {
            return;
        }
        final char[] passwordCopy = Arrays.copyOf(passwordChars, passwordChars.length);
        try {
            MIRROR_EXECUTOR.execute(() -> {
                try {
                    mirrorLocalEnvelopeBestEffort(new JSONObject(committedJson), new String(passwordCopy));
                } catch (Exception ignored) {
                    // Best-effort mirror; snapshot.v1 is authoritative.
                } finally {
                    Arrays.fill(passwordCopy, '\0');
                }
            });
        } catch (Exception ignored) {
            Arrays.fill(passwordCopy, '\0');
        }
    }

    void mirrorLocalEnvelopeBestEffort(JSONObject committed, String password) {
        if (password == null || password.isEmpty() || LocalVaultImport.requiresKeyfile(committed)) return;
        try {
            // Derivation is expensive. Don't hold the snapshot write lock while sealing.
            byte[] sealed = LocalVaultMutationSupport.INSTANCE.sealSnapshotBytes(
                    committed,
                    password,
                    LocalVaultImport.INSTANCE::deriveLocalKeysViaNativeSdk,
                    LocalVaultMutationSupport.INSTANCE::rewrapLocalKeyViaNativeSdk);
            synchronized (VaultStore.class) {
                JSONObject latest = read();
                if (latest != null && latest.toString().equals(committed.toString())) {
                    LocalVaultImport.INSTANCE.writeEnvelopeAtomic0600(localEnvelopeFile(), sealed);
                }
            }
        } catch (Exception ignored) {
            // The encrypted Android Keystore snapshot is authoritative.
        }
    }

    void clear() {
        synchronized (VaultStore.class) {
            snapshot.delete();
            deleteLocalEnvelopeFiles();
            ++revision;
            ++resetEpoch;
        }
    }

    private void deleteLocalEnvelopeFiles() {
        File envelope = localEnvelopeFile();
        String baseName = envelope.getName();
        envelope.delete();
        new File(directory, baseName + ".tmp").delete();
        String hiddenPrefix = "." + baseName + ".";
        File[] temps = directory.listFiles((folder, name) ->
                name.startsWith(hiddenPrefix) && name.endsWith(".tmp"));
        if (temps != null) {
            for (File temp : temps) {
                temp.delete();
            }
        }
    }

    private void writeSealed(AtomicFile file, String alias, byte[] domain, JSONObject value) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key(alias, true));
        cipher.updateAAD(domain);
        byte[] iv = cipher.getIV();
        if (iv.length != 12) throw new SecurityException("Invalid vault nonce.");
        byte[] plain = value.toString().getBytes(StandardCharsets.UTF_8);
        byte[] encrypted;
        try {
            encrypted = cipher.doFinal(plain);
        } finally {
            Arrays.fill(plain, (byte)0);
        }
        byte[] payload = ByteBuffer.allocate(1 + iv.length + encrypted.length)
                .put((byte)1).put(iv).put(encrypted).array();
        write(file, payload);
    }

    private static byte[] attachmentScope(VaultClient.Session session) {
        return ("claviger android attachment v1\n" + session.snapshot.optString("server") + "\n" +
                session.snapshot.optString("account")).getBytes(StandardCharsets.UTF_8);
    }

    private AtomicFile attachmentFile(VaultClient.Session session) {
        return scopedFile("attachment-change-", attachmentScope(session));
    }

    boolean hasPendingAttachment(VaultClient.Session session) {
        return attachmentFile(session).getBaseFile().exists();
    }

    AttachmentWrite.Entry readPendingAttachment(VaultClient.Session session, NativeSdk.Key key) throws Exception {
        synchronized (VaultStore.class) {
            AtomicFile file = attachmentFile(session);
            if (!file.getBaseFile().exists()) return null;
            try (FileInputStream raw = file.openRead(); java.io.DataInputStream stream = new java.io.DataInputStream(raw)) {
                long total = raw.getChannel().size();
                if (total < 5 || total > VaultAttachment.LIMIT + 16_384L) throw new SecurityException("Invalid attachment recovery.");
                int size = stream.readInt();
                if (size < 1 || size > 16_380 || total < size + 4L) throw new SecurityException("Invalid attachment recovery.");
                byte[] header = new byte[size];
                stream.readFully(header);
                String plain = (String)NativeSdk.execute(new JSONObject().put("op", "open-attachment-recovery")
                    .put("body", new String(header, StandardCharsets.UTF_8)), key);
                JSONObject entry = new JSONObject(plain);
                byte[] bytes = new byte[(int)(total - size - 4)];
                stream.readFully(bytes);
                if (stream.read() != -1) throw new SecurityException("Invalid attachment recovery.");
                return new AttachmentWrite.Entry(entry, bytes);
            }
        }
    }

    void retainAttachment(VaultClient.Session session, AttachmentWrite.Entry entry, NativeSdk.Key key, BooleanSupplier current) throws Exception {
        synchronized (VaultStore.class) {
            VaultAttachment.requireCurrent(current);
            if (hasPendingAttachment(session)) throw new IllegalStateException("Resolve the pending attachment change first.");
            String sealed = (String)NativeSdk.execute(new JSONObject().put("op", "seal-attachment-recovery")
                .put("body", entry.plan.toString()), key);
            byte[] header = sealed.getBytes(StandardCharsets.UTF_8);
            if (header.length > 16_380 || entry.bytes.length > VaultAttachment.LIMIT) throw new SecurityException("Invalid attachment recovery.");
            AtomicFile file = attachmentFile(session);
            FileOutputStream raw = file.startWrite();
            try {
                java.io.DataOutputStream stream = new java.io.DataOutputStream(raw);
                stream.writeInt(header.length);
                stream.write(header);
                stream.write(entry.bytes);
                file.finishWrite(raw);
            } catch (Exception error) {
                file.failWrite(raw);
                throw error;
            }
        }
    }

    void discardPendingAttachment(VaultClient.Session session) {
        synchronized (VaultStore.class) { attachmentFile(session).delete(); }
    }

    boolean hasPendingCreate(VaultClient.Session session) {
        return createFile(session).getBaseFile().exists();
    }

    JSONObject readPendingCreate(VaultClient.Session session) throws Exception {
        synchronized (VaultStore.class) {
            if (!hasPendingCreate(session)) return null;
            return readSealed(createFile(session), CREATE_KEY_ALIAS, createScope(session));
        }
    }

    void savePendingCreate(VaultClient.Session session, JSONObject request) throws Exception {
        synchronized (VaultStore.class) {
            if (hasPendingCreate(session)) throw new IllegalStateException("Resolve the pending save before creating another item.");
            writeSealed(createFile(session), CREATE_KEY_ALIAS, createScope(session), request);
        }
    }

    void clearPendingCreate(VaultClient.Session session, String operation) throws Exception {
        synchronized (VaultStore.class) {
            JSONObject record = readPendingCreate(session);
            if (record != null && operation.equals(record.getString("operation"))) createFile(session).delete();
        }
    }

    private static byte[] createScope(VaultClient.Session session) {
        return ("claviger android create v1\n" + session.snapshot.optString("server") + "\n" +
                session.snapshot.optString("account")).getBytes(StandardCharsets.UTF_8);
    }

    private AtomicFile createFile(VaultClient.Session session) {
        return scopedFile("create-", createScope(session));
    }

    File localEnvelopeFile() {
        return new File(directory, "local-vault.claviger");
    }

    void clearPendingPasskey(VaultClient.Session session, WebsitePasskeyRegistration request) {
        synchronized (VaultStore.class) {
            try {
                byte[] scope = passkeyScope(session, request);
                scopedFile("passkey-registration-", scope).delete();
            } catch (Exception ignored) {
                // Best-effort cleanup of completed staging file.
            }
        }
    }

    JSONObject pendingPasskey(VaultClient.Session session, WebsitePasskeyRegistration request) throws Exception {
        synchronized (VaultStore.class) {
            byte[] scope = passkeyScope(session, request);
            AtomicFile file = scopedFile("passkey-registration-", scope);
            if (!file.getBaseFile().exists()) return null;
            return readSealed(file, KEY_ALIAS, scope);
        }
    }

    JSONObject stagePasskey(VaultClient.Session session, WebsitePasskeyRegistration request,
                           JSONObject entry, BooleanSupplier current) throws Exception {
        synchronized (VaultStore.class) {
            VaultAttachment.requireCurrent(current);
            LocalVaultImport.requireWritableSnapshot(session.snapshot);
            JSONObject pending = pendingPasskey(session, request);
            if (pending != null) return pending;
            byte[] scope = passkeyScope(session, request);
            AtomicFile file = scopedFile("passkey-registration-", scope);
            try {
                writeSealed(file, KEY_ALIAS, scope, entry);
                if (!entry.toString().equals(readSealed(file, KEY_ALIAS, scope).toString())) {
                    throw new SecurityException("Unable to save the pending passkey.");
                }
                syncPath(file.getBaseFile());
                syncPath(directory);
            } catch (Exception error) {
                file.delete();
                throw error;
            }
            return entry;
        }
    }

    private static void syncPath(File path) throws Exception {
        FileDescriptor descriptor = Os.open(path.getPath(), OsConstants.O_RDONLY, 0);
        try {
            Os.fsync(descriptor);
        } finally {
            Os.close(descriptor);
        }
    }

    private static byte[] passkeyScope(VaultClient.Session session, WebsitePasskeyRegistration request) throws Exception {
        return new JSONArray().put("claviger android passkey registration v1")
                .put(session.snapshot.getString("server")).put(session.snapshot.getString("account"))
                .put(request.origin.toASCIIString()).put(request.binding).toString().getBytes(StandardCharsets.UTF_8);
    }

    private AtomicFile scopedFile(String prefix, byte[] scope) {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(scope);
            String name = android.util.Base64.encodeToString(hash, android.util.Base64.URL_SAFE |
                    android.util.Base64.NO_PADDING | android.util.Base64.NO_WRAP);
            return new AtomicFile(new File(directory, prefix + name + ".v1"));
        } catch (java.security.NoSuchAlgorithmException error) { throw new AssertionError(error); }
    }

    void discard() throws Exception {
        synchronized (VaultStore.class) {
            // Remove the only decryption key before deleting the ciphertext.
            keyStore().deleteEntry(KEY_ALIAS);
            snapshot.delete();
            deleteLocalEnvelopeFiles();
            File[] passkeys = directory.listFiles((folder, name) -> name.startsWith("passkey-registration-"));
            if (passkeys != null) for (File passkey : passkeys) passkey.delete();
            ++revision;
            ++resetEpoch;
        }
    }

    private static void write(AtomicFile file, byte[] data) throws Exception {
        FileOutputStream stream = file.startWrite();
        try {
            stream.write(data);
            file.finishWrite(stream);
        } catch (Exception error) {
            file.failWrite(stream);
            throw error;
        }
        // Android AtomicFile.finishWrite() logs rename failure without throwing; verify the
        // committed base file actually matches the bytes written so callers fail closed.
        if (!Arrays.equals(file.readFully(), data)) {
            throw new java.io.IOException("Atomic snapshot commit failed.");
        }
    }

    private static KeyStore keyStore() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        return store;
    }

    private static SecretKey key(String alias, boolean create) throws Exception {
        SecretKey key = (SecretKey)keyStore().getKey(alias, null);
        if (key != null || !create) return key;
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(alias,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setKeySize(256)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setRandomizedEncryptionRequired(true)
                .build());
        return generator.generateKey();
    }
}
