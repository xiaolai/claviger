package dev.claviger.android;

import org.json.JSONObject;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

final class NativeSdk {
    static { System.loadLibrary("claviger"); }

    private static native byte[] invoke(byte[] input, long key);
    private static native byte[] encryptAttachment(byte[] metadata, byte[] contents, long key);
    private static native byte[] decryptAttachment(byte[] metadata, byte[] contents, long key);
    private static native long open(byte[] input);
    private static native void close(long key);

    private static native long searchCreate();
    private static native boolean searchRebuild(long handle, byte[] itemsJson);
    private static native boolean searchUpsert(long handle, byte[] itemJson);
    private static native boolean searchRemove(long handle, byte[] itemIdBytes);
    private static native byte[] searchQuery(long handle, byte[] requestJson);
    private static native boolean searchRecordUse(long handle, byte[] payloadJson);
    private static native byte[] searchExportFrecency(long handle);
    private static native boolean searchImportFrecency(long handle, byte[] frecencyJson);
    private static native void searchFreeAndZeroize(long handle);

    private static native byte[] importPreview(byte[] data, byte[] format);
    private static native byte[] importParse(byte[] data, byte[] format);
    private static native byte[] importRequest(byte[] requestJson);

    static SearchHandle openSearchIndex() {
        long handle = searchCreate();
        if (handle == 0L) throw new IllegalStateException("Unable to allocate native search index.");
        return new SearchHandle(handle);
    }

    static JSONObject importPreviewRequest(JSONObject request) throws Exception {
        byte[] input = request.toString().getBytes(StandardCharsets.UTF_8);
        byte[] reply = null;
        try {
            reply = importRequest(input);
            if (reply == null) throw new IllegalStateException("Import engine did not respond.");
            JSONObject parsed = new JSONObject(new String(reply, StandardCharsets.UTF_8));
            if (parsed.has("result")) return parsed.getJSONObject("result");
            String code = parsed.optString("error", "invalid_payload");
            String msg = parsed.optString("message", code);
            throw new IllegalArgumentException(code + ": " + msg);
        } finally {
            Arrays.fill(input, (byte) 0);
            if (reply != null) Arrays.fill(reply, (byte) 0);
        }
    }

    static JSONObject prepareEncryptedImportBatch(JSONObject request, Key key) throws Exception {
        JSONObject envelope = new JSONObject(request.toString()).put("op", "import-encrypt-batch");
        Object result = execute(envelope, key);
        if (!(result instanceof JSONObject)) {
            throw new IllegalStateException("Import batch engine returned an invalid payload.");
        }
        return (JSONObject) result;
    }

    static Object execute(JSONObject request, Key key) throws Exception {
        byte[] input = request.toString().getBytes(StandardCharsets.UTF_8);
        byte[] reply = null;
        long ptr = key == null ? 0L : key.borrow();
        try {
            reply = invoke(input, ptr);
            if (reply == null) throw new IllegalStateException("Vault engine did not respond.");
            JSONObject result = new JSONObject(new String(reply, StandardCharsets.UTF_8));
            if (!result.has("result")) throw new IllegalArgumentException("Vault engine rejected the request.");
            return result.get("result");
        } finally {
            if (key != null) key.release();
            Arrays.fill(input, (byte)0);
            if (reply != null) Arrays.fill(reply, (byte)0);
        }
    }

    static Key unlock(JSONObject request) throws Exception {
        byte[] input = request.toString().getBytes(StandardCharsets.UTF_8);
        try {
            long address = open(input);
            if (address == 0L) throw new IllegalArgumentException("Unable to unlock this vault.");
            return new Key(address);
        } finally {
            Arrays.fill(input, (byte)0);
        }
    }

    static byte[] openAttachment(JSONObject request, byte[] ciphertext, Key key) {
        byte[] input = request.toString().getBytes(StandardCharsets.UTF_8);
        long ptr = key.borrow();
        try {
            byte[] result = decryptAttachment(input, ciphertext, ptr);
            if (result == null) throw new SecurityException("The attachment could not be verified.");
            return result;
        } finally {
            key.release();
            Arrays.fill(input, (byte)0);
        }
    }

    static AttachmentWrite.Encrypted sealAttachment(JSONObject cipher, String name, byte[] plaintext, Key key) throws Exception {
        byte[] descriptor = new JSONObject().put("cipher", cipher).put("name", name).toString().getBytes(StandardCharsets.UTF_8);
        long ptr = key.borrow();
        byte[] sealed = null;
        try {
            sealed = encryptAttachment(descriptor, plaintext, ptr);
            if (sealed == null || sealed.length <= 4) throw new IllegalArgumentException("The file could not be encrypted.");
            ByteBuffer frame = ByteBuffer.wrap(sealed);
            int limit = frame.getInt();
            if (limit < 1 || limit > 8192 || frame.remaining() <= limit) throw new SecurityException("Invalid vault engine response.");
            byte[] metadata = new byte[limit];
            frame.get(metadata);
            JSONObject fields = new JSONObject(new String(metadata, StandardCharsets.UTF_8));
            byte[] contents = new byte[frame.remaining()];
            frame.get(contents);
            return new AttachmentWrite.Encrypted(fields.getString("fileName"), fields.getString("key"), contents);
        } finally {
            key.release();
            Arrays.fill(descriptor, (byte)0);
            if (sealed != null) Arrays.fill(sealed, (byte)0);
        }
    }

    /**
     * Reference-counted lifetime guard for the native VaultKey pointer so concurrent
     * lock/signOut calls cannot free the native allocation while an in-flight JNI call uses it.
     */
    static final class Key implements AutoCloseable {
        private final Object lock = new Object();
        private long address;
        private int activeCalls;
        private boolean closing;

        private Key(long address) { this.address = address; }

        long borrow() {
            synchronized (lock) {
                if (closing || address == 0L) {
                    throw new IllegalStateException("The vault session was closed.");
                }
                activeCalls += 1;
                return address;
            }
        }

        void release() {
            long toFree = 0L;
            synchronized (lock) {
                if (activeCalls > 0) activeCalls -= 1;
                if (closing && activeCalls == 0 && address != 0L) {
                    toFree = address;
                    address = 0L;
                }
            }
            if (toFree != 0L) NativeSdk.close(toFree);
        }

        @Override public void close() {
            long toFree = 0L;
            synchronized (lock) {
                closing = true;
                if (activeCalls == 0 && address != 0L) {
                    toFree = address;
                    address = 0L;
                }
            }
            if (toFree != 0L) NativeSdk.close(toFree);
        }
    }

    /**
     * Thread-safe, zeroizing lifetime guard around a native Rust `claviger-search` RAM index.
     */
    static final class SearchHandle implements AutoCloseable {
        private final Object lock = new Object();
        private long address;

        private SearchHandle(long address) {
            this.address = address;
        }

        boolean rebuild(String itemsJson) {
            byte[] input = itemsJson.getBytes(StandardCharsets.UTF_8);
            try {
                synchronized (lock) {
                    if (address == 0L) return false;
                    return searchRebuild(address, input);
                }
            } finally {
                Arrays.fill(input, (byte) 0);
            }
        }

        boolean upsert(String itemJson) {
            byte[] input = itemJson.getBytes(StandardCharsets.UTF_8);
            try {
                synchronized (lock) {
                    if (address == 0L) return false;
                    return searchUpsert(address, input);
                }
            } finally {
                Arrays.fill(input, (byte) 0);
            }
        }

        boolean remove(String itemId) {
            byte[] input = itemId.getBytes(StandardCharsets.UTF_8);
            synchronized (lock) {
                if (address == 0L) return false;
                return searchRemove(address, input);
            }
        }

        String query(String requestJson) {
            byte[] input = requestJson.getBytes(StandardCharsets.UTF_8);
            byte[] reply = null;
            try {
                synchronized (lock) {
                    if (address == 0L) return null;
                    reply = searchQuery(address, input);
                }
                if (reply == null) return null;
                return new String(reply, StandardCharsets.UTF_8);
            } finally {
                Arrays.fill(input, (byte) 0);
                if (reply != null) Arrays.fill(reply, (byte) 0);
            }
        }

        boolean recordUse(String payloadJson) {
            byte[] input = payloadJson.getBytes(StandardCharsets.UTF_8);
            try {
                synchronized (lock) {
                    if (address == 0L) return false;
                    return searchRecordUse(address, input);
                }
            } finally {
                Arrays.fill(input, (byte) 0);
            }
        }

        String exportFrecency() {
            byte[] reply = null;
            try {
                synchronized (lock) {
                    if (address == 0L) return null;
                    reply = searchExportFrecency(address);
                }
                if (reply == null) return null;
                return new String(reply, StandardCharsets.UTF_8);
            } finally {
                if (reply != null) Arrays.fill(reply, (byte) 0);
            }
        }

        boolean importFrecency(String frecencyJson) {
            byte[] input = frecencyJson.getBytes(StandardCharsets.UTF_8);
            try {
                synchronized (lock) {
                    if (address == 0L) return false;
                    return searchImportFrecency(address, input);
                }
            } finally {
                Arrays.fill(input, (byte) 0);
            }
        }

        @Override public void close() {
            long toFree;
            synchronized (lock) {
                toFree = address;
                address = 0L;
            }
            if (toFree != 0L) {
                searchFreeAndZeroize(toFree);
            }
        }
    }
}
