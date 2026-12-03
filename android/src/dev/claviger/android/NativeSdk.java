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

    static Object execute(JSONObject request, Key key) throws Exception {
        byte[] input = request.toString().getBytes(StandardCharsets.UTF_8);
        byte[] reply = null;
        try {
            reply = invoke(input, key == null ? 0L : key.address);
            if (reply == null) throw new IllegalStateException("Vault engine did not respond.");
            JSONObject result = new JSONObject(new String(reply, StandardCharsets.UTF_8));
            if (!result.has("result")) throw new IllegalArgumentException("Vault engine rejected the request.");
            return result.get("result");
        } finally {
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
        try {
            byte[] result = decryptAttachment(input, ciphertext, key.address);
            if (result == null) throw new SecurityException("The attachment could not be verified.");
            return result;
        } finally {
            Arrays.fill(input, (byte)0);
        }
    }

    static AttachmentWrite.Encrypted sealAttachment(JSONObject cipher, String name, byte[] plaintext, Key key) throws Exception {
        byte[] descriptor = new JSONObject().put("cipher", cipher).put("name", name).toString().getBytes(StandardCharsets.UTF_8);
        byte[] sealed = encryptAttachment(descriptor, plaintext, key.address);
        try {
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
            Arrays.fill(descriptor, (byte)0);
            if (sealed != null) Arrays.fill(sealed, (byte)0);
        }
    }

    static final class Key implements AutoCloseable {
        private long address;
        private Key(long address) { this.address = address; }
        @Override public void close() {
            if (address != 0L) NativeSdk.close(address);
            address = 0L;
        }
    }
}
