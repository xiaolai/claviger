package dev.claviger.android;

import android.content.ContentResolver;
import android.database.Cursor;
import android.net.Uri;
import android.provider.OpenableColumns;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Locale;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import org.json.JSONObject;

final class AttachmentWrite {
    private static final int MAX_PLAINTEXT = (VaultAttachment.LIMIT - 49) / 16 * 16 - 1;

    static final class Encrypted {
        final String filename;
        final String wrappedKey;
        final byte[] bytes;

        Encrypted(String filename, String wrappedKey, byte[] bytes) {
            this.filename = filename;
            this.wrappedKey = wrappedKey;
            this.bytes = bytes;
        }
    }

    static final class Source {
        final String filename;
        final byte[] bytes;

        Source(String filename, byte[] bytes) {
            this.filename = filename;
            this.bytes = bytes;
        }
    }

    private static final class PlainBuffer extends ByteArrayOutputStream {
        void wipe() { Arrays.fill(buf, (byte)0); }
    }

    static Source readSource(ContentResolver resolver, Uri uri, BooleanSupplier current) throws Exception {
        if (uri == null || !"content".equals(uri.getScheme())) throw new IllegalArgumentException("Select a file in Files.");
        String name;
        try (Cursor metadata = resolver.query(uri, new String[] {OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE}, null, null, null)) {
            if (metadata == null || !metadata.moveToFirst()) throw new IllegalArgumentException("The selected file is unavailable.");
            name = metadata.getString(metadata.getColumnIndexOrThrow(OpenableColumns.DISPLAY_NAME));
            int size = metadata.getColumnIndex(OpenableColumns.SIZE);
            if (size >= 0 && !metadata.isNull(size) && metadata.getLong(size) > MAX_PLAINTEXT) {
                throw new IllegalArgumentException("Choose a file that fits the 16 MiB encrypted limit.");
            }
        }
        if (name == null || !VaultAttachment.validName(name)) throw new IllegalArgumentException("Choose a file with a valid name.");
        PlainBuffer result = new PlainBuffer();
        byte[] chunk = new byte[16 * 1024];
        try (InputStream input = resolver.openInputStream(uri)) {
            if (input == null) throw new IllegalArgumentException("The selected file could not be opened.");
            for (int read; (read = input.read(chunk)) != -1; ) {
                VaultAttachment.requireCurrent(current);
                if (read > MAX_PLAINTEXT - result.size()) throw new IllegalArgumentException("Choose a file that fits the 16 MiB encrypted limit.");
                result.write(chunk, 0, read);
            }
            return new Source(name, result.toByteArray());
        } finally {
            result.wipe();
            Arrays.fill(chunk, (byte)0);
        }
    }

    static String digest(byte[] bytes) throws Exception {
        StringBuilder hex = new StringBuilder(64);
        for (byte value : MessageDigest.getInstance("SHA-256").digest(bytes)) {
            hex.append(String.format(Locale.ROOT, "%02x", value & 255));
        }
        return hex.toString();
    }

    static final class Entry {
        final JSONObject plan;
        final byte[] bytes;
        Entry(JSONObject plan, byte[] bytes) { this.plan = plan; this.bytes = bytes; }
        boolean removal() { return plan.has("removal"); }
    }

    static final class Packet {
        final byte[] prefix;
        final byte[] bytes;
        final byte[] suffix;
        final String mediaType;

        Packet(byte[] prefix, byte[] bytes, byte[] suffix, String mediaType) {
            this.prefix = prefix;
            this.bytes = bytes;
            this.suffix = suffix;
            this.mediaType = mediaType;
        }

        int size() { return prefix.length + bytes.length + suffix.length; }

        void send(OutputStream stream) throws Exception {
            stream.write(prefix);
            stream.write(bytes);
            stream.write(suffix);
        }
    }

    static Packet packet(Entry entry) throws Exception {
        JSONObject request = entry.plan.getJSONObject("request");
        if (entry.removal()) {
            if (entry.bytes.length != 0 || entry.plan.has("upload")) throw new SecurityException("Invalid attachment recovery.");
            return new Packet(request.toString().getBytes(StandardCharsets.UTF_8), new byte[0], new byte[0], "application/json");
        }
        JSONObject upload = new JSONObject(entry.plan.getJSONObject("upload").toString());
        if (entry.bytes.length < 65 || entry.bytes.length > VaultAttachment.LIMIT || entry.bytes[0] != 2 ||
                !digest(entry.bytes).equals(upload.getString("sha256"))) {
            throw new SecurityException("The encrypted attachment recovery file could not be verified.");
        }
        upload.put("request", request);
        String boundary = "Claviger-" + UUID.randomUUID();
        String header = "--" + boundary + "\r\nContent-Disposition: form-data; name=\"metadata\"\r\n\r\n" +
                upload + "\r\n--" + boundary + "\r\nContent-Disposition: form-data; name=\"data\"; filename=\"sealed.bin\"\r\n" +
                "Content-Type: application/octet-stream\r\n\r\n";
        return new Packet(header.getBytes(StandardCharsets.UTF_8), entry.bytes,
                ("\r\n--" + boundary + "--\r\n").getBytes(StandardCharsets.UTF_8),
                "multipart/form-data; boundary=" + boundary);
    }

    private AttachmentWrite() {}
}
