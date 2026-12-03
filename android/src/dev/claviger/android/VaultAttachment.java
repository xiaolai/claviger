package dev.claviger.android;

import android.content.ContentResolver;
import android.content.ContentValues;
import android.content.Context;
import android.net.Uri;
import android.os.Build;
import android.provider.MediaStore;
import java.io.IOException;
import java.io.OutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Objects;
import java.util.UUID;
import java.util.function.BooleanSupplier;
import org.json.JSONObject;

final class VaultAttachment {
    static final int LIMIT = 16 * 1024 * 1024;

    static boolean validId(String id) { return id.matches("[a-f0-9]{20}"); }

    static boolean validName(String name) {
        return !name.trim().isEmpty() && !name.startsWith(".") &&
                name.getBytes(StandardCharsets.UTF_8).length <= 255 &&
                name.codePoints().noneMatch(c -> c == '/' || c == '\\' || c == ':' || Character.isISOControl(c));
    }

    static URI location(URI origin, UUID item, String attachment, String value) {
        String prefix = origin.toASCIIString() + "/attachments/" + item + "/" + attachment + "?token=";
        if (!validId(attachment) || value.length() > 4096 || !value.startsWith(prefix) ||
                !value.substring(prefix.length()).matches("[A-Za-z0-9._-]+")) {
            throw new SecurityException("The attachment download address could not be verified.");
        }
        return URI.create(value);
    }

    static boolean sameRecord(JSONObject cached, JSONObject fresh) throws Exception {
        for (String field : new String[] {"id", "key", "size", "fileName"}) {
            if (!Objects.equals(VaultClient.field(cached, field), VaultClient.field(fresh, field))) return false;
        }
        return true;
    }

    static void requireCurrent(BooleanSupplier current) {
        if (!current.getAsBoolean()) throw new IllegalStateException("The vault or attachment selection changed.");
    }

    static Uri saveToDownloads(Context context, String name, byte[] contents, BooleanSupplier current) throws IOException {
        if (Build.VERSION.SDK_INT < 29) throw new IllegalStateException("Saving to Downloads requires Android 10 or later.");
        if (!validName(name)) throw new IllegalArgumentException("Enter a valid file name.");
        requireCurrent(current);
        ContentResolver resolver = context.getContentResolver();
        ContentValues values = new ContentValues();
        values.put(MediaStore.Downloads.DISPLAY_NAME, name);
        values.put(MediaStore.Downloads.MIME_TYPE, "application/octet-stream");
        values.put(MediaStore.Downloads.IS_PENDING, 1);
        Uri entry = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
        if (entry == null) throw new IOException("Downloads is unavailable.");
        boolean published = false;
        try {
            try (OutputStream out = resolver.openOutputStream(entry)) {
                if (out == null) throw new IOException("The download could not be opened.");
                out.write(contents);
            }
            requireCurrent(current);
            values.clear();
            values.put(MediaStore.Downloads.IS_PENDING, 0);
            if (resolver.update(entry, values, null, null) != 1) throw new IOException("The download could not be saved.");
            published = true;
            return entry;
        } finally {
            if (!published) resolver.delete(entry, null, null);
        }
    }
}
