package dev.claviger.android;

import org.json.JSONArray;
import org.json.JSONObject;
import java.net.URI;
import java.util.Locale;

final class CredentialMatch {
    private static String host(String source) {
        if (source == null || source.isEmpty() || source.length() > 253) return null;
        for (String label : source.split("\\.", -1)) {
            if (!label.matches("[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")) return null;
        }
        return source.toLowerCase(Locale.ROOT);
    }

    private static final String ANDROID_APK_PREFIX = "apk-key-hash:";
    private static final String B64URL_SHA256_REGEX = "[A-Za-z0-9_-]{43}";

    static boolean isAndroidAppOrigin(URI origin) {
        if (origin == null || !"android".equalsIgnoreCase(origin.getScheme())) return false;
        String ssp = origin.getRawSchemeSpecificPart();
        return ssp != null && ssp.startsWith(ANDROID_APK_PREFIX) &&
                ssp.substring(ANDROID_APK_PREFIX.length()).matches(B64URL_SHA256_REGEX);
    }

    static URI credentialOrigin(String source) {
        if (source == null || source.chars().anyMatch(value -> Character.isWhitespace(value) || value == '\\')) return null;
        if (source.startsWith("android:" + ANDROID_APK_PREFIX)) {
            String hash = source.substring(("android:" + ANDROID_APK_PREFIX).length());
            if (!hash.matches(B64URL_SHA256_REGEX)) return null;
            try {
                return new URI("android", ANDROID_APK_PREFIX + hash, null);
            } catch (Exception invalid) {
                return null;
            }
        }
        return origin(source);
    }

    static URI origin(String source) {
        if (source == null || source.chars().anyMatch(value -> Character.isWhitespace(value) || value == '\\')) return null;
        try {
            URI parsed = new URI(source);
            if (!parsed.getRawPath().matches("/?") || parsed.getRawQuery() != null || parsed.getRawFragment() != null) return null;
            return normalizedOrigin(parsed);
        } catch (Exception invalid) {
            return null;
        }
    }

    private static URI normalizedOrigin(URI parsed) throws Exception {
        String name = host(parsed.getHost());
        int port = parsed.getPort();
        if (!"https".equalsIgnoreCase(parsed.getScheme()) || name == null || parsed.getRawUserInfo() != null ||
                port == 0 || port > 65535) return null;
        return new URI("https", null, name, port == 443 ? -1 : port, null, null, null);
    }

    static boolean matches(JSONObject record, URI requested) {
        if (VaultClient.isShared(record) || !"login".equals(record.optString("kind")) || requested == null) return false;
        JSONArray choices = record.optJSONArray("credentialURIs");
        if (choices == null) return false;
        for (int i = 0; i < choices.length(); ++i) {
            JSONObject option = choices.optJSONObject(i);
            // Credential Manager gives the verified origin. Exact URL rules need the full page path.
            if (option == null || option.optInt("match", -1) != 1) continue;
            try {
                if (requested.equals(normalizedOrigin(new URI(option.getString("uri"))))) return true;
            } catch (Exception ignored) {
                // An unreadable entry cannot provide a credential.
            }
        }
        return false;
    }

    static String field(JSONObject record, String id) {
        JSONArray fields = record.optJSONArray("fields");
        if (fields != null) {
            for (int i = 0; i < fields.length(); ++i) {
                JSONObject field = fields.optJSONObject(i);
                if (field != null && id.equals(field.optString("id"))) return field.optString("value", "");
            }
        }
        return "";
    }
}
