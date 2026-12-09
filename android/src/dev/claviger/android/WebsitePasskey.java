package dev.claviger.android;

import android.os.Bundle;
import android.util.Base64;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;
import org.json.JSONArray;
import org.json.JSONObject;

final class WebsitePasskey {
    static final String TYPE = "androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL";
    static final String REQUEST = "androidx.credentials.BUNDLE_KEY_REQUEST_JSON";
    static final String HASH = "androidx.credentials.BUNDLE_KEY_CLIENT_DATA_HASH";
    static final String RESPONSE = "androidx.credentials.BUNDLE_KEY_AUTHENTICATION_RESPONSE_JSON";
    private static final int BASE64 = Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING;

    final String relyingParty;
    final String binding;
    private final String clientDataHash;
    private final JSONArray allowed;

    private WebsitePasskey(String relyingParty, String binding, String clientDataHash, JSONArray allowed) {
        this.relyingParty = relyingParty;
        this.binding = binding;
        this.clientDataHash = clientDataHash;
        this.allowed = allowed;
    }

    static WebsitePasskey parse(Bundle data, URI origin) {
        if (data == null || origin == null) return null;
        try {
            String raw = data.getString(REQUEST);
            byte[] hash = data.getByteArray(HASH);
            if (raw == null || raw.length() > 65_536 || hash == null || hash.length != 32) return null;
            JSONObject request = new JSONObject(raw);
            String rp = request.getString("rpId");
            if (!matchesRelyingParty(origin, rp)) return null;
            if (!canonical(request.getString("challenge"), 1024)) return null;
            JSONArray descriptors = request.has("allowCredentials") ? request.getJSONArray("allowCredentials") : new JSONArray();
            if (descriptors.length() > 256) return null;
            JSONArray allowed = new JSONArray();
            for (int i = 0; i < descriptors.length(); i++) {
                JSONObject descriptor = descriptors.getJSONObject(i);
                String id = descriptor.getString("id");
                if (!"public-key".equals(descriptor.getString("type")) || !canonical(id, 1023)) return null;
                allowed.put(id);
            }
            return new WebsitePasskey(rp, binding(raw, hash), encode(hash), allowed);
        } catch (Exception invalid) {
            return null;
        }
    }

    JSONObject nativeRequest(String operation) throws Exception {
        return new JSONObject().put("op", operation).put("rpId", relyingParty)
                .put("allowedCredentialIds", allowed).put("clientDataHash", clientDataHash);
    }

    Bundle response(JSONObject assertion, String selected) throws Exception {
        String id = assertion.getString("credentialId");
        if (!id.equals(selected)) throw new SecurityException("Credential selection changed.");
        JSONObject fields = new JSONObject()
                // A privileged Chromium caller retains the original client data and restores it.
                .put("clientDataJSON", "")
                .put("authenticatorData", assertion.getString("authenticatorData"))
                .put("signature", assertion.getString("signature"));
        if (!assertion.isNull("userHandle")) fields.put("userHandle", assertion.getString("userHandle"));
        String json = new JSONObject().put("id", id).put("rawId", id).put("type", "public-key")
                .put("authenticatorAttachment", "platform").put("clientExtensionResults", new JSONObject())
                .put("response", fields).toString();
        Bundle bundle = new Bundle();
        bundle.putString(RESPONSE, json);
        return bundle;
    }

    static boolean matchesRelyingParty(URI origin, String rp) throws Exception {
        if (origin == null || rp == null || !rp.equals(rp.toLowerCase(Locale.ROOT)) ||
                CredentialMatch.origin("https://" + rp) == null ||
                !rp.equals(new URI("https://" + rp).getHost())) return false;
        if (CredentialMatch.isAndroidAppOrigin(origin)) {
            // Android Credential Manager verifies Digital Asset Links (assetlinks.json) between
            // the calling APK's android:apk-key-hash origin and rpId before invoking the provider.
            return true;
        }
        String host = origin.getHost();
        if (host == null) return false;
        // The system-attested browser also validates the registrable-domain boundary.
        return host.equals(rp) || (rp.contains(".") && host.endsWith("." + rp));
    }

    static String binding(String raw, byte[] hash) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(hash);
        digest.update(raw.getBytes(StandardCharsets.UTF_8));
        return encode(digest.digest());
    }

    static boolean canonical(String value, int limit) {
        if (value.isEmpty() || value.length() > (limit * 4 + 2) / 3) return false;
        return value.equals(encode(Base64.decode(value, BASE64)));
    }

    static String encode(byte[] bytes) { return Base64.encodeToString(bytes, BASE64); }
}
