package dev.claviger.android;

import android.os.Bundle;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import org.json.JSONArray;
import org.json.JSONObject;

final class WebsitePasskeyRegistration {
    static final String RESPONSE = "androidx.credentials.BUNDLE_KEY_REGISTRATION_RESPONSE_JSON";

    final String binding;
    final String relyingParty;
    final URI origin;
    private final String hash;
    private final String handle;
    private final String name;
    private final String display;
    private final JSONArray excluded;

    private WebsitePasskeyRegistration(String binding, String relyingParty, URI origin, String hash, String handle,
                                       String name, String display, JSONArray excluded) {
        this.binding = binding;
        this.relyingParty = relyingParty;
        this.origin = origin;
        this.hash = hash;
        this.handle = handle;
        this.name = name;
        this.display = display;
        this.excluded = excluded;
    }

    static WebsitePasskeyRegistration parse(Bundle data, URI origin) {
        if (data == null || origin == null) return null;
        try {
            String raw = data.getString(WebsitePasskey.REQUEST);
            byte[] hash = data.getByteArray(WebsitePasskey.HASH);
            if (raw == null || raw.length() > 65_536 || hash == null || hash.length != 32) return null;
            JSONObject json = new JSONObject(raw);
            JSONObject selection = json.optJSONObject("authenticatorSelection");
            if (selection != null && "cross-platform".equals(selection.optString("authenticatorAttachment"))) return null;
            String rp = json.getJSONObject("rp").getString("id");
            if (!WebsitePasskey.matchesRelyingParty(origin, rp) || !WebsitePasskey.canonical(json.getString("challenge"), 1024)) {
                return null;
            }
            JSONObject user = json.getJSONObject("user");
            String handle = user.getString("id");
            String name = user.getString("name");
            String display = user.optString("displayName", name);
            if (!WebsitePasskey.canonical(handle, 64) || name.isEmpty() || name.getBytes(StandardCharsets.UTF_8).length > 256 ||
                    display.getBytes(StandardCharsets.UTF_8).length > 256) return null;
            JSONArray algorithms = json.getJSONArray("pubKeyCredParams");
            boolean es256 = false;
            for (int i = 0; i < algorithms.length(); i++) {
                JSONObject algorithm = algorithms.getJSONObject(i);
                if ("public-key".equals(algorithm.getString("type")) && algorithm.getInt("alg") == -7) es256 = true;
            }
            if (!es256) return null;
            JSONArray list = json.has("excludeCredentials") ? json.getJSONArray("excludeCredentials") : new JSONArray();
            if (list.length() > 256) return null;
            JSONArray excluded = new JSONArray();
            for (int i = 0; i < list.length(); i++) {
                JSONObject entry = list.getJSONObject(i);
                String id = entry.getString("id");
                if (!"public-key".equals(entry.getString("type")) || !WebsitePasskey.canonical(id, 1023)) return null;
                excluded.put(id);
            }
            return new WebsitePasskeyRegistration(WebsitePasskey.binding(raw, hash), rp, origin,
                    WebsitePasskey.encode(hash), handle, name, display, excluded);
        } catch (Exception invalid) {
            return null;
        }
    }

    JSONObject nativeRequest(JSONArray ciphers, JSONObject item) throws Exception {
        return new JSONObject().put("op", "website-passkey-registration").put("rpId", relyingParty)
                .put("origin", origin.toASCIIString()).put("clientDataHash", hash)
                .put("userHandle", handle).put("userName", name).put("userDisplayName", display)
                .put("excludedCredentialIds", excluded).put("ciphers", ciphers).put("item", item);
    }

    Bundle response(JSONObject registration) throws Exception {
        String id = registration.getString("credentialId");
        if (!WebsitePasskey.canonical(id, 16)) throw new SecurityException("Invalid credential identifier.");
        String attestation = registration.getString("attestationObject");
        // Prefer Contract A `authenticatorData` directly when supplied by native-sdk;
        // fall back to deriving it for older saved responses recovered after an upgrade.
        String authenticatorData = registration.optString("authenticatorData", "");
        if (authenticatorData.isEmpty()) {
            authenticatorData = (String)NativeSdk.execute(new JSONObject()
                    .put("op", "website-passkey-registration-authenticator-data")
                    .put("attestationObject", attestation), null);
        }
        JSONObject fields = new JSONObject().put("clientDataJSON", "")
                .put("attestationObject", attestation).put("authenticatorData", authenticatorData)
                .put("publicKey", registration.getString("publicKey")).put("publicKeyAlgorithm", -7)
                .put("transports", new JSONArray().put("internal"));
        String json = new JSONObject().put("id", id).put("rawId", id).put("type", "public-key")
                .put("authenticatorAttachment", "platform").put("clientExtensionResults", new JSONObject())
                .put("response", fields).toString();
        Bundle data = new Bundle();
        data.putString(RESPONSE, json);
        return data;
    }
}
