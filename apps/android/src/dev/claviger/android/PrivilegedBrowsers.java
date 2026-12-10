package dev.claviger.android;

import android.annotation.TargetApi;
import android.content.Context;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Build;
import android.service.credentials.CallingAppInfo;
import java.net.URI;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Curated Android Credential Manager privileged browser allowlist and native-app
 * {@code android:apk-key-hash:} origin resolver.
 *
 * <p>Replaces the legacy single-browser {@code com.android.chrome} system-app lock so
 * Claviger serves passkeys across all major Android browsers (verified by Android API 34+
 * {@link CallingAppInfo#getOrigin(String)}) AND native Android apps (verified via single-signer
 * SHA-256 certificate digest per W3C WebAuthn / Android Credential Manager spec).
 */
final class PrivilegedBrowsers {
    private static final String APK_KEY_HASH_PREFIX = "android:apk-key-hash:";

    /**
     * Standard Android Credential Manager privileged browser allowlist JSON
     * ({@code build_type: "release"} official SHA-256 signing certificate fingerprints).
     */
    static final String PRIVILEGED_BROWSERS_JSON = "{\n"
            + "  \"apps\": [\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"com.android.chrome\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"com.chrome.beta\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"DA:63:3D:34:B6:9E:63:AE:21:03:54:8D:28:A2:51:F0:6E:0F:E5:0C:E0:F7:5E:3B:2B:3A:4A:C6:A9:1E:9B:6F\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"com.chrome.dev\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"19:75:B2:F1:71:77:BC:89:A5:DF:F3:1F:9E:64:A6:CA:E2:81:A5:3D:C1:D1:D5:9B:1D:14:7F:E1:C8:2A:FA:00\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"com.chrome.canary\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"20:9B:64:D3:5C:51:04:69:72:0B:6D:9D:10:42:D2:55:B5:9D:09:B4:75:C7:9D:41:89:EC:C6:78:D6:55:3F:0C\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"com.microsoft.emmx\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"93:57:7D:52:4B:D4:1B:63:F5:40:94:5F:E6:73:2C:A8:13:89:AA:72:F0:B4:7E:C0:B8:0E:08:7C:A0:00:E1:15\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"com.microsoft.emmx.beta\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"93:57:7D:52:4B:D4:1B:63:F5:40:94:5F:E6:73:2C:A8:13:89:AA:72:F0:B4:7E:C0:B8:0E:08:7C:A0:00:E1:15\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"com.microsoft.emmx.canary\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"93:57:7D:52:4B:D4:1B:63:F5:40:94:5F:E6:73:2C:A8:13:89:AA:72:F0:B4:7E:C0:B8:0E:08:7C:A0:00:E1:15\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"org.mozilla.firefox\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"org.mozilla.firefox_beta\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"org.mozilla.fenix\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"50:04:77:90:88:E7:F9:88:D5:BC:5C:C0:68:71:E2:54:F4:FB:E0:4C:34:25:EE:8F:5A:43:2F:7C:9F:3B:5F:76\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"org.mozilla.focus\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"62:03:A4:73:BE:36:D6:4E:E3:7F:87:FA:50:0E:DF:C7:9E:AC:48:68:8B:2F:9D:D9:C8:58:23:AC:52:4B:79:1B\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"com.brave.browser\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"9C:2D:B7:05:13:51:5F:DB:BB:FC:58:5B:3E:DF:3D:74:24:D4:DC:08:C4:50:7A:A0:D4:91:6A:39:F6:42:7D:07\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"com.brave.browser_beta\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"9C:2D:B7:05:13:51:5F:DB:BB:FC:58:5B:3E:DF:3D:74:24:D4:DC:08:C4:50:7A:A0:D4:91:6A:39:F6:42:7D:07\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"com.brave.browser_nightly\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"9C:2D:B7:05:13:51:5F:DB:BB:FC:58:5B:3E:DF:3D:74:24:D4:DC:08:C4:50:7A:A0:D4:91:6A:39:F6:42:7D:07\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"com.vivaldi.browser\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"E8:A7:85:44:65:5B:A8:C0:98:17:F7:32:76:8F:56:89:B1:66:2E:C4:B2:BC:5A:0B:C0:EC:13:8D:33:CA:3D:1E\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"com.vivaldi.browser.snapshot\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"E8:A7:85:44:65:5B:A8:C0:98:17:F7:32:76:8F:56:89:B1:66:2E:C4:B2:BC:5A:0B:C0:EC:13:8D:33:CA:3D:1E\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"com.opera.browser\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"A4:0D:A8:0A:59:D1:70:CA:A9:50:CF:15:C1:8C:45:4D:47:A3:9B:26:98:9D:8B:64:0E:CD:74:5B:A7:1B:F5:DC\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"com.opera.gx\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"A4:0D:A8:0A:59:D1:70:CA:A9:50:CF:15:C1:8C:45:4D:47:A3:9B:26:98:9D:8B:64:0E:CD:74:5B:A7:1B:F5:DC\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"com.opera.mini.native\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"F4:48:66:33:39:83:65:5C:B5:5B:27:8E:35:0B:76:3D:88:A5:13:D0:F5:8D:06:10:FA:3E:42:5B:A6:9C:17:E2\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"com.sec.android.app.sbrowser\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"C8:A2:E9:BC:CF:59:7C:2F:B6:DC:66:BE:E2:93:FC:13:F2:FC:47:EC:77:BC:6B:2B:0D:52:C1:1F:51:19:2A:B8\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"com.sec.android.app.sbrowser.beta\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"C8:A2:E9:BC:CF:59:7C:2F:B6:DC:66:BE:E2:93:FC:13:F2:FC:47:EC:77:BC:6B:2B:0D:52:C1:1F:51:19:2A:B8\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"com.duckduckgo.mobile.android\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"BB:7B:B3:1C:57:3C:46:A1:DA:7F:C5:C5:28:A6:EC:F4:32:10:84:56:FE:CB:4B:16:EA:73:2C:38:69:74:8D:E1\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"company.thebrowser.arc\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"43:D9:1E:90:8E:57:D7:5A:D0:F2:1A:49:F5:41:49:EC:C0:DA:8E:2C:7C:03:E9:66:47:A6:DF:F1:D1:11:AB:1F\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"org.chromium.chrome\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"32:A2:FC:74:D7:31:10:58:59:E5:A8:5D:F1:6D:95:F1:02:D8:5B:22:09:9B:80:64:25:D8:91:5C:1F:90:80:B0\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"org.cromite.cromite\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"17:B1:81:99:C6:A9:A1:C5:C3:89:34:31:5A:87:9C:AA:0C:E3:39:89:63:77:8A:96:27:A0:16:D9:1D:04:AC:7F\"}]\n"
            + "      }\n"
            + "    },\n"
            + "    {\n"
            + "      \"type\": \"android\",\n"
            + "      \"info\": {\n"
            + "        \"package_name\": \"app.vanadium.browser\",\n"
            + "        \"signatures\": [{\"build\": \"release\", \"cert_fingerprint_sha256\": \"82:70:C8:A3:A9:0E:9B:6E:E1:66:C3:8D:22:47:6E:50:C6:E0:49:8B:47:01:4F:1A:5D:61:4B:36:17:E7:2F:74\"}]\n"
            + "      }\n"
            + "    }\n"
            + "  ]\n"
            + "}";

    private static final Map<String, Set<String>> ALLOWLIST_BY_PACKAGE = parseAllowlist(PRIVILEGED_BROWSERS_JSON);

    private PrivilegedBrowsers() {}

    static Set<String> allowlistedPackages() {
        return Collections.unmodifiableSet(ALLOWLIST_BY_PACKAGE.keySet());
    }

    static boolean containsPackage(String packageName) {
        return packageName != null && ALLOWLIST_BY_PACKAGE.containsKey(packageName);
    }

    static Set<String> allowlistedFingerprints(String packageName) {
        Set<String> fps = packageName == null ? null : ALLOWLIST_BY_PACKAGE.get(packageName);
        return fps == null ? Collections.emptySet() : fps;
    }

    /**
     * Resolves a verified caller origin from Android API 34+ framework {@link CallingAppInfo}:
     * <ol>
     *   <li>Fixture test caller (debug instrumentation only).</li>
     *   <li>Privileged browser: caller supplies a web origin AND both {@code packageName} and
     *       single-signer SHA-256 certificate fingerprint match {@link #PRIVILEGED_BROWSERS_JSON}
     *       (strict HTTPS origin).</li>
     *   <li>Native Android app: caller supplies no web origin; derives canonical
     *       {@code android:apk-key-hash:<43-char-b64url>} from single-signer SHA-256 cert digest.</li>
     * </ol>
     * Rejects unverified, re-signed, multi-signer, or spoofed callers fail-closed ({@code null}).
     */
    @TargetApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
    static URI resolveCallerOrigin(Context context, CallingAppInfo caller) {
        if (caller == null) return null;
        String pkg = caller.getPackageName();
        String rawOrigin = caller.getOrigin();
        if (VaultBuild.isFixtureCredentialCaller(context, pkg, rawOrigin)) {
            return CredentialMatch.credentialOrigin(rawOrigin);
        }
        SigningInfo signingInfo = caller.getSigningInfo();
        List<byte[]> certs = extractCertificateBytes(signingInfo);
        boolean multipleSigners = signingInfo != null && signingInfo.hasMultipleSigners();
        return resolveOrigin(pkg, rawOrigin, certs, multipleSigners);
    }

    /**
     * Pure deterministic origin resolver (unit-testable on JVM without Android framework stubs).
     * Verifies privileged browser package + SHA-256 certificate fingerprint against
     * {@link #PRIVILEGED_BROWSERS_JSON}, or derives {@code android:apk-key-hash:} for native apps.
     */
    static URI resolveOrigin(
            String packageName,
            String rawOrigin,
            List<byte[]> signingCertificates,
            boolean hasMultipleSigners
    ) {
        if (packageName == null || packageName.trim().isEmpty()) {
            return null;
        }
        if (hasMultipleSigners || signingCertificates == null || signingCertificates.size() != 1) {
            return null;
        }
        byte[] cert = signingCertificates.get(0);
        if (cert == null || cert.length == 0) {
            return null;
        }
        String certFingerprint = sha256ColonHex(cert);
        if (certFingerprint == null) {
            return null;
        }
        if (rawOrigin != null && !rawOrigin.trim().isEmpty()) {
            return resolvePrivilegedBrowserOrigin(packageName, rawOrigin, certFingerprint);
        }
        return nativeAppOriginFromCertificates(signingCertificates, false);
    }

    /**
     * Verifies that {@code packageName} and {@code certFingerprintSha256} match
     * {@link #PRIVILEGED_BROWSERS_JSON} before trusting {@code rawOrigin} as an HTTPS web origin.
     */
    static URI resolvePrivilegedBrowserOrigin(
            String packageName,
            String rawOrigin,
            String certFingerprintSha256
    ) {
        if (packageName == null || rawOrigin == null || certFingerprintSha256 == null) {
            return null;
        }
        Set<String> allowedFingerprints = ALLOWLIST_BY_PACKAGE.get(packageName);
        if (allowedFingerprints == null ||
                !allowedFingerprints.contains(certFingerprintSha256.trim().toUpperCase(Locale.ROOT))) {
            return null;
        }
        return CredentialMatch.origin(rawOrigin);
    }

    static String sha256ColonHex(byte[] certBytes) {
        if (certBytes == null || certBytes.length == 0) return null;
        try {
            byte[] sha256 = MessageDigest.getInstance("SHA-256").digest(certBytes);
            StringBuilder sb = new StringBuilder(sha256.length * 3 - 1);
            for (int i = 0; i < sha256.length; i++) {
                if (i > 0) sb.append(':');
                sb.append(String.format(Locale.ROOT, "%02X", sha256[i] & 0xFF));
            }
            return sb.toString();
        } catch (Exception error) {
            return null;
        }
    }

    /**
     * Derives canonical {@code android:apk-key-hash:<base64url(SHA-256(cert))>} for a single-signer APK.
     * Rejects unsigned, empty, or ambiguous multi-signer APKs fail-closed.
     */
    static URI nativeAppOriginFromCertificates(List<byte[]> certificates, boolean hasMultipleSigners) {
        if (hasMultipleSigners || certificates == null || certificates.size() != 1) {
            return null;
        }
        byte[] cert = certificates.get(0);
        if (cert == null || cert.length == 0) {
            return null;
        }
        try {
            byte[] sha256 = MessageDigest.getInstance("SHA-256").digest(cert);
            String b64url = Base64.getUrlEncoder().withoutPadding().encodeToString(sha256);
            return CredentialMatch.credentialOrigin(APK_KEY_HASH_PREFIX + b64url);
        } catch (Exception error) {
            return null;
        }
    }

    static List<byte[]> extractCertificateBytes(SigningInfo signingInfo) {
        if (signingInfo == null) return Collections.emptyList();
        Signature[] signatures = signingInfo.hasMultipleSigners()
                ? signingInfo.getApkContentsSigners()
                : signingInfo.getSigningCertificateHistory();
        if (signatures == null || signatures.length == 0) {
            signatures = signingInfo.getApkContentsSigners();
        }
        if (signatures == null || signatures.length == 0) {
            return Collections.emptyList();
        }
        if (signingInfo.hasMultipleSigners()) {
            List<byte[]> all = new ArrayList<>(signatures.length);
            for (Signature sig : signatures) {
                if (sig != null) all.add(sig.toByteArray());
            }
            return all;
        }
        // For rotated signing history, Android Credential Manager hashes the current (newest) signer.
        Signature current = signatures[signatures.length - 1];
        if (current == null) return Collections.emptyList();
        return Collections.singletonList(current.toByteArray());
    }

    private static Map<String, Set<String>> parseAllowlist(String json) {
        try {
            JSONObject root = new JSONObject(json);
            JSONArray apps = root.getJSONArray("apps");
            Map<String, Set<String>> map = new HashMap<>();
            for (int i = 0; i < apps.length(); i++) {
                JSONObject info = apps.getJSONObject(i).getJSONObject("info");
                String pkg = info.getString("package_name");
                JSONArray signatures = info.getJSONArray("signatures");
                Set<String> fingerprints = new LinkedHashSet<>();
                for (int j = 0; j < signatures.length(); j++) {
                    String fp = signatures.getJSONObject(j)
                            .getString("cert_fingerprint_sha256")
                            .trim()
                            .toUpperCase(Locale.ROOT);
                    if (!fp.isEmpty()) {
                        fingerprints.add(fp);
                    }
                }
                if (!pkg.isEmpty() && !fingerprints.isEmpty()) {
                    map.put(pkg, Collections.unmodifiableSet(fingerprints));
                }
            }
            return Collections.unmodifiableMap(map);
        } catch (Exception invalid) {
            throw new IllegalStateException("Invalid PRIVILEGED_BROWSERS_JSON allowlist.", invalid);
        }
    }
}
