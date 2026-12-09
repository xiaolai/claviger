package dev.claviger.android;

import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * Pure Java 11 parser and validator for otpauth://totp and otpauth://hotp URIs
 * as well as raw RFC 4648 Base32 authenticator secrets.
 */
final class OtpAuthParser {
    static final class Payload {
        final String rawValue;
        final String type; // "totp" or "hotp"
        final String secret;
        final String issuer;
        final String account;
        final int digits;
        final int period;
        final String algorithm;

        Payload(String rawValue, String type, String secret, String issuer, String account,
                int digits, int period, String algorithm) {
            this.rawValue = rawValue;
            this.type = type;
            this.secret = secret;
            this.issuer = issuer;
            this.account = account;
            this.digits = digits;
            this.period = period;
            this.algorithm = algorithm;
        }
    }

    private OtpAuthParser() {}

    static Payload parse(String input) {
        if (input == null) return null;
        String trimmed = input.trim();
        if (trimmed.isEmpty()) return null;

        String lower = trimmed.toLowerCase(Locale.ROOT);
        if (lower.startsWith("steam://")) {
            String normalizedSecret = normalizeBase32(trimmed.substring("steam://".length()));
            if (normalizedSecret == null) return null;
            return new Payload(trimmed, "steam", normalizedSecret, "Steam", null, 5, 30, "SHA1");
        }

        if (lower.startsWith("otpauth://")) {
            URI uri;
            try {
                uri = URI.create(trimmed);
            } catch (IllegalArgumentException e) {
                return null;
            }
            String scheme = uri.getScheme();
            String host = uri.getHost();
            if (scheme == null || !scheme.equalsIgnoreCase("otpauth") || host == null) return null;
            String type = host.toLowerCase(Locale.ROOT);
            if (!"totp".equals(type) && !"hotp".equals(type)) return null;

            Map<String, String> query = parseQuery(uri.getRawQuery());
            String normalizedSecret = normalizeBase32(query.get("secret"));
            if (normalizedSecret == null) return null;

            String rawPath = uri.getRawPath() == null ? "" : uri.getRawPath();
            while (rawPath.startsWith("/")) rawPath = rawPath.substring(1);
            String labelIssuer = null;
            String account = null;
            int colon = rawPath.indexOf(':');
            if (colon >= 0) {
                labelIssuer = decodeLabel(rawPath.substring(0, colon));
                account = decodeLabel(rawPath.substring(colon + 1));
            } else if (!rawPath.isEmpty()) {
                account = decodeLabel(rawPath);
            }

            String queryIssuer = query.get("issuer");
            String issuer = (queryIssuer != null && !queryIssuer.isEmpty()) ? queryIssuer : labelIssuer;
            if (issuer != null && issuer.isEmpty()) issuer = null;
            if (account != null && account.isEmpty()) account = null;

            int digits = parsePositiveInt(query.get("digits"), 6);
            int period = parsePositiveInt(query.get("period"), 30);
            if (digits < 5 || digits > 8 || period <= 0) return null;
            String algorithm = query.get("algorithm") != null
                    ? query.get("algorithm").toUpperCase(Locale.ROOT)
                    : "SHA1";

            return new Payload(trimmed, type, normalizedSecret, issuer, account, digits, period, algorithm);
        }

        String normalizedSecret = normalizeBase32(trimmed);
        if (normalizedSecret == null) return null;
        return new Payload(normalizedSecret, "totp", normalizedSecret, null, null, 6, 30, "SHA1");
    }

    static String normalizeBase32(String raw) {
        if (raw == null) return null;
        StringBuilder sb = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (Character.isWhitespace(c) || c == '-') continue;
            sb.append(Character.toUpperCase(c));
        }
        int end = sb.length();
        while (end > 0 && sb.charAt(end - 1) == '=') end--;
        String unpadded = sb.substring(0, end);
        if (unpadded.length() < 8) return null;
        for (int i = 0; i < unpadded.length(); i++) {
            char c = unpadded.charAt(i);
            boolean valid = (c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7');
            if (!valid) return null;
        }
        return unpadded;
    }

    private static Map<String, String> parseQuery(String rawQuery) {
        Map<String, String> out = new HashMap<>();
        if (rawQuery == null || rawQuery.isEmpty()) return out;
        for (String pair : rawQuery.split("&")) {
            int eq = pair.indexOf('=');
            if (eq <= 0) continue;
            String key = decode(pair.substring(0, eq)).toLowerCase(Locale.ROOT);
            String val = decode(pair.substring(eq + 1));
            out.put(key, val);
        }
        return out;
    }

    private static String decodeLabel(String raw) {
        // A literal plus is valid in a URI path (for example, an email alias).
        return decode(raw.replace("+", "%2B")).trim();
    }

    private static String decode(String s) {
        try {
            return URLDecoder.decode(s, StandardCharsets.UTF_8.name());
        } catch (Exception e) {
            return s;
        }
    }

    private static int parsePositiveInt(String raw, int fallback) {
        if (raw == null || raw.isEmpty()) return fallback;
        try {
            return Integer.parseInt(raw);
        } catch (NumberFormatException e) {
            return -1;
        }
    }
}
