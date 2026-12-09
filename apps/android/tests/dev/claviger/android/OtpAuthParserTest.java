package dev.claviger.android;

public final class OtpAuthParserTest {
    public static void main(String[] args) {
        String query = "?secret=JBSWY3DPEHPK3PXP";
        check("Dev%3AOps:alice+test%40example.com", query, "Dev:Ops", "alice+test@example.com");
        check("%2Facct%3A1", query, null, "/acct:1");
        check("First%20Bank:acct%252Fid", query + "&issuer=Other", "Other", "acct%2Fid");

        OtpAuthParser.Payload steam = OtpAuthParser.parse("steam://JBSWY3DPEHPK3PXP");
        if (steam == null || !"steam".equals(steam.type) || steam.digits != 5) {
            throw new AssertionError("Expected steam:// URI to parse as 5-digit Steam Guard");
        }
        OtpAuthParser.Payload shortBase32 = OtpAuthParser.parse("JBSWY3DP");
        if (shortBase32 == null || !"JBSWY3DP".equals(shortBase32.secret)) {
            throw new AssertionError("Expected 8-char RFC 4648 Base32 secret to parse");
        }
    }

    private static void check(String label, String query, String issuer, String account) {
        OtpAuthParser.Payload payload = OtpAuthParser.parse("otpauth://totp/" + label + query);
        if (payload == null || !java.util.Objects.equals(payload.issuer, issuer) || !account.equals(payload.account)) {
            throw new AssertionError("Unexpected OTP label decoding");
        }
    }
}
