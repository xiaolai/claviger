package dev.claviger.android;

public final class OtpAuthParserTest {
    public static void main(String[] args) {
        String query = "?secret=JBSWY3DPEHPK3PXP";
        check("Dev%3AOps:alice+test%40example.com", query, "Dev:Ops", "alice+test@example.com");
        check("%2Facct%3A1", query, null, "/acct:1");
        check("First%20Bank:acct%252Fid", query + "&issuer=Other", "Other", "acct%2Fid");
    }

    private static void check(String label, String query, String issuer, String account) {
        OtpAuthParser.Payload payload = OtpAuthParser.parse("otpauth://totp/" + label + query);
        if (payload == null || !java.util.Objects.equals(payload.issuer, issuer) || !account.equals(payload.account)) {
            throw new AssertionError("Unexpected OTP label decoding");
        }
    }
}
