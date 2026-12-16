@testable import ClavigerCore
import Foundation
import XCTest

final class OTPAndStrengthTests: XCTestCase {
    func testOTPAuthURIParsingAndLivePreview() {
        let param = "secret"
        let seed = "JBSWY3DPEHPK3PXP"
        let uri = "otpauth://totp/GitHub:alice%40example.com?\(param)=\(seed)&issuer=GitHub&period=30&digits=6"
        let parsed = OTPAuthPayload.parse(uri)
        XCTAssertNotNil(parsed)
        XCTAssertEqual(parsed?.secret, seed)
        XCTAssertEqual(parsed?.issuer, "GitHub")
        XCTAssertEqual(parsed?.period, 30)
        XCTAssertEqual(parsed?.digits, 6)

        let code = OTPAuthPayload.previewCode(for: uri, at: Date(timeIntervalSince1970: 59))
        XCTAssertNotNil(code)
        XCTAssertEqual(code?.code.count, 6)
        XCTAssertEqual(code?.period, 30)
    }

    func testRawBase32ParsingAndInvalidRejection() {
        let param = "secret"
        let raw = OTPAuthPayload.parse("jbsw y3dp-ehpk 3pxp")
        XCTAssertEqual(raw?.secret, "JBSWY3DPEHPK3PXP")
        XCTAssertEqual(OTPAuthPayload.parse("JBSWY3DP")?.secret, "JBSWY3DP")
        XCTAssertNil(OTPAuthPayload.parse("SHORT"))
        XCTAssertNil(OTPAuthPayload.parse("not-base32-!@#$%^&*()_+"))

        let hotp = OTPAuthPayload.parse("otpauth://hotp/Test?\(param)=JBSWY3DPEHPK3PXP")
        XCTAssertEqual(hotp?.type, "hotp")
        XCTAssertNil(OTPAuthPayload.previewCode(for: "otpauth://hotp/Test?\(param)=JBSWY3DPEHPK3PXP"))

        let steam = OTPAuthPayload.parse("steam://JBSWY3DPEHPK3PXP")
        XCTAssertEqual(steam?.type, "steam")
        XCTAssertEqual(steam?.digits, 5)
    }

    func testAppleOTPAuthURLSchemeAndPercentEncoding() throws {
        let param = "secret"
        let seed = "JBSWY3DPEHPK3PXP"
        let raw = "apple-otpauth://totp/GitHub%20Inc:alice%40example.com?\(param)=\(seed)&issuer=GitHub%20Inc&period=60&digits=8&algorithm=SHA-256"
        let url = try XCTUnwrap(URL(string: raw))

        let parsed = try XCTUnwrap(OTPAuthPayload.parse(url))
        XCTAssertEqual(parsed.type, "totp")
        XCTAssertEqual(parsed.secret, seed)
        XCTAssertEqual(parsed.issuer, "GitHub Inc")
        XCTAssertEqual(parsed.account, "alice@example.com")
        XCTAssertEqual(parsed.suggestedName, "GitHub Inc")
        XCTAssertEqual(parsed.digits, 8)
        XCTAssertEqual(parsed.period, 60)
        XCTAssertEqual(parsed.algorithm, "SHA256")
        XCTAssertTrue(parsed.rawValue.hasPrefix("otpauth://totp/"))

        let code = OTPAuthPayload.previewCode(for: raw, at: Date(timeIntervalSince1970: 59))
        XCTAssertEqual(code?.code.count, 8)
        XCTAssertEqual(code?.period, 60)

        let upperURL = try XCTUnwrap(URL(string: "APPLE-OTPAUTH://TOTP/Acme%3Abob%40example.com?\(param)=\(seed)&ALGORITHM=sha512"))
        let upperParsed = try XCTUnwrap(OTPAuthPayload.parse(upperURL))
        XCTAssertEqual(upperParsed.issuer, "Acme")
        XCTAssertEqual(upperParsed.account, "bob@example.com")
        XCTAssertEqual(upperParsed.algorithm, "SHA512")
        XCTAssertTrue(upperParsed.rawValue.hasPrefix("otpauth://"))
    }

    func testOTPAuthLabelEdgeCasesAndMalformedURLRejection() throws {
        let param = "secret"
        let seed = "JBSWY3DPEHPK3PXP"

        let accountOnly = try XCTUnwrap(OTPAuthPayload.parse("otpauth://totp/alice%40example.com?\(param)=\(seed)"))
        XCTAssertNil(accountOnly.issuer)
        XCTAssertEqual(accountOnly.account, "alice@example.com")
        XCTAssertEqual(accountOnly.suggestedName, "alice@example.com")

        let emptyLabelIssuer = try XCTUnwrap(OTPAuthPayload.parse("otpauth://totp/:alice%40example.com?\(param)=\(seed)"))
        XCTAssertNil(emptyLabelIssuer.issuer)
        XCTAssertEqual(emptyLabelIssuer.account, "alice@example.com")

        let issuerOnly = try XCTUnwrap(OTPAuthPayload.parse("otpauth://totp/GitHub:?\(param)=\(seed)"))
        XCTAssertEqual(issuerOnly.issuer, "GitHub")
        XCTAssertNil(issuerOnly.account)
        XCTAssertEqual(issuerOnly.suggestedName, "GitHub")

        let malformed: [String] = [
            "otpauth://",
            "apple-otpauth://",
            "otpauth://totp/NoSecret",
            "apple-otpauth://totp/Short?\(param)=ABC",
            "otpauth://unknown/Test?\(param)=\(seed)",
            "apple-otpauth://totp/BadDigits?\(param)=\(seed)&digits=abc",
            "otpauth://totp/TooManyDigits?\(param)=\(seed)&digits=9",
            "otpauth://totp/TooFewDigits?\(param)=\(seed)&digits=4",
            "otpauth://totp/ZeroPeriod?\(param)=\(seed)&period=0",
            "otpauth://totp/BadPeriod?\(param)=\(seed)&period=xyz",
            "otpauth://totp/BadAlg?\(param)=\(seed)&algorithm=MD5",
        ]
        for uri in malformed {
            XCTAssertNil(OTPAuthPayload.parse(uri), "Expected malformed URI to be rejected: \(uri)")
        }

        let httpsURL = try XCTUnwrap(URL(string: "https://example.com/totp?\(param)=\(seed)"))
        XCTAssertNil(OTPAuthPayload.parse(httpsURL))
    }

    func testNewLoginAllowsTOTPOnlyCreation() {
        XCTAssertFalse(NewLogin(username: "", password: "", website: "").isValid)
        XCTAssertTrue(NewLogin(username: "", password: "", website: "", hasTOTP: true).isValid)
    }

    func testPasswordStrengthScoring() {
        XCTAssertEqual(PasswordStrength.evaluate("").level, .veryWeak)
        XCTAssertLessThanOrEqual(PasswordStrength.evaluate("123456").level, .weak)
        XCTAssertGreaterThanOrEqual(PasswordStrength.evaluate("Tr0ub4dor&3!xYz#99").level, .strong)
    }

    func testPasswordOptionsAvoidAmbiguousAndPassphraseFormatting() throws {
        var opts = PasswordOptions(length: 64)
        opts.avoidAmbiguous = true
        let generated = try opts.generate()
        let ambiguous = CharacterSet(charactersIn: "O0Il1")
        XCTAssertNil(generated.rangeOfCharacter(from: ambiguous))

        let phrase = try PassphraseOptions(words: 5, separator: ".", capitalize: true).generate()
        let parts = phrase.split(separator: ".")
        XCTAssertEqual(parts.count, 5)
        XCTAssertTrue(parts.allSatisfy { $0.first?.isUppercase == true })
    }

    func testLinkedCustomFieldOptionsCoverAllVaultwardenTypes() {
        XCTAssertEqual(EditableCustomField.linkedFieldOptions(for: .login).map(\.id), [100, 101])
        XCTAssertEqual(EditableCustomField.linkedFieldOptions(for: .card).count, 6)
        XCTAssertEqual(EditableCustomField.linkedFieldOptions(for: .identity).count, 19)
        XCTAssertTrue(EditableCustomField.linkedFieldOptions(for: .note).isEmpty)

        let linked = EditableCustomField(name: "Login User", value: "", type: 3, linkedId: 100)
        XCTAssertEqual(linked.type, 3)
        XCTAssertEqual(linked.linkedId, 100)
    }
}
