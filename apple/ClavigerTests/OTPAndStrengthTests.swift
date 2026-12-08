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
