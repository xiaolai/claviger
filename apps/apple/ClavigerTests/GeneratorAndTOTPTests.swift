import Foundation
import Testing
@testable import ClavigerCore

@Test func fixedTimeTOTPMatchesSDKVector() throws {
    let rfc6238Seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
    let code = try NativeSDK.totp(seed: "otpauth://totp/Fixture?secret=\(rfc6238Seed)&digits=8",
                                  at: Date(timeIntervalSince1970: 59))
    #expect(code.code == "94287082")
    #expect(code.period == 30)
}

@Test func generatorHonorsEverySelectedClass() throws {
    let options = PasswordOptions(length: 24)
    for _ in 0..<20 {
        let password = try options.generate()
        #expect(password.count == 24)
        #expect(password.contains { $0.isUppercase })
        #expect(password.contains { $0.isLowercase })
        #expect(password.contains { $0.isNumber })
        #expect(password.contains(where: { "!@#$%^&*()-_=+?".contains($0) }))
    }
    var invalid = options
    invalid.length = 1
    #expect(throws: PilotError.unavailable) { try invalid.generate() }
}
