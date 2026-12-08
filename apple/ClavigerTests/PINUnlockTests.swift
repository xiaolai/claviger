import ClavigerCore
import Foundation
import Testing

@Test func pinUnlockFourAndSixDigitRoundtrip() throws {
    let store = PINUnlockStore(inMemory: true)
    let secret = Data("claviger-vault-unlock-secret-key".utf8)

    try store.enroll(secret: secret, pin: "2580", length: .four, accountKey: "acct-4")
    #expect(store.isEnrolled(for: "acct-4"))
    #expect(store.pinLength(for: "acct-4") == .four)
    let recovered4 = try store.unlock(pin: "2580", accountKey: "acct-4")
    #expect(recovered4 == secret)

    try store.enroll(secret: secret, pin: "482910", length: .six, accountKey: "acct-6")
    #expect(store.isEnrolled(for: "acct-6"))
    #expect(store.pinLength(for: "acct-6") == .six)
    let recovered6 = try store.unlock(pin: "482910", accountKey: "acct-6")
    #expect(recovered6 == secret)
}

@Test func pinUnlockEnforcesHardFiveAttemptWipeAndResetsOnSuccess() throws {
    let store = PINUnlockStore(inMemory: true)
    let secret = Data("secret-material".utf8)
    let account = "acct-wipe"

    try store.enroll(secret: secret, pin: "135790", length: .six, accountKey: account)

    // 2 wrong attempts -> remaining 4, 3; then success resets to 0
    for expectedRemaining in [4, 3] {
        do {
            _ = try store.unlock(pin: "000000", accountKey: account)
            Issue.record("Expected wrongPIN error")
        } catch let err as PINUnlockError {
            #expect(err == .wrongPIN(remaining: expectedRemaining))
        }
    }
    #expect(store.failedAttempts(for: account) == 2)
    let ok = try store.unlock(pin: "135790", accountKey: account)
    #expect(ok == secret)
    #expect(store.failedAttempts(for: account) == 0)

    // 4 wrong attempts -> remaining 4, 3, 2, 1
    for expectedRemaining in [4, 3, 2, 1] {
        do {
            _ = try store.unlock(pin: "999999", accountKey: account)
            Issue.record("Expected wrongPIN error")
        } catch let err as PINUnlockError {
            #expect(err == .wrongPIN(remaining: expectedRemaining))
        }
    }
    #expect(store.isEnrolled(for: account))

    // 5th wrong attempt -> wipes blob immediately
    do {
        _ = try store.unlock(pin: "999999", accountKey: account)
        Issue.record("Expected wipedAfterMaxAttempts error")
    } catch let err as PINUnlockError {
        #expect(err == .wipedAfterMaxAttempts)
    }
    #expect(!store.isEnrolled(for: account))

    // Subsequent attempt reports notEnrolled
    do {
        _ = try store.unlock(pin: "135790", accountKey: account)
        Issue.record("Expected notEnrolled error")
    } catch let err as PINUnlockError {
        #expect(err == .notEnrolled)
    }
}

@Test func pinUnlockSwitchingBetweenFourAndSixDigitEnforcesExactLength() throws {
    let store = PINUnlockStore(inMemory: true)
    let secret = Data("switch-length-secret".utf8)
    let account = "acct-switch"

    try store.enroll(secret: secret, pin: "1234", length: .four, accountKey: account)
    #expect(store.pinLength(for: account) == .four)
    #expect(throws: PINUnlockError.invalidFormat) {
        _ = try store.unlock(pin: "123456", accountKey: account)
    }
    #expect(try store.unlock(pin: "1234", accountKey: account) == secret)

    try store.enroll(secret: secret, pin: "654321", length: .six, accountKey: account)
    #expect(store.pinLength(for: account) == .six)
    #expect(throws: PINUnlockError.invalidFormat) {
        _ = try store.unlock(pin: "1234", accountKey: account)
    }
    #expect(try store.unlock(pin: "654321", accountKey: account) == secret)
}

@Test func pinSetupValidationSupportsFourAndSixDigitsWithConfirmStep() {
    // 4-digit initial setup: filters non-digits, caps at 4, requires exact match
    #expect(PINUnlockCrypto.filterDigits("12a3456", length: .four) == "1234")
    #expect(PINUnlockCrypto.canSavePIN(pin: "1234", confirm: "1234", length: .four))
    #expect(!PINUnlockCrypto.canSavePIN(pin: "1234", confirm: "4321", length: .four))
    #expect(PINUnlockCrypto.hasConfirmationMismatch(pin: "1234", confirm: "4321", length: .four))
    #expect(!PINUnlockCrypto.canSavePIN(pin: "123456", confirm: "123456", length: .four))

    // 6-digit initial setup: rejects 4-digit input, accepts matching 6-digit input
    #expect(PINUnlockCrypto.filterDigits("12a345678", length: .six) == "123456")
    #expect(!PINUnlockCrypto.canSavePIN(pin: "1234", confirm: "1234", length: .six))
    #expect(PINUnlockCrypto.canSavePIN(pin: "123456", confirm: "123456", length: .six))
    #expect(PINUnlockCrypto.hasConfirmationMismatch(pin: "123456", confirm: "654321", length: .six))
}
