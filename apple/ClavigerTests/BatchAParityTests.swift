import ClavigerCore
import Foundation
import Testing

private final class PinLengthMockDelegate: NativeMessagingVaultDelegate, @unchecked Sendable {
    var statusValue: NativeMessagingStatus

    init(statusValue: NativeMessagingStatus) {
        self.statusValue = statusValue
    }

    func nativeMessagingStatus() async -> NativeMessagingStatus { statusValue }
    func nativeMessagingMatches(for originURL: URL) async -> [NativeMessagingMatch] { [] }
    func nativeMessagingFillItem(id: UUID, origin: URL?, copyTotp: Bool) async -> Result<NativeMessagingFillPayload, NativeMessagingError> {
        .failure(.locked)
    }
    func nativeMessagingSaveLogin(origin: URL, username: String, password: String, name: String?) async -> NativeMessagingSaveResult {
        NativeMessagingSaveResult(saved: false, error: "locked")
    }
    func nativeMessagingActiveTabUpdated(_ tab: NativeMessagingActiveTab) async {}
    func nativeMessagingRequestUnlock(method: String, secret: String?) async -> Bool { false }
}

@Test func nativeMessagingStatusPropagatesPinLength() async throws {
    let status4 = NativeMessagingStatus(
        unlocked: false,
        phase: "locked",
        touchIDEnrolled: true,
        pinEnrolled: true,
        pinLength: 4,
        vaultLabel: "Local Vault"
    )
    let encoded = try JSONEncoder().encode(status4)
    let decoded = try JSONDecoder().decode(NativeMessagingStatus.self, from: encoded)
    #expect(decoded.pinEnrolled == true)
    #expect(decoded.pinLength == 4)

    let event = NativeMessagingEvent(status: status4)
    #expect(event.pinEnrolled == true)
    #expect(event.pinLength == 4)

    let server = NativeMessagingServer(socketURL: FileManager.default.temporaryDirectory.appendingPathComponent("nm-pinlen-\(UUID().uuidString).sock"))
    let delegate = PinLengthMockDelegate(statusValue: status4)
    try server.start(delegate: delegate)
    defer { server.stop() }

    let reqData = Data(#"{"id":"req_pin","method":"vault.status","params":{}}"#.utf8)
    let respData = await server.handleRequestData(reqData)
    let resp = try JSONDecoder().decode(NativeMessagingResponse.self, from: respData)
    #expect(resp.ok == true)
    #expect(resp.pinEnrolled == true)
    #expect(resp.pinLength == 4)
    #expect(resp.result?.pinLength == 4)

    delegate.statusValue = NativeMessagingStatus(
        unlocked: false,
        phase: "locked",
        pinEnrolled: true,
        pinLength: 6
    )
    let unlockReq = Data(#"{"id":"req_unlock","method":"vault.unlock","params":{"method":"pin","password":"000000"}}"#.utf8)
    let unlockRespData = await server.handleRequestData(unlockReq)
    let unlockResp = try JSONDecoder().decode(NativeMessagingResponse.self, from: unlockRespData)
    #expect(unlockResp.ok == false)
    #expect(unlockResp.pinEnrolled == true)
    #expect(unlockResp.pinLength == 6)
}

@Test func backgroundAutoLockTrackerEnforcesGraceTimer() {
    #expect(AutoLockTimeout.allCases.map(\.rawValue) == [0, 60, 300, 900])

    let t0 = Date(timeIntervalSince1970: 1_700_000_000)

    // Immediate (0s): locks right on background entry, but NOT on inactive -> active without backgrounding
    var immediate = BackgroundAutoLockTracker()
    #expect(immediate.shouldLockOnForeground(at: t0, timeoutSeconds: AutoLockTimeout.immediate.rawValue) == false)
    #expect(immediate.didEnterBackground(at: t0, timeoutSeconds: AutoLockTimeout.immediate.rawValue) == true)
    #expect(immediate.backgroundedAt == nil)
    #expect(immediate.shouldLockOnForeground(at: t0.addingTimeInterval(1), timeoutSeconds: AutoLockTimeout.immediate.rawValue) == false)

    // 1 minute grace: does not lock before 60s, locks at/after 60s
    var oneMin = BackgroundAutoLockTracker()
    #expect(oneMin.didEnterBackground(at: t0, timeoutSeconds: AutoLockTimeout.oneMinute.rawValue) == false)
    #expect(oneMin.backgroundedAt == t0)
    #expect(oneMin.shouldLockOnForeground(at: t0.addingTimeInterval(59), timeoutSeconds: 60) == false)
    #expect(oneMin.backgroundedAt == nil)

    #expect(oneMin.didEnterBackground(at: t0, timeoutSeconds: 60) == false)
    #expect(oneMin.shouldLockOnForeground(at: t0.addingTimeInterval(60), timeoutSeconds: 60) == true)
    #expect(oneMin.backgroundedAt == nil)

    // 5 minute grace: clock rollback locks conservatively
    var fiveMin = BackgroundAutoLockTracker()
    #expect(fiveMin.didEnterBackground(at: t0, timeoutSeconds: AutoLockTimeout.fiveMinutes.rawValue) == false)
    #expect(fiveMin.shouldLockOnForeground(at: t0.addingTimeInterval(-5), timeoutSeconds: 300) == true)

    // Manual lock resets tracked timestamp
    var fifteenMin = BackgroundAutoLockTracker()
    #expect(fifteenMin.didEnterBackground(at: t0, timeoutSeconds: AutoLockTimeout.fifteenMinutes.rawValue) == false)
    fifteenMin.reset()
    #expect(fifteenMin.backgroundedAt == nil)
    #expect(fifteenMin.shouldLockOnForeground(at: t0.addingTimeInterval(1000), timeoutSeconds: 900) == false)
}

@Test func quickAccessPINInputStateRespectsFourAndSixDigitLengths() {
    var state = QuickAccessPINInputState()

    // 4-digit PIN: filters non-digits and auto-submits at 4 digits
    #expect(state.update(raw: "12a3", length: .four, pending: false) == nil)
    #expect(state.digits == "123")
    #expect(state.isReady(for: .four) == false)
    #expect(state.submitIfValid(length: .four, pending: false) == nil)

    // While pending, does not submit even at 4 digits
    #expect(state.update(raw: "1234", length: .four, pending: true) == nil)
    #expect(state.digits == "1234")
    #expect(state.isReady(for: .four) == true)
    #expect(state.submitIfValid(length: .four, pending: true) == nil)

    // Manual submit once not pending clears digits
    #expect(state.submitIfValid(length: .four, pending: false) == "1234")
    #expect(state.digits == "")

    // 6-digit PIN: 4 digits is not ready; 6 digits auto-submits and clears
    #expect(state.update(raw: "1234", length: .six, pending: false) == nil)
    #expect(state.isReady(for: .six) == false)
    #expect(state.update(raw: "12-34-56-99", length: .six, pending: false) == "123456")
    #expect(state.digits == "")
}
