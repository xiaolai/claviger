import ClavigerCore
import Foundation
import Testing

@Test func quickAccessTouchIDAutoPromptPolicyArmsOnceAndEnforcesCancelCooldown() {
    var policy = QuickAccessTouchIDAutoPromptPolicy()
    let t0 = Date(timeIntervalSince1970: 1_700_000_000)

    // Cannot arm when unlocked, not enrolled, hardware unavailable, pending, hidden, or unfocused
    let unlocked = policy.shouldAutoTrigger(
        openToken: 1, phaseIsLocked: false, touchIDEnrolled: true, touchIDHardwareAvailable: true,
        pending: false, panelVisible: true, canAcceptFocus: true, now: t0
    )
    #expect(!unlocked)
    let notEnrolled = policy.shouldAutoTrigger(
        openToken: 1, phaseIsLocked: true, touchIDEnrolled: false, touchIDHardwareAvailable: true,
        pending: false, panelVisible: true, canAcceptFocus: true, now: t0
    )
    #expect(!notEnrolled)
    let noHardware = policy.shouldAutoTrigger(
        openToken: 1, phaseIsLocked: true, touchIDEnrolled: true, touchIDHardwareAvailable: false,
        pending: false, panelVisible: true, canAcceptFocus: true, now: t0
    )
    #expect(!noHardware)
    let isPending = policy.shouldAutoTrigger(
        openToken: 1, phaseIsLocked: true, touchIDEnrolled: true, touchIDHardwareAvailable: true,
        pending: true, panelVisible: true, canAcceptFocus: true, now: t0
    )
    #expect(!isPending)
    let hidden = policy.shouldAutoTrigger(
        openToken: 1, phaseIsLocked: true, touchIDEnrolled: true, touchIDHardwareAvailable: true,
        pending: false, panelVisible: false, canAcceptFocus: true, now: t0
    )
    #expect(!hidden)
    let unfocused = policy.shouldAutoTrigger(
        openToken: 1, phaseIsLocked: true, touchIDEnrolled: true, touchIDHardwareAvailable: true,
        pending: false, panelVisible: true, canAcceptFocus: false, now: t0
    )
    #expect(!unfocused)

    // Arms once for openToken 1
    let firstArm = policy.shouldAutoTrigger(
        openToken: 1, phaseIsLocked: true, touchIDEnrolled: true, touchIDHardwareAvailable: true,
        pending: false, panelVisible: true, canAcceptFocus: true, now: t0
    )
    #expect(firstArm)
    // Does not double-arm on the same openToken
    let secondSameToken = policy.shouldAutoTrigger(
        openToken: 1, phaseIsLocked: true, touchIDEnrolled: true, touchIDHardwareAvailable: true,
        pending: false, panelVisible: true, canAcceptFocus: true, now: t0.addingTimeInterval(1)
    )
    #expect(!secondSameToken)

    // Cancel starts 10s cooldown blocking re-arm even on a new openToken
    policy.recordCancel(now: t0.addingTimeInterval(2))
    let duringCooldown = policy.shouldAutoTrigger(
        openToken: 2, phaseIsLocked: true, touchIDEnrolled: true, touchIDHardwareAvailable: true,
        pending: false, panelVisible: true, canAcceptFocus: true, now: t0.addingTimeInterval(11.5)
    )
    #expect(!duringCooldown)

    // After cooldown expires, new openToken arms cleanly
    let afterCooldown = policy.shouldAutoTrigger(
        openToken: 2, phaseIsLocked: true, touchIDEnrolled: true, touchIDHardwareAvailable: true,
        pending: false, panelVisible: true, canAcceptFocus: true, now: t0.addingTimeInterval(12.1)
    )
    #expect(afterCooldown)

    // Unlock clears cooldown and lastAutoTriggeredOpenToken immediately
    policy.recordCancel(now: t0.addingTimeInterval(13))
    policy.clearCooldownOnUnlock()
    let afterUnlock = policy.shouldAutoTrigger(
        openToken: 2, phaseIsLocked: true, touchIDEnrolled: true, touchIDHardwareAvailable: true,
        pending: false, panelVisible: true, canAcceptFocus: true, now: t0.addingTimeInterval(13.5)
    )
    #expect(afterUnlock)
}

@Test func quickAccessFailClosedPolicyNeverDismissesWhileBiometricPromptIsActive() {
    #expect(!QuickAccessPresentationPolicy.shouldFailClosedDismiss(
        isPresented: true,
        panelVisible: true,
        appIsActive: false,
        panelIsKeyWindow: false,
        allowsNonActivatingKeyWindow: false,
        isBiometricPromptActive: true
    ))
    #expect(!QuickAccessPresentationPolicy.shouldFailClosedDismiss(
        isPresented: true,
        panelVisible: true,
        appIsActive: false,
        panelIsKeyWindow: false,
        allowsNonActivatingKeyWindow: true,
        isBiometricPromptActive: true
    ))
    #expect(QuickAccessPresentationPolicy.shouldFailClosedDismiss(
        isPresented: true,
        panelVisible: true,
        appIsActive: false,
        panelIsKeyWindow: false,
        allowsNonActivatingKeyWindow: false,
        isBiometricPromptActive: false
    ))
}

@Test func touchIDCancelErrorIsSilentAndQuickAccessSourcesGuardBiometricLifecycle() throws {
    #expect(PilotError.touchIDCancelled != PilotError.touchIDUnavailable)
    #expect(PilotError.touchIDCancelled.errorDescription == nil)

    let thisFile = URL(fileURLWithPath: #filePath)
    let appleDir = thisFile.deletingLastPathComponent().deletingLastPathComponent()

    let panelSrc = try String(contentsOf: appleDir.appendingPathComponent("Claviger/QuickAccessPanel.swift"), encoding: .utf8)
    let viewSrc = try String(contentsOf: appleDir.appendingPathComponent("Claviger/QuickAccessView.swift"), encoding: .utf8)
    let modelSrc = try String(contentsOf: appleDir.appendingPathComponent("Claviger/VaultModel.swift"), encoding: .utf8)

    #expect(panelSrc.contains("model?.isTouchIDPromptActive != true"))
    #expect(panelSrc.contains("isBiometricPromptActive:"))
    #expect(panelSrc.contains("maybeAutoTriggerBiometricUnlock()"))
    #expect(panelSrc.contains("cancelTouchIDPromptIfActive()"))

    #expect(viewSrc.contains("isPasswordOrPINPending"))
    #expect(viewSrc.contains(#"L10n("qa.footer.esc_close_touch_id")"#))
    #expect(viewSrc.contains(".keyboardShortcut(\"t\", modifiers: [.command])"))

    #expect(modelSrc.contains("var isTouchIDPromptActive = false"))
    #expect(modelSrc.contains("func cancelTouchIDPromptIfActive()"))
    #expect(modelSrc.contains(".touchIDCancelled"))
}

@Test func universalAutofillEngineExcludesWebSearchboxesAndIncreasesAXBudget() {
    #expect(UniversalAutofillEngine.axTraversalMaxDepth >= 28)
    #expect(UniversalAutofillEngine.axTraversalMaxNodes >= 2000)

    #expect(UniversalAutofillEngine.isWebSearchFieldElement(
        subrole: "AXSearchField",
        description: nil,
        identifier: nil,
        roleDescription: nil,
        inWebArea: false
    ))
    #expect(UniversalAutofillEngine.isWebSearchFieldElement(
        subrole: nil,
        description: "Search",
        identifier: "n-input-v-0-0-0",
        roleDescription: "search text field",
        inWebArea: true
    ))
    #expect(UniversalAutofillEngine.isWebSearchFieldElement(
        subrole: nil,
        description: "Find a domain",
        identifier: "site-search-input",
        roleDescription: "text field",
        inWebArea: true
    ))
    #expect(!UniversalAutofillEngine.isWebSearchFieldElement(
        subrole: nil,
        description: "Username",
        identifier: "acct_name",
        roleDescription: "text field",
        inWebArea: true
    ))
}

#if os(macOS)
private final class FillUsernameAndQuickAccessMockDelegate: NativeMessagingVaultDelegate, @unchecked Sendable {
    var lastCopyTotpFlag: Bool?
    var lastActiveTab: NativeMessagingActiveTab?
    let sampleID = UUID(uuidString: "11111111-1111-1111-1111-111111111111")!

    func nativeMessagingStatus() async -> NativeMessagingStatus {
        NativeMessagingStatus(unlocked: true, phase: "open", touchIDEnrolled: true)
    }

    func nativeMessagingMatches(for originURL: URL) async -> [NativeMessagingMatch] { [] }

    func nativeMessagingFillItem(id: UUID, origin: URL?, copyTotp: Bool) async -> Result<NativeMessagingFillPayload, NativeMessagingError> {
        lastCopyTotpFlag = copyTotp
        return .success(NativeMessagingFillPayload(
            itemId: id,
            username: "caesar",
            password: "super-secret-password",
            totp: "123456",
            totpCopied: copyTotp
        ))
    }

    func nativeMessagingSaveLogin(origin: URL, username: String, password: String, name: String?) async -> NativeMessagingSaveResult {
        NativeMessagingSaveResult(saved: true)
    }

    func nativeMessagingActiveTabUpdated(_ tab: NativeMessagingActiveTab) async {
        lastActiveTab = tab
    }
}

@Test func nativeMessagingServerSupportsFillUsernameTabIdAndQuickAccessFillResult() async throws {
    let dir = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: dir) }

    let server = NativeMessagingServer(socketURL: dir.appendingPathComponent("nm.sock"))
    let delegate = FillUsernameAndQuickAccessMockDelegate()
    try server.start(delegate: delegate)
    defer { server.stop() }

    let decoder = JSONDecoder()
    decoder.dateDecodingStrategy = .iso8601

    // 1. quickAccess.activeTabChanged preserves tabId
    let tabReq = """
    {"id":"req_1","method":"quickAccess.activeTabChanged","params":{"tabId":77,"origin":"https://www.name.com","title":"Name.com Login"}}
    """
    let tabRespData = await server.handleRequestData(Data(tabReq.utf8))
    let tabResp = try decoder.decode(NativeMessagingResponse.self, from: tabRespData)
    #expect(tabResp.ok == true)
    #expect(delegate.lastActiveTab?.tabId == 77)
    #expect(server.currentActiveTab?.tabId == 77)

    // 2. vault.resolveFill with userAction: "fillUsername" redacts password and sets totpCopied == false
    let fillUserReq = """
    {"id":"req_2","method":"vault.resolveFill","params":{"itemId":"11111111-1111-1111-1111-111111111111","origin":"https://www.name.com","userAction":"fillUsername"}}
    """
    let fillUserData = await server.handleRequestData(Data(fillUserReq.utf8))
    let fillUserResp = try decoder.decode(NativeMessagingResponse.self, from: fillUserData)
    #expect(fillUserResp.ok == true)
    #expect(delegate.lastCopyTotpFlag == false)
    #expect(fillUserResp.username == "caesar")
    #expect(fillUserResp.password == "")
    #expect(fillUserResp.totp == nil)
    #expect(fillUserResp.totpCopied == false)

    // 3. quickAccess.fillResult acknowledges cleanly
    let qaResultReq = """
    {"id":"req_3","method":"quickAccess.fillResult","params":{"requestId":"qa_test_1","ok":true,"filledCount":2,"totpCopied":true}}
    """
    let qaResultData = await server.handleRequestData(Data(qaResultReq.utf8))
    let qaResultResp = try decoder.decode(NativeMessagingResponse.self, from: qaResultData)
    #expect(qaResultResp.ok == true)
    #expect(qaResultResp.acknowledged == true)
}
#endif

@Test func vaultLockScreenTouchIDPolicyGuardsAutoPromptAndEmptyReturnInvoke() {
    // 1. Never auto-prompt when opt-in toggle is OFF (default)
    #expect(!VaultLockScreenPolicy.shouldAutoPromptTouchID(
        autoPromptEnabled: false,
        phaseIsLocked: true,
        isOnlineSignIn: false,
        touchIDEnrolled: true,
        touchIDHardwareAvailable: true,
        pending: false,
        didAutoTrigger: false,
        appIsActive: true,
        mainWindowIsKey: true,
        mainWindowIsVisible: true,
        hasAttachedSheet: false
    ))

    // 2. When ON, only auto-prompt when app is active, main window is key & visible, and no sheet is attached
    #expect(VaultLockScreenPolicy.shouldAutoPromptTouchID(
        autoPromptEnabled: true,
        phaseIsLocked: true,
        isOnlineSignIn: false,
        touchIDEnrolled: true,
        touchIDHardwareAvailable: true,
        pending: false,
        didAutoTrigger: false,
        appIsActive: true,
        mainWindowIsKey: true,
        mainWindowIsVisible: true,
        hasAttachedSheet: false
    ))

    #expect(!VaultLockScreenPolicy.shouldAutoPromptTouchID(
        autoPromptEnabled: true,
        phaseIsLocked: true,
        isOnlineSignIn: false,
        touchIDEnrolled: true,
        touchIDHardwareAvailable: true,
        pending: false,
        didAutoTrigger: false,
        appIsActive: false,
        mainWindowIsKey: true,
        mainWindowIsVisible: true,
        hasAttachedSheet: false
    ))

    #expect(!VaultLockScreenPolicy.shouldAutoPromptTouchID(
        autoPromptEnabled: true,
        phaseIsLocked: true,
        isOnlineSignIn: false,
        touchIDEnrolled: true,
        touchIDHardwareAvailable: true,
        pending: false,
        didAutoTrigger: false,
        appIsActive: true,
        mainWindowIsKey: false,
        mainWindowIsVisible: true,
        hasAttachedSheet: false
    ))

    #expect(!VaultLockScreenPolicy.shouldAutoPromptTouchID(
        autoPromptEnabled: true,
        phaseIsLocked: true,
        isOnlineSignIn: false,
        touchIDEnrolled: true,
        touchIDHardwareAvailable: true,
        pending: false,
        didAutoTrigger: false,
        appIsActive: true,
        mainWindowIsKey: true,
        mainWindowIsVisible: true,
        hasAttachedSheet: true
    ))

    #expect(!VaultLockScreenPolicy.shouldAutoPromptTouchID(
        autoPromptEnabled: true,
        phaseIsLocked: true,
        isOnlineSignIn: false,
        touchIDEnrolled: true,
        touchIDHardwareAvailable: true,
        pending: false,
        didAutoTrigger: true,
        appIsActive: true,
        mainWindowIsKey: true,
        mainWindowIsVisible: true,
        hasAttachedSheet: false
    ))

    // 3. Pressing Return on empty master password field invokes Touch ID on demand when locked + enrolled
    #expect(VaultLockScreenPolicy.shouldInvokeTouchIDOnEmptyPasswordSubmit(
        passwordIsEmpty: true,
        phaseIsLocked: true,
        isOnlineSignIn: false,
        touchIDEnrolled: true,
        touchIDHardwareAvailable: true,
        pending: false
    ))

    #expect(!VaultLockScreenPolicy.shouldInvokeTouchIDOnEmptyPasswordSubmit(
        passwordIsEmpty: false,
        phaseIsLocked: true,
        isOnlineSignIn: false,
        touchIDEnrolled: true,
        touchIDHardwareAvailable: true,
        pending: false
    ))

    #expect(!VaultLockScreenPolicy.shouldInvokeTouchIDOnEmptyPasswordSubmit(
        passwordIsEmpty: true,
        phaseIsLocked: true,
        isOnlineSignIn: false,
        touchIDEnrolled: false,
        touchIDHardwareAvailable: true,
        pending: false
    ))

    #expect(!VaultLockScreenPolicy.shouldInvokeTouchIDOnEmptyPasswordSubmit(
        passwordIsEmpty: true,
        phaseIsLocked: true,
        isOnlineSignIn: true,
        touchIDEnrolled: true,
        touchIDHardwareAvailable: true,
        pending: false
    ))
}

@Test func vaultWindowAndSettingsWireAutoPromptToggleAndInlineTouchID() throws {
    let thisFile = URL(fileURLWithPath: #filePath)
    let appleDir = thisFile.deletingLastPathComponent().deletingLastPathComponent()

    let windowSrc = try String(contentsOf: appleDir.appendingPathComponent("Claviger/VaultWindow.swift"), encoding: .utf8)
    let settingsSrc = try String(contentsOf: appleDir.appendingPathComponent("Claviger/VaultSettingsView.swift"), encoding: .utf8)
    let prefsSrc = try String(contentsOf: appleDir.appendingPathComponent("Claviger/ClavigerPreferences.swift"), encoding: .utf8)
    let panelSrc = try String(contentsOf: appleDir.appendingPathComponent("Claviger/QuickAccessPanel.swift"), encoding: .utf8)

    #expect(windowSrc.contains("@AppStorage(\"pref.autoPromptTouchID\")"))
    #expect(windowSrc.contains("VaultLockScreenPolicy.shouldAutoPromptTouchID("))
    #expect(windowSrc.contains("VaultLockScreenPolicy.shouldInvokeTouchIDOnEmptyPasswordSubmit("))
    #expect(windowSrc.contains("ClavigerAppDelegate.isMainVaultWindow($0)"))
    #expect(windowSrc.contains("Image(systemName: \"touchid\")"))
    #expect(windowSrc.contains("L10n(\"auth.touch_id.return_hint\")"))

    #expect(settingsSrc.contains("settings.biometrics.auto_prompt"))
    #expect(settingsSrc.contains("$prefs.autoPromptTouchID"))
    #expect(prefsSrc.contains("pref.autoPromptTouchID"))
    #expect(prefsSrc.contains("as? Bool ?? false"))
    #expect(panelSrc.contains("ClavigerPreferences.shared.autoPromptTouchID"))
}
