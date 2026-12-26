#if canImport(AppKit)
import AppKit
#endif
import ClavigerCore
import Foundation
import Testing

@Test func nonBrowserWebAreaAuthorizationFailsClosedOnNilOriginEmptyRulesOrMismatch() throws {
    let initial = try #require(URL(string: "https://coinmarketcap.com"))
    let live = try #require(URL(string: "https://coinmarketcap.com/login"))
    let evil = try #require(URL(string: "https://evil.example"))
    let insecure = try #require(URL(string: "http://coinmarketcap.com"))
    let differentPort = try #require(URL(string: "https://coinmarketcap.com:8443"))
    let other = try #require(URL(string: "https://other.example"))
    let rules = [SavedURIRule(uri: "coinmarketcap.com")]

    func authorize(_ live: URL?, _ initial: URL?, _ rules: [SavedURIRule]) -> URL? {
        QuickAccessPresentationPolicy.authorizeNonBrowserWebAreaOrigin(
            liveFocusedWebOrigin: live,
            expectedInitialOrigin: initial,
            authorizedURIRules: rules
        )
    }

    #expect(authorize(nil, initial, rules) == nil)
    #expect(authorize(live, nil, rules) == nil)
    #expect(authorize(live, initial, []) == nil)
    #expect(authorize(evil, initial, [SavedURIRule(uri: "evil.example")]) == nil)
    #expect(authorize(insecure, initial, [SavedURIRule(uri: "http://coinmarketcap.com")]) == nil)
    #expect(authorize(differentPort, initial, rules) == nil)
    #expect(authorize(other, other, rules) == nil)
    #expect(authorize(live, initial, [SavedURIRule(uri: "https://coinmarketcap.com/account", match: 3)]) == nil)
    #expect(authorize(live, initial, rules) == live)
}

@Test func staleExternalAppFallbackExpiresAndDoesNotHijackOldApp() throws {
    let selfPID: Int32 = 9001
    let externalPID: Int32 = 86571
    let selfBundle = "pro.claviger.macos"
    let externalBundle = "com.webcatalog.juli.coinmarketcap"
    let t0 = Date(timeIntervalSince1970: 1_000)
    let maxAge: TimeInterval = 15
    var state = QuickAccessSessionState()
    state.recordActivatedApp(
        pid: externalPID, bundleID: externalBundle, selfPID: selfPID, selfBundleID: selfBundle, at: t0
    )
    state.recordActivatedApp(
        pid: selfPID, bundleID: selfBundle, selfPID: selfPID, selfBundleID: selfBundle, at: t0.addingTimeInterval(4)
    )
    #expect(state.lastExternalAppActivatedAt == t0)

    for (elapsed, expectedPID): (TimeInterval, Int32?) in [(5, externalPID), (15, externalPID), (20, nil), (-1, nil)] {
        state.beginShow(
            frontmostPID: selfPID, frontmostBundleID: selfBundle,
            selfPID: selfPID, selfBundleID: selfBundle,
            now: t0.addingTimeInterval(elapsed), maxFallbackAge: maxAge
        )
        #expect(state.previousAppPID == expectedPID)
        #expect(state.previousAppBundleID == (expectedPID == nil ? nil : externalBundle))
        let dismissedPID = state.endDismiss()
        #expect(dismissedPID == expectedPID)
    }

    let refreshedAt = t0.addingTimeInterval(25)
    state.beginShow(
        frontmostPID: externalPID, frontmostBundleID: externalBundle,
        selfPID: selfPID, selfBundleID: selfBundle, now: refreshedAt, maxFallbackAge: maxAge
    )
    #expect(state.previousAppPID == externalPID)
    #expect(state.lastExternalAppActivatedAt == refreshedAt)

    let panelFile = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("Claviger/QuickAccessPanel.swift")
    let source = try String(contentsOf: panelFile, encoding: .utf8)
    let paste = try #require(source.range(of: "func dismissAndPaste("))
    let fill = try #require(source.range(of: "func dismissAndUniversalAutofill("))
    let pasteSource = source[paste.lowerBound..<fill.lowerBound]
    #expect(!pasteSource.contains("verifiedNonBrowserWebOrigin"))
    #expect(pasteSource.contains("paste fallback=unverifiedWebArea"))

    let verify = try #require(source.range(of: "func verifiedNonBrowserWebOrigin("))
    let copy = try #require(source.range(of: "func dismissWithCopyFeedback("))
    let verifySource = source[verify.lowerBound..<copy.lowerBound]
    #expect(verifySource.contains("readFocusedWebAreaURL"))
    #expect(verifySource.contains("authorizeNonBrowserWebAreaOrigin"))
    #expect(!verifySource.contains("readWebAreaURL"))
}

@Test func quickAccessRoutesNavigationAndCopyShortcuts() {
    #expect(QuickAccessKeyRouter.action(
        keyCode: QuickAccessKeyRouter.keyCodeEscape,
        charactersIgnoringModifiers: "\u{1B}",
        modifiers: []
    ) == .dismiss)

    #expect(QuickAccessKeyRouter.action(
        keyCode: QuickAccessKeyRouter.keyCodeDownArrow,
        charactersIgnoringModifiers: nil,
        modifiers: []
    ) == .moveDown)

    #expect(QuickAccessKeyRouter.action(
        keyCode: QuickAccessKeyRouter.keyCodeUpArrow,
        charactersIgnoringModifiers: nil,
        modifiers: []
    ) == .moveUp)

    #expect(QuickAccessKeyRouter.action(
        keyCode: QuickAccessKeyRouter.keyCodeReturn,
        charactersIgnoringModifiers: "\r",
        modifiers: []
    ) == .submit)

    #expect(QuickAccessKeyRouter.action(
        keyCode: QuickAccessKeyRouter.keyCodeKeypadEnter,
        charactersIgnoringModifiers: "\r",
        modifiers: []
    ) == .submit)

    #expect(QuickAccessKeyRouter.action(
        keyCode: QuickAccessKeyRouter.keyCodeC,
        charactersIgnoringModifiers: "c",
        modifiers: [.command]
    ) == .copyUsername)

    #expect(QuickAccessKeyRouter.action(
        keyCode: QuickAccessKeyRouter.keyCodeC,
        charactersIgnoringModifiers: "c",
        modifiers: [.command],
        hasTextSelection: true
    ) == nil)

    #expect(QuickAccessKeyRouter.action(
        keyCode: QuickAccessKeyRouter.keyCodeC,
        charactersIgnoringModifiers: "C",
        modifiers: [.command, .shift]
    ) == .copyPassword)

    #expect(QuickAccessKeyRouter.action(
        keyCode: QuickAccessKeyRouter.keyCodeC,
        charactersIgnoringModifiers: "c",
        modifiers: [.command, .option]
    ) == .copyOTP)

    #expect(QuickAccessKeyRouter.action(
        keyCode: QuickAccessKeyRouter.keyCodeO,
        charactersIgnoringModifiers: "o",
        modifiers: [.command]
    ) == .openInMainWindow)

    // Plain typing passes through to the search field
    #expect(QuickAccessKeyRouter.action(
        keyCode: QuickAccessKeyRouter.keyCodeC,
        charactersIgnoringModifiers: "c",
        modifiers: []
    ) == nil)
}

@Test func vaultWindowRoutes1PasswordCopyShortcutsWithoutHijackingTextEditing() {
    // List/inspector selected, not editing, no selection -> 1Password habit shortcuts
    #expect(QuickAccessKeyRouter.vaultWindowAction(
        keyCode: QuickAccessKeyRouter.keyCodeC,
        charactersIgnoringModifiers: "c",
        modifiers: [.command],
        isEditingText: false,
        hasTextSelection: false
    ) == .copyUsername)

    #expect(QuickAccessKeyRouter.vaultWindowAction(
        keyCode: QuickAccessKeyRouter.keyCodeC,
        charactersIgnoringModifiers: "C",
        modifiers: [.command, .shift],
        isEditingText: false,
        hasTextSelection: false
    ) == .copyPassword)

    #expect(QuickAccessKeyRouter.vaultWindowAction(
        keyCode: QuickAccessKeyRouter.keyCodeC,
        charactersIgnoringModifiers: "c",
        modifiers: [.command, .option],
        isEditingText: false,
        hasTextSelection: false
    ) == .copyOTP)

    // When user highlighted selectable text in inspector, Cmd+C must copy the selected text
    #expect(QuickAccessKeyRouter.vaultWindowAction(
        keyCode: QuickAccessKeyRouter.keyCodeC,
        charactersIgnoringModifiers: "c",
        modifiers: [.command],
        isEditingText: false,
        hasTextSelection: true
    ) == nil)

    // When user is actively editing in a text field / search bar / form, none of these hijack editing
    #expect(QuickAccessKeyRouter.vaultWindowAction(
        keyCode: QuickAccessKeyRouter.keyCodeC,
        charactersIgnoringModifiers: "c",
        modifiers: [.command],
        isEditingText: true,
        hasTextSelection: false
    ) == nil)

    #expect(QuickAccessKeyRouter.vaultWindowAction(
        keyCode: QuickAccessKeyRouter.keyCodeC,
        charactersIgnoringModifiers: "C",
        modifiers: [.command, .shift],
        isEditingText: true,
        hasTextSelection: false
    ) == nil)

    #expect(QuickAccessKeyRouter.vaultWindowAction(
        keyCode: QuickAccessKeyRouter.keyCodeC,
        charactersIgnoringModifiers: "c",
        modifiers: [.command, .option],
        isEditingText: true,
        hasTextSelection: false
    ) == nil)
}

@Test func quickAccessSessionStateCapturesPreviousAppAndResetsAcrossReopenCycles() {
    let selfBundle = "com.xiaolai.claviger"
    #expect(QuickAccessPresentationPolicy.shouldCaptureFrontmost(
        candidateBundleID: "com.google.Chrome",
        selfBundleID: selfBundle
    ) == true)
    #expect(QuickAccessPresentationPolicy.shouldCaptureFrontmost(
        candidateBundleID: "com.xiaolai.claviger",
        selfBundleID: selfBundle
    ) == false)
    #expect(QuickAccessPresentationPolicy.shouldCaptureFrontmost(
        candidateBundleID: "COM.XIAOLAI.CLAVIGER",
        selfBundleID: selfBundle
    ) == false)

    var state = QuickAccessSessionState()
    #expect(state.isPresented == false)
    #expect(state.openToken == 0)

    // 1st trigger from Chrome
    let gen1 = state.beginShow(frontmostPID: 4201, frontmostBundleID: "com.google.Chrome", selfBundleID: selfBundle)
    #expect(state.isPresented == true)
    #expect(state.openToken == 1)
    #expect(state.previousAppPID == 4201)
    #expect(state.previousAppBundleID == "com.google.Chrome")

    // Dismiss restores Chrome and clears state + bumps generation to invalidate stale async focus blocks
    let restored1 = state.endDismiss()
    #expect(restored1 == 4201)
    #expect(state.isPresented == false)
    #expect(state.previousAppPID == nil)
    #expect(state.presentationGeneration > gen1)

    // 2nd trigger from Safari
    let gen2 = state.beginShow(frontmostPID: 5302, frontmostBundleID: "com.apple.Safari", selfBundleID: selfBundle)
    #expect(state.isPresented == true)
    #expect(state.openToken == 2)
    #expect(state.previousAppPID == 5302)
    #expect(gen2 > gen1)

    // Re-trigger while Claviger itself is frontmost must NOT overwrite previousApp with self
    _ = state.beginShow(frontmostPID: 9999, frontmostBundleID: selfBundle, selfBundleID: selfBundle)
    #expect(state.previousAppPID == 5302)
    #expect(state.previousAppBundleID == "com.apple.Safari")
    #expect(state.openToken == 3)

    let restored2 = state.endDismiss()
    #expect(restored2 == 5302)
    #expect(state.isPresented == false)
}

@Test func directFillStrategyPlansAccessibilityPasteAndFallbackCleanly() {
    // 1. Accessibility granted + AX direct fill succeeded
    #expect(UniversalAutofillEngine.planDirectFill(
        accessibilityTrusted: true,
        hasTargetApp: true,
        axResult: .filledViaAccessibility(filledUsername: true, filledPassword: true),
        username: "alice",
        password: "secret"
    ) == .accessibilityDirect(filledUsername: true, filledPassword: true))

    // 2. Accessibility granted + AX couldn't find/write fields:
    //    - When auto-paste is OFF (default), do NOT synthesize Cmd+V; fall back to clipboard.
    #expect(UniversalAutofillEngine.planDirectFill(
        accessibilityTrusted: true,
        hasTargetApp: true,
        axResult: .fallbackToClipboard(reason: .noLoginFieldsFound),
        username: "alice",
        password: "secret",
        allowSyntheticPaste: false
    ) == .clipboardFallbackAutoPasteDisabled(text: "secret"))

    //    - When auto-paste is ON, use transient paste + restore.
    #expect(UniversalAutofillEngine.planDirectFill(
        accessibilityTrusted: true,
        hasTargetApp: true,
        axResult: .fallbackToClipboard(reason: .noLoginFieldsFound),
        username: "alice",
        password: "secret",
        allowSyntheticPaste: true
    ) == .pasteWithClipboardRestore(text: "secret"))

    #expect(UniversalAutofillEngine.planDirectFill(
        accessibilityTrusted: true,
        hasTargetApp: true,
        axResult: .fallbackToClipboard(reason: .axWriteRejected),
        username: "alice",
        password: "",
        allowSyntheticPaste: true
    ) == .pasteWithClipboardRestore(text: "alice"))

    // 3. Accessibility NOT granted -> clipboard fallback with Accessibility guidance HUD
    #expect(UniversalAutofillEngine.planDirectFill(
        accessibilityTrusted: false,
        hasTargetApp: true,
        axResult: nil,
        username: "alice",
        password: "secret",
        allowSyntheticPaste: true
    ) == .clipboardFallbackNeedsAccessibility(text: "secret"))

    // 4. No previous target app -> plain clipboard fallback
    #expect(UniversalAutofillEngine.planDirectFill(
        accessibilityTrusted: true,
        hasTargetApp: false,
        axResult: nil,
        username: "alice",
        password: "secret",
        allowSyntheticPaste: true
    ) == .clipboardFallbackNoTargetApp(text: "secret"))

    // 5. Missing credentials -> no-op
    #expect(UniversalAutofillEngine.planDirectFill(
        accessibilityTrusted: true,
        hasTargetApp: true,
        axResult: nil,
        username: "",
        password: nil,
        allowSyntheticPaste: true
    ) == .noCredentials)
}

@Test func vaultWindowBindsSelectionWithoutReentrantSetter() throws {
    let thisFile = URL(fileURLWithPath: #filePath)
    let clavigerDir = thisFile
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("Claviger")
    let windowSource = try String(contentsOf: clavigerDir.appendingPathComponent("VaultWindow.swift"), encoding: .utf8)
    let modelSource = try String(contentsOf: clavigerDir.appendingPathComponent("VaultModel.swift"), encoding: .utf8)

    let coreDir = thisFile
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("ClavigerCore")
    let coordinatorSource = try String(contentsOf: coreDir.appendingPathComponent("SelectionDetailCoordinator.swift"), encoding: .utf8)
    let iconSource = try String(contentsOf: clavigerDir.appendingPathComponent("ClavigerIconComponents.swift"), encoding: .utf8)

    #expect(windowSource.contains("List(selection: $model.workspaceSelections)"))
    #expect(!windowSource.contains("List(selection: Binding(get: { model.selection }, set: model.select))"))
    #expect(!windowSource.contains("List(selection: Binding(get: { model.workspaceSelection }"))
    #expect(!windowSource.contains("List(selection: Binding(get: { model.workspaceSelections }"))
    #expect(windowSource.contains("InspectorSectionCard"))
    #expect(windowSource.contains("item-inspector-scroll"))
    #expect(modelSource.contains("func syncSelection(_ id: UUID?"))
    #expect(modelSource.contains("selectionCoordinator.sync("))
    #expect(coordinatorSource.contains("activeTask?.cancel()"))
    #expect(iconSource.contains("NSViewRepresentable"))
    #expect(iconSource.contains("NSButton"))

    let panelSource = try String(contentsOf: clavigerDir.appendingPathComponent("QuickAccessPanel.swift"), encoding: .utf8)
    #expect(panelSource.contains("override var canBecomeKey: Bool { true }"))
    #expect(panelSource.contains("override var canBecomeMain: Bool { true }"))
    #expect(panelSource.contains("func windowDidBecomeKey("))
    #expect(panelSource.contains("panel?.makeFirstResponder(nil)"))
    // Panel must initialize in normal activating mode (styleMask: [.borderless]) and only
    // apply .nonactivatingPanel dynamically when macOS Secure Event Input is active.
    #expect(panelSource.contains("styleMask: [.borderless],"))
    #expect(panelSource.contains("IsSecureEventInputEnabled()"))
    #expect(panelSource.contains("QuickAccessPresentationPolicy.activationMode("))
    #expect(panelSource.contains("QuickAccessCarbonHotKeyRegistrar()"))
}

#if canImport(AppKit)
private final class TestKeyPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { true }
}

@MainActor
@Test func quickAccessPanelFocusTargetsFirstVisibleEditableTextFieldAcrossCycles() {
    let panel = TestKeyPanel(
        contentRect: NSRect(x: 0, y: 0, width: 400, height: 200),
        styleMask: [.borderless],
        backing: .buffered,
        defer: false
    )
    let root = NSView(frame: NSRect(x: 0, y: 0, width: 400, height: 200))

    let hiddenContainer = NSView(frame: .zero)
    hiddenContainer.isHidden = true
    let hiddenField = NSTextField(frame: NSRect(x: 0, y: 0, width: 100, height: 24))
    hiddenField.isEditable = true
    hiddenField.isEnabled = true
    hiddenContainer.addSubview(hiddenField)

    let disabledField = NSTextField(frame: NSRect(x: 0, y: 30, width: 100, height: 24))
    disabledField.isEditable = true
    disabledField.isEnabled = false

    let labelField = NSTextField(labelWithString: "Title")
    let searchField = NSTextField(frame: NSRect(x: 0, y: 60, width: 200, height: 28))
    searchField.isEditable = true
    searchField.isEnabled = true

    root.addSubview(hiddenContainer)
    root.addSubview(disabledField)
    root.addSubview(labelField)
    root.addSubview(searchField)
    panel.contentView = root

    #expect(QuickAccessPanelFocus.firstEditableTextField(in: root) === searchField)
    #expect(QuickAccessPanelFocus.focusFirstTextField(in: panel))
    #expect(panel.initialFirstResponder === searchField)
    let firstEditor = panel.firstResponder as? NSTextView
    #expect(firstEditor?.delegate as? NSTextField === searchField)

    // Simulate 2nd and 3rd dismiss -> re-summon cycles (with existing text selected)
    searchField.stringValue = "github"
    panel.makeFirstResponder(nil)
    #expect(QuickAccessPanelFocus.focusFirstTextField(in: panel))
    let secondEditor = panel.firstResponder as? NSTextView
    #expect(secondEditor?.delegate as? NSTextField === searchField)
    #expect(secondEditor?.selectedRange().length == "github".count)

    panel.makeFirstResponder(nil)
    #expect(QuickAccessPanelFocus.focusFirstTextField(in: panel))
    let thirdEditor = panel.firstResponder as? NSTextView
    #expect(thirdEditor?.delegate as? NSTextField === searchField)
    #expect(QuickAccessPanelFocus.hasEditableTextFieldFirstResponder(in: panel))
}

@MainActor
@Test func quickAccessPanelFocusPrioritizesRoleTaggedFieldsAndFailClosedPolicy() {
    // Fail-closed security guard policy matrix
    #expect(QuickAccessPresentationPolicy.shouldFailClosedDismiss(
        isPresented: true, panelVisible: true, appIsActive: true, panelIsKeyWindow: true
    ) == false)
    #expect(QuickAccessPresentationPolicy.shouldFailClosedDismiss(
        isPresented: true, panelVisible: true, appIsActive: false, panelIsKeyWindow: true
    ) == true)
    #expect(QuickAccessPresentationPolicy.shouldFailClosedDismiss(
        isPresented: true, panelVisible: true, appIsActive: true, panelIsKeyWindow: false
    ) == true)
    #expect(QuickAccessPresentationPolicy.shouldFailClosedDismiss(
        isPresented: true, panelVisible: false, appIsActive: false, panelIsKeyWindow: false
    ) == true)
    #expect(QuickAccessPresentationPolicy.shouldFailClosedDismiss(
        isPresented: false, panelVisible: true, appIsActive: false, panelIsKeyWindow: false
    ) == false)

    // Role-priority ordering: reprompt > pin > masterPassword > search
    let panel = TestKeyPanel(
        contentRect: NSRect(x: 0, y: 0, width: 420, height: 240),
        styleMask: [.borderless],
        backing: .buffered,
        defer: false
    )
    let root = NSView(frame: NSRect(x: 0, y: 0, width: 420, height: 240))

    let searchField = NSTextField(frame: NSRect(x: 0, y: 0, width: 200, height: 28))
    searchField.isEditable = true
    searchField.isEnabled = true
    searchField.setAccessibilityIdentifier(QuickAccessFocusRole.search.rawValue)

    let masterField = NSSecureTextField(frame: NSRect(x: 0, y: 40, width: 200, height: 24))
    masterField.isEditable = true
    masterField.isEnabled = true
    masterField.setAccessibilityIdentifier(QuickAccessFocusRole.masterPassword.rawValue)

    let pinField = NSSecureTextField(frame: NSRect(x: 0, y: 80, width: 200, height: 24))
    pinField.isEditable = true
    pinField.isEnabled = true
    pinField.setAccessibilityIdentifier(QuickAccessFocusRole.pin.rawValue)

    let repromptField = NSSecureTextField(frame: NSRect(x: 0, y: 120, width: 200, height: 24))
    repromptField.isEditable = true
    repromptField.isEnabled = true
    repromptField.setAccessibilityIdentifier(QuickAccessFocusRole.reprompt.rawValue)

    // Deliberately add in reverse priority order to prove role priority beats DFS order
    root.addSubview(searchField)
    root.addSubview(masterField)
    root.addSubview(pinField)
    root.addSubview(repromptField)
    panel.contentView = root

    #expect(QuickAccessPanelFocus.preferredEditableTextField(in: root) === repromptField)
    #expect(QuickAccessPanelFocus.focusPrimaryField(in: panel))
    #expect((panel.firstResponder as? NSTextView)?.delegate as? NSTextField === repromptField)

    // Explicit preferredRole overrides priority when requested (e.g. Cmd+K -> search)
    #expect(QuickAccessPanelFocus.focusPrimaryField(in: panel, preferredRole: .search))
    #expect((panel.firstResponder as? NSTextView)?.delegate as? NSTextField === searchField)

    // Removing reprompt -> PIN wins over masterPassword and search
    repromptField.removeFromSuperview()
    #expect(QuickAccessPanelFocus.preferredEditableTextField(in: root) === pinField)

    // Removing PIN -> masterPassword wins over search
    pinField.removeFromSuperview()
    #expect(QuickAccessPanelFocus.preferredEditableTextField(in: root) === masterField)

    // Removing masterPassword -> search wins
    masterField.removeFromSuperview()
    #expect(QuickAccessPanelFocus.preferredEditableTextField(in: root) === searchField)
}

@Test @MainActor func quickAccessFrontmostTrackingPreservesLastExternalAppAcrossSelfActivation() throws {
    let selfBundle = "pro.claviger.macos"
    let selfPID: Int32 = 9001

    // Same PID is ignored even if bundle ID is missing or differs
    #expect(QuickAccessPresentationPolicy.shouldCaptureFrontmost(
        candidateBundleID: nil,
        selfBundleID: selfBundle,
        candidatePID: selfPID,
        selfPID: selfPID
    ) == false)

    var state = QuickAccessSessionState()
    // Workspace observes user working in WebCatalog app, then switching to Claviger main window
    state.recordActivatedApp(
        pid: 86571,
        bundleID: "com.webcatalog.juli.coinmarketcap",
        selfPID: selfPID,
        selfBundleID: selfBundle
    )
    state.recordActivatedApp(
        pid: selfPID,
        bundleID: selfBundle,
        selfPID: selfPID,
        selfBundleID: selfBundle
    )
    #expect(state.lastExternalAppPID == 86571)
    #expect(state.lastExternalAppBundleID == "com.webcatalog.juli.coinmarketcap")

    // Summoning Quick Access while Claviger itself is frontmost (e.g. menu bar or VaultWindow active)
    // must recover lastExternalApp instead of leaving previousApp nil.
    _ = state.beginShow(
        frontmostPID: selfPID,
        frontmostBundleID: selfBundle,
        selfPID: selfPID,
        selfBundleID: selfBundle
    )
    #expect(state.previousAppPID == 86571)
    #expect(state.previousAppBundleID == "com.webcatalog.juli.coinmarketcap")

    // Dismiss clears active session target but retains lastExternalApp for subsequent menu-bar summons
    let restored = state.endDismiss()
    #expect(restored == 86571)
    #expect(state.previousAppPID == nil)
    #expect(state.lastExternalAppPID == 86571)

    // Re-opening from menu bar while Claviger is still active still remembers the external app
    _ = state.beginShow(
        frontmostPID: selfPID,
        frontmostBundleID: selfBundle,
        selfPID: selfPID,
        selfBundleID: selfBundle
    )
    #expect(state.previousAppPID == 86571)

    // Verify QuickAccessPanel wires continuous workspace tracking, yield-before-orderOut, and polled handoff
    let thisFile = URL(fileURLWithPath: #filePath)
    let panelFile = thisFile
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("Claviger/QuickAccessPanel.swift")
    let src = try String(contentsOf: panelFile, encoding: .utf8)
    #expect(src.contains("NSWorkspace.didActivateApplicationNotification"))
    #expect(src.contains("QuickAccessFocusHandoff.waitForFrontmost"))
    let yieldRange = try #require(src.range(of: "NSApp.yieldActivation(to: app)"))
    let orderOutRange = try #require(src.range(of: "panel?.orderOut(nil)", range: yieldRange.lowerBound..<src.endIndex))
    #expect(yieldRange.lowerBound < orderOutRange.lowerBound)
}

@Test @MainActor func quickAccessFocusHandoffPollsRetriesAndSettlesCleanly() async {
    // 1. Immediate frontmost -> settles once, zero retries
    var immediateSleeps = [Duration]()
    var immediateRetries = 0
    let okImmediate = await QuickAccessFocusHandoff.waitForFrontmost(
        timeout: .milliseconds(600),
        pollInterval: .milliseconds(15),
        retryActivateAfter: .milliseconds(60),
        settleDelay: .milliseconds(50),
        isTargetFrontmost: { true },
        onRetryActivate: { immediateRetries += 1 },
        sleep: { immediateSleeps.append($0) }
    )
    #expect(okImmediate == true)
    #expect(immediateRetries == 0)
    #expect(immediateSleeps == [.milliseconds(50)])

    // 2. Slow Electron app becomes frontmost on check #6 (75ms) -> triggers 1 retry at 60ms, then settles
    var slowChecks = 0
    var slowRetries = 0
    var slowSleeps = [Duration]()
    let okSlow = await QuickAccessFocusHandoff.waitForFrontmost(
        timeout: .milliseconds(600),
        pollInterval: .milliseconds(15),
        retryActivateAfter: .milliseconds(60),
        settleDelay: .milliseconds(50),
        isTargetFrontmost: {
            slowChecks += 1
            return slowChecks >= 6
        },
        onRetryActivate: { slowRetries += 1 },
        sleep: { slowSleeps.append($0) }
    )
    #expect(okSlow == true)
    #expect(slowRetries == 1)
    #expect(slowSleeps.last == .milliseconds(50))

    // 3. Target never becomes frontmost -> retries once, times out cleanly with false
    var timeoutRetries = 0
    let okTimeout = await QuickAccessFocusHandoff.waitForFrontmost(
        timeout: .milliseconds(90),
        pollInterval: .milliseconds(15),
        retryActivateAfter: .milliseconds(45),
        settleDelay: .milliseconds(50),
        isTargetFrontmost: { false },
        onRetryActivate: { timeoutRetries += 1 },
        sleep: { _ in }
    )
    #expect(okTimeout == false)
    #expect(timeoutRetries == 1)
}
#endif
