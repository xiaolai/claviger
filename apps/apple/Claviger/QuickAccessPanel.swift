import AppKit
#if !CLAVIGER_APP_STORE
import ApplicationServices
#endif
import Carbon.HIToolbox
import ClavigerCore
import Observation
import os
import SwiftUI

@Observable @MainActor
final class QuickAccessContext {
    var appName: String?
    var bundleID: String?
    var activeTabURL: URL?
    var activeTabTitle: String?
    var urlSource: AutofillURLSource = .none
    var isPresented: Bool = false
    var openToken: Int = 0
    @ObservationIgnored var keyActionHandler: ((QuickAccessKeyAction) -> Bool)?

    var autofillContext: AutofillContext {
        AutofillContext(
            appName: appName,
            bundleID: bundleID,
            activeTabURL: activeTabURL,
            activeTabTitle: activeTabTitle,
            urlSource: urlSource
        )
    }
}

private final class FloatingQuickAccessPanel: NSPanel {
    var onEscape: (() -> Void)?
    var onKeyAction: ((QuickAccessKeyAction) -> Bool)?
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { true }

    override func cancelOperation(_ sender: Any?) {
        onEscape?()
    }

    override func sendEvent(_ event: NSEvent) {
        if event.type == .keyDown {
            let flags = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
            var modifiers: QuickAccessKeyModifiers = []
            if flags.contains(.command) { modifiers.insert(.command) }
            if flags.contains(.shift) { modifiers.insert(.shift) }
            if flags.contains(.option) { modifiers.insert(.option) }
            if flags.contains(.control) { modifiers.insert(.control) }
            let hasTextSelection = (firstResponder as? NSTextView)?.selectedRange().length ?? 0 > 0
            if let action = QuickAccessKeyRouter.action(
                keyCode: event.keyCode,
                charactersIgnoringModifiers: event.charactersIgnoringModifiers,
                modifiers: modifiers,
                hasTextSelection: hasTextSelection
            ) {
                if onKeyAction?(action) == true {
                    return
                }
                if action == .dismiss {
                    onEscape?()
                    return
                }
            }
        }
        super.sendEvent(event)
    }
}

@MainActor
final class QuickAccessController: NSObject, NSWindowDelegate {
    static let shared = QuickAccessController()
    private static let logger = Logger(subsystem: "pro.claviger.macos", category: "QuickAccess")

    private var panel: FloatingQuickAccessPanel?
    private let hotKeyRegistrar = QuickAccessCarbonHotKeyRegistrar()
    private var activeActivationMode: QuickAccessActivationMode = .activating
    private var previousApp: NSRunningApplication?
    private var lastExternalApp: NSRunningApplication?
    private var lastExternalAppActivatedAt: Date?
    private var initialNonBrowserWebOrigin: URL?
    private var extensionActiveTab: NativeMessagingActiveTab?
    private let context = QuickAccessContext()
    private var model: VaultModel?
    private var openMainWindowAction: (() -> Void)?
    private var workspaceActivationObserver: NSObjectProtocol?
    private var activeFillHandoffTask: Task<Void, Never>?

    #if CLAVIGER_FIXTURE_BUILD
    var activePanelForFixture: NSPanel? { panel }
    #endif

    func configure(model: VaultModel, openMainWindow: @escaping () -> Void) {
        self.model = model
        self.openMainWindowAction = openMainWindow
        installWorkspaceActivationObserverIfNeeded()
        seedLastExternalAppFromFrontmost()
        syncHotkeyRegistration()
    }

    private func installWorkspaceActivationObserverIfNeeded() {
        guard workspaceActivationObserver == nil else { return }
        workspaceActivationObserver = NSWorkspace.shared.notificationCenter.addObserver(
            forName: NSWorkspace.didActivateApplicationNotification,
            object: nil,
            queue: .main
        ) { [weak self] notification in
            guard let app = notification.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication else {
                return
            }
            let activatedAt = Date()
            Task { @MainActor [weak self] in
                self?.recordActivatedApplication(app, at: activatedAt)
            }
        }
    }

    private func seedLastExternalAppFromFrontmost() {
        if let front = NSWorkspace.shared.frontmostApplication {
            recordActivatedApplication(front)
        }
    }

    private func recordActivatedApplication(_ app: NSRunningApplication, at activatedAt: Date = Date()) {
        let selfPID = ProcessInfo.processInfo.processIdentifier
        let selfBundleID = Bundle.main.bundleIdentifier
        guard QuickAccessPresentationPolicy.shouldCaptureFrontmost(
            candidateBundleID: app.bundleIdentifier,
            selfBundleID: selfBundleID,
            candidatePID: app.processIdentifier,
            selfPID: selfPID
        ) else {
            return
        }
        lastExternalApp = app
        lastExternalAppActivatedAt = activatedAt
        sessionState.recordActivatedApp(
            pid: app.processIdentifier,
            bundleID: app.bundleIdentifier,
            selfPID: selfPID,
            selfBundleID: selfBundleID,
            at: activatedAt
        )
    }

    private func freshFallbackExternalApp(now: Date = Date()) -> NSRunningApplication? {
        guard let lastExternalApp, !lastExternalApp.isTerminated, let lastExternalAppActivatedAt else {
            return nil
        }
        let age = now.timeIntervalSince(lastExternalAppActivatedAt)
        guard age >= .zero, age <= ClavigerMetrics.QuickAccess.externalAppFallbackMaxAge else { return nil }
        return lastExternalApp
    }

    func syncHotkeyRegistration() {
        unregisterHotkey()
        if ClavigerPreferences.shared.quickAccessEnabled {
            registerHotkey(ClavigerPreferences.shared.quickAccessShortcut)
        }
    }

    func shutdown() {
        unregisterHotkey()
    }

    func toggle() {
        if let panel, panel.isVisible {
            dismiss(reactivatePrevious: true)
        } else {
            show()
        }
    }

    private var choosingKeyfile = false
    private var isPresenting = false
    private var sessionState = QuickAccessSessionState()
    private var touchIDAutoPromptPolicy = QuickAccessTouchIDAutoPromptPolicy()
    private var deferredFailClosedGeneration: UInt64?
    private var didBecomeActiveObserver: NSObjectProtocol?

    private func installDidBecomeActiveObserverIfNeeded() {
        guard didBecomeActiveObserver == nil else { return }
        didBecomeActiveObserver = NotificationCenter.default.addObserver(
            forName: NSApplication.didBecomeActiveNotification,
            object: NSApp,
            queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, self.sessionState.isPresented, let panel = self.panel else { return }
                panel.makeKeyAndOrderFront(nil)
                self.focusPrimaryField(in: panel, selectAll: false)
                self.maybeAutoTriggerBiometricUnlock()
            }
        }
    }

    func updateActiveBrowserTab(_ tab: NativeMessagingActiveTab) {
        extensionActiveTab = tab
        if let panel, panel.isVisible,
           UniversalAutofillEngine.isKnownBrowser(bundleID: context.bundleID) {
            context.activeTabURL = tab.parsedURL
            context.activeTabTitle = tab.title
            context.urlSource = tab.parsedURL != nil ? .extensionIPC : .none
        }
    }

    func show() {
        guard let model else { return }
        activeFillHandoffTask?.cancel()
        activeFillHandoffTask = nil
        QuickAccessHUDController.shared.dismiss()
        installWorkspaceActivationObserverIfNeeded()

        let front = NSWorkspace.shared.frontmostApplication
        let selfPID = ProcessInfo.processInfo.processIdentifier
        let selfBundleID = Bundle.main.bundleIdentifier
        let now = Date()
        if let front,
           QuickAccessPresentationPolicy.shouldCaptureFrontmost(
               candidateBundleID: front.bundleIdentifier,
               selfBundleID: selfBundleID,
               candidatePID: front.processIdentifier,
               selfPID: selfPID
           ) {
            previousApp = front
            lastExternalApp = front
            lastExternalAppActivatedAt = now
        } else if previousApp == nil || previousApp?.isTerminated == true {
            previousApp = freshFallbackExternalApp(now: now)
        }

        let secureInputEnabled = IsSecureEventInputEnabled()
        let frontWasSelf = front?.processIdentifier == selfPID
        activeActivationMode = QuickAccessPresentationPolicy.activationMode(
            secureEventInputEnabled: secureInputEnabled,
            frontmostIsSelf: frontWasSelf
        )

        let generation = sessionState.beginShow(
            frontmostPID: front?.processIdentifier,
            frontmostBundleID: front?.bundleIdentifier,
            selfPID: selfPID,
            selfBundleID: selfBundleID,
            now: now,
            maxFallbackAge: ClavigerMetrics.QuickAccess.externalAppFallbackMaxAge
        )
        Self.logger.notice("show targetBundle=\(self.previousApp?.bundleIdentifier ?? "none", privacy: .public) frontWasSelf=\(frontWasSelf, privacy: .public) secureInput=\(secureInputEnabled, privacy: .public) mode=\(String(describing: self.activeActivationMode), privacy: .public)")

        let freshExtensionTab: NativeMessagingActiveTab? = {
            guard let tab = extensionActiveTab,
                  now.timeIntervalSince(tab.updatedAt) < ClavigerMetrics.QuickAccess.extensionActiveTabMaxAge else {
                return nil
            }
            return tab
        }()

        initialNonBrowserWebOrigin = nil
        if let previousApp, !UniversalAutofillEngine.isKnownBrowser(bundleID: previousApp.bundleIdentifier) {
            initialNonBrowserWebOrigin = UniversalAutofillEngine.readFocusedWebAreaURL(for: previousApp.processIdentifier)
        }

        let resolved = UniversalAutofillEngine.resolveContext(
            appName: previousApp?.localizedName,
            bundleID: previousApp?.bundleIdentifier,
            pid: previousApp?.processIdentifier,
            extensionTabURL: freshExtensionTab?.parsedURL,
            extensionTabTitle: freshExtensionTab?.title
        )
        context.appName = resolved.appName
        context.bundleID = resolved.bundleID
        context.activeTabURL = resolved.activeTabURL
        context.activeTabTitle = resolved.activeTabTitle
        context.urlSource = resolved.urlSource

        let panel = ensurePanel(model: model)
        installDidBecomeActiveObserverIfNeeded()
        updatePanelSize(for: panel, model: model)
        positionOnActiveScreen(panel)

        isPresenting = true
        context.isPresented = true
        context.openToken = sessionState.openToken

        activateAndFocus(panel)

        DispatchQueue.main.async { [weak self, weak panel] in
            guard let self, let panel,
                  self.sessionState.isPresented,
                  self.sessionState.presentationGeneration == generation,
                  self.panel === panel else { return }
            self.activateAndFocus(panel, selectAll: false)
        }

        DispatchQueue.main.asyncAfter(deadline: .now() + ClavigerMetrics.QuickAccess.focusReinforceDelay) { [weak self, weak panel] in
            guard let self, let panel,
                  self.sessionState.isPresented,
                  self.sessionState.presentationGeneration == generation,
                  self.panel === panel else { return }
            if self.activeActivationMode == .activating,
               QuickAccessPresentationPolicy.shouldEscalateToNonActivating(
                   isPresented: self.sessionState.isPresented,
                   appIsActive: NSApp.isActive,
                   panelIsKeyWindow: panel.isKeyWindow,
                   secureEventInputEnabled: IsSecureEventInputEnabled()
               ) {
                self.activeActivationMode = .nonActivatingOverSecureInput
                self.activateAndFocus(panel, selectAll: false)
                return
            }
            if !self.hasRequiredPanelFocus(panel) {
                self.activateAndFocus(panel, selectAll: false)
            }
        }

        DispatchQueue.main.asyncAfter(deadline: .now() + ClavigerMetrics.QuickAccess.focusSettleDelay) { [weak self, weak panel] in
            guard let self, let panel,
                  self.sessionState.isPresented,
                  self.sessionState.presentationGeneration == generation,
                  self.panel === panel else { return }
            if !self.hasRequiredPanelFocus(panel) {
                self.activateAndFocus(panel, selectAll: false)
            }
            self.isPresenting = false
        }

        // Fail-closed security guard: never leave an unfocused password prompt floating over another app.
        DispatchQueue.main.asyncAfter(deadline: .now() + ClavigerMetrics.QuickAccess.focusFailClosedDelay) { [weak self, weak panel] in
            guard let self, let panel,
                  self.sessionState.presentationGeneration == generation,
                  self.panel === panel else { return }
            let biometricActive = self.model?.isTouchIDPromptActive ?? false
            if biometricActive {
                self.deferredFailClosedGeneration = generation
                return
            }
            if QuickAccessPresentationPolicy.shouldFailClosedDismiss(
                isPresented: self.sessionState.isPresented,
                panelVisible: panel.isVisible,
                appIsActive: NSApp.isActive,
                panelIsKeyWindow: panel.isKeyWindow,
                allowsNonActivatingKeyWindow: self.activeActivationMode == .nonActivatingOverSecureInput,
                isBiometricPromptActive: false
            ) {
                self.dismiss(reactivatePrevious: false)
            }
        }
    }

    func maybeAutoTriggerBiometricUnlock() {
        guard ClavigerPreferences.shared.autoPromptTouchID else { return }
        guard let model, let panel, sessionState.isPresented else { return }
        let canAccept = canAcceptPanelFocus && (panel.isKeyWindow || activeActivationMode == .nonActivatingOverSecureInput)
        guard touchIDAutoPromptPolicy.shouldAutoTrigger(
            openToken: sessionState.openToken,
            phaseIsLocked: model.phase == .locked,
            touchIDEnrolled: model.touchIDEnrolled,
            touchIDHardwareAvailable: model.touchIDHardwareAvailable,
            pending: model.pending,
            panelVisible: panel.isVisible,
            canAcceptFocus: canAccept
        ) else {
            return
        }
        model.unlockWithTouchID()
    }

    func handleVaultUnlocked() {
        touchIDAutoPromptPolicy.clearCooldownOnUnlock()
        deferredFailClosedGeneration = nil
    }

    func handleBiometricPromptFinished(wasCancelled: Bool) {
        guard sessionState.isPresented, let panel, let model else { return }
        if wasCancelled {
            touchIDAutoPromptPolicy.recordCancel(now: Date())
            if model.phase == .locked {
                activateAndFocus(panel, selectAll: false)
                let role: QuickAccessFocusRole = model.pinEnrolled ? .pin : .masterPassword
                requestPrimaryFocus(preferredRole: role, selectAll: false)
            }
        }
        if let deferredGen = deferredFailClosedGeneration, deferredGen == sessionState.presentationGeneration {
            deferredFailClosedGeneration = nil
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.15) { [weak self, weak panel] in
                guard let self, let panel,
                      self.sessionState.presentationGeneration == deferredGen,
                      self.panel === panel else { return }
                if QuickAccessPresentationPolicy.shouldFailClosedDismiss(
                    isPresented: self.sessionState.isPresented,
                    panelVisible: panel.isVisible,
                    appIsActive: NSApp.isActive,
                    panelIsKeyWindow: panel.isKeyWindow,
                    allowsNonActivatingKeyWindow: self.activeActivationMode == .nonActivatingOverSecureInput,
                    isBiometricPromptActive: self.model?.isTouchIDPromptActive ?? false
                ) {
                    self.dismiss(reactivatePrevious: false)
                }
            }
        }
    }

    private var canAcceptPanelFocus: Bool {
        NSApp.isActive || activeActivationMode == .nonActivatingOverSecureInput
    }

    private func hasRequiredPanelFocus(_ panel: NSPanel) -> Bool {
        let appReady = activeActivationMode == .nonActivatingOverSecureInput || NSApp.isActive
        return appReady && panel.isVisible && panel.isKeyWindow && QuickAccessPanelFocus.hasEditableTextFieldFirstResponder(in: panel)
    }

    private func applyActivationStyleMask(to panel: NSPanel, mode: QuickAccessActivationMode) {
        switch mode {
        case .nonActivatingOverSecureInput:
            if !panel.styleMask.contains(.nonactivatingPanel) {
                panel.styleMask.insert(.nonactivatingPanel)
            }
        case .activating:
            if panel.styleMask.contains(.nonactivatingPanel) {
                panel.styleMask.remove(.nonactivatingPanel)
            }
        }
    }

    private func activateAndFocus(_ panel: NSPanel, selectAll: Bool = true) {
        applyActivationStyleMask(to: panel, mode: activeActivationMode)
        switch activeActivationMode {
        case .nonActivatingOverSecureInput:
            panel.makeKeyAndOrderFront(nil)
            focusPrimaryField(in: panel, selectAll: selectAll)
            maybeAutoTriggerBiometricUnlock()
        case .activating:
            NSApp.unhide(nil)
            NSApp.activate(ignoringOtherApps: true)
            NSRunningApplication.current.activate(options: [.activateAllWindows, .activateIgnoringOtherApps])
            if NSApp.isActive {
                panel.makeKeyAndOrderFront(nil)
                focusPrimaryField(in: panel, selectAll: selectAll)
                maybeAutoTriggerBiometricUnlock()
            }
        }
    }

    func dismiss(reactivatePrevious: Bool) {
        activeFillHandoffTask?.cancel()
        activeFillHandoffTask = nil
        _ = sessionState.endDismiss()
        isPresenting = false
        deferredFailClosedGeneration = nil
        context.isPresented = false
        model?.cancelTouchIDPromptIfActive()
        model?.cancelPrompt()
        let target = previousApp
        previousApp = nil
        initialNonBrowserWebOrigin = nil
        if reactivatePrevious, let app = target, !app.isTerminated {
            // Yield activation to the target app BEFORE ordering out the panel so AppKit does not
            // synchronously promote an open VaultWindow to key window and compete for focus.
            NSApp.yieldActivation(to: app)
            panel?.makeFirstResponder(nil)
            panel?.orderOut(nil)
            app.activate()
        } else {
            panel?.makeFirstResponder(nil)
            panel?.orderOut(nil)
        }
        activeActivationMode = .activating
        if let panel {
            applyActivationStyleMask(to: panel, mode: .activating)
        }
    }

    private func waitForTargetFocus(_ targetApp: NSRunningApplication) async -> Bool {
        let targetPID = targetApp.processIdentifier
        return await QuickAccessFocusHandoff.waitForFrontmost(
            timeout: .milliseconds(ClavigerMetrics.QuickAccess.focusHandoffTimeoutMs),
            pollInterval: .milliseconds(ClavigerMetrics.QuickAccess.focusHandoffPollIntervalMs),
            retryActivateAfter: .milliseconds(ClavigerMetrics.QuickAccess.focusHandoffRetryDelayMs),
            settleDelay: .milliseconds(ClavigerMetrics.QuickAccess.focusHandoffSettleDelayMs),
            isTargetFrontmost: {
                !targetApp.isTerminated &&
                    NSWorkspace.shared.frontmostApplication?.processIdentifier == targetPID
            },
            onRetryActivate: {
                guard !targetApp.isTerminated else { return }
                NSApp.yieldActivation(to: targetApp)
                targetApp.activate()
            }
        )
    }

    private func verifiedNonBrowserWebOrigin(
        pid: pid_t,
        expectedInitialOrigin: URL?,
        authorizedURIRules: [SavedURIRule]
    ) -> URL? {
        QuickAccessPresentationPolicy.authorizeNonBrowserWebAreaOrigin(
            liveFocusedWebOrigin: UniversalAutofillEngine.readFocusedWebAreaURL(for: pid),
            expectedInitialOrigin: expectedInitialOrigin,
            authorizedURIRules: authorizedURIRules
        )
    }

    func dismissWithCopyFeedback(_ label: String) {
        dismiss(reactivatePrevious: true)
        let seconds = ClavigerPreferences.shared.clipboardClearSeconds
        let message = seconds > 0
            ? L10n("vault.toast.copied_subject_clears_fmt", label, seconds)
            : L10n("vault.toast.copied_subject_fmt", label)
        QuickAccessHUDController.shared.showMessage(message)
    }

    private func browserOriginMatches(
        pid: pid_t,
        bundleID: String?,
        expectedOrigin: URL?,
        authorizedURIRules: [SavedURIRule] = []
    ) -> Bool {
        guard let bundleID, UniversalAutofillEngine.isKnownBrowser(bundleID: bundleID) else {
            return true
        }
        // For known browsers, fail closed to clipboard-only if the initial tab origin could not be
        // captured, if the live active tab switched to a different origin, or if the live full URL
        // no longer satisfies the item's saved URI rules.
        guard let expectedOrigin else {
            return false
        }
        guard let liveURL = UniversalAutofillEngine.readActiveBrowserURL(for: pid, bundleID: bundleID) else {
            return false
        }
        guard UniversalAutofillEngine.originsMatch(liveURL, expectedOrigin) else {
            return false
        }
        if !authorizedURIRules.isEmpty {
            return UniversalAutofillEngine.strictOriginMatchScore(for: authorizedURIRules, originURL: liveURL) > 0
        }
        return true
    }

    func dismissAndPaste(copiedLabel: String? = nil) {
        #if CLAVIGER_APP_STORE
        dismiss(reactivatePrevious: true)
        if let copiedLabel {
            QuickAccessHUDController.shared.showMessage(L10n("vault.toast.copied_subject_fmt", copiedLabel))
        }
        #else
        let trusted = UniversalAutofillEngine.isAccessibilityTrusted()
        let shouldPaste = ClavigerPreferences.shared.quickAccessAutoPaste && trusted
        let targetApp = previousApp
        let targetBundleID = targetApp?.bundleIdentifier
        let initialBrowserURL = context.activeTabURL
        let initialRevision = model?.revision
        let initialVaultGeneration = model?.vaultGeneration
        let expectedLeaseChangeCount = model?.clipboard.activeCopiedChangeCount
        dismiss(reactivatePrevious: true)
        if shouldPaste, let targetApp, let expectedLeaseChangeCount {
            let targetPID = targetApp.processIdentifier
            activeFillHandoffTask = Task { @MainActor [weak self] in
                guard let self else { return }
                let focused = await self.waitForTargetFocus(targetApp)
                guard focused, !Task.isCancelled, let model = self.model,
                      model.phase == .open,
                      model.revision == initialRevision,
                      model.vaultGeneration == initialVaultGeneration,
                      model.clipboard.activeCopiedChangeCount == expectedLeaseChangeCount,
                      NSWorkspace.shared.frontmostApplication?.processIdentifier == targetPID else {
                    Self.logger.notice("paste skipped focused=\(focused, privacy: .public) targetBundle=\(targetBundleID ?? "none", privacy: .public)")
                    if let copiedLabel {
                        QuickAccessHUDController.shared.showMessage(L10n("vault.toast.copied_subject_fmt", copiedLabel))
                    }
                    return
                }
                guard self.browserOriginMatches(pid: targetPID, bundleID: targetBundleID, expectedOrigin: initialBrowserURL) else {
                    Self.logger.notice("paste fallback=browserOriginMismatch targetBundle=\(targetBundleID ?? "none", privacy: .public)")
                    if let copiedLabel {
                        QuickAccessHUDController.shared.showMessage(L10n("vault.toast.copied_subject_fmt", copiedLabel))
                    }
                    return
                }
                if let bundleID = targetBundleID,
                   UniversalAutofillEngine.isKnownBrowser(bundleID: bundleID) {
                    guard let expectedOrigin = initialBrowserURL,
                          UniversalAutofillEngine.focusedElementMatchesBrowserOrigin(pid: targetPID, expectedOrigin: expectedOrigin) else {
                        Self.logger.notice("paste fallback=browserFocusedOriginMismatch targetBundle=\(bundleID, privacy: .public)")
                        if let copiedLabel {
                            QuickAccessHUDController.shared.showMessage(L10n("vault.toast.copied_subject_fmt", copiedLabel))
                        }
                        return
                    }
                } else if UniversalAutofillEngine.focusedElementIsInWebArea(pid: targetPID) {
                    Self.logger.notice("paste fallback=unverifiedWebArea targetBundle=\(targetBundleID ?? "none", privacy: .public)")
                    if let copiedLabel {
                        QuickAccessHUDController.shared.showMessage(L10n("vault.toast.copied_subject_fmt", copiedLabel))
                    }
                    return
                }
                Self.logger.notice("paste ok targetBundle=\(targetBundleID ?? "none", privacy: .public)")
                TransientClipboardPaste.postCommandV(to: targetPID)
            }
            return
        }
        if let copiedLabel {
            if !trusted {
                QuickAccessHUDController.shared.showAccessibilityFallback(copiedLabel: copiedLabel)
            } else {
                QuickAccessHUDController.shared.showMessage(L10n("vault.toast.copied_subject_fmt", copiedLabel))
            }
        }
        #endif
    }

    func dismissAndUniversalAutofill(
        username: String?,
        password: String?,
        totp: String? = nil,
        authorizedItem: ItemSummary? = nil,
        authorizedURL: URL? = nil
    ) {
        #if CLAVIGER_APP_STORE
        _ = totp
        _ = authorizedItem
        _ = authorizedURL
        let cleanUser = username?.isEmpty == false ? username : nil
        let cleanPass = password?.isEmpty == false ? password : nil
        let copiedLabel = cleanPass != nil ? L10n("item.field.password") : L10n("item.field.username")
        dismiss(reactivatePrevious: true)
        if let fallback = cleanPass ?? cleanUser {
            model?.copySecret(fallback, label: copiedLabel)
            QuickAccessHUDController.shared.showMessage(L10n("vault.toast.copied_subject_fmt", copiedLabel))
        }
        #else
        let targetApp = previousApp
        let capturedNonBrowserWebOrigin = initialNonBrowserWebOrigin
        let capturedURLSource = context.urlSource
        let capturedExtensionTab: NativeMessagingActiveTab? = {
            guard let tab = extensionActiveTab,
                  Date().timeIntervalSince(tab.updatedAt) < ClavigerMetrics.QuickAccess.extensionActiveTabMaxAge else {
                return nil
            }
            return tab
        }()
        let trusted = UniversalAutofillEngine.isAccessibilityTrusted()
        let allowAutoPaste = ClavigerPreferences.shared.quickAccessAutoPaste
        let cleanUser = username?.isEmpty == false ? username : nil
        let cleanPass = password?.isEmpty == false ? password : nil
        let cleanTotp = totp?.isEmpty == false ? totp : nil
        let copiedLabel = cleanPass != nil ? L10n("item.field.password") : L10n("item.field.username")
        let initialRevision = model?.revision
        let initialVaultGeneration = model?.vaultGeneration
        let initialBrowserURL = authorizedURL ?? context.activeTabURL
        dismiss(reactivatePrevious: true)

        let canDelegateToExtension = targetApp?.bundleIdentifier.map { UniversalAutofillEngine.isKnownBrowser(bundleID: $0) } == true &&
            capturedURLSource == .extensionIPC &&
            NativeMessagingBridge.shared.isExtensionConnected &&
            capturedExtensionTab?.tabId != nil &&
            authorizedItem?.id != nil &&
            initialBrowserURL != nil

        if !canDelegateToExtension {
            let preflight = UniversalAutofillEngine.planDirectFill(
                accessibilityTrusted: trusted,
                hasTargetApp: targetApp != nil,
                axResult: nil,
                username: cleanUser,
                password: cleanPass,
                allowSyntheticPaste: allowAutoPaste
            )

            switch preflight {
            case .noCredentials:
                return
            case .clipboardFallbackNoTargetApp(let text):
                Self.logger.notice("autofill preflight=noTargetApp")
                model?.copySecret(text, label: copiedLabel)
                QuickAccessHUDController.shared.showMessage(L10n("vault.toast.copied_subject_fmt", copiedLabel))
                return
            case .clipboardFallbackNeedsAccessibility(let text):
                Self.logger.notice("autofill preflight=needsAccessibility")
                model?.copySecret(text, label: copiedLabel)
                QuickAccessHUDController.shared.showAccessibilityFallback(copiedLabel: copiedLabel)
                return
            case .accessibilityDirect, .pasteWithClipboardRestore, .clipboardFallbackAutoPasteDisabled:
                break
            }
        }

        guard let targetApp else { return }
        let pid = targetApp.processIdentifier
        let targetBundleID = targetApp.bundleIdentifier
        let targetName = targetApp.localizedName ?? "app"
        let authorizedURIRules = authorizedItem?.uriRules ?? []

        activeFillHandoffTask = Task { @MainActor [weak self] in
            guard let self else { return }
            let focused = await self.waitForTargetFocus(targetApp)
            guard !Task.isCancelled, let model = self.model else { return }
            guard model.phase == .open,
                  model.revision == initialRevision,
                  model.vaultGeneration == initialVaultGeneration else {
                return
            }
            guard focused, NSWorkspace.shared.frontmostApplication?.processIdentifier == pid else {
                Self.logger.notice("autofill fallback=focusHandoffTimeout targetBundle=\(targetBundleID ?? "none", privacy: .public)")
                if let fallback = cleanPass ?? cleanUser {
                    model.copySecret(fallback, label: copiedLabel)
                    QuickAccessHUDController.shared.showMessage(L10n("vault.toast.copied_subject_fmt", copiedLabel))
                }
                return
            }

            if canDelegateToExtension,
               let tabId = capturedExtensionTab?.tabId,
               let originURL = initialBrowserURL,
               let itemId = authorizedItem?.id {
                if let extResult = await NativeMessagingBridge.shared.requestExtensionFill(
                    tabId: tabId,
                    origin: originURL,
                    itemId: itemId,
                    timeoutMs: 350
                ), extResult.ok {
                    Self.logger.notice("autofill ok=extensionIPC filled=\(extResult.filledCount, privacy: .public) totpCopied=\(extResult.totpCopied, privacy: .public)")
                    QuickAccessHUDController.shared.showMessage(
                        extResult.totpCopied ? L10n("qa.hud.filled_ext_totp") : L10n("qa.hud.filled_ext")
                    )
                    return
                }
                if !trusted {
                    if let fallback = cleanPass ?? cleanUser {
                        model.copySecret(fallback, label: copiedLabel)
                        QuickAccessHUDController.shared.showAccessibilityFallback(copiedLabel: copiedLabel)
                    }
                    return
                }
            }

            // For known browsers, require a verified matching tab origin and saved URI rule authorization.
            if !self.browserOriginMatches(
                pid: pid,
                bundleID: targetBundleID,
                expectedOrigin: initialBrowserURL,
                authorizedURIRules: authorizedURIRules
            ) {
                Self.logger.notice("autofill fallback=browserOriginMismatch targetBundle=\(targetBundleID ?? "none", privacy: .public)")
                if let fallback = cleanPass ?? cleanUser {
                    model.copySecret(fallback, label: copiedLabel)
                    QuickAccessHUDController.shared.showMessage(L10n("vault.toast.copied_subject_fmt", copiedLabel))
                }
                return
            }

            let isKnownBrowser = targetBundleID.map { UniversalAutofillEngine.isKnownBrowser(bundleID: $0) } ?? false
            let expectedBrowserOrigin: URL?
            if isKnownBrowser {
                expectedBrowserOrigin = initialBrowserURL
            } else {
                expectedBrowserOrigin = self.verifiedNonBrowserWebOrigin(
                    pid: pid,
                    expectedInitialOrigin: capturedNonBrowserWebOrigin,
                    authorizedURIRules: authorizedURIRules
                )
            }
            let axResult = UniversalAutofillEngine.fillCredentials(
                pid: pid,
                username: cleanUser,
                password: cleanPass,
                expectedBrowserOrigin: expectedBrowserOrigin,
                authorizedURIRules: authorizedURIRules
            )
            let strategy = UniversalAutofillEngine.planDirectFill(
                accessibilityTrusted: true,
                hasTargetApp: true,
                axResult: axResult,
                username: cleanUser,
                password: cleanPass,
                allowSyntheticPaste: allowAutoPaste
            )
            switch strategy {
            case .accessibilityDirect(let filledUsername, let filledPassword):
                Self.logger.notice("autofill ok=axDirect user=\(filledUsername, privacy: .public) pass=\(filledPassword, privacy: .public) targetBundle=\(targetBundleID ?? "none", privacy: .public)")
                let wantedUser = cleanUser != nil
                let wantedPass = cleanPass != nil
                if wantedPass && !filledPassword, let pass = cleanPass {
                    model.copySecret(pass, label: L10n("item.field.password"))
                    QuickAccessHUDController.shared.showMessage(L10n("qa.hud.user_filled_pass_copied"))
                } else if filledPassword, let cleanTotp {
                    model.copySecret(cleanTotp, label: L10n("item.field.otp"))
                    QuickAccessHUDController.shared.showMessage(L10n("qa.hud.filled_login_totp"))
                } else if wantedUser && !filledUsername && filledPassword {
                    QuickAccessHUDController.shared.showMessage(L10n("qa.hud.password_filled_into_fmt", targetName))
                } else {
                    QuickAccessHUDController.shared.showMessage(L10n("qa.hud.filled_into_fmt", targetName))
                }
            case .pasteWithClipboardRestore(let text):
                guard NSWorkspace.shared.frontmostApplication?.processIdentifier == pid else {
                    Self.logger.notice("autofill fallback=lostFocusBeforePaste targetBundle=\(targetBundleID ?? "none", privacy: .public)")
                    model.copySecret(text, label: copiedLabel)
                    QuickAccessHUDController.shared.showMessage(L10n("vault.toast.copied_subject_fmt", copiedLabel))
                    return
                }
                if let expectedBrowserOrigin {
                    if !UniversalAutofillEngine.focusedElementMatchesBrowserOrigin(
                        pid: pid,
                        expectedOrigin: expectedBrowserOrigin,
                        authorizedURIRules: authorizedURIRules
                    ) {
                        Self.logger.notice("autofill fallback=focusedOriginMismatch targetBundle=\(targetBundleID ?? "none", privacy: .public)")
                        model.copySecret(text, label: copiedLabel)
                        QuickAccessHUDController.shared.showMessage(L10n("vault.toast.copied_subject_fmt", copiedLabel))
                        return
                    }
                } else if UniversalAutofillEngine.focusedElementIsInWebArea(pid: pid) {
                    Self.logger.notice("autofill fallback=unverifiedWebArea targetBundle=\(targetBundleID ?? "none", privacy: .public)")
                    model.copySecret(text, label: copiedLabel)
                    QuickAccessHUDController.shared.showMessage(L10n("vault.toast.copied_subject_fmt", copiedLabel))
                    return
                }
                Self.logger.notice("autofill ok=pasteAndRestore targetBundle=\(targetBundleID ?? "none", privacy: .public)")
                model.clipboard.pasteAndRestore(text, targetPID: pid)
                QuickAccessHUDController.shared.showMessage(L10n("qa.hud.filled_into_fmt", targetName))
            case .clipboardFallbackAutoPasteDisabled(let text):
                Self.logger.notice("autofill fallback=autoPasteDisabled targetBundle=\(targetBundleID ?? "none", privacy: .public)")
                model.copySecret(text, label: copiedLabel)
                QuickAccessHUDController.shared.showMessage(L10n("vault.toast.copied_subject_fmt", copiedLabel))
            case .clipboardFallbackNeedsAccessibility(let text):
                Self.logger.notice("autofill fallback=needsAccessibility targetBundle=\(targetBundleID ?? "none", privacy: .public)")
                model.copySecret(text, label: copiedLabel)
                QuickAccessHUDController.shared.showAccessibilityFallback(copiedLabel: copiedLabel)
            case .clipboardFallbackNoTargetApp(let text):
                Self.logger.notice("autofill fallback=noTargetApp")
                model.copySecret(text, label: copiedLabel)
                QuickAccessHUDController.shared.showMessage(L10n("vault.toast.copied_subject_fmt", copiedLabel))
            case .noCredentials:
                break
            }
        }
        #endif
    }

    func openItemInMainWindow(_ itemID: UUID) {
        dismiss(reactivatePrevious: false)
        model?.openItemFromQuickAccess(itemID)
        openMainWindowAction?()
    }

    func windowDidBecomeKey(_ notification: Notification) {
        guard let panel, notification.object as? NSPanel === panel, panel.isVisible else { return }
        if canAcceptPanelFocus {
            focusPrimaryField(in: panel, selectAll: false)
            maybeAutoTriggerBiometricUnlock()
        }
        DispatchQueue.main.async { [weak self, weak panel] in
            guard let self, let panel, self.panel === panel, panel.isVisible, self.canAcceptPanelFocus else { return }
            self.focusPrimaryField(in: panel, selectAll: false)
            self.maybeAutoTriggerBiometricUnlock()
        }
    }

    func windowDidResignKey(_ notification: Notification) {
        guard !isPresenting, panel?.attachedSheet == nil, !choosingKeyfile, model?.isTouchIDPromptActive != true else { return }
        dismiss(reactivatePrevious: false)
    }

    func requestPrimaryFocus(preferredRole: QuickAccessFocusRole? = nil, selectAll: Bool = false) {
        guard sessionState.isPresented, let panel, panel.isVisible, canAcceptPanelFocus else { return }
        focusPrimaryField(in: panel, preferredRole: preferredRole, selectAll: selectAll)
        DispatchQueue.main.async { [weak self, weak panel] in
            guard let self, let panel, self.sessionState.isPresented, panel.isVisible, self.canAcceptPanelFocus else { return }
            self.focusPrimaryField(in: panel, preferredRole: preferredRole, selectAll: selectAll)
        }
    }

    private func focusPrimaryField(
        in panel: NSPanel,
        preferredRole: QuickAccessFocusRole? = nil,
        selectAll: Bool = true
    ) {
        QuickAccessPanelFocus.focusPrimaryField(in: panel, preferredRole: preferredRole, selectAll: selectAll)
    }

    private func chooseKeyfile(completion: @escaping (URL) -> Void) {
        guard let panel, !choosingKeyfile else { return }
        let picker = NSOpenPanel()
        picker.canChooseDirectories = false
        choosingKeyfile = true
        picker.beginSheetModal(for: panel) { response in
            self.choosingKeyfile = false
            if response == .OK, let url = picker.url { completion(url) }
        }
    }

    private func ensurePanel(model: VaultModel) -> FloatingQuickAccessPanel {
        if let existing = panel {
            return existing
        }
        let created = FloatingQuickAccessPanel(
            contentRect: ClavigerMetrics.QuickAccess.initialRect,
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        created.isFloatingPanel = true
        created.becomesKeyOnlyIfNeeded = false
        created.level = .floating
        created.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .transient]
        created.isOpaque = false
        created.backgroundColor = .clear
        created.hasShadow = true
        created.isMovableByWindowBackground = true
        created.hidesOnDeactivate = false
        created.delegate = self
        created.onEscape = { [weak self] in
            self?.dismiss(reactivatePrevious: true)
        }
        created.onKeyAction = { [weak self] action in
            self?.context.keyActionHandler?(action) ?? false
        }

        let rootView = QuickAccessView(
            model: model,
            context: context,
            onDismiss: { [weak self] reactivate in
                self?.dismiss(reactivatePrevious: reactivate)
            },
            onDismissWithCopyFeedback: { [weak self] label in
                self?.dismissWithCopyFeedback(label)
            },
            onChooseKeyfile: chooseKeyfile,
            onDismissAndPaste: { [weak self] label in
                self?.dismissAndPaste(copiedLabel: label)
            },
            onDismissAndAutofill: { [weak self] username, password, totp, authorizedItem, authorizedURL in
                self?.dismissAndUniversalAutofill(
                    username: username,
                    password: password,
                    totp: totp,
                    authorizedItem: authorizedItem,
                    authorizedURL: authorizedURL
                )
            },
            onOpenInMainWindow: { [weak self] itemID in
                self?.openItemInMainWindow(itemID)
            }
        )
        let hosting = NSHostingView(rootView: rootView)
        hosting.sizingOptions = []
        hosting.wantsLayer = true
        hosting.layer?.backgroundColor = NSColor.clear.cgColor
        hosting.layer?.cornerRadius = ClavigerMetrics.Radius.panel
        hosting.layer?.cornerCurve = .continuous
        hosting.layer?.masksToBounds = true
        created.contentView = hosting
        updatePanelSize(for: created, model: model)
        panel = created
        return created
    }

    func syncPanelSize() {
        guard let panel, let model else { return }
        updatePanelSize(for: panel, model: model)
    }

    private func updatePanelSize(for panel: NSPanel, model: VaultModel) {
        let height: CGFloat
        if model.phase == .open {
            height = ClavigerMetrics.QuickAccess.openHeight
        } else if model.phase == .locked && model.pinEnrolled {
            height = ClavigerMetrics.QuickAccess.lockedHeightWithPIN
        } else {
            height = ClavigerMetrics.QuickAccess.lockedHeight
        }
        let target = NSSize(width: ClavigerMetrics.QuickAccess.width, height: height)
        if panel.contentLayoutRect.size != target {
            panel.setContentSize(target)
        }
    }

    private func positionOnActiveScreen(_ panel: NSPanel) {
        let mouse = NSEvent.mouseLocation
        let screen = NSScreen.screens.first(where: { $0.frame.contains(mouse) }) ?? NSScreen.main ?? NSScreen.screens.first
        guard let visible = screen?.visibleFrame else { return }
        let size = panel.frame.size
        let x = visible.midX - size.width / 2
        let y = visible.maxY - size.height - min(ClavigerMetrics.QuickAccess.topOffsetMax, visible.height * ClavigerMetrics.QuickAccess.topOffsetRatio)
        panel.setFrameOrigin(NSPoint(x: round(x), y: round(y)))
    }

    private func registerHotkey(_ shortcut: QuickAccessShortcut) {
        let status = hotKeyRegistrar.register(shortcut.hotKeyDescriptor) { [weak self] in
            self?.toggle()
        }
        if status != noErr {
            Self.logger.error("Quick Access Carbon RegisterEventHotKey failed status=\(status, privacy: .public) keyCode=\(shortcut.keyCode, privacy: .public) mods=\(shortcut.modifiers, privacy: .public)")
        } else {
            Self.logger.notice("Quick Access Carbon hotkey registered keyCode=\(shortcut.keyCode, privacy: .public) mods=\(shortcut.modifiers, privacy: .public)")
        }
    }

    private func unregisterHotkey() {
        hotKeyRegistrar.unregister()
    }
}
