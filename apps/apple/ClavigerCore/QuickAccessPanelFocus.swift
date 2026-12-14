import Foundation
#if canImport(AppKit)
import AppKit
#endif

public enum QuickAccessFocusRole: String, CaseIterable, Sendable {
    case reprompt = "quick-access-reprompt-field"
    case pin = "quick-access-pin-field"
    case masterPassword = "quick-access-master-password-field"
    case search = "quick-access-search-field"

    /// Deterministic priority order when multiple editable fields are mounted.
    public static let priorityOrder: [QuickAccessFocusRole] = [
        .reprompt,
        .pin,
        .masterPassword,
        .search,
    ]
}

public enum QuickAccessActivationMode: Equatable, Sendable {
    /// Standard activation path when no external app holds Secure Event Input.
    case activating
    /// Presentation path while macOS Secure Event Input is active (`IsSecureEventInputEnabled() == true`,
    /// e.g. cursor inside an `NSSecureTextField` or browser `<input type="password">`).
    /// macOS WindowServer blocks foreground activation stealing during Secure Event Input, so the
    /// floating panel dynamically enables `.nonactivatingPanel` to acquire key-window focus directly
    /// over the password field without leaking keystrokes into it.
    case nonActivatingOverSecureInput
}

public enum QuickAccessPresentationPolicy {
    /// Selects how Quick Access should acquire key-window focus when summoned.
    public static func activationMode(
        secureEventInputEnabled: Bool,
        frontmostIsSelf: Bool
    ) -> QuickAccessActivationMode {
        if secureEventInputEnabled && !frontmostIsSelf {
            return .nonActivatingOverSecureInput
        }
        return .activating
    }

    /// Returns true if an `.activating` presentation failed to acquire app activation while Secure
    /// Event Input is enabled and should escalate to `.nonActivatingOverSecureInput`.
    public static func shouldEscalateToNonActivating(
        isPresented: Bool,
        appIsActive: Bool,
        panelIsKeyWindow: Bool,
        secureEventInputEnabled: Bool
    ) -> Bool {
        guard isPresented, secureEventInputEnabled else { return false }
        return !appIsActive || !panelIsKeyWindow
    }

    public static func authorizeNonBrowserWebAreaOrigin(
        liveFocusedWebOrigin: URL?,
        expectedInitialOrigin: URL?,
        authorizedURIRules: [SavedURIRule]
    ) -> URL? {
        guard let liveFocusedWebOrigin, let expectedInitialOrigin,
              UniversalAutofillEngine.originsMatch(liveFocusedWebOrigin, expectedInitialOrigin),
              !authorizedURIRules.isEmpty,
              UniversalAutofillEngine.strictOriginMatchScore(for: authorizedURIRules, originURL: liveFocusedWebOrigin) > 0 else {
            return nil
        }
        return liveFocusedWebOrigin
    }

    /// Returns whether a candidate application should be captured as the previously active frontmost app.
    /// Ignores Claviger's own PID and bundle ID so menu-bar summons or re-opening Quick Access never overwrite
    /// the target app with self.
    public static func shouldCaptureFrontmost(
        candidateBundleID: String?,
        selfBundleID: String?,
        candidatePID: Int32? = nil,
        selfPID: Int32? = nil
    ) -> Bool {
        if let candidatePID, let selfPID, candidatePID == selfPID {
            return false
        }
        guard let candidate = candidateBundleID?.trimmingCharacters(in: .whitespacesAndNewlines),
              !candidate.isEmpty else {
            return true
        }
        guard let selfID = selfBundleID?.trimmingCharacters(in: .whitespacesAndNewlines),
              !selfID.isEmpty else {
            return true
        }
        return candidate.caseInsensitiveCompare(selfID) != .orderedSame
    }

    /// Fail-closed security guard: returns true if Quick Access failed to acquire active app + key window
    /// focus by the settle deadline and must dismiss rather than leave an unfocused password prompt floating
    /// over another application. Never dismisses while a system biometric (Touch ID) sheet is active.
    public static func shouldFailClosedDismiss(
        isPresented: Bool,
        panelVisible: Bool,
        appIsActive: Bool,
        panelIsKeyWindow: Bool,
        allowsNonActivatingKeyWindow: Bool = false,
        isBiometricPromptActive: Bool = false
    ) -> Bool {
        guard isPresented, !isBiometricPromptActive else { return false }
        if allowsNonActivatingKeyWindow {
            return !panelVisible || !panelIsKeyWindow
        }
        if panelVisible {
            return !appIsActive || !panelIsKeyWindow
        }
        return !appIsActive
    }
}

/// Pure, deterministic auto-arm policy for Quick Access Touch ID prompts.
/// Ensures Touch ID triggers once per Quick Access presentation when locked and available,
/// enforces a short cancel cooldown so dismissing Touch ID lets the user type master password/PIN
/// without looping, and clears the cooldown upon unlock.
public struct QuickAccessTouchIDAutoPromptPolicy: Equatable, Sendable {
    public static let defaultCancelCooldown: TimeInterval = 10.0

    public private(set) var lastAutoTriggeredOpenToken: Int?
    public private(set) var cooldownUntil: Date?

    public init() {}

    public mutating func shouldAutoTrigger(
        openToken: Int,
        phaseIsLocked: Bool,
        touchIDEnrolled: Bool,
        touchIDHardwareAvailable: Bool,
        pending: Bool,
        panelVisible: Bool,
        canAcceptFocus: Bool,
        now: Date = Date()
    ) -> Bool {
        guard phaseIsLocked,
              touchIDEnrolled,
              touchIDHardwareAvailable,
              !pending,
              panelVisible,
              canAcceptFocus else {
            return false
        }
        if lastAutoTriggeredOpenToken == openToken {
            return false
        }
        if let cooldownUntil, now < cooldownUntil {
            return false
        }
        lastAutoTriggeredOpenToken = openToken
        return true
    }

    public mutating func recordCancel(
        now: Date = Date(),
        cooldown: TimeInterval = QuickAccessTouchIDAutoPromptPolicy.defaultCancelCooldown
    ) {
        cooldownUntil = now.addingTimeInterval(max(0, cooldown))
    }

    public mutating func clearCooldownOnUnlock() {
        lastAutoTriggeredOpenToken = nil
        cooldownUntil = nil
    }
}

/// Pure, deterministic Touch ID interaction policy for the main macOS VaultWindow lock screen.
/// - Auto-prompting is strictly opt-in (`autoPromptEnabled == true`) and requires the main
///   Claviger window to be active, visible, key, and without an attached sheet.
/// - Pressing Return on an empty master password field invokes Touch ID on demand whenever
///   locked offline with Touch ID enrolled and available.
public enum VaultLockScreenPolicy {
    public static func shouldAutoPromptTouchID(
        autoPromptEnabled: Bool,
        phaseIsLocked: Bool,
        isOnlineSignIn: Bool,
        touchIDEnrolled: Bool,
        touchIDHardwareAvailable: Bool,
        pending: Bool,
        didAutoTrigger: Bool,
        appIsActive: Bool,
        mainWindowIsKey: Bool,
        mainWindowIsVisible: Bool,
        hasAttachedSheet: Bool
    ) -> Bool {
        guard autoPromptEnabled,
              phaseIsLocked,
              !isOnlineSignIn,
              touchIDEnrolled,
              touchIDHardwareAvailable,
              !pending,
              !didAutoTrigger,
              appIsActive,
              mainWindowIsKey,
              mainWindowIsVisible,
              !hasAttachedSheet else {
            return false
        }
        return true
    }

    public static func shouldInvokeTouchIDOnEmptyPasswordSubmit(
        passwordIsEmpty: Bool,
        phaseIsLocked: Bool,
        isOnlineSignIn: Bool,
        touchIDEnrolled: Bool,
        touchIDHardwareAvailable: Bool,
        pending: Bool
    ) -> Bool {
        passwordIsEmpty
            && phaseIsLocked
            && !isOnlineSignIn
            && touchIDEnrolled
            && touchIDHardwareAvailable
            && !pending
    }
}

public struct QuickAccessSessionState: Equatable, Sendable {
    public private(set) var isPresented: Bool = false
    public private(set) var openToken: Int = 0
    public private(set) var presentationGeneration: UInt64 = 0
    public private(set) var previousAppPID: Int32?
    public private(set) var previousAppBundleID: String?
    public private(set) var lastExternalAppPID: Int32?
    public private(set) var lastExternalAppBundleID: String?
    public private(set) var lastExternalAppActivatedAt: Date?

    public init() {}

    public mutating func recordActivatedApp(
        pid: Int32?,
        bundleID: String?,
        selfPID: Int32? = nil,
        selfBundleID: String?,
        at: Date = Date()
    ) {
        guard let pid,
              QuickAccessPresentationPolicy.shouldCaptureFrontmost(
                  candidateBundleID: bundleID,
                  selfBundleID: selfBundleID,
                  candidatePID: pid,
                  selfPID: selfPID
              ) else {
            return
        }
        lastExternalAppPID = pid
        lastExternalAppBundleID = bundleID
        lastExternalAppActivatedAt = at
    }

    @discardableResult
    public mutating func beginShow(
        frontmostPID: Int32?,
        frontmostBundleID: String?,
        selfPID: Int32? = nil,
        selfBundleID: String?,
        now: Date = Date(),
        maxFallbackAge: TimeInterval? = nil
    ) -> UInt64 {
        if let frontmostPID,
           QuickAccessPresentationPolicy.shouldCaptureFrontmost(
               candidateBundleID: frontmostBundleID,
               selfBundleID: selfBundleID,
               candidatePID: frontmostPID,
               selfPID: selfPID
           ) {
            previousAppPID = frontmostPID
            previousAppBundleID = frontmostBundleID
            lastExternalAppPID = frontmostPID
            lastExternalAppBundleID = frontmostBundleID
            lastExternalAppActivatedAt = now
        } else if previousAppPID == nil,
                  let fallbackPID = lastExternalAppPID,
                  maxFallbackAge.map({ maxAge in
                      guard let activatedAt = lastExternalAppActivatedAt else { return false }
                      let age = now.timeIntervalSince(activatedAt)
                      return age >= 0 && age <= maxAge
                  }) ?? true {
            previousAppPID = fallbackPID
            previousAppBundleID = lastExternalAppBundleID
        }
        isPresented = true
        openToken &+= 1
        presentationGeneration &+= 1
        return presentationGeneration
    }

    @discardableResult
    public mutating func endDismiss() -> Int32? {
        let target = previousAppPID
        isPresented = false
        previousAppPID = nil
        previousAppBundleID = nil
        presentationGeneration &+= 1
        return target
    }
}

public enum QuickAccessFocusHandoff {
    /// Polls until `isTargetFrontmost()` confirms focus transferred to the target application,
    /// optionally retrying activation once if focus is still held by Claviger, then waits a brief
    /// settle interval so the target app's key window/responder is ready before AX fill or Cmd+V.
    @MainActor
    public static func waitForFrontmost(
        timeout: Duration = .milliseconds(600),
        pollInterval: Duration = .milliseconds(15),
        retryActivateAfter: Duration = .milliseconds(60),
        settleDelay: Duration = .milliseconds(50),
        isTargetFrontmost: @MainActor () -> Bool,
        onRetryActivate: (@MainActor () -> Void)? = nil,
        sleep: @MainActor (Duration) async throws -> Void = { try await Task.sleep(for: $0) }
    ) async -> Bool {
        var elapsed: Duration = .zero
        var retried = false
        while !Task.isCancelled {
            if isTargetFrontmost() {
                if settleDelay > .zero {
                    do {
                        try await sleep(settleDelay)
                    } catch {
                        return false
                    }
                }
                guard !Task.isCancelled else { return false }
                return isTargetFrontmost()
            }
            if elapsed >= timeout {
                return false
            }
            if !retried && elapsed >= retryActivateAfter {
                retried = true
                onRetryActivate?()
            }
            let step = pollInterval > .zero ? pollInterval : .milliseconds(15)
            do {
                try await sleep(step)
            } catch {
                return false
            }
            elapsed += step
        }
        return false
    }
}

#if canImport(AppKit)
@MainActor
public enum QuickAccessPanelFocus {
    public static func hasEditableTextFieldFirstResponder(in window: NSWindow) -> Bool {
        guard let root = window.contentView,
              let editor = window.firstResponder as? NSTextView,
              let delegate = editor.delegate as? NSTextField else {
            return false
        }
        return isEligibleEditableField(delegate, in: root)
    }

    @discardableResult
    public static func focusPrimaryField(
        in window: NSWindow,
        preferredRole: QuickAccessFocusRole? = nil,
        selectAll: Bool = true
    ) -> Bool {
        guard let root = window.contentView else { return false }
        guard let target = preferredEditableTextField(in: root, preferredRole: preferredRole) else {
            return false
        }

        if let editor = window.firstResponder as? NSTextView,
           let delegate = editor.delegate as? NSTextField,
           delegate === target,
           isEligibleEditableField(delegate, in: root) {
            window.initialFirstResponder = delegate
            if selectAll, !delegate.stringValue.isEmpty {
                editor.selectAll(nil)
            }
            return true
        }

        window.initialFirstResponder = target
        if window.makeFirstResponder(target) {
            if selectAll, !target.stringValue.isEmpty,
               let editor = (window.firstResponder as? NSTextView) ?? target.currentEditor() {
                editor.selectAll(nil)
            }
            return true
        }
        return false
    }

    @discardableResult
    public static func focusFirstTextField(in window: NSWindow, selectAll: Bool = true) -> Bool {
        focusPrimaryField(in: window, preferredRole: nil, selectAll: selectAll)
    }

    public static func preferredEditableTextField(
        in view: NSView,
        preferredRole: QuickAccessFocusRole? = nil
    ) -> NSTextField? {
        var fields: [NSTextField] = []
        collectEditableTextFields(in: view, into: &fields)
        guard !fields.isEmpty else { return nil }

        if let preferredRole,
           let matched = fields.first(where: { $0.accessibilityIdentifier() == preferredRole.rawValue }) {
            return matched
        }
        for role in QuickAccessFocusRole.priorityOrder {
            if let matched = fields.first(where: { $0.accessibilityIdentifier() == role.rawValue }) {
                return matched
            }
        }
        return fields.first
    }

    public static func firstEditableTextField(in view: NSView) -> NSTextField? {
        preferredEditableTextField(in: view, preferredRole: nil)
    }

    private static func isEligibleEditableField(_ field: NSTextField, in root: NSView) -> Bool {
        field.isDescendant(of: root) &&
            field.isEditable &&
            field.isEnabled &&
            !field.isHiddenOrHasHiddenAncestor
    }

    private static func collectEditableTextFields(in view: NSView, into out: inout [NSTextField]) {
        if let field = view as? NSTextField,
           field.isEditable,
           field.isEnabled,
           !field.isHiddenOrHasHiddenAncestor {
            out.append(field)
        }
        for subview in view.subviews {
            collectEditableTextFields(in: subview, into: &out)
        }
    }
}
#endif
