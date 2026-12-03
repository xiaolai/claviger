import AppKit
import CryptoKit
import Foundation
import Security
import WebKit

struct SafariFixtureAccount: Decodable {
    let url: String
    let primaryEmail: String
    let password: String
    let certificate: String
    let fillCipherId: UUID?
    let expectedNames: [String]?
}

enum SafariAttachmentPhase: String {
    case upload, uploadRetry = "upload-retry", remove, removeRetry = "remove-retry"
}

enum SafariCreatePhase: String {
    case retain, confirm
}

@MainActor
private final class SafariFillTab: NSObject, WKWebExtensionTab {
    let view: WKWebView
    weak var container: SafariFillWindow?

    init(_ view: WKWebView) { self.view = view }

    func window(for context: WKWebExtensionContext) -> (any WKWebExtensionWindow)? { container }
    func webView(for context: WKWebExtensionContext) -> WKWebView? { view }
    func url(for context: WKWebExtensionContext) -> URL? { view.url }
}

@MainActor
private final class SafariFillWindow: NSObject, WKWebExtensionWindow {
    let tab: SafariFillTab
    let type: WKWebExtension.WindowType

    init(_ tab: SafariFillTab, type: WKWebExtension.WindowType = .normal) {
        self.tab = tab
        self.type = type
        super.init()
        tab.container = self
    }

    func tabs(for context: WKWebExtensionContext) -> [any WKWebExtensionTab] { [tab] }
    func activeTab(for context: WKWebExtensionContext) -> (any WKWebExtensionTab)? { tab }
    func windowType(for context: WKWebExtensionContext) -> WKWebExtension.WindowType { type }
}

@MainActor
final class SafariPopupProbe: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKScriptMessageHandler,
                            WKWebExtensionControllerDelegate {
    private let extensionPath: URL
    private let fixtureOrigin: URL
    private let useAction: Bool
    private let testLock: Bool
    private let testTimedLock: Bool
    private let testEdit: Bool
    private let testLifecycle: Bool
    private let testCreate: Bool
    private let createPhase: SafariCreatePhase?
    private let testPasskey: Bool
    private let attachmentPhase: SafariAttachmentPhase?
    private var passkeyPhase: String? { ProcessInfo.processInfo.environment["CLAVIGER_SAFARI_PASSKEY_PHASE"] }
    private let siteOrigin: URL?
    private let fillAnchor: SecCertificate?
    private let testFillAPI: Bool
    private var fillWindow: SafariFillWindow?
    private var confirmation: SafariFillWindow?
    private var passkeyConfirmationCount = 0
    private var siteDocumentLoaded = false
    private var inputWindow: NSWindow?
    private let profile: UUID?
    private let offline: Bool
    private let account: SafariFixtureAccount?
    private let fixtureTransport: SafariVaultTransport?
    private let recoveryDirectory: URL
    private var controller: WKWebExtensionController?
    private var context: WKWebExtensionContext?
    private var popup: WKWebView?
    private var action: WKWebExtension.Action?
    private var documentLoaded = false
    private var signingIn = false
    private var signInStage = "email-form"
    private var testsShared: Bool { ProcessInfo.processInfo.environment["CLAVIGER_SHARED_FIXTURE_DB"] != nil }
    private var vaultReady: String {
        if testPasskey || attachmentPhase != nil {
            return #"return !!document.querySelector('[data-testid="item-name"]');"#
        }
        if testCreate || siteOrigin != nil { return #"return !!document.querySelector("app-pilot-create");"# }
        if testEdit || testLifecycle || testTimedLock || fillAnchor != nil { return #"return document.body.textContent.includes("Claviger protected fixture");"# }
        return testsShared ? #"return document.body.textContent.includes("Claviger card fixture");"# : vaultHasFixtureRecords
    }

    init(extensionPath: URL, fixtureOrigin: URL, useAction: Bool, testLock: Bool, testTimedLock: Bool, profile: UUID?, offline: Bool,
         account: SafariFixtureAccount?, fixtureTransport: SafariVaultTransport?, testEdit: Bool, testLifecycle: Bool, testCreate: Bool,
         fillAnchor: SecCertificate?, testFillAPI: Bool, siteOrigin: URL?, testPasskey: Bool,
         attachmentPhase: SafariAttachmentPhase?, createPhase: SafariCreatePhase?, recoveryID: UUID) {
        self.extensionPath = extensionPath
        self.fixtureOrigin = fixtureOrigin
        self.useAction = useAction
        self.testLock = testLock
        self.testTimedLock = testTimedLock
        self.testEdit = testEdit
        self.testLifecycle = testLifecycle
        self.testCreate = testCreate
        self.createPhase = createPhase
        self.testPasskey = testPasskey
        self.attachmentPhase = attachmentPhase
        self.siteOrigin = siteOrigin
        self.fillAnchor = fillAnchor
        self.testFillAPI = testFillAPI
        self.profile = profile
        self.offline = offline
        self.account = account
        self.fixtureTransport = fixtureTransport
        self.recoveryDirectory = FileManager.default.temporaryDirectory
            .appending(path: "claviger-webkit-recovery-\(recoveryID.uuidString)", directoryHint: .isDirectory)
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        Task {
            do {
                let browserExtension = try await WKWebExtension(resourceBaseURL: extensionPath)
                let configuration: WKWebExtensionController.Configuration
                if testPasskey || attachmentPhase != nil, let profile {
                    configuration = WKWebExtensionController.Configuration(identifier: profile)
                } else {
                    configuration = .nonPersistent()
                }
                let context = WKWebExtensionContext(for: browserExtension)
                if let profile {
                    let identifier = profile.uuidString.lowercased()
                    let store = WKWebsiteDataStore(forIdentifier: profile)
                    configuration.defaultWebsiteDataStore = store
                    let webViews = configuration.webViewConfiguration ?? WKWebViewConfiguration()
                    webViews.websiteDataStore = store
                    configuration.webViewConfiguration = webViews
                    guard let url = URL(string: "webkit-extension://\(identifier)/") else { exit(64) }
                    context.baseURL = url
                    context.uniqueIdentifier = identifier
                }
                let controller = WKWebExtensionController(configuration: configuration)
                self.controller = controller
                self.context = context
                controller.delegate = self
                context.grantedPermissions = Dictionary(uniqueKeysWithValues: browserExtension.requestedPermissions.map {
                    ($0, Date.distantFuture)
                })
                context.setPermissionStatus(.grantedExplicitly, for: fixtureOrigin)
                if fillAnchor != nil {
                    context.hasAccessToPrivateData = true
                    context.setPermissionStatus(.grantedExplicitly,
                                                for: try WKWebExtension.MatchPattern(string: "https://localhost/*"))
                    let config = WKWebViewConfiguration()
                    config.webExtensionController = controller
                    config.websiteDataStore = .nonPersistent()
                    let view = WKWebView(frame: NSRect(x: 0, y: 0, width: 650, height: 600), configuration: config)
                    view.navigationDelegate = self
                    fillWindow = SafariFillWindow(SafariFillTab(view))
                    if siteOrigin != nil {
                        let window = NSWindow(contentRect: view.frame, styleMask: [.borderless],
                                              backing: .buffered, defer: false)
                        window.contentView = view
                        window.alphaValue = 0
                        window.setFrameOrigin(NSPoint(x: -10_000, y: -10_000))
                        window.orderBack(nil)
                        inputWindow = window
                    }
                }
                try controller.load(context)
                if let fillWindow {
                    let documents = ProcessInfo.processInfo.environment["CLAVIGER_SAFARI_SITE_DOCUMENTS"] == "1"
                    let passwordUpdate = ProcessInfo.processInfo.environment["CLAVIGER_SITE_PASSWORD_UPDATE_ORIGIN"] != nil
                    let form = passwordUpdate ? "fixture/change-password" :
                        documents ? "fixture/login-document" : "fixture/login-steps"
                    let page = siteOrigin?.appending(path: testPasskey ? "passkey" : form) ??
                        fixtureOrigin.appending(path: "fixture/protected")
                    fillWindow.tab.view.load(URLRequest(url: page))
                } else if useAction {
                    context.performAction(for: nil)
                } else {
                    guard let config = context.webViewConfiguration else { exit(2) }
                    openDirectPopup(config: config, url: context.baseURL.appending(path: "popup/index.html"))
                }
                DispatchQueue.main.asyncAfter(deadline: .now() + (testTimedLock ? 175 : (account == nil ? 18 : 50))) { [weak self = self] in
                    self?.reportDeadline()
                }
            } catch {
                FileHandle.standardError.write(Data("WebKit could not load the extension context.\n".utf8))
                exit(2)
            }
        }
    }

    private func openDirectPopup(config: WKWebViewConfiguration, url: URL) {
        config.userContentController.add(self, name: "clavigerProbe")
        config.userContentController.addUserScript(WKUserScript(
            source: """
            (() => {
              const emit = (value) => window.webkit.messageHandlers.clavigerProbe.postMessage(value);
              const inspect = () => {
                if (document.querySelector('[data-testid="login-email-input"]')) emit("signin");
              };
              new MutationObserver(inspect).observe(document.documentElement, {subtree:true, childList:true});
              inspect();
            })()
            """, injectionTime: .atDocumentEnd, forMainFrameOnly: true
        ))
        let popup = WKWebView(frame: NSRect(x: 0, y: 0, width: 460, height: 600), configuration: config)
        self.popup = popup
        popup.navigationDelegate = self
        let safariVersion = Bundle(path: "/Applications/Safari.app")?
            .object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "27.2"
        popup.customUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 " +
            "Version/\(safariVersion) Safari/605.1.15"
        popup.load(URLRequest(url: url))
    }

    func webExtensionController(_ controller: WKWebExtensionController, presentActionPopup action: WKWebExtension.Action,
                                for context: WKWebExtensionContext, completionHandler: @escaping (Error?) -> Void) {
        self.action = action
        popup = action.popupWebView
        if account?.expectedNames != nil {
            popup?.setFrameSize(NSSize(width: 460, height: 600))
        }
        documentLoaded = popup != nil
        note("WebKit requested its action popup.")
        completionHandler(nil)
        if !signingIn { inspectActionPopup() }
    }

    private func inspectActionPopup() {
        guard let popup else { return }
        popup.evaluateJavaScript("""
            document.querySelector('[data-testid="lock-master-password-input"]') ? "locked" :
              document.querySelector('[data-testid="login-email-input"]') ? "signin" : ""
            """) { [weak self] value, _ in
            guard let self else { return }
            if value as? String == "locked", testPasskey || attachmentPhase != nil, profile != nil,
               let account, !signingIn {
                signingIn = true
                note("A fresh WebKit host reopened the locked fixture vault.")
                Task { await self.signIn(popup, account: account, unlock: true) }
                return
            }
            if value as? String == "signin" {
                note("The packaged action popup displayed the sign-in field in the WebKit host.")
                if let account {
                    guard !self.signingIn else { return }
                    self.signingIn = true
                    Task { await self.signIn(popup, account: account) }
                    return
                }
                action?.closePopup()
                exit(0)
            }
            DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(1)) { [weak self = self] in
                self?.inspectActionPopup()
            }
        }
    }

    func webExtensionController(_ controller: WKWebExtensionController,
                                openWindowsFor context: WKWebExtensionContext) -> [any WKWebExtensionWindow] {
        [fillWindow, confirmation].compactMap { $0 }
    }

    func webExtensionController(_ controller: WKWebExtensionController,
                                openNewWindowUsing configuration: WKWebExtension.WindowConfiguration,
                                for context: WKWebExtensionContext,
                                completionHandler: @escaping ((any WKWebExtensionWindow)?, (any Error)?) -> Void) {
        guard testPasskey, configuration.windowType == .popup, configuration.tabURLs.count == 1,
              let url = configuration.tabURLs.first, url.scheme == context.baseURL.scheme,
              url.host == context.baseURL.host, url.path == "/popup/index.html",
              let config = context.webViewConfiguration else {
            completionHandler(nil, URLError(.unsupportedURL))
            return
        }
        let view = WKWebView(frame: NSRect(x: 0, y: 0, width: 460, height: 600), configuration: config)
        let window = SafariFillWindow(SafariFillTab(view), type: .popup)
        confirmation = window
        passkeyConfirmationCount += 1
        view.load(URLRequest(url: url))
        controller.didOpenWindow(window)
        completionHandler(window, nil)
    }

    func webExtensionController(_ controller: WKWebExtensionController,
                                focusedWindowFor context: WKWebExtensionContext) -> (any WKWebExtensionWindow)? {
        fillWindow
    }

    func webView(_ webView: WKWebView, respondTo challenge: URLAuthenticationChallenge) async
        -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        let space = challenge.protectionSpace
        let expected = siteOrigin ?? fixtureOrigin
        guard let fillAnchor, webView === fillWindow?.tab.view,
              space.host == expected.host, space.port == expected.port,
              space.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = space.serverTrust,
              SecTrustSetAnchorCertificates(trust, [fillAnchor] as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
              SecTrustEvaluateWithError(trust, nil) else {
            return (.performDefaultHandling, nil)
        }
        return (.useCredential, URLCredential(trust: trust))
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        if let fillWindow, webView === fillWindow.tab.view {
            siteDocumentLoaded = true
            if action == nil && (siteOrigin == nil || !signingIn) { context?.performAction(for: fillWindow.tab) }
            return
        }
        documentLoaded = true
        note("WebKit loaded the packaged popup document.")
        if offline, !signingIn, let account {
            signingIn = true
            Task { await verifyOfflineUnlock(webView, account: account) }
        }
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        guard message.name == "clavigerProbe", message.frameInfo.isMainFrame,
              let event = message.body as? String else { return }
        guard event == "signin", !signingIn, !offline else { return }
        note("The packaged popup displayed the sign-in field in the WebKit host.")
        guard let account else { exit(0) }
        guard let popup, popup.url?.scheme == "webkit-extension",
              popup.url?.host == context?.baseURL.host else { return }
        signingIn = true
        Task { await signIn(popup, account: account) }
    }

    private let submitCredentialField = """
        const input = document.querySelector('[data-testid="' + field + '"]');
        const button = document.querySelector('[data-testid="' + submit + '"]');
        if (!input?.getClientRects().length || !button?.getClientRects().length) return false;
        input.value = value;
        input.dispatchEvent(new Event("input", { bubbles: true }));
        if (button.disabled) return false;
        button.click();
        return true;
        """

    private func signIn(_ popup: WKWebView, account: SafariFixtureAccount, unlock: Bool = false) async {
        do {
            let guardScript = """
            navigator.sendBeacon?.(origin + "/claviger-direct-fixture-probe", "fixture");
            const token = (body, type = "application/x-www-form-urlencoded") =>
              ({method: "POST", route: "/identity/connect/token", body, headers: {"content-type": type}});
            const denied = await Promise.all([
              {method: "PUT", route: "/api/sync", body: ""},
              {method: "GET", route: "/api/config?unexpected=true", body: ""},
              {origin: "https://other.invalid", method: "GET", route: "/api/config", body: ""},
              {origin: null, method: "GET", route: "/api/config", body: ""},
              {method: "GET", route: "/api/ciphers/00000000-0000-0000-0000-000000000000/claviger-lifecycle-v1", body: ""},
              {method: "PATCH", route: "/api/ciphers/00000000-0000-0000-0000-000000000000/claviger-lifecycle-v1",
                headers: {authorization: "Bearer synthetic", "content-type": "application/json"}, body: "{}"},
              {method: "POST", route: "/api/ciphers/claviger-create-v1",
                headers: {authorization: "Bearer synthetic", "content-type": "application/json"},
                body: JSON.stringify({operation: "00112233-4455-4677-8899-aabbccddeeff",
                  encryptedFor: "00112233-4455-4677-8899-aabbccddeeff", name: "plaintext", password: "plaintext"})},
              {method: "GET", route: "/api/ciphers/claviger-create-v1", body: ""},
              token("grant_type=client_credentials"),
              token("grant_type=password&grant_type"),
              token("grant_type=password&GRANT_TYPE=client_credentials"),
              token("grant_type=password&granttype=client_credentials"),
              token("grant_type=password", "multipart/form-data; boundary=synthetic"),
            ].map(request => browser.runtime.sendNativeMessage(identifier,
              {type: "vault-request-v1", origin, headers: {}, ...request})));
            return denied.every(reply => reply?.failed === true);
            """
            guard try await waitFor(popup, stage: "native-request-policy", script: guardScript, arguments: [
                "identifier": SafariVaultTransport.applicationIdentifier,
                "origin": fixtureOrigin.absoluteString,
            ]) else {
                note("The native transport accepted an invalid request.")
                exit(1)
            }
            if !unlock {
                guard try await waitFor(popup, stage: "email", script: submitCredentialField, arguments: [
                    "field": "login-email-input", "submit": "login-continue-button", "value": account.primaryEmail,
                ]) else { throw URLError(.userAuthenticationRequired) }
            }
            if try await waitFor(popup, stage: "password", script: submitCredentialField, arguments: [
                "field": unlock ? "lock-master-password-input" : "login-master-password-input",
                "submit": unlock ? "lock-master-password-unlock-button" : "login-submit-button", "value": account.password,
            ]), try await waitFor(popup, stage: "vault",
                                  script: account.expectedNames == nil ? vaultReady : vaultHasOfficialRecords,
                                  arguments: ["names": account.expectedNames ?? []],
                                  timeout: .seconds(createPhase == nil ? 15 : 35)) {
                if let siteOrigin, let target = fillWindow?.tab.view {
                    if testPasskey, unlock {
                        // Open a fresh document after the restarted extension has registered its scripts.
                        guard try await waitFor(popup, stage: "restarted passkey scripts", script: """
                            return (await browser.scripting.getRegisteredContentScripts()).some(script =>
                                script.id === "fido2-content-script-registration");
                            """) else { exit(1) }
                        siteDocumentLoaded = false
                        target.reload()
                        for _ in 0..<50 {
                            if siteDocumentLoaded { break }
                            try await Task.sleep(for: .milliseconds(200))
                        }
                        guard siteDocumentLoaded else { exit(1) }
                    }
                    let passed = try await (testPasskey
                        ? verifyPasskey(popup, target: target, account: account)
                        : verifySiteSave(popup, target: target, origin: siteOrigin, account: account))
                    if !passed { note("Website fixture did not reach stage: \(signInStage).") }
                    action?.closePopup()
                    exit(passed ? 0 : 1)
                }
                if let target = fillWindow?.tab.view {
                    let passed = try await (testFillAPI
                        ? verifyFillAPI(popup, target: target, account: account)
                        : verifyFill(popup, target: target, account: account))
                    if !passed {
                        note("Fill fixture did not reach stage: \(signInStage).")
                        await reportFillContext(popup)
                    }
                    action?.closePopup()
                    exit(passed ? 0 : 1)
                }
                if let attachmentPhase {
                    let passed = try await verifyAttachment(popup, account: account, phase: attachmentPhase)
                    if !passed { note("Attachment fixture did not reach stage \(signInStage).") }
                    action?.closePopup()
                    exit(passed ? 0 : 1)
                }
                if testEdit {
                    let passed = try await verifyEdit(popup, account: account)
                    if !passed {
                        note("Edit fixture did not reach stage: \(signInStage).")
                        if let state = try await popup.callAsyncJavaScript("""
                            return JSON.stringify({
                              route: location.hash.split("?")[0],
                              query: [...new URLSearchParams(location.hash.split("?")[1]).keys()],
                              edit: [...document.querySelectorAll('[data-testid="pilot-edit-item"]')]
                                .map(el => ({ visible: !!el.getClientRects().length, disabled: el.disabled })),
                              navigation: [...document.querySelectorAll("button[aria-label]")]
                                .filter(el => el.getClientRects().length && /^(Back|Close|Cancel)$/.test(el.getAttribute("aria-label")))
                                .map(el => el.getAttribute("aria-label")),
                              detailAnimations: document.querySelector("app-view")?.getAnimations({ subtree: true })
                                .map(animation => ({ state: animation.playState, time: animation.currentTime })),
                              routeTransition: !!document.querySelector("app-view.ng-animating"),
                              vaultRows: document.querySelectorAll('[data-testid="item-name"]').length,
                              proof: !!document.querySelector("vault-password-reprompt")
                            });
                            """, arguments: [:], contentWorld: .page) as? String {
                            note("Edit fixture view: " + state)
                        }
                    }
                    action?.closePopup()
                    exit(passed ? 0 : 1)
                }
                if testLifecycle {
                    let passed = try await verifyLifecycle(popup, account: account)
                    if !passed { note("Lifecycle fixture did not reach stage: \(signInStage).") }
                    action?.closePopup()
                    exit(passed ? 0 : 1)
                }
                if testCreate {
                    let passed = try await verifyCreate(popup)
                    if !passed { note("Create fixture did not reach stage: \(signInStage).") }
                    action?.closePopup()
                    exit(passed ? 0 : 1)
                }
                note(testsShared || testTimedLock ? "The WebKit extension signed in and displayed the personal fixture."
                                 : "The WebKit extension signed in and displayed all six disposable fixture records.")
                if testsShared {
                    guard try await verifyShared(popup, account: account) else { exit(1) }
                    if !testLock { exit(0) }
                    let locked = try await verifyManualLock(popup, fromItem: false)
                    if locked { note("Manual lock removed the decrypted fixture and returned to the unlock screen.") }
                    else { note("Manual lock did not reach the required state (stage: \(signInStage)).") }
                    exit(locked ? 0 : 1)
                }
                if testTimedLock {
                    let locked = try await verifyTimedLock(popup)
                    exit(locked ? 0 : 1)
                }
                if try await verifyOTP(popup) {
                    note("The displayed verification code matched the independent fixture oracle.")
                    if !testLock { exit(0) }
                    if try await verifyManualLock(popup) {
                        note("Manual lock removed the decrypted fixture and returned to the unlock screen.")
                        exit(0)
                    }
                }
            }
            if signInStage == "vault",
               let summary = try? await popup.callAsyncJavaScript("""
                 return JSON.stringify({
                   route: location.hash.split("?")[0],
                   fixtureNamesVisible: names.filter(name => document.body.innerText.includes(name)).length,
                   itemLabels: document.querySelectorAll('[data-testid="item-name"]').length,
                   login: !!document.querySelector('[data-testid="login-master-password-input"]'),
                   create: !!document.querySelector("app-pilot-create"),
                   alerts: document.querySelectorAll('[role="alert"]').length,
                   viewport: [innerWidth, innerHeight],
                 });
                 """, arguments: ["names": account.expectedNames ?? []], contentWorld: .page) as? String {
                note("Vault fixture diagnostics: " + summary)
            }
            note("The fixture sign-in did not reach the required state (stage: \(signInStage)).")
        } catch {
            note("The WebKit fixture automation failed (stage: \(signInStage)).")
        }
        exit(1)
    }

    private func verifyPasskey(_ popup: WKWebView, target: WKWebView,
                               account: SafariFixtureAccount) async throws -> Bool {
        let title = ProcessInfo.processInfo.environment["CLAVIGER_SAFARI_PASSKEY_CHOICE"] ?? ""
        let resume = passkeyPhase == "resume"
        guard try await waitFor(popup, stage: "registered passkey script", script: """
            return (await browser.scripting.getRegisteredContentScripts()).some(script =>
                script.id === "fido2-content-script-registration");
            """) else { return false }
        action?.closePopup()
        guard try await waitFor(target, stage: "website passkey request", script: """
            if (!isSecureContext || !document.querySelector("#request")) return false;
            document.querySelector("#request").click();
            return true;
            """) else { return false }
        signInStage = "passkey confirmation popup"
        for _ in 0..<60 {
            if confirmation != nil { break }
            let error = try await target.callAsyncJavaScript(
                #"return JSON.parse(document.getElementById("result").textContent || "{}").error || "";"#,
                arguments: [:], contentWorld: .page) as? String
            if let error, !error.isEmpty {
                note("The website received a WebAuthn error before confirmation: \(error).")
                return false
            }
            try await Task.sleep(for: .milliseconds(200))
        }
        guard let view = confirmation?.tab.view,
              try await waitFor(view, stage: "passkey login choice", script: """
                  const selector = title && !resume ? "app-fido2-cipher-row button" : "app-fido2 button";
                  const choice = [...document.querySelectorAll(selector)].find(button =>
                      !button.disabled && button.getClientRects().length &&
                      (resume ? button.textContent.trim() === "Resume passkey save" : title ? button.textContent.includes(title) :
                        /^(New|Save passkey as new login)$/.test(button.textContent.trim())));
                  if (!choice) return false;
                  choice.click();
                  return true;
                  """, arguments: ["title": title, "resume": resume])
        else { return false }
        let prove = """
                  const dialog = document.querySelector("vault-password-reprompt");
                  const input = dialog?.querySelector("input[type=password]");
                  const submit = dialog?.querySelector("button[type=submit]");
                  if (!input || !submit) return false;
                  input.value = password;
                  input.dispatchEvent(new Event("input", {bubbles: true}));
                  if (submit.disabled) return false;
                  submit.click();
                  return true;
                  """
        if resume {
            guard try await waitFor(view, stage: "wrong passkey proof", script: prove,
                                    arguments: ["password": "incorrect fixture proof"]),
                  try await waitFor(view, stage: "wrong passkey proof refused", script: """
                      return document.body.textContent.includes("Invalid master password");
                      """) else { return false }
        }
        guard try await waitFor(view, stage: "passkey fresh proof", script: prove, arguments: ["password": account.password]),
              try await waitFor(target, stage: "website credential", script: """
                  return !!document.querySelector("#result").textContent;
                  """),
              let result = try await target.callAsyncJavaScript(
                  #"return document.getElementById("result").textContent;"#,
                  arguments: [:], contentWorld: .page) as? String,
              let fields = try JSONSerialization.jsonObject(with: Data(result.utf8)) as? [String: String]
        else { return false }
        if let error = fields["error"] {
            if passkeyPhase == "drop", error == "NotAllowedError" {
                print(result)
                return true
            }
            let message = fields["message"] ?? "No message"
            note("The website received a WebAuthn error after confirmation (\(error)). \(message)")
            return false
        }
        guard passkeyPhase != "drop" else { return false }
        guard ["id", "client", "auth", "proof"].allSatisfy({ fields[$0]?.isEmpty == false }) else { return false }
        if ProcessInfo.processInfo.environment["CLAVIGER_SAFARI_PASSKEY_TEST_FOREIGN_RP"] == "1" {
            let previousCount = passkeyConfirmationCount
            _ = try await target.callAsyncJavaScript("""
                const button = document.getElementById("request");
                const request = JSON.parse(button.dataset.request);
                request.rpId = "outside.invalid";
                button.dataset.request = JSON.stringify(request);
                document.getElementById("result").textContent = "";
                button.click();
                """, arguments: [:], contentWorld: .page)
            guard try await waitFor(target, stage: "foreign relying party refusal", script: """
                return JSON.parse(document.getElementById("result").textContent || "{}").error === "SecurityError";
                """), passkeyConfirmationCount == previousCount else { return false }
            note("The foreign relying party was refused without opening another confirmation window.")
        }
        print(result)
        return true
    }

    private func verifySiteSave(_ firstPopup: WKWebView, target: WKWebView, origin: URL,
                                account: SafariFixtureAccount) async throws -> Bool {
        defer { try? FileManager.default.removeItem(at: recoveryDirectory) }
        guard let fixtureID = ProcessInfo.processInfo.environment["CLAVIGER_SAFARI_CREATE_ID"],
              UUID(uuidString: fixtureID) != nil, let window = inputWindow, let tab = fillWindow?.tab
        else { return false }
        let documents = ProcessInfo.processInfo.environment["CLAVIGER_SAFARI_SITE_DOCUMENTS"] == "1"
        let rejection = ProcessInfo.processInfo.environment["CLAVIGER_SAFARI_SITE_REJECTION"] == "1"
        let rearm = ProcessInfo.processInfo.environment["CLAVIGER_SAFARI_SITE_REARM"] == "1"
        let update = ProcessInfo.processInfo.environment["CLAVIGER_SITE_PASSWORD_UPDATE_ORIGIN"] == origin.absoluteString
        let site = origin.appending(path: update ? "fixture/change-password" :
            documents ? "fixture/login-document-password" : "fixture/login-steps")
        let username = "safari-step-" + fixtureID
        let password = "synthetic-step-password"
        let name = "Claviger Safari site " + fixtureID
        let offer = update ? "Offer to update a password on this site" : "Offer to save this site's login"
        var pane = firstPopup
        func press(_ label: String) async throws -> Bool {
            try await waitFor(pane, stage: label, script: """
                const button = [...document.querySelectorAll("app-pilot-create button")]
                  .find((node) => node.textContent.trim() === label && !node.disabled);
                if (!button) return false;
                button.click();
                return true;
                """, arguments: ["label": label])
        }
        func arm() async throws -> Bool {
            guard try await waitFor(pane, stage: "settled document and popup", script: """
                const tab = (await browser.tabs.query({active:true,currentWindow:true}))[0];
                const frame = tab && await browser.webNavigation.getFrame({tabId:tab.id,frameId:0});
                const views = chrome.extension.getViews({type:"popup"});
                return !!frame?.documentId && new URL(frame.url).pathname === path && views.length === 1 &&
                    typeof views[0].clavigerReplyPopupIdentity === "function";
                """, arguments: ["path": site.path]), try await press(offer) else { return false }
            let armed = try await waitFor(pane, stage: "armed offer", script: """
                return document.querySelector("app-pilot-create")?.textContent.includes(prompt) === true;
                """, arguments: ["prompt": update ? "Submit the password change" : "Submit the sign-in form"])
            if !armed {
                let status = try? await pane.callAsyncJavaScript("""
                  const area = document.querySelector("app-pilot-create");
                  return JSON.stringify([...area.querySelectorAll("button")].map(b=>b.textContent.trim()));
                  """, arguments: [:], contentWorld: .page)
                note("Website buttons after an attempted arm: \(status as? String ?? "missing")")
            }
            return armed
        }
        func close() {
            action?.closePopup()
            self.popup = nil
            action = nil
        }
        func reopen() async throws -> Bool {
            context?.performAction(for: tab)
            for _ in 0..<40 {
                if let next = self.popup {
                    pane = next
                    return true
                }
                try await Task.sleep(for: .milliseconds(100))
            }
            return false
        }
        func fill(_ selector: String, value: String) async throws -> Bool {
            try await waitFor(target, stage: "fill website field", script: """
                const field = document.querySelector(selector);
                if (!field) return false;
                field.value = value;
                return true;
                """, arguments: ["selector": selector, "value": value])
        }
        func clickWebsite(_ selector: String) async throws -> Bool {
            let coordinates = try await target.callAsyncJavaScript("""
                const bounds = document.querySelector(selector)?.getBoundingClientRect();
                return bounds ? [bounds.x + bounds.width / 2, bounds.y + bounds.height / 2] : null;
                """, arguments: ["selector": selector], contentWorld: .page)
            guard let point = coordinates as? [CGFloat], point.count == 2 else { return false }
            let location = NSPoint(x: point[0], y: target.bounds.height - point[1])
            for kind in [NSEvent.EventType.leftMouseDown, .leftMouseUp] {
                guard let event = NSEvent.mouseEvent(with: kind, location: location, modifierFlags: [],
                    timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber,
                    context: nil, eventNumber: 1, clickCount: 1, pressure: 1) else { return false }
                if kind == .leftMouseDown { target.mouseDown(with: event) }
                else { target.mouseUp(with: event) }
            }
            return true
        }
        func submit() async throws -> Bool {
            try await clickWebsite("form button[type='submit']")
        }
        if update {
            func typeReplacement(_ selector: String, value: String) async throws -> Bool {
                guard try await clickWebsite(selector),
                      try await waitFor(target, stage: "website input focus", script: """
                          return document.activeElement?.matches(selector);
                          """, arguments: ["selector": selector]) else { return false }
                for character in value {
                    guard let event = NSEvent.keyEvent(with: .keyDown, location: .zero, modifierFlags: [],
                        timestamp: ProcessInfo.processInfo.systemUptime, windowNumber: window.windowNumber,
                        context: nil, characters: String(character), charactersIgnoringModifiers: String(character),
                        isARepeat: false, keyCode: 0) else { return false }
                    target.keyDown(with: event)
                }
                return try await waitFor(target, stage: "typed website replacement", script: """
                    return document.querySelector(selector)?.value === value;
                    """, arguments: ["selector": selector, "value": value])
            }
            let replacement = "Replacement site-password update fixture"
            guard try await arm() else { return false }
            close()
            guard try await fill("#old", value: "Original site-password update fixture"),
                  try await typeReplacement("#replacement", value: replacement),
                  try await fill("#confirmation", value: replacement), try await submit(),
                  try await waitFor(target, stage: "website received the password change", script: """
                      return location.pathname === "/fixture/site-submitted";
                      """),
                  try await reopen(), try await waitFor(pane, stage: "site update proof", script: """
                      const input = document.querySelector('input[name="updateProof"]');
                      if (!input) return false;
                      input.value = password;
                      input.dispatchEvent(new Event("input", { bubbles: true }));
                      return true;
                      """, arguments: ["password": account.password]),
                  try await press("Review password change"),
                  try await waitFor(pane, stage: "reviewed protected login", script: """
                      return document.querySelector("app-pilot-create")?.textContent.includes(
                        "Update the password for Claviger protected fixture");
                      """),
                  try await press("Update password"),
                  try await waitFor(pane, stage: "website password updated", script: """
                      return document.querySelector("app-pilot-create")?.textContent.includes("Password updated.");
                      """) else { return false }
            note("The packaged Safari WebKit popup updated the matching login after a trusted website submission and explicit confirmation.")
            return true
        }
        func submitUsername() async throws -> Bool {
            guard try await fill("#username", value: username), try await clickWebsite("#username"),
                  try await waitFor(target, stage: "trusted username field focus", script: """
                    return document.activeElement?.id === "username" && navigator.userActivation.isActive;
                    """) else { return false }
            return try await submit()
        }
        func armPasswordDocument() async throws -> Bool {
            guard try await submitUsername(),
                  try await waitFor(target, stage: "separate password document", script: """
                    return document.readyState === "complete" && location.pathname === path &&
                      document.querySelector("input[readonly]")?.value === username;
                    """, arguments: ["path": site.path, "username": username]),
                  try await reopen(), try await arm() else { return false }
            close()
            return true
        }
        if rejection && !documents {
            guard try await arm() else { return false }
            close()
            guard try await fill("#username", value: username), try await submit(),
                  try await fill("#password", value: password) else { return false }
            _ = try await target.callAsyncJavaScript("""
                const form = document.querySelector("form");
                form.addEventListener("submit", (event) => event.preventDefault(), { once: true });
                form.requestSubmit();
                """, arguments: [:], contentWorld: .page)
            guard try await reopen(), try await waitFor(pane, stage: "scripted submission refused", script: """
                const text = document.querySelector("app-pilot-create")?.textContent ?? "";
                return text.includes("Submit the sign-in form") && !text.includes("Review submitted login");
                """) else { return false }
            note("A scripted password submission left the save offer armed without a draft.")
            close()
            _ = try await target.callAsyncJavaScript("""
                const original = location.href;
                history.pushState({}, "", "/fixture/other-path");
                history.replaceState({}, "", original);
                """, arguments: [:], contentWorld: .page)
            guard try await reopen(), try await waitFor(pane, stage: "revoked offer after route restored", script: """
                const text = document.querySelector("app-pilot-create")?.textContent ?? "";
                return text.includes("Offer to save this site's login") && !text.includes("Review submitted login");
                """) else { return false }
            note("Same-document navigation revoked the offer even after its original URL returned.")
            return true
        }

        if documents {
            close()
            guard try await armPasswordDocument() else { return false }
            if rejection || rearm {
                guard try await fill("input[readonly]", value: "substituted-fixture-account"),
                      try await fill("#password", value: password) else { return false }
                _ = try await target.callAsyncJavaScript("""
                    document.querySelector("form").addEventListener("submit", (event) => event.preventDefault(), { once: true });
                    """, arguments: [:], contentWorld: .page)
                guard try await submit(), try await reopen(),
                      try await waitFor(pane, stage: "substituted account refused", script: """
                        const text = document.querySelector("app-pilot-create")?.textContent ?? "";
                        return text.includes("Submit the sign-in form") && !text.includes("Review submitted login");
                        """) else { return false }
                note("Safari refused a substituted account on the armed password document.")
                if !rearm { return true }
                close()
                target.load(URLRequest(url: origin.appending(path: "fixture/login-document")))
                guard try await armPasswordDocument() else { return false }
            }
        } else {
            guard try await arm() else { return false }
            close()
            guard try await submitUsername() else { return false }
        }
        guard try await fill("#password", value: password), try await submit(),
              try await waitFor(target, stage: "website received native submit", script: """
                return location.pathname === "/fixture/site-submitted";
                """),
              try await reopen(), try await press("Review submitted login"),
              try await waitFor(pane, stage: "website draft", script: """
                const form = document.querySelector("app-pilot-create form");
                if (!form || form.elements.namedItem("username")?.value !== username ||
                    form.elements.namedItem("password")?.value !== password ||
                    form.elements.namedItem("website")?.value !== website) return false;
                const title = form.elements.namedItem("name");
                title.value = name;
                title.dispatchEvent(new Event("input", { bubbles: true }));
                return true;
                """, arguments: ["username": username, "password": password, "website": site.absoluteString, "name": name]),
              try await press("Save login"),
              try await waitFor(pane, stage: "website item saved", script: """
                return document.querySelector("app-pilot-create")?.textContent.includes("Item saved.") === true;
                """) else { return false }
        let scenario = documents ? "separate password page" : "same-page two-step login"
        note("The WebKit action popup reviewed a \(scenario) after native clicks and saved it through the Swift bridge.")
        return true
    }

    private func verifyCreate(_ popup: WKWebView) async throws -> Bool {
        defer {
            if createPhase != .retain { try? FileManager.default.removeItem(at: recoveryDirectory) }
        }
        guard let fixtureID = ProcessInfo.processInfo.environment["CLAVIGER_SAFARI_CREATE_ID"],
              UUID(uuidString: fixtureID) != nil else { return false }
        let recover = ProcessInfo.processInfo.environment["CLAVIGER_SAFARI_CREATE_RECOVERY"] == "1"
        let entries: [(String, String, [String: String])] = [
            ("login", "login", ["username": "safari-synthetic-user", "password": "synthetic-login-value",
                                 "website": "https://example.invalid/safari"]),
            ("secureNote", "secure note", ["notes": "Safari fixture note\nSecond line."]),
            ("card", "card", ["cardholderName": "Synthetic Example", "number": "4000123400001234", "code": "234"]),
            ("identity", "identity", ["firstName": "Synthetic", "lastName": "Example", "email": "fixture@example.invalid"]),
        ]
        let click = """
            const button = [...document.querySelectorAll("app-pilot-create button")]
              .find((node) => node.textContent.trim() === label && !node.disabled && node.getClientRects().length);
            if (!button) return false;
            button.click();
            return true;
            """
        if createPhase == .confirm {
            guard try pendingCreateFiles() == 1,
                  try await waitFor(popup, stage: "open pending create", script: click,
                                    arguments: ["label": "New personal item"]),
                  try await waitFor(popup, stage: "confirm retained create", script: click,
                                    arguments: ["label": "Check previous save"]),
                  try await waitFor(popup, stage: "confirm saved note", script: """
                    return document.querySelector("app-pilot-create")?.textContent.includes("Item saved.");
                    """),
                  try pendingCreateFiles() == 0 else { return false }
            note("The replacement WebKit process confirmed the note and cleared the native create record.")
            return true
        }
        for (kind, label, fields) in entries where !(recover || createPhase != nil) || kind == "secureNote" {
            let title = "Claviger Safari \(kind) \(fixtureID)"
            guard try await waitFor(popup, stage: "open \(kind)", script: click, arguments: ["label": "New personal item"]),
                  try await waitFor(popup, stage: "choose \(kind)", script: """
                    const choice = document.querySelector('app-pilot-create select[name="kind"]');
                    if (!choice) return false;
                    choice.value = kind;
                    choice.dispatchEvent(new Event("change", { bubbles: true }));
                    return true;
                    """, arguments: ["kind": kind]),
                  try await waitFor(popup, stage: "enter \(kind)", script: """
                    const form = document.querySelector("app-pilot-create form");
                    const entries = Object.entries({name: title, ...fields});
                    if (!form || !entries.every(([name]) => form.elements.namedItem(name))) return false;
                    for (const [name, value] of entries) {
                      const input = form.elements.namedItem(name);
                      input.value = value;
                      input.dispatchEvent(new Event("input", { bubbles: true }));
                    }
                    return true;
                    """, arguments: ["fields": fields, "title": title]),
                  try await waitFor(popup, stage: "save \(kind)", script: click, arguments: ["label": "Save " + label])
            else { return false }
            if createPhase == .retain {
                guard try await waitFor(popup, stage: "retain pending create", script: """
                    const buttons = document.querySelectorAll("app-pilot-create button");
                    return [...buttons].some((button) => button.textContent.trim() === "Check previous save" && !button.disabled);
                    """),
                      try pendingCreateFiles() == 1 else { return false }
                note("The first WebKit process retained one encrypted native create record.")
                return true
            }
            guard try await waitFor(popup, stage: "saved \(kind)", script: """
                    const area = document.querySelector("app-pilot-create");
                    if (area?.textContent.includes("Item saved.")) return true;
                    if (recover && area && !area.dataset.fixtureChecked) {
                      const button = [...area.querySelectorAll("button")]
                        .find((node) => node.textContent.trim() === "Check previous save" && !node.disabled);
                      if (button) {
                        area.dataset.fixtureChecked = "true";
                        button.click();
                      }
                    }
                    return false;
                    """, arguments: ["recover": recover]),
                  try await waitFor(popup, stage: "close \(kind)", script: click, arguments: ["label": "Close"])
            else { return false }
        }
        note(recover ? "The WebKit action popup recovered a created note through the native bridge."
                     : "The WebKit action popup created four personal item types through the native bridge.")
        return true
    }

    private func pendingCreateFiles() throws -> Int {
        let directory = recoveryDirectory.appending(path: SafariVaultTransport.RecoveryKind.create.directory,
                                                    directoryHint: .isDirectory)
        return try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
            .filter { $0.pathExtension == "json" }.count
    }

    private func verifyAttachment(_ popup: WKWebView, account: SafariFixtureAccount,
                                  phase: SafariAttachmentPhase) async throws -> Bool {
        func prove(_ password: String) async throws -> Bool {
            try await waitFor(popup, stage: "attachment password confirmation", script: """
                const dialog = document.querySelector("vault-password-reprompt");
                const field = dialog?.querySelector('input[type="password"]');
                const button = dialog?.querySelector('button[type="submit"]');
                if (!field || !button) return false;
                field.value = password;
                field.dispatchEvent(new Event("input", { bubbles: true }));
                if (button.disabled) return false;
                button.click();
                return true;
                """, arguments: ["password": password])
        }
        func status(_ text: String) async throws -> Bool {
            try await waitFor(popup, stage: text, script: """
                return document.querySelector('section[aria-label="Attachment changes"] [role="status"]')
                  ?.textContent.trim() === expected;
                """, arguments: ["expected": text], timeout: .seconds(25))
        }
        func press(_ label: String) async throws -> Bool {
            try await waitFor(popup, stage: label, script: """
                const button = [...document.querySelectorAll('section[aria-label="Attachment changes"] button')]
                  .find(node => !node.disabled && node.textContent.trim() === label);
                button?.click();
                return !!button;
                """, arguments: ["label": label])
        }
        func choose() async throws -> Bool {
            try await waitFor(popup, stage: "select synthetic file", script: """
                const input = document.querySelector('section[aria-label="Attachment changes"] input[type=file]');
                if (!input) return false;
                const transfer = new DataTransfer();
                const data = "Claviger synthetic attachment preserved during conditional edit.";
                transfer.items.add(new File([data], "claviger-mobile-upload-proof.bin"));
                input.files = transfer.files;
                input.dispatchEvent(new Event("change", { bubbles: true }));
                return true;
                """)
        }
        guard try await waitFor(popup, stage: "protected attachment item", script: """
            const item = [...document.querySelectorAll('[data-testid="item-name"]')]
              .find(row => row.getClientRects().length && row.textContent.trim() === "Claviger protected fixture");
            item?.click();
            return !!item;
            """), try await prove(account.password),
            try await waitFor(popup, stage: "attachment controls", script: """
                return !!document.querySelector('section[aria-label="Attachment changes"]');
                """) else { return false }

        let pending = "Attachment change unconfirmed. Retry the saved operation."
        switch phase {
        case .upload:
            guard try await choose(), try await prove("incorrect fixture password"),
                  try await status("The master password did not match."), try await choose(),
                  try await prove(account.password), try await status(pending) else { return false }
        case .remove:
            guard try await press("Remove"), try await prove(account.password),
                  try await status(pending) else { return false }
        case .uploadRetry, .removeRetry:
            let expected = phase == .uploadRetry ? "Attachment uploaded." : "Attachment removed."
            guard try await press("Retry attachment change"), try await prove(account.password),
                  try await status(expected) else { return false }
        }
        note("Packaged Safari WebKit attachment fixture passed \(phase.rawValue).")
        return true
    }

    private func verifyEdit(_ popup: WKWebView, account: SafariFixtureAccount) async throws -> Bool {
        let before = "Claviger protected fixture"
        let renamed = "Claviger protected Safari edit"
        let notes = "Claviger Safari protected note\nSecond line"
        let nameControl = #"[data-testid="pilot-edit-name"]"#
        let notesControl = #"[data-testid="pilot-edit-notes"]"#
        let passwordControl = #"[data-testid="pilot-edit-password"]"#
        let folderControl = #"[data-testid="pilot-edit-folder"]"#
        let saveControl = #"[data-testid="pilot-edit-save"]"#
        let fieldControl = #"select[name="editField"]"#

        func click(_ selector: String) async throws -> Bool {
            try await waitFor(popup, stage: "click " + selector, script: """
                const el = [...document.querySelectorAll(selector)].find(el => el.getClientRects().length);
                if (!el || el.disabled || el.getAttribute("aria-disabled") === "true") return false;
                el.click();
                return true;
                """, arguments: ["selector": selector])
        }

        func enter(_ selector: String, _ value: String, event: String = "input") async throws -> Bool {
            try await waitFor(popup, stage: "input " + selector, script: """
                const el = [...document.querySelectorAll(selector)].find(el => el.getClientRects().length);
                if (!el) return false;
                if (el instanceof HTMLSelectElement && ![...el.options].some(option => option.value === value)) return false;
                el.value = value;
                el.dispatchEvent(new Event(eventName, { bubbles: true }));
                return true;
                """, arguments: ["selector": selector, "value": value, "eventName": event])
        }

        func hasValue(_ selector: String, _ value: String) async throws -> Bool {
            try await waitFor(popup, stage: "read " + selector, script: """
                return [...document.querySelectorAll(selector)].some(el => el.getClientRects().length && el.value === value);
                """, arguments: ["selector": selector, "value": value])
        }

        func prove(_ password: String, stage: String = "edit proof") async throws -> Bool {
            try await waitFor(popup, stage: stage, script: """
                const dialog = document.querySelector("vault-password-reprompt");
                const input = dialog?.querySelector('input[type="password"]');
                const button = dialog?.querySelector('button[type="submit"]');
                if (!input || !button) return false;
                input.value = value;
                input.dispatchEvent(new Event("input", { bubbles: true }));
                if (button.disabled) return false;
                button.click();
                return true;
                """, arguments: ["value": password])
        }

        func select(_ title: String) async throws -> Bool {
            guard try await waitFor(popup, stage: "protected vault row", script: """
                const row = [...document.querySelectorAll('[data-testid="item-name"]')].find(
                  row => row.getClientRects().length && row.textContent.trim() === title);
                row?.click();
                return !!row;
                """, arguments: ["title": title]) else { return false }
            return try await prove(account.password, stage: "selected item proof")
        }

        func open(_ title: String, field: String = "name") async throws -> Bool {
            guard try await click(#"[data-testid="pilot-edit-item"]"#),
                  try await prove(account.password),
                  try await hasValue(nameControl, title) else { return false }
            if field == "name" { return true }
            return try await enter(fieldControl, field, event: "change")
        }

        func save(title: String = renamed) async throws -> Bool {
            guard try await click(saveControl),
                  try await waitFor(popup, stage: "edit saved and synced", script: """
                    return !document.querySelector('[data-testid="pilot-edit-save"]') &&
                      (location.hash.includes("/tabs/vault") ||
                       document.querySelector('[data-testid="pilot-edit-status"]')?.textContent.trim() === "Item saved.");
                    """) else {
                if let state = try await popup.callAsyncJavaScript("""
                    return JSON.stringify({
                      route: location.hash.split("?")[0],
                      message: document.querySelector('[data-testid="pilot-edit-status"]')?.textContent,
                      editor: !!document.querySelector('[data-testid="pilot-edit-save"]'),
                      proof: !!document.querySelector("vault-password-reprompt")
                    });
                    """, arguments: [:], contentWorld: .page) as? String {
                    note("Edit confirmation state: " + state)
                }
                return false
            }
            return try await waitFor(popup, stage: "vault list replaced the old item detail", script: """
                const current = new URLSearchParams(location.hash.split("?")[1]).get("cipherId");
                const detail = document.querySelector("app-view");
                const row = [...document.querySelectorAll('[data-testid="item-name"]')]
                  .some(el => el.getClientRects().length && el.textContent.trim() === title);
                return !current && !detail && row && location.hash.includes("/tabs/vault");
                """, arguments: ["title": title])
        }

        func dropNextReply() throws {
            signInStage = "arm dropped edit response"
            let command = Process()
            command.executableURL = URL(fileURLWithPath: "/usr/bin/curl")
            command.arguments = ["--fail", "--silent", "--max-time", "5", "--cacert", account.certificate,
                                 "-X", "POST", fixtureOrigin.absoluteString + "/fixture/fault/lost-edit-response"]
            command.standardOutput = FileHandle.nullDevice
            try command.run()
            command.waitUntilExit()
            guard command.terminationStatus == 0 else { throw URLError(.badServerResponse) }
        }

        guard try await select(before),
              try await click(#"[data-testid="pilot-edit-item"]"#),
              try await prove("wrong disposable edit proof"),
              try await waitFor(popup, stage: "wrong edit proof refused", script: """
                return !document.querySelector('[data-testid="pilot-edit-name"]') &&
                  document.querySelector('[data-testid="pilot-edit-status"]')?.textContent.includes("password did not match");
                """) else { return false }

        guard let id = try await popup.callAsyncJavaScript("""
            return new URLSearchParams(location.hash.split("?")[1]).get("cipherId");
            """, arguments: [:], contentWorld: .page) as? String, let context,
              let configuration = context.webViewConfiguration else { return false }
        let ordinary = WKWebView(frame: NSRect(x: 0, y: 0, width: 460, height: 600), configuration: configuration)
        ordinary.customUserAgent = popup.customUserAgent
        ordinary.load(URLRequest(url: context.baseURL.appending(path: "popup/index.html")))
        guard try await waitFor(ordinary, stage: "ordinary edit page refused", script: """
            if (!globalThis.browser?.runtime || !document.body) return false;
            const reply = await browser.runtime.sendMessage({ command: "pilotBeginEdit", cipherId: id, password });
            return reply?.result?.status === "unavailable";
            """, arguments: ["id": id, "password": account.password]),
              try await waitFor(popup, stage: "native bridge validates edit payload", script: """
            const operation = "00112233-4455-4677-8899-aabbccddeeff";
            const base = { revision: "a".repeat(64), encryptedByKeyId: null, operation };
            const ciphertext = "2." + btoa("a".repeat(16)) + "|" + btoa("b".repeat(16)) + "|" + btoa("c".repeat(32));
            const attempts = [
              {...base, change: {field: "name", value: "plaintext"}},
              {...base, change: {field: "moveFolder", value: "invalid-folder"}},
              {...base, change: {field: "favorite", value: 1}},
              {...base, operation: "invalid-operation", change: {field: "clearNotes"}},
              {...base, change: {field: "changePassword", value: "plaintext"}},
              {revision: base.revision, encryptedByKeyId: null, change: {field: "changePassword", value: ciphertext}},
            ];
            const denied = await Promise.all(attempts.map(body => browser.runtime.sendNativeMessage(identifier, {
              type: "vault-request-v1", origin, method: "PATCH", route: "/api/ciphers/" + id + "/claviger-edit-v1",
              headers: { authorization: "Bearer synthetic", "content-type": "application/json" },
              body: JSON.stringify(body),
            })));
            return denied.every(reply => reply?.failed === true);
            """, arguments: ["id": id, "origin": fixtureOrigin.absoluteString,
                               "identifier": SafariVaultTransport.applicationIdentifier]) else { return false }

        if ProcessInfo.processInfo.environment["CLAVIGER_EDIT_LOGIN_PASSWORD"] == "1" {
            func openPassword() async throws -> Bool {
                guard try await open(before, field: "password") else { return false }
                return try await waitFor(popup, stage: "blank masked password field", script: """
                    const input = document.querySelector(selector);
                    return input?.type === "password" && input.autocomplete === "new-password" && input.value === "";
                    """, arguments: ["selector": passwordControl])
            }
            guard try await openPassword(), try await enter(passwordControl, "cancelled synthetic replacement"),
                  try await click(#"form:has([data-testid="pilot-edit-save"]) button[type="button"]"#),
                  try await openPassword(),
                  try await enter(passwordControl, "Synthetic login update for the browser fixture")
            else { return false }
            try dropNextReply()
            guard try await save(title: before) else { return false }
            note("The Safari WebKit action popup changed a protected password after a dropped response. Wrong proof, an ordinary popup tab, and invalid native edit payloads were refused.")
            return true
        }

        guard try await open(before), try await enter(nameControl, renamed) else { return false }
        try dropNextReply()
        guard try await save(),
              try await select(renamed), try await open(renamed, field: "notes"),
              try await enter(notesControl, notes), try await save(),
              try await select(renamed), try await open(renamed, field: "notes"),
              try await hasValue(notesControl, notes),
              try await enter(notesControl, ""), try await save(),
              try await select(renamed), try await open(renamed, field: "folder"),
              let folder = try await popup.callAsyncJavaScript("""
                return [...(document.querySelector('[data-testid="pilot-edit-folder"]')?.options ?? [])]
                  .find(option => option.textContent.trim() === "Claviger folder fixture")?.value;
                """, arguments: [:], contentWorld: .page) as? String, UUID(uuidString: folder) != nil,
              try await enter(folderControl, folder, event: "change") else { return false }
        try dropNextReply()
        guard try await save(),
              try await select(renamed), try await open(renamed, field: "folder"),
              try await hasValue(folderControl, folder),
              try await enter(folderControl, "", event: "change"), try await save(),
              try await select(renamed), try await open(renamed, field: "favorite"),
              try await click(#"[data-testid="pilot-edit-favorite"]"#), try await save() else { return false }

        note("One Safari WebKit action popup recovered the protected rename and folder move after dropped replies. It saved and cleared notes, removed the folder and changed favorite. Wrong proof, ordinary pages and invalid native edit payloads were refused.")
        return true
    }

    private func verifyLifecycle(_ popup: WKWebView, account: SafariFixtureAccount) async throws -> Bool {
        let title = "Claviger protected fixture"
        func click(_ name: String, selector: String = "button") async throws -> Bool {
            try await waitFor(popup, stage: name, script: """
                const button = [...document.querySelectorAll(selector)].find(
                  entry => entry.textContent.trim() === title && entry.getClientRects().length);
                if (!button || button.disabled) return false;
                button.click();
                return true;
                """, arguments: ["selector": selector, "title": name])
        }
        func prove(_ password: String) async throws -> Bool {
            try await waitFor(popup, stage: "lifecycle-proof", script: """
                const dialog = document.querySelector("vault-password-reprompt");
                const input = dialog?.querySelector('input[type="password"]');
                const button = dialog?.querySelector('button[type="submit"]');
                if (!input || !button) return false;
                input.value = value;
                input.dispatchEvent(new Event("input", { bubbles: true }));
                if (button.disabled) return false;
                button.click();
                return true;
                """, arguments: ["value": password])
        }
        func change(_ title: String, password: String) async throws -> Bool {
            guard try await click(title) else { return false }
            return try await prove(password)
        }
        func waitForAction(_ title: String) async throws -> Bool {
            try await waitFor(popup, stage: "lifecycle-menu-" + title, script: """
                return [...document.querySelectorAll('[data-testid="pilot-lifecycle-item"] button')]
                  .some(button => button.textContent.trim() === title && !button.disabled);
                """, arguments: ["title": title])
        }
        guard try await click(title, selector: #"[data-testid="item-name"]"#),
              try await prove(account.password),
              try await change("Archive", password: "wrong disposable lifecycle proof"),
              try await waitFor(popup, stage: "wrong proof", script: """
                return !document.querySelector("vault-password-reprompt") &&
                  document.querySelector('[data-testid="pilot-edit-status"]')?.textContent.includes("The master password did not match.");
                """) else { return false }
        guard let id = try await popup.callAsyncJavaScript("""
            return new URLSearchParams(location.hash.split("?")[1]).get("cipherId");
            """, arguments: [:], contentWorld: .page) as? String, let context,
              let configuration = context.webViewConfiguration else { return false }
        let ordinary = WKWebView(frame: NSRect(x: 0, y: 0, width: 460, height: 600), configuration: configuration)
        ordinary.customUserAgent = popup.customUserAgent
        ordinary.load(URLRequest(url: context.baseURL.appending(path: "popup/index.html")))
        guard try await waitFor(ordinary, stage: "ordinary extension page refusal", script: """
            if (!globalThis.browser?.runtime || !document.body) return false;
            const reply = await browser.runtime.sendMessage(
              { command: "pilotLifecycleChange", cipherId: id, action: "archive", password });
            return reply?.result?.status === "unavailable";
            """, arguments: ["id": id, "password": account.password]) else { return false }

        guard try await change("Archive", password: account.password),
              try await waitForAction("Unarchive") else {
            if let diagnostic = try await popup.callAsyncJavaScript("""
                return JSON.stringify({ route: location.hash.split("?")[0],
                  status: document.querySelector('[data-testid="pilot-edit-status"]')?.textContent,
                  proofOpen: !!document.querySelector("vault-password-reprompt") });
                """, arguments: [:], contentWorld: .page) as? String {
                note("Lifecycle popup state: " + diagnostic)
            }
            return false
        }
        _ = try await popup.callAsyncJavaScript(#"location.hash = "/tabs/vault";"#, arguments: [:], contentWorld: .page)
        guard try await waitFor(popup, stage: "archived item absent from active list", script: """
            const rows = [...document.querySelectorAll('[data-testid="item-name"]')].filter(row => row.getClientRects().length);
            return rows.some(row => row.textContent.trim() === "Claviger TOTP fixture") &&
              !rows.some(row => row.textContent.trim() === title);
            """, arguments: ["title": title]) else { return false }
        _ = try await popup.callAsyncJavaScript(#"location.hash = "/pilot-lifecycle";"#, arguments: [:], contentWorld: .page)
        guard try await waitForAction("Unarchive"),
              try await change("Move to Trash", password: account.password), try await waitForAction("Restore"),
              try await change("Restore", password: account.password), try await waitForAction("Unarchive"),
              try await change("Unarchive", password: account.password),
              try await waitFor(popup, stage: "unarchived management result", script: """
                return ![...document.querySelectorAll('[data-testid="pilot-lifecycle-item"]')]
                  .some(row => row.textContent.includes(title));
                """, arguments: ["title": title]) else { return false }
        _ = try await popup.callAsyncJavaScript(#"location.hash = "/tabs/vault";"#, arguments: [:], contentWorld: .page)
        guard try await waitFor(popup, stage: "unarchived item active", script: """
            return [...document.querySelectorAll('[data-testid="item-name"]')]
              .some(row => row.textContent.trim() === title && row.getClientRects().length);
            """, arguments: ["title": title]) else { return false }
        note("The packaged action popup passed Archive, Trash, Restore, Unarchive, wrong proof and ordinary-page refusal.")
        return true
    }

    private let vaultHasFixtureRecords = """
        const titles = ["Claviger exact fill fixture", "Claviger protected fixture",
          "Claviger secure note fixture", "Claviger card fixture", "Claviger identity fixture", "Claviger TOTP fixture"];
        return titles.every((title) => document.body.textContent.includes(title));
        """

    private let vaultHasOfficialRecords = """
        return names.every(name => document.body.innerText.includes(name));
        """

    private func changeSharedGrant(hidden: Bool) throws {
        let environment = ProcessInfo.processInfo.environment
        guard let database = environment["CLAVIGER_SHARED_FIXTURE_DB"],
              let helper = environment["CLAVIGER_SHARED_GRANT_HELPER"] else { throw CocoaError(.fileNoSuchFile) }
        let command = Process()
        command.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        command.arguments = ["node", "-e", "require(process.argv[1]).setGrantedCollection(process.argv[2], process.argv[3] === '1')",
                             helper, database, hidden ? "1" : "0"]
        try command.run()
        command.waitUntilExit()
        guard command.terminationStatus == 0 else { throw CocoaError(.fileWriteUnknown) }
    }

    private func verifyShared(_ popup: WKWebView, account: SafariFixtureAccount) async throws -> Bool {
        guard try await waitFor(popup, stage: "shared-collection-picker", script: """
            const panel = document.querySelector('[data-testid="pilot-shared-collections"]');
            const picker = panel?.querySelector('select');
            if (!picker) return false;
            const options = [...picker.options];
            if (options.map(x => x.textContent.trim()).join('|') !== 'All collections|Claviger shared collection') return false;
            panel.open = true;
            picker.value = options[1].value;
            picker.dispatchEvent(new Event('change', {bubbles: true}));
            const buttons = [...panel.querySelectorAll('button')];
            if (buttons.some(x => x.textContent.trim() === 'Claviger shared hidden')) return false;
            const row = buttons.find(x => x.textContent.trim() === 'Claviger shared visible');
            row?.click();
            return !!row;
            """) else { note("The shared picker did not contain the expected grant."); return false }
        let submitProof = """
            const prompt = document.querySelector('vault-password-reprompt');
            const field = prompt?.querySelector('input[type="password"]');
            const button = prompt?.querySelector('button[type="submit"]');
            if (!field || !button || document.querySelector('[data-shared-field="Password"]')) return false;
            field.value = value;
            field.dispatchEvent(new Event('input', {bubbles: true}));
            button.click();
            return true;
            """
        guard try await waitFor(popup, stage: "shared-wrong-proof", script: submitProof,
                                arguments: ["value": "incorrect fixture proof"]),
              try await waitFor(popup, stage: "shared-proof-refused", script: """
            return document.body.textContent.includes('Invalid master password') &&
              !document.querySelector('[data-shared-field="Password"]');
            """),
              try await waitFor(popup, stage: "shared-correct-proof", script: submitProof,
                                arguments: ["value": account.password]),
              try await waitFor(popup, stage: "shared-detail", script: """
            return document.querySelector('[data-shared-field="Password"]')?.textContent === 'fixture-shared-password';
            """) else { note("The shared password proof failed (stage: \(signInStage))."); return false }
        note("WebKit filtered the shared collection and required password proof.")
        guard try await waitFor(popup, stage: "shared-session-storage", script: """
            const session = await browser.storage.session.get(null);
            const keys = await new Promise((resolve, reject) => {
              const request = indexedDB.open('claviger-private-storage-v1');
              request.onerror = () => reject(request.error);
              request.onsuccess = () => {
                const database = request.result;
                const list = database.transaction('records').objectStore('records').getAllKeys();
                list.onerror = () => reject(list.error);
                list.onsuccess = () => { database.close(); resolve(list.result); };
              };
            });
            return Object.keys(session).some(key => key.endsWith('_clavigerSharedVault')) &&
              keys.some(key => key.endsWith('_clavigerCommittedVault')) &&
              keys.every(key => !key.endsWith('_clavigerSharedVault'));
            """) else { note("The shared data did not meet the session storage check."); return false }
        note("WebKit kept the shared snapshot in session storage and out of the private vault database.")
        let sync = """
            const button = [...document.querySelectorAll('button')]
              .find(x => x.textContent.trim() === 'Sync vault' && !x.disabled);
            button?.click();
            return !!button;
            """
        try changeSharedGrant(hidden: true)
        do {
            defer { try? changeSharedGrant(hidden: false) }
            guard try await waitFor(popup, stage: "shared-revocation-request", script: sync),
                  try await waitFor(popup, stage: "shared-revocation-result", script: """
                return document.querySelector('[data-testid="pilot-sync-status"]')?.textContent.trim().startsWith('Last synced') &&
                  [...document.querySelectorAll('button')].some(x => x.textContent.trim() === 'Sync vault' && !x.disabled) &&
                  !document.querySelector('[data-testid="pilot-shared-collections"]');
                """) else { note("The revoked shared item stayed available."); return false }
        }
        guard try await waitFor(popup, stage: "shared-restoration-request", script: sync),
              try await waitFor(popup, stage: "shared-restoration-result", script: """
            return !!document.querySelector('[data-testid="pilot-shared-collections"]');
            """) else { note("The restored grant did not reappear."); return false }
        note("WebKit removed the revoked shared grant on sync and restored it after the grant returned.")
        return true
    }

    private func verifyOfflineUnlock(_ popup: WKWebView, account: SafariFixtureAccount) async {
        do {
            guard try await waitFor(popup, stage: "restart-locked", script: """
                return location.hash.includes("lock") &&
                  !!document.querySelector('[data-testid="lock-master-password-input"]') &&
                  !document.body.textContent.includes("Claviger exact fill fixture");
                """) else {
                note("The restarted offline profile did not open on the locked vault.")
                exit(1)
            }
            note("The fresh WebKit process reopened to the locked vault with vault requests disabled.")
            let field = "lock-master-password-input"
            let submit = "lock-master-password-unlock-button"
            guard try await waitFor(popup, stage: "wrong-offline-password", script: submitCredentialField,
                                    arguments: ["field": field, "submit": submit, "value": "fixture-wrong-" + UUID().uuidString]),
                  try await waitFor(popup, stage: "wrong-password-rejected", script: """
                return location.hash.includes("lock") &&
                  document.body.textContent.includes("Invalid master password") &&
                  !document.body.textContent.includes("Claviger exact fill fixture");
                """) else {
                note("The restarted vault did not demonstrate refusal of the wrong password.")
                exit(1)
            }
            note("The restarted offline vault refused the wrong password.")
            if try await waitFor(popup, stage: "offline-password", script: submitCredentialField,
                                 arguments: ["field": field, "submit": submit, "value": account.password]),
               try await waitFor(popup, stage: "offline-vault", script: vaultReady),
               try await verifyOTP(popup) {
                if testsShared {
                    guard try await waitFor(popup, stage: "offline-shared-omission", script: """
                        return !document.querySelector('[data-testid="pilot-shared-collections"]');
                        """) else { note("Shared collections appeared after offline unlock."); exit(1) }
                }
                note(testsShared ? "The restarted offline vault reopened the personal fixture and omitted shared collections."
                                 : "The restarted offline vault decrypted all six cached records and matched the OTP oracle.")
                exit(0)
            }
        } catch {}
        note("Offline fixture unlock failed (stage: \(signInStage)).")
        exit(1)
    }

    private func reportFillContext(_ popup: WKWebView) async {
        let result = try? await popup.callAsyncJavaScript("""
            const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
            const current = await browser.windows.getCurrent({ populate: true }).catch(() => null);
            const frame = tab && await browser.webNavigation.getFrame({ tabId: tab.id, frameId: 0 }).catch(() => null);
            const readEpoch = async () => {
              if (!frame?.documentId) return undefined;
              return browser.tabs.sendMessage(tab.id,
                { command: "clavigerFillNavigationEpoch", url: tab.url },
                { documentId: frame.documentId }).catch(() => undefined);
            };
            const cipherId = new URLSearchParams(location.hash.split("?")[1]).get("cipherId");
            const lease = cipherId && await browser.runtime.sendMessage({
              command: "pilotBeginFill", tabId: tab.id, tabUrl: tab.url, cipherId
            }).catch(() => undefined);
            if (lease?.result?.token) {
              await browser.runtime.sendMessage({ command: "pilotCancelFill", token: lease.result.token });
            }
            const injected = tab && await browser.scripting.executeScript({
              target: { tabId: tab.id, frameIds: [0] },
              func: () => ({
                bootstrapPresent: !!window.bitwardenAutofillInit,
                navigationAvailable: !!window.navigation
              })
            }).catch(() => undefined);
            const error = String(lease?.error?.message ?? "");
            const directTab = tab && await Promise.resolve(chrome.tabs.get(tab.id)).catch(() => undefined);
            const directFrame = tab && await Promise.resolve(
              chrome.webNavigation.getFrame({ tabId: tab.id, frameId: 0 })).catch(() => undefined);
            const diagnostic = {
              currentWindow: Number.isInteger(current?.id),
              activeTab: tab?.active === true,
              matchedURL: tab?.url === origin + '/fixture/protected',
              exactFrame: typeof frame?.documentId === 'string' && frame.url === tab.url,
              activeFrame: frame?.documentLifecycle === "active",
              scriptingWorldEnum: chrome.scripting?.ExecutionWorld?.ISOLATED === "ISOLATED",
              injectedProbe: injected?.[0]?.result,
              epochAvailable: Number.isSafeInteger(await readEpoch()),
              detailsRoute: Boolean(cipherId),
              fillLease: lease?.result?.requiresPassword === true,
              fillResponse: lease != null,
              fillError: !!error,
              fillErrorMissingCatch: /catch|promise/i.test(error),
              directTab: directTab?.active === true && directTab.url === tab.url,
              directFrame: !!directFrame?.documentId && directFrame.url === tab.url,
              proofSubmitted: document.documentElement.dataset.fixtureProofSubmitted === "true",
              proofPending: document.querySelector("vault-password-reprompt button[type=submit]")?.disabled === true,
              fillButtons: [...document.querySelectorAll('button')].filter(button =>
                button.getAttribute('aria-label')?.includes('Claviger protected fixture') &&
                button.getAttribute('aria-label')?.toLowerCase().includes('fill')).length,
              currentTabSection: document.body.textContent.includes('Current tab')
            };
            return JSON.stringify(diagnostic);
            """, arguments: ["origin": fixtureOrigin.absoluteString], contentWorld: .page)
        note("Fill context: " + (result as? String ?? "unavailable"))
    }

    private func verifyFillAPI(_ popup: WKWebView, target: WKWebView,
                               account: SafariFixtureAccount) async throws -> Bool {
        guard let cipherId = account.fillCipherId?.uuidString.lowercased() else { return false }
        guard try await reloadFillTarget(target) else { return false }
        let begin = """
            const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
            if (!tab?.id || tab.url !== origin + "/fixture/protected") return null;
            const reply = await browser.runtime.sendMessage({
              command: "pilotBeginFill", tabId: tab.id, tabUrl: tab.url, cipherId
            });
            return reply?.result?.requiresPassword ? reply.result.token : null;
            """
        let finish = """
            const reply = await browser.runtime.sendMessage({ command: "pilotFinishFill", token, password });
            return reply?.result === desired;
            """
        let empty = #"return ["username", "password"].every(id => document.getElementById(id)?.value === "");"#
        func request(_ stage: String) async throws -> String? {
            signInStage = stage
            let deadline = ContinuousClock.now + .seconds(6)
            while ContinuousClock.now < deadline {
                if let token = try await popup.callAsyncJavaScript(begin, arguments: [
                    "cipherId": cipherId, "origin": fixtureOrigin.absoluteString
                ], contentWorld: .page) as? String { return token }
                try await Task.sleep(for: .milliseconds(200))
            }
            return nil
        }
        func prove(_ token: String, _ password: String, expecting desired: Bool) async throws -> Bool {
            try await popup.callAsyncJavaScript(
                finish, arguments: ["token": token, "password": password, "desired": desired],
                contentWorld: .page) as? Bool == true
        }
        guard let wrong = try await request("api-wrong-proof"),
              try await prove(wrong, "wrong synthetic password", expecting: false),
              try await waitFor(target, stage: "api-wrong-fields-empty", script: empty),
              let stale = try await request("api-stale-proof") else { return false }
        _ = try await target.callAsyncJavaScript("""
            const original = location.href;
            history.pushState({}, "", "/fixture/wrong");
            history.replaceState({}, "", original);
            """, arguments: [:], contentWorld: .page)
        guard try await prove(stale, account.password, expecting: false),
              try await waitFor(target, stage: "api-stale-fields-empty", script: empty),
              let fresh = try await request("api-fresh-proof") else { return false }
        note("The genuine popup API refused wrong and stale proof with both fields empty.")
        guard let context, let configuration = context.webViewConfiguration else { return false }
        let ordinary = WKWebView(frame: NSRect(x: 0, y: 0, width: 460, height: 600),
                                 configuration: configuration)
        ordinary.load(URLRequest(url: context.baseURL.appending(path: "popup/index.html")))
        guard try await waitFor(ordinary, stage: "api-ordinary-page-ready", script: """
                  return location.protocol === "webkit-extension:" && !!globalThis.browser?.runtime;
                  """),
              try await waitFor(ordinary, stage: "api-ordinary-page-refused", script: """
                  const action = browser.extension.getViews({ type: "popup" })[0];
                  if (!action?.browser?.runtime) return false;
                  const message = { command: "pilotFinishFill", token, password };
                  const direct = await browser.runtime.sendMessage(message);
                  const relayed = await action.browser.runtime.sendMessage(message);
                  return direct?.result === false && relayed?.result === false;
                  """, arguments: ["token": fresh, "password": account.password]),
              try await waitFor(target, stage: "api-ordinary-fields-empty", script: empty) else { return false }
        note("An ordinary extension page could not use the request, including through the popup realm.")
        signInStage = "api-fill-result"
        guard try await prove(fresh, account.password, expecting: true),
              try await waitFor(target, stage: "api-protected-field-values", script: """
                  return document.getElementById("username")?.value === "fixture-protected-user" &&
                    document.getElementById("password")?.value === "fixture-protected-password";
                  """) else { return false }
        note("The genuine popup API filled the two expected synthetic fields with fresh proof.")
        return true
    }

    private func reloadFillTarget(_ target: WKWebView) async throws -> Bool {
        // Reload after sign-in to exercise the normal content-script injection path.
        _ = try await target.callAsyncJavaScript(
            "window.clavigerBeforeFillReload = true;", arguments: [:], contentWorld: .page)
        target.reload()
        return try await waitFor(target, stage: "no-passive-fill", script: """
            return !window.clavigerBeforeFillReload && document.readyState === "complete" &&
              ["username", "password"].every(id => document.getElementById(id)?.value === "");
            """)
    }

    private func verifyFill(_ popup: WKWebView, target: WKWebView, account: SafariFixtureAccount) async throws -> Bool {
        let openFill = """
            const button = [...document.querySelectorAll('button')].find(element =>
              (element.getAttribute('aria-label')?.startsWith('Autofill - Claviger protected fixture') ||
                (element.slot === 'button' && element.textContent.trim() === 'Autofill')) &&
              element.getClientRects().length && !element.disabled);
            if (!button) return false;
            button.click();
            return true;
            """
        let openDetails = """
            const label = [...document.querySelectorAll('a, button, span')]
              .find(element => element.textContent.trim() === 'Claviger protected fixture');
            const row = label?.closest('button, a');
            if (!row) return false;
            row.click();
            return true;
            """
        let prompt = #"return !!document.querySelector("vault-password-reprompt input[type=password]");"#
        let submit = """
            const input = document.querySelector("vault-password-reprompt input[type=password]");
            const button = document.querySelector("vault-password-reprompt button[type=submit]");
            if (!input || !button) return false;
            button.form?.addEventListener("submit", () => {
              document.documentElement.dataset.fixtureProofSubmitted = "true";
            }, { once: true });
            document.documentElement.dataset.fixtureProofSubmitted = "false";
            input.value = proof;
            input.dispatchEvent(new Event("input", { bubbles: true }));
            if (button.disabled) return false;
            button.click();
            return true;
            """
        let empty = #"return ["username", "password"].every(id => document.getElementById(id)?.value === "");"#
        let args = ["proof": account.password]

        guard try await reloadFillTarget(target) else { return false }
        if try await !waitFor(popup, stage: "protected-fill-action", script: openFill, timeout: .seconds(3)) {
            guard try await waitFor(popup, stage: "protected-details", script: openDetails),
                  try await waitFor(popup, stage: "protected-details-proof", script: submit, arguments: args),
                  try await waitFor(popup, stage: "protected-detail-fill", script: openFill) else { return false }
        }
        guard try await waitFor(popup, stage: "protected-fill-prompt", script: prompt) else { return false }
        _ = try await target.callAsyncJavaScript("""
            const original = location.href;
            history.pushState({}, "", "/fixture/wrong");
            history.replaceState({}, "", original);
            """, arguments: [:], contentWorld: .page)
        guard try await waitFor(popup, stage: "stale-proof", script: submit, arguments: args),
              try await waitFor(popup, stage: "stale-proof-finished", script: """
                  return !document.querySelector("vault-password-reprompt");
                  """),
              try await waitFor(target, stage: "stale-fields-empty", script: empty) else { return false }
        note("The restored URL could not reuse the earlier protected fill request.")

        guard try await waitFor(popup, stage: "fresh-fill-action", script: openFill),
            try await waitFor(popup, stage: "fresh-fill-prompt", script: prompt),
            try await waitFor(popup, stage: "fresh-fill-proof", script: submit, arguments: args),
            try await waitFor(popup, stage: "fresh-proof-finished", script: """
                return !document.querySelector("vault-password-reprompt");
                """),
            try await waitFor(target, stage: "protected-field-values", script: """
                return document.getElementById("username")?.value === "fixture-protected-user" &&
                  document.getElementById("password")?.value === "fixture-protected-password";
                """) else { return false }
        note("A fresh toolbar request with correct proof filled the two synthetic fields.")
        return true
    }

    private func verifyOTP(_ popup: WKWebView) async throws -> Bool {
        guard try await waitFor(popup, stage: "open-OTP", script: """
            const label = [...document.querySelectorAll("a, button, span")]
              .find(element => element.textContent.trim() === "Claviger TOTP fixture");
            const link = label?.closest("button, a");
            if (!link) return false;
            link.click();
            return true;
            """) else { return false }
        let step = UInt64(Date().timeIntervalSince1970) / 30
        let codes = [step - 1, step, step + 1].map { counter in
            let bytes = withUnsafeBytes(of: counter.bigEndian) { Data($0) }
            let key = SymmetricKey(data: Data("12345678901234567890".utf8))
            let digest = Array(HMAC<Insecure.SHA1>.authenticationCode(for: bytes, using: key))
            let offset = Int(digest[19] & 0x0f)
            let value = digest[offset..<(offset + 4)].reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
            return String(format: "%08d", (value & 0x7fff_ffff) % 100_000_000)
        }
        return try await waitFor(popup, stage: "displayed-OTP", script: #"""
            const value = document.querySelector('[data-testid="login-totp"]')?.value;
            return !!value && codes.includes(value.replace(/\s/g, ""));
            """#, arguments: ["codes": codes])
    }

    private func verifyTimedLock(_ popup: WKWebView) async throws -> Bool {
        let timeoutSelect = "bit-session-timeout-input bit-select"
        _ = try await popup.callAsyncJavaScript(
            "location.hash = '/account-security';", arguments: [:], contentWorld: .page)
        guard try await waitFor(popup, stage: "timeout-settings", script: """
            const select = document.querySelector(selector);
            const trigger = select?.querySelector(".ng-select-container");
            if (!trigger?.getClientRects().length) return false;
            trigger.dispatchEvent(new MouseEvent("mousedown", { bubbles: true, button: 0 }));
            return true;
            """, arguments: ["selector": timeoutSelect]),
            try await waitFor(popup, stage: "one-minute-option", script: """
                const option = [...document.querySelectorAll('[role="option"]')]
                  .find(node => node.getClientRects().length && node.textContent.trim() === "1 minute");
                if (!option) return false;
                option.click();
                return true;
                """),
            try await waitFor(popup, stage: "one-minute-selection", script: """
                return document.querySelector(selector + ' [data-testid="bit-select-value"]')
                  ?.textContent.trim() === "1 minute";
                """, arguments: ["selector": timeoutSelect]) else {
            note("Could not set the one-minute timeout (stage: \(signInStage)).")
            return false
        }
        _ = try await popup.callAsyncJavaScript(
            "location.hash = '/tabs/vault';", arguments: [:], contentWorld: .page)
        guard try await waitFor(popup, stage: "vault-before-timeout", script: vaultReady) else {
            return false
        }
        note("Configured a one-minute timeout through Account Security.")
        await reportTimeoutState(popup, label: "before idle")
        let start = ContinuousClock.now
        let locked = try await waitFor(popup, stage: "idle-lock", script: """
            return location.hash.includes("lock") &&
              !!document.querySelector('[data-testid="lock-master-password-input"]') &&
              !document.body.textContent.includes("Claviger protected fixture");
            """, timeout: .seconds(125), poll: .seconds(1))
        let elapsed = start.duration(to: .now).components.seconds
        note(locked ? "Automatic lock removed the fixture after \(elapsed) seconds." :
            "The WebKit vault remained unlocked through the idle deadline.")
        if !locked { await reportTimeoutState(popup, label: "after idle") }
        return locked && elapsed >= 45
    }

    private func reportTimeoutState(_ popup: WKWebView, label: String) async {
        let script = """
            const open = indexedDB.open("claviger-private-storage-v1");
            const database = await new Promise((resolve, reject) => {
              open.onsuccess = () => resolve(open.result);
              open.onerror = () => reject(open.error);
            });
            async function read(key) {
              const request = database.transaction("records").objectStore("records").get(key);
              const value = await new Promise((resolve, reject) => {
                request.onsuccess = () => resolve(request.result);
                request.onerror = () => reject(request.error);
              });
              return value?.__json__ === true ? JSON.parse(value.value) : value;
            }
            const user = await read("global_account_activeAccountId");
            const activity = await read("global_account_activity");
            const timeout = user ? await read("user_" + user + "_vaultTimeoutSettings_vaultTimeout") : null;
            const age = user ? Date.now() - Date.parse(activity?.[user]) : NaN;
            database.close();
            const alarms = (await browser.alarms.getAll())
              .filter(alarm => /^vaultTimeoutCheckInterval(?:__\\d+)?$/.test(alarm.name));
            return JSON.stringify({
              oneMinutePersisted: timeout === 1,
              activityAgeSeconds: Number.isFinite(age) ? Math.floor(age / 1000) : null,
              timeoutAlarmCount: alarms.length,
              nextAlarmSeconds: alarms.length ? Math.round(
                (Math.min(...alarms.map(alarm => alarm.scheduledTime)) - Date.now()) / 1000) : null,
              popupViews: browser.extension.getViews({ type: "popup" }).length,
              documentFocused: document.hasFocus(),
            });
            """
        if let result = try? await popup.callAsyncJavaScript(script, arguments: [:], contentWorld: .page) as? String {
            note("Lock diagnostics (\(label)): \(result)")
        } else {
            note("Lock diagnostics unavailable (\(label)).")
        }
    }

    private func verifyManualLock(_ popup: WKWebView, fromItem: Bool = true) async throws -> Bool {
        let click = """
            const button = [...document.querySelectorAll(selector)]
              .filter(candidate => candidate.getClientRects().length && !candidate.disabled)
              .at(-1);
            if (!button) return false;
            button.click();
            return true;
            """
        if fromItem {
            guard try await waitFor(popup, stage: "back-from-OTP", script: click, arguments: [
                "selector": "button[aria-label='Back']",
            ]) else { return false }
        }
        guard try await waitFor(popup, stage: "vault-list", script: """
            return location.hash.startsWith("#/tabs/");
            """), try await waitFor(popup, stage: "account-controls", script: click, arguments: [
            "selector": "[data-testid='current-account-button']",
        ]), try await waitFor(popup, stage: "account-switcher", script: """
            return location.hash.split("?")[0] === "#/account-switcher";
            """), try await waitFor(popup, stage: "lock-action", script: click, arguments: [
            "selector": "[data-testid='account-switcher-lock-now-button']",
        ]) else { return false }
        var lockedPopup = popup
        if account?.expectedNames != nil, let action, let context {
            action.closePopup()
            self.popup = nil
            context.performAction(for: nil)
            for _ in 0..<30 where self.popup == nil {
                try await Task.sleep(for: .milliseconds(100))
            }
            guard let reopened = self.popup else { return false }
            lockedPopup = reopened
        }
        return try await waitFor(lockedPopup, stage: "locked-vault", script: """
            return location.hash.includes("lock") && !!document.querySelector('input[type="password"]') &&
              names.every(name => !document.body.textContent.includes(name));
            """, arguments: ["names": account?.expectedNames ?? ["Claviger exact fill fixture"]])
    }

    private func waitFor(_ popup: WKWebView, stage: String, script: String,
                         arguments: [String: Any] = [:], timeout: Duration = .seconds(10),
                         poll: Duration = .milliseconds(200)) async throws -> Bool {
        signInStage = stage
        let deadline = ContinuousClock.now + timeout
        while ContinuousClock.now < deadline {
            if try await popup.callAsyncJavaScript(script, arguments: arguments, contentWorld: .page) as? Bool == true {
                return true
            }
            try await Task.sleep(for: poll)
        }
        return false
    }

    func webExtensionController(_ controller: WKWebExtensionController, sendMessage message: Any,
                                toApplicationWithIdentifier identifier: String?, for context: WKWebExtensionContext,
                                replyHandler: @escaping (Any?, (any Error)?) -> Void) {
        guard !offline, let fixtureTransport, identifier == SafariVaultTransport.applicationIdentifier,
              context === self.context else {
            replyHandler(["failed": true], nil)
            return
        }
        if let wire = message as? [String: Any], let type = wire["type"] as? String,
           SafariVaultTransport.RecoveryKind(rawValue: type) != nil {
            let response = try? fixtureTransport.recover(wire, applicationSupport: recoveryDirectory)
            replyHandler(response ?? ["failed": true], nil)
            return
        }
        guard let request = try? fixtureTransport.makeRequest(message) else {
            if testPasskey, let wire = message as? [String: Any],
               wire["method"] as? String == "POST", wire["route"] as? String == "/api/ciphers/claviger-create-v1",
               let body = wire["body"] as? String, body.contains("\"passkeyLogin\"") {
                note("The native transport refused the passkey-only login request.")
            }
            replyHandler(["failed": true], nil)
            return
        }
        Task { replyHandler(await fixtureTransport.handle(request), nil) }
    }

    private func reportDeadline() {
        note(signingIn ? "Fixture sign-in exceeded the deadline (stage: \(signInStage))." :
            (documentLoaded ? "The sign-in field did not appear before the deadline." :
            "The popup document did not finish loading before the deadline."))
        note("WebKit context error count \(context?.errors.count ?? 0).")
        action?.closePopup()
        exit(124)
    }

    private func note(_ line: String) {
        FileHandle.standardError.write(Data((line + "\n").utf8))
    }
}

@main
struct SafariWebKitProbe {
    @MainActor
    static func main() {
        let args = CommandLine.arguments
        if args.count == 3, args[1] == "--fixture-passkey-cleanup", let profile = UUID(uuidString: args[2]) {
            removeProfile(profile, status: 0, includeExtensionData: true)
        }
        let testEdit = args.count == 5 && args[3] == "--fixture-edit"
        let testLifecycle = args.count == 5 && args[3] == "--fixture-lifecycle"
        let testCreate = args.count == 5 && args[3] == "--fixture-create"
        let createPhaseRaw = testCreate ? ProcessInfo.processInfo.environment["CLAVIGER_SAFARI_CREATE_PHASE"] : nil
        let createPhase = createPhaseRaw.flatMap(SafariCreatePhase.init(rawValue:))
        let recoveryID: UUID
        if createPhaseRaw != nil {
            guard createPhase != nil, let value = ProcessInfo.processInfo.environment["CLAVIGER_SAFARI_CREATE_ID"],
                  let id = UUID(uuidString: value) else { exit(64) }
            recoveryID = id
        } else {
            recoveryID = UUID()
        }
        let testPasskey = (args.count == 5 || args.count == 6) && args[3] == "--fixture-passkey"
        let attachmentPhase = args.count == 7 && args[3] == "--fixture-attachment"
            ? SafariAttachmentPhase(rawValue: args[6]) : nil
        let testSite = testPasskey || (args.count == 5 && args[3] == "--fixture-site-save")
        let fillAPI = args.count == 5 && args[3] == "--fixture-fill-api"
        let fill = fillAPI || (args.count == 5 && args[3] == "--fixture-fill")
        let systemTrust = args.count == 5 && args[3] == "--fixture-system-trust"
        let actionTimedLock = args.count == 5 && args[3] == "--fixture-action-timed-lock"
        let useAction = (args.count == 4 && args[3] == "--action") || testSite || testCreate || testEdit ||
            testLifecycle || actionTimedLock || fill || attachmentPhase != nil || systemTrust
        let restart = args.count == 5 && args[3] == "--fixture-restart"
        let phase = args.count == 6 && ["--fixture-enroll", "--fixture-reopen"].contains(args[3]) ? args[3] : nil
        let usesProfile = phase != nil || (testPasskey && args.count == 6) || attachmentPhase != nil
        let profile = usesProfile ? UUID(uuidString: args[5]) : nil
        let testLock = (args.count == 5 && args[3] == "--fixture-lock") || phase == "--fixture-enroll" || systemTrust
        let testTimedLock = actionTimedLock || (args.count == 5 && args[3] == "--fixture-timed-lock")
        let runFixture = restart || testLock || testTimedLock || testEdit || testLifecycle || testCreate || testSite || fill ||
            profile != nil || (args.count == 5 && args[3] == "--fixture")
        guard (args.count == 3 || useAction || runFixture),
              !usesProfile || profile != nil,
              let components = URLComponents(string: args[2]),
              components.scheme == "https", let host = components.host, !host.isEmpty,
              components.port.map({ (1...65535).contains($0) }) ?? true,
              !runFixture || (components.port != nil && (systemTrust ? host != "localhost" : host == "localhost")),
              components.path.isEmpty, components.user == nil, components.password == nil,
              components.query == nil, components.fragment == nil, let origin = components.url else {
            FileHandle.standardError.write(Data("Usage: safari-webkit-probe <fixture extension> <https://host:port> [--action | --fixture <config> | --fixture-lock <config> | --fixture-system-trust <config> | --fixture-timed-lock <config> | --fixture-fill <config> | --fixture-fill-api <config> | --fixture-edit <config> | --fixture-create <config> | --fixture-site-save <config> | --fixture-passkey <config> | --fixture-restart <config>]\n".utf8))
            exit(64)
        }
        var account: SafariFixtureAccount?
        var fillAnchor: SecCertificate?
        var siteOrigin: URL?
        if testSite {
            guard let value = ProcessInfo.processInfo.environment["CLAVIGER_SAFARI_SITE_ORIGIN"],
                  let site = URLComponents(string: value), site.scheme == "https", site.host == "localhost",
                  let sitePort = site.port, (1...65535).contains(sitePort), sitePort != components.port,
                  site.path.isEmpty, site.user == nil, site.password == nil, site.query == nil, site.fragment == nil,
                  let url = site.url else { exit(64) }
            siteOrigin = url
        }
        var fixtureTransport: SafariVaultTransport?
        let extensionPath = URL(fileURLWithPath: args[1], isDirectory: true)
        if runFixture {
            guard let data = try? Data(contentsOf: URL(fileURLWithPath: args[4])),
                  let fixture = try? JSONDecoder().decode(SafariFixtureAccount.self, from: data),
                  fixture.url == origin.absoluteString, fixture.primaryEmail.hasSuffix("@claviger.invalid"),
                  let config = try? Data(contentsOf: extensionPath.appending(path: "claviger-transport.json")) else {
                FileHandle.standardError.write(Data("Expected a disposable fixture matching the extension origin.\n".utf8))
                exit(64)
            }
            var fixtureCA: Data?
            if systemTrust {
                let writeFlags = ["conditionalWrites", "personalCreates", "websitePasskeyWrites", "attachmentWrites"]
                guard let names = fixture.expectedNames, names.count == 6,
                      Set(names).count == names.count,
                      names.allSatisfy({ $0.hasPrefix("Claviger ") }),
                      let policy = (try? JSONSerialization.jsonObject(with: config)) as? [String: Any],
                      writeFlags.allSatisfy({ policy[$0] as? Bool != true }) else { exit(64) }
            } else {
                guard let pem = try? String(contentsOfFile: fixture.certificate, encoding: .utf8),
                      let bytes = Data(base64Encoded: pem.split(separator: "\n")
                          .filter { !$0.hasPrefix("-----") }.joined()) else { exit(64) }
                fixtureCA = bytes
            }
            guard let broker = try? SafariVaultTransport(configuration: config, fixtureCA: fixtureCA),
                  broker.origin == origin else { exit(64) }
            if fill || testSite {
                guard !fillAPI || fixture.fillCipherId != nil,
                      let bytes = fixtureCA,
                      let anchor = SecCertificateCreateWithData(nil, bytes as CFData) else { exit(64) }
                fillAnchor = anchor
            }
            account = fixture
            fixtureTransport = broker
        }
        if restart {
            runRestart(args)
        }
        let fixtureDeadline: Double = createPhase != nil ? 90 : 55
        DispatchQueue.global().asyncAfter(deadline: .now() + (testTimedLock ? 180 : (runFixture ? fixtureDeadline : 25))) {
            FileHandle.standardError.write(Data("WebKit host probe exceeded its deadline.\n".utf8))
            exit(124)
        }
        let app = NSApplication.shared
        let probe = SafariPopupProbe(extensionPath: extensionPath, fixtureOrigin: origin,
                                    useAction: useAction, testLock: testLock, testTimedLock: testTimedLock, profile: profile,
                                    offline: phase == "--fixture-reopen", account: account,
                                    fixtureTransport: fixtureTransport, testEdit: testEdit, testLifecycle: testLifecycle, testCreate: testCreate,
                                    fillAnchor: fillAnchor, testFillAPI: fillAPI, siteOrigin: siteOrigin,
                                    testPasskey: testPasskey, attachmentPhase: attachmentPhase,
                                    createPhase: createPhase, recoveryID: recoveryID)
        app.setActivationPolicy(.prohibited)
        app.delegate = probe
        withExtendedLifetime(probe) { app.run() }
    }

    @MainActor
    static func runRestart(_ args: [String]) -> Never {
        let profile = UUID()
        var result: Int32 = 0
        for phase in ["--fixture-enroll", "--fixture-reopen"] {
            let child = Process()
            child.executableURL = URL(fileURLWithPath: args[0])
            child.arguments = [args[1], args[2], phase, args[4], profile.uuidString]
            do {
                try child.run()
                child.waitUntilExit()
                result = child.terminationStatus
            } catch {
                result = 1
            }
            if result != 0 { break }
        }
        removeProfile(profile, status: result)
    }

    @MainActor
    static func removeProfile(_ profile: UUID, status: Int32, includeExtensionData: Bool = false) -> Never {
        // Initialize WebKit's UI run loop in the supervisor before asynchronous store removal.
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        let configuration = WKWebViewConfiguration()
        configuration.websiteDataStore = .nonPersistent()
        let cleanupHost = WKWebView(frame: .zero, configuration: configuration)
        func removeStore() {
            WKWebsiteDataStore.remove(forIdentifier: profile) { error in
                let message = error == nil ? "Removed the disposable WebKit profile." : "Could not remove the disposable WebKit store."
                FileHandle.standardError.write(Data((message + "\n").utf8))
                exit(error == nil ? status : 1)
            }
        }
        if includeExtensionData {
            let controller = WKWebExtensionController(configuration: .init(identifier: profile))
            let types = WKWebExtensionController.allExtensionDataTypes
            controller.fetchDataRecords(ofTypes: types) { records in
                controller.removeData(ofTypes: types, from: records, completionHandler: removeStore)
            }
        } else { removeStore() }
        withExtendedLifetime(cleanupHost) { app.run() }
        exit(1)
    }
}
