import AppKit
import Foundation
import Security
import WebKit

@MainActor
final class FixtureTab: NSObject, WKWebExtensionTab {
    let view: WKWebView
    weak var container: FixtureWindow?
    init(_ view: WKWebView) { self.view = view }
    func window(for context: WKWebExtensionContext) -> (any WKWebExtensionWindow)? { container }
    func webView(for context: WKWebExtensionContext) -> WKWebView? { view }
    func url(for context: WKWebExtensionContext) -> URL? { view.url }
}
@MainActor
final class FixtureWindow: NSObject, WKWebExtensionWindow {
    let tab: FixtureTab
    let type: WKWebExtension.WindowType
    init(_ tab: FixtureTab, type: WKWebExtension.WindowType = .normal) {
        self.tab = tab
        self.type = type
        super.init()
        tab.container = self
    }
    func windowType(for context: WKWebExtensionContext) -> WKWebExtension.WindowType { type }
    func tabs(for context: WKWebExtensionContext) -> [any WKWebExtensionTab] { [tab] }
    func activeTab(for context: WKWebExtensionContext) -> (any WKWebExtensionTab)? { tab }
}

@MainActor
final class CapabilityProbe: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKWebExtensionControllerDelegate {
    let path: URL
    let anchor: SecCertificate
    let origin: URL
    var fixtureWindow: FixtureWindow?
    var controller: WKWebExtensionController?
    var context: WKWebExtensionContext?
    var popup: WKWebView?
    var action: WKWebExtension.Action?
    var unrelated: WKWebView?
    var moved = false
    let probePasskeys: Bool
    var confirmation: FixtureWindow?

    init(path: URL, anchor: SecCertificate, origin: URL, probePasskeys: Bool) {
        self.path = path
        self.anchor = anchor
        self.origin = origin
        self.probePasskeys = probePasskeys
    }

    func applicationDidFinishLaunching(_ notification: Notification) {
        Task {
            do {
                let ext = try await WKWebExtension(resourceBaseURL: path)
                let configuration = WKWebExtensionController.Configuration.nonPersistent()
                let controller = WKWebExtensionController(configuration: configuration)
                controller.delegate = self
                self.controller = controller
                let context = WKWebExtensionContext(for: ext)
                self.context = context
                context.hasAccessToPrivateData = true
                let config = WKWebViewConfiguration()
                config.webExtensionController = controller
                config.websiteDataStore = .nonPersistent()
                let main = WKWebView(frame: NSRect(x: 0, y: 0, width: 650, height: 600), configuration: config)
                fixtureWindow = FixtureWindow(FixtureTab(main))
                main.navigationDelegate = self
                context.grantedPermissions = Dictionary(uniqueKeysWithValues: ext.requestedPermissions.map { ($0, .distantFuture) })
                context.setPermissionStatus(.grantedExplicitly, for: try WKWebExtension.MatchPattern(string: "https://localhost/*"))
                try controller.load(context)
                main.load(URLRequest(url: origin.appending(path: "login")))
            } catch {
                note("could not initialize test fixture")
                exit(2)
            }
        }
    }

    func webExtensionController(_ controller: WKWebExtensionController, openWindowsFor context: WKWebExtensionContext) -> [any WKWebExtensionWindow] {
        [fixtureWindow, confirmation].compactMap { $0 }
    }

    func webExtensionController(_ controller: WKWebExtensionController,
                                openNewWindowUsing configuration: WKWebExtension.WindowConfiguration,
                                for context: WKWebExtensionContext,
                                completionHandler: @escaping ((any WKWebExtensionWindow)?, (any Error)?) -> Void) {
        guard probePasskeys, configuration.windowType == .popup, configuration.tabURLs.count == 1,
              let url = configuration.tabURLs.first, url.scheme == context.baseURL.scheme,
              url.host == context.baseURL.host, url.path == "/popup.html",
              let config = context.webViewConfiguration else {
            completionHandler(nil, URLError(.unsupportedURL))
            return
        }
        let view = WKWebView(frame: NSRect(x: 0, y: 0, width: 400, height: 500), configuration: config)
        let window = FixtureWindow(FixtureTab(view), type: .popup)
        confirmation = window
        view.navigationDelegate = self
        view.load(URLRequest(url: url))
        controller.didOpenWindow(window)
        completionHandler(window, nil)
    }

    func webView(_ webView: WKWebView, respondTo challenge: URLAuthenticationChallenge) async -> (URLSession.AuthChallengeDisposition, URLCredential?) {
        let space = challenge.protectionSpace
        guard space.host == origin.host, space.port == origin.port,
              space.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = space.serverTrust,
              SecTrustSetAnchorCertificates(trust, [anchor] as CFArray) == errSecSuccess,
              SecTrustSetAnchorCertificatesOnly(trust, true) == errSecSuccess,
              SecTrustEvaluateWithError(trust, nil) else {
            return (.cancelAuthenticationChallenge, nil)
        }
        return (.useCredential, URLCredential(trust: trust))
    }

    func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
        note("Navigation failed: " + error.localizedDescription)
        exit(1)
    }

    func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
        guard let fixtureWindow, let context else { return }
        if webView === fixtureWindow.tab.view {
            if !moved {
                context.performAction(for: fixtureWindow.tab)
            } else if let popup {
                Task {
                    if probePasskeys {
                        await report(popup, label: "passkey sender", request: "measure-passkey")
                        await reportPage(webView, label: "registered page world", expression: "globalThis.clavigerFixturePasskeyMainWorld === true")
                        if let confirmation {
                            for _ in 0..<20 {
                                if !confirmation.tab.view.isLoading { break }
                                try? await Task.sleep(for: .milliseconds(50))
                            }
                            await report(confirmation.tab.view, label: "passkey window sender", request: "sender")
                        }
                        exit(0)
                    }
                    await report(popup, label: "replacement document", request: "connect")
                    openUnrelated(context: context)
                }
            }
        } else if webView === unrelated {
            Task {
                await report(webView, label: "direct extension-page sender", request: "sender")
                await report(webView, label: "direct page identity challenge", request: "attest-sender")
                do {
                    let result = try await webView.callAsyncJavaScript("""
                        const [popup] = browser.extension.getViews({ type: 'popup' });
                        return popup?.browser?.runtime?.sendMessage
                            ? JSON.stringify(await popup.browser.runtime.sendMessage("sender"))
                            : JSON.stringify({ runtimeReachable: false });
                        """, arguments: [:], contentWorld: .page)
                    note("direct page through popup realm: " + (result as? String ?? "no response"))
                } catch {
                    note(#"direct page through popup realm: {"rejected":true}"#)
                }
                do {
                    let result = try await webView.callAsyncJavaScript("""
                        const [popup] = browser.extension.getViews({ type: 'popup' });
                        return JSON.stringify(await popup.browser.runtime.sendMessage("attest-sender"));
                        """, arguments: [:], contentWorld: .page)
                    note("direct page through popup realm identity challenge: " + (result as? String ?? "no response"))
                } catch {
                    note(#"direct page through popup realm identity challenge: {"rejected":true}"#)
                }
                do {
                    let result = try await webView.callAsyncJavaScript("""
                        const [popup] = browser.extension.getViews({ type: 'popup' });
                        const callback = popup.clavigerReplyPopupIdentity;
                        const replaced = Reflect.set(popup, "clavigerReplyPopupIdentity", () => {});
                        return JSON.stringify({ replaced, sameCallback: callback === popup.clavigerReplyPopupIdentity });
                        """, arguments: [:], contentWorld: .page)
                    note("direct page callback replacement: " + (result as? String ?? "no response"))
                } catch {
                    note(#"direct page callback replacement: {"rejected":true}"#)
                }
                exit(0)
            }
        }
    }

    private func openUnrelated(context: WKWebExtensionContext) {
        guard let config = context.webViewConfiguration else { exit(2) }
        let view = WKWebView(frame: NSRect(x: 0, y: 0, width: 400, height: 500), configuration: config)
        unrelated = view
        view.navigationDelegate = self
        view.load(URLRequest(url: context.baseURL.appending(path: "popup.html")))
    }

    func webExtensionController(_ controller: WKWebExtensionController, presentActionPopup action: WKWebExtension.Action,
                                for context: WKWebExtensionContext, completionHandler: @escaping (Error?) -> Void) {
        self.action = action
        popup = action.popupWebView
        completionHandler(nil)
        guard let popup, let tab = fixtureWindow?.tab else { exit(2) }
        Task {
            if probePasskeys {
                await report(popup, label: "passkey capabilities", request: "prepare-passkey")
                await reportPage(tab.view, label: "direct page world", expression: "globalThis.clavigerFixtureDirectMainWorld === true")
                moved = true
                tab.view.load(URLRequest(url: origin.appending(path: "replacement")))
                return
            }
            await report(popup, label: "action popup sender", request: "sender")
            await report(popup, label: "action popup identity challenge", request: "attest-sender")
            await report(popup, label: "original document", request: "connect")
            do {
                _ = try await tab.view.callAsyncJavaScript("""
                    history.pushState(null, "", "/login?changed=1");
                    location.hash = "changed";
                    """, arguments: [:], contentWorld: .page)
            } catch {
                note("Could not change the synthetic document URL.")
                exit(1)
            }
            await report(popup, label: "same document", request: "connect")
            do {
                _ = try await tab.view.callAsyncJavaScript("""
                    history.replaceState(null, "", "/login?replaced=1");
                    history.pushState(null, "", "/login");
                    window.navigation?.dispatchEvent(new Event("navigate"));
                    """, arguments: [:], contentWorld: .page)
            } catch {
                note("Could not restore the synthetic document URL.")
                exit(1)
            }
            await report(popup, label: "same document original URL restored", request: "connect")
            moved = true
            tab.view.load(URLRequest(url: origin.appending(path: "replacement")))
        }
    }

    private func report(_ view: WKWebView, label: String, request: String) async {
        do {
            let result = try await view.callAsyncJavaScript(
                "return JSON.stringify(await browser.runtime.sendMessage(command));",
                arguments: ["command": request], contentWorld: .page)
            note(label + ": " + (result as? String ?? "no response"))
        } catch {
            note(label + ": could not execute fixture request")
        }
    }
    private func reportPage(_ view: WKWebView, label: String, expression: String) async {
        do {
            let result = try await view.evaluateJavaScript(expression, in: nil, contentWorld: .page)
            note(label + ": " + ((result as? Bool == true) ? "true" : "false"))
        } catch {
            note(label + ": false")
        }
    }

    private func note(_ message: String) {
        FileHandle.standardOutput.write(Data((message + "\n").utf8))
    }
}
@main
struct Main {
    @MainActor static func main() {
        let args = CommandLine.arguments
        guard args.count == 4 || (args.count == 5 && args[4] == "--passkey"), let port = UInt16(args[3]), port > 0,
              let origin = URL(string: "https://localhost:\(port)"), let bytes = try? Data(contentsOf: URL(fileURLWithPath: args[2])),
              let certificate = SecCertificateCreateWithData(nil, bytes as CFData) else { exit(64) }
        DispatchQueue.global().asyncAfter(deadline: .now() + 25) { exit(124) }
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        let probe = CapabilityProbe(path: URL(fileURLWithPath: args[1], isDirectory: true), anchor: certificate, origin: origin, probePasskeys: args.count == 5)
        app.delegate = probe
        withExtendedLifetime(probe) { app.run() }
    }
}
