import AppKit
import ApplicationServices
import Foundation

// Run only against an installed fixture application with a disposable local vault.
struct Fixture: Decodable {
    let url: URL
    let password: String
    let primaryEmail: String?
}

func attribute(_ node: AXUIElement, _ key: String) -> CFTypeRef? {
    var value: CFTypeRef?
    guard AXUIElementCopyAttributeValue(node, key as CFString, &value) == .success else { return nil }
    return value
}

func string(_ node: AXUIElement, _ key: String) -> String {
    attribute(node, key) as? String ?? ""
}

func descendants(_ node: AXUIElement, depth: Int = 0) -> [AXUIElement] {
    guard depth < 18 else { return [] }
    return [node] + (attribute(node, kAXChildrenAttribute) as? [AXUIElement] ?? []).flatMap {
        descendants($0, depth: depth + 1)
    }
}

@discardableResult

func wait<T>(_ description: String, seconds: TimeInterval = 12, _ poll: () -> T?) -> T {
    let deadline = Date.now.addingTimeInterval(seconds)
    while Date.now < deadline {
        if let result = poll() { return result }
        RunLoop.current.run(until: Date.now.addingTimeInterval(0.08))
    }
    fail(description)
}

func fail(_ description: String) -> Never {
    FileHandle.standardError.write(Data("NSH fixture failed at \(description)\n".utf8))
    exit(1)
}

guard (4...5).contains(CommandLine.arguments.count), AXIsProcessTrusted(),
      let pid = Int32(CommandLine.arguments[1]),
      let app = NSRunningApplication(processIdentifier: pid),
      app.bundleIdentifier == "pro.claviger.macos.nsh.fixture" else { exit(2) }
let fixture = try JSONDecoder().decode(Fixture.self, from: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[2])))
guard fixture.url.scheme == "https", fixture.url.host == "localhost", fixture.url.port != nil else { exit(2) }
let target = AXUIElementCreateApplication(pid)
AXUIElementSetMessagingTimeout(target, 2)

func nodes() -> [AXUIElement] {
    (attribute(target, kAXWindowsAttribute) as? [AXUIElement] ?? []).flatMap { descendants($0) }
}

func find(_ identity: String) -> AXUIElement? {
    let elements = nodes()
    func matches(_ node: AXUIElement) -> Bool {
        if [kAXIdentifierAttribute, kAXTitleAttribute, kAXDescriptionAttribute].contains(where: { string(node, $0) == identity }) {
            return true
        }
        let role = string(node, kAXRoleAttribute)
        return [kAXStaticTextRole, kAXButtonRole].contains(role) && string(node, kAXValueAttribute) == identity
    }
    for sheet in elements where string(sheet, kAXRoleAttribute) == kAXSheetRole {
        if let match = descendants(sheet).first(where: matches) { return match }
    }
    let match = elements.first(where: matches)
    guard identity == "vault-search" else { return match }
    // NSH exposes the inner AppKit editor to AX, while the ID belongs to its host node.
    let isEditor = { (node: AXUIElement) in string(node, kAXRoleAttribute) == kAXTextFieldRole }
    if let match { return descendants(match).first(where: isEditor) }
    if elements.contains(where: { string($0, kAXIdentifierAttribute) == "vault-lock" }) {
        return elements.first(where: isEditor)
    }
    return nil
}

func press(_ identity: String) {
    let control = wait("control \(identity)") { find(identity) }
    guard AXUIElementPerformAction(control, kAXPressAction as CFString) == .success else { fail("press \(identity)") }
}

func enterEditorValue(_ value: String, in identity: String, protected: Bool = false) {
    let field = wait("editor field \(identity)") { find(identity) }
    _ = AXUIElementSetAttributeValue(field, kAXFocusedAttribute as CFString, kCFBooleanTrue)
    wait("editor field focused for \(identity)") {
        (attribute(field, kAXFocusedAttribute) as? Bool) == true ? true : nil
    }
    RunLoop.current.run(until: Date.now.addingTimeInterval(0.20))
    if !protected {
        let length = string(field, kAXValueAttribute).utf16.count
        if length > 0 {
            var range = CFRange(location: 0, length: length)
            guard let selection = AXValueCreate(.cfRange, &range),
                  AXUIElementSetAttributeValue(field, kAXSelectedTextRangeAttribute as CFString, selection) == .success else {
                fail("select existing editor value for \(identity)")
            }
        }
    }
    type(value)
    RunLoop.current.run(until: Date.now.addingTimeInterval(0.15))
    if !protected {
        wait("editor value entered for \(identity)") {
            find(identity).map { string($0, kAXValueAttribute) } == value ? true : nil
        }
    }
}

func key(_ code: CGKeyCode, flags: CGEventFlags = []) {
    for down in [true, false] {
        let event = CGEvent(keyboardEventSource: CGEventSource(stateID: .hidSystemState), virtualKey: code, keyDown: down)
        event?.flags = flags
        event?.postToPid(pid)
    }
}

func invokeQuickAccessFromFinder() {
    let finder = wait("Finder process") {
        NSRunningApplication.runningApplications(withBundleIdentifier: "com.apple.finder").first
    }
    let showFinder = Process()
    showFinder.executableURL = URL(fileURLWithPath: "/usr/bin/open")
    showFinder.arguments = ["-a", "Finder"]
    do { try showFinder.run() }
    catch { fail("request Finder activation") }
    wait("Finder is frontmost") {
        NSWorkspace.shared.frontmostApplication?.processIdentifier == finder.processIdentifier ? true : nil
    }
    for down in [true, false] {
        let event = CGEvent(keyboardEventSource: CGEventSource(stateID: .hidSystemState),
                            virtualKey: 9, keyDown: down)
        event?.flags = down ? [.maskControl, .maskAlternate, .maskCommand] : []
        event?.post(tap: .cghidEventTap)
    }
    wait("Claviger is frontmost after global shortcut") {
        NSWorkspace.shared.frontmostApplication?.processIdentifier == pid ? true : nil
    }
}

func assertVaultRemainsLocked() {
    _ = wait("existing lock screen stays present") { find("vault-unlock") }
    let deadline = Date.now.addingTimeInterval(2)
    repeat {
        guard find("vault-search") == nil, find("field-password") == nil else {
            fail("shortcut disclosed locked vault")
        }
        RunLoop.current.run(until: Date.now.addingTimeInterval(0.10))
    } while Date.now < deadline
}

func type(_ value: String) {
    for character in value {
        var units = Array(String(character).utf16)
        let event = CGEvent(keyboardEventSource: CGEventSource(stateID: .hidSystemState), virtualKey: 0, keyDown: true)
        event?.flags = []
        event?.keyboardSetUnicodeString(stringLength: units.count, unicodeString: &units)
        event?.postToPid(pid)
    }
}

func submitPassword(_ identity: String) {
    let field = wait(identity) { find(identity) }
    _ = AXUIElementSetAttributeValue(field, kAXFocusedAttribute as CFString, kCFBooleanTrue)
    type(fixture.password)
    key(36)
}

func search(_ query: String, detailControl: String, useCommandF: Bool = true) {
    if useCommandF { key(3, flags: .maskCommand) }
    wait("native NSH search has focus") {
        find("vault-search").flatMap { attribute($0, kAXFocusedAttribute) as? Bool } == true ? true : nil
    }
    // Command-F travels through the NSH engine even when its editor already has focus.
    RunLoop.current.run(until: Date.now.addingTimeInterval(0.25))
    if let search = find("vault-search") {
        let length = string(search, kAXValueAttribute).utf16.count
        if length > 0 {
            var range = CFRange(location: 0, length: length)
            guard let selection = AXValueCreate(.cfRange, &range),
                  AXUIElementSetAttributeValue(search, kAXSelectedTextRangeAttribute as CFString, selection) == .success else {
                fail("select previous search query")
            }
        }
    }
    type(query)
    wait("typed search value") {
        find("vault-search").map { string($0, kAXValueAttribute) } == query ? true : nil
    }
    key(36)
    _ = wait("Return selects matching item") { find(detailControl) }
}

func attachmentMenu(_ matches: @escaping (String) -> Bool) {
    let menu = wait("Attachments menu") { find("item-attachments") }
    DispatchQueue.global().async {
        AXUIElementPerformAction(menu, kAXPressAction as CFString)
    }
    let item = wait("attachment menu item") {
        (descendants(target) + nodes()).first { node in
            string(node, kAXRoleAttribute) == kAXMenuItemRole && matches(string(node, kAXTitleAttribute))
        }
    }
    guard AXUIElementPerformAction(item, kAXPressAction as CFString) == .success else {
        fail("activate attachment menu item")
    }
}

func attachmentPicker(_ source: String?) {
    attachmentMenu { $0.hasPrefix("Add Attachment") }
    _ = wait("native attachment Open panel") { find("Choose") }
    guard let source else {
        press("Cancel")
        wait("attachment picker cancelled") {
            find("Choose") == nil && find("Upload Attachment") == nil ? true : nil
        }
        return
    }
    let name = URL(fileURLWithPath: source).lastPathComponent
    let row = wait("synthetic file in native Open panel") {
        nodes().first { node in
            string(node, kAXRoleAttribute) == kAXRowRole && descendants(node).contains { entry in
                let labelAttributes = [kAXTitleAttribute, kAXDescriptionAttribute, kAXValueAttribute]
                return labelAttributes.contains { string(entry, $0) == name }
            }
        }
    }
    guard AXUIElementSetAttributeValue(row, kAXSelectedAttribute as CFString, kCFBooleanTrue) == .success else {
        fail("select synthetic file")
    }
    wait("Open panel accepts synthetic file") {
        find("Choose").map { attribute($0, kAXEnabledAttribute) as? Bool == true } == true ? true : nil
    }
    press("Choose")
}

func attachmentProof(_ password: String, action: String) {
    _ = wait("attachment proof sheet") { find("Verify master password") }
    let field = wait("attachment proof secure field") {
        nodes().first { string($0, kAXSubroleAttribute) == "AXSecureTextField" }
    }
    _ = AXUIElementSetAttributeValue(field, kAXFocusedAttribute as CFString, kCFBooleanTrue)
    wait("attachment proof has focus") {
        (attribute(field, kAXFocusedAttribute) as? Bool) == true ? true : nil
    }
    type(password)
    wait("attachment proof can be submitted") {
        find(action).map { attribute($0, kAXEnabledAttribute) as? Bool == true } == true ? true : nil
    }
    press(action)
}

func verifyAttachmentPhase(_ phase: String) {
    guard fixture.primaryEmail?.hasSuffix("@claviger.invalid") == true else { exit(2) }
    _ = wait("signed in to disposable fixture", seconds: 30) { find("vault-search") }
    enterEditorValue("Claviger protected fixture", in: "vault-search")
    press("Claviger protected fixture")
    _ = wait("attachment controls for protected item") { find("item-attachments") }
    let pending = "The attachment change could not be confirmed. Retry the saved operation."
    switch phase {
    case "attachment-upload":
        guard CommandLine.arguments.count == 5 else { exit(2) }
        let source = URL(fileURLWithPath: CommandLine.arguments[4]).standardizedFileURL
        guard source.lastPathComponent == "claviger-mobile-upload-proof.bin",
              FileManager.default.fileExists(atPath: source.path) else { exit(2) }
        attachmentPicker(nil)
        attachmentPicker(source.path)
        attachmentProof("incorrect fixture password", action: "Upload Attachment")
        _ = wait("wrong attachment proof rejected") { find("The master password was not accepted.") }
        attachmentPicker(source.path)
        attachmentProof(fixture.password, action: "Upload Attachment")
        _ = wait("upload retained after lost reply", seconds: 30) { find(pending) }
    case "attachment-remove":
        attachmentMenu { $0.hasPrefix("Remove ") }
        attachmentProof(fixture.password, action: "Remove Attachment")
        _ = wait("removal retained after lost reply", seconds: 30) { find(pending) }
    case "attachment-upload-retry", "attachment-remove-retry":
        attachmentMenu { $0.hasPrefix("Retry Attachment Change") }
        attachmentProof(fixture.password, action: "Retry Attachment Change")
        let expected = phase == "attachment-upload-retry" ? "Attachment uploaded." : "Attachment removed."
        _ = wait("attachment receipt confirmed", seconds: 30) { find(expected) }
    default:
        exit(2)
    }
    print("Installed macOS fixture passed \(phase).")
}

switch CommandLine.arguments[3] {
case "attachment-upload", "attachment-remove", "attachment-upload-retry", "attachment-remove-retry":
    verifyAttachmentPhase(CommandLine.arguments[3])
case "online":
    press("vault-sign-in")
    press("Keep an encrypted vault for offline unlock")
    submitPassword("master-password")
    _ = wait("online sign-in opens NSH list", seconds: 35) { find("vault-search") }
    print("Installed NSH fixture passed online sign-in with native secure entry")
case "offline":
    press("vault-unlock")
    submitPassword("master-password")
    _ = wait("offline unlock opens NSH list", seconds: 35) { find("vault-search") }
    print("Installed NSH fixture passed unlock from enrolled cache")
case "vault":
    search("exact fill", detailControl: "view-username")
    press("view-username")
    let username = wait("unprotected field appears in Swift") { find("field-username") }
    let displayedUsername = string(username, kAXValueAttribute)
    guard !displayedUsername.isEmpty else { fail("visible fixture username") }
    press("copy-username")
    wait("individual field copied") { NSPasteboard.general.string(forType: .string) == displayedUsername ? true : nil }
    search("protected", detailControl: "reveal-password")
    press("reveal-password")
    _ = wait("protected reveal requests Swift verifier") { find("reprompt-password") }
    press("Cancel")
    wait("verification cancelled without disclosure") {
        find("reprompt-password") == nil && find("field-password") == nil ? true : nil
    }
    press("reveal-password")
    submitPassword("reprompt-password")
    wait("authorized Swift disclosure", seconds: 45) {
        find("field-password").map { string($0, kAXValueAttribute) } == "fixture-protected-password" ? true : nil
    }
    search("TOTP", detailControl: "toggle-item-totp")
    press("toggle-item-totp")
    wait("TOTP shown in Swift") { () -> Bool? in
        guard let code = find("item-totp") else { return nil }
        let digits = string(code, kAXValueAttribute)
        return digits.count == 8 && digits.allSatisfy(\.isNumber) ? true : nil
    }
    press("copy-item-totp")
    wait("TOTP copied via Swift clipboard") { () -> Bool? in
        guard let digits = NSPasteboard.general.string(forType: .string) else { return nil }
        return digits.count == 8 && digits.allSatisfy(\.isNumber) ? true : nil
    }
    press("toggle-item-totp")
    wait("TOTP hidden") { find("item-totp") == nil ? true : nil }
    print("Installed NSH fixture passed keyboard search, field view and copy, protected cancel/reveal, and TOTP show/copy/hide")
case "generator":
    press("Password Generator")
    let field = wait("generated password") { find("generated-password") }
    let generated = string(field, kAXValueAttribute)
    guard generated.count == 20 else { fail("default generator length") }
    press("Copy")
    wait("generated password copied") { NSPasteboard.general.string(forType: .string) == generated ? true : nil }
    wait("generated clipboard expires", seconds: 38) { NSPasteboard.general.string(forType: .string) == nil ? true : nil }
    press("Done")
    print("Installed NSH fixture passed generator, copy, and clipboard expiry")
case "passphrase":
    press("Password Generator")
    let field = wait("initial password") { find("generated-password") }
    guard string(field, kAXValueAttribute).count == 20 else { fail("initial password length") }
    press("Passphrase")
    func currentPassphrase() -> String? {
        guard let field = find("generated-password") else { return nil }
        let text = string(field, kAXValueAttribute)
        let words = text.split(separator: "-", omittingEmptySubsequences: false)
        return words.count == 6 && words.allSatisfy({
            !$0.isEmpty && $0.utf8.allSatisfy { (97...122).contains($0) }
        }) ? text : nil
    }
    let phrase = wait("six-word passphrase", currentPassphrase)
    press("Copy")
    wait("passphrase copied") { NSPasteboard.general.string(forType: .string) == phrase ? true : nil }
    wait("passphrase clipboard expiry", seconds: 38) {
        NSPasteboard.general.string(forType: .string) == nil ? true : nil
    }
    press("Done")
    print("Installed NSH fixture switched from password to passphrase, copied six words, and expired the clipboard")
case "lock":
    key(37, flags: .maskCommand)
    _ = wait("Command-L returns to NSH lock screen") { find("vault-unlock") }
    guard find("vault-search") == nil, find("field-password") == nil, find("item-totp") == nil else { fail("locked presentation cleared") }
    print("Installed NSH fixture passed Command-L and presentation invalidation")
case "quick-access":
    invokeQuickAccessFromFinder()
    search("exact fill", detailControl: "view-username", useCommandF: false)
    print("Installed global shortcut focused NSH search from Finder and reached a matching item")
case "quick-access-locked":
    invokeQuickAccessFromFinder()
    assertVaultRemainsLocked()
    print("Installed global shortcut preserved the lock screen")
case "quick-access-reopen":
    key(13, flags: .maskCommand)
    wait("vault window closed") {
        guard !app.isTerminated else { fail("Claviger quit when the vault window closed") }
        return (attribute(target, kAXWindowsAttribute) as? [AXUIElement])?.isEmpty == true ? true : nil
    }
    invokeQuickAccessFromFinder()
    assertVaultRemainsLocked()
    print("Installed global shortcut reopened the closed vault window in its locked state")
case "type-filter":
    search("exact fill", detailControl: "view-username")
    press("vault-filter-cards")
    wait("filter clears the previous login detail") {
        find("view-username") == nil ? true : nil
    }
    search("card", detailControl: "reveal-number")
    press("vault-filter-favorites")
    wait("favorites excludes the selected card") {
        find("reveal-number") == nil ? true : nil
    }
    search("exact fill", detailControl: "view-username")
    print("Installed NSH fixture composed item-type and favorites filters with search and cleared excluded details")
case "folder-filter":
    search("card", detailControl: "reveal-number")
    press("vault-folders")
    press("Claviger folder fixture")
    wait("folder filter clears the excluded card detail") {
        find("reveal-number") == nil ? true : nil
    }
    search("exact fill", detailControl: "view-username")
    press("vault-folders")
    press("vault-folder-all")
    search("card", detailControl: "reveal-number")
    print("Installed NSH fixture navigated a folder and returned to all folders")
case "edit-protected-name":
    search("Claviger protected fixture", detailControl: "vault-edit-item")
    press("vault-edit-item")
    _ = wait("protected editor asks for proof") { find("item-edit-password") }
    guard find("item-edit-name") == nil else { fail("editor showed the draft before proof") }
    submitPassword("item-edit-password")
    let field = wait("protected editor opens after proof") { find("item-edit-name") }
    let original = string(field, kAXValueAttribute)
    let prefix = "Claviger protected fixture"
    guard original.hasPrefix(prefix) else { fail("editor opened the intended fixture") }
    let updatedName = original == prefix ? prefix + " edited" : prefix
    enterEditorValue(updatedName, in: "item-edit-name")
    press("item-edit-save")
    wait("editor dismissed after conditional save", seconds: 35) {
        find("item-edit-name") == nil ? true : nil
    }
    search(updatedName, detailControl: "vault-edit-item")
    press("vault-edit-item")
    submitPassword("item-edit-password")
    wait("reopened editor displays the saved name", seconds: 20) {
        find("item-edit-name").map { string($0, kAXValueAttribute) } == updatedName ? true : nil
    }
    press("Cancel")
    print("Installed NSH editor required proof, saved the updated name, and reopened the item.")
case "create-note":
    press("vault-create-item")
    let title = wait("secure note title field") { find("new-note-title") }
    _ = AXUIElementSetAttributeValue(title, kAXFocusedAttribute as CFString, kCFBooleanTrue)
    type("Installed note composer fixture")
    wait("secure note title entered") { string(title, kAXValueAttribute) == "Installed note composer fixture" ? true : nil }
    let body = wait("secure note editor") { find("new-note-body") }
    _ = AXUIElementSetAttributeValue(body, kAXFocusedAttribute as CFString, kCFBooleanTrue)
    type("Saved through the installed macOS app.")
    wait("secure note body entered") { string(body, kAXValueAttribute) == "Saved through the installed macOS app." ? true : nil }
    press("new-note-save")
    _ = wait("secure note saved notice", seconds: 30) { find("Done") }
    press("Done")
    search("Installed note composer fixture", detailControl: "view-notes")
    print("Installed NSH fixture created, acknowledged and opened a secure note through its normal UI")
case "create-login":
    press("vault-create-item")
    let loginType = wait("login item type") { find("new-item-type-login") }
    // SwiftUI can return AXError.failure after delivering this press.
    // The appearance of the login fields verifies the selection.
    _ = AXUIElementPerformAction(loginType, kAXPressAction as CFString)
    _ = wait("login item type selected") { find("new-item-username") }
    for (id, value) in [
        ("new-note-title", "Installed login composer fixture"),
        ("new-item-username", "installed-login-name"),
        ("new-item-password", "installed-login-password"),
        ("new-item-website", fixture.url.absoluteString + "/fixture/fill"),
    ] {
        let field = wait("login editor field \(id)") { find(id) }
        let entered = id != "new-item-password"
            && AXUIElementSetAttributeValue(field, kAXValueAttribute as CFString, value as CFString) == .success
        if !entered {
            _ = AXUIElementSetAttributeValue(field, kAXFocusedAttribute as CFString, kCFBooleanTrue)
            _ = wait("login field focused for \(id)") {
                (attribute(field, kAXFocusedAttribute) as? Bool) == true ? true : nil
            }
            type(value)
            RunLoop.current.run(until: Date.now.addingTimeInterval(0.15))
        }
        if id != "new-item-password" {
            wait("login value entered for \(id)") { string(field, kAXValueAttribute) == value ? true : nil }
        }
    }
    press("new-note-save")
    _ = wait("login saved notice", seconds: 30) { find("Done") }
    press("Done")
    search("Installed login composer fixture", detailControl: "view-username")
    print("Installed NSH fixture created, acknowledged and opened a login through its normal UI")
case "create-card", "create-identity":
    let card = CommandLine.arguments[3] == "create-card"
    let kind = card ? "card" : "identity"
    let title = card ? "Installed card composer fixture" : "Installed identity composer fixture"
    let fields: [(String, String, Bool)] = card
        ? [("number", "4111111111111111", true), ("code", "123", true)]
        : [("firstName", "Fixture", false), ("lastName", "Identity", false),
           ("passportNumber", "installed-passport-fixture", true)]
    press("vault-create-item")
    let selector = wait("editor type \(kind)") { find("new-item-type-\(kind)") }
    _ = AXUIElementPerformAction(selector, kAXPressAction as CFString)
    _ = wait("editor selected \(kind)") { find("new-item-personal-\(fields[0].0)") }
    enterEditorValue(title, in: "new-note-title")
    for (id, value, secret) in fields {
        enterEditorValue(value, in: "new-item-personal-\(id)", protected: secret)
    }
    if card {
        wait("valid card enables Save") {
            find("new-note-save").flatMap { attribute($0, kAXEnabledAttribute) as? Bool } == true ? true : nil
        }
        enterEditorValue("13", in: "new-item-personal-expMonth")
        wait("invalid expiration disables Save") {
            find("new-note-save").flatMap { attribute($0, kAXEnabledAttribute) as? Bool } == false ? true : nil
        }
        enterEditorValue("12", in: "new-item-personal-expMonth")
        wait("corrected expiration enables Save") {
            find("new-note-save").flatMap { attribute($0, kAXEnabledAttribute) as? Bool } == true ? true : nil
        }
    }
    press("new-note-save")
    _ = wait("saved \(kind) notice", seconds: 30) { find("Done") }
    press("Done")
    search(title, detailControl: card ? "reveal-number" : "reveal-passportNumber")
    print("Installed NSH fixture created, acknowledged and opened a \(kind) item through its normal editor")
default: exit(2)
}
