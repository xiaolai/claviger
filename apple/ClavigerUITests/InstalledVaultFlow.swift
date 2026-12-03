import AppKit
import ApplicationServices
import Foundation

// Runs against an installed fixture bundle in an Accessibility-authorized macOS session
// on a dedicated test host (~/.config/claviger/host-role containing `test`).
// Only the target app and supplied private fixture configuration are accessed.
let roleFile = FileManager.default.homeDirectoryForCurrentUser.appendingPathComponent(".config/claviger/host-role")
let hostRoles = (try? String(contentsOf: roleFile, encoding: .utf8))?.split(whereSeparator: \.isWhitespace).map(String.init) ?? []
guard hostRoles.contains("test") else {
    FileHandle.standardError.write(Data("Refused: InstalledVaultFlow must run on a dedicated test host (~/.config/claviger/host-role containing 'test'), never on the active Mac.\n".utf8))
    exit(2)
}
struct Inputs: Decodable { let password: String }
func attribute(_ element: AXUIElement, _ key: String) -> CFTypeRef? {
    var raw: CFTypeRef?
    return AXUIElementCopyAttributeValue(element, key as CFString, &raw) == .success ? raw : nil
}
func children(_ element: AXUIElement) -> [AXUIElement] {
    attribute(element, kAXChildrenAttribute) as? [AXUIElement] ?? []
}
func property(_ element: AXUIElement, _ key: String) -> String {
    attribute(element, key) as? String ?? ""
}
func elements(_ root: AXUIElement) -> [AXUIElement] {
    var visited = Set<CFHashCode>()
    func walk(_ node: AXUIElement, depth: Int) -> [AXUIElement] {
        guard depth < 20, visited.insert(CFHash(node)).inserted else { return [] }
        return [node] + children(node).flatMap { walk($0, depth: depth + 1) }
    }
    let windows = attribute(root, kAXWindowsAttribute) as? [AXUIElement] ?? []
    return windows.filter { property($0, kAXRoleAttribute) == kAXWindowRole }
        .flatMap { walk($0, depth: 0) }
}
func info(_ element: AXUIElement) -> [String] {
    [property(element, kAXRoleAttribute), property(element, kAXTitleAttribute),
      property(element, kAXIdentifierAttribute), property(element, kAXDescriptionAttribute)]
}
func find(_ application: AXUIElement, _ label: String) -> AXUIElement? {
    elements(application).first { info($0).dropFirst().contains(label) }
}

func poll(_ check: () -> Bool, _ description: String, seconds: TimeInterval = 8) {
    let passed = wait(seconds) { check() ? true : nil }
    _ = require(passed, description)
}

func key(_ code: CGKeyCode, pid: pid_t, flags: CGEventFlags = []) {
    for isDown in [true, false] {
        let event = CGEvent(keyboardEventSource: CGEventSource(stateID: .hidSystemState), virtualKey: code, keyDown: isDown)
        event?.flags = flags
        event?.postToPid(pid)
    }
}

func type(_ input: String, pid: pid_t) {
    for character in input {
        var value = Array(String(character).utf16)
        let down = CGEvent(keyboardEventSource: CGEventSource(stateID: .hidSystemState), virtualKey: 0, keyDown: true)
        down?.keyboardSetUnicodeString(stringLength: value.count, unicodeString: &value)
        down?.postToPid(pid)
    }
}

func wait<T>(_ timeout: TimeInterval = 8, until: () -> T?) -> T? {
    let end = Date.now.addingTimeInterval(timeout)
    while Date.now < end {
        if let result = until() { return result }
        RunLoop.current.run(until: Date.now.addingTimeInterval(0.1))
    }
    return nil
}

func require<T>(_ value: T?, _ description: String) -> T {
    guard let value else {
        FileHandle.standardError.write(Data(("AX check failed at " + description + "\n").utf8))
        exit(1)
    }
    return value
}

func press(_ control: AXUIElement, description: String) {
    let result = AXUIElementPerformAction(control, kAXPressAction as CFString)
    if result != .success { FileHandle.standardError.write(Data(("AX press failed at " + description + "\n").utf8)); exit(1) }
}
guard CommandLine.arguments.count >= 3, AXIsProcessTrusted() else { exit(2) }
let pid = require(Int32(CommandLine.arguments[1]), "target pid")
guard NSRunningApplication(processIdentifier: pid)?.bundleIdentifier == "pro.claviger.macos.fixture" else { exit(2) }
let mode = CommandLine.arguments[2]
let target = AXUIElementCreateApplication(pid)
switch mode {
case "sign-in", "unlock":
    guard CommandLine.arguments.count >= 4 else { exit(2) }
    let fixture = try JSONDecoder().decode(Inputs.self, from: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[3])))
    if mode == "sign-in" {
        let toggle = require(wait { find(target, "Keep an encrypted vault for offline unlock") }, "offline enrollment toggle")
        press(toggle, description: "offline enrollment")
    }
    let password = require(wait { find(target, "master-password") }, "master password")
    _ = AXUIElementSetAttributeValue(password, kAXFocusedAttribute as CFString, kCFBooleanTrue)
    type(fixture.password, pid: pid)
    key(36, pid: pid)
    _ = require(wait(30) { find(target, "vault-items") }, "normal vault list after authentication")
    print("Installed window opened vault through keyboard authentication")
case "vault":
    guard CommandLine.arguments.count >= 4 else { exit(2) }
    let fixture = try JSONDecoder().decode(Inputs.self, from: Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[3])))
    func search(_ query: String, expectedField: String) {
        key(3, pid: pid, flags: .maskCommand)
        poll({
            guard let search = find(target, "vault-search") else { return false }
            return attribute(search, kAXFocusedAttribute) as? Bool == true
        }, "Command-F focuses vault search")
        key(0, pid: pid, flags: .maskCommand)
        type(query, pid: pid)
        poll({ elements(target).filter { property($0, kAXRoleAttribute) == kAXRowRole }.count == 1 }, "search result")
        key(36, pid: pid)
        _ = require(wait(25) { find(target, expectedField) }, "keyboard-selected item details")
    }

    search("card", expectedField: "field-number")
    let number = require(find(target, "field-number"), "masked card number")
    guard property(number, kAXValueAttribute) != "4111111111111111" else { exit(1) }
    search("protected", expectedField: "field-password")
    let reveal = require(find(target, "Reveal Password"), "protected reveal")
    press(reveal, description: "protected reveal")
    _ = require(wait { find(target, "reprompt-password") }, "verification sheet")
    let cancel = require(find(target, "Cancel"), "verification cancel")
    press(cancel, description: "cancel verification")
    poll({ find(target, "reprompt-password") == nil }, "cancelled sheet")
    let masked = require(find(target, "field-password"), "masked password")
    guard property(masked, kAXValueAttribute) != "fixture-protected-password" else { exit(1) }
    press(require(find(target, "Reveal Password"), "second reveal"), description: "second reveal")
    let verify = require(wait { find(target, "reprompt-password") }, "verification field")
    _ = AXUIElementSetAttributeValue(verify, kAXFocusedAttribute as CFString, kCFBooleanTrue)
    type(fixture.password, pid: pid)
    key(36, pid: pid)
    poll({
        guard let field = find(target, "field-password") else { return false }
        return property(field, kAXValueAttribute) == "fixture-protected-password"
    }, "verified reveal", seconds: 45)
    search("TOTP", expectedField: "item-totp")
    press(require(find(target, "Show Code"), "item one-time code button"), description: "show TOTP")
    poll({
        guard let otp = find(target, "item-totp") else { return false }
        let code = property(otp, kAXValueAttribute)
        return code.count == 8 && code.allSatisfy(\.isNumber)
    }, "visible one-time code")
    print("Installed vault UI passed keyboard search, protected cancellation and reveal, and visible rotating code")
case "generator":
    let toggle = require(find(target, "Password Generator"), "generator toolbar")
    press(toggle, description: "open generator")
    let field = require(wait { find(target, "generated-password") }, "generated password field")
    let generated = property(field, kAXValueAttribute)
    guard generated.count == 20 else { exit(1) }
    let copy = require(find(target, "Copy"), "copy generated password")
    press(copy, description: "copy generated password")
    let board = NSPasteboard.general
    poll({ board.string(forType: .string) == generated }, "copied generator result")
    poll({ board.string(forType: .string) == nil }, "expired clipboard", seconds: 38)
    press(require(find(target, "Done"), "close generator"), description: "close generator")
    print("Installed generator UI copied its output and cleared the clipboard after expiry")
case "lock":
    key(37, pid: pid, flags: .maskCommand)
    _ = require(wait { find(target, "master-password") }, "locked window")
    print("Installed window locked through Command-L")
default: exit(2)
}
