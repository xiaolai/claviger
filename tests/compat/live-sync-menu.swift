import ApplicationServices
import Foundation

let arguments = CommandLine.arguments
guard arguments.count >= 3, let pid = pid_t(arguments[1]), AXIsProcessTrusted() else {
    FileHandle.standardError.write(Data("The menu probe requires Accessibility access and a fixture PID.\n".utf8))
    exit(2)
}

func attribute<Value>(_ element: AXUIElement, _ name: String) -> Value? {
    var value: CFTypeRef?
    guard AXUIElementCopyAttributeValue(element, name as CFString, &value) == .success else { return nil }
    return value as? Value
}

func find(_ root: AXUIElement, title: String, depth: Int) -> AXUIElement? {
    if ["AXTitle", "AXDescription", "AXValue"].contains(where: {
        let value: String? = attribute(root, $0)
        return value == title
    }) { return root }
    guard depth > 0, let children: [AXUIElement] = attribute(root, "AXChildren") else { return nil }
    for child in children {
        if let match = find(child, title: title, depth: depth - 1) { return match }
    }
    return nil
}

let application = AXUIElementCreateApplication(pid)
AXUIElementSetMessagingTimeout(application, 1)

func performAction() -> Bool {
    let operation = arguments[2]
    if operation == "find", arguments.count == 4, let windows: [AXUIElement] = attribute(application, "AXWindows") {
        return windows.contains { find($0, title: arguments[3], depth: 16) != nil }
    }
    guard operation == "press", arguments.count == 4,
          let menuBar: AXUIElement = attribute(application, "AXMenuBar"),
          let vault = find(menuBar, title: "Vault", depth: 1),
          let item = find(vault, title: arguments[3], depth: 4) else { return false }
    return AXUIElementPerformAction(item, kAXPressAction as CFString) == .success
}

let deadline = Date().addingTimeInterval(10)
repeat {
    if performAction() { exit(0) }
    Thread.sleep(forTimeInterval: 0.2)
} while Date() < deadline
FileHandle.standardError.write(Data("The installed fixture did not expose the requested accessibility action or text.\n".utf8))
exit(1)
