#!/usr/bin/env swift
import AppKit
import ApplicationServices
import CoreGraphics
import Foundation
import ImageIO

// Gate 2b: Real CGEvent UI-Click Verification Driver for Claviger on dedicated test Mac.
// Verifies end-to-end user flows via real HID CGEvent mouse & keyboard events:
//   0. Cold start from selection == nil ("Select an Item" visible, no Copy button yet)
//   1. Click List Row 1 -> verify Item 1 inspector fields -> 0ms-hover Copy on all 7 buttons
//      (Username, Password, Website, Notes, commit, recovery-token, TOTP) + Reveal/Hide (0px shift)
//   2. Click List Row 2 -> verify inspector updates (value != Item 1) -> capture inspector pane
//      region screenshot & assert non-blank pixel variance -> 0ms-hover Copy Username & Password
//   3. Click List Row 3 -> verify inspector updates (value != Item 2) -> 0ms-hover Copy Username & Password
//   4. Search filter ("Soak Login 004") -> click Result 1 -> verify + 0ms-hover Copy
//      -> click Result 2 -> verify + 0ms-hover Copy
//   5. Assert hit-box sizes >= 22x22 (24x24) and zero inline AA / Show in Large Type button.
//
// Security invariant: Never prints or writes secret values to stdout, stderr, or JSON output.

struct AXButtonInfo {
    let element: AXUIElement
    let label: String
    let title: String
    let desc: String
    let help: String
    let identifier: String
    let frame: CGRect
}

struct AXTextNode {
    let text: String
    let role: String
    let identifier: String
    let frame: CGRect
}

func axString(_ element: AXUIElement, _ attr: String) -> String? {
    var value: CFTypeRef?
    let err = AXUIElementCopyAttributeValue(element, attr as CFString, &value)
    guard err == .success, let str = value as? String, !str.isEmpty else { return nil }
    return str
}

func axChildren(_ element: AXUIElement) -> [AXUIElement] {
    var value: CFTypeRef?
    let err = AXUIElementCopyAttributeValue(element, kAXChildrenAttribute as CFString, &value)
    guard err == .success, let list = value as? [AXUIElement] else { return [] }
    return list
}

func axPoint(_ element: AXUIElement, _ attr: String) -> CGPoint? {
    var value: CFTypeRef?
    guard AXUIElementCopyAttributeValue(element, attr as CFString, &value) == .success,
          let val = value, CFGetTypeID(val) == AXValueGetTypeID() else { return nil }
    var pt = CGPoint.zero
    guard AXValueGetValue(val as! AXValue, .cgPoint, &pt) else { return nil }
    return pt
}

func axSize(_ element: AXUIElement, _ attr: String) -> CGSize? {
    var value: CFTypeRef?
    guard AXUIElementCopyAttributeValue(element, attr as CFString, &value) == .success,
          let val = value, CFGetTypeID(val) == AXValueGetTypeID() else { return nil }
    var sz = CGSize.zero
    guard AXValueGetValue(val as! AXValue, .cgSize, &sz) else { return nil }
    return sz
}

func axFrame(_ element: AXUIElement) -> CGRect? {
    guard let pos = axPoint(element, kAXPositionAttribute),
          let sz = axSize(element, kAXSizeAttribute) else { return nil }
    return CGRect(origin: pos, size: sz)
}

func collectButtons(from root: AXUIElement) -> [AXButtonInfo] {
    var result: [AXButtonInfo] = []
    var stack: [AXUIElement] = [root]
    var visited = 0
    while let node = stack.popLast(), visited < 12000 {
        visited += 1
        let role = axString(node, kAXRoleAttribute) ?? ""
        if role == (kAXButtonRole as String) {
            let desc = axString(node, kAXDescriptionAttribute) ?? ""
            let title = axString(node, kAXTitleAttribute) ?? ""
            let help = axString(node, kAXHelpAttribute) ?? ""
            let identifier = axString(node, kAXIdentifierAttribute) ?? ""
            let label = !desc.isEmpty ? desc : (!title.isEmpty ? title : help)
            if let frame = axFrame(node), frame.width > 0, frame.height > 0 {
                result.append(AXButtonInfo(
                    element: node,
                    label: label,
                    title: title,
                    desc: desc,
                    help: help,
                    identifier: identifier,
                    frame: frame
                ))
            }
        }
        let children = axChildren(node)
        for child in children.reversed() {
            stack.append(child)
        }
    }
    return result
}

func collectTextNodes(from root: AXUIElement) -> [AXTextNode] {
    var result: [AXTextNode] = []
    var stack: [AXUIElement] = [root]
    var visited = 0
    while let node = stack.popLast(), visited < 12000 {
        visited += 1
        let role = axString(node, kAXRoleAttribute) ?? ""
        if role == (kAXStaticTextRole as String) || role == (kAXTextAreaRole as String) {
            let identifier = axString(node, kAXIdentifierAttribute) ?? ""
            let frame = axFrame(node) ?? .zero
            if let val = axString(node, kAXValueAttribute) {
                result.append(AXTextNode(text: val, role: role, identifier: identifier, frame: frame))
            }
            if let title = axString(node, kAXTitleAttribute) {
                result.append(AXTextNode(text: title, role: role, identifier: identifier, frame: frame))
            }
        }
        for child in axChildren(node).reversed() {
            stack.append(child)
        }
    }
    return result
}

func collectStaticTexts(from root: AXUIElement) -> [String] {
    collectTextNodes(from: root).map(\.text)
}

func findElementByIdentifier(in root: AXUIElement, identifier targetID: String) -> AXUIElement? {
    var stack: [AXUIElement] = [root]
    var visited = 0
    while let node = stack.popLast(), visited < 12000 {
        visited += 1
        if axString(node, kAXIdentifierAttribute) == targetID {
            return node
        }
        for child in axChildren(node).reversed() {
            stack.append(child)
        }
    }
    return nil
}

func findSearchField(in window: AXUIElement, winFrame: CGRect) -> CGRect? {
    var stack: [AXUIElement] = [window]
    var visited = 0
    var fallback: CGRect?
    while let node = stack.popLast(), visited < 12000 {
        visited += 1
        let role = axString(node, kAXRoleAttribute) ?? ""
        if role == (kAXTextFieldRole as String) {
            let subrole = axString(node, kAXSubroleAttribute) ?? ""
            let placeholder = (axString(node, kAXPlaceholderValueAttribute) ?? "").lowercased()
            let desc = (axString(node, kAXDescriptionAttribute) ?? "").lowercased()
            if let frame = axFrame(node), frame.width > 40, frame.height > 12 {
                if subrole == (kAXSearchFieldSubrole as String) || placeholder.contains("search") || desc.contains("search") {
                    return frame
                }
                if frame.minY < winFrame.minY + 110 {
                    fallback = frame
                }
            }
        }
        for child in axChildren(node).reversed() {
            stack.append(child)
        }
    }
    return fallback
}

func mainWindow(for appElement: AXUIElement) -> AXUIElement? {
    var value: CFTypeRef?
    if AXUIElementCopyAttributeValue(appElement, kAXWindowsAttribute as CFString, &value) == .success,
       let windows = value as? [AXUIElement] {
        for win in windows {
            if let frame = axFrame(win), frame.width >= 600, frame.height >= 400 {
                return win
            }
        }
        if let first = windows.first { return first }
    }
    var focused: CFTypeRef?
    if AXUIElementCopyAttributeValue(appElement, kAXMainWindowAttribute as CFString, &focused) == .success,
       let win = focused {
        return (win as! AXUIElement)
    }
    return nil
}

func findButton(in window: AXUIElement, named target: String) -> AXButtonInfo? {
    let buttons = collectButtons(from: window)
    if let exact = buttons.first(where: { $0.label == target || $0.desc == target || $0.title == target || $0.help == target }) {
        return exact
    }
    let lowered = target.lowercased()
    return buttons.first(where: {
        $0.label.lowercased() == lowered || $0.desc.lowercased() == lowered || $0.title.lowercased() == lowered || $0.help.lowercased() == lowered
    })
}

func waitForButton(in window: AXUIElement, named target: String, timeoutSec: Double = 2.5) -> AXButtonInfo? {
    let deadline = Date().addingTimeInterval(timeoutSec)
    while Date() < deadline {
        if let found = findButton(in: window, named: target) {
            return found
        }
        Thread.sleep(forTimeInterval: 0.08)
    }
    return findButton(in: window, named: target)
}

func findListRowFrame(in window: AXUIElement, title: String, winFrame: CGRect) -> CGRect? {
    let listMinX = winFrame.minX + 150
    let listMaxX = winFrame.minX + winFrame.width * 0.58
    let nodes = collectTextNodes(from: window)
    if let exact = nodes.first(where: {
        $0.text == title
            && $0.frame.width > 10 && $0.frame.height > 6
            && $0.frame.midX >= listMinX && $0.frame.midX <= listMaxX
            && $0.frame.midY >= winFrame.minY + 40 && $0.frame.midY <= winFrame.maxY - 8
    }) {
        return exact.frame
    }
    return nil
}

func waitForListRowFrame(in window: AXUIElement, title: String, winFrame: CGRect, timeoutSec: Double = 3.0) -> CGRect? {
    let deadline = Date().addingTimeInterval(timeoutSec)
    while Date() < deadline {
        if let frame = findListRowFrame(in: window, title: title, winFrame: winFrame) {
            return frame
        }
        Thread.sleep(forTimeInterval: 0.08)
    }
    return findListRowFrame(in: window, title: title, winFrame: winFrame)
}

struct SoakLoginRow {
    let index: Int
    let title: String
    let frame: CGRect
}

func findVisibleSoakLoginRows(
    in window: AXUIElement,
    winFrame: CGRect,
    excluding excludedTitles: Set<String>
) -> [SoakLoginRow] {
    let listMinX = winFrame.minX + 150
    let listMaxX = winFrame.minX + winFrame.width * 0.58
    let prefix = "Soak Login "
    var seen = Set<String>()
    var rows: [SoakLoginRow] = []
    for node in collectTextNodes(from: window) {
        guard !excludedTitles.contains(node.text),
              node.text.hasPrefix(prefix),
              !node.text.contains("[Edited]"),
              node.frame.width > 10 && node.frame.height > 6,
              node.frame.midX >= listMinX && node.frame.midX <= listMaxX,
              node.frame.midY >= winFrame.minY + 40 && node.frame.midY <= winFrame.maxY - 8 else {
            continue
        }
        let suffix = String(node.text.dropFirst(prefix.count))
        guard suffix.count == 4, let idx = Int(suffix), seen.insert(node.text).inserted else {
            continue
        }
        rows.append(SoakLoginRow(index: idx, title: node.text, frame: node.frame))
    }
    rows.sort { $0.frame.minY < $1.frame.minY }
    return rows
}

func waitForVisibleSoakLoginRows(
    in window: AXUIElement,
    winFrame: CGRect,
    excluding excludedTitles: Set<String>,
    minCount: Int,
    timeoutSec: Double = 3.0
) -> [SoakLoginRow] {
    let deadline = Date().addingTimeInterval(timeoutSec)
    while Date() < deadline {
        let rows = findVisibleSoakLoginRows(in: window, winFrame: winFrame, excluding: excludedTitles)
        if rows.count >= minCount {
            return rows
        }
        Thread.sleep(forTimeInterval: 0.08)
    }
    return findVisibleSoakLoginRows(in: window, winFrame: winFrame, excluding: excludedTitles)
}

func inspectorTexts(in window: AXUIElement, winFrame: CGRect) -> [AXTextNode] {
    let inspectorMinX = winFrame.minX + winFrame.width * 0.45
    return collectTextNodes(from: window).filter {
        $0.frame.width > 0 && $0.frame.height > 0 && $0.frame.midX >= inspectorMinX
    }
}

func waitForInspectorText(
    in window: AXUIElement,
    winFrame: CGRect,
    expectedSubstring: String,
    forbiddenSubstring: String? = nil,
    timeoutSec: Double = 3.0
) -> Bool {
    let deadline = Date().addingTimeInterval(timeoutSec)
    while Date() < deadline {
        let nodes = inspectorTexts(in: window, winFrame: winFrame)
        let hasExpected = nodes.contains(where: { $0.text.contains(expectedSubstring) })
        let hasForbidden = forbiddenSubstring.map { bad in nodes.contains(where: { $0.text.contains(bad) }) } ?? false
        if hasExpected && !hasForbidden {
            return true
        }
        Thread.sleep(forTimeInterval: 0.08)
    }
    return false
}

func setClipboard(_ text: String) {
    let pb = NSPasteboard.general
    pb.clearContents()
    pb.setString(text, forType: .string)
}

func getClipboard() -> String {
    NSPasteboard.general.string(forType: .string) ?? ""
}

func moveCursor(to pt: CGPoint) {
    if let move = CGEvent(mouseEventSource: nil, mouseType: .mouseMoved, mouseCursorPosition: pt, mouseButton: .left) {
        move.post(tap: .cghidEventTap)
    }
}

func performRealClick(at frame: CGRect) {
    let pt = CGPoint(x: frame.midX, y: frame.midY)
    moveCursor(to: pt)
    Thread.sleep(forTimeInterval: 0.05)
    if let down = CGEvent(mouseEventSource: nil, mouseType: .leftMouseDown, mouseCursorPosition: pt, mouseButton: .left) {
        down.post(tap: .cghidEventTap)
    }
    Thread.sleep(forTimeInterval: 0.03)
    if let up = CGEvent(mouseEventSource: nil, mouseType: .leftMouseUp, mouseCursorPosition: pt, mouseButton: .left) {
        up.post(tap: .cghidEventTap)
    }
}

/// True 0ms-hover click: parks pointer outside the inspector first so hover is guaranteed OFF,
/// then sends leftMouseDown -> 2px micro-drag -> leftMouseUp directly at the button center with ZERO prior mouseMoved over the button!
func performZeroHoverClickWithMicroDrag(at frame: CGRect, neutralPoint: CGPoint) {
    moveCursor(to: neutralPoint)
    Thread.sleep(forTimeInterval: 0.07)

    let start = CGPoint(x: frame.midX, y: frame.midY)
    let end = CGPoint(x: frame.midX + 2.0, y: frame.midY + 1.0)

    if let down = CGEvent(mouseEventSource: nil, mouseType: .leftMouseDown, mouseCursorPosition: start, mouseButton: .left) {
        down.post(tap: .cghidEventTap)
    }
    Thread.sleep(forTimeInterval: 0.03)

    if let drag = CGEvent(mouseEventSource: nil, mouseType: .leftMouseDragged, mouseCursorPosition: end, mouseButton: .left) {
        drag.post(tap: .cghidEventTap)
    }
    Thread.sleep(forTimeInterval: 0.03)

    if let up = CGEvent(mouseEventSource: nil, mouseType: .leftMouseUp, mouseCursorPosition: end, mouseButton: .left) {
        up.post(tap: .cghidEventTap)
    }
}

func postKey(virtualKey: CGKeyCode, flags: CGEventFlags = []) {
    if let down = CGEvent(keyboardEventSource: nil, virtualKey: virtualKey, keyDown: true) {
        down.flags = flags
        down.post(tap: .cghidEventTap)
    }
    Thread.sleep(forTimeInterval: 0.02)
    if let up = CGEvent(keyboardEventSource: nil, virtualKey: virtualKey, keyDown: false) {
        up.flags = flags
        up.post(tap: .cghidEventTap)
    }
    Thread.sleep(forTimeInterval: 0.02)
}

func typeUnicodeString(_ text: String) {
    for unit in text.utf16 {
        var ch = unit
        if let down = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: true) {
            down.keyboardSetUnicodeString(stringLength: 1, unicodeString: &ch)
            down.post(tap: .cghidEventTap)
        }
        Thread.sleep(forTimeInterval: 0.015)
        if let up = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: false) {
            up.keyboardSetUnicodeString(stringLength: 1, unicodeString: &ch)
            up.post(tap: .cghidEventTap)
        }
        Thread.sleep(forTimeInterval: 0.02)
    }
}

struct PixelCheckResult {
    let captured: Bool
    let width: Int
    let height: Int
    let lumaStddev: Double
    let nonModePct: Double
    let nonBlankOk: Bool
    let error: String?
}

func captureAndMeasureInspectorPane(rect: CGRect, pngPath: String) -> PixelCheckResult {
    let rx = Int(rect.origin.x.rounded())
    let ry = Int(rect.origin.y.rounded())
    let rw = max(Int(rect.width.rounded()), 1)
    let rh = max(Int(rect.height.rounded()), 1)

    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
    proc.arguments = ["-x", "-R", "\(rx),\(ry),\(rw),\(rh)", pngPath]
    do {
        try proc.run()
        proc.waitUntilExit()
    } catch {
        return PixelCheckResult(captured: false, width: 0, height: 0, lumaStddev: 0, nonModePct: 0, nonBlankOk: false, error: "screencapture_launch_failed")
    }
    guard proc.terminationStatus == 0 else {
        return PixelCheckResult(captured: false, width: 0, height: 0, lumaStddev: 0, nonModePct: 0, nonBlankOk: false, error: "screencapture_exit_\(proc.terminationStatus)")
    }

    let url = URL(fileURLWithPath: pngPath)
    guard let src = CGImageSourceCreateWithURL(url as CFURL, nil),
          let cgImage = CGImageSourceCreateImageAtIndex(src, 0, nil) else {
        return PixelCheckResult(captured: false, width: 0, height: 0, lumaStddev: 0, nonModePct: 0, nonBlankOk: false, error: "png_decode_failed")
    }

    let sampleW = min(cgImage.width, 400)
    let sampleH = max(1, Int(Double(cgImage.height) * (Double(sampleW) / Double(max(cgImage.width, 1)))))
    var pixels = [UInt8](repeating: 0, count: sampleW * sampleH * 4)
    let colorSpace = CGColorSpaceCreateDeviceRGB()
    guard let ctx = CGContext(
        data: &pixels,
        width: sampleW,
        height: sampleH,
        bitsPerComponent: 8,
        bytesPerRow: sampleW * 4,
        space: colorSpace,
        bitmapInfo: CGImageAlphaInfo.premultipliedLast.rawValue
    ) else {
        return PixelCheckResult(captured: false, width: cgImage.width, height: cgImage.height, lumaStddev: 0, nonModePct: 0, nonBlankOk: false, error: "cgcontext_failed")
    }
    ctx.draw(cgImage, in: CGRect(x: 0, y: 0, width: sampleW, height: sampleH))

    let count = sampleW * sampleH
    var hist = [Int](repeating: 0, count: 256)
    var sum = 0.0
    var sumSq = 0.0
    var lumas = [Int](repeating: 0, count: count)

    for i in 0..<count {
        let base = i * 4
        let r = Double(pixels[base])
        let g = Double(pixels[base + 1])
        let b = Double(pixels[base + 2])
        let luma = 0.299 * r + 0.587 * g + 0.114 * b
        let bucket = min(255, max(0, Int(luma.rounded())))
        hist[bucket] += 1
        lumas[i] = bucket
        sum += luma
        sumSq += luma * luma
    }

    let mean = sum / Double(count)
    let variance = max(0.0, (sumSq / Double(count)) - (mean * mean))
    let stddev = sqrt(variance)

    var modeBucket = 0
    var modeCount = 0
    for b in 0..<256 where hist[b] > modeCount {
        modeCount = hist[b]
        modeBucket = b
    }
    var nonMode = 0
    for b in lumas where abs(b - modeBucket) > 6 {
        nonMode += 1
    }
    let nonModePct = (Double(nonMode) / Double(count)) * 100.0
    let nonBlankOk = (stddev >= 4.0 && nonModePct >= 1.5)

    return PixelCheckResult(
        captured: true,
        width: cgImage.width,
        height: cgImage.height,
        lumaStddev: round(stddev * 100) / 100,
        nonModePct: round(nonModePct * 100) / 100,
        nonBlankOk: nonBlankOk,
        error: nil
    )
}

func writeJSON(_ path: String, payload: [String: Any]) {
    guard let data = try? JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted, .sortedKeys]) else {
        return
    }
    try? data.write(to: URL(fileURLWithPath: path), options: .atomic)
}

enum ExpectedClipboard {
    case exact(String)
    case sixDigits
}

// MARK: - Main

guard CommandLine.arguments.count >= 3,
      let pid = Int32(CommandLine.arguments[1]) else {
    fputs("Usage: e2e-ui-click-gate.swift <claviger-pid> <output-json-path> [row2-inspector-png-path]\n", stderr)
    exit(2)
}
let outputPath = CommandLine.arguments[2]
let row2PngPath = CommandLine.arguments.count >= 4 ? CommandLine.arguments[3] : "/tmp/claviger-gate2b-row2-inspector.png"

var failures: [String] = []
var copyChecks: [String: [String: Any]] = [:]
var revealChecks: [String: [String: Any]] = [:]
var rowSwitchChecks: [String: [String: Any]] = [:]
var searchChecks: [String: [String: Any]] = [:]
var minHitW = Double.greatestFiniteMagnitude
var minHitH = Double.greatestFiniteMagnitude

if !AXIsProcessTrusted() {
    failures.append("AXIsProcessTrusted() is false on test host")
    writeJSON(outputPath, payload: ["ui_click_ok": false, "failures": failures])
    fputs("GATE 2b FAIL: AXIsProcessTrusted() is false\n", stderr)
    exit(1)
}

guard let app = NSRunningApplication(processIdentifier: pid) else {
    failures.append("No running application for PID \(pid)")
    writeJSON(outputPath, payload: ["ui_click_ok": false, "failures": failures])
    fputs("GATE 2b FAIL: No running app for PID \(pid)\n", stderr)
    exit(1)
}

app.activate(options: [.activateAllWindows])
Thread.sleep(forTimeInterval: 0.5)

let appElement = AXUIElementCreateApplication(pid)
guard let win = mainWindow(for: appElement) else {
    failures.append("Could not find main Claviger AXWindow for PID \(pid)")
    writeJSON(outputPath, payload: ["ui_click_ok": false, "failures": failures])
    fputs("GATE 2b FAIL: Main AXWindow not found\n", stderr)
    exit(1)
}

AXUIElementPerformAction(win, kAXRaiseAction as CFString)
Thread.sleep(forTimeInterval: 0.4)

// Ensure window is wide/tall enough to show sidebar + list + full inspector without scrolling.
if let wFrame = axFrame(win), wFrame.height < 780 || wFrame.width < 1140 {
    var newSize = CGSize(width: max(wFrame.width, 1180), height: max(wFrame.height, 840))
    if let sizeVal = AXValueCreate(.cgSize, &newSize) {
        AXUIElementSetAttributeValue(win, kAXSizeAttribute as CFString, sizeVal)
        Thread.sleep(forTimeInterval: 0.4)
    }
}

guard let winFrame = axFrame(win) else {
    failures.append("Could not read AXWindow frame")
    writeJSON(outputPath, payload: ["ui_click_ok": false, "failures": failures])
    exit(1)
}
let neutralPoint = CGPoint(x: winFrame.minX + 90, y: winFrame.minY + 18)

func verifyZeroHoverCopy(
    labelKey: String,
    buttonName: String,
    expected: ExpectedClipboard
) -> Bool {
    guard let btn = waitForButton(in: win, named: buttonName, timeoutSec: 2.5) else {
        failures.append("Missing button '\(buttonName)' (\(labelKey)) in AX tree")
        copyChecks[labelKey] = ["ok": false, "error": "button_not_found"]
        return false
    }

    let w = Double(btn.frame.width)
    let h = Double(btn.frame.height)
    minHitW = min(minHitW, w)
    minHitH = min(minHitH, h)
    let hitBoxOk = (w >= 22.0 && h >= 22.0)
    if !hitBoxOk {
        failures.append("Button '\(buttonName)' (\(labelKey)) hit box too small: \(Int(w))x\(Int(h)) (expected >= 22x22)")
    }

    let sentinel = "__claviger_gate2b_sentinel_\(labelKey)__"
    setClipboard(sentinel)
    Thread.sleep(forTimeInterval: 0.06)

    performZeroHoverClickWithMicroDrag(at: btn.frame, neutralPoint: neutralPoint)

    var matched = false
    var changedFromSentinel = false
    let deadline = Date().addingTimeInterval(2.5)
    while Date() < deadline {
        let clip = getClipboard()
        if clip != sentinel {
            changedFromSentinel = true
            switch expected {
            case .exact(let exp):
                if clip == exp { matched = true }
            case .sixDigits:
                if clip.count == 6 && clip.allSatisfy(\.isNumber) { matched = true }
            }
            if matched { break }
        }
        Thread.sleep(forTimeInterval: 0.06)
    }

    let ok = hitBoxOk && matched
    if !matched {
        failures.append("0ms-hover Copy click failed for '\(buttonName)' (\(labelKey)) (changedFromSentinel=\(changedFromSentinel))")
    }
    copyChecks[labelKey] = [
        "ok": ok,
        "matched": matched,
        "changed_from_sentinel": changedFromSentinel,
        "zero_hover": true,
        "width": round(w * 10) / 10,
        "height": round(h * 10) / 10,
    ]
    return ok
}

// =========================================================================
// STEP 0: Verify cold start (selection == nil -> "Select an Item", no Copy button)
// =========================================================================
let coldTexts = collectStaticTexts(from: win)
let coldHasPlaceholder = coldTexts.contains(where: { $0.contains("Select an Item") })
let coldHasNoCopy = findButton(in: win, named: "Copy Username") == nil
let coldStartOk = coldHasPlaceholder && coldHasNoCopy
if !coldStartOk {
    failures.append("Cold start invariant failed (placeholder=\(coldHasPlaceholder), noCopyBtn=\(coldHasNoCopy))")
}

// =========================================================================
// STEP 1: Click List Row 1 -> verify Item 1 inspector -> 0ms-hover Copy all 7 buttons + Reveal/Hide (0px shift)
// =========================================================================
var noInlineAAOk = false
var passwordRevealShiftPx = -1.0
var notesRevealShiftPx = -1.0

if let row1Frame = waitForListRowFrame(in: win, title: "Soak Login 0001 [Edited]", winFrame: winFrame, timeoutSec: 3.0) {
    performRealClick(at: row1Frame)
    let row1InspectorLoaded = waitForInspectorText(
        in: win,
        winFrame: winFrame,
        expectedSubstring: "soak-user-1-edited@claviger.invalid",
        timeoutSec: 3.0
    )
    if !row1InspectorLoaded {
        failures.append("Row 1 click did not populate Item 1 inspector fields")
    }

    // Assert NO inline AA / Show in Large Type button exists in the inspector!
    let row1Buttons = collectButtons(from: win)
    let forbiddenAA = row1Buttons.filter { btn in
        let hay = "\(btn.label) \(btn.title) \(btn.desc)".lowercased()
        return hay.contains("large type") || btn.label == "AA" || btn.title == "AA"
    }
    noInlineAAOk = forbiddenAA.isEmpty
    if !noInlineAAOk {
        let names = forbiddenAA.map(\.label).joined(separator: ", ")
        failures.append("Forbidden inline AA / Large Type button present: \(names)")
    }

    let row1CopyTargets: [(button: String, expected: ExpectedClipboard)] = [
        ("Copy Username", .exact("soak-user-1-edited@claviger.invalid")),
        ("Copy Password", .exact("soak-pass-1-edited-secret")),
        ("Copy Website", .exact("https://soak-1.claviger.invalid")),
        ("Copy Notes", .exact("Edited during live soak")),
        ("Copy commit", .exact("soak-commit-a1b2c3d4")),
        ("Copy recovery-token", .exact("soak-hidden-token-9999")),
        ("Copy one-time code", .sixDigits),
    ]
    var row1AllCopyOk = true
    for target in row1CopyTargets {
        if !verifyZeroHoverCopy(labelKey: target.button, buttonName: target.button, expected: target.expected) {
            row1AllCopyOk = false
        }
    }

    // Reveal -> Hide buttons + 0px horizontal shift proof!
    let revealTargets: [(field: String, revealBtn: String, hideBtn: String, expectedText: String)] = [
        ("Password", "Reveal Password", "Hide Password", "soak-pass-1-edited-secret"),
        ("Notes", "Reveal Notes", "Hide Notes", "Edited during live soak"),
        ("recovery-token", "Reveal recovery-token", "Hide recovery-token", "soak-hidden-token-9999"),
    ]

    for target in revealTargets {
        guard let revealBtn = waitForButton(in: win, named: target.revealBtn, timeoutSec: 2.0) else {
            failures.append("Missing button '\(target.revealBtn)' in AX tree")
            revealChecks[target.field] = ["ok": false, "error": "reveal_button_not_found"]
            continue
        }

        let w = Double(revealBtn.frame.width)
        let h = Double(revealBtn.frame.height)
        minHitW = min(minHitW, w)
        minHitH = min(minHitH, h)
        let hitBoxOk = (w >= 22.0 && h >= 22.0)
        if !hitBoxOk {
            failures.append("Button '\(target.revealBtn)' hit box too small: \(Int(w))x\(Int(h)) (expected >= 22x22)")
        }

        let beforeX = Double(revealBtn.frame.origin.x)
        performZeroHoverClickWithMicroDrag(at: revealBtn.frame, neutralPoint: neutralPoint)

        guard let hideBtn = waitForButton(in: win, named: target.hideBtn, timeoutSec: 2.5) else {
            failures.append("Clicking '\(target.revealBtn)' did not toggle to '\(target.hideBtn)'")
            revealChecks[target.field] = ["ok": false, "error": "did_not_toggle_to_hide", "before_x": beforeX]
            continue
        }

        let afterX = Double(hideBtn.frame.origin.x)
        let shiftPx = abs(afterX - beforeX)
        if target.field == "Password" { passwordRevealShiftPx = round(shiftPx * 100) / 100 }
        if target.field == "Notes" { notesRevealShiftPx = round(shiftPx * 100) / 100 }

        let zeroJumpOk = shiftPx <= 0.5
        if !zeroJumpOk {
            failures.append("Button '\(target.revealBtn)' shifted horizontally by \(shiftPx)px on reveal (beforeX=\(beforeX), afterX=\(afterX); must be 0px)")
        }

        let visibleTexts = collectStaticTexts(from: win)
        let textRevealedOk = visibleTexts.contains(where: { $0.contains(target.expectedText) })
        if !textRevealedOk {
            failures.append("Revealed text for '\(target.field)' not observed in AX tree after clicking '\(target.revealBtn)'")
        }

        // Click Hide to toggle back and verify 0px shift on re-hide too!
        performZeroHoverClickWithMicroDrag(at: hideBtn.frame, neutralPoint: neutralPoint)
        let rehideBtn = waitForButton(in: win, named: target.revealBtn, timeoutSec: 2.5)
        let rehideOk = rehideBtn != nil
        let rehideShiftPx = rehideBtn.map { abs(Double($0.frame.origin.x) - beforeX) } ?? 999.0
        if !rehideOk {
            failures.append("Clicking '\(target.hideBtn)' did not toggle back to '\(target.revealBtn)'")
        } else if rehideShiftPx > 0.5 {
            failures.append("Button '\(target.hideBtn)' shifted horizontally by \(rehideShiftPx)px on re-hide")
        }

        let ok = hitBoxOk && zeroJumpOk && textRevealedOk && rehideOk && (rehideShiftPx <= 0.5)
        revealChecks[target.field] = [
            "ok": ok,
            "before_x": round(beforeX * 10) / 10,
            "after_x": round(afterX * 10) / 10,
            "shift_px": round(shiftPx * 100) / 100,
            "text_revealed_ok": textRevealedOk,
            "rehide_ok": rehideOk,
            "rehide_shift_px": round(rehideShiftPx * 100) / 100,
            "width": round(w * 10) / 10,
            "height": round(h * 10) / 10,
        ]
    }

    rowSwitchChecks["row_1"] = [
        "ok": row1InspectorLoaded && row1AllCopyOk,
        "inspector_loaded": row1InspectorLoaded,
        "copy_ok": row1AllCopyOk,
    ]
} else {
    failures.append("Could not locate List Row 1 ('Soak Login 0001 [Edited]') in AX tree")
    rowSwitchChecks["row_1"] = ["ok": false, "error": "row_not_found"]
}

// =========================================================================
// STEP 2: Click next visible Login row (recency-first or alphabetical order)
//         -> verify inspector updates (value != Item 1)
//         -> capture inspector pane region screenshot & assert non-blank pixel variance
//         -> 0ms-hover Copy Username & Password
// =========================================================================
var row2PixelResult = PixelCheckResult(captured: false, width: 0, height: 0, lumaStddev: 0, nonModePct: 0, nonBlankOk: false, error: "not_run")

var candidateLoginRows = findVisibleSoakLoginRows(
    in: win,
    winFrame: winFrame,
    excluding: ["Soak Login 0001 [Edited]"]
)
// Under recency-first default sort, recently seeded notes can occupy the top All Items slots;
// narrow with the type:login chip so the next two login rows are visible in the viewport.
if candidateLoginRows.count < 2, let loginChip = findButton(in: win, named: "type:login") {
    performRealClick(at: loginChip.frame)
    candidateLoginRows = waitForVisibleSoakLoginRows(
        in: win,
        winFrame: winFrame,
        excluding: ["Soak Login 0001 [Edited]"],
        minCount: 2,
        timeoutSec: 3.0
    )
}

var row2SelectedTitle: String? = nil
var row2ExpectedUser = "soak-user-2@claviger.invalid"
if let row2 = candidateLoginRows.first,
   let row2Frame = waitForListRowFrame(in: win, title: row2.title, winFrame: winFrame, timeoutSec: 3.0) {
    row2SelectedTitle = row2.title
    row2ExpectedUser = "soak-user-\(row2.index)@claviger.invalid"
    let row2ExpectedPass = "soak-pass-\(row2.index)-secret"

    performRealClick(at: row2Frame)
    let row2InspectorLoaded = waitForInspectorText(
        in: win,
        winFrame: winFrame,
        expectedSubstring: row2ExpectedUser,
        forbiddenSubstring: "soak-user-1-edited@claviger.invalid",
        timeoutSec: 3.0
    )
    if !row2InspectorLoaded {
        failures.append("Row 2 click ('\(row2.title)') did not update inspector (blank or stale Item 1)")
    }

    // Give AppKit/SwiftUI a brief paint tick, park cursor away, then capture the inspector pane region!
    moveCursor(to: neutralPoint)
    Thread.sleep(forTimeInterval: 0.25)

    let inspectorRect: CGRect
    if let scrollEl = findElementByIdentifier(in: win, identifier: "item-inspector-scroll"),
       let scrollFrame = axFrame(scrollEl),
       scrollFrame.width >= 200, scrollFrame.height >= 200 {
        inspectorRect = scrollFrame
    } else {
        inspectorRect = CGRect(
            x: winFrame.minX + winFrame.width * 0.52,
            y: winFrame.minY + 60,
            width: winFrame.width * 0.45,
            height: max(200, winFrame.height - 80)
        )
    }

    row2PixelResult = captureAndMeasureInspectorPane(rect: inspectorRect, pngPath: row2PngPath)
    if !row2PixelResult.captured || !row2PixelResult.nonBlankOk {
        failures.append(
            "Row 2 inspector pixel check failed (captured=\(row2PixelResult.captured), stddev=\(row2PixelResult.lumaStddev), nonModePct=\(row2PixelResult.nonModePct)%, err=\(row2PixelResult.error ?? "none"))"
        )
    }

    let row2UserOk = verifyZeroHoverCopy(
        labelKey: "Row 2 Copy Username",
        buttonName: "Copy Username",
        expected: .exact(row2ExpectedUser)
    )
    let row2PassOk = verifyZeroHoverCopy(
        labelKey: "Row 2 Copy Password",
        buttonName: "Copy Password",
        expected: .exact(row2ExpectedPass)
    )

    rowSwitchChecks["row_2"] = [
        "ok": row2InspectorLoaded && row2PixelResult.nonBlankOk && row2UserOk && row2PassOk,
        "title": row2.title,
        "inspector_loaded": row2InspectorLoaded,
        "pixel_captured": row2PixelResult.captured,
        "pixel_non_blank_ok": row2PixelResult.nonBlankOk,
        "pixel_luma_stddev": row2PixelResult.lumaStddev,
        "pixel_non_mode_pct": row2PixelResult.nonModePct,
        "copy_username_ok": row2UserOk,
        "copy_password_ok": row2PassOk,
    ]
} else {
    failures.append("Could not locate a second visible Soak Login row in AX tree")
    rowSwitchChecks["row_2"] = ["ok": false, "error": "row_not_found"]
}

// =========================================================================
// STEP 3: Click third visible Login row -> verify inspector updates (value != Row 2)
//         -> 0ms-hover Copy Username & Password
// =========================================================================
var excludedForRow3: Set<String> = ["Soak Login 0001 [Edited]"]
if let row2SelectedTitle { excludedForRow3.insert(row2SelectedTitle) }
let row3Candidates = waitForVisibleSoakLoginRows(
    in: win,
    winFrame: winFrame,
    excluding: excludedForRow3,
    minCount: 1,
    timeoutSec: 3.0
)
if let row3 = row3Candidates.first,
   let row3Frame = waitForListRowFrame(in: win, title: row3.title, winFrame: winFrame, timeoutSec: 3.0) {
    let row3ExpectedUser = "soak-user-\(row3.index)@claviger.invalid"
    let row3ExpectedPass = "soak-pass-\(row3.index)-secret"

    performRealClick(at: row3Frame)
    let row3InspectorLoaded = waitForInspectorText(
        in: win,
        winFrame: winFrame,
        expectedSubstring: row3ExpectedUser,
        forbiddenSubstring: row2ExpectedUser,
        timeoutSec: 3.0
    )
    if !row3InspectorLoaded {
        failures.append("Row 3 click ('\(row3.title)') did not update inspector")
    }

    let row3UserOk = verifyZeroHoverCopy(
        labelKey: "Row 3 Copy Username",
        buttonName: "Copy Username",
        expected: .exact(row3ExpectedUser)
    )
    let row3PassOk = verifyZeroHoverCopy(
        labelKey: "Row 3 Copy Password",
        buttonName: "Copy Password",
        expected: .exact(row3ExpectedPass)
    )

    rowSwitchChecks["row_3"] = [
        "ok": row3InspectorLoaded && row3UserOk && row3PassOk,
        "title": row3.title,
        "inspector_loaded": row3InspectorLoaded,
        "copy_username_ok": row3UserOk,
        "copy_password_ok": row3PassOk,
    ]
} else {
    failures.append("Could not locate a third visible Soak Login row in AX tree")
    rowSwitchChecks["row_3"] = ["ok": false, "error": "row_not_found"]
}

// =========================================================================
// STEP 4: Search filter ("Soak Login 004") -> click Result 1 -> click Result 2
//         -> verify inspector updates + 0ms-hover Copy on both!
// =========================================================================
postKey(virtualKey: 3, flags: .maskCommand) // Cmd+F
Thread.sleep(forTimeInterval: 0.35)

if let searchRect = findSearchField(in: win, winFrame: winFrame) {
    performRealClick(at: searchRect)
    Thread.sleep(forTimeInterval: 0.12)
}
postKey(virtualKey: 0, flags: .maskCommand) // Cmd+A
postKey(virtualKey: 51) // Delete
typeUnicodeString("Soak Login 004")
Thread.sleep(forTimeInterval: 0.35)

if let res1Frame = waitForListRowFrame(in: win, title: "Soak Login 0040", winFrame: winFrame, timeoutSec: 3.5) {
    performRealClick(at: res1Frame)
    let res1Loaded = waitForInspectorText(
        in: win,
        winFrame: winFrame,
        expectedSubstring: "soak-user-40@claviger.invalid",
        forbiddenSubstring: "soak-user-3@claviger.invalid",
        timeoutSec: 3.0
    )
    if !res1Loaded {
        failures.append("Search Result 1 ('Soak Login 0040') click did not update inspector")
    }
    let res1UserOk = verifyZeroHoverCopy(
        labelKey: "Search Result 1 Copy Username",
        buttonName: "Copy Username",
        expected: .exact("soak-user-40@claviger.invalid")
    )
    let res1PassOk = verifyZeroHoverCopy(
        labelKey: "Search Result 1 Copy Password",
        buttonName: "Copy Password",
        expected: .exact("soak-pass-40-secret")
    )
    searchChecks["result_1"] = [
        "ok": res1Loaded && res1UserOk && res1PassOk,
        "inspector_loaded": res1Loaded,
        "copy_username_ok": res1UserOk,
        "copy_password_ok": res1PassOk,
    ]
} else {
    failures.append("Search filter ('Soak Login 004') did not surface Result 1 ('Soak Login 0040')")
    searchChecks["result_1"] = ["ok": false, "error": "result_not_found"]
}

if let res2Frame = waitForListRowFrame(in: win, title: "Soak Login 0041", winFrame: winFrame, timeoutSec: 3.0) {
    performRealClick(at: res2Frame)
    let res2Loaded = waitForInspectorText(
        in: win,
        winFrame: winFrame,
        expectedSubstring: "soak-user-41@claviger.invalid",
        forbiddenSubstring: "soak-user-40@claviger.invalid",
        timeoutSec: 3.0
    )
    if !res2Loaded {
        failures.append("Search Result 2 ('Soak Login 0041') click did not update inspector")
    }
    let res2UserOk = verifyZeroHoverCopy(
        labelKey: "Search Result 2 Copy Username",
        buttonName: "Copy Username",
        expected: .exact("soak-user-41@claviger.invalid")
    )
    let res2PassOk = verifyZeroHoverCopy(
        labelKey: "Search Result 2 Copy Password",
        buttonName: "Copy Password",
        expected: .exact("soak-pass-41-secret")
    )
    searchChecks["result_2"] = [
        "ok": res2Loaded && res2UserOk && res2PassOk,
        "inspector_loaded": res2Loaded,
        "copy_username_ok": res2UserOk,
        "copy_password_ok": res2PassOk,
    ]
} else {
    failures.append("Search filter ('Soak Login 004') did not surface Result 2 ('Soak Login 0041')")
    searchChecks["result_2"] = ["ok": false, "error": "result_not_found"]
}

// Clear clipboard sentinel before idle soak
setClipboard("")

let uiClickOk = failures.isEmpty
let payload: [String: Any] = [
    "ui_click_ok": uiClickOk,
    "cold_start_ok": coldStartOk,
    "no_inline_aa_ok": noInlineAAOk,
    "zero_hover_copy_ok": copyChecks.values.allSatisfy { ($0["ok"] as? Bool) == true } && !copyChecks.isEmpty,
    "row2_inspector_non_blank_ok": row2PixelResult.nonBlankOk,
    "row2_inspector_pixel_stddev": row2PixelResult.lumaStddev,
    "row2_inspector_non_mode_pct": row2PixelResult.nonModePct,
    "min_hit_box_w": minHitW == Double.greatestFiniteMagnitude ? 0 : round(minHitW * 10) / 10,
    "min_hit_box_h": minHitH == Double.greatestFiniteMagnitude ? 0 : round(minHitH * 10) / 10,
    "password_reveal_shift_px": passwordRevealShiftPx,
    "notes_reveal_shift_px": notesRevealShiftPx,
    "row_switch_checks": rowSwitchChecks,
    "search_checks": searchChecks,
    "copy_checks": copyChecks,
    "reveal_checks": revealChecks,
    "failures": failures,
]

writeJSON(outputPath, payload: payload)

if !uiClickOk {
    fputs("GATE 2b REAL UI-CLICK VERIFICATION FAILED:\n", stderr)
    for err in failures {
        fputs("  - \(err)\n", stderr)
    }
    let discovered = collectButtons(from: win).map { "\($0.label) [\($0.desc)|\($0.title)|\($0.help)] @ (\(Int($0.frame.origin.x)),\(Int($0.frame.origin.y)) \(Int($0.frame.width))x\(Int($0.frame.height)))" }
    fputs("Discovered AXButtons (\(discovered.count)):\n  " + discovered.joined(separator: "\n  ") + "\n", stderr)
    exit(1)
}

print("GATE 2b PASS: cold_start=\(coldStartOk), rows 1->2->3 + search 1->2 verified, all \(copyChecks.count) 0ms-hover copy checks + \(revealChecks.count) reveal/hide toggles passed (min_hitbox=\(Int(minHitW))x\(Int(minHitH)), password_shift=\(passwordRevealShiftPx)px, row2_stddev=\(row2PixelResult.lumaStddev), row2_non_mode=\(row2PixelResult.nonModePct)%, no_inline_aa=\(noInlineAAOk))")
exit(0)
