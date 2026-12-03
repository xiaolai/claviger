#if canImport(AppKit)
import AppKit
#endif
import ClavigerCore
import Foundation
import Testing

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
    ) == .copyPrimary)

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
    ) == .copyUsername)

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

@Test func vaultWindowBindsSelectionWithoutReentrantSetter() throws {
    let thisFile = URL(fileURLWithPath: #filePath)
    let clavigerDir = thisFile
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("Claviger")
    let windowSource = try String(contentsOf: clavigerDir.appendingPathComponent("VaultWindow.swift"), encoding: .utf8)
    let modelSource = try String(contentsOf: clavigerDir.appendingPathComponent("VaultModel.swift"), encoding: .utf8)

    #expect(windowSource.contains("List(selection: $model.selection)"))
    #expect(!windowSource.contains("List(selection: Binding(get: { model.selection }, set: model.select))"))
    #expect(modelSource.contains("func syncSelection(_ id: UUID?)"))
    #expect(modelSource.contains("selectionTask?.cancel()"))

    let panelSource = try String(contentsOf: clavigerDir.appendingPathComponent("QuickAccessPanel.swift"), encoding: .utf8)
    #expect(panelSource.contains("override var canBecomeKey: Bool { true }"))
    #expect(panelSource.contains("override var canBecomeMain: Bool { true }"))
    #expect(panelSource.contains("func windowDidBecomeKey("))
    #expect(panelSource.contains("panel?.makeFirstResponder(nil)"))
    #expect(!panelSource.contains(".nonactivatingPanel"))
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
    let firstEditor = panel.firstResponder as? NSTextView
    #expect(firstEditor?.delegate as? NSTextField === searchField)

    // Simulate dismiss -> re-summon cycle
    panel.makeFirstResponder(nil)
    #expect(QuickAccessPanelFocus.focusFirstTextField(in: panel))
    let secondEditor = panel.firstResponder as? NSTextView
    #expect(secondEditor?.delegate as? NSTextField === searchField)
}
#endif
