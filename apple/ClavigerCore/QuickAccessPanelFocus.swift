#if canImport(AppKit)
import AppKit

@MainActor
public enum QuickAccessPanelFocus {
    @discardableResult
    public static func focusFirstTextField(in window: NSWindow) -> Bool {
        guard let root = window.contentView else { return false }
        root.layoutSubtreeIfNeeded()
        if let editor = window.firstResponder as? NSTextView,
           let delegate = editor.delegate as? NSTextField,
           delegate.isDescendant(of: root),
           delegate.isEditable,
           delegate.isEnabled,
           !delegate.isHiddenOrHasHiddenAncestor {
            return true
        }
        guard let field = firstEditableTextField(in: root) else {
            return false
        }
        if window.makeFirstResponder(field) {
            return true
        }
        return false
    }

    public static func firstEditableTextField(in view: NSView) -> NSTextField? {
        if let field = view as? NSTextField,
           field.isEditable,
           field.isEnabled,
           !field.isHiddenOrHasHiddenAncestor {
            return field
        }
        for subview in view.subviews {
            if let found = firstEditableTextField(in: subview) {
                return found
            }
        }
        return nil
    }
}
#endif
