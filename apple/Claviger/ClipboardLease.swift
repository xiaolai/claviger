import AppKit

@MainActor
final class ClipboardLease {
    private var copiedChangeCount: Int?
    private var expiry: Task<Void, Never>?

    func copy(_ text: String, clearAfter seconds: Int = 30) -> Bool {
        clear()
        let clipboard = NSPasteboard.general
        let item = NSPasteboardItem()
        item.setString(text, forType: .string)
        item.setData(Data(), forType: .init("org.nspasteboard.ConcealedType"))
        clipboard.prepareForNewContents(with: .currentHostOnly)
        guard clipboard.writeObjects([item]) else { return false }
        copiedChangeCount = clipboard.changeCount
        if seconds > 0 {
            expiry = Task { [weak self] in
                try? await Task.sleep(for: .seconds(seconds))
                if !Task.isCancelled { self?.clear() }
            }
        }
        return true
    }

    func clear() {
        expiry?.cancel()
        expiry = nil
        let clipboard = NSPasteboard.general
        if let copiedChangeCount, clipboard.changeCount == copiedChangeCount { clipboard.clearContents() }
        copiedChangeCount = nil
    }
}
