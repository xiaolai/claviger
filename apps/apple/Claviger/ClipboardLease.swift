import AppKit
import Carbon.HIToolbox

@MainActor
final class ClipboardLease {
    private struct SavedPasteboardItem {
        let payloads: [(NSPasteboard.PasteboardType, Data)]
    }

    private struct TransientSnapshot {
        let items: [SavedPasteboardItem]
        let wasOwnedByLease: Bool
        let leasedDeadline: ContinuousClock.Instant?
    }

    private var copiedChangeCount: Int?
    private var copiedExpiryDeadline: ContinuousClock.Instant?
    private var expiry: Task<Void, Never>?

    var activeCopiedChangeCount: Int? {
        guard let copiedChangeCount, NSPasteboard.general.changeCount == copiedChangeCount else {
            return nil
        }
        return copiedChangeCount
    }

    private var transientGeneration: UInt64 = 0
    private var transientChangeCount: Int?
    private var activeTransientSnapshot: TransientSnapshot?

    func copy(_ text: String, clearAfter seconds: Int = 30) -> Bool {
        // Copying a new secret invalidates any pending transient paste restore.
        transientGeneration &+= 1
        transientChangeCount = nil
        activeTransientSnapshot = nil
        clear()
        let clipboard = NSPasteboard.general
        let item = NSPasteboardItem()
        item.setString(text, forType: .string)
        item.setData(Data(), forType: .init("org.nspasteboard.ConcealedType"))
        clipboard.prepareForNewContents(with: .currentHostOnly)
        guard clipboard.writeObjects([item]) else { return false }
        copiedChangeCount = clipboard.changeCount
        if seconds > 0 {
            let deadline = ContinuousClock.now + .seconds(seconds)
            scheduleExpiry(deadline: deadline)
        } else {
            copiedExpiryDeadline = nil
        }
        return true
    }

    func clear() {
        // Cancel any pending transient paste restore and wipe transient clipboard content if still owned.
        transientGeneration &+= 1
        let pendingTransient = activeTransientSnapshot
        activeTransientSnapshot = nil
        expiry?.cancel()
        expiry = nil
        copiedExpiryDeadline = nil
        let clipboard = NSPasteboard.general
        if let transientChangeCount, clipboard.changeCount == transientChangeCount {
            clipboard.clearContents()
            if let pendingTransient, !pendingTransient.wasOwnedByLease, !pendingTransient.items.isEmpty {
                let restored: [NSPasteboardItem] = pendingTransient.items.map { item in
                    let pbItem = NSPasteboardItem()
                    for (type, data) in item.payloads {
                        pbItem.setData(data, forType: type)
                    }
                    return pbItem
                }
                clipboard.writeObjects(restored)
            }
        }
        self.transientChangeCount = nil
        if let copiedChangeCount, clipboard.changeCount == copiedChangeCount {
            clipboard.clearContents()
        }
        copiedChangeCount = nil
    }

    /// Inserts a secret into the active app via a transient concealed pasteboard + Cmd+V,
    /// coordinating with any active ClipboardLease so:
    /// 1. Overlapping transient pastes never snapshot a previous transient secret as ordinary clipboard content.
    /// 2. Restoring a previously leased secret preserves both its ownership marker and original expiry deadline.
    /// 3. Calling `clear()` (e.g. on vault lock) cancels pending restoration and wipes any active transient secret.
    func pasteAndRestore(
        _ text: String,
        targetPID: pid_t? = nil,
        restoreDelay: TimeInterval = ClavigerMetrics.QuickAccess.clipboardRestoreDelay
    ) {
        let clipboard = NSPasteboard.general
        let snapshot: TransientSnapshot
        if let existing = activeTransientSnapshot,
           let activeChangeCount = transientChangeCount,
           clipboard.changeCount == activeChangeCount {
            snapshot = existing
        } else {
            let isCurrentClipboardLeased =
                copiedChangeCount != nil && clipboard.changeCount == copiedChangeCount
            let savedItems: [SavedPasteboardItem] = (clipboard.pasteboardItems ?? []).compactMap { item in
                let payloads: [(NSPasteboard.PasteboardType, Data)] = item.types.compactMap { type in
                    guard let data = item.data(forType: type) else { return nil }
                    return (type, data)
                }
                return payloads.isEmpty ? nil : SavedPasteboardItem(payloads: payloads)
            }
            snapshot = TransientSnapshot(
                items: savedItems,
                wasOwnedByLease: isCurrentClipboardLeased,
                leasedDeadline: isCurrentClipboardLeased ? copiedExpiryDeadline : nil
            )
            activeTransientSnapshot = snapshot
        }

        // Pause leased clear while transient payload is active; we will re-arm on restore.
        expiry?.cancel()
        expiry = nil

        let transient = NSPasteboardItem()
        transient.setString(text, forType: .string)
        transient.setData(Data(), forType: .init("org.nspasteboard.ConcealedType"))
        transient.setData(Data(), forType: .init("org.nspasteboard.TransientType"))
        clipboard.prepareForNewContents(with: .currentHostOnly)
        guard clipboard.writeObjects([transient]) else {
            activeTransientSnapshot = nil
            transientChangeCount = nil
            return
        }
        let changeCount = clipboard.changeCount
        transientChangeCount = changeCount
        transientGeneration &+= 1
        let gen = transientGeneration

        TransientClipboardPaste.postCommandV(to: targetPID)

        DispatchQueue.main.asyncAfter(deadline: .now() + restoreDelay) { [weak self] in
            guard let self, self.transientGeneration == gen else { return }
            let saved = self.activeTransientSnapshot
            self.activeTransientSnapshot = nil
            self.transientChangeCount = nil

            let pb = NSPasteboard.general
            guard pb.changeCount == changeCount else {
                // User or another app replaced the clipboard in the meantime.
                self.copiedChangeCount = nil
                self.copiedExpiryDeadline = nil
                return
            }
            pb.clearContents()
            guard let saved, !saved.items.isEmpty else {
                self.copiedChangeCount = nil
                self.copiedExpiryDeadline = nil
                return
            }
            // If the saved item was a previously leased secret whose deadline already expired,
            // do not restore it at all.
            if saved.wasOwnedByLease, let deadline = saved.leasedDeadline, deadline <= ContinuousClock.now {
                self.copiedChangeCount = nil
                self.copiedExpiryDeadline = nil
                return
            }

            let restored: [NSPasteboardItem] = saved.items.map { item in
                let pbItem = NSPasteboardItem()
                for (type, data) in item.payloads {
                    pbItem.setData(data, forType: type)
                }
                return pbItem
            }
            if saved.wasOwnedByLease {
                pb.prepareForNewContents(with: .currentHostOnly)
            }
            guard pb.writeObjects(restored) else {
                self.copiedChangeCount = nil
                self.copiedExpiryDeadline = nil
                return
            }
            if saved.wasOwnedByLease {
                self.copiedChangeCount = pb.changeCount
                if let deadline = saved.leasedDeadline {
                    self.scheduleExpiry(deadline: deadline)
                } else {
                    self.copiedExpiryDeadline = nil
                }
            } else {
                self.copiedChangeCount = nil
                self.copiedExpiryDeadline = nil
            }
        }
    }

    private func scheduleExpiry(deadline: ContinuousClock.Instant) {
        expiry?.cancel()
        copiedExpiryDeadline = deadline
        expiry = Task { [weak self] in
            let remaining = deadline - ContinuousClock.now
            if remaining > .zero {
                try? await Task.sleep(for: remaining)
            }
            if !Task.isCancelled {
                self?.clear()
            }
        }
    }
}

@MainActor
enum TransientClipboardPaste {
    static func postCommandV(to targetPID: pid_t? = nil) {
        #if CLAVIGER_APP_STORE
        _ = targetPID
        #else
        guard let source = CGEventSource(stateID: .hidSystemState),
              let keyDown = CGEvent(keyboardEventSource: source, virtualKey: CGKeyCode(kVK_ANSI_V), keyDown: true),
              let keyUp = CGEvent(keyboardEventSource: source, virtualKey: CGKeyCode(kVK_ANSI_V), keyDown: false) else {
            return
        }
        keyDown.flags = .maskCommand
        keyUp.flags = .maskCommand
        if let targetPID {
            keyDown.postToPid(targetPID)
            keyUp.postToPid(targetPID)
        } else {
            keyDown.post(tap: .cghidEventTap)
            keyUp.post(tap: .cghidEventTap)
        }
        #endif
    }
}
