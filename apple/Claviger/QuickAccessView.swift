import ApplicationServices
import ClavigerCore
import SwiftUI

private enum QuickAccessFilter: String, CaseIterable, Identifiable {
    case all = "All"
    case logins = "Logins"
    case notes = "Notes"
    case cards = "Cards"
    case identities = "Identities"
    case favorites = "Favorites"

    var id: String { rawValue }

    func matches(_ item: ItemSummary) -> Bool {
        switch self {
        case .all: true
        case .logins: item.kind == .login
        case .notes: item.kind == .note
        case .cards: item.kind == .card
        case .identities: item.kind == .identity
        case .favorites: item.favorite
        }
    }
}

struct QuickAccessView: View {
    @Bindable var model: VaultModel
    var context: QuickAccessContext
    let onDismiss: (Bool) -> Void
    let onChooseKeyfile: (@escaping (URL) -> Void) -> Void
    let onDismissAndPaste: () -> Void
    let onDismissAndAutofill: (String?, String?) -> Void
    let onOpenInMainWindow: (UUID) -> Void

    @State private var query = ""
    @State private var filter: QuickAccessFilter = .all
    @State private var selectedIndex = 0
    @State private var selectedKeyfileURL: URL?
    @State private var unlockPassword = ""
    @State private var repromptPassword = ""
    @State private var pendingAutoPasteAfterVerify = false
    @FocusState private var searchFocused: Bool
    @FocusState private var passwordFocused: Bool
    @FocusState private var repromptFocused: Bool

    private var ranking: QuickAccessRankingResult {
        let scoped = (model.vault?.items ?? []).filter { filter.matches($0) }
        return UniversalAutofillEngine.rankForQuickAccess(
            items: scoped,
            query: query,
            context: context.autofillContext
        )
    }

    private var filtered: [ItemSummary] {
        ranking.items
    }

    private var selectedItem: ItemSummary? {
        guard !filtered.isEmpty else { return nil }
        let idx = min(max(selectedIndex, 0), filtered.count - 1)
        return filtered[idx]
    }

    var body: some View {
        VStack(spacing: ClavigerMetrics.Spacing.none) {
            if model.phase == .open {
                unlockedContent
            } else {
                lockedContent
            }
        }
        .frame(
            width: ClavigerMetrics.QuickAccess.width,
            height: model.phase == .open ? ClavigerMetrics.QuickAccess.openHeight : ClavigerMetrics.QuickAccess.lockedHeight
        )
        .background(
            ZStack {
                ActivePopoverMaterial()
                Color(nsColor: .windowBackgroundColor).opacity(ClavigerMetrics.Opacity.panelBackdrop)
            }
            .clipShape(RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.panel, style: .continuous))
        )
        .overlay(
            RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.panel, style: .continuous)
                .strokeBorder(Color.primary.opacity(ClavigerMetrics.Opacity.panelBorder), lineWidth: ClavigerMetrics.Stroke.hairline)
        )
        .onKeyPress(.escape) {
            onDismiss(true)
            return .handled
        }
        .onChange(of: model.phase) {
            selectedKeyfileURL = nil
            unlockPassword = ""
            if model.phase == .open {
                query = ""
                filter = .all
                selectedIndex = 0
                searchFocused = true
                registerKeyActionHandler()
            } else {
                context.keyActionHandler = nil
                passwordFocused = true
            }
        }
        .onChange(of: query) {
            selectedIndex = 0
        }
        .onChange(of: filter) {
            selectedIndex = 0
        }
        .onChange(of: context.openToken) {
            query = ""
            filter = .all
            selectedIndex = 0
            unlockPassword = ""
            repromptPassword = ""
            pendingAutoPasteAfterVerify = false
            if model.phase == .open {
                registerKeyActionHandler()
            }
            requestPrimaryFocus()
        }
        .onChange(of: model.verification?.id) {
            repromptPassword = ""
            repromptFocused = model.verification != nil
        }
    }

    private func requestPrimaryFocus() {
        searchFocused = false
        passwordFocused = false
        repromptFocused = false
        let isOpen = model.phase == .open
        DispatchQueue.main.async {
            if isOpen {
                searchFocused = true
            } else {
                passwordFocused = true
            }
        }
    }

    private var lockedContent: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.md) {
            HStack(spacing: ClavigerMetrics.Spacing.md) {
                Image(nsImage: NSApp.applicationIconImage)
                    .resizable()
                    .interpolation(.high)
                    .frame(width: ClavigerMetrics.Icon.appSm, height: ClavigerMetrics.Icon.appSm)
                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                    Text("Claviger Quick Access")
                        .font(.headline)
                    Text(model.phase == .locked ? "Unlock to search your vault" : "Sign in from the main window")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if model.phase == .locked && model.touchIDEnrolled {
                    Button("Touch ID", systemImage: "touchid", action: model.unlockWithTouchID)
                        .disabled(model.pending)
                }
            }

            if model.phase == .locked {
                if model.isLocalVault {
                    HStack {
                        Button("Use Keyfile…") { onChooseKeyfile { selectedKeyfileURL = $0 } }
                        if let url = selectedKeyfileURL {
                            Text(url.lastPathComponent)
                            Button("Remove") { selectedKeyfileURL = nil }
                        }
                    }
                }
                HStack(spacing: ClavigerMetrics.Spacing.sm) {
                    SecureField("Master password", text: $unlockPassword)
                        .textFieldStyle(.roundedBorder)
                        .focused($passwordFocused)
                        .onSubmit {
                            guard !unlockPassword.isEmpty, !model.pending else { return }
                            model.unlock(unlockPassword, keyfileURL: selectedKeyfileURL)
                        }
                    Button("Unlock") {
                        guard !unlockPassword.isEmpty, !model.pending else { return }
                        model.unlock(unlockPassword, keyfileURL: selectedKeyfileURL)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(unlockPassword.isEmpty || model.pending)
                }
            }

            if let alert = model.alert {
                InlineErrorLabel(text: alert, compact: true)
            }

            Spacer(minLength: ClavigerMetrics.Spacing.none)

            Text("Esc Close")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .padding(ClavigerMetrics.QuickAccess.lockedPadding)
        .onAppear {
            passwordFocused = true
        }
    }

    private var unlockedContent: some View {
        VStack(spacing: ClavigerMetrics.Spacing.none) {
            HStack(spacing: ClavigerMetrics.Spacing.md) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: ClavigerMetrics.Icon.search.size, weight: ClavigerMetrics.Icon.search.weight))
                    .frame(width: ClavigerMetrics.Icon.search.box, height: ClavigerMetrics.Icon.search.box)
                    .foregroundStyle(.secondary)
                TextField("Search Claviger…", text: $query)
                    .textFieldStyle(.plain)
                    .font(ClavigerMetrics.Typography.spotlightSearchFont)
                    .focused($searchFocused)
                    .onSubmit {
                        if let item = selectedItem {
                            submitSelected(item)
                        }
                    }
                if !query.isEmpty {
                    Button("Clear", systemImage: "xmark.circle.fill") {
                        query = ""
                    }
                    .clavigerIconAction()
                    .foregroundStyle(.secondary)
                }
            }
            .padding(.horizontal, ClavigerMetrics.QuickAccess.barPaddingH)
            .padding(.vertical, ClavigerMetrics.QuickAccess.barPaddingV)

            Rectangle()
                .fill(Color.primary.opacity(ClavigerMetrics.Opacity.surfaceSubtle))
                .frame(height: ClavigerMetrics.Stroke.hairline)

            HStack(spacing: ClavigerMetrics.Spacing.xs) {
                ForEach(QuickAccessFilter.allCases) { tab in
                    let active = filter == tab
                    Button(tab.rawValue) {
                        filter = tab
                    }
                    .buttonStyle(.plain)
                    .font(active ? ClavigerMetrics.Typography.chipMedium : ClavigerMetrics.Typography.chipRegular)
                    .foregroundStyle(active ? .primary : .secondary)
                    .padding(.horizontal, ClavigerMetrics.QuickAccess.chipPaddingH)
                    .padding(.vertical, ClavigerMetrics.Spacing.xs)
                    .background(
                        Capsule(style: .continuous)
                            .fill(active ? Color.primary.opacity(ClavigerMetrics.Opacity.chipSelected) : Color.clear)
                    )
                }
                Spacer()
                if let host = context.autofillContext.activeHost, !host.isEmpty {
                    HStack(spacing: ClavigerMetrics.Spacing.xs) {
                        Image(systemName: "globe")
                        Text(host)
                            .lineLimit(1)
                    }
                    .font(ClavigerMetrics.Typography.captionCompactFont)
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, ClavigerMetrics.Spacing.sm)
                    .padding(.vertical, ClavigerMetrics.Spacing.xxs)
                    .background(
                        Capsule(style: .continuous)
                            .fill(Color.primary.opacity(ClavigerMetrics.Opacity.surfaceSubtle))
                    )
                }
            }
            .padding(.horizontal, ClavigerMetrics.QuickAccess.sectionPaddingH)
            .padding(.vertical, ClavigerMetrics.Spacing.sm)

            if let verification = model.verification {
                HStack(spacing: ClavigerMetrics.Spacing.sm) {
                    Image(systemName: "lock.shield")
                        .foregroundStyle(.secondary)
                    SecureField("Verify master password…", text: $repromptPassword)
                        .textFieldStyle(.roundedBorder)
                        .focused($repromptFocused)
                        .onSubmit {
                            guard !repromptPassword.isEmpty else { return }
                            verifyCopy(verification)
                        }
                    Button("Continue") {
                        guard !repromptPassword.isEmpty else { return }
                        verifyCopy(verification)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(repromptPassword.isEmpty)
                    Button("Cancel") {
                        pendingAutoPasteAfterVerify = false
                        model.cancelPrompt()
                        searchFocused = true
                    }
                }
                .padding(.horizontal, ClavigerMetrics.QuickAccess.sectionPaddingH)
                .padding(.vertical, ClavigerMetrics.Spacing.sm)
                if let err = model.verificationError {
                    InlineErrorLabel(text: err, compact: true)
                        .padding(.horizontal, ClavigerMetrics.Spacing.lg)
                        .padding(.bottom, ClavigerMetrics.Spacing.xs)
                }
            }

            if filtered.isEmpty {
                ContentUnavailableView(
                    query.isEmpty ? "No Items" : "No Results",
                    systemImage: "magnifyingglass"
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(spacing: ClavigerMetrics.Spacing.xxs) {
                            ForEach(Array(filtered.prefix(ClavigerMetrics.QuickAccess.maxResults).enumerated()), id: \.element.id) { index, item in
                                quickAccessRow(item, isSelected: index == selectedIndex)
                                    .id(item.id)
                                    .onTapGesture {
                                        selectedIndex = index
                                    }
                                    .onTapGesture(count: 2) {
                                        selectedIndex = index
                                        submitSelected(item)
                                    }
                            }
                        }
                        .padding(.horizontal, ClavigerMetrics.QuickAccess.listPaddingH)
                        .padding(.vertical, ClavigerMetrics.Spacing.xs)
                    }
                    .onChange(of: selectedIndex) {
                        if let item = selectedItem {
                            withAnimation(.easeOut(duration: ClavigerMetrics.QuickAccess.snapDuration)) {
                                proxy.scrollTo(item.id, anchor: .center)
                            }
                        }
                    }
                }
            }

            HStack(spacing: ClavigerMetrics.Spacing.md) {
                Text("⇧⌘C Username · ⌥⌘C OTP · ⌘O Open · Esc Close")
                    .font(ClavigerMetrics.Typography.captionCompactFont)
                    .foregroundStyle(.tertiary)
                Spacer()
            }
            .padding(.horizontal, ClavigerMetrics.QuickAccess.barPaddingH)
            .padding(.vertical, ClavigerMetrics.QuickAccess.footerPaddingV)
        }
        .onAppear {
            selectedIndex = 0
            searchFocused = true
            registerKeyActionHandler()
        }
        .onDisappear {
            if model.phase != .open {
                context.keyActionHandler = nil
            }
        }
    }

    private func registerKeyActionHandler() {
        context.keyActionHandler = { action in
            handleKeyAction(action)
        }
    }

    private func handleKeyAction(_ action: QuickAccessKeyAction) -> Bool {
        guard model.phase == .open, model.verification == nil else {
            return false
        }
        let maxCount = min(filtered.count, ClavigerMetrics.QuickAccess.maxResults)
        switch action {
        case .dismiss:
            onDismiss(true)
            return true
        case .moveDown:
            if maxCount > 0 {
                selectedIndex = min(selectedIndex + 1, maxCount - 1)
            }
            return true
        case .moveUp:
            if maxCount > 0 {
                selectedIndex = max(selectedIndex - 1, 0)
            }
            return true
        case .submit:
            if let item = selectedItem {
                submitSelected(item)
            }
            return true
        case .copyPrimary:
            if let item = selectedItem {
                copySelected(primaryOperation(for: item))
            }
            return true
        case .copyUsername:
            if selectedItem != nil {
                copySelected(.copy(field: "username"))
            }
            return true
        case .copyOTP:
            if selectedItem?.hasTOTP == true {
                copySelected(.copyTOTP)
            }
            return true
        case .openInMainWindow:
            if let item = selectedItem {
                onOpenInMainWindow(item.id)
            }
            return true
        }
    }

    private func quickAccessRow(_ item: ItemSummary, isSelected: Bool) -> some View {
        HStack(spacing: ClavigerMetrics.Spacing.md) {
            ItemBadgeView(
                name: item.name,
                host: item.host,
                kind: item.kind,
                size: ClavigerMetrics.Badge.row,
                style: .tinted
            )

            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                Text(item.name)
                    .font(ClavigerMetrics.Typography.rowTitleFont)
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                let sub = item.reprompt ? item.kind.label : (item.subtitle ?? item.host ?? item.kind.label)
                Text(sub)
                    .font(ClavigerMetrics.Typography.rowSubtitleFont)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }

            Spacer(minLength: ClavigerMetrics.Spacing.sm)

            if isSelected {
                HStack(spacing: ClavigerMetrics.Spacing.sm) {
                    if item.kind == .login && (item.subtitle != nil || item.reprompt) {
                        Button {
                            copySelected(.copy(field: "username"))
                        } label: {
                            HStack(spacing: ClavigerMetrics.Spacing.xs) {
                                Text("User")
                                    .font(ClavigerMetrics.Typography.captionCompactFont)
                                    .foregroundStyle(.secondary)
                                keycap("⇧⌘C")
                            }
                        }
                        .buttonStyle(.plain)
                    }
                    if item.hasTOTP {
                        Button {
                            copySelected(.copyTOTP)
                        } label: {
                            HStack(spacing: ClavigerMetrics.Spacing.xs) {
                                Text("OTP")
                                    .font(ClavigerMetrics.Typography.captionCompactFont)
                                    .foregroundStyle(.secondary)
                                keycap("⌥⌘C")
                            }
                        }
                        .buttonStyle(.plain)
                    }
                    Button {
                        submitSelected(item)
                    } label: {
                        HStack(spacing: ClavigerMetrics.Spacing.xs) {
                            Text(primaryLabel(for: item))
                                .font(ClavigerMetrics.Typography.captionCompactMedium)
                                .foregroundStyle(.secondary)
                            keycap("⏎")
                        }
                    }
                    .buttonStyle(.plain)
                }
            } else {
                if item.hasTOTP {
                    ClavigerStatusIcon(systemName: "clock")
                        .foregroundStyle(.tertiary)
                }
                if item.reprompt {
                    ClavigerStatusIcon(systemName: "lock.shield")
                        .foregroundStyle(.tertiary)
                }
            }
        }
        .padding(.horizontal, ClavigerMetrics.Spacing.md)
        .padding(.vertical, ClavigerMetrics.Row.quickAccessPaddingV)
        .background(
            RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.row, style: .continuous)
                .fill(isSelected ? Color.primary.opacity(ClavigerMetrics.Opacity.surfaceSubtle) : Color.clear)
        )
        .contentShape(Rectangle())
    }

    private func keycap(_ text: String) -> some View {
        Text(text)
            .font(ClavigerMetrics.Typography.keycapFont)
            .foregroundStyle(.primary)
            .padding(.horizontal, ClavigerMetrics.Spacing.tight)
            .padding(.vertical, ClavigerMetrics.Spacing.xxs)
            .background(
                RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.keycap, style: .continuous)
                    .fill(Color(nsColor: .controlBackgroundColor))
                    .shadow(
                        color: Color.black.opacity(ClavigerMetrics.Shadow.keycapOpacity),
                        radius: ClavigerMetrics.Shadow.keycapRadius,
                        y: ClavigerMetrics.Shadow.keycapOffsetY
                    )
            )
            .overlay(
                RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.keycap, style: .continuous)
                    .strokeBorder(Color.primary.opacity(ClavigerMetrics.Opacity.keycapBorder), lineWidth: ClavigerMetrics.Stroke.hairline)
            )
    }

    private func primaryOperation(for item: ItemSummary) -> ItemOperation {
        switch item.kind {
        case .login: .copy(field: "password")
        case .note: .copy(field: "notes")
        case .card: .copy(field: "number")
        case .identity: .copy(field: "email")
        }
    }

    private func primaryLabel(for item: ItemSummary) -> String {
        switch item.kind {
        case .login: UniversalAutofillEngine.isAccessibilityTrusted() ? "Fill" : "Password"
        case .note: "Notes"
        case .card: "Number"
        case .identity: "Email"
        }
    }

    private func submitSelected(_ item: ItemSummary) {
        if item.kind == .login && !item.reprompt {
            Task {
                let resolved = await model.resolveLoginForAutofill(itemID: item.id)
                switch resolved {
                case .success(let payload):
                    onDismissAndAutofill(payload.username, payload.password)
                case .failure(.repromptRequired):
                    copySelected(primaryOperation(for: item), autoPaste: true)
                case .failure:
                    copySelected(primaryOperation(for: item), autoPaste: true)
                }
            }
            return
        }
        copySelected(primaryOperation(for: item), autoPaste: true)
    }

    private func verifyCopy(_ verification: VaultModel.Verification) {
        model.authorize(repromptPassword, verification: verification) {
            if pendingAutoPasteAfterVerify && ClavigerPreferences.shared.quickAccessAutoPaste {
                onDismissAndPaste()
            } else {
                onDismiss(true)
            }
            pendingAutoPasteAfterVerify = false
        }
    }

    private func copySelected(_ operation: ItemOperation, autoPaste: Bool = false) {
        guard let item = selectedItem else { return }
        pendingAutoPasteAfterVerify = autoPaste
        Task {
            let copied = await model.performCopy(operation, item: item.id)
            if copied {
                pendingAutoPasteAfterVerify = false
                if autoPaste && ClavigerPreferences.shared.quickAccessAutoPaste {
                    onDismissAndPaste()
                } else {
                    onDismiss(true)
                }
            }
        }
    }
}

private struct ActivePopoverMaterial: NSViewRepresentable {
    func makeNSView(context: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = .popover
        view.blendingMode = .behindWindow
        view.state = .active
        view.isEmphasized = true
        return view
    }

    func updateNSView(_ nsView: NSVisualEffectView, context: Context) {
        nsView.material = .popover
        nsView.blendingMode = .behindWindow
        nsView.state = .active
    }
}
