import AppKit
#if !CLAVIGER_APP_STORE
import ApplicationServices
#endif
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

    var localizedTitle: String {
        switch self {
        case .all: L10n("common.all")
        case .logins: L10n("nav.logins")
        case .notes: L10n("nav.notes")
        case .cards: L10n("nav.cards")
        case .identities: L10n("nav.identities")
        case .favorites: L10n("nav.favorites")
        }
    }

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
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var l10n = ClavigerLocalizationStore.shared

    @Bindable var model: VaultModel
    var context: QuickAccessContext
    let onDismiss: (Bool) -> Void
    let onDismissWithCopyFeedback: (String) -> Void
    let onChooseKeyfile: (@escaping (URL) -> Void) -> Void
    let onDismissAndPaste: (String?) -> Void
    let onDismissAndAutofill: (String?, String?, String?, ItemSummary?, URL?) -> Void
    let onOpenInMainWindow: (UUID) -> Void

    @State private var query = ""
    @State private var filter: QuickAccessFilter = .all
    @State private var cachedRanking = QuickAccessRankingResult(items: [], pinnedCount: 0)
    @State private var omniHitsByID: [UUID: OmniSearchHit] = [:]
    @State private var peekItemID: UUID?
    @State private var selectedIndex = 0
    @State private var selectedKeyfileURL: URL?
    @State private var pinInputState = QuickAccessPINInputState()
    @State private var unlockPassword = ""
    @State private var repromptPassword = ""
    @State private var pendingAutoPasteAfterVerify = false
    @State private var pendingCopyLabelAfterVerify: String?

    private var filtered: [ItemSummary] {
        cachedRanking.items
    }

    private func recomputeRanking() {
        guard model.phase == .open else {
            cachedRanking = QuickAccessRankingResult(items: [], pinnedCount: 0)
            omniHitsByID = [:]
            return
        }
        let scoped = (model.vault?.items ?? []).filter { filter.matches($0) }
        var capturedHits = [UUID: OmniSearchHit]()
        cachedRanking = UniversalAutofillEngine.rankForQuickAccess(
            items: scoped,
            query: query,
            context: context.autofillContext,
            omniSearch: { req in
                let response = model.primaryOmniSearch(req)
                for hit in response.hits {
                    if let uuid = hit.uuid {
                        capturedHits[uuid] = hit
                    }
                }
                return response
            }
        )
        omniHitsByID = capturedHits
    }

    private var selectedItem: ItemSummary? {
        guard !filtered.isEmpty else { return nil }
        let idx = min(max(selectedIndex, 0), filtered.count - 1)
        return filtered[idx]
    }

    var body: some View {
        let _ = l10n.revision
        VStack(spacing: ClavigerMetrics.Spacing.none) {
            if model.phase == .open {
                unlockedContent
            } else {
                lockedContent
            }
        }
        .environment(\.locale, l10n.effectiveLocale)
        .environment(\.layoutDirection, l10n.effectiveLayoutDirection)
        .frame(
            width: ClavigerMetrics.QuickAccess.width,
            height: model.phase == .open
                ? ClavigerMetrics.QuickAccess.openHeight
                : (model.phase == .locked && model.pinEnrolled
                    ? ClavigerMetrics.QuickAccess.lockedHeightWithPIN
                    : ClavigerMetrics.QuickAccess.lockedHeight)
        )
        .modifier(QuickAccessPanelSurfaceModifier())
        .onKeyPress(.escape) {
            if !query.isEmpty {
                query = ""
                peekItemID = nil
            } else {
                onDismiss(true)
            }
            return .handled
        }
        .onChange(of: model.phase) {
            QuickAccessController.shared.syncPanelSize()
            selectedKeyfileURL = nil
            pinInputState.reset()
            unlockPassword = ""
            if model.phase == .open {
                query = ""
                filter = .all
                selectedIndex = 0
                recomputeRanking()
                registerKeyActionHandler()
                QuickAccessController.shared.handleVaultUnlocked()
                requestPrimaryFocus()
            } else {
                cachedRanking = QuickAccessRankingResult(items: [], pinnedCount: 0)
                context.keyActionHandler = nil
                requestPrimaryFocus()
                if model.phase == .locked {
                    QuickAccessController.shared.maybeAutoTriggerBiometricUnlock()
                }
            }
        }
        .onChange(of: model.touchIDEnrolled) {
            if model.phase == .locked {
                QuickAccessController.shared.maybeAutoTriggerBiometricUnlock()
            }
        }
        .onChange(of: model.isTouchIDPromptActive) { oldValue, newValue in
            if oldValue && !newValue {
                let wasCancelled = model.lastTouchIDCancelledAt != nil && model.phase == .locked
                QuickAccessController.shared.handleBiometricPromptFinished(wasCancelled: wasCancelled)
            }
        }
        .onChange(of: query) {
            selectedIndex = 0
            recomputeRanking()
        }
        .onChange(of: filter) {
            selectedIndex = 0
            recomputeRanking()
        }
        .onChange(of: model.vaultGeneration) {
            recomputeRanking()
        }
        .onChange(of: model.searchRecencyGeneration) {
            recomputeRanking()
        }
        .onChange(of: context.autofillContext) {
            recomputeRanking()
        }
        .onChange(of: context.isPresented) {
            if !context.isPresented {
                pendingAutoPasteAfterVerify = false
                pendingCopyLabelAfterVerify = nil
            }
        }
        .onChange(of: context.openToken) {
            query = ""
            filter = .all
            peekItemID = nil
            selectedIndex = 0
            pinInputState.reset()
            unlockPassword = ""
            repromptPassword = ""
            pendingAutoPasteAfterVerify = false
            pendingCopyLabelAfterVerify = nil
            if model.phase == .open {
                recomputeRanking()
                registerKeyActionHandler()
            } else {
                cachedRanking = QuickAccessRankingResult(items: [], pinnedCount: 0)
            }
            if context.isPresented {
                requestPrimaryFocus()
            }
        }
        .onChange(of: model.verification?.id) {
            repromptPassword = ""
            requestPrimaryFocus()
        }
    }

    private func preferredFocusRole() -> QuickAccessFocusRole {
        if model.phase == .open {
            return model.verification != nil ? .reprompt : .search
        }
        if model.phase == .locked && model.pinEnrolled {
            return .pin
        }
        return .masterPassword
    }

    private func requestPrimaryFocus(preferredRole: QuickAccessFocusRole? = nil) {
        let role = preferredRole ?? preferredFocusRole()
        QuickAccessController.shared.requestPrimaryFocus(preferredRole: role, selectAll: false)
    }

    private var lockedContent: some View {
        VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.md) {
            HStack(spacing: ClavigerMetrics.Spacing.md) {
                Image(nsImage: NSApp.applicationIconImage)
                    .resizable()
                    .interpolation(.high)
                    .frame(width: ClavigerMetrics.Icon.appSm, height: ClavigerMetrics.Icon.appSm)
                VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                    Text(L10n("qa.title"))
                        .font(.headline)
                    Text(model.phase == .locked ? L10n("qa.subtitle.unlock") : L10n("qa.subtitle.sign_in"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
                if model.phase == .locked && model.touchIDEnrolled {
                    Button("Touch ID", systemImage: "touchid", action: model.unlockWithTouchID)
                        .keyboardShortcut("t", modifiers: [.command])
                        .help(L10n("qa.touch_id_help"))
                        .disabled(model.pending)
                }
            }

            if model.phase == .locked {
                if model.isLocalVault {
                    HStack(spacing: ClavigerMetrics.Spacing.sm) {
                        Button(L10n("auth.local.use_keyfile")) { onChooseKeyfile { selectedKeyfileURL = $0 } }
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                        if let url = selectedKeyfileURL {
                            Text(url.lastPathComponent)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Button(L10n("common.remove")) { selectedKeyfileURL = nil }
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                        }
                    }
                }
                if model.pinEnrolled {
                    HStack(spacing: ClavigerMetrics.Spacing.sm) {
                        QuickAccessNativeTextField(
                            text: $pinInputState.digits,
                            placeholder: L10n("auth.enter_pin_fmt", model.pinLength.rawValue),
                            role: .pin,
                            isSecure: true,
                            isBordered: true,
                            isEnabled: !model.isPasswordOrPINPending,
                            onTextChange: { raw in
                                if let code = pinInputState.update(
                                    raw: raw,
                                    length: model.pinLength,
                                    pending: model.isPasswordOrPINPending
                                ) {
                                    model.unlockWithPIN(code)
                                }
                            },
                            onSubmit: {
                                if pinInputState.digits.isEmpty,
                                   model.touchIDEnrolled,
                                   model.touchIDHardwareAvailable,
                                   !model.pending {
                                    model.unlockWithTouchID()
                                    return
                                }
                                if let code = pinInputState.submitIfValid(
                                    length: model.pinLength,
                                    pending: model.isPasswordOrPINPending
                                ) {
                                    model.unlockWithPIN(code)
                                }
                            },
                            onCancel: { onDismiss(true) }
                        )
                        .frame(height: ClavigerMetrics.QuickAccess.nativeFieldHeight)
                        Button(L10n("auth.unlock_with_pin")) {
                            if let code = pinInputState.submitIfValid(
                                length: model.pinLength,
                                pending: model.isPasswordOrPINPending
                            ) {
                                model.unlockWithPIN(code)
                            }
                        }
                        .buttonStyle(.borderedProminent)
                        .accessibilityIdentifier("quick-access-pin-button")
                        .disabled(model.isPasswordOrPINPending || !pinInputState.isReady(for: model.pinLength))
                    }
                }
                HStack(spacing: ClavigerMetrics.Spacing.sm) {
                    QuickAccessNativeTextField(
                        text: $unlockPassword,
                        placeholder: L10n("auth.master_password"),
                        role: .masterPassword,
                        isSecure: true,
                        isBordered: true,
                        isEnabled: !model.isPasswordOrPINPending,
                        onSubmit: {
                            if unlockPassword.isEmpty,
                               model.touchIDEnrolled,
                               model.touchIDHardwareAvailable,
                               !model.pending {
                                model.unlockWithTouchID()
                                return
                            }
                            guard !unlockPassword.isEmpty, !model.isPasswordOrPINPending else { return }
                            model.unlock(unlockPassword, keyfileURL: selectedKeyfileURL)
                        },
                        onCancel: { onDismiss(true) }
                    )
                    .frame(height: ClavigerMetrics.QuickAccess.nativeFieldHeight)
                    Button(L10n("auth.unlock")) {
                        guard !unlockPassword.isEmpty, !model.isPasswordOrPINPending else { return }
                        model.unlock(unlockPassword, keyfileURL: selectedKeyfileURL)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(unlockPassword.isEmpty || model.isPasswordOrPINPending)
                }
            }

            if let alert = model.alert {
                InlineErrorLabel(text: alert, compact: true)
                    .lineLimit(ClavigerMetrics.Row.inspectorTitleLineLimit)
            }

            Spacer(minLength: ClavigerMetrics.Spacing.none)

            Text(lockedFooterHint)
                .font(.caption2)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
        }
        .padding(ClavigerMetrics.QuickAccess.lockedPadding)
        .onAppear {
            requestPrimaryFocus()
            if model.phase == .locked {
                QuickAccessController.shared.maybeAutoTriggerBiometricUnlock()
            }
        }
    }

    private var lockedFooterHint: String {
        if model.phase == .locked && model.touchIDEnrolled && model.touchIDHardwareAvailable {
            return model.isTouchIDPromptActive ? L10n("qa.footer.listening_touch_id") : L10n("qa.footer.esc_close_touch_id")
        }
        return L10n("qa.footer.esc_close")
    }

    private var unlockedContent: some View {
        VStack(spacing: ClavigerMetrics.Spacing.none) {
            HStack(spacing: ClavigerMetrics.Spacing.md) {
                Image(systemName: "magnifyingglass")
                    .font(.system(size: ClavigerMetrics.Icon.search.size, weight: ClavigerMetrics.Icon.search.weight))
                    .frame(width: ClavigerMetrics.Icon.search.box, height: ClavigerMetrics.Icon.search.box)
                    .foregroundStyle(.secondary)
                QuickAccessNativeTextField(
                    text: $query,
                    placeholder: L10n("qa.search.placeholder"),
                    role: .search,
                    isSecure: false,
                    isBordered: false,
                    fontSize: ClavigerMetrics.Typography.spotlightSearch,
                    onSubmit: {
                        if let item = selectedItem {
                            submitSelected(item)
                        }
                    },
                    onCancel: {
                        _ = handleKeyAction(.dismiss)
                    },
                    onMoveUp: {
                        _ = handleKeyAction(.moveUp)
                    },
                    onMoveDown: {
                        _ = handleKeyAction(.moveDown)
                    },
                    onTab: {
                        _ = handleKeyAction(.togglePeek)
                    }
                )
                .frame(height: ClavigerMetrics.QuickAccess.searchFieldHeight)
                if !query.isEmpty {
                    Button(L10n("common.clear"), systemImage: "xmark.circle.fill") {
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
                .padding(.horizontal, ClavigerMetrics.QuickAccess.sectionPaddingH)

            HStack(spacing: ClavigerMetrics.Spacing.xs) {
                ForEach(QuickAccessFilter.allCases) { tab in
                    let active = filter == tab
                    Button(tab.localizedTitle) {
                        filter = tab
                    }
                    .buttonStyle(.plain)
                    .font(active ? ClavigerMetrics.Typography.chipMedium : ClavigerMetrics.Typography.chipRegular)
                    .foregroundStyle(active ? .primary : .secondary)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
                    .padding(.horizontal, ClavigerMetrics.QuickAccess.chipPaddingH)
                    .padding(.vertical, ClavigerMetrics.Spacing.xs)
                    .background(
                        Capsule(style: .continuous)
                            .fill(active ? Color.primary.opacity(ClavigerMetrics.Opacity.chipSelected) : Color.clear)
                    )
                    .layoutPriority(1)
                }
                Spacer(minLength: ClavigerMetrics.Spacing.sm)
                if let suggestionLabel = quickAccessContextLabel {
                    HStack(spacing: ClavigerMetrics.Spacing.xs) {
                        Image(systemName: "sparkles")
                            .fixedSize()
                        Text(L10n("qa.suggested_for_fmt", suggestionLabel))
                            .lineLimit(1)
                            .truncationMode(.middle)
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
                    QuickAccessNativeTextField(
                        text: $repromptPassword,
                        placeholder: L10n("qa.verify_master_password"),
                        role: .reprompt,
                        isSecure: true,
                        isBordered: true,
                        onSubmit: {
                            guard !repromptPassword.isEmpty else { return }
                            verifyCopy(verification)
                        },
                        onCancel: {
                            pendingAutoPasteAfterVerify = false
                            model.cancelPrompt()
                            requestPrimaryFocus(preferredRole: .search)
                        }
                    )
                    .frame(height: ClavigerMetrics.QuickAccess.nativeFieldHeight)
                    Button(L10n("common.continue")) {
                        guard !repromptPassword.isEmpty else { return }
                        verifyCopy(verification)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(repromptPassword.isEmpty)
                    Button(L10n("common.cancel")) {
                        pendingAutoPasteAfterVerify = false
                        model.cancelPrompt()
                        requestPrimaryFocus(preferredRole: .search)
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
                    query.isEmpty ? L10n("vault.empty.no_items") : L10n("vault.empty.no_results"),
                    systemImage: "magnifyingglass"
                )
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                ScrollViewReader { proxy in
                    ScrollView {
                        LazyVStack(spacing: ClavigerMetrics.Spacing.xxs) {
                            ForEach(Array(filtered.prefix(ClavigerMetrics.QuickAccess.maxResults).enumerated()), id: \.element.id) { index, item in
                                VStack(spacing: ClavigerMetrics.Spacing.none) {
                                    quickAccessRow(item, index: index, isSelected: index == selectedIndex)
                                        .id(item.id)
                                        .onTapGesture {
                                            selectedIndex = index
                                        }
                                        .onTapGesture(count: 2) {
                                            selectedIndex = index
                                            submitSelected(item)
                                        }
                                    if index == selectedIndex, peekItemID == item.id {
                                        quickAccessPeekDrawer(for: item)
                                    }
                                }
                            }
                        }
                        .padding(.horizontal, ClavigerMetrics.QuickAccess.listPaddingH)
                        .padding(.vertical, ClavigerMetrics.Spacing.xs)
                    }
                    .contentMargins(.bottom, ClavigerMetrics.QuickAccess.scrollBottomMargin, for: .scrollContent)
                    .mask {
                        VStack(spacing: ClavigerMetrics.Spacing.none) {
                            Color.black
                            LinearGradient(
                                colors: [.black, .clear],
                                startPoint: .top,
                                endPoint: .bottom
                            )
                            .frame(height: ClavigerMetrics.QuickAccess.scrollBottomFadeHeight)
                        }
                    }
                    .onChange(of: selectedIndex) {
                        if let item = selectedItem {
                            if reduceMotion {
                                proxy.scrollTo(item.id, anchor: .center)
                            } else {
                                withAnimation(.easeOut(duration: ClavigerMetrics.QuickAccess.snapDuration)) {
                                    proxy.scrollTo(item.id, anchor: .center)
                                }
                            }
                        }
                    }
                }
            }

            Rectangle()
                .fill(Color.primary.opacity(ClavigerMetrics.Opacity.surfaceSubtle))
                .frame(height: ClavigerMetrics.Stroke.hairline)

            if let item = selectedItem {
                quickAccessSelectedActionBar(for: item)
            } else {
                HStack(spacing: ClavigerMetrics.Spacing.md) {
                    Text("Esc Close")
                        .font(ClavigerMetrics.Typography.captionCompactFont)
                        .foregroundStyle(.tertiary)
                        .lineLimit(1)
                    Spacer(minLength: ClavigerMetrics.Spacing.none)
                }
                .padding(.horizontal, ClavigerMetrics.QuickAccess.barPaddingH)
                .padding(.vertical, ClavigerMetrics.QuickAccess.footerPaddingV)
            }
        }
        .onAppear {
            selectedIndex = 0
            recomputeRanking()
            registerKeyActionHandler()
            requestPrimaryFocus()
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
            if peekItemID != nil {
                peekItemID = nil
            } else if !query.isEmpty {
                query = ""
            } else {
                onDismiss(true)
            }
            return true
        case .moveDown:
            if maxCount > 0 {
                selectedIndex = min(selectedIndex + 1, maxCount - 1)
                peekItemID = nil
            }
            return true
        case .moveUp:
            if maxCount > 0 {
                selectedIndex = max(selectedIndex - 1, 0)
                peekItemID = nil
            }
            return true
        case .submit:
            if let item = selectedItem {
                submitSelected(item)
            }
            return true
        case .copyUsername:
            if let item = selectedItem {
                copySelected(usernameOperation(for: item))
            }
            return true
        case .copyPassword:
            if let item = selectedItem {
                copySelected(primaryOperation(for: item))
            }
            return true
        case .copyOTP:
            if selectedItem?.hasTOTP == true {
                copySelected(.copyTOTP)
            }
            return true
        case .openInMainWindow:
            if let item = selectedItem {
                model.recordSearchUse(itemID: item.id, query: query)
                onOpenInMainWindow(item.id)
            }
            return true
        case .togglePeek:
            if let item = selectedItem {
                peekItemID = (peekItemID == item.id) ? nil : item.id
            }
            return true
        case .focusSearch:
            requestPrimaryFocus(preferredRole: .search)
            return true
        case .selectRow(let rowIndex):
            if rowIndex >= 0, rowIndex < maxCount {
                selectedIndex = rowIndex
                submitSelected(filtered[rowIndex])
            }
            return true
        }
    }

    private var quickAccessContextLabel: String? {
        if let host = context.autofillContext.activeHost, !host.isEmpty {
            return host
        }
        if let tabTitle = context.autofillContext.activeTabTitle?.trimmingCharacters(in: .whitespacesAndNewlines),
           !tabTitle.isEmpty {
            return tabTitle
        }
        return nil
    }

    @ViewBuilder
    private func quickAccessPeekDrawer(for item: ItemSummary) -> some View {
        if let peek = model.peekDetail(for: item.id) {
            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xs) {
                if peek.isProtected {
                    HStack(spacing: ClavigerMetrics.Spacing.xs) {
                        Image(systemName: "lock.shield")
                            .foregroundStyle(.secondary)
                        Text(L10n("qa.reprompt_required"))
                            .font(ClavigerMetrics.Typography.captionCompactFont)
                            .foregroundStyle(.secondary)
                    }
                } else {
                    if let code = peek.totpCode {
                        HStack(spacing: ClavigerMetrics.Spacing.sm) {
                            Text("TOTP")
                                .font(ClavigerMetrics.Typography.captionCompactMedium)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                            Text(code)
                                .font(ClavigerMetrics.Typography.microFont)
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                                .fixedSize(horizontal: true, vertical: false)
                            Spacer(minLength: ClavigerMetrics.Spacing.sm)
                            Button(L10n("qa.copy_otp_short")) {
                                copySelected(.copyTOTP)
                            }
                            .buttonStyle(.borderless)
                            .font(ClavigerMetrics.Typography.captionCompactMedium)
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                        }
                    }
                    ForEach(Array(peek.nonSecretFields.enumerated()), id: \.offset) { _, field in
                        HStack(spacing: ClavigerMetrics.Spacing.sm) {
                            Text(field.label)
                                .font(ClavigerMetrics.Typography.captionCompactMedium)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.tail)
                                .frame(maxWidth: ClavigerMetrics.QuickAccess.peekLabelMaxWidth, alignment: .leading)
                            Text(field.value)
                                .font(ClavigerMetrics.Typography.captionCompactFont)
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                                .layoutPriority(1)
                            Spacer(minLength: ClavigerMetrics.Spacing.none)
                        }
                    }
                    if !peek.passkeys.isEmpty {
                        ForEach(peek.passkeys) { passkey in
                            HStack(spacing: ClavigerMetrics.Spacing.sm) {
                                Text("Passkey")
                                    .font(ClavigerMetrics.Typography.captionCompactMedium)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                                    .frame(maxWidth: ClavigerMetrics.QuickAccess.peekLabelMaxWidth, alignment: .leading)
                                Text(passkeySummaryText(passkey))
                                    .font(ClavigerMetrics.Typography.captionCompactFont)
                                    .foregroundStyle(.primary)
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                    .layoutPriority(1)
                                Spacer(minLength: ClavigerMetrics.Spacing.none)
                            }
                        }
                    }
                }
            }
            .padding(.horizontal, ClavigerMetrics.Spacing.md)
            .padding(.vertical, ClavigerMetrics.Spacing.sm)
            .background(
                RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.control, style: .continuous)
                    .fill(Color.primary.opacity(ClavigerMetrics.Opacity.surfaceSubtle))
            )
            .padding(.horizontal, ClavigerMetrics.Spacing.md)
            .padding(.bottom, ClavigerMetrics.Spacing.xs)
        }
    }

    private func quickAccessRow(_ item: ItemSummary, index: Int, isSelected: Bool) -> some View {
        let hit = omniHitsByID[item.id]
        return HStack(spacing: ClavigerMetrics.Spacing.md) {
            ItemBadgeView(
                name: item.name,
                host: item.host,
                kind: item.kind,
                size: ClavigerMetrics.Badge.row,
                style: .tinted
            )

            VStack(alignment: .leading, spacing: ClavigerMetrics.Spacing.xxs) {
                Text(OmniSearchHighlighter.attributedString(item.name, ranges: hit?.titleRanges ?? []))
                    .font(ClavigerMetrics.Typography.rowTitleFont)
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                let sub = item.reprompt ? item.kind.label : (item.subtitle ?? item.host ?? item.kind.label)
                Text(OmniSearchHighlighter.attributedString(sub, ranges: item.reprompt ? [] : (hit?.subtitleRanges ?? [])))
                    .font(ClavigerMetrics.Typography.rowSubtitleFont)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                if !item.reprompt,
                   let reason = hit?.matchReason,
                   reason.field != "title",
                   reason.field != "context",
                   !reason.snippet.isEmpty {
                    Text(reason.snippet)
                        .font(ClavigerMetrics.Typography.captionCompactFont)
                        .foregroundStyle(.tertiary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }

            Spacer(minLength: ClavigerMetrics.Spacing.sm)

            if !isSelected, index < 9 {
                Text("⌘\(index + 1)")
                    .font(ClavigerMetrics.Typography.keycapFont)
                    .foregroundStyle(.tertiary)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
            }

            if isSelected {
                Button {
                    submitSelected(item)
                } label: {
                    HStack(spacing: ClavigerMetrics.Spacing.xs) {
                        Text(primaryLabel(for: item))
                            .font(ClavigerMetrics.Typography.captionCompactMedium)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                        keycap("⏎")
                    }
                    .fixedSize(horizontal: true, vertical: false)
                }
                .buttonStyle(.plain)
                .fixedSize(horizontal: true, vertical: false)
                .layoutPriority(1)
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

    @ViewBuilder
    private func quickAccessSelectedActionBar(for item: ItemSummary) -> some View {
        if item.hasTOTP && !item.reprompt {
            TimelineView(.periodic(from: .now, by: 1)) { timeline in
                quickAccessSelectedActionBarContent(for: item, date: timeline.date)
            }
        } else {
            quickAccessSelectedActionBarContent(for: item, date: .now)
        }
    }

    private func quickAccessSelectedActionBarContent(for item: ItemSummary, date: Date) -> some View {
        let actions = model.quickAccessSelectedActions(for: item)
        return HStack(spacing: ClavigerMetrics.Spacing.tight) {
            if actions.showsCopyUsername {
                quickAccessActionPill(
                    title: L10n("qa.action.user"),
                    systemImage: "person",
                    shortcut: "⌘C",
                    accessibilityID: "quick-access-copy-username"
                ) {
                    copySelected(.copy(field: "username"))
                }
            }
            if actions.showsCopyPassword {
                quickAccessActionPill(
                    title: L10n("qa.action.pass"),
                    systemImage: "key",
                    shortcut: "⇧⌘C",
                    accessibilityID: "quick-access-copy-password"
                ) {
                    copySelected(.copy(field: "password"))
                }
            }
            if actions.showsCopyOTP {
                quickAccessOTPPill(item: item, liveTOTP: actions.liveTOTP, date: date)
            }
            if let nonLoginCopy = actions.nonLoginCopyLabel {
                quickAccessActionPill(
                    title: L10n("item.action.copy_field_fmt", nonLoginCopy),
                    systemImage: "doc.on.doc",
                    shortcut: "⌘C",
                    accessibilityID: "quick-access-copy-primary"
                ) {
                    copySelected(primaryOperation(for: item))
                }
            }

            Spacer(minLength: ClavigerMetrics.Spacing.xs)

            if actions.showsOpenInClaviger {
                quickAccessActionPill(
                    title: L10n("qa.action.open_in_claviger"),
                    systemImage: "arrow.up.forward.app",
                    shortcut: "⌘O",
                    accessibilityID: "quick-access-open-main"
                ) {
                    model.recordSearchUse(itemID: item.id, query: query)
                    onOpenInMainWindow(item.id)
                }
            }
        }
        .padding(.horizontal, ClavigerMetrics.QuickAccess.actionBarPaddingH)
        .padding(.vertical, ClavigerMetrics.QuickAccess.actionBarPaddingV)
    }

    private func quickAccessActionPill(
        title: String,
        systemImage: String,
        shortcut: String,
        accessibilityID: String,
        action: @escaping () -> Void
    ) -> some View {
        Button(action: action) {
            HStack(spacing: ClavigerMetrics.Spacing.xs) {
                Image(systemName: systemImage)
                    .font(ClavigerMetrics.Typography.captionCompactMedium)
                    .foregroundStyle(.secondary)
                Text(title)
                    .font(ClavigerMetrics.Typography.captionCompactMedium)
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                Text(shortcut)
                    .font(ClavigerMetrics.Typography.keycapFont)
                    .foregroundStyle(.tertiary)
                    .lineLimit(1)
            }
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, ClavigerMetrics.QuickAccess.actionPillPaddingH)
            .padding(.vertical, ClavigerMetrics.QuickAccess.actionPillPaddingV)
            .background(
                RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.control, style: .continuous)
                    .fill(Color.primary.opacity(ClavigerMetrics.Opacity.surfaceSubtle))
            )
            .overlay(
                RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.control, style: .continuous)
                    .strokeBorder(
                        Color.primary.opacity(ClavigerMetrics.Opacity.keycapBorder),
                        lineWidth: ClavigerMetrics.Stroke.hairline
                    )
            )
            .contentShape(RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.control, style: .continuous))
        }
        .buttonStyle(.plain)
        .fixedSize(horizontal: true, vertical: false)
        .accessibilityIdentifier(accessibilityID)
    }

    private func quickAccessOTPPill(item: ItemSummary, liveTOTP: QuickAccessLiveTOTP?, date: Date) -> some View {
        Button {
            copySelected(.copyTOTP)
        } label: {
            HStack(spacing: ClavigerMetrics.Spacing.xs) {
                if let liveTOTP, !item.reprompt {
                    let remaining = liveTOTP.remainingSeconds(at: date)
                    let progress = liveTOTP.progress(at: date)
                    let isExpiring = remaining <= ClavigerMetrics.TOTP.expiringThresholdSec
                    ZStack {
                        Circle()
                            .stroke(.quaternary, lineWidth: ClavigerMetrics.QuickAccess.otpRingStroke)
                        Circle()
                            .trim(from: 0, to: progress)
                            .stroke(
                                isExpiring ? Color.orange : Color.accentColor,
                                style: StrokeStyle(lineWidth: ClavigerMetrics.QuickAccess.otpRingStroke, lineCap: .round)
                            )
                            .rotationEffect(.degrees(-90))
                    }
                    .frame(width: ClavigerMetrics.QuickAccess.otpRingSize, height: ClavigerMetrics.QuickAccess.otpRingSize)
                    Text(liveTOTP.formattedCode)
                        .font(ClavigerMetrics.Typography.quickAccessOTPFont)
                        .foregroundStyle(isExpiring ? .orange : .primary)
                        .lineLimit(1)
                        .clavigerLTRData()
                } else {
                    Image(systemName: item.reprompt ? "lock.shield" : "clock")
                        .font(ClavigerMetrics.Typography.captionCompactMedium)
                        .foregroundStyle(.secondary)
                    Text("OTP")
                        .font(ClavigerMetrics.Typography.captionCompactMedium)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                }
                Text("⌥⌘C")
                    .font(ClavigerMetrics.Typography.keycapFont)
                    .foregroundStyle(.tertiary)
                    .lineLimit(1)
            }
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, ClavigerMetrics.QuickAccess.actionPillPaddingH)
            .padding(.vertical, ClavigerMetrics.QuickAccess.actionPillPaddingV)
            .background(
                RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.control, style: .continuous)
                    .fill(Color.primary.opacity(ClavigerMetrics.Opacity.surfaceSubtle))
            )
            .overlay(
                RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.control, style: .continuous)
                    .strokeBorder(
                        Color.primary.opacity(ClavigerMetrics.Opacity.keycapBorder),
                        lineWidth: ClavigerMetrics.Stroke.hairline
                    )
            )
            .contentShape(RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.control, style: .continuous))
        }
        .buttonStyle(.plain)
        .fixedSize(horizontal: true, vertical: false)
        .help(liveTOTP.map { L10n("qa.copy_otp_value_fmt", $0.formattedCode) } ?? L10n("qa.copy_otp_shortcut"))
        .accessibilityIdentifier("quick-access-copy-otp")
    }

    private func keycap(_ text: String) -> some View {
        Text(text)
            .font(ClavigerMetrics.Typography.keycapFont)
            .foregroundStyle(.primary)
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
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
            .fixedSize(horizontal: true, vertical: false)
    }

    private func passkeySummaryText(_ passkey: PasskeySummary) -> String {
        if let account = passkey.userName ?? passkey.userDisplayName, !account.isEmpty {
            return "\(passkey.rpId) · \(account)"
        }
        return passkey.rpId
    }

    private func usernameOperation(for item: ItemSummary) -> ItemOperation {
        switch item.kind {
        case .login: .copy(field: "username")
        case .note: .copy(field: "notes")
        case .card: .copy(field: "number")
        case .identity: .copy(field: "email")
        case .sshKey: .copy(field: "publicKey")
        }
    }

    private func primaryOperation(for item: ItemSummary) -> ItemOperation {
        switch item.kind {
        case .login: .copy(field: "password")
        case .note: .copy(field: "notes")
        case .card: .copy(field: "number")
        case .identity: .copy(field: "email")
        case .sshKey: .copy(field: "privateKey")
        }
    }

    private func primaryLabel(for item: ItemSummary) -> String {
        if item.kind == .login && !item.reprompt {
            return L10n("common.fill")
        }
        return L10n("common.copy")
    }

    private func submitSelected(_ item: ItemSummary) {
        model.recordSearchUse(itemID: item.id, query: query)
        let isBrowserTarget = UniversalAutofillEngine.isKnownBrowser(bundleID: context.bundleID)
        if item.kind == .login && !item.reprompt {
            let authorizedURL = context.activeTabURL
            let browserRuleBlocked = isBrowserTarget && !item.uriRules.isEmpty && {
                guard let tabURL = authorizedURL else { return true }
                if UniversalAutofillEngine.strictOriginMatchScore(for: item, originURL: tabURL) > 0 {
                    return false
                }
                // When MV3 relayed an origin-only URL, allow Exact-rule logins whose origin matches
                // so QuickAccessPanel can verify the full live URL via Accessibility at delivery time.
                if context.urlSource == .extensionIPC {
                    let hasSameOriginExactRule = item.uriRules.contains { rule in
                        rule.match == 3 &&
                            (UniversalAutofillEngine.normalizeBrowserURL(rule.uri).map {
                                UniversalAutofillEngine.originsMatch($0, tabURL)
                            } ?? false)
                    }
                    if hasSameOriginExactRule {
                        return false
                    }
                }
                return true
            }()
            if browserRuleBlocked {
                copySelected(primaryOperation(for: item), autoPaste: false)
                return
            }
            Task {
                let resolved = await model.resolveLoginForAutofill(itemID: item.id)
                switch resolved {
                case .success(let payload):
                    onDismissAndAutofill(payload.username, payload.password, payload.totp, item, authorizedURL)
                case .failure(.repromptRequired):
                    copySelected(primaryOperation(for: item), autoPaste: !isBrowserTarget)
                case .failure:
                    copySelected(primaryOperation(for: item), autoPaste: !isBrowserTarget)
                }
            }
            return
        }
        // For reprompt-protected items (whose URI rules are redacted), fail closed to clipboard-only
        // on known browsers instead of auto-pasting without verifying saved URI rules.
        copySelected(primaryOperation(for: item), autoPaste: !(isBrowserTarget && item.reprompt))
    }

    private func verifyCopy(_ verification: VaultModel.Verification) {
        let label = pendingCopyLabelAfterVerify ?? VaultModel.copyLabel(for: verification.operation)
        model.authorize(repromptPassword, verification: verification) {
            if pendingAutoPasteAfterVerify {
                onDismissAndPaste(label)
            } else {
                onDismissWithCopyFeedback(label)
            }
            pendingAutoPasteAfterVerify = false
            pendingCopyLabelAfterVerify = nil
        }
    }

    private func copySelected(_ operation: ItemOperation, autoPaste: Bool = false) {
        guard let item = selectedItem else { return }
        let label = VaultModel.copyLabel(for: operation)
        pendingAutoPasteAfterVerify = autoPaste
        pendingCopyLabelAfterVerify = label
        Task {
            let copied = await model.performCopy(operation, item: item.id)
            if copied {
                pendingAutoPasteAfterVerify = false
                pendingCopyLabelAfterVerify = nil
                if autoPaste {
                    onDismissAndPaste(label)
                } else {
                    onDismissWithCopyFeedback(label)
                }
            }
        }
    }
}

private struct QuickAccessNativeTextField: NSViewRepresentable {
    @Binding var text: String
    let placeholder: String
    let role: QuickAccessFocusRole
    let isSecure: Bool
    let isBordered: Bool
    var fontSize: CGFloat? = nil
    var isEnabled: Bool = true
    var onTextChange: ((String) -> Void)? = nil
    let onSubmit: () -> Void
    let onCancel: () -> Void
    var onMoveUp: (() -> Void)? = nil
    var onMoveDown: (() -> Void)? = nil
    var onTab: (() -> Void)? = nil

    final class Coordinator: NSObject, NSTextFieldDelegate {
        var parent: QuickAccessNativeTextField

        init(parent: QuickAccessNativeTextField) {
            self.parent = parent
        }

        func controlTextDidChange(_ obj: Notification) {
            guard let field = obj.object as? NSTextField else { return }
            let value = field.stringValue
            if parent.text != value {
                parent.text = value
            }
            parent.onTextChange?(value)
            let synced = parent.text
            if field.stringValue != synced {
                field.stringValue = synced
            }
        }

        func control(_ control: NSControl, textView: NSTextView, doCommandBy commandSelector: Selector) -> Bool {
            switch commandSelector {
            case #selector(NSResponder.insertNewline(_:)):
                parent.onSubmit()
                return true
            case #selector(NSResponder.cancelOperation(_:)):
                parent.onCancel()
                return true
            case #selector(NSResponder.moveUp(_:)):
                if let onMoveUp = parent.onMoveUp {
                    onMoveUp()
                    return true
                }
                return false
            case #selector(NSResponder.moveDown(_:)):
                if let onMoveDown = parent.onMoveDown {
                    onMoveDown()
                    return true
                }
                return false
            case #selector(NSResponder.insertTab(_:)):
                if let onTab = parent.onTab {
                    onTab()
                    return true
                }
                return false
            default:
                return false
            }
        }
    }

    func makeCoordinator() -> Coordinator {
        Coordinator(parent: self)
    }

    func makeNSView(context: Context) -> NSTextField {
        let field: NSTextField = isSecure ? NSSecureTextField(frame: .zero) : NSTextField(frame: .zero)
        field.delegate = context.coordinator
        field.isEditable = true
        field.isSelectable = true
        field.usesSingleLineMode = true
        field.lineBreakMode = .byTruncatingTail
        field.cell?.isScrollable = true
        field.cell?.wraps = false
        field.setAccessibilityIdentifier(role.rawValue)
        if isBordered {
            field.isBordered = true
            field.isBezeled = true
            field.bezelStyle = .roundedBezel
            field.drawsBackground = true
        } else {
            field.isBordered = false
            field.isBezeled = false
            field.drawsBackground = false
            field.focusRingType = .none
        }
        if let fontSize {
            field.font = NSFont.systemFont(ofSize: fontSize)
        }
        field.placeholderString = placeholder
        field.isEnabled = isEnabled
        field.stringValue = text
        return field
    }

    func updateNSView(_ field: NSTextField, context: Context) {
        context.coordinator.parent = self
        if field.accessibilityIdentifier() != role.rawValue {
            field.setAccessibilityIdentifier(role.rawValue)
        }
        if field.placeholderString != placeholder {
            field.placeholderString = placeholder
        }
        if field.isEnabled != isEnabled {
            field.isEnabled = isEnabled
        }
        if field.stringValue != text {
            field.stringValue = text
        }
    }
}

private struct QuickAccessPanelSurfaceModifier: ViewModifier {
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency

    func body(content: Content) -> some View {
        let shape = RoundedRectangle(cornerRadius: ClavigerMetrics.Radius.panel, style: .continuous)
        if reduceTransparency {
            content
                .background(shape.fill(Color(nsColor: .windowBackgroundColor)))
                .overlay(
                    shape.strokeBorder(
                        Color.primary.opacity(ClavigerMetrics.Opacity.panelBorder),
                        lineWidth: ClavigerMetrics.Stroke.hairline
                    )
                )
        } else if #available(macOS 26, *) {
            content
                .background {
                    Color.clear
                        .glassEffect(
                            .regular.tint(Color(nsColor: .windowBackgroundColor).opacity(ClavigerMetrics.Opacity.glassTint)),
                            in: shape
                        )
                }
                .clipShape(shape)
        } else {
            content
                .background(shape.fill(.regularMaterial))
                .overlay(
                    shape.strokeBorder(
                        Color.primary.opacity(ClavigerMetrics.Opacity.panelBorder),
                        lineWidth: ClavigerMetrics.Stroke.hairline
                    )
                )
        }
    }
}
