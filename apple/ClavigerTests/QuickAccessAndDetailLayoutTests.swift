#if canImport(AppKit)
import AppKit
import SwiftUI
#endif
import ClavigerCore
import Foundation
import Testing

@Test func mainWindowDetailPinsUsernamePasswordAndOTPTogetherAtTop() {
    let summary = ItemSummary(
        id: UUID(),
        name: "GitHub",
        kind: .login,
        favorite: true,
        folderID: nil,
        reprompt: false,
        collectionIDs: [],
        subtitle: "caesar@example.com",
        host: "github.com",
        hasTOTP: true,
        hasPassword: true
    )

    // Deliberately scramble incoming field order (Website, Notes, custom fields before Username/Password)
    // to prove the top-3 ordering is deterministic and never alphabetical or buried below custom fields.
    let detail = ItemDetail(
        summary: summary,
        fields: [
            ItemField(id: "uri-0", label: "Website", value: "https://github.com", secret: false),
            ItemField(id: "custom-0", label: "signIn", value: "sso", secret: false),
            ItemField(id: "notes", label: "Notes", value: "Primary engineering account", secret: false),
            ItemField(id: "custom-1", label: "backup-codes", value: nil, secret: true),
            ItemField(id: "password", label: "Password", value: nil, secret: true),
            ItemField(id: "username", label: "Username", value: "caesar@example.com", secret: false),
            ItemField(id: "custom-2", label: "App Passwords", value: "cli-token", secret: false),
        ],
        hasTOTP: true,
        attachments: []
    )

    let ordered = InspectorDetailLayout.orderedRows(for: detail)
    #expect(ordered.map(\.id) == [
        "username",
        "password",
        "totp",
        "uri-0",
        "custom-0",
        "notes",
        "custom-1",
        "custom-2",
    ])
}

@Test func mainWindowDetailHandlesPartialLoginAndNonLoginItems() {
    let loginNoPassword = ItemSummary(
        id: UUID(),
        name: "Passkey Login",
        kind: .login,
        favorite: false,
        folderID: nil,
        reprompt: false,
        collectionIDs: [],
        subtitle: "user@example.com",
        host: "example.com",
        hasTOTP: true,
        hasPassword: false
    )
    let partialDetail = ItemDetail(
        summary: loginNoPassword,
        fields: [
            ItemField(id: "uri-0", label: "Website", value: "https://example.com", secret: false),
            ItemField(id: "username", label: "Username", value: "user@example.com", secret: false),
        ],
        hasTOTP: true,
        attachments: []
    )
    #expect(InspectorDetailLayout.orderedRows(for: partialDetail).map(\.id) == [
        "username",
        "totp",
        "uri-0",
    ])

    let cardSummary = ItemSummary(
        id: UUID(),
        name: "Corporate Visa",
        kind: .card,
        favorite: false,
        folderID: nil,
        reprompt: false,
        collectionIDs: []
    )
    let cardDetail = ItemDetail(
        summary: cardSummary,
        fields: [
            ItemField(id: "cardholderName", label: "Cardholder", value: "Caesar", secret: false),
            ItemField(id: "number", label: "Number", value: nil, secret: true),
        ],
        hasTOTP: false,
        attachments: []
    )
    #expect(InspectorDetailLayout.orderedRows(for: cardDetail).map(\.id) == [
        "cardholderName",
        "number",
    ])
}

@Test func quickAccessSelectedActionsExposeUserPassLiveOTPFillAndOpen() {
    let summary = ItemSummary(
        id: UUID(),
        name: "Cloudflare",
        kind: .login,
        favorite: true,
        folderID: nil,
        reprompt: false,
        collectionIDs: [],
        subtitle: "ops@example.com",
        host: "dash.cloudflare.com",
        hasTOTP: true,
        hasPassword: true
    )
    let detail = ItemDetail(
        summary: summary,
        fields: [
            ItemField(id: "username", label: "Username", value: "ops@example.com", secret: false),
            ItemField(id: "password", label: "Password", value: nil, secret: true),
        ],
        hasTOTP: true,
        attachments: []
    )
    let live = QuickAccessLiveTOTP(code: "482913", period: 30)

    let actions = QuickAccessSelectedActions.resolve(for: summary, detail: detail, liveTOTP: live)
    #expect(actions.showsCopyUsername == true)
    #expect(actions.showsCopyPassword == true)
    #expect(actions.showsCopyOTP == true)
    #expect(actions.showsFill == true)
    #expect(actions.primaryActionLabel == "Fill")
    #expect(actions.showsOpenInClaviger == true)
    #expect(actions.liveTOTP == live)
    #expect(actions.liveTOTP?.formattedCode == "482 913")

    // Fail-closed invariant: reprompt-protected logins must never expose a live TOTP code in Quick Access.
    let repromptSummary = ItemSummary(
        id: UUID(),
        name: "Production Root",
        kind: .login,
        favorite: false,
        folderID: nil,
        reprompt: true,
        collectionIDs: [],
        subtitle: "root",
        host: "prod.example.com",
        hasTOTP: true,
        hasPassword: true
    )
    let repromptActions = QuickAccessSelectedActions.resolve(for: repromptSummary, detail: nil, liveTOTP: live)
    #expect(repromptActions.showsCopyUsername == true)
    #expect(repromptActions.showsCopyPassword == true)
    #expect(repromptActions.showsCopyOTP == true)
    #expect(repromptActions.showsFill == false)
    #expect(repromptActions.primaryActionLabel == "Copy")
    #expect(repromptActions.showsOpenInClaviger == true)
    #expect(repromptActions.liveTOTP == nil)

    // Login with username only (passkey-only, no password, no TOTP)
    let passkeyOnly = ItemSummary(
        id: UUID(),
        name: "Apple ID",
        kind: .login,
        favorite: false,
        folderID: nil,
        reprompt: false,
        collectionIDs: [],
        subtitle: "user@icloud.com",
        host: "icloud.com",
        hasTOTP: false,
        hasPassword: false
    )
    let passkeyActions = QuickAccessSelectedActions.resolve(for: passkeyOnly, detail: nil, liveTOTP: nil)
    #expect(passkeyActions.showsCopyUsername == true)
    #expect(passkeyActions.showsCopyPassword == false)
    #expect(passkeyActions.showsCopyOTP == false)
    #expect(passkeyActions.showsOpenInClaviger == true)

    // Non-login card exposes Copy Card + Open in Claviger
    let card = ItemSummary(
        id: UUID(),
        name: "Amex",
        kind: .card,
        favorite: false,
        folderID: nil,
        reprompt: false,
        collectionIDs: []
    )
    let cardActions = QuickAccessSelectedActions.resolve(for: card, detail: nil, liveTOTP: nil)
    #expect(cardActions.showsCopyUsername == false)
    #expect(cardActions.showsCopyPassword == false)
    #expect(cardActions.nonLoginCopyLabel == "Card")
    #expect(cardActions.showsOpenInClaviger == true)
}

@Test func quickAccessLiveTOTPFormatsAndCountsDownDeterministically() {
    let sixDigit = QuickAccessLiveTOTP(code: "094217", period: 30)
    #expect(sixDigit.formattedCode == "094 217")
    #expect(sixDigit.remainingSeconds(at: Date(timeIntervalSince1970: 0)) == 30)
    #expect(sixDigit.remainingSeconds(at: Date(timeIntervalSince1970: 25)) == 5)
    #expect(abs(sixDigit.progress(at: Date(timeIntervalSince1970: 15)) - 0.5) < 0.001)

    let eightDigit = QuickAccessLiveTOTP(code: "12345678", period: 60)
    #expect(eightDigit.formattedCode == "1234 5678")
    #expect(eightDigit.remainingSeconds(at: Date(timeIntervalSince1970: 10)) == 50)
}

#if canImport(AppKit)
@MainActor
@Test func quickAccessActionBarFitsSingleLineWithinPanelWidth() {
    let pill = { (title: String, shortcut: String) in
        HStack(spacing: LayoutTestMetrics.spacingXS) {
            Text(title)
                .font(.system(size: LayoutTestMetrics.captionCompactSize, weight: .medium))
                .lineLimit(1)
            Text(shortcut)
                .font(.system(size: LayoutTestMetrics.keycapSize, weight: .medium, design: .rounded))
                .lineLimit(1)
        }
        .fixedSize(horizontal: true, vertical: false)
        .padding(.horizontal, LayoutTestMetrics.spacingSM)
        .padding(.vertical, LayoutTestMetrics.spacingXS)
    }

    let actionBar = HStack(spacing: LayoutTestMetrics.spacingTight) {
        pill("User", "⌘C")
        pill("Pass", "⇧⌘C")
        pill("482 913", "⌥⌘C")
        Spacer(minLength: LayoutTestMetrics.spacingXS)
        pill("Open in Claviger", "⌘O")
    }
    .padding(.horizontal, LayoutTestMetrics.sectionPaddingH)
    .padding(.vertical, LayoutTestMetrics.spacingSM)
    .frame(width: LayoutTestMetrics.panelWidth)

    let hosting = NSHostingView(rootView: actionBar)
    let size = hosting.fittingSize
    #expect(size.width <= LayoutTestMetrics.panelWidth, "Action bar width \(size.width) exceeded panel width \(LayoutTestMetrics.panelWidth)")
    #expect(size.height <= 42, "Action bar wrapped onto multiple lines: \(size.height)")
}
#endif
