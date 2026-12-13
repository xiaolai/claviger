#if canImport(AppKit)
import AppKit
import SwiftUI
#endif
import ClavigerCore
import Foundation
import Testing

private func appleSource(_ relativePath: String) throws -> String {
    let appleDir = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
    return try String(contentsOf: appleDir.appendingPathComponent(relativePath), encoding: .utf8)
}

#if canImport(AppKit)
@MainActor
@Test func quickAccessSelectedRowKeepsSingleLineKeycapWithLongURLSnippet() throws {
    let quickAccessSource = try appleSource("Claviger/QuickAccessView.swift")
    #expect(quickAccessSource.contains("private func keycap(_ text: String)"))
    #expect(!quickAccessSource.contains(#"keycap("⌘C")"#))
    #expect(!quickAccessSource.contains(#"keycap("⇧⌘C")"#))
    #expect(!quickAccessSource.contains(#"keycap("⌥⌘C")"#))
    #expect(quickAccessSource.contains(#"keycap("⏎")"#))
    #expect(quickAccessSource.contains(".contentMargins(.bottom, ClavigerMetrics.QuickAccess.scrollBottomMargin, for: .scrollContent)"))
    #expect(quickAccessSource.contains("ClavigerMetrics.QuickAccess.scrollBottomFadeHeight"))
    #expect(quickAccessSource.contains("@Environment(\\.accessibilityReduceMotion)"))
    #expect(quickAccessSource.contains("@Environment(\\.accessibilityReduceTransparency)"))

    let longSnippet = "URL: https://accounts.google.com/ServiceLoginAuth/v3/identifier?continue=https%3A%2F%2Fmail.google.com%2Fmail%2Fu%2F0%2F&flowName=GlifWebSignIn"
    #expect(longSnippet.count >= 120)

    let rowView = HStack(spacing: LayoutTestMetrics.spacingMD) {
        RoundedRectangle(cornerRadius: LayoutTestMetrics.controlRadius, style: .continuous)
            .fill(Color.blue.opacity(LayoutTestMetrics.badgeTintOpacity))
            .frame(width: LayoutTestMetrics.badgeSize, height: LayoutTestMetrics.badgeSize)
        VStack(alignment: .leading, spacing: LayoutTestMetrics.spacingXXS) {
            Text("Gmail-example-user-account@example.com")
                .font(.system(size: LayoutTestMetrics.rowTitleSize, weight: .medium))
                .lineLimit(1)
            Text("example-user-account@example.com")
                .font(.system(size: LayoutTestMetrics.rowSubtitleSize))
                .lineLimit(1)
            Text(longSnippet)
                .font(.system(size: LayoutTestMetrics.captionCompactSize))
                .lineLimit(1)
                .truncationMode(.middle)
        }
        Spacer(minLength: LayoutTestMetrics.spacingSM)
        HStack(spacing: LayoutTestMetrics.spacingXS) {
            Text("Fill")
                .font(.system(size: LayoutTestMetrics.captionCompactSize, weight: .medium))
                .lineLimit(1)
            Text("⏎")
                .font(.system(size: LayoutTestMetrics.keycapSize, weight: .medium, design: .rounded))
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
                .padding(.horizontal, LayoutTestMetrics.spacingTight)
                .padding(.vertical, LayoutTestMetrics.spacingXXS)
        }
        .fixedSize(horizontal: true, vertical: false)
        .layoutPriority(1)
    }
    .padding(.horizontal, LayoutTestMetrics.spacingMD)
    .padding(.vertical, LayoutTestMetrics.rowPaddingV)
    .frame(width: LayoutTestMetrics.rowWidth)

    let hosting = NSHostingView(rootView: rowView)
    let measured = hosting.fittingSize
    #expect(measured.width <= LayoutTestMetrics.panelWidth)
    #expect(measured.height <= 76, "Selected row height \(measured.height) exceeded single-line budget")

    let keycapHost = NSHostingView(
        rootView: Text("⌥⌘C")
            .font(.system(size: LayoutTestMetrics.keycapSize, weight: .medium, design: .rounded))
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, LayoutTestMetrics.spacingTight)
            .padding(.vertical, LayoutTestMetrics.spacingXXS)
    )
    #expect(keycapHost.fittingSize.height <= 22, "Keycap wrapped onto multiple lines: \(keycapHost.fittingSize.height)")
}

@MainActor
@Test func quickAccessFilterPillsStaySingleLineWithLongContextTitle() throws {
    let quickAccessSource = try appleSource("Claviger/QuickAccessView.swift")
    #expect(quickAccessSource.contains("L10n(\"qa.suggested_for_fmt\", suggestionLabel)"))
    #expect(quickAccessSource.contains(".truncationMode(.middle)"))

    let tabs = ["All", "Logins", "Notes", "Cards", "Identities", "Favorites"]
    let longTabTitle = "Sign in to Your Enterprise Organization Single Sign-On Portal — Multi-Factor Authentication Required (accounts.enterprise.example.com)"

    let strip = HStack(spacing: LayoutTestMetrics.spacingXS) {
        ForEach(tabs, id: \.self) { tab in
            Text(tab)
                .font(.system(size: LayoutTestMetrics.chipSize, weight: tab == "All" ? .medium : .regular))
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
                .padding(.horizontal, LayoutTestMetrics.chipPaddingH)
                .padding(.vertical, LayoutTestMetrics.spacingXS)
                .layoutPriority(1)
        }
        Spacer(minLength: LayoutTestMetrics.spacingSM)
        HStack(spacing: LayoutTestMetrics.spacingXS) {
            Image(systemName: "sparkles")
                .fixedSize()
            Text("Suggested for \(longTabTitle)")
                .lineLimit(1)
                .truncationMode(.middle)
        }
        .font(.system(size: LayoutTestMetrics.captionCompactSize))
        .padding(.horizontal, LayoutTestMetrics.spacingSM)
        .padding(.vertical, LayoutTestMetrics.spacingXXS)
    }
    .padding(.horizontal, LayoutTestMetrics.sectionPaddingH)
    .padding(.vertical, LayoutTestMetrics.spacingSM)
    .frame(width: LayoutTestMetrics.panelWidth)

    let hosting = NSHostingView(rootView: strip)
    let size = hosting.fittingSize
    #expect(size.width <= LayoutTestMetrics.panelWidth)
    #expect(size.height <= 42, "Filter strip wrapped onto multiple lines: \(size.height)")
}

@MainActor
@Test func quickAccessLockedPanelFitsWorstCaseLocalVaultWithPINAndTwoLineAlert() throws {
    let metricsSource = try appleSource("Claviger/ClavigerMetrics.swift")
    #expect(metricsSource.contains("static let panel: CGFloat = 20"))
    #expect(metricsSource.contains("static let row: CGFloat = 12"))
    #expect(metricsSource.contains("static let control: CGFloat = 8"))
    #expect(metricsSource.contains("static let keycap: CGFloat = 6"))
    #expect(metricsSource.contains("static let lockedHeightWithPIN: CGFloat = 304"))

    let vaultWindowSource = try appleSource("Claviger/VaultWindow.swift")
    #expect(vaultWindowSource.contains("Label(kf.lastPathComponent, systemImage: \"checkmark.shield\")"))

    let lockedWorstCase = VStack(alignment: .leading, spacing: LayoutTestMetrics.spacingMD) {
        HStack(spacing: LayoutTestMetrics.spacingMD) {
            Color.clear.frame(width: LayoutTestMetrics.badgeSize, height: LayoutTestMetrics.badgeSize)
            VStack(alignment: .leading, spacing: LayoutTestMetrics.spacingXXS) {
                Text("Claviger Quick Access").font(.headline)
                Text("Unlock to search your vault").font(.caption)
            }
            Spacer()
            Button("Touch ID") {}
        }
        HStack(spacing: LayoutTestMetrics.spacingSM) {
            Button("Use Keyfile…") {}
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
            Text("my-very-long-backup-vault-master-keyfile-2026-production.keyx")
                .lineLimit(1)
                .truncationMode(.middle)
            Button("Remove") {}
                .lineLimit(1)
                .fixedSize(horizontal: true, vertical: false)
        }
        HStack(spacing: LayoutTestMetrics.spacingSM) {
            TextField("Enter 6-digit PIN", text: .constant("")).frame(height: LayoutTestMetrics.nativeFieldHeight)
            Button("Unlock with PIN") {}
        }
        HStack(spacing: LayoutTestMetrics.spacingSM) {
            TextField("Master password", text: .constant("")).frame(height: LayoutTestMetrics.nativeFieldHeight)
            Button("Unlock") {}
        }
        Label("Incorrect master password or keyfile. Verify your vault keyfile selection and try unlocking again.", systemImage: "exclamationmark.circle")
            .font(.caption)
            .lineLimit(2)
        Spacer(minLength: LayoutTestMetrics.spacingNone)
        Text("Esc Close")
            .font(.caption2)
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
    }
    .padding(LayoutTestMetrics.lockedPadding)
    .frame(width: LayoutTestMetrics.panelWidth)

    let hosting = NSHostingView(rootView: lockedWorstCase)
    let neededHeight = hosting.fittingSize.height
    #expect(neededHeight <= 304, "Locked panel worst-case height \(neededHeight) exceeds lockedHeightWithPIN (304pt)")
}
#endif

@Test func inspectorAndPeekRenderPasskeysAndIconHasDistinctOpticalPlates() throws {
    let passkey = PasskeySummary(
        credentialId: "cred-1",
        rpId: "github.com",
        userName: "octocat",
        userDisplayName: "The Octocat",
        creationDate: Date(timeIntervalSince1970: 1_700_000_000)
    )
    let summary = ItemSummary(
        id: UUID(),
        name: "GitHub",
        kind: .login,
        favorite: true,
        folderID: nil,
        reprompt: false,
        collectionIDs: [],
        subtitle: "octocat",
        host: "github.com",
        hasTOTP: true
    )
    let detail = ItemDetail(summary: summary, fields: [], hasTOTP: true, attachments: [], passkeys: [passkey])
    #expect(detail.passkeys.count == 1)
    #expect(detail.passkeys[0].rpId == "github.com")
    #expect(detail.passkeys[0].userName == "octocat")

    let vaultWindowSource = try appleSource("Claviger/VaultWindow.swift")
    #expect(vaultWindowSource.contains("if !detail.passkeys.isEmpty"))
    #expect(vaultWindowSource.contains(#"InspectorSectionCard(title: L10n("item.section.passkeys"))"#))
    #expect(vaultWindowSource.contains("InspectorPasskeyRow"))

    let quickAccessSource = try appleSource("Claviger/QuickAccessView.swift")
    #expect(quickAccessSource.contains("!peek.passkeys.isEmpty"))

    let providerSource = try appleSource("CredentialProvider/ProviderViewController.swift")
    #expect(providerSource.contains("secondaryUnlockRow"))
    #expect(providerSource.contains("primaryActionRow"))

    let iconJSON = try appleSource("Support/Claviger.icon/icon.json")
    #expect(iconJSON.contains("0.15000,0.36000,0.64000,1.00000"))
    #expect(iconJSON.contains("0.08000,0.19000,0.34000,1.00000"))
    #expect(!iconJSON.localizedCaseInsensitiveContains("bezel"))
}

@Test func copyFeedbackAndEditorSheetLifecycleHygiene() throws {
    let vaultModelSource = try appleSource("Claviger/VaultModel.swift")
    #expect(!vaultModelSource.contains(#"let subject = label ?? "Copied""#))
    #expect(vaultModelSource.contains("static func copyFeedback(label: String?, clearAfter seconds: Int)"))

    let vaultWindowSource = try appleSource("Claviger/VaultWindow.swift")
    #expect(vaultWindowSource.contains("defer { saving = false }"))
    #expect(vaultWindowSource.contains("if let draft, !savedSuccessfully"))
    #expect(vaultWindowSource.contains("if let alert = model.alert"))

    let transportSource = try appleSource("ClavigerCore/Transport.swift")
    #expect(transportSource.contains("func performSend("))
    #expect(transportSource.contains("try await performSend("))
}

@Test func macOSAppIconBundleAndCacheHygiene() throws {
    let repoDir = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()

    let keyholeSVG = try appleSource("Support/Claviger.icon/Assets/keyhole.svg")
    #expect(keyholeSVG.contains(#"viewBox="0 0 1024 1024""#))

    let providerSpec = try appleSource("CredentialProvider/project.yml")
    #expect(providerSpec.contains("Claviger.icon"))
    #expect(providerSpec.contains("ASSETCATALOG_COMPILER_APPICON_NAME: Claviger"))

    let buildScript = try String(contentsOf: repoDir.appendingPathComponent("scripts/build-native-app.sh"), encoding: .utf8)
    #expect(buildScript.contains(#"rm -rf "$app""#))
    #expect(buildScript.contains("--target-device mac"))
    #expect(buildScript.contains(#"touch "$app""#))

    let deployExample = try String(contentsOf: repoDir.appendingPathComponent("scripts/deploy-personal.example.sh"), encoding: .utf8)
    #expect(deployExample.contains("touch /Applications/Claviger.app"))
    #expect(deployExample.contains("lsregister -f /Applications/Claviger.app"))
}
