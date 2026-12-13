import AuthenticationServices
import Foundation
#if os(iOS)
import UIKit
#endif

/// Outcome of attempting to open iOS System AutoFill settings.
public enum AutoFillSettingsOpenOutcome: Equatable, Sendable {
    case openedCredentialProviderSettings
    case openedAppSettingsFallback
    case failed(String)
}

/// Abstraction over system AutoFill settings navigation for unit testing.
public protocol AutoFillSettingsOpening: Sendable {
    func openCredentialProviderAppSettings() async throws
    @MainActor func openFallbackSettingsURL(_ url: URL) async -> Bool
}

/// Coordinates opening System AutoFill settings and refreshing provider enablement state.
public enum AutoFillSettingsCoordinator {
    public static var manualSetupGuidance: String {
        #if os(iOS)
        if #available(iOS 18.0, *) {
            return "Open Settings → General → AutoFill & Passwords, turn on AutoFill Passwords and Passkeys, and enable Claviger."
        } else {
            return "Open Settings → Passwords → Password Options, turn on AutoFill Passwords and Passkeys, and enable Claviger."
        }
        #else
        return "Open Settings → General → AutoFill & Passwords, turn on AutoFill Passwords and Passkeys, and enable Claviger."
        #endif
    }

    public static var settingsFooterText: String {
        #if os(iOS)
        if #available(iOS 18.0, *) {
            return "Open Settings → General → AutoFill & Passwords, turn on AutoFill Passwords and Passkeys, and enable Claviger to fill passwords, passkeys, and verification codes in Safari and apps."
        } else {
            return "Open Settings → Passwords → Password Options, turn on AutoFill Passwords and Passkeys, and enable Claviger to fill passwords and passkeys in Safari and apps."
        }
        #else
        return "Open Settings → General → AutoFill & Passwords, turn on AutoFill Passwords and Passkeys, and enable Claviger to fill passwords, passkeys, and verification codes in Safari and apps."
        #endif
    }

    public static func openAutoFillSettings(
        using opener: any AutoFillSettingsOpening,
        fallbackURLString: String?
    ) async -> AutoFillSettingsOpenOutcome {
        do {
            try await opener.openCredentialProviderAppSettings()
            return .openedCredentialProviderSettings
        } catch {
            if let fallbackURLString,
               !fallbackURLString.isEmpty,
               let fallbackURL = URL(string: fallbackURLString),
               await opener.openFallbackSettingsURL(fallbackURL) {
                return .openedAppSettingsFallback
            }
            return .failed(manualSetupGuidance)
        }
    }

    public static func refreshStatus(using store: any CredentialIdentityStoreClient) async -> Bool {
        await store.isStoreEnabled()
    }
}

#if os(iOS)
/// Production settings opener using Apple's `ASSettingsHelper` with `UIApplication.openSettingsURLString` fallback.
public struct SystemAutoFillSettingsOpener: AutoFillSettingsOpening {
    public init() {}

    public func openCredentialProviderAppSettings() async throws {
        try await ASSettingsHelper.openCredentialProviderAppSettings()
    }

    @MainActor
    public func openFallbackSettingsURL(_ url: URL) async -> Bool {
        await withCheckedContinuation { continuation in
            UIApplication.shared.open(url, options: [:]) { opened in
                continuation.resume(returning: opened)
            }
        }
    }
}
#endif
