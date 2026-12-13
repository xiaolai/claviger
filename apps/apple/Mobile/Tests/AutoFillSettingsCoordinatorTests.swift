import Foundation
import XCTest
@testable import ClavigerMobileIndexing

private enum MockSettingsError: Error {
    case unavailable
}

private actor MockAutoFillSettingsOpener: AutoFillSettingsOpening {
    var primaryError: Error?
    var fallbackResult: Bool
    private(set) var primaryCallCount = 0
    private(set) var fallbackURLs: [URL] = []

    init(primaryError: Error? = nil, fallbackResult: Bool = true) {
        self.primaryError = primaryError
        self.fallbackResult = fallbackResult
    }

    func openCredentialProviderAppSettings() async throws {
        primaryCallCount += 1
        if let primaryError {
            throw primaryError
        }
    }

    @MainActor
    func openFallbackSettingsURL(_ url: URL) async -> Bool {
        await recordFallback(url)
    }

    private func recordFallback(_ url: URL) -> Bool {
        fallbackURLs.append(url)
        return fallbackResult
    }
}

private actor MockAutoFillStore: CredentialIdentityStoreClient {
    var enabled: Bool

    init(enabled: Bool) {
        self.enabled = enabled
    }

    func setEnabled(_ value: Bool) {
        enabled = value
    }

    func isStoreEnabled() async -> Bool {
        enabled
    }

    func replaceIdentities(_ records: [IndexedCredentialIdentity]) async throws {}

    func replaceIdentities(
        passwords: [IndexedCredentialIdentity],
        passkeys: [IndexedPasskeyIdentity]
    ) async throws {}

    func removeAllIdentities() async throws {}
}

final class AutoFillSettingsCoordinatorTests: XCTestCase {
    func testPrimaryOpenSucceedsWithoutInvokingFallback() async {
        let opener = MockAutoFillSettingsOpener(primaryError: nil, fallbackResult: true)

        let outcome = await AutoFillSettingsCoordinator.openAutoFillSettings(
            using: opener,
            fallbackURLString: "app-settings:"
        )

        XCTAssertEqual(outcome, .openedCredentialProviderSettings)
        let primaryCount = await opener.primaryCallCount
        let fallbackURLs = await opener.fallbackURLs
        XCTAssertEqual(primaryCount, 1)
        XCTAssertTrue(fallbackURLs.isEmpty)
    }

    func testPrimaryFailureFallsBackToAppSettingsURL() async {
        let opener = MockAutoFillSettingsOpener(
            primaryError: MockSettingsError.unavailable,
            fallbackResult: true
        )

        let outcome = await AutoFillSettingsCoordinator.openAutoFillSettings(
            using: opener,
            fallbackURLString: "app-settings:"
        )

        XCTAssertEqual(outcome, .openedAppSettingsFallback)
        let primaryCount = await opener.primaryCallCount
        let fallbackURLs = await opener.fallbackURLs
        XCTAssertEqual(primaryCount, 1)
        XCTAssertEqual(fallbackURLs.map(\.absoluteString), ["app-settings:"])
    }

    func testPrimaryAndFallbackFailureReturnsGuidanceMessage() async {
        let opener = MockAutoFillSettingsOpener(
            primaryError: MockSettingsError.unavailable,
            fallbackResult: false
        )

        let outcome = await AutoFillSettingsCoordinator.openAutoFillSettings(
            using: opener,
            fallbackURLString: "app-settings:"
        )

        XCTAssertEqual(outcome, .failed(AutoFillSettingsCoordinator.manualSetupGuidance))
        let primaryCount = await opener.primaryCallCount
        let fallbackURLs = await opener.fallbackURLs
        XCTAssertEqual(primaryCount, 1)
        XCTAssertEqual(fallbackURLs.map(\.absoluteString), ["app-settings:"])
    }

    func testEmptyFallbackURLReturnsGuidanceWhenPrimaryFails() async {
        let opener = MockAutoFillSettingsOpener(
            primaryError: MockSettingsError.unavailable,
            fallbackResult: true
        )

        let outcome = await AutoFillSettingsCoordinator.openAutoFillSettings(
            using: opener,
            fallbackURLString: ""
        )

        XCTAssertEqual(outcome, .failed(AutoFillSettingsCoordinator.manualSetupGuidance))
        let fallbackURLs = await opener.fallbackURLs
        XCTAssertTrue(fallbackURLs.isEmpty)
    }

    func testRefreshStatusReflectsStoreStateTransitions() async {
        let store = MockAutoFillStore(enabled: false)
        let initiallyEnabled = await AutoFillSettingsCoordinator.refreshStatus(using: store)
        XCTAssertFalse(initiallyEnabled)

        await store.setEnabled(true)
        let enabledAfterSettings = await AutoFillSettingsCoordinator.refreshStatus(using: store)
        XCTAssertTrue(enabledAfterSettings)

        await store.setEnabled(false)
        let disabledAfterToggleOff = await AutoFillSettingsCoordinator.refreshStatus(using: store)
        XCTAssertFalse(disabledAfterToggleOff)
    }
}
