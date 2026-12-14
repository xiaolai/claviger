import ClavigerCore
import Foundation
import LocalAuthentication

@MainActor
final class BiometricCLIBridge {
    static let shared = BiometricCLIBridge()

    private let server = BiometricCLIAgentServer()
    private var delegateAdapter: DelegateAdapter?
    private weak var model: VaultModel?
    private(set) var started = false

    var socketPath: String { server.socketPath }
    var isRunning: Bool { server.isRunning }

    func start(model: VaultModel) {
        self.model = model
        guard !started else { return }
        let adapter = DelegateAdapter(bridge: self)
        self.delegateAdapter = adapter
        do {
            try server.start(delegate: adapter)
            started = true
        } catch {
            self.delegateAdapter = nil
            // Non-fatal: desktop vault continues running even if socket path is unavailable.
        }
    }

    func stop() {
        server.stop()
        delegateAdapter = nil
        started = false
    }

    func revokeAllGrants() {
        server.revokeAllGrants()
    }

    fileprivate func isVaultUnlocked() -> Bool {
        model?.phase == .open
    }

    fileprivate func authorizeBiometric(reason: String) async -> Bool {
        let context = LAContext()
        var authError: NSError?
        let policy: LAPolicy = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError)
            ? .deviceOwnerAuthenticationWithBiometrics
            : .deviceOwnerAuthentication
        guard context.canEvaluatePolicy(policy, error: &authError) else {
            return false
        }
        return await withCheckedContinuation { continuation in
            context.evaluatePolicy(policy, localizedReason: reason) { success, _ in
                continuation.resume(returning: success)
            }
        }
    }

    fileprivate func listCLIItems() async -> Result<[BiometricCLIItemSummary], BiometricCLIError> {
        guard let model, model.phase == .open else { return .failure(.locked) }
        return await model.listCLIItemsForBridge()
    }

    fileprivate func getCLIItem(query: String, field: String?) async -> Result<BiometricCLIValue, BiometricCLIError> {
        guard let model, model.phase == .open else { return .failure(.locked) }
        return await model.getCLIItemForBridge(query: query, field: field)
    }

    fileprivate func totpForCLIItem(itemID: UUID) async -> Result<BiometricCLITOTPResult, BiometricCLIError> {
        guard let model, model.phase == .open else { return .failure(.locked) }
        return await model.totpForCLIItemBridge(itemID: itemID)
    }
}

private final class DelegateAdapter: BiometricCLIAgentDelegate, @unchecked Sendable {
    private weak var bridge: BiometricCLIBridge?

    init(bridge: BiometricCLIBridge) {
        self.bridge = bridge
    }

    func authorizeBiometricGrant(reason: String) async -> Bool {
        guard let bridge else { return false }
        return await bridge.authorizeBiometric(reason: reason)
    }

    func isVaultUnlocked() async -> Bool {
        guard let bridge else { return false }
        return await MainActor.run { bridge.isVaultUnlocked() }
    }

    func listCLIItems() async -> Result<[BiometricCLIItemSummary], BiometricCLIError> {
        guard let bridge else { return .failure(.locked) }
        return await bridge.listCLIItems()
    }

    func getCLIItem(query: String, field: String?) async -> Result<BiometricCLIValue, BiometricCLIError> {
        guard let bridge else { return .failure(.locked) }
        return await bridge.getCLIItem(query: query, field: field)
    }

    func totpForCLIItem(itemID: UUID) async -> Result<BiometricCLITOTPResult, BiometricCLIError> {
        guard let bridge else { return .failure(.locked) }
        return await bridge.totpForCLIItem(itemID: itemID)
    }
}
