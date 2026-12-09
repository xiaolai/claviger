import Foundation
import Testing
@testable import ClavigerCore

@Test func vaultNotificationTriggersSyncOnlyForVaultChanges() {
    func framed(_ kind: UInt8, context: [UInt8] = [0xc0]) -> Data {
        let envelope: [UInt8] = [0x95, 0x01, 0x80, 0xc0, 0xae] + Array("ReceiveMessage".utf8)
        let invocation = envelope + [0x91, 0x83, 0xa9] + Array("ContextId".utf8)
        let body = invocation + context + [0xa4] + Array("Type".utf8) + [kind]
            + [0xa7] + Array("Payload".utf8) + [0x80]
        return Data([UInt8(body.count)] + body)
    }

    #expect(VaultNotifications.isRefreshHint(framed(1)))
    #expect(VaultNotifications.isRefreshHint(framed(11, context: [0xd9, 36] +
        Array("12345678-1234-1234-1234-123456789012".utf8))))
    #expect(!VaultNotifications.isRefreshHint(framed(12)))
    #expect(!VaultNotifications.isRefreshHint(Data(framed(1).dropLast())))
    #expect(!VaultNotifications.isRefreshHint(Data([0xff, 0xff, 0xff])))
    #expect(VaultNotifications.isRefreshHint(Data([2, 0x91, 6]) + framed(0)))
}
