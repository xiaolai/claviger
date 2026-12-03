import Foundation

enum VaultNotifications {
    private static let invocation = Data(
        [0x95, 0x01, 0x80, 0xc0, 0xae] + Array("ReceiveMessage".utf8) +
        [0x91, 0x83, 0xa9] + Array("ContextId".utf8)
    )
    private static let typeKey = Data([0xa4] + Array("Type".utf8))
    private static let maxMessage = 64 * 1024

    static func isRefreshHint(_ bytes: Data) -> Bool {
        guard !bytes.isEmpty, bytes.count <= maxMessage else { return false }
        let data = Array(bytes)
        var frame = 0
        while frame < data.count {
            var length = 0
            var prefixLength = 0
            for segment in 0..<3 {
                let index = frame + segment
                guard index < data.count else { return false }
                let value = data[index]
                length |= Int(value & 0x7f) << (segment * 7)
                if value < 0x80 {
                    prefixLength = segment + 1
                    break
                }
            }
            guard prefixLength > 0, length > 0 else { return false }
            let first = frame + prefixLength
            let last = first + length
            guard last <= data.count else { return false }
            if isVaultInvocation(data[first..<last]) { return true }
            frame = last
        }
        return false
    }

    private static func isVaultInvocation(_ frame: ArraySlice<UInt8>) -> Bool {
        guard frame.starts(with: invocation) else { return false }
        let arguments = frame.dropFirst(invocation.count)
        guard let context = arguments.first else { return false }
        let offset: Int
        switch context {
        case 0xc0:
            offset = 1
        case 0xa0...0xbf:
            offset = 1 + Int(context & 0x1f)
        case 0xd9:
            guard let size = arguments.dropFirst().first, size == 36 else { return false }
            offset = 2 + Int(size)
        default:
            return false
        }
        let type = arguments.dropFirst(offset)
        guard type.starts(with: typeKey), let code = type.dropFirst(typeKey.count).first else { return false }
        // A notification never contributes data to the vault. The authenticated sync validates the snapshot.
        return (0...8).contains(code) || code == 10 || code == 11
    }

    static func wait(using socket: URLSessionWebSocketTask) async throws {
        socket.maximumMessageSize = maxMessage
        socket.resume()
        try await withTaskCancellationHandler {
            defer { socket.cancel(with: .goingAway, reason: nil) }
            try Task.checkCancellation()
            try await socket.send(.string("{\"protocol\":\"messagepack\",\"version\":1}\u{001e}"))
            while !Task.isCancelled {
                let message = try await socket.receive()
                if case .data(let bytes) = message, isRefreshHint(bytes) { return }
            }
            try Task.checkCancellation()
        } onCancel: {
            socket.cancel(with: .goingAway, reason: nil)
        }
    }
}
