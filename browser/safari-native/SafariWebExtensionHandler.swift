import SafariServices

final class SafariWebExtensionHandler: NSObject, NSExtensionRequestHandling {
    func beginRequest(with context: NSExtensionContext) {
        guard let input = context.inputItems.first as? NSExtensionItem,
              let message = input.userInfo?[SFExtensionMessageKey],
              let url = Bundle(for: Self.self).url(forResource: "claviger-transport", withExtension: "json"),
              let config = try? Data(contentsOf: url),
              let transport = try? SafariVaultTransport(configuration: config) else {
            reply(["failed": true], to: context)
            return
        }
        if let recovery = message as? [String: Any],
           let type = recovery["type"] as? String,
           SafariVaultTransport.RecoveryKind(rawValue: type) != nil {
            do {
                let directory = try FileManager.default.url(for: .applicationSupportDirectory, in: .userDomainMask,
                                                           appropriateFor: nil, create: true)
                reply(try transport.recover(recovery, applicationSupport: directory), to: context)
            } catch {
                reply(["failed": true], to: context)
            }
            return
        }
        guard let request = try? transport.makeRequest(message) else {
            reply(["failed": true], to: context)
            return
        }
        Task {
            reply(await transport.handle(request), to: context)
        }
    }

    private func reply(_ result: [String: Any], to context: NSExtensionContext) {
        let item = NSExtensionItem()
        item.userInfo = [SFExtensionMessageKey: result]
        context.completeRequest(returningItems: [item])
    }
}
