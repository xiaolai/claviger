import Foundation

@main
struct SafariAttachmentBrokerTest {
    enum Failure: Error { case requestPolicy, recoveryStore }

    static func main() throws {
        let origin = "https://fixture.claviger.invalid:19455"
        let id = "00112233-4455-4677-8899-aabbccddeeff"
        let attachment = String(repeating: "e", count: 20)
        let route = "/api/ciphers/\(id)/claviger-attachments-v1"
        let iv = Data(repeating: 0, count: 16).base64EncodedString()
        let mac = Data(repeating: 1, count: 32).base64EncodedString()
        let encrypted = "2.\(iv)|\(iv)|\(mac)"
        let ciphertext = Data([2] + Array(repeating: 7, count: 64))
        let digest = String(repeating: "a", count: 64)
        let request: [String: Any] = [
            "revision": digest, "encryptedByKeyId": NSNull(),
            "operation": "e3bcce01-d805-4a11-8158-6be413a04f54",
        ]

        func broker(_ enabled: Bool, creates: Bool = false, passkeys: Bool = false) throws -> SafariVaultTransport {
            try SafariVaultTransport(configuration: JSONSerialization.data(withJSONObject: [
                "origin": origin, "routes": ["GET": ["/api/config"]],
                "conditionalWrites": true, "attachmentWrites": enabled, "personalCreates": creates,
                "websitePasskeyWrites": passkeys,
            ]))
        }
        let writer = try broker(true)
        let reader = try broker(false)
        func message(_ method: String, _ path: String, body: [String: Any]? = nil,
                     data: Data? = nil) throws -> [String: Any] {
            let text = try body.map { encoding in
                String(decoding: try JSONSerialization.data(withJSONObject: encoding), as: UTF8.self)
            }
            return ["type": "attachment-request-v1", "origin": origin, "method": method, "route": path,
                    "authorization": "Bearer synthetic", "metadata": text ?? "",
                    "ciphertext": data?.base64EncodedString() ?? ""]
        }

        let get = try message("GET", route)
        let opened = try writer.makeRequest(get)
        guard opened.httpMethod == "GET", opened.url?.absoluteString == origin + route,
              opened.httpBody == nil, (try? reader.makeRequest(get)) == nil else { throw Failure.requestPolicy }

        let delete = try message("DELETE", route + "/" + attachment, body: request)
        let removal = try writer.makeRequest(delete)
        guard removal.httpMethod == "DELETE", removal.url?.absoluteString == origin + route + "/" + attachment,
              removal.value(forHTTPHeaderField: "Content-Type") == "application/json",
              let body = removal.httpBody,
              let deletion = try JSONSerialization.jsonObject(with: body) as? [String: Any],
              deletion["operation"] as? String == request["operation"] as? String else { throw Failure.requestPolicy }

        let metadata: [String: Any] = ["request": request, "fileName": encrypted, "key": encrypted, "sha256": digest]
        let upload = try message("POST", route, body: metadata, data: ciphertext)
        let written = try writer.makeRequest(upload)
        guard written.httpMethod == "POST",
              written.value(forHTTPHeaderField: "Content-Type")?.hasPrefix("multipart/form-data; boundary=") == true,
              let parts = written.httpBody, parts.range(of: Data("filename=\"sealed.bin\"".utf8)) != nil,
              parts.range(of: ciphertext) != nil else { throw Failure.requestPolicy }

        for (key, value) in [("origin", "https://other.claviger.invalid"), ("route", route + "?other=1"),
                             ("authorization", "Bearer x\nother"), ("method", "PATCH"),
                             ("ciphertext", Data([0]).base64EncodedString())] {
            var invalid = upload
            invalid[key] = value
            guard (try? writer.makeRequest(invalid)) == nil else { throw Failure.requestPolicy }
        }
        let directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: directory) }
        let scope = String(repeating: "d", count: 64)
        let operation = "e3bcce01-d805-4a11-8158-6be413a04f54"
        let different = "e3bcce01-d805-4a11-8158-6be413a04f55"
        func recovery(_ action: String, extra: [String: Any] = [:]) -> [String: Any] {
            ["type": SafariVaultTransport.RecoveryKind.attachment.rawValue, "origin": origin, "scope": scope,
             "action": action].merging(extra) { _, value in value }
        }
        let read = recovery("read")
        let retain = recovery("retain", extra: [
            "id": operation, "sealed": encrypted, "ciphertext": ciphertext.base64EncodedString(),
        ])
        let empty = try writer.recover(read, applicationSupport: directory)
        guard empty["record"] is NSNull,
              (try? reader.recover(retain, applicationSupport: directory)) == nil,
              (try? writer.recover(recovery("read", extra: ["scope": "../elsewhere"]),
                                              applicationSupport: directory)) == nil else { throw Failure.recoveryStore }
        _ = try writer.recover(retain, applicationSupport: directory)
        let reopened = try broker(true)
        _ = try reopened.recover(retain, applicationSupport: directory)
        let conflict = recovery("retain", extra: ["id": different, "sealed": encrypted, "ciphertext": NSNull()])
        guard (try? reopened.recover(conflict, applicationSupport: directory)) == nil else {
            throw Failure.recoveryStore
        }
        _ = try reopened.recover(recovery("clear", extra: ["id": different]), applicationSupport: directory)
        let restored = try reopened.recover(read, applicationSupport: directory)["record"] as? [String: String]
        guard restored?["id"] == operation, restored?["sealed"] == encrypted,
              restored?["ciphertext"] == ciphertext.base64EncodedString() else { throw Failure.recoveryStore }
        _ = try reopened.recover(recovery("clear", extra: ["id": operation]), applicationSupport: directory)
        let cleared = try writer.recover(read, applicationSupport: directory)
        guard cleared["record"] is NSNull else { throw Failure.recoveryStore }
        _ = try writer.recover(conflict, applicationSupport: directory)
        let deletionRecord = try reopened.recover(read, applicationSupport: directory)["record"] as? [String: Any]
        guard deletionRecord?["id"] as? String == different,
              deletionRecord?["ciphertext"] is NSNull else { throw Failure.recoveryStore }
        _ = try reopened.recover(recovery("clear", extra: ["id": different]), applicationSupport: directory)
        let limit = 16 * 1024 * 1024
        var largest = Data(repeating: 7, count: limit)
        largest[0] = 2
        let encoded = largest.base64EncodedString()
        let atLimit = recovery("retain", extra: ["id": operation, "sealed": encrypted, "ciphertext": encoded])
        _ = try writer.recover(atLimit, applicationSupport: directory)
        let largestRecord = try reopened.recover(read, applicationSupport: directory)["record"] as? [String: String]
        guard largestRecord?["ciphertext"] == encoded else { throw Failure.recoveryStore }
        _ = try reopened.recover(recovery("clear", extra: ["id": operation]), applicationSupport: directory)
        largest.append(7)
        let overLimit = recovery("retain", extra: [
            "id": operation, "sealed": encrypted, "ciphertext": largest.base64EncodedString(),
        ])
        guard (try? writer.recover(overLimit, applicationSupport: directory)) == nil else {
            throw Failure.recoveryStore
        }
        let createWriter = try broker(false, creates: true)
        func create(_ action: String, extra: [String: Any] = [:]) -> [String: Any] {
            recovery(action, extra: extra.merging([
                "type": SafariVaultTransport.RecoveryKind.create.rawValue,
            ]) { _, value in value })
        }
        let createRetain = create("retain", extra: ["id": operation, "sealed": encrypted, "ciphertext": NSNull()])
        guard (try? writer.recover(createRetain, applicationSupport: directory)) == nil,
              (try? createWriter.recover(retain, applicationSupport: directory)) == nil,
              (try? createWriter.recover(create("retain", extra: [
                  "id": operation, "sealed": encrypted, "ciphertext": ciphertext.base64EncodedString(),
              ]), applicationSupport: directory)) == nil else { throw Failure.recoveryStore }
        _ = try createWriter.recover(createRetain, applicationSupport: directory)
        _ = try writer.recover(retain, applicationSupport: directory)
        let both = try broker(true, creates: true)
        let retainedCreate = try both.recover(create("read"), applicationSupport: directory)["record"] as? [String: Any]
        guard retainedCreate?["id"] as? String == operation,
              retainedCreate?["sealed"] as? String == encrypted,
              retainedCreate?["ciphertext"] is NSNull else { throw Failure.recoveryStore }
        _ = try both.recover(create("clear", extra: ["id": different]), applicationSupport: directory)
        let createAfterWrongClear = try both.recover(create("read"), applicationSupport: directory)["record"] as? [String: Any]
        guard createAfterWrongClear?["id"] as? String == operation else { throw Failure.recoveryStore }
        _ = try both.recover(create("clear", extra: ["id": operation]), applicationSupport: directory)
        let clearedCreate = try both.recover(create("read"), applicationSupport: directory)
        let keptAttachment = try both.recover(read, applicationSupport: directory)["record"] as? [String: Any]
        guard clearedCreate["record"] is NSNull,
              keptAttachment?["ciphertext"] as? String == ciphertext.base64EncodedString() else {
            throw Failure.recoveryStore
        }
        let passkeyWriter = try broker(false, creates: true, passkeys: true)
        func passkey(_ action: String, extra: [String: Any] = [:]) -> [String: Any] {
            recovery(action, extra: extra.merging([
                "type": SafariVaultTransport.RecoveryKind.passkey.rawValue,
            ]) { _, value in value })
        }
        let passkeyRetain = passkey("retain", extra: ["id": operation, "sealed": encrypted, "ciphertext": NSNull()])
        guard (try? both.recover(passkeyRetain, applicationSupport: directory)) == nil,
              (try? passkeyWriter.recover(passkey("retain", extra: [
                  "id": operation, "sealed": encrypted, "ciphertext": ciphertext.base64EncodedString(),
              ]), applicationSupport: directory)) == nil else { throw Failure.recoveryStore }
        _ = try passkeyWriter.recover(passkeyRetain, applicationSupport: directory)
        let passkeyReopened = try broker(true, creates: true, passkeys: true)
        let retainedPasskey = try passkeyReopened.recover(passkey("read"), applicationSupport: directory)["record"] as? [String: Any]
        let isolatedCreate = try passkeyReopened.recover(create("read"), applicationSupport: directory)
        guard retainedPasskey?["id"] as? String == operation,
              retainedPasskey?["sealed"] as? String == encrypted,
              retainedPasskey?["ciphertext"] is NSNull, isolatedCreate["record"] is NSNull else {
            throw Failure.recoveryStore
        }
        print("Safari broker verified request policy and independent encrypted recovery for attachments, creates, and passkeys.")
    }
}
