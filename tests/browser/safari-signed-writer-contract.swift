import Foundation

@main
struct SafariSignedWriterContract {
    enum TestFailure: Error {
        case unexpectedArguments
        case requestPolicy
        case fixtureTrust
    }

    static func main() throws {
        let arguments = CommandLine.arguments
        let passkeys = arguments.last == "--passkeys"
        guard arguments.count == (passkeys ? 4 : 3) else { throw TestFailure.unexpectedArguments }
        let file = URL(fileURLWithPath: arguments[1])
        let origin = arguments[2]
        let configuration = try Data(contentsOf: file)
        let broker = try SafariVaultTransport(configuration: configuration)
        guard broker.origin.absoluteString == origin, broker.origin.host != "localhost" else {
            throw TestFailure.unexpectedArguments
        }
        guard (try? SafariVaultTransport(configuration: configuration, fixtureCA: Data([1]))) == nil else {
            throw TestFailure.fixtureTrust
        }
        let item = "00112233-4455-4677-8899-aabbccddeeff"
        let operation = "e3bcce01-d805-4a11-8158-6be413a04f54"
        let revision = String(repeating: "a", count: 64)
        let bearer = ["authorization": "Bearer synthetic", "content-type": "application/json"]
        let edit = "/api/ciphers/\(item)/claviger-edit-v1"
        let lifecycle = "/api/ciphers/\(item)/claviger-lifecycle-v1"
        let create = "/api/ciphers/claviger-create-v1"
        let iv = Data(repeating: 0, count: 16).base64EncodedString()
        let mac = Data(repeating: 1, count: 32).base64EncodedString()
        let encrypted = "2.\(iv)|\(iv)|\(mac)"

        func check(_ method: String, _ route: String, headers: [String: String] = [:],
                   payload: [String: Any]? = nil, source: String? = nil, accepted: Bool = true) throws {
            let body = try payload.map { try JSONSerialization.data(withJSONObject: $0) }
            let message: [String: Any] = [
                "type": "vault-request-v1", "origin": source ?? origin, "method": method, "route": route,
                "headers": headers, "body": body.map { String(decoding: $0, as: UTF8.self) } ?? "",
            ]
            let request = try? broker.makeRequest(message)
            guard (request != nil) == accepted else { throw TestFailure.requestPolicy }
            if let request {
                guard request.url?.absoluteString == origin + route, request.httpMethod == method,
                      request.httpBody == body else { throw TestFailure.requestPolicy }
            }
        }

        try check("GET", "/api/config")
        try check("GET", edit, headers: bearer)
        try check("PATCH", edit, headers: bearer, payload: [
            "revision": revision, "encryptedByKeyId": NSNull(), "operation": operation,
            "change": ["field": "notes", "value": encrypted],
        ])
        try check("PATCH", lifecycle, headers: bearer, payload: [
            "revision": revision, "userKeyId": NSNull(), "action": "archive", "operation": operation,
        ])
        try check("POST", create, headers: bearer, payload: [
            "operation": operation, "encryptedFor": item, "name": encrypted,
            "item": ["type": "secureNote", "fields": ["notes": encrypted]],
        ])
        try check("GET", "/api/config", source: "https://other.claviger.invalid", accepted: false)
        try check("GET", "/api/config?other=1", accepted: false)
        try check("GET", edit, accepted: false)
        try check("DELETE", edit, headers: bearer, accepted: false)
        try check("POST", "/api/ciphers", headers: bearer, payload: [:], accepted: false)
        try check("PATCH", edit, headers: bearer, payload: [
            "revision": revision, "encryptedByKeyId": NSNull(), "operation": operation,
            "change": ["field": "notes", "value": "plaintext"],
        ], accepted: false)
        let passkey: [String: Any] = [
            "credentialId": encrypted, "keyType": encrypted, "keyAlgorithm": encrypted,
            "keyCurve": encrypted, "keyValue": encrypted, "rpId": encrypted, "counter": encrypted,
            "discoverable": encrypted, "userHandle": encrypted, "userName": NSNull(),
            "creationDate": "2026-11-29T00:00:00.000Z",
        ]
        func passkeyEdit(_ fields: [String: Any], operationID: String? = operation) -> [String: Any] {
            var payload: [String: Any] = [
                "revision": revision, "encryptedByKeyId": NSNull(),
                "change": ["field": "addPasskey", "value": fields],
            ]
            payload["operation"] = operationID
            return payload
        }
        func passkeyCreate(_ fields: [String: Any]) -> [String: Any] {
            [
                "operation": operation, "encryptedFor": item, "name": encrypted,
                "item": ["type": "passkeyLogin", "fields": [
                    "website": ["uri": encrypted, "uriChecksum": encrypted], "passkey": fields,
                ]],
            ]
        }
        try check("PATCH", edit, headers: bearer, payload: passkeyEdit(passkey), accepted: passkeys)
        try check("POST", create, headers: bearer, payload: passkeyCreate(passkey), accepted: passkeys)
        if passkeys {
            try check("PATCH", edit, headers: bearer, payload: passkeyEdit(passkey, operationID: nil), accepted: false)
            try check("POST", create, headers: bearer, payload: passkeyCreate(passkey),
                      source: "https://other.claviger.invalid", accepted: false)
            for (key, invalidValue) in [
                ("rpId", "example.invalid"), ("keyValue", "plaintext"), ("unexpected", encrypted),
                ("creationDate", "2026-11-29T00:00:00+08:00"),
            ] {
                var invalidPasskey = passkey
                invalidPasskey[key] = invalidValue
                try check("PATCH", edit, headers: bearer, payload: passkeyEdit(invalidPasskey), accepted: false)
                try check("POST", create, headers: bearer, payload: passkeyCreate(invalidPasskey), accepted: false)
            }
        }
        print("The signed writer configuration pinned its HTTPS origin and accepted only the expected authenticated requests. A custom fixture CA was refused.")
        print("Passkey add and create policy passed with website passkey writes \(passkeys ? "enabled" : "disabled").")
    }
}
