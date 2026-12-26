import CryptoKit
import Foundation

actor LocalVaultTransport: VaultTransport {
    let fileURL: URL
    let envelopeKey: SymmetricKey
    let kdf: LocalVaultKDF
    let saltB64: String
    private let hasKeyfile: Bool
    private var basePayload: Data
    private var currentPayload: Data
    private var lastDiskHash: Data
    private var pendingUpload: (item: UUID, id: String, metadata: StandardAttachmentInit)?
    private var pendingAttachmentData: [String: Data] = [:]

    init(fileURL: URL, envelopeKey: SymmetricKey, kdf: LocalVaultKDF, saltB64: String,
         hasKeyfile: Bool = false, payload: Data, diskHash: Data) {
        self.fileURL = fileURL
        self.envelopeKey = envelopeKey
        self.kdf = kdf
        self.saltB64 = saltB64
        self.hasKeyfile = hasKeyfile
        self.basePayload = payload
        self.currentPayload = payload
        self.lastDiskHash = diskHash
    }

    private static func timestamp(_ date: Date = .now) -> String {
        date.ISO8601Format(.iso8601(timeZone: .gmt, includingFractionalSeconds: true))
    }

    static func emptySyncPayload(accountID: UUID, email: String, wrappedKey: String) throws -> Data {
        let payload: [String: Any] = [
            "profile": [
                "id": accountID.uuidString.lowercased(),
                "email": email,
                "key": wrappedKey,
                "securityStamp": UUID().uuidString.lowercased(),
                "organizations": [] as [[String: Any]],
            ],
            "folders": [] as [[String: Any]],
            "collections": [] as [[String: Any]],
            "ciphers": [] as [[String: Any]],
            "policies": [] as [[String: Any]],
            "localAttachments": [:] as [String: String],
        ]
        return try JSONSerialization.data(withJSONObject: payload, options: [.sortedKeys])
    }

    func performSend(_ operation: VaultEndpoint.Operation, token: String?,
                     allowAttachmentWrite: Bool, allowItemCreate: Bool,
                     allowItemEdit: Bool, allowWebsitePasskey: Bool) async throws -> (Data, Int) {
        switch operation {
        case .sync:
            try refreshFromDiskIfChanged()
            return (currentPayload, 200)

        case .createItem(let encrypted, let account, let keyID):
            guard allowItemCreate else { throw PilotError.unavailable }
            let rawBody = try encrypted.requestBody(account: account, keyID: keyID)
            guard var req = try JSONSerialization.jsonObject(with: rawBody) as? [String: Any] else {
                throw PilotError.invalidSnapshot
            }
            let now = Self.timestamp()
            let newID = UUID().uuidString.lowercased()
            req["id"] = newID
            req["revisionDate"] = now
            req["creationDate"] = now
            req["deletedDate"] = NSNull()
            req["archivedDate"] = NSNull()
            req["organizationId"] = NSNull()
            req["edit"] = true
            req["viewPassword"] = true
            req["permissions"] = ["delete": true, "restore": true]
            if req["favorite"] == nil { req["favorite"] = false }
            if req["reprompt"] == nil { req["reprompt"] = 0 }

            try mutatePayload { root in
                var ciphers = root["ciphers"] as? [[String: Any]] ?? []
                ciphers.append(req)
                root["ciphers"] = ciphers
            }
            let response = try JSONSerialization.data(withJSONObject: req, options: [.sortedKeys])
            return (response, 200)

        case .createStandardCipher(let body):
            guard allowItemCreate || allowWebsitePasskey else { throw PilotError.unavailable }
            guard var req = try JSONSerialization.jsonObject(with: body) as? [String: Any] else {
                throw PilotError.invalidSnapshot
            }
            let now = Self.timestamp()
            let newID = UUID().uuidString.lowercased()
            req.removeValue(forKey: "encryptedFor")
            req.removeValue(forKey: "encryptedByKeyId")
            req["id"] = newID
            req["revisionDate"] = now
            req["creationDate"] = now
            req["deletedDate"] = NSNull()
            req["archivedDate"] = NSNull()
            req["organizationId"] = NSNull()
            req["edit"] = true
            req["viewPassword"] = true
            req["permissions"] = ["delete": true, "restore": true]
            if req["favorite"] == nil { req["favorite"] = false }
            if req["reprompt"] == nil { req["reprompt"] = 0 }

            try mutatePayload { root in
                var ciphers = root["ciphers"] as? [[String: Any]] ?? []
                ciphers.append(req)
                root["ciphers"] = ciphers
            }
            let response = try JSONSerialization.data(withJSONObject: req, options: [.sortedKeys])
            return (response, 200)

        case .importCiphers(let body):
            guard allowItemCreate else { throw PilotError.unavailable }
            guard let parsed = try JSONSerialization.jsonObject(with: body) as? [String: Any] else {
                throw PilotError.invalidSnapshot
            }
            let incomingFolders = parsed["folders"] as? [[String: Any]] ?? []
            let incomingCiphers = parsed["ciphers"] as? [[String: Any]] ?? []
            let relationships = parsed["folderRelationships"] as? [[String: Any]] ?? []
            let now = Self.timestamp()
            try mutatePayload { root in
                var folders = root["folders"] as? [[String: Any]] ?? []
                var assignedFolderIDs = [String]()
                for var folder in incomingFolders {
                    let fid: String
                    if let existing = folder["id"] as? String, !existing.isEmpty {
                        fid = existing
                    } else {
                        fid = UUID().uuidString.lowercased()
                        folder["id"] = fid
                    }
                    assignedFolderIDs.append(fid)
                    folders.append(folder)
                }
                root["folders"] = folders

                var cipherIndexToFolderID = [Int: String]()
                for rel in relationships {
                    if let cipherIdx = rel["key"] as? Int,
                       let folderIdx = rel["value"] as? Int,
                       folderIdx >= 0, folderIdx < assignedFolderIDs.count {
                        cipherIndexToFolderID[cipherIdx] = assignedFolderIDs[folderIdx]
                    }
                }

                var ciphers = root["ciphers"] as? [[String: Any]] ?? []
                for (index, var cipher) in incomingCiphers.enumerated() {
                    if (cipher["id"] as? String)?.isEmpty != false {
                        cipher["id"] = UUID().uuidString.lowercased()
                    }
                    if cipher["folderId"] == nil || cipher["folderId"] is NSNull,
                       let mappedFolderID = cipherIndexToFolderID[index] {
                        cipher["folderId"] = mappedFolderID
                    }
                    cipher["revisionDate"] = cipher["revisionDate"] ?? now
                    cipher["creationDate"] = cipher["creationDate"] ?? now
                    cipher["deletedDate"] = cipher["deletedDate"] ?? NSNull()
                    cipher["archivedDate"] = cipher["archivedDate"] ?? NSNull()
                    cipher["organizationId"] = cipher["organizationId"] ?? NSNull()
                    cipher["edit"] = true
                    cipher["viewPassword"] = true
                    cipher["permissions"] = ["delete": true, "restore": true]
                    if cipher["favorite"] == nil { cipher["favorite"] = false }
                    if cipher["reprompt"] == nil { cipher["reprompt"] = 0 }
                    ciphers.append(cipher)
                }
                root["ciphers"] = ciphers
            }
            return (Data("{}".utf8), 200)

        case .getStandardCipher(let id):
            guard allowItemEdit || allowWebsitePasskey else { throw PilotError.unavailable }
            try refreshFromDiskIfChanged()
            guard let root = try JSONSerialization.jsonObject(with: currentPayload) as? [String: Any],
                  let ciphers = root["ciphers"] as? [[String: Any]],
                  let match = ciphers.first(where: { ($0["id"] as? String)?.lowercased() == id.uuidString.lowercased() }) else {
                return (Data(), 404)
            }
            let data = try JSONSerialization.data(withJSONObject: match, options: [.sortedKeys])
            return (data, 200)

        case .putStandardCipher(let id, let body):
            guard allowItemEdit || allowWebsitePasskey else { throw PilotError.unavailable }
            guard var incoming = try JSONSerialization.jsonObject(with: body) as? [String: Any] else {
                throw PilotError.invalidSnapshot
            }
            let targetID = id.uuidString.lowercased()
            let now = Self.timestamp()
            var found = false
            var conflict = false
            var updatedCipher: [String: Any] = incoming

            try mutatePayload { root in
                var ciphers = root["ciphers"] as? [[String: Any]] ?? []
                guard let idx = ciphers.firstIndex(where: { ($0["id"] as? String)?.lowercased() == targetID }) else {
                    return
                }
                found = true
                let existing = ciphers[idx]
                if let known = incoming["lastKnownRevisionDate"] as? String,
                   let currentRev = existing["revisionDate"] as? String,
                   !known.isEmpty, known != currentRev {
                    conflict = true
                    return
                }
                incoming.removeValue(forKey: "lastKnownRevisionDate")
                incoming.removeValue(forKey: "encryptedFor")
                incoming.removeValue(forKey: "encryptedByKeyId")
                incoming["id"] = targetID
                incoming["revisionDate"] = now
                if incoming["creationDate"] == nil { incoming["creationDate"] = existing["creationDate"] ?? now }
                if incoming["attachments"] == nil, let att = existing["attachments"] { incoming["attachments"] = att }
                if incoming["deletedDate"] == nil { incoming["deletedDate"] = existing["deletedDate"] ?? NSNull() }
                if incoming["archivedDate"] == nil { incoming["archivedDate"] = existing["archivedDate"] ?? NSNull() }
                if incoming["edit"] == nil { incoming["edit"] = true }
                if incoming["viewPassword"] == nil { incoming["viewPassword"] = true }
                if incoming["permissions"] == nil { incoming["permissions"] = existing["permissions"] ?? ["delete": true, "restore": true] }
                ciphers[idx] = incoming
                updatedCipher = incoming
                root["ciphers"] = ciphers
            }
            if !found { return (Data(), 404) }
            if conflict { return (Data(), 409) }
            let resp = try JSONSerialization.data(withJSONObject: updatedCipher, options: [.sortedKeys])
            return (resp, 200)

        case .standardLifecycle(let id, let action):
            guard allowItemEdit else { throw PilotError.unavailable }
            let targetID = id.uuidString.lowercased()
            let now = Self.timestamp()
            struct LocalLifecycleConflict: Error {}
            do {
                try mutatePayload { root in
                    var ciphers = root["ciphers"] as? [[String: Any]] ?? []
                    guard let idx = ciphers.firstIndex(where: { ($0["id"] as? String)?.lowercased() == targetID }) else {
                        throw LocalLifecycleConflict()
                    }
                    var item = ciphers[idx]
                    let currentDeleted = (item["deletedDate"] as? String)?
                        .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                    let currentArchived = (item["archivedDate"] as? String)?
                        .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                    let liveState: ItemLifecycleState = if !currentDeleted.isEmpty {
                        .trash
                    } else if !currentArchived.isEmpty {
                        .archived
                    } else {
                        .active
                    }
                    guard action.applies(to: liveState) else {
                        throw LocalLifecycleConflict()
                    }
                    switch action {
                    case .trash:
                        item["deletedDate"] = now
                    case .restore:
                        item["deletedDate"] = NSNull()
                    case .archive:
                        item["archivedDate"] = now
                    case .unarchive:
                        item["archivedDate"] = NSNull()
                    }
                    item["revisionDate"] = now
                    ciphers[idx] = item
                    root["ciphers"] = ciphers
                }
            } catch is LocalLifecycleConflict {
                return (Data(), 409)
            }
            return (Data(), 200)

        case .deleteStandardCipher(let id):
            guard allowItemEdit else { throw PilotError.unavailable }
            let targetID = id.uuidString.lowercased()
            struct LocalDeleteConflict: Error {}
            do {
                try mutatePayload { root in
                    var ciphers = root["ciphers"] as? [[String: Any]] ?? []
                    guard let index = ciphers.firstIndex(where: { ($0["id"] as? String)?.lowercased() == targetID }) else { return }
                    let deleted = (ciphers[index]["deletedDate"] as? String)?
                        .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                    guard !deleted.isEmpty else {
                        throw LocalDeleteConflict()
                    }
                    let removed = ciphers.remove(at: index)
                    if let attachments = removed["attachments"] as? [[String: Any]],
                       var blobs = root["localAttachments"] as? [String: String] {
                        for id in attachments.compactMap({ $0["id"] as? String }) { blobs.removeValue(forKey: id) }
                        root["localAttachments"] = blobs
                    }
                    root["ciphers"] = ciphers
                }
            } catch is LocalDeleteConflict {
                return (Data(), 409)
            }
            return (Data(), 204)

        case .createFolder(let encryptedName):
            guard allowItemEdit else { throw PilotError.unavailable }
            let now = Self.timestamp()
            let folder: [String: Any] = [
                "id": UUID().uuidString.lowercased(),
                "name": encryptedName,
                "revisionDate": now,
            ]
            try mutatePayload { root in
                var folders = root["folders"] as? [[String: Any]] ?? []
                folders.append(folder)
                root["folders"] = folders
            }
            let resp = try JSONSerialization.data(withJSONObject: folder, options: [.sortedKeys])
            return (resp, 200)

        case .renameFolder(let id, let encryptedName):
            guard allowItemEdit else { throw PilotError.unavailable }
            let targetID = id.uuidString.lowercased()
            let now = Self.timestamp()
            var found = false
            try mutatePayload { root in
                var folders = root["folders"] as? [[String: Any]] ?? []
                guard let idx = folders.firstIndex(where: { ($0["id"] as? String)?.lowercased() == targetID }) else {
                    return
                }
                found = true
                folders[idx]["name"] = encryptedName
                folders[idx]["revisionDate"] = now
                root["folders"] = folders
            }
            return (Data(), found ? 200 : 404)

        case .deleteFolder(let id):
            guard allowItemEdit else { throw PilotError.unavailable }
            let targetID = id.uuidString.lowercased()
            try mutatePayload { root in
                var folders = root["folders"] as? [[String: Any]] ?? []
                folders.removeAll { ($0["id"] as? String)?.lowercased() == targetID }
                root["folders"] = folders
                var ciphers = root["ciphers"] as? [[String: Any]] ?? []
                for idx in ciphers.indices where (ciphers[idx]["folderId"] as? String)?.lowercased() == targetID {
                    ciphers[idx]["folderId"] = NSNull()
                    let previous = LocalVaultEnvelope.revisionDate(ciphers[idx]["revisionDate"]) ?? .distantPast
                    ciphers[idx]["revisionDate"] = Self.timestamp(max(.now, previous.addingTimeInterval(0.001)))
                }
                root["ciphers"] = ciphers
            }
            return (Data(), 204)

        case .initStandardAttachment(let itemID, let initPayload):
            guard allowAttachmentWrite else { throw PilotError.unavailable }
            let id = String(UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased().prefix(20))
            pendingUpload = (itemID, id, initPayload)
            return (try JSONSerialization.data(withJSONObject: ["attachmentId": id]), 200)

        case .uploadStandardAttachmentData(let itemID, let id, let data):
            guard allowAttachmentWrite else { throw PilotError.unavailable }
            guard let upload = pendingUpload, upload.item == itemID, upload.id == id,
                  upload.metadata.fileSize == data.bytes.count else { throw PilotError.attachmentIntegrity }
            // Publish the metadata and ciphertext together, even if the upload is interrupted.
            try mutatePayload { root in
                guard var ciphers = root["ciphers"] as? [[String: Any]],
                      let idx = ciphers.firstIndex(where: { ($0["id"] as? String)?.lowercased() == itemID.uuidString.lowercased() })
                else { throw PilotError.unavailable }
                var attachments = ciphers[idx]["attachments"] as? [[String: Any]] ?? []
                attachments.append(["id": id, "fileName": upload.metadata.fileName,
                                    "key": upload.metadata.key, "size": String(data.bytes.count)])
                ciphers[idx]["attachments"] = attachments
                ciphers[idx]["revisionDate"] = Self.timestamp()
                root["ciphers"] = ciphers
                var blobs = root["localAttachments"] as? [String: String] ?? [:]
                blobs[id] = data.bytes.base64EncodedString()
                root["localAttachments"] = blobs
            }
            pendingUpload = nil
            return (Data(), 200)

        case .removeStandardAttachment(let itemID, let attID):
            guard allowAttachmentWrite else { throw PilotError.unavailable }
            let targetID = itemID.uuidString.lowercased()
            let now = Self.timestamp()
            try mutatePayload { root in
                var ciphers = root["ciphers"] as? [[String: Any]] ?? []
                guard let idx = ciphers.firstIndex(where: { ($0["id"] as? String)?.lowercased() == targetID }),
                      var attachments = ciphers[idx]["attachments"] as? [[String: Any]],
                      let index = attachments.firstIndex(where: { $0["id"] as? String == attID }) else {
                    throw PilotError.unavailable
                }
                attachments.remove(at: index)
                ciphers[idx]["attachments"] = attachments
                ciphers[idx]["revisionDate"] = now
                root["ciphers"] = ciphers
                var blobMap = root["localAttachments"] as? [String: String] ?? [:]
                blobMap.removeValue(forKey: attID)
                root["localAttachments"] = blobMap
            }
            return (Data(), 204)

        case .attachment, .getItemEdit, .patchItemEdit, .getLifecycle, .patchLifecycle,
             .attachmentRevision, .uploadAttachment, .removeAttachment,
             .itemEditConfig, .attachmentWriteConfig, .websitePasskeyConfig, .saveWebsitePasskey:
            return (Data(), 404)

        case .prelogin, .login, .refresh:
            return (Data(), 404)
        }
    }

    func attachmentLocation(item: UUID, expected: AttachmentRecord, token: String) throws -> URL {
        struct Payload: Decodable {
            let ciphers: [AttachmentCipher]
            let localAttachments: [String: String]
        }
        try refreshFromDiskIfChanged()
        let payload = try wireDecoder().decode(Payload.self, from: currentPayload)
        guard let record = payload.ciphers.first(where: { $0.id == item })?.attachments?.first(where: { $0.id == expected.id }),
              record.matches(expected), VaultAttachment.validID(record.id),
              let size = Int(record.size), (1...VaultAttachment.maximumSize).contains(size),
              let encoded = payload.localAttachments[record.id], let bytes = Data(base64Encoded: encoded),
              bytes.count == size else { throw PilotError.attachmentIntegrity }
        pendingAttachmentData[record.id] = bytes
        return fileURL.appendingPathComponent(record.id)
    }

    func attachmentBytes(_ location: URL, size: Int) async throws -> Data {
        let attID = location.lastPathComponent
        guard let bytes = pendingAttachmentData.removeValue(forKey: attID), bytes.count == size else {
            throw PilotError.attachmentIntegrity
        }
        return bytes
    }

    private func refreshFromDiskIfChanged() throws {
        let diskBytes = try LocalVaultEnvelope.coordinatedRead(at: fileURL)
        try refresh(from: diskBytes)
    }

    private func refresh(from diskBytes: Data) throws {
        let diskHash = Data(SHA256.hash(data: diskBytes))
        guard diskHash != lastDiskHash else { return }
        let (_, remotePlaintext) = try LocalVaultEnvelope.open(envelopeData: diskBytes, key: envelopeKey)
        let merged = try LocalVaultEnvelope.mergeSyncPayloads(base: basePayload, local: currentPayload, remote: remotePlaintext)
        currentPayload = merged
        basePayload = remotePlaintext
        lastDiskHash = diskHash
    }

    private func mutatePayload(_ mutate: (inout [String: Any]) throws -> Void) throws {
        var committedPayload = Data()
        var committedHash = Data()
        try LocalVaultEnvelope.coordinatedUpdate(at: fileURL) { url in
            try refresh(from: Data(contentsOf: url))
            guard var root = try JSONSerialization.jsonObject(with: currentPayload) as? [String: Any] else {
                throw PilotError.invalidSnapshot
            }
            try mutate(&root)
            committedPayload = try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys])
            let sealed = try LocalVaultEnvelope.seal(plaintext: committedPayload, key: envelopeKey,
                                                      kdf: kdf, saltB64: saltB64, hasKeyfile: hasKeyfile)
            committedHash = Data(SHA256.hash(data: sealed))
            return sealed
        }
        currentPayload = committedPayload
        basePayload = committedPayload
        lastDiskHash = committedHash
    }

    private struct NoBulkMoveChange: Error {}

    private static func isNonEmptyJSONString(_ value: Any?) -> Bool {
        guard let str = value as? String else { return false }
        return !str.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    /// Atomically moves active personal items into `folderID` (or clears `folderId` when `nil`)
    /// in a single coordinated read-modify-write transaction. Only writes to disk when at least
    /// one item actually changes, matching Wave 1 Rust `local_bulk_move_folder` semantics.
    func bulkMoveFolder(ids: [UUID], folderID: UUID?, allowReprompt: Bool) throws -> BulkMoveResult {
        let targetFolderID = folderID?.uuidString.lowercased()
        var movedIDs: [String] = []
        var skippedIDs: [String] = []
        var failed: [BulkMoveFailure] = []
        var committedPayload: Data?
        var committedHash: Data?
        var refreshedPayload: Data?
        var refreshedDiskHash: Data?

        do {
            try LocalVaultEnvelope.coordinatedUpdate(at: fileURL) { url in
                movedIDs.removeAll(keepingCapacity: true)
                skippedIDs.removeAll(keepingCapacity: true)
                failed.removeAll(keepingCapacity: true)

                let diskBytes = try Data(contentsOf: url)
                let diskHash = Data(SHA256.hash(data: diskBytes))
                let merged: Data
                if diskHash != lastDiskHash {
                    let (_, remotePlaintext) = try LocalVaultEnvelope.open(envelopeData: diskBytes, key: envelopeKey)
                    merged = try LocalVaultEnvelope.mergeSyncPayloads(base: basePayload, local: currentPayload, remote: remotePlaintext)
                    refreshedPayload = merged
                    refreshedDiskHash = diskHash
                } else {
                    merged = currentPayload
                }

                guard var root = try JSONSerialization.jsonObject(with: merged) as? [String: Any] else {
                    throw PilotError.invalidSnapshot
                }

                if let targetFolderID {
                    let folders = root["folders"] as? [[String: Any]] ?? []
                    let exists = folders.contains {
                        ($0["id"] as? String)?.lowercased() == targetFolderID
                    }
                    guard exists else { throw PilotError.invalidInput }
                }

                guard var ciphers = root["ciphers"] as? [[String: Any]] else {
                    throw PilotError.invalidSnapshot
                }

                var idToPos = [String: Int](minimumCapacity: ciphers.count)
                for (pos, cipher) in ciphers.enumerated() {
                    if let rawID = cipher["id"] as? String {
                        let key = rawID.lowercased()
                        if idToPos[key] == nil {
                            idToPos[key] = pos
                        }
                    }
                }

                var seen = Set<String>()
                for rawUUID in ids {
                    let key = rawUUID.uuidString.lowercased()
                    guard seen.insert(key).inserted else { continue }
                    guard let pos = idToPos[key] else {
                        skippedIDs.append(key)
                        continue
                    }

                    var obj = ciphers[pos]
                    if Self.isNonEmptyJSONString(obj["deletedDate"])
                        || Self.isNonEmptyJSONString(obj["archivedDate"]) {
                        skippedIDs.append(key)
                        continue
                    }

                    let hasOrg = Self.isNonEmptyJSONString(obj["organizationId"])
                    let hasCol = (obj["collectionIds"] as? [Any]).map { !$0.isEmpty } ?? false
                    if hasOrg || hasCol {
                        skippedIDs.append(key)
                        continue
                    }

                    if let editable = obj["edit"] as? Bool, !editable {
                        failed.append(BulkMoveFailure(id: key, code: "edit_unavailable"))
                        continue
                    }

                    let currentFolder = (obj["folderId"] as? String)?
                        .trimmingCharacters(in: .whitespacesAndNewlines)
                        .lowercased()
                    let normalizedCurrent = (currentFolder?.isEmpty == false) ? currentFolder : nil
                    if normalizedCurrent == targetFolderID {
                        skippedIDs.append(key)
                        continue
                    }

                    let needsReprompt: Bool
                    if let b = obj["reprompt"] as? Bool {
                        needsReprompt = b
                    } else if let n = obj["reprompt"] as? NSNumber {
                        needsReprompt = n.intValue != 0
                    } else {
                        needsReprompt = false
                    }
                    if needsReprompt && !allowReprompt {
                        failed.append(BulkMoveFailure(id: key, code: "reprompt_required"))
                        continue
                    }

                    obj["folderId"] = targetFolderID ?? NSNull()
                    let previous = LocalVaultEnvelope.revisionDate(obj["revisionDate"]) ?? .distantPast
                    obj["revisionDate"] = Self.timestamp(max(.now, previous.addingTimeInterval(0.001)))
                    ciphers[pos] = obj
                    movedIDs.append(key)
                }

                guard !movedIDs.isEmpty else {
                    throw NoBulkMoveChange()
                }

                root["ciphers"] = ciphers
                let encoded = try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys])
                let sealed = try LocalVaultEnvelope.seal(plaintext: encoded, key: envelopeKey,
                                                          kdf: kdf, saltB64: saltB64, hasKeyfile: hasKeyfile)
                committedPayload = encoded
                committedHash = Data(SHA256.hash(data: sealed))
                return sealed
            }
        } catch is NoBulkMoveChange {
            if let refreshedPayload, let refreshedDiskHash {
                currentPayload = refreshedPayload
                basePayload = refreshedPayload
                lastDiskHash = refreshedDiskHash
            }
            return BulkMoveResult(
                ok: failed.isEmpty,
                movedCount: 0,
                skippedCount: skippedIDs.count,
                failedCount: failed.count,
                movedIDs: [],
                skippedIDs: skippedIDs,
                failed: failed
            )
        }

        if let committedPayload, let committedHash {
            currentPayload = committedPayload
            basePayload = committedPayload
            lastDiskHash = committedHash
        }
        return BulkMoveResult(
            ok: failed.isEmpty,
            movedCount: movedIDs.count,
            skippedCount: skippedIDs.count,
            failedCount: failed.count,
            movedIDs: movedIDs,
            skippedIDs: skippedIDs,
            failed: failed
        )
    }
}
