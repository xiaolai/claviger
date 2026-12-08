import Foundation
import Testing
@testable import ClavigerCore

@Suite("OmniSearch v2 Rust FFI & Cross-Surface Tests")
struct OmniSearchEngineTests {
    private func makeTestItems() -> [OmniSearchRawItem] {
        [
            OmniSearchRawItem(
                id: "11111111-1111-1111-1111-111111111111",
                name: "中国银行信用卡",
                kind: "login",
                folderName: "Finance",
                collectionNames: [],
                favorite: false,
                reprompt: false,
                lifecycleState: "active",
                username: "caesar_boc",
                hasTotp: true,
                uris: ["https://ebsnew.boc.cn"],
                notes: nil,
                customFields: [],
                attachmentNames: [],
                cardBrand: nil,
                cardHolder: nil,
                cardLast4: nil,
                identityEmail: nil,
                identityCompany: nil,
                identityFirstName: nil,
                isWeak: false,
                isReused: false,
                lastUsedMs: 1_700_000_100_000
            ),
            OmniSearchRawItem(
                id: "22222222-2222-2222-2222-222222222222",
                name: "GitHub",
                kind: "login",
                folderName: "Work Dev",
                collectionNames: ["Platform"],
                favorite: true,
                reprompt: false,
                lifecycleState: "active",
                username: "caesar@github.com",
                hasTotp: true,
                uris: ["https://github.com/login"],
                notes: "Primary engineering repos",
                customFields: [
                    OmniSearchRawCustomField(label: "API Key", value: "never_index_hidden_999", fieldType: 1),
                    OmniSearchRawCustomField(label: "Environment", value: "production", fieldType: 0),
                ],
                attachmentNames: ["recovery-codes.txt"],
                cardBrand: nil,
                cardHolder: nil,
                cardLast4: nil,
                identityEmail: nil,
                identityCompany: nil,
                identityFirstName: nil,
                isWeak: false,
                isReused: false,
                lastUsedMs: 1_700_000_500_000
            ),
            OmniSearchRawItem(
                id: "33333333-3333-3333-3333-333333333333",
                name: "Protected Vault",
                kind: "login",
                folderName: "High Security",
                collectionNames: [],
                favorite: false,
                reprompt: true,
                lifecycleState: "active",
                username: "reprompt_secret_user@swiss.example",
                hasTotp: true,
                uris: ["https://vault.swiss.example"],
                notes: "reprompt_secret_note",
                customFields: [
                    OmniSearchRawCustomField(label: "Hidden Pin", value: "999999", fieldType: 1),
                ],
                attachmentNames: ["secret.pdf"],
                cardBrand: nil,
                cardHolder: nil,
                cardLast4: nil,
                identityEmail: nil,
                identityCompany: nil,
                identityFirstName: nil,
                isWeak: true,
                isReused: true,
                lastUsedMs: 0
            ),
            OmniSearchRawItem(
                id: "44444444-4444-4444-4444-444444444444",
                name: "Claude",
                kind: "login",
                folderName: "AI",
                collectionNames: [],
                favorite: false,
                reprompt: false,
                lifecycleState: "active",
                username: "alice@gmail.com",
                hasTotp: false,
                uris: ["https://claude.ai"],
                notes: nil,
                customFields: [],
                attachmentNames: [],
                cardBrand: nil,
                cardHolder: nil,
                cardLast4: nil,
                identityEmail: nil,
                identityCompany: nil,
                identityFirstName: nil,
                isWeak: false,
                isReused: false,
                lastUsedMs: 0
            ),
            OmniSearchRawItem(
                id: "55555555-5555-5555-5555-555555555555",
                name: "Claude",
                kind: "login",
                folderName: "AI",
                collectionNames: [],
                favorite: false,
                reprompt: false,
                lifecycleState: "active",
                username: "alica@gmail.com",
                hasTotp: false,
                uris: ["https://claude.ai"],
                notes: nil,
                customFields: [],
                attachmentNames: [],
                cardBrand: nil,
                cardHolder: nil,
                cardLast4: nil,
                identityEmail: nil,
                identityCompany: nil,
                identityFirstName: nil,
                isWeak: false,
                isReused: false,
                lastUsedMs: 0
            ),
            OmniSearchRawItem(
                id: "66666666-6666-6666-6666-666666666666",
                name: "Claude",
                kind: "login",
                folderName: "AI",
                collectionNames: [],
                favorite: false,
                reprompt: false,
                lifecycleState: "active",
                username: "bob@gmail.com",
                hasTotp: false,
                uris: ["https://claude.ai"],
                notes: nil,
                customFields: [],
                attachmentNames: [],
                cardBrand: nil,
                cardHolder: nil,
                cardLast4: nil,
                identityEmail: nil,
                identityCompany: nil,
                identityFirstName: nil,
                isWeak: false,
                isReused: false,
                lastUsedMs: 0
            ),
            OmniSearchRawItem(
                id: "77777777-7777-7777-7777-777777777777",
                name: "GitHub Archived Legacy",
                kind: "login",
                folderName: "Work Dev",
                collectionNames: [],
                favorite: false,
                reprompt: false,
                lifecycleState: "archived",
                username: "old@github.com",
                hasTotp: false,
                uris: ["https://github.com"],
                notes: nil,
                customFields: [],
                attachmentNames: [],
                cardBrand: nil,
                cardHolder: nil,
                cardLast4: nil,
                identityEmail: nil,
                identityCompany: nil,
                identityFirstName: nil,
                isWeak: false,
                isReused: false,
                lastUsedMs: 0
            ),
        ]
    }

    @Test("FFI Pinyin zgyh, typo gihub, DSL operators, highlights & redacted matchReason")
    func ffiPinyinTypoOperatorsAndRedaction() {
        let engine = OmniSearchEngine()
        #expect(engine.rebuild(items: makeTestItems()))

        // 1. Pinyin initials `zgyh` -> 中国银行信用卡 with exact UTF-16 highlight span
        let pinyinResp = engine.search(OmniSearchRequest(query: "zgyh"))
        #expect(pinyinResp.hits.first?.id == "11111111-1111-1111-1111-111111111111")
        let ranges = pinyinResp.hits.first?.titleRanges ?? []
        #expect(ranges.count == 1)
        #expect(ranges.first?.utf16Start == 0)
        #expect(ranges.first?.utf16End == 4)
        let highlighted = OmniSearchHighlighter.attributedString("中国银行信用卡", ranges: ranges)
        #expect(String(highlighted.characters) == "中国银行信用卡")

        // 2. Typo `gihub` -> GitHub
        let typoResp = engine.search(OmniSearchRequest(query: "gihub"))
        #expect(typoResp.hits.first?.id == "22222222-2222-2222-2222-222222222222")

        // 3. DSL operator + cross-scope archive bucket
        let dslResp = engine.search(OmniSearchRequest(query: "type:login has:totp -is:archived github"))
        #expect(dslResp.hits.count == 1)
        #expect(dslResp.hits[0].id == "22222222-2222-2222-2222-222222222222")

        let archiveBucketResp = engine.search(OmniSearchRequest(query: "github"))
        #expect(archiveBucketResp.buckets.archiveCount == 1)

        // 4. Hidden custom field label matches with redacted: true; hidden value NEVER matches
        let hiddenLabelResp = engine.search(OmniSearchRequest(query: "API Key"))
        #expect(hiddenLabelResp.hits.first?.matchReason?.redacted == true)
        #expect(hiddenLabelResp.hits.first?.matchReason?.snippet == "Field: API Key (hidden)")
        let hiddenValueResp = engine.search(OmniSearchRequest(query: "never_index_hidden_999"))
        #expect(hiddenValueResp.hits.isEmpty)

        // 5. Reprompt item cannot be probed via username/notes/URL/has:totp
        #expect(engine.search(OmniSearchRequest(query: "reprompt_secret_user")).hits.isEmpty)
        #expect(engine.search(OmniSearchRequest(query: "reprompt_secret_note")).hits.isEmpty)
        #expect(engine.search(OmniSearchRequest(query: "vault.swiss.example")).hits.isEmpty)
        #expect(engine.search(OmniSearchRequest(query: "Protected Vault")).hits.count == 1)
    }

    @Test("Multi-account email + service query matches exact account only")
    func multiAccountEmailServiceQuery() {
        let engine = OmniSearchEngine()
        #expect(engine.rebuild(items: makeTestItems()))

        for q in ["alice@gmail.com claude", "claude alice@gmail.com"] {
            let resp = engine.search(OmniSearchRequest(query: q))
            #expect(resp.hits.count == 1)
            #expect(resp.hits.first?.id == "44444444-4444-4444-4444-444444444444")
        }
    }

    @Test("Recency-first default sorting, encrypted frecency round-trip, and lock() zeroization")
    func recencyFirstEncryptedFrecencyAndZeroize() throws {
        let engine = OmniSearchEngine()
        #expect(engine.rebuild(items: makeTestItems()))

        // Empty query sorts by lastUsedMs desc (GitHub 500k > BOC 100k > untouched)
        let initial = engine.search(OmniSearchRequest(query: "", nowEpochSecs: 1_700_001_000))
        #expect(initial.hits.first?.id == "22222222-2222-2222-2222-222222222222")

        // Record fresher use on BOC -> jumps to #1 immediately
        let bocID = try #require(UUID(uuidString: "11111111-1111-1111-1111-111111111111"))
        #expect(engine.recordUse(itemID: bocID, query: "zgyh", nowEpochSecs: 1_700_009_000))
        let afterUse = engine.search(OmniSearchRequest(query: "", nowEpochSecs: 1_700_009_005))
        #expect(afterUse.hits.first?.id == "11111111-1111-1111-1111-111111111111")

        // Export frecency -> seal with NativeSDK.sealFrecency (encrypted EncString, zero plaintext) -> open -> re-import
        let exported = try #require(engine.exportFrecencyJSON())
        #expect(exported.contains("11111111-1111-1111-1111-111111111111"))

        let keyBytes = Data(repeating: 0x42, count: 64)
        let key = try LocalVaultKey(protectedBytes: keyBytes)
        let sealed = try NativeSDK.sealFrecency(exported, key: key)
        #expect(!sealed.contains("11111111-1111-1111-1111-111111111111"))
        #expect(!sealed.contains("zgyh"))
        let reopened = try NativeSDK.openFrecency(sealed, key: key)
        #expect(reopened == exported)

        let engine2 = OmniSearchEngine()
        #expect(engine2.rebuild(items: makeTestItems()))
        #expect(engine2.importFrecencyJSON(reopened))
        let restored = engine2.search(OmniSearchRequest(query: "", nowEpochSecs: 1_700_009_005))
        #expect(restored.hits.first?.id == "11111111-1111-1111-1111-111111111111")

        // Explicit lockAndZeroize frees handle & returns 0 hits
        engine.lockAndZeroize()
        #expect(engine.isLocked)
        #expect(engine.search(OmniSearchRequest(query: "github")).hits.isEmpty)
        engine2.lockAndZeroize()
    }

    @Test("QuickAccessKeyRouter supports Tab peek, Cmd+K focus, and Cmd+1..9 direct actions")
    func quickAccessKeyboardUpgrades() {
        #expect(
            QuickAccessKeyRouter.action(
                keyCode: QuickAccessKeyRouter.keyCodeTab,
                charactersIgnoringModifiers: "\t",
                modifiers: []
            ) == .togglePeek
        )
        #expect(
            QuickAccessKeyRouter.action(
                keyCode: QuickAccessKeyRouter.keyCodeK,
                charactersIgnoringModifiers: "k",
                modifiers: [.command]
            ) == .focusSearch
        )
        #expect(
            QuickAccessKeyRouter.action(
                keyCode: 18,
                charactersIgnoringModifiers: "1",
                modifiers: [.command]
            ) == .selectRow(0)
        )
        #expect(
            QuickAccessKeyRouter.action(
                keyCode: 25,
                charactersIgnoringModifiers: "9",
                modifiers: [.command]
            ) == .selectRow(8)
        )
    }
}
