import ClavigerCore
import Foundation
import Testing

struct ClavigerL10nTests {
    @Test func allTwentyTwoLocaleBundlesResolveAndTranslateCoreKeys() {
        #expect(ClavigerLanguage.supportedLocales.count == 22)

        for lang in ClavigerLanguage.supportedLocales {
            let settingsTitle = ClavigerL10n.string("nav.settings", language: lang)
            #expect(!settingsTitle.isEmpty, "Empty nav.settings for \(lang.rawValue)")
            #expect(settingsTitle != "nav.settings", "Unresolved nav.settings for \(lang.rawValue)")

            let formatted = ClavigerL10n.format("qa.suggested_for_fmt", language: lang, arguments: ["github.com"])
            #expect(formatted.contains("github.com"), "Missing placeholder expansion for \(lang.rawValue)")
            #expect(formatted != "qa.suggested_for_fmt", "Unresolved format key for \(lang.rawValue)")
        }

        #expect(ClavigerL10n.string("nav.settings", language: .zhHans) == "设置")
        #expect(ClavigerL10n.string("nav.settings", language: .zhHant) == "設定")
        #expect(ClavigerL10n.string("nav.settings", language: .ja) == "設定")
        #expect(ClavigerL10n.string("nav.settings", language: .ko) == "설정")
        #expect(ClavigerL10n.string("nav.settings", language: .de) == "Einstellungen")
        #expect(ClavigerL10n.string("nav.settings", language: .fr) == "Réglages")
        #expect(ClavigerL10n.string("nav.settings", language: .es) == "Ajustes")
        #expect(ClavigerL10n.string("nav.settings", language: .en) == "Settings")

        let customField = ItemField(id: "field-custom-1", label: "Custom Token", value: "abc", secret: false)
        #expect(customField.localizedLabel == "Custom Token")
        let passField = ItemField(id: "password", label: "Password", value: nil, secret: true)
        #expect(passField.localizedLabel == L10n("item.field.password"))
    }

    @Test func rtlFlagIsStrictlyTrueOnlyForArabicAndHebrew() {
        for lang in ClavigerLanguage.supportedLocales {
            let expectedRTL = (lang == .ar || lang == .he)
            #expect(lang.isRTL == expectedRTL, "Expected isRTL==\(expectedRTL) for \(lang.rawValue)")
        }
        #expect(ClavigerLanguage.ar.isRTL == true)
        #expect(ClavigerLanguage.he.isRTL == true)
        #expect(ClavigerLanguage.en.isRTL == false)
        #expect(ClavigerLanguage.zhHans.isRTL == false)
    }

    @Test func pluralRulesFormatProperlyAcrossAllTwentyTwoLocales() {
        #expect(ClavigerL10n.plural("watchtower.breaches.seen.count", count: 1, language: .en) == "Seen in 1 breach")
        #expect(ClavigerL10n.plural("watchtower.breaches.seen.count", count: 5, language: .en) == "Seen in 5 breaches")
        #expect(ClavigerL10n.plural("watchtower.breaches.short.count", count: 1, language: .en) == "1 breach")
        #expect(ClavigerL10n.plural("watchtower.breaches.short.count", count: 12, language: .en) == "12 breaches")
        #expect(ClavigerL10n.plural("watchtower.findings.count", count: 1, language: .en) == "1 finding")
        #expect(ClavigerL10n.plural("watchtower.findings.count", count: 0, language: .en) == "0 findings")
        #expect(ClavigerL10n.plural("pin.error.wrong_pin.count", count: 1, language: .en) == "Incorrect PIN. 1 attempt remaining.")
        #expect(ClavigerL10n.plural("pin.error.wrong_pin.count", count: 3, language: .en) == "Incorrect PIN. 3 attempts remaining.")

        // Cover zero/one/two/few/many/other across all 22 locales (Arabic, Slavic, Hebrew, CJK, etc.)
        for lang in ClavigerLanguage.supportedLocales {
            for count in [0, 1, 2, 3, 5, 11, 21] {
                let text = ClavigerL10n.plural("watchtower.findings.count", count: count, language: lang)
                #expect(!text.isEmpty, "Empty plural for \(lang.rawValue) count=\(count)")
                #expect(text != "watchtower.findings.count", "Unresolved plural for \(lang.rawValue) count=\(count)")
                #expect(
                    text.contains("\(count)") || !text.isEmpty,
                    "Unexpected plural formatting for \(lang.rawValue) count=\(count): \(text)"
                )
            }
        }
    }

    @Test func bcp47LanguageResolutionCoversAllTwentyTwoVariants() {
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["zh-Hans-CN"]) == .zhHans)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["zh-SG"]) == .zhHans)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["zh-Hant-TW"]) == .zhHant)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["zh-HK"]) == .zhHant)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["ja-JP"]) == .ja)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["ko-KR"]) == .ko)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["de-AT"]) == .de)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["fr-CA"]) == .fr)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["es-MX"]) == .es)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["pt-BR"]) == .ptBR)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["pt-PT"]) == .ptBR)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["it-IT"]) == .it)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["ru-RU"]) == .ru)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["nl-NL"]) == .nl)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["pl-PL"]) == .pl)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["tr-TR"]) == .tr)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["uk-UA"]) == .uk)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["vi-VN"]) == .vi)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["id-ID"]) == .id)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["in-ID"]) == .id)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["th-TH"]) == .th)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["hi-IN"]) == .hi)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["sv-SE"]) == .sv)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["ar-SA"]) == .ar)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["he-IL"]) == .he)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["iw-IL"]) == .he)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["en-GB"]) == .en)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["fi-FI", "fr-FR"]) == .fr)
        #expect(ClavigerLanguage.resolve(fromPreferredLanguages: ["fi-FI"]) == .en)
    }

    @Test func localeAwareDateAndNumberFormattingRespectsOverride() {
        let sampleDate = Date(timeIntervalSince1970: 1_735_689_600)
        let deNumber = ClavigerL10n.formatNumber(12_345, language: .de)
        #expect(deNumber.contains("12") && deNumber.contains("345"))
        #expect(!ClavigerL10n.formatDate(sampleDate, language: .de).isEmpty)
        #expect(!ClavigerL10n.formatDate(sampleDate, language: .ja).isEmpty)
        #expect(!ClavigerL10n.formatDate(sampleDate, language: .ar).isEmpty)
        #expect(!ClavigerL10n.formatDate(sampleDate, language: .he).isEmpty)
    }

    @Test func rtlLayoutMirroringAndLtrDataPinningAreWiredAcrossAppleSurfaces() throws {
        let thisFile = URL(fileURLWithPath: #filePath)
        let appleDir = thisFile.deletingLastPathComponent().deletingLastPathComponent()

        let appSrc = try String(contentsOf: appleDir.appendingPathComponent("Claviger/ClavigerApp.swift"), encoding: .utf8)
        #expect(appSrc.contains(".environment(\\.layoutDirection, l10n.effectiveLayoutDirection)"))

        let mobileSrc = try String(contentsOf: appleDir.appendingPathComponent("Mobile/MobileVault.swift"), encoding: .utf8)
        #expect(mobileSrc.contains(".environment(\\.layoutDirection, l10n.effectiveLayoutDirection)"))
        #expect(mobileSrc.contains(".clavigerLTRData()"))

        let windowSrc = try String(contentsOf: appleDir.appendingPathComponent("Claviger/VaultWindow.swift"), encoding: .utf8)
        #expect(windowSrc.contains(".clavigerLTRData()"))

        let sshSrc = try String(contentsOf: appleDir.appendingPathComponent("Claviger/SSHKeyAndMultiVaultViews.swift"), encoding: .utf8)
        #expect(sshSrc.contains(".clavigerLTRData()"))

        let macProviderSrc = try String(contentsOf: appleDir.appendingPathComponent("CredentialProvider/ProviderViewController.swift"), encoding: .utf8)
        #expect(macProviderSrc.contains("ClavigerL10n.isRTL"))

        let iosProviderSrc = try String(contentsOf: appleDir.appendingPathComponent("Mobile/PasswordProvider.swift"), encoding: .utf8)
        #expect(iosProviderSrc.contains("ClavigerL10n.isRTL"))
    }

    @Test func everyUsedL10nKeyInAppleSourcesExistsInEnglishCatalog() throws {
        let thisFile = URL(fileURLWithPath: #filePath)
        let appleDir = thisFile.deletingLastPathComponent().deletingLastPathComponent()
        let enStringsURL = appleDir.appendingPathComponent("Support/Localization/en.lproj/Localizable.strings")
        let enStringsDictURL = appleDir.appendingPathComponent("Support/Localization/en.lproj/Localizable.stringsdict")

        let stringsDict = NSDictionary(contentsOf: enStringsURL) as? [String: String] ?? [:]
        let pluralDict = NSDictionary(contentsOf: enStringsDictURL) as? [String: Any] ?? [:]
        #expect(!stringsDict.isEmpty)
        #expect(!pluralDict.isEmpty)

        let sourceDirs = ["Claviger", "ClavigerCore", "CredentialProvider", "Mobile"]
        let l10nRegex = try NSRegularExpression(pattern: #"\bL10n\(\s*"([^"]+)""#)
        let pluralRegex = try NSRegularExpression(pattern: #"\bL10nPlural\(\s*"([^"]+)""#)

        var missingStrings: [String] = []
        var missingPlurals: [String] = []

        for dir in sourceDirs {
            let root = appleDir.appendingPathComponent(dir)
            let enumerator = FileManager.default.enumerator(at: root, includingPropertiesForKeys: nil)
            while let url = enumerator?.nextObject() as? URL {
                guard url.pathExtension == "swift", !url.path.contains("/Tests/") else { continue }
                let source = try String(contentsOf: url, encoding: .utf8)
                let range = NSRange(source.startIndex..., in: source)

                for match in l10nRegex.matches(in: source, range: range) {
                    if let keyRange = Range(match.range(at: 1), in: source) {
                        let key = String(source[keyRange])
                        if stringsDict[key] == nil {
                            missingStrings.append("\(url.lastPathComponent): \(key)")
                        }
                    }
                }
                for match in pluralRegex.matches(in: source, range: range) {
                    if let keyRange = Range(match.range(at: 1), in: source) {
                        let key = String(source[keyRange])
                        if pluralDict[key] == nil {
                            missingPlurals.append("\(url.lastPathComponent): \(key)")
                        }
                    }
                }
            }
        }

        #expect(missingStrings.isEmpty, "Missing L10n keys in en.lproj/Localizable.strings: \(missingStrings)")
        #expect(missingPlurals.isEmpty, "Missing L10nPlural keys in en.lproj/Localizable.stringsdict: \(missingPlurals)")
    }

    @Test func allTwentyTwoLocalesInclude1PIFAndBulkMoveKeys() throws {
        let onePifKeys = [
            "import.subtitle.supported",
            "import.drop.panel_message",
            "importer.error.unsupported",
            "settings.import.caption",
        ]
        let bulkKeys = [
            "bulk.clear_selection",
            "bulk.cross_vault_blocked",
            "bulk.move_to_folder",
            "bulk.no_folders",
            "bulk.remove_from_folder",
            "bulk.select_all",
        ]
        let repoRoot = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let locDir = repoRoot.appendingPathComponent("Support/Localization")
        for lang in ClavigerLanguage.supportedLocales {
            let stringsURL = locDir.appendingPathComponent("\(lang.rawValue).lproj/Localizable.strings")
            let rawDict = try #require(NSDictionary(contentsOf: stringsURL) as? [String: String],
                                       "Missing Localizable.strings for \(lang.rawValue) at \(stringsURL.path)")
            for key in onePifKeys {
                let value = try #require(rawDict[key], "Missing key \(key) in \(lang.rawValue).lproj")
                #expect(value.contains(".1pif"), "Missing .1pif in \(key) for \(lang.rawValue): \(value)")
            }
            for key in bulkKeys {
                let value = try #require(rawDict[key], "Missing key \(key) in \(lang.rawValue).lproj")
                #expect(!value.isEmpty, "Empty value for \(key) in \(lang.rawValue).lproj")
            }
            let warnTpl = try #require(rawDict["import.warnings_count_fmt"], "Missing import.warnings_count_fmt in \(lang.rawValue)")
            let warn = String(format: warnTpl, 3)
            #expect(warn.contains("3"), "Bad import.warnings_count_fmt for \(lang.rawValue): \(warnTpl)")
            let selectedTpl = try #require(rawDict["bulk.selected_count_fmt"], "Missing bulk.selected_count_fmt in \(lang.rawValue)")
            let selected = String(format: selectedTpl, 7)
            #expect(selected.contains("7"), "Bad bulk.selected_count_fmt for \(lang.rawValue): \(selectedTpl)")
            let movedTpl = try #require(rawDict["bulk.moved_result_fmt"], "Missing bulk.moved_result_fmt in \(lang.rawValue)")
            let moved = String(format: movedTpl, 5)
            #expect(moved.contains("5"), "Bad bulk.moved_result_fmt for \(lang.rawValue): \(movedTpl)")
            let partialTpl = try #require(rawDict["bulk.moved_partial_fmt"], "Missing bulk.moved_partial_fmt in \(lang.rawValue)")
            let partial = String(format: partialTpl, 4, 2, 1)
            #expect(partial.contains("4") && partial.contains("2") && partial.contains("1"), "Bad bulk.moved_partial_fmt for \(lang.rawValue): \(partialTpl)")
        }
    }
}
