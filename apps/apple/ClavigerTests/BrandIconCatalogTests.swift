@testable import ClavigerCore
import CoreGraphics
import Foundation
import XCTest

final class BrandIconCatalogTests: XCTestCase {
    func testCatalogHasAtLeast200UniqueOfflineIcons() {
        let icons = BrandIconResolver.allIcons
        XCTAssertGreaterThanOrEqual(icons.count, 200)
        XCTAssertEqual(icons.count, BrandIconResolver.count)
        let ids = Set(icons.map(\.id))
        XCTAssertEqual(ids.count, icons.count, "All brand icon IDs must be unique")
    }

    func testSubdomainSpecificHostResolutionBeatsParentDomain() {
        XCTAssertEqual(BrandIconResolver.resolve(name: "Work Mail", host: "mail.google.com")?.id, "gmail")
        XCTAssertEqual(BrandIconResolver.resolve(name: "Docs", host: "https://drive.google.com/drive/u/0")?.id, "googledrive")
        XCTAssertEqual(BrandIconResolver.resolve(name: "Cloud", host: "console.cloud.google.com")?.id, "googlecloud")
        XCTAssertEqual(BrandIconResolver.resolve(name: "AI", host: "gemini.google.com")?.id, "googlegemini")
        XCTAssertEqual(BrandIconResolver.resolve(name: "Search", host: "www.google.com")?.id, "google")

        XCTAssertEqual(BrandIconResolver.resolve(name: "Prod", host: "us-east-1.console.aws.amazon.com")?.id, "amazonaws")
        XCTAssertEqual(BrandIconResolver.resolve(name: "Shop", host: "www.amazon.com")?.id, "amazon")

        XCTAssertEqual(BrandIconResolver.resolve(name: "API", host: "platform.openai.com")?.id, "openai")
        XCTAssertEqual(BrandIconResolver.resolve(name: "Chat", host: "chat.openai.com")?.id, "openai")
        XCTAssertEqual(BrandIconResolver.resolve(name: "ChatGPT", host: "https://chatgpt.com/")?.id, "openai")
        XCTAssertEqual(BrandIconResolver.resolve(name: "Assistant", host: "claude.ai")?.id, "claude")
        XCTAssertEqual(BrandIconResolver.resolve(name: "Console", host: "console.anthropic.com")?.id, "anthropic")
        XCTAssertEqual(BrandIconResolver.resolve(name: "Grok", host: "https://x.ai/api")?.id, "grok")

        XCTAssertEqual(BrandIconResolver.resolve(name: "WeChat MP", host: "mp.weixin.qq.com")?.id, "wechat")
        XCTAssertEqual(BrandIconResolver.resolve(name: "QQ Mail", host: "mail.qq.com")?.id, "qq")
        XCTAssertEqual(BrandIconResolver.resolve(name: "Outlook", host: "outlook.live.com")?.id, "microsoftoutlook")
        XCTAssertEqual(BrandIconResolver.resolve(name: "Azure", host: "portal.azure.com")?.id, "microsoftazure")
        XCTAssertEqual(BrandIconResolver.resolve(name: "MS", host: "account.microsoft.com")?.id, "microsoft")
    }

    func testChineseAndEnglishTitleFallback() {
        XCTAssertEqual(BrandIconResolver.resolve(name: "微信", host: nil)?.id, "wechat")
        XCTAssertEqual(BrandIconResolver.resolve(name: "我的微信账号", host: nil)?.id, "wechat")
        XCTAssertEqual(BrandIconResolver.resolve(name: "支付宝", host: nil)?.id, "alipay")
        XCTAssertEqual(BrandIconResolver.resolve(name: "谷歌", host: nil)?.id, "google")
        XCTAssertEqual(BrandIconResolver.resolve(name: "谷歌邮箱", host: nil)?.id, "gmail")
        XCTAssertEqual(BrandIconResolver.resolve(name: "百度", host: nil)?.id, "baidu")
        XCTAssertEqual(BrandIconResolver.resolve(name: "哔哩哔哩", host: nil)?.id, "bilibili")
        XCTAssertEqual(BrandIconResolver.resolve(name: "B站", host: nil)?.id, "bilibili")
        XCTAssertEqual(BrandIconResolver.resolve(name: "淘宝", host: nil)?.id, "taobao")
        XCTAssertEqual(BrandIconResolver.resolve(name: "飞书", host: nil)?.id, "bytedance")
        XCTAssertEqual(BrandIconResolver.resolve(name: "钉钉", host: nil)?.id, "dingtalk")
        XCTAssertEqual(BrandIconResolver.resolve(name: "银联", host: nil)?.id, "unionpay")
        XCTAssertEqual(BrandIconResolver.resolve(name: "携程", host: nil)?.id, "tripdotcom")
        XCTAssertEqual(BrandIconResolver.resolve(name: "OpenAI Personal", host: nil)?.id, "openai")
        XCTAssertEqual(BrandIconResolver.resolve(name: "mail.google.com - work", host: nil)?.id, "gmail")
        XCTAssertEqual(BrandIconResolver.resolve(name: "X", host: nil)?.id, "x")
    }

    func testUnknownServiceAndFalsePositiveGuardsFallBackToNil() {
        XCTAssertNil(BrandIconResolver.resolve(name: "Internal Homelab Router", host: "router.unknown.example"))
        XCTAssertNil(BrandIconResolver.resolve(name: "X-Ray Lab Portal", host: "xray.hospital.example"))
        XCTAssertNil(BrandIconResolver.resolve(name: "My Custom Localhost App", host: "localhost:8080"))
        XCTAssertNil(BrandIconResolver.resolve(name: "", host: nil))
    }

    func testEveryBundledIconParsesToValidNonEmptyCGPath() throws {
        for icon in BrandIconResolver.allIcons {
            let path = try SVGPathParser.parse(icon.svgPath)
            XCTAssertFalse(path.isEmpty, "Icon '\(icon.id)' parsed to an empty path")
            let bounds = path.boundingBoxOfPath
            XCTAssertFalse(bounds.isNull || bounds.isEmpty, "Icon '\(icon.id)' has empty bounds")
            XCTAssertTrue(bounds.origin.x.isFinite && bounds.origin.y.isFinite, "Icon '\(icon.id)' has non-finite origin")
            XCTAssertTrue(bounds.width.isFinite && bounds.height.isFinite, "Icon '\(icon.id)' has non-finite size")
            XCTAssertGreaterThan(bounds.width, 0.5, "Icon '\(icon.id)' width unexpectedly tiny: \(bounds)")
            XCTAssertGreaterThan(bounds.height, 0.5, "Icon '\(icon.id)' height unexpectedly tiny: \(bounds)")
            XCTAssertNotNil(SVGPathParser.cachedPath(for: icon), "Cached path lookup failed for '\(icon.id)'")
        }
    }

    func testWCAGAdaptiveContrastClassification() {
        let apple = BrandIconResolver.icon(id: "apple")
        let github = BrandIconResolver.icon(id: "github")
        let gmail = BrandIconResolver.icon(id: "gmail")
        let snapchat = BrandIconResolver.icon(id: "snapchat")
        let huggingface = BrandIconResolver.icon(id: "huggingface")

        XCTAssertEqual(apple?.isVeryDark, true)
        XCTAssertEqual(github?.isVeryDark, true)
        XCTAssertEqual(gmail?.isVeryDark, false)
        XCTAssertEqual(gmail?.prefersDarkGlyph, false)
        XCTAssertEqual(snapchat?.prefersDarkGlyph, true)
        XCTAssertEqual(huggingface?.prefersDarkGlyph, true)
    }

    func testPackedArcFlagsParseCorrectly() throws {
        // Classic Simple Icons packed arc flag pattern: a1 1 0 012 3
        let path = try SVGPathParser.parse("M2 2a4 4 0 018 0a4 4 0 10-8 0z")
        XCTAssertFalse(path.isEmpty)
        let bounds = path.boundingBoxOfPath
        XCTAssertGreaterThan(bounds.width, 7.0)
    }
}
