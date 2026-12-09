package dev.claviger.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BrandIconCatalogTest {
    @Test
    fun catalogHasAtLeast200UniqueOfflineIcons() {
        val icons = BrandIconResolver.allIcons
        assertTrue("Expected at least 200 brand icons, got ${icons.size}", icons.size >= 200)
        assertEquals(icons.size, BrandIconResolver.count)
        assertEquals(icons.size, icons.map { it.id }.toSet().size)
    }

    @Test
    fun subdomainSpecificHostResolutionBeatsParentDomain() {
        assertEquals("gmail", BrandIconResolver.resolve(name = "Work Mail", host = "mail.google.com")?.id)
        assertEquals("googledrive", BrandIconResolver.resolve(name = "Docs", host = "https://drive.google.com/drive/u/0")?.id)
        assertEquals("googlecloud", BrandIconResolver.resolve(name = "Cloud", host = "console.cloud.google.com")?.id)
        assertEquals("googlegemini", BrandIconResolver.resolve(name = "AI", host = "gemini.google.com")?.id)
        assertEquals("google", BrandIconResolver.resolve(name = "Search", host = "www.google.com")?.id)

        assertEquals("amazonaws", BrandIconResolver.resolve(name = "Prod", host = "us-east-1.console.aws.amazon.com")?.id)
        assertEquals("amazon", BrandIconResolver.resolve(name = "Shop", host = "www.amazon.com")?.id)

        assertEquals("openai", BrandIconResolver.resolve(name = "API", host = "platform.openai.com")?.id)
        assertEquals("openai", BrandIconResolver.resolve(name = "Chat", host = "chat.openai.com")?.id)
        assertEquals("openai", BrandIconResolver.resolve(name = "ChatGPT", host = "https://chatgpt.com/")?.id)
        assertEquals("claude", BrandIconResolver.resolve(name = "Assistant", host = "claude.ai")?.id)
        assertEquals("anthropic", BrandIconResolver.resolve(name = "Console", host = "console.anthropic.com")?.id)
        assertEquals("grok", BrandIconResolver.resolve(name = "Grok", host = "https://x.ai/api")?.id)

        assertEquals("wechat", BrandIconResolver.resolve(name = "WeChat MP", host = "mp.weixin.qq.com")?.id)
        assertEquals("qq", BrandIconResolver.resolve(name = "QQ Mail", host = "mail.qq.com")?.id)
        assertEquals("microsoftoutlook", BrandIconResolver.resolve(name = "Outlook", host = "outlook.live.com")?.id)
        assertEquals("microsoftazure", BrandIconResolver.resolve(name = "Azure", host = "portal.azure.com")?.id)
        assertEquals("microsoft", BrandIconResolver.resolve(name = "MS", host = "account.microsoft.com")?.id)

        // Secondary URIs list fallback when primary host is blank
        assertEquals(
            "github",
            BrandIconResolver.resolve(name = "Code", host = null, uris = listOf("https://gist.github.com/u"))?.id,
        )
    }

    @Test
    fun chineseAndEnglishTitleFallbackMatchesExpectedBrands() {
        assertEquals("wechat", BrandIconResolver.resolve(name = "微信")?.id)
        assertEquals("wechat", BrandIconResolver.resolve(name = "我的微信账号")?.id)
        assertEquals("alipay", BrandIconResolver.resolve(name = "支付宝")?.id)
        assertEquals("google", BrandIconResolver.resolve(name = "谷歌")?.id)
        assertEquals("gmail", BrandIconResolver.resolve(name = "谷歌邮箱")?.id)
        assertEquals("baidu", BrandIconResolver.resolve(name = "百度")?.id)
        assertEquals("bilibili", BrandIconResolver.resolve(name = "哔哩哔哩")?.id)
        assertEquals("bilibili", BrandIconResolver.resolve(name = "B站")?.id)
        assertEquals("taobao", BrandIconResolver.resolve(name = "淘宝")?.id)
        assertEquals("bytedance", BrandIconResolver.resolve(name = "飞书")?.id)
        assertEquals("dingtalk", BrandIconResolver.resolve(name = "钉钉")?.id)
        assertEquals("unionpay", BrandIconResolver.resolve(name = "银联")?.id)
        assertEquals("tripdotcom", BrandIconResolver.resolve(name = "携程")?.id)
        assertEquals("openai", BrandIconResolver.resolve(name = "OpenAI Personal")?.id)
        assertEquals("gmail", BrandIconResolver.resolve(name = "mail.google.com - work")?.id)
        assertEquals("x", BrandIconResolver.resolve(name = "X")?.id)
    }

    @Test
    fun unknownServicesAndFalsePositiveGuardsFallBackToNull() {
        assertNull(BrandIconResolver.resolve(name = "Internal Homelab Router", host = "router.unknown.example"))
        assertNull(BrandIconResolver.resolve(name = "X-Ray Lab Portal", host = "xray.hospital.example"))
        assertNull(BrandIconResolver.resolve(name = "My Custom Localhost App", host = "localhost:8080"))
        assertNull(BrandIconResolver.resolve(name = "", host = null))
    }

    @Test
    fun everyBundledIconParsesCleanlyIntoComposePathNodesAndImageVector() {
        for (icon in BrandIconResolver.allIcons) {
            val nodes = BrandIconVectorCache.parseNodes(icon)
            assertFalse("Icon '${icon.id}' produced empty PathNodes", nodes.isEmpty())
            val vector = BrandIconVectorCache.imageVector(icon)
            assertNotNull("Icon '${icon.id}' failed to build ImageVector", vector)
            assertEquals(24f, vector.viewportWidth, 0.01f)
            assertEquals(24f, vector.viewportHeight, 0.01f)
        }
    }

    @Test
    fun wcagAdaptiveContrastClassifiesDarkAndBrightBrands() {
        assertEquals(true, BrandIconResolver.icon("apple")?.isVeryDark)
        assertEquals(true, BrandIconResolver.icon("github")?.isVeryDark)
        assertEquals(false, BrandIconResolver.icon("gmail")?.isVeryDark)
        assertEquals(false, BrandIconResolver.icon("gmail")?.prefersDarkGlyph)
        assertEquals(true, BrandIconResolver.icon("snapchat")?.prefersDarkGlyph)
        assertEquals(true, BrandIconResolver.icon("huggingface")?.prefersDarkGlyph)
    }
}
