package dev.claviger.android

import java.io.File
import javax.xml.parsers.DocumentBuilderFactory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidI18nTest {
    private val resRoot: File
        get() {
            val candidates = listOf(File("../res"), File("res"), File("apps/android/res"))
            return candidates.first { it.isDirectory }
        }

    @Test
    fun normalizesBcp47LocaleTagsAcrossAll22LocalesAndRtl() {
        assertEquals("system", AppLocaleManager.normalizeTag(null))
        assertEquals("system", AppLocaleManager.normalizeTag(""))
        assertEquals("en", AppLocaleManager.normalizeTag("en-US"))
        assertEquals("zh-Hans", AppLocaleManager.normalizeTag("zh_CN"))
        assertEquals("zh-Hans", AppLocaleManager.normalizeTag("zh-Hans-CN"))
        assertEquals("zh-Hant", AppLocaleManager.normalizeTag("zh_TW"))
        assertEquals("zh-Hant", AppLocaleManager.normalizeTag("zh-HK"))
        assertEquals("ja", AppLocaleManager.normalizeTag("ja-JP"))
        assertEquals("ko", AppLocaleManager.normalizeTag("ko-KR"))
        assertEquals("de", AppLocaleManager.normalizeTag("de-DE"))
        assertEquals("fr", AppLocaleManager.normalizeTag("fr-FR"))
        assertEquals("es", AppLocaleManager.normalizeTag("es-ES"))
        assertEquals("pt-BR", AppLocaleManager.normalizeTag("pt-BR"))
        assertEquals("pt-BR", AppLocaleManager.normalizeTag("pt_PT"))
        assertEquals("it", AppLocaleManager.normalizeTag("it-IT"))
        assertEquals("ru", AppLocaleManager.normalizeTag("ru-RU"))
        assertEquals("nl", AppLocaleManager.normalizeTag("nl-NL"))
        assertEquals("pl", AppLocaleManager.normalizeTag("pl-PL"))
        assertEquals("tr", AppLocaleManager.normalizeTag("tr-TR"))
        assertEquals("uk", AppLocaleManager.normalizeTag("uk-UA"))
        assertEquals("vi", AppLocaleManager.normalizeTag("vi-VN"))
        assertEquals("id", AppLocaleManager.normalizeTag("in-ID"))
        assertEquals("th", AppLocaleManager.normalizeTag("th-TH"))
        assertEquals("hi", AppLocaleManager.normalizeTag("hi-IN"))
        assertEquals("sv", AppLocaleManager.normalizeTag("sv-SE"))
        assertEquals("ar", AppLocaleManager.normalizeTag("ar-SA"))
        assertEquals("he", AppLocaleManager.normalizeTag("iw-IL"))
        assertTrue(AppLocaleManager.isRtlTag("ar"))
        assertTrue(AppLocaleManager.isRtlTag("he"))
        assertTrue(AppLocaleManager.isRtlTag("iw-IL"))
        assertEquals(23, AppLocaleManager.supportedLanguages.size)
    }

    @Test
    fun shipsAll22StringsXmlWithFullKeyPluralsAndPlaceholderParity() {
        val dirs = listOf(
            "values",
            "values-b+zh+Hans",
            "values-b+zh+Hant",
            "values-ja",
            "values-ko",
            "values-de",
            "values-fr",
            "values-es",
            "values-pt-rBR",
            "values-it",
            "values-ru",
            "values-nl",
            "values-pl",
            "values-tr",
            "values-uk",
            "values-vi",
            "values-id",
            "values-th",
            "values-hi",
            "values-sv",
            "values-ar",
            "values-he",
        )
        val placeholderRegex = Regex("%\\d+\\$[sd]")

        fun parseXml(file: File): Pair<Map<String, String>, Map<String, Pair<String, String>>> {
            val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file)
            val strings = mutableMapOf<String, String>()
            val stringNodes = doc.getElementsByTagName("string")
            for (i in 0 until stringNodes.length) {
                val el = stringNodes.item(i)
                val name = el.attributes.getNamedItem("name").nodeValue
                strings[name] = el.textContent
            }
            val plurals = mutableMapOf<String, Pair<String, String>>()
            val pluralNodes = doc.getElementsByTagName("plurals")
            for (i in 0 until pluralNodes.length) {
                val el = pluralNodes.item(i)
                val name = el.attributes.getNamedItem("name").nodeValue
                var one = ""
                var other = ""
                val children = el.childNodes
                for (j in 0 until children.length) {
                    val c = children.item(j)
                    if (c.nodeName == "item") {
                        when (c.attributes.getNamedItem("quantity").nodeValue) {
                            "one" -> one = c.textContent
                            "other" -> other = c.textContent
                        }
                    }
                }
                plurals[name] = one to other
            }
            return strings to plurals
        }

        val (enStrings, enPlurals) = parseXml(File(resRoot, "values/strings.xml"))
        assertTrue("Expected >= 70 Android strings", enStrings.size >= 70)
        assertTrue("Expected >= 2 Android plurals", enPlurals.size >= 2)

        for (dir in dirs) {
            val f = File(resRoot, "$dir/strings.xml")
            assertTrue("Missing $dir/strings.xml", f.isFile)
            val (locStrings, locPlurals) = parseXml(f)
            assertEquals("$dir string key parity", enStrings.keys, locStrings.keys)
            assertEquals("$dir plural key parity", enPlurals.keys, locPlurals.keys)
            for ((k, enVal) in enStrings) {
                val locVal = locStrings.getValue(k)
                assertTrue("$dir.$k empty", locVal.isNotBlank())
                val enPh = placeholderRegex.findAll(enVal).map { it.value }.sorted().toList()
                val locPh = placeholderRegex.findAll(locVal).map { it.value }.sorted().toList()
                assertEquals("$dir.$k placeholder mismatch", enPh, locPh)
            }
        }

        val localesConfig = File(resRoot, "xml/locales_config.xml").readText()
        for (tag in listOf(
            "en", "zh-Hans", "zh-Hant", "ja", "ko", "de", "fr", "es",
            "pt-BR", "it", "ru", "nl", "pl", "tr", "uk", "vi",
            "id", "th", "hi", "sv", "ar", "he",
        )) {
            assertTrue("locales_config.xml missing $tag", localesConfig.contains("android:name=\"$tag\""))
        }
    }
}
