package dev.claviger.android

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.PathNode
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import java.net.URI
import java.util.concurrent.ConcurrentHashMap
import kotlin.math.pow

/**
 * Offline-bundled official brand vector icon (24x24 SVG viewBox).
 * Sources: Simple Icons (CC0-1.0), Remix Icon (Apache-2.0), Boxicons (MIT).
 * Strictly zero network requests at runtime.
 */
@Immutable
data class BrandIcon(
    val id: String,
    val title: String,
    val hexRgb: Int,
    val svgPath: String,
    val domains: List<String>,
    val aliases: List<String>,
) {
    val red: Double get() = ((hexRgb ushr 16) and 0xFF) / 255.0
    val green: Double get() = ((hexRgb ushr 8) and 0xFF) / 255.0
    val blue: Double get() = (hexRgb and 0xFF) / 255.0

    /** WCAG 2.1 relative luminance in [0, 1]. */
    val relativeLuminance: Double
        get() {
            fun linearize(c: Double): Double =
                if (c <= 0.04045) c / 12.92 else ((c + 0.055) / 1.055).pow(2.4)
            return 0.2126 * linearize(red) + 0.7152 * linearize(green) + 0.0722 * linearize(blue)
        }

    /** True for near-black brands needing an elevated neutral container in Dark Mode. */
    val isVeryDark: Boolean get() = relativeLuminance < 0.045

    /** True when a dark ink glyph provides stronger WCAG contrast than pure white. */
    val prefersDarkGlyph: Boolean
        get() {
            val lum = relativeLuminance
            val contrastWhite = 1.05 / (lum + 0.05)
            val contrastDark = (lum + 0.05) / (0.00972 + 0.05)
            return contrastWhite < 3.0 && contrastDark > contrastWhite
        }
}

/**
 * Offline domain- and title-based resolver for bundled official brand icons.
 */
object BrandIconResolver {
    val allIcons: List<BrandIcon> get() = BrandIconCatalogData.allIcons
    val count: Int get() = BrandIconCatalogData.COUNT

    private data class PhraseAlias(val phrase: String, val isAscii: Boolean, val icon: BrandIcon)

    private class Index(icons: List<BrandIcon>) {
        val byId: Map<String, BrandIcon>
        val byDomain: Map<String, BrandIcon>
        val byAlias: Map<String, BrandIcon>
        val phraseAliases: List<PhraseAlias>

        init {
            val idMap = HashMap<String, BrandIcon>(icons.size * 2)
            val domainMap = HashMap<String, BrandIcon>(icons.size * 3)
            val aliasMap = HashMap<String, BrandIcon>(icons.size * 3)
            val phrases = ArrayList<PhraseAlias>()

            for (icon in icons) {
                idMap[icon.id] = icon
                for (d in icon.domains) {
                    domainMap[d.lowercase()] = icon
                }
                for (a in icon.aliases) {
                    val norm = a.lowercase().trim()
                    if (norm.isEmpty()) continue
                    aliasMap[norm] = icon
                    val hasNonAscii = norm.any { it.code > 0x7F }
                    if (hasNonAscii || norm.contains(' ')) {
                        phrases.add(PhraseAlias(norm, !hasNonAscii, icon))
                    }
                }
            }
            // Longest phrases first so "谷歌邮箱" beats "谷歌" and "google drive" beats "google"
            phrases.sortByDescending { it.phrase.length }

            byId = idMap
            byDomain = domainMap
            byAlias = aliasMap
            phraseAliases = phrases
        }
    }

    private val index: Index by lazy { Index(BrandIconCatalogData.allIcons) }

    fun icon(id: String): BrandIcon? = index.byId[id.lowercase()]

    fun resolve(
        name: String,
        host: String? = null,
        uris: List<String> = emptyList(),
    ): BrandIcon? {
        if (!host.isNullOrBlank()) {
            lookupHost(extractNormalizedHost(host))?.let { return it }
        }
        for (uri in uris) {
            if (uri.isNotBlank()) {
                lookupHost(extractNormalizedHost(uri))?.let { return it }
            }
        }
        return lookupTitle(name)
    }

    fun extractNormalizedHost(raw: String): String {
        var s = raw.trim().lowercase()
        if (s.isEmpty() || s.startsWith("androidapp://")) return ""
        if (s.contains("://")) {
            val parsedHost = runCatching { URI(s).host?.lowercase().orEmpty() }.getOrDefault("")
            s = parsedHost.ifEmpty { s.substringAfter("://") }
        }
        val sepIdx = s.indexOfFirst { it == '/' || it == '?' || it == '#' }
        if (sepIdx >= 0) s = s.substring(0, sepIdx)
        val atIdx = s.lastIndexOf('@')
        if (atIdx >= 0) s = s.substring(atIdx + 1)
        val colonIdx = s.lastIndexOf(':')
        if (colonIdx >= 0) {
            val portPart = s.substring(colonIdx + 1)
            if (portPart.isNotEmpty() && portPart.all { it.isDigit() }) {
                s = s.substring(0, colonIdx)
            }
        }
        return s.trimEnd('.')
    }

    private fun lookupHost(host: String): BrandIcon? {
        if (host.isEmpty() || !host.contains('.')) return null
        val candidates = if (host.startsWith("www.")) listOf(host, host.removePrefix("www.")) else listOf(host)
        for (candidate in candidates) {
            val labels = candidate.split('.').filter { it.isNotEmpty() }
            if (labels.size < 2) continue
            for (i in 0..(labels.size - 2)) {
                val slice = labels.subList(i, labels.size).joinToString(".")
                index.byDomain[slice]?.let { return it }
            }
        }
        return null
    }

    private fun lookupTitle(rawName: String): BrandIcon? {
        val trimmed = rawName.trim().lowercase()
        if (trimmed.isEmpty()) return null

        if (trimmed == "x") return index.byId["x"]
        index.byAlias[trimmed]?.let { return it }
        index.byId[trimmed]?.let { return it }

        // Check embedded domain tokens (e.g. "mail.google.com - work")
        val roughTokens = trimmed.split(' ', '\t', '\n', '(', ')', '[', ']', ',', ';')
        for (tok in roughTokens) {
            if (tok.contains('.')) {
                lookupHost(extractNormalizedHost(tok))?.let { return it }
            }
        }

        // Multi-word & CJK aliases (longest first)
        for (entry in index.phraseAliases) {
            if (trimmed.contains(entry.phrase)) {
                if (entry.isAscii) {
                    if (matchesAsciiBoundary(trimmed, entry.phrase)) return entry.icon
                } else {
                    return entry.icon
                }
            }
        }

        // Word-boundary tokens (minimum length 2 to avoid matching single letters like "x")
        val words = trimmed.split(Regex("[^a-z0-9+]+")).filter { it.length >= 2 }
        for (word in words) {
            index.byAlias[word]?.let { return it }
            index.byId[word]?.let { return it }
        }

        return null
    }

    private fun matchesAsciiBoundary(haystack: String, needle: String): Boolean {
        var start = 0
        while (true) {
            val pos = haystack.indexOf(needle, start)
            if (pos < 0) return false
            val end = pos + needle.length
            val leftOk = pos == 0 || !isAsciiAlphaNum(haystack[pos - 1])
            val rightOk = end == haystack.length || !isAsciiAlphaNum(haystack[end])
            if (leftOk && rightOk) return true
            start = end
        }
    }

    private fun isAsciiAlphaNum(ch: Char): Boolean =
        (ch in 'a'..'z') || (ch in '0'..'9')
}

/**
 * Thread-safe cache converting bundled 24x24 SVG paths into Compose PathNodes & ImageVectors.
 */
object BrandIconVectorCache {
    private val nodeCache = ConcurrentHashMap<String, List<PathNode>>()
    private val vectorCache = ConcurrentHashMap<String, ImageVector>()

    fun parseNodes(icon: BrandIcon): List<PathNode> =
        nodeCache.computeIfAbsent(icon.id) {
            PathParser().parsePathString(icon.svgPath).toNodes()
        }

    fun imageVector(icon: BrandIcon): ImageVector =
        vectorCache.computeIfAbsent(icon.id) {
            val nodes = parseNodes(icon)
            ImageVector.Builder(
                name = "brand_${icon.id}",
                defaultWidth = 24.dp,
                defaultHeight = 24.dp,
                viewportWidth = 24f,
                viewportHeight = 24f,
            ).addPath(
                pathData = nodes,
                fill = SolidColor(Color.White),
            ).build()
        }
}

/**
 * Renders an official offline brand vector badge with WCAG adaptive Light/Dark contrast,
 * falling back cleanly to the hashed colored monogram when no brand matches.
 */
@Composable
fun ItemBrandBadge(
    name: String,
    uri: String = "",
    uris: List<String> = emptyList(),
    size: Dp,
) {
    val isDark = isSystemInDarkTheme()
    val brandIcon = remember(name, uri, uris) {
        BrandIconResolver.resolve(
            name = name,
            host = uri.ifBlank { null },
            uris = uris,
        )
    }
    val shape = RoundedCornerShape(size * ClavigerTokens.Badge.cornerRatio)

    if (brandIcon != null) {
        val vector = remember(brandIcon.id) { BrandIconVectorCache.imageVector(brandIcon) }
        val containerColor = if (isDark && brandIcon.isVeryDark) {
            ClavigerTokens.Badge.brandDarkNeutralFill
        } else {
            ClavigerTokens.Badge.colorFromHexRgb(brandIcon.hexRgb)
        }
        val glyphColor = if (isDark && brandIcon.isVeryDark) {
            Color.White
        } else if (brandIcon.prefersDarkGlyph) {
            ClavigerTokens.Badge.brandDarkInk
        } else {
            Color.White
        }
        val borderColor = if (isDark) {
            Color.White.copy(alpha = ClavigerTokens.Badge.brandBorderDarkAlpha)
        } else {
            MaterialTheme.colorScheme.onSurface.copy(alpha = ClavigerTokens.Badge.brandBorderLightAlpha)
        }

        Box(
            modifier = Modifier
                .size(size)
                .clip(shape)
                .background(containerColor)
                .border(ClavigerTokens.Stroke.hairline, borderColor, shape),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = vector,
                contentDescription = null,
                tint = glyphColor,
                modifier = Modifier.size(size * ClavigerTokens.Badge.brandGlyphRatio),
            )
        }
    } else {
        val bgColor = remember(name) { ClavigerTokens.Badge.colorForKey(name) }
        val monogram = name.trim().take(1).uppercase().ifEmpty { "?" }
        Box(
            modifier = Modifier
                .size(size)
                .clip(shape)
                .background(bgColor),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = monogram,
                color = Color.White,
                fontWeight = FontWeight.Bold,
                style = if (size >= ClavigerTokens.Badge.inspector) {
                    MaterialTheme.typography.titleMedium
                } else {
                    MaterialTheme.typography.bodyMedium
                },
            )
        }
    }
}
