package dev.claviger.android

import java.net.URI
import java.time.LocalDate
import java.time.YearMonth
import java.time.temporal.ChronoUnit
import java.util.Locale
import kotlin.math.ln

enum class VaultSourceKind {
    RemoteVaultwarden,
    LocalClaviger,
}

data class MountedVault(
    val id: String,
    val label: String,
    val kind: VaultSourceKind,
    val items: List<VaultItemSummary>,
    val folders: List<VaultFolderSummary> = emptyList(),
)

object TagSupport {
    private val TAG_CLEAN_REGEX = Regex("[^a-z0-9_\\-\\u4e00-\\u9fff]")
    private val INLINE_TAG_REGEX = Regex("(?:^|\\s)#([a-zA-Z0-9_\\-\\u4e00-\\u9fff]{1,48})")
    private val TAGS_LINE_REGEX = Regex("^\\s*tags:\\s*(?:#[a-z0-9_\\-\\u4e00-\\u9fff]+\\s*)*$", RegexOption.IGNORE_CASE)

    fun normalizeTag(raw: String): String {
        val cleaned = raw.trim().removePrefix("#").lowercase(Locale.ROOT).replace(TAG_CLEAN_REGEX, "")
        return cleaned.take(48)
    }

    fun parseTagsInput(raw: String): List<String> =
        raw.split(Regex("[\\s,;]+"))
            .map(::normalizeTag)
            .filter { it.isNotEmpty() }
            .distinct()

    fun extractItemTags(item: VaultItemSummary): List<String> {
        val seen = linkedSetOf<String>()
        for (t in item.tags) {
            val norm = normalizeTag(t)
            if (norm.isNotEmpty()) seen.add(norm)
        }
        for (match in INLINE_TAG_REGEX.findAll(item.notes)) {
            val norm = normalizeTag(match.groupValues[1])
            if (norm.isNotEmpty()) seen.add(norm)
        }
        return seen.toList()
    }

    fun upsertTagsInNotes(notes: String, tags: List<String>): String {
        val normalized = tags.map(::normalizeTag).filter { it.isNotEmpty() }.distinct()
        val lines = notes.split(Regex("\\r?\\n")).filterNot { TAGS_LINE_REGEX.matches(it) }.toMutableList()
        while (lines.isNotEmpty() && lines.last().isBlank()) {
            lines.removeAt(lines.lastIndex)
        }
        if (normalized.isNotEmpty()) {
            val tagLine = "Tags: " + normalized.joinToString(" ") { "#$it" }
            if (lines.isNotEmpty()) lines.add("")
            lines.add(tagLine)
        }
        return lines.joinToString("\n")
    }
}

sealed class MarkdownInline {
    data class Plain(val text: String) : MarkdownInline()
    data class Code(val text: String) : MarkdownInline()
    data class Bold(val text: String) : MarkdownInline()
    data class Italic(val text: String) : MarkdownInline()
    data class SafeLink(val label: String, val url: String) : MarkdownInline()
}

sealed class MarkdownBlock {
    data class Heading(val level: Int, val tokens: List<MarkdownInline>) : MarkdownBlock()
    data class BulletList(val items: List<List<MarkdownInline>>) : MarkdownBlock()
    data class OrderedList(val items: List<List<MarkdownInline>>) : MarkdownBlock()
    data class CodeBlock(val code: String) : MarkdownBlock()
    data class Paragraph(val tokens: List<MarkdownInline>) : MarkdownBlock()
}

object MarkdownNoteParser {
    private val HEADING_REGEX = Regex("^(#{1,3})\\s+(.+)$")
    private val BULLET_REGEX = Regex("^\\s*[-*]\\s+(.+)$")
    private val ORDERED_REGEX = Regex("^\\s*\\d+\\.\\s+(.+)$")
    private val INLINE_REGEX = Regex(
        "(\\[([^\\]]{1,200})]\\(([^)\\s]{1,1024})\\)|`([^`]{1,256})`|\\*\\*([^*]{1,256})\\*\\*|\\*([^*]{1,256})\\*)",
    )

    fun isSafeHref(rawHref: String): Boolean {
        val trimmed = rawHref.trim()
        if (trimmed.isEmpty()) return false
        return runCatching {
            val scheme = URI(trimmed).scheme?.lowercase(Locale.ROOT)
            scheme == "https" || scheme == "http" || scheme == "mailto"
        }.getOrDefault(false)
    }

    fun parseInline(text: String): List<MarkdownInline> {
        val out = mutableListOf<MarkdownInline>()
        var cursor = 0
        for (match in INLINE_REGEX.findAll(text)) {
            if (match.range.first > cursor) {
                out.add(MarkdownInline.Plain(text.substring(cursor, match.range.first)))
            }
            val linkLabel = match.groups[2]?.value
            val linkUrl = match.groups[3]?.value
            val codeText = match.groups[4]?.value
            val boldText = match.groups[5]?.value
            val italicText = match.groups[6]?.value
            when {
                linkLabel != null && linkUrl != null -> {
                    if (isSafeHref(linkUrl)) {
                        out.add(MarkdownInline.SafeLink(linkLabel, linkUrl.trim()))
                    } else {
                        out.add(MarkdownInline.Plain(linkLabel))
                    }
                }
                codeText != null -> out.add(MarkdownInline.Code(codeText))
                boldText != null -> out.add(MarkdownInline.Bold(boldText))
                italicText != null -> out.add(MarkdownInline.Italic(italicText))
            }
            cursor = match.range.last + 1
        }
        if (cursor < text.length) {
            out.add(MarkdownInline.Plain(text.substring(cursor)))
        }
        return out
    }

    fun parseBlocks(markdown: String): List<MarkdownBlock> {
        val lines = markdown.replace("\r\n", "\n").split("\n")
        val blocks = mutableListOf<MarkdownBlock>()
        var i = 0
        while (i < lines.size) {
            val line = lines[i]
            if (line.isBlank()) {
                i += 1
                continue
            }
            if (line.trim().startsWith("```")) {
                val codeLines = mutableListOf<String>()
                i += 1
                while (i < lines.size && !lines[i].trim().startsWith("```")) {
                    codeLines.add(lines[i])
                    i += 1
                }
                if (i < lines.size) i += 1
                blocks.add(MarkdownBlock.CodeBlock(codeLines.joinToString("\n")))
                continue
            }
            val heading = HEADING_REGEX.matchEntire(line)
            if (heading != null) {
                blocks.add(MarkdownBlock.Heading(heading.groupValues[1].length, parseInline(heading.groupValues[2].trim())))
                i += 1
                continue
            }
            if (BULLET_REGEX.matches(line)) {
                val items = mutableListOf<List<MarkdownInline>>()
                while (i < lines.size) {
                    val m = BULLET_REGEX.matchEntire(lines[i]) ?: break
                    items.add(parseInline(m.groupValues[1].trim()))
                    i += 1
                }
                blocks.add(MarkdownBlock.BulletList(items))
                continue
            }
            if (ORDERED_REGEX.matches(line)) {
                val items = mutableListOf<List<MarkdownInline>>()
                while (i < lines.size) {
                    val m = ORDERED_REGEX.matchEntire(lines[i]) ?: break
                    items.add(parseInline(m.groupValues[1].trim()))
                    i += 1
                }
                blocks.add(MarkdownBlock.OrderedList(items))
                continue
            }
            val para = mutableListOf<String>()
            while (
                i < lines.size &&
                lines[i].isNotBlank() &&
                !lines[i].trim().startsWith("```") &&
                !HEADING_REGEX.matches(lines[i]) &&
                !BULLET_REGEX.matches(lines[i]) &&
                !ORDERED_REGEX.matches(lines[i])
            ) {
                para.add(lines[i])
                i += 1
            }
            blocks.add(MarkdownBlock.Paragraph(parseInline(para.joinToString(" "))))
        }
        return blocks
    }
}

data class WatchtowerLiteReport(
    val checkedCount: Int = 0,
    val weakThreshold: Int = 15,
    val weakItems: List<VaultItemSummary> = emptyList(),
    val reusedGroups: List<List<VaultItemSummary>> = emptyList(),
    val insecureHttpItems: List<VaultItemSummary> = emptyList(),
    val expiringCardItems: List<Pair<VaultItemSummary, String>> = emptyList(),
    val missing2faItems: List<Pair<VaultItemSummary, String>> = emptyList(),
) {
    val reusedItems: List<VaultItemSummary>
        get() = reusedGroups.flatten()

    val totalIssueCount: Int
        get() = weakItems.size + reusedItems.size + insecureHttpItems.size + expiringCardItems.size + missing2faItems.size
}

object WatchtowerLiteAnalyzer {
    val TWO_FA_ELIGIBLE_DOMAINS = setOf(
        "github.com", "google.com", "apple.com", "amazon.com", "aws.amazon.com",
        "cloudflare.com", "stripe.com", "microsoft.com", "live.com", "gitlab.com",
        "bitbucket.org", "discord.com", "slack.com", "dropbox.com", "notion.so",
        "linear.app", "figma.com", "vercel.com", "netlify.com", "digitalocean.com",
        "paypal.com", "coinbase.com", "binance.com", "kraken.com", "x.com",
        "twitter.com", "reddit.com", "linkedin.com", "npmjs.com", "pypi.org",
        "docker.com", "fastmail.com", "proton.me", "1password.com", "tailscale.com",
    )

    fun isWeakPassword(password: String, threshold: Int = 15): Boolean {
        if (password.length < threshold) return true
        val lower = password.lowercase(Locale.ROOT)
        if ("password" in lower || "123456" in lower || "qwerty" in lower) return true
        val counts = mutableMapOf<Char, Int>()
        for (ch in password) counts[ch] = (counts[ch] ?: 0) + 1
        var shannon = 0.0
        val n = password.length.toDouble()
        for (c in counts.values) {
            val p = c / n
            shannon -= p * (ln(p) / ln(2.0))
        }
        val estimatedBits = shannon * n
        return estimatedBits < 42.0
    }

    fun match2faEligibleDomain(rawUrl: String): String? {
        val trimmed = rawUrl.trim()
        if (trimmed.isEmpty()) return null
        return runCatching {
            val candidate = if ("://" in trimmed) trimmed else "https://$trimmed"
            val host = URI(candidate).host?.lowercase(Locale.ROOT)?.removePrefix("www.").orEmpty()
            if (host in TWO_FA_ELIGIBLE_DOMAINS) return@runCatching host
            val parts = host.split('.')
            if (parts.size >= 2) {
                val base = parts.takeLast(2).joinToString(".")
                if (base in TWO_FA_ELIGIBLE_DOMAINS) return@runCatching base
            }
            null
        }.getOrNull()
    }

    fun checkCardExpiry(expMonthRaw: String?, expYearRaw: String?, today: LocalDate): String? {
        val month = expMonthRaw?.trim()?.toIntOrNull() ?: return null
        var year = expYearRaw?.trim()?.toIntOrNull() ?: return null
        if (month !in 1..12) return null
        if (year in 0..99) year += 2000
        if (year !in 1970..2200) return null
        val expiryDate = YearMonth.of(year, month).atEndOfMonth()
        val days = ChronoUnit.DAYS.between(today, expiryDate)
        return when {
            days < 0 -> "Expired"
            days <= 60 -> "Expires in ${days}d"
            else -> null
        }
    }

    fun analyze(
        items: List<VaultItemSummary>,
        weakThreshold: Int = 15,
        today: LocalDate = LocalDate.now(),
    ): WatchtowerLiteReport {
        val personalLogins = items.filter {
            it.kind == VaultCategory.Logins && !it.reprompt && it.collectionIds.isEmpty() && it.lifecycleState == "active"
        }
        val withPasswords = personalLogins.filter { it.password.isNotEmpty() }
        val weak = withPasswords.filter { isWeakPassword(it.password, weakThreshold) }
        val reusedGroups = withPasswords
            .groupBy { it.password }
            .values
            .filter { it.size > 1 }
            .map { group -> group.sortedBy { it.name.lowercase(Locale.ROOT) } }

        val insecureHttp = personalLogins.filter { item ->
            val allUris = (listOf(item.uri) + item.uris).filter { it.isNotBlank() }
            allUris.any { raw ->
                val lower = raw.trim().lowercase(Locale.ROOT)
                if (!lower.startsWith("http://")) return@any false
                val host = runCatching { URI(raw.trim()).host?.lowercase(Locale.ROOT).orEmpty() }.getOrDefault("")
                host.isNotEmpty() && host != "localhost" && host != "127.0.0.1"
            }
        }

        val missing2fa = personalLogins.mapNotNull { item ->
            if (item.hasTotp || !item.totpSecret.isNullOrBlank()) return@mapNotNull null
            val allUris = (listOf(item.uri) + item.uris).filter { it.isNotBlank() }
            val domain = allUris.firstNotNullOfOrNull(::match2faEligibleDomain) ?: return@mapNotNull null
            item to domain
        }

        val expiringCards = items
            .filter { it.kind == VaultCategory.Cards && !it.reprompt && it.collectionIds.isEmpty() && it.lifecycleState == "active" }
            .mapNotNull { card ->
                val map = card.cardFields.associate { it.id to it.value }
                val badge = checkCardExpiry(map["expMonth"], map["expYear"], today) ?: return@mapNotNull null
                card to badge
            }

        return WatchtowerLiteReport(
            checkedCount = withPasswords.size,
            weakThreshold = weakThreshold,
            weakItems = weak,
            reusedGroups = reusedGroups,
            insecureHttpItems = insecureHttp,
            expiringCardItems = expiringCards,
            missing2faItems = missing2fa,
        )
    }
}

object MultiVaultWorkspace {
    private val VAULT_TOKEN_REGEX = Regex("(?i)(?:^|\\s)vault:([^\\s]+)")

    fun extractVaultFilter(query: String): Pair<String?, String> {
        val match = VAULT_TOKEN_REGEX.find(query) ?: return null to query
        val vaultToken = match.groupValues[1].trim().lowercase(Locale.ROOT)
        val remaining = query.removeRange(match.range).trim()
        return vaultToken to remaining
    }

    fun mergeItems(
        vaults: List<MountedVault>,
        selectedVaultId: String?,
        vaultQueryToken: String? = null,
    ): List<VaultItemSummary> {
        val activeVaults = vaults.filter { vault ->
            val matchesSelection = selectedVaultId == null || vault.id == selectedVaultId
            val matchesToken = vaultQueryToken.isNullOrBlank() ||
                vault.id.lowercase(Locale.ROOT).contains(vaultQueryToken) ||
                vault.label.lowercase(Locale.ROOT).contains(vaultQueryToken) ||
                (vaultQueryToken == "local" && vault.kind == VaultSourceKind.LocalClaviger) ||
                (vaultQueryToken == "remote" && vault.kind == VaultSourceKind.RemoteVaultwarden)
            matchesSelection && matchesToken
        }
        return activeVaults.flatMap { vault ->
            vault.items.map { item ->
                item.copy(vaultId = vault.id, vaultLabel = vault.label)
            }
        }
    }
}
