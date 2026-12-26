package dev.claviger.android

import androidx.compose.material3.adaptive.layout.PaneScaffoldDirective
import androidx.compose.ui.unit.dp
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidCraftPolishTest {

    @Test
    fun systemBarIconPolarityMatchesAppTheme() {
        assertTrue(shouldUseLightSystemBars(darkTheme = false))
        assertFalse(shouldUseLightSystemBars(darkTheme = true))
    }

    @Test
    fun listDetailDirectiveUsesPostureAndWidthBoundaries() {
        val singlePaneBase = PaneScaffoldDirective.Default.copy(maxHorizontalPartitions = 1)

        val compact = computeListDetailScaffoldDirective(
            baseDirective = singlePaneBase,
            resolvedPosture = FoldPosture.CompactCover,
            widthDpEstimate = 412,
        )
        assertEquals(1, compact.maxHorizontalPartitions)

        val mediumCompactPosture = computeListDetailScaffoldDirective(
            baseDirective = singlePaneBase,
            resolvedPosture = FoldPosture.CompactCover,
            widthDpEstimate = 599,
        )
        assertEquals(1, mediumCompactPosture.maxHorizontalPartitions)

        val foldable = computeListDetailScaffoldDirective(
            baseDirective = singlePaneBase,
            resolvedPosture = FoldPosture.BookDual,
            widthDpEstimate = 700,
        )
        assertEquals(2, foldable.maxHorizontalPartitions)
        assertEquals(280.dp, foldable.defaultPanePreferredWidth)
        assertTrue(foldable.horizontalPartitionSpacerSize >= ClavigerTokens.Foldable.minVirtualCreaseGutter)

        val tablet = computeListDetailScaffoldDirective(
            baseDirective = singlePaneBase,
            resolvedPosture = FoldPosture.WideTriple,
            widthDpEstimate = 1280,
        )
        assertEquals(2, tablet.maxHorizontalPartitions)
        assertEquals(ClavigerTokens.Columns.listIdeal, tablet.defaultPanePreferredWidth)
    }

    @Test
    fun filteredItemsAndOmniSearchRespectFavoritesRecencyAndDeterministicTieBreaking() {
        val github = VaultItemSummary("id-1", "GitHub Engineering", "octocat", VaultCategory.Logins, favorite = true)
        val cloudflare = VaultItemSummary("id-2", "Cloudflare Dashboard", "admin", VaultCategory.Logins)
        val travelCard = VaultItemSummary("id-3", "Corporate Travel Card", "4242", VaultCategory.Cards)
        val incident = VaultItemSummary("id-4", "Incident Recovery Checklist", "note", VaultCategory.Notes)
        val primary = VaultItemSummary("id-5", "Primary Identity", "user", VaultCategory.Identities)
        val sshKey = VaultItemSummary("id-6", "Build Fleet SSH Key", "sha256", VaultCategory.SshKeys)
        val tieB = VaultItemSummary("id-9", "Alpha Login", "u9", VaultCategory.Logins)
        val tieA = VaultItemSummary("id-7", "alpha login", "u7", VaultCategory.Logins)

        val initialOrder = listOf(github, cloudflare, travelCard, incident, primary, sshKey, tieB, tieA)
        val reversedOrder = initialOrder.reversed()

        // Without usage history, both helpers agree deterministically regardless of input order or case.
        val filtered = computeFilteredVaultItems(
            items = initialOrder,
            query = "",
            activeCategory = VaultCategory.All,
            favoritesOnly = false,
            selectedFolderId = null,
            selectedCollectionId = null,
            folders = emptyList(),
            collections = emptyList(),
        )
        val filteredRev = computeFilteredVaultItems(
            items = reversedOrder,
            query = "",
            activeCategory = VaultCategory.All,
            favoritesOnly = false,
            selectedFolderId = null,
            selectedCollectionId = null,
            folders = emptyList(),
            collections = emptyList(),
        )
        val fallbackEmptyUsage = computeOmniSearchFallback(
            items = reversedOrder,
            query = "",
            activeCategory = VaultCategory.All,
            favoritesOnly = false,
            selectedFolderId = null,
            selectedCollectionId = null,
            folders = emptyList(),
            collections = emptyList(),
            lastUsedMsById = emptyMap(),
        )
        val expectedNoUsageIds = listOf("id-1", "id-7", "id-9", "id-6", "id-2", "id-3", "id-4", "id-5")
        assertEquals(expectedNoUsageIds, filtered.map { it.id })
        assertEquals(expectedNoUsageIds, filteredRev.map { it.id })
        assertEquals(expectedNoUsageIds, fallbackEmptyUsage.items.map { it.id })

        // With usage history, computeOmniSearchFallback intentionally prioritizes recency over favorites,
        // matching sortVaultItemsDeterministically(items, lastUsedMsById).
        val usageHistory = mapOf("id-2" to 5_000L, "id-9" to 1_000L)
        val fallbackWithUsage = computeOmniSearchFallback(
            items = initialOrder,
            query = "",
            activeCategory = VaultCategory.All,
            favoritesOnly = false,
            selectedFolderId = null,
            selectedCollectionId = null,
            folders = emptyList(),
            collections = emptyList(),
            lastUsedMsById = usageHistory,
        )
        val expectedRecencyOrder = sortVaultItemsDeterministically(reversedOrder, usageHistory).map { it.id }
        assertEquals("id-2", fallbackWithUsage.items.first().id)
        assertEquals(expectedRecencyOrder, fallbackWithUsage.items.map { it.id })
        // computeFilteredVaultItems ignores usage history and keeps favorite first.
        assertEquals("id-1", filtered.first().id)

        // Equal-score search breaks ties by recency in omni-search fallback, then normalized name, then id.
        val equalScoreFallback = computeOmniSearchFallback(
            items = reversedOrder,
            query = "alpha login",
            activeCategory = VaultCategory.All,
            favoritesOnly = false,
            selectedFolderId = null,
            selectedCollectionId = null,
            folders = emptyList(),
            collections = emptyList(),
            lastUsedMsById = mapOf("id-9" to 9_000L, "id-7" to 1_000L),
        )
        assertEquals(listOf("id-9", "id-7"), equalScoreFallback.items.map { it.id })

        val equalScoreFiltered = computeFilteredVaultItems(
            items = reversedOrder,
            query = "alpha login",
            activeCategory = VaultCategory.All,
            favoritesOnly = false,
            selectedFolderId = null,
            selectedCollectionId = null,
            folders = emptyList(),
            collections = emptyList(),
        )
        assertEquals(listOf("id-7", "id-9"), equalScoreFiltered.map { it.id })
    }
}
