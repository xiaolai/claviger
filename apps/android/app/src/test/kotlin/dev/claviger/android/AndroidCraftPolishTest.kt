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
    fun listDetailDirectiveEnablesTwoPaneOnUnfoldedFoldableAndTabletOnly() {
        val singlePaneBase = PaneScaffoldDirective.Default.copy(maxHorizontalPartitions = 1)

        val compact = computeListDetailScaffoldDirective(
            baseDirective = singlePaneBase,
            resolvedPosture = FoldPosture.CompactCover,
            widthDpEstimate = 412,
        )
        assertEquals(1, compact.maxHorizontalPartitions)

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
    fun filteredItemsAndOmniSearchShareDeterministicSortOrder() {
        val github = VaultItemSummary("id-1", "GitHub Engineering", "octocat", VaultCategory.Logins, favorite = true)
        val cloudflare = VaultItemSummary("id-2", "Cloudflare Dashboard", "admin", VaultCategory.Logins)
        val travelCard = VaultItemSummary("id-3", "Corporate Travel Card", "4242", VaultCategory.Cards)
        val incident = VaultItemSummary("id-4", "Incident Recovery Checklist", "note", VaultCategory.Notes)
        val primary = VaultItemSummary("id-5", "Primary Identity", "user", VaultCategory.Identities)
        val sshKey = VaultItemSummary("id-6", "Build Fleet SSH Key", "sha256", VaultCategory.SshKeys)

        val initialOrder = listOf(github, cloudflare, travelCard, incident, primary, sshKey)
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
        val fallback = computeOmniSearchFallback(
            items = initialOrder,
            query = "",
            activeCategory = VaultCategory.All,
            favoritesOnly = false,
            selectedFolderId = null,
            selectedCollectionId = null,
            folders = emptyList(),
            collections = emptyList(),
            lastUsedMsById = emptyMap(),
        )
        val expectedIds = listOf("id-1", "id-6", "id-2", "id-3", "id-4", "id-5")
        assertEquals(expectedIds, filtered.map { it.id })
        assertEquals(expectedIds, fallback.items.map { it.id })
    }
}
