package dev.claviger.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDate

class Wave3BAndroidWorkspaceTest {

    @Test
    fun tagSupportParsesUpsertsAndFiltersInVaultViewModel() {
        val itemA = VaultItemSummary(
            id = "id-a",
            name = "Production DB",
            subtitle = "root",
            kind = VaultCategory.Logins,
            notes = "Primary cluster\nTags: #work #infra #生产",
            tags = listOf("ops"),
        )
        val itemB = VaultItemSummary(
            id = "id-b",
            name = "Personal Email",
            subtitle = "me@home.test",
            kind = VaultCategory.Logins,
            notes = "Backup #personal",
        )
        assertEquals(listOf("ops", "work", "infra", "生产"), TagSupport.extractItemTags(itemA))

        val upserted = TagSupport.upsertTagsInNotes("Line 1\nLine 2", listOf("#Finance", "work", "finance"))
        assertEquals("Line 1\nLine 2\n\nTags: #finance #work", upserted)
        assertEquals("Line 1\nLine 2", TagSupport.upsertTagsInNotes(upserted, emptyList()))

        val vm = VaultViewModel()
        vm.replaceItems(listOf(itemA, itemB))
        vm.updateQuery("#work")
        assertEquals(listOf("id-a"), vm.uiState.value.filteredItems.map { it.id })

        vm.updateQuery("tag:personal")
        assertEquals(listOf("id-b"), vm.uiState.value.filteredItems.map { it.id })
    }

    @Test
    fun markdownNoteParserHandlesBlocksAndRejectsUnsafeSchemes() {
        val md = """
            # Recovery Guide
            
            - Check **backup** with `totp`
            - [Docs](https://claviger.dev/docs)
            - [XSS](javascript:alert(1))
            - [Data](data:text/html,bad)
            
            1. First step
            2. Second step
            
            ```
            ssh-ed25519 AAAA...
            ```
        """.trimIndent()

        val blocks = MarkdownNoteParser.parseBlocks(md)
        assertEquals(4, blocks.size)
        assertTrue(blocks[0] is MarkdownBlock.Heading)
        assertEquals(1, (blocks[0] as MarkdownBlock.Heading).level)
        assertTrue(blocks[1] is MarkdownBlock.BulletList)
        assertTrue(blocks[2] is MarkdownBlock.OrderedList)
        assertTrue(blocks[3] is MarkdownBlock.CodeBlock)

        val bulletItems = (blocks[1] as MarkdownBlock.BulletList).items
        val safeLinks = bulletItems.flatten().filterIsInstance<MarkdownInline.SafeLink>()
        assertEquals(1, safeLinks.size)
        assertEquals("https://claviger.dev/docs", safeLinks.first().url)
        assertFalse(MarkdownNoteParser.isSafeHref("javascript:alert(1)"))
        assertFalse(MarkdownNoteParser.isSafeHref("data:text/html,hi"))
        assertTrue(MarkdownNoteParser.isSafeHref("https://example.com"))
        assertTrue(MarkdownNoteParser.isSafeHref("mailto:security@claviger.dev"))
    }

    @Test
    fun watchtowerLiteDetectsWeakReuseHttpExpiringCardsAndMissing2fa() {
        val today = LocalDate.of(2026, 12, 9)
        val items = listOf(
            VaultItemSummary(
                id = "1",
                name = "GitHub",
                subtitle = "alice",
                kind = VaultCategory.Logins,
                password = "short",
                uri = "https://github.com/login",
                hasTotp = false,
            ),
            VaultItemSummary(
                id = "2",
                name = "GitHub Protected",
                subtitle = "alice",
                kind = VaultCategory.Logins,
                password = "short",
                uri = "https://github.com",
                reprompt = true,
            ),
            VaultItemSummary(
                id = "3",
                name = "Router Admin",
                subtitle = "admin",
                kind = VaultCategory.Logins,
                password = "short",
                uri = "http://router.example.com",
                hasTotp = true,
            ),
            VaultItemSummary(
                id = "4",
                name = "Local Dev",
                subtitle = "dev",
                kind = VaultCategory.Logins,
                password = "X9!kL2#mP7@qR4%wZ8^vT",
                uri = "http://localhost:8080",
                hasTotp = true,
            ),
            VaultItemSummary(
                id = "5",
                name = "Expired Visa",
                subtitle = "Card",
                kind = VaultCategory.Cards,
                cardFields = listOf(
                    VaultFieldEntry("expMonth", "Month", "10"),
                    VaultFieldEntry("expYear", "Year", "2026"),
                ),
            ),
            VaultItemSummary(
                id = "6",
                name = "Expiring Amex",
                subtitle = "Card",
                kind = VaultCategory.Cards,
                cardFields = listOf(
                    VaultFieldEntry("expMonth", "Month", "01"),
                    VaultFieldEntry("expYear", "Year", "2027"),
                ),
            ),
        )

        val report = WatchtowerLiteAnalyzer.analyze(items, today = today)
        assertEquals(3, report.checkedCount)
        assertEquals(2, report.weakItems.size)
        assertEquals(1, report.reusedGroups.size)
        assertEquals(listOf("3"), report.insecureHttpItems.map { it.id })
        assertEquals(listOf("1"), report.missing2faItems.map { it.first.id })
        assertEquals(2, report.expiringCardItems.size)
        assertEquals("Expired", report.expiringCardItems[0].second)
        assertTrue(report.expiringCardItems[1].second.startsWith("Expires in"))
    }

    @Test
    fun multiVaultWorkspaceMountsSwitchesAndFiltersWithVaultQuery() {
        val vm = VaultViewModel()
        val remoteItem = VaultItemSummary(
            id = "remote-1",
            name = "Work SSO",
            subtitle = "alice@corp.com",
            kind = VaultCategory.Logins,
        )
        val localItem = VaultItemSummary(
            id = "local-1",
            name = "Personal Bank",
            subtitle = "alice@home.test",
            kind = VaultCategory.Logins,
        )

        vm.replaceItems(listOf(remoteItem))
        vm.mountSecondaryVault(
            MountedVault(
                id = "local-personal",
                label = "Personal (.claviger)",
                kind = VaultSourceKind.LocalClaviger,
                items = listOf(localItem),
            ),
        )

        // All Vaults view shows both without signing out
        assertEquals(2, vm.uiState.value.mountedVaults.size)
        assertEquals(setOf("remote-1", "local-1"), vm.uiState.value.filteredItems.map { it.id }.toSet())

        // Switch to secondary local vault
        vm.selectVault("local-personal")
        assertEquals(listOf("local-1"), vm.uiState.value.filteredItems.map { it.id })

        // Back to All Vaults + query with `vault:local` DSL
        vm.selectVault(null)
        vm.updateQuery("vault:local Bank")
        assertEquals(listOf("local-1"), vm.uiState.value.filteredItems.map { it.id })

        // Unmount secondary vault cleanly
        vm.updateQuery("")
        vm.unmountSecondaryVault("local-personal")
        assertEquals(1, vm.uiState.value.mountedVaults.size)
        assertEquals(listOf("remote-1"), vm.uiState.value.filteredItems.map { it.id })
    }
}
