package dev.claviger.android

import org.junit.Assert.assertEquals
import org.junit.Test

class CrashGuardRegressionTest {

    private object NoopSessionHandle : VaultSessionHandle {
        override fun close() {}
    }

    private fun sampleItem(id: String, name: String): VaultItemSummary {
        return VaultItemSummary(
            id = id,
            name = name,
            subtitle = "user@example.com",
            kind = VaultCategory.Logins,
            username = "user@example.com",
            password = "secret",
            uris = listOf("https://example.com"),
        )
    }

    @Test
    fun vaultViewModelDeduplicatesItemsFoldersAndCollections() {
        val vm = VaultViewModel()
        vm.attachSessionHandle(
            newSession = NoopSessionHandle,
            initialItems = listOf(
                sampleItem("dup-1", "First"),
                sampleItem("dup-1", "Duplicate"),
                sampleItem("unique-2", "Second"),
            ),
            folders = listOf(
                VaultFolderSummary("f-1", "Work"),
                VaultFolderSummary("f-1", "Work Dup"),
            ),
            collections = listOf(
                VaultCollectionSummary("c-1", "Team"),
                VaultCollectionSummary("c-1", "Team Dup"),
            ),
        )

        val state = vm.uiState.value
        assertEquals(listOf("dup-1", "unique-2"), state.items.map { it.id })
        assertEquals(listOf("f-1"), state.folders.map { it.id })
        assertEquals(listOf("c-1"), state.collections.map { it.id })

        vm.replaceItems(
            newItems = listOf(
                sampleItem("dup-3", "Third"),
                sampleItem("dup-3", "Third Dup"),
            ),
            folders = listOf(
                VaultFolderSummary("f-2", "Personal"),
                VaultFolderSummary("f-2", "Personal Dup"),
            ),
            collections = listOf(
                VaultCollectionSummary("c-2", "Shared"),
                VaultCollectionSummary("c-2", "Shared Dup"),
            ),
        )

        val updated = vm.uiState.value
        assertEquals(listOf("dup-3"), updated.items.map { it.id })
        assertEquals(listOf("f-2"), updated.folders.map { it.id })
        assertEquals(listOf("c-2"), updated.collections.map { it.id })
    }

    @Test
    fun autofillStructureParserGuardsAreBounded() {
        assertEquals(40, AutofillStructureParser.MAX_TRAVERSE_DEPTH)
        assertEquals(20, AutofillStructureParser.MAX_AUTOFILL_MATCHES)
    }
}
