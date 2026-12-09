package dev.claviger.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class OmniSearchP0Test {

    private class FakeSessionHandle : VaultSessionHandle {
        override fun close() {}
    }

    @Test
    fun multiTokenAndMatchesAcrossUrisCardIdentityNotesCustomFieldsAttachmentsAndFolders() {
        val vm = VaultViewModel()
        val aws = VaultItemSummary(
            id = "aws-1",
            name = "AWS Console",
            subtitle = "ops@company.example",
            kind = VaultCategory.Logins,
            username = "ops@company.example",
            password = "NeverSearchThisPassword!99",
            uri = "https://console.aws.amazon.com/ec2",
            uris = listOf("https://sso.cloud-west.example/start"),
            uriRules = listOf(
                VaultUriRule("https://console.aws.amazon.com/ec2", matchType = 0),
                VaultUriRule("https://sso.cloud-west.example/start", matchType = 1),
                VaultUriRule("https://never-match.example/login", matchType = 5),
            ),
            notes = "prod vpc bastion east",
            customFields = listOf(
                VaultFieldEntry(id = "cf-1", label = "Cluster", value = "prod-k8s", hidden = false),
                VaultFieldEntry(id = "cf-2", label = "API Token", value = "hidden-token-never-index", hidden = true),
            ),
            attachments = listOf(
                VaultAttachmentSummary(id = "a1", fileName = "prod-root-ca.pem", sizeName = "2 KB"),
            ),
            folderId = "f-cloud",
            collectionIds = listOf("c-sre"),
        )

        val card = VaultItemSummary(
            id = "card-1",
            name = "Travel Card",
            subtitle = "•••• 4242",
            kind = VaultCategory.Cards,
            cardFields = listOf(
                VaultFieldEntry(id = "brand", label = "Brand", value = "Visa", hidden = false),
                VaultFieldEntry(id = "cardholderName", label = "Cardholder", value = "Jane Doe", hidden = false),
                VaultFieldEntry(id = "number", label = "Number", value = "4111 5678 9012 4242", hidden = true),
                VaultFieldEntry(id = "code", label = "CVV", value = "987", hidden = true),
            ),
        )

        val identity = VaultItemSummary(
            id = "id-1",
            name = "Primary Identity",
            subtitle = "ada@lovelace.dev",
            kind = VaultCategory.Identities,
            identityFields = listOf(
                VaultFieldEntry(id = "firstName", label = "First", value = "Ada", hidden = false),
                VaultFieldEntry(id = "lastName", label = "Last", value = "Lovelace", hidden = false),
                VaultFieldEntry(id = "company", label = "Company", value = "Analytical Engines", hidden = false),
                VaultFieldEntry(id = "phone", label = "Phone", value = "+1-555-0199", hidden = false),
                VaultFieldEntry(id = "ssn", label = "SSN", value = "123-45-6789", hidden = true),
            ),
        )

        vm.attachSessionHandle(
            newSession = FakeSessionHandle(),
            initialItems = listOf(aws, card, identity),
            folders = listOf(VaultFolderSummary("f-cloud", "Cloud Infra")),
            collections = listOf(VaultCollectionSummary("c-sre", "SRE Team")),
        )

        // Multi-token AND across disparate login fields
        vm.updateQuery("aws prod")
        assertEquals(listOf("aws-1"), vm.uiState.value.filteredItems.map { it.id })

        vm.updateQuery("cloud-west bastion")
        assertEquals(listOf("aws-1"), vm.uiState.value.filteredItems.map { it.id })

        vm.updateQuery("prod-k8s prod-root-ca")
        assertEquals(listOf("aws-1"), vm.uiState.value.filteredItems.map { it.id })

        vm.updateQuery("cloud sre")
        assertEquals(listOf("aws-1"), vm.uiState.value.filteredItems.map { it.id })

        // Hidden custom field label is searchable, hidden value & password are NEVER searchable
        vm.updateQuery("api token")
        assertEquals(listOf("aws-1"), vm.uiState.value.filteredItems.map { it.id })

        vm.updateQuery("hidden-token-never-index")
        assertTrue(vm.uiState.value.filteredItems.isEmpty())

        vm.updateQuery("NeverSearchThisPassword")
        assertTrue(vm.uiState.value.filteredItems.isEmpty())

        // Card brand + holder + last4 searchable; middle digits & CVV excluded
        vm.updateQuery("visa 4242")
        assertEquals(listOf("card-1"), vm.uiState.value.filteredItems.map { it.id })

        vm.updateQuery("jane visa")
        assertEquals(listOf("card-1"), vm.uiState.value.filteredItems.map { it.id })

        vm.updateQuery("5678")
        assertTrue(vm.uiState.value.filteredItems.isEmpty())

        vm.updateQuery("987")
        assertTrue(vm.uiState.value.filteredItems.isEmpty())

        // Identity non-secret fields searchable; SSN excluded
        vm.updateQuery("ada analytical")
        assertEquals(listOf("id-1"), vm.uiState.value.filteredItems.map { it.id })

        vm.updateQuery("123-45-6789")
        assertTrue(vm.uiState.value.filteredItems.isEmpty())

        // Never-match URI rule is excluded
        vm.updateQuery("never-match")
        assertTrue(vm.uiState.value.filteredItems.isEmpty())

        vm.lock()
    }

    @Test
    fun repromptRedactionBlocksAllProtectedFields() {
        val vm = VaultViewModel()
        val protectedItem = VaultItemSummary(
            id = "rep-1",
            name = "Swiss Treasury",
            subtitle = "cfo@secret.bank",
            kind = VaultCategory.Logins,
            reprompt = true,
            username = "cfo@secret.bank",
            uri = "https://treasury.secret.bank",
            uris = listOf("https://wire.secret.bank"),
            notes = "routing 998877",
            customFields = listOf(VaultFieldEntry(id = "cf-1", label = "PIN Hint", value = "alpha", hidden = false)),
            attachments = listOf(VaultAttachmentSummary(id = "a1", fileName = "wire-key.pdf", sizeName = "1 KB")),
            folderId = "f-fin",
            collectionIds = listOf("c-exec"),
        )

        vm.attachSessionHandle(
            newSession = FakeSessionHandle(),
            initialItems = listOf(protectedItem),
            folders = listOf(VaultFolderSummary("f-fin", "Finance")),
            collections = listOf(VaultCollectionSummary("c-exec", "Executives")),
        )

        // Allowed fields on reprompt items: name, kind.label, folderName, collectionNames
        vm.updateQuery("swiss finance")
        assertEquals(listOf("rep-1"), vm.uiState.value.filteredItems.map { it.id })

        vm.updateQuery("executives logins")
        assertEquals(listOf("rep-1"), vm.uiState.value.filteredItems.map { it.id })

        // Disallowed fields on reprompt items
        for (probe in listOf("cfo@secret.bank", "treasury.secret.bank", "wire.secret.bank", "routing", "pin hint", "alpha", "wire-key.pdf")) {
            vm.updateQuery(probe)
            assertTrue("Reprompt item leaked via probe '$probe'", vm.uiState.value.filteredItems.isEmpty())
        }

        vm.lock()
    }

    @Test
    fun totpTickerDoesNotReEvaluateSearchFilter() {
        var fakeEpoch = 1_700_000_000L
        val vm = VaultViewModel(
            totpTickDelayMs = 20L,
            clockEpochSec = {
                fakeEpoch += 1L
                fakeEpoch
            },
        )
        val totpItem = VaultItemSummary(
            id = "totp-1",
            name = "GitHub Prod",
            subtitle = "octocat",
            kind = VaultCategory.Logins,
            username = "octocat",
            hasTotp = true,
            totpSecret = "JBSWY3DPEHPK3PXP",
        )

        vm.attachSessionHandle(
            newSession = FakeSessionHandle(),
            initialItems = listOf(totpItem),
        )
        vm.updateQuery("github")

        val evalsBeforeTicks = vm.filterEvaluationCount
        val initialRemaining = vm.uiState.value.filteredItems.single().totpRemainingSec

        // Wait for several TOTP ticks to fire
        Thread.sleep(160L)

        val evalsAfterTicks = vm.filterEvaluationCount
        val updatedRemaining = vm.uiState.value.filteredItems.single().totpRemainingSec

        // TOTP ticker MUST NOT trigger search/filter re-evaluation
        assertEquals(evalsBeforeTicks, evalsAfterTicks)
        // Yet live TOTP countdown on the filtered row stays fresh
        assertTrue(updatedRemaining != initialRemaining)

        // Changing query triggers exactly one new filter evaluation
        vm.updateQuery("github octocat")
        assertEquals(evalsBeforeTicks + 1, vm.filterEvaluationCount)
        assertEquals(listOf("totp-1"), vm.uiState.value.filteredItems.map { it.id })

        vm.lock()
    }

    @Test
    fun defaultEmptyQuerySortsMostRecentlyUsedFirstAndBreaksActiveTies() {
        var nowSec = 1_700_000_000L
        val vm = VaultViewModel(clockEpochSec = { nowSec })

        val favUnused = VaultItemSummary(
            id = "fav-1",
            name = "Apple Account",
            subtitle = "user@icloud.com",
            kind = VaultCategory.Logins,
            username = "user@icloud.com",
            favorite = true,
        )
        val regularA = VaultItemSummary(
            id = "claude-a",
            name = "Claude",
            subtitle = "a@example.com",
            kind = VaultCategory.Logins,
            username = "a@example.com",
        )
        val regularB = VaultItemSummary(
            id = "claude-b",
            name = "Claude",
            subtitle = "b@example.com",
            kind = VaultCategory.Logins,
            username = "b@example.com",
        )

        vm.attachSessionHandle(
            newSession = FakeSessionHandle(),
            initialItems = listOf(favUnused, regularA, regularB),
        )

        // Initially untouched: favorite sorts first
        assertEquals("fav-1", vm.uiState.value.filteredItems.first().id)

        // Using claude-b makes it #1 in empty-query default list ahead of untouched favorite
        nowSec = 1_700_000_100L
        vm.recordItemUsed("claude-b")
        assertEquals("claude-b", vm.uiState.value.filteredItems.first().id)

        // Selecting claude-a later bumps claude-a ahead of claude-b
        nowSec = 1_700_000_200L
        vm.selectItem("claude-a")
        assertEquals(listOf("claude-a", "claude-b", "fav-1"), vm.uiState.value.filteredItems.map { it.id })

        // Active query tie-break: "claude" matches both claude-a and claude-b equally; most recent wins
        vm.updateQuery("claude")
        assertEquals(listOf("claude-a", "claude-b"), vm.uiState.value.filteredItems.map { it.id })

        // Copy on claude-b promotes it immediately
        nowSec = 1_700_000_300L
        vm.selectItem("claude-b")
        vm.notifyCopied("Password", scheduleTimer = false)
        assertEquals(listOf("claude-b", "claude-a"), vm.uiState.value.filteredItems.map { it.id })

        // Locking clears recency & search state
        vm.lock()
        assertTrue(vm.uiState.value.filteredItems.isEmpty())
        assertTrue(vm.uiState.value.searchHitsById.isEmpty())
    }

    @Test
    fun multiAccountFullEmailAndServiceQueryMatchesExactAccountOnly() {
        val vm = VaultViewModel()
        val items = listOf(
            VaultItemSummary(
                id = "claude-alice",
                name = "Claude",
                subtitle = "alice@gmail.com",
                kind = VaultCategory.Logins,
                username = "alice@gmail.com",
                uri = "https://claude.ai",
            ),
            VaultItemSummary(
                id = "claude-alica",
                name = "Claude",
                subtitle = "alica@gmail.com",
                kind = VaultCategory.Logins,
                username = "alica@gmail.com",
                uri = "https://claude.ai",
            ),
            VaultItemSummary(
                id = "claude-bob",
                name = "Claude",
                subtitle = "bob@gmail.com",
                kind = VaultCategory.Logins,
                username = "bob@gmail.com",
                uri = "https://claude.ai",
            ),
            VaultItemSummary(
                id = "gmail-alice",
                name = "Google Mail",
                subtitle = "alice@gmail.com",
                kind = VaultCategory.Logins,
                username = "alice@gmail.com",
                uri = "https://mail.google.com",
            ),
        )

        vm.attachSessionHandle(
            newSession = FakeSessionHandle(),
            initialItems = items,
        )

        vm.updateQuery("alice@gmail.com claude")
        assertEquals(listOf("claude-alice"), vm.uiState.value.filteredItems.map { it.id })

        vm.updateQuery("claude alice@gmail.com")
        assertEquals(listOf("claude-alice"), vm.uiState.value.filteredItems.map { it.id })

        val hitMeta = vm.uiState.value.searchHitsById["claude-alice"]
        assertTrue(hitMeta != null && hitMeta.titleRanges.isNotEmpty() && hitMeta.subtitleRanges.isNotEmpty())

        vm.lock()
    }

    @Test
    fun highlightRangesRedactedMatchReasonAndCrossScopeBuckets() {
        val vm = VaultViewModel()
        val activeLogin = VaultItemSummary(
            id = "act-1",
            name = "Stripe Dashboard",
            subtitle = "billing@acme.dev",
            kind = VaultCategory.Logins,
            username = "billing@acme.dev",
            customFields = listOf(
                VaultFieldEntry(id = "cf-secret", label = "API Secret Key", value = "never-expose-me", hidden = true),
            ),
            lifecycleState = "active",
        )
        val archivedCard = VaultItemSummary(
            id = "arc-1",
            name = "Stripe Old Card",
            subtitle = "•••• 1234",
            kind = VaultCategory.Cards,
            lifecycleState = "archived",
        )
        val trashedNote = VaultItemSummary(
            id = "tr-1",
            name = "Stripe Legacy Note",
            subtitle = "",
            kind = VaultCategory.Notes,
            lifecycleState = "trash",
        )

        vm.attachSessionHandle(
            newSession = FakeSessionHandle(),
            initialItems = listOf(activeLogin, archivedCard, trashedNote),
        )

        // Hidden custom field label match emits redacted matchReason without leaking value
        vm.updateQuery("api secret key")
        assertEquals(listOf("act-1"), vm.uiState.value.filteredItems.map { it.id })
        val meta = vm.uiState.value.searchHitsById["act-1"]
        assertTrue(meta != null)
        assertTrue(meta!!.matchReasonRedacted)
        assertEquals("Field: API Secret Key (hidden)", meta.matchReasonSnippet)
        assertTrue(!(meta.matchReasonSnippet?.contains("never-expose-me") ?: false))

        // Cross-scope buckets surface archived & trashed counts even when scoped to Cards
        vm.selectCategory(VaultCategory.Cards)
        vm.updateQuery("stripe")
        assertTrue(vm.uiState.value.filteredItems.isEmpty())
        assertEquals(1, vm.uiState.value.searchBuckets.allVaultCount)
        assertEquals(1, vm.uiState.value.searchBuckets.archiveCount)
        assertEquals(1, vm.uiState.value.searchBuckets.trashCount)

        vm.lock()
    }
}
