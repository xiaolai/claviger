package dev.claviger.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class AndroidParityBatchBTest {

    private class StubSessionHandle : VaultSessionHandle {
        var closed: Boolean = false
            private set

        override fun close() {
            closed = true
        }
    }

    private fun androidRoot(): File {
        val cwd = File(System.getProperty("user.dir") ?: ".")
        return if (File(cwd, "AndroidManifest.xml").exists()) cwd else cwd.parentFile
    }

    // -------------------------------------------------------------------------
    // P0-6: AutofillService registration & credential matching
    // -------------------------------------------------------------------------

    @Test
    fun manifestRegistersClavigerAutofillServiceWithPermissionAndMetadata() {
        val manifest = File(androidRoot(), "AndroidManifest.xml").readText()
        assertTrue(manifest.contains("dev.claviger.android.ClavigerAutofillService"))
        assertTrue(manifest.contains("android.permission.BIND_AUTOFILL_SERVICE"))
        assertTrue(manifest.contains("android.service.autofill.AutofillService"))
        assertTrue(manifest.contains("@xml/autofill_service"))

        val xmlMeta = File(androidRoot(), "res/xml/autofill_service.xml")
        assertTrue("autofill_service.xml must exist", xmlMeta.exists())
        assertTrue(xmlMeta.readText().contains("dev.claviger.android.VaultActivity"))
    }

    @Test
    fun autofillMatcherMatchesWebDomainsAndAndroidAppUris() {
        val items = listOf(
            VaultItemSummary(
                id = "1",
                name = "GitHub",
                subtitle = "octocat",
                kind = VaultCategory.Logins,
                username = "octocat",
                password = "secret",
                uri = "https://github.com/login",
                uris = listOf("https://github.com/login"),
            ),
            VaultItemSummary(
                id = "2",
                name = "Bank App",
                subtitle = "alice",
                kind = VaultCategory.Logins,
                username = "alice",
                password = "secret",
                uri = "androidapp://com.example.bank",
                uris = listOf("androidapp://com.example.bank"),
            ),
            VaultItemSummary(
                id = "3",
                name = "Archived GitHub",
                subtitle = "old",
                kind = VaultCategory.Logins,
                username = "old",
                password = "secret",
                uri = "https://github.com",
                uris = listOf("https://github.com"),
                lifecycleState = "archived",
            ),
        )

        val webMatches = AutofillCredentialMatcher.match(items, webDomain = "github.com", packageName = "com.android.chrome", webScheme = "https")
        assertEquals(listOf("1"), webMatches.map { it.id })

        val httpDowngradeMatches = AutofillCredentialMatcher.match(items, webDomain = "github.com", packageName = "com.android.chrome", webScheme = "http")
        assertTrue(httpDowngradeMatches.isEmpty())

        val unknownSchemeMatches = AutofillCredentialMatcher.match(items, webDomain = "github.com", packageName = "com.android.chrome", webScheme = null)
        assertTrue(unknownSchemeMatches.isEmpty())

        val crossSubdomainMatches = AutofillCredentialMatcher.match(items, webDomain = "gist.github.com", packageName = "com.android.chrome", webScheme = "https")
        assertTrue(crossSubdomainMatches.isEmpty())

        val spoofedAppMatches = AutofillCredentialMatcher.match(items, webDomain = "github.com", packageName = "com.evil.phishing", webScheme = "https")
        assertTrue(spoofedAppMatches.isEmpty())

        val appMatches = AutofillCredentialMatcher.match(items, webDomain = null, packageName = "com.example.bank")
        assertEquals(listOf("2"), appMatches.map { it.id })
    }

    // -------------------------------------------------------------------------
    // P0-7: Full item edit persistence + biometric/PIN reprompt proof
    // -------------------------------------------------------------------------

    @Test
    fun buildEditChangesPersistsAllLoginFields() {
        val existing = VaultItemSummary(
            id = "00000000-0000-0000-0000-000000000001",
            name = "Old Name",
            subtitle = "old@example.com",
            kind = VaultCategory.Logins,
            favorite = false,
            username = "old@example.com",
            password = "old-password",
            uri = "https://old.example.com",
            totpSecret = "JBSWY3DPEHPK3PXP",
            notes = "old notes",
        )
        val draft = ItemEditDraft(
            itemId = existing.id,
            name = "New Name",
            username = "new@example.com",
            password = "new-password-123!",
            uri = "https://new.example.com",
            notes = "new notes",
            totp = "NB2W45DFOIZA====",
            favorite = true,
        )

        val changes = buildEditChanges(existing, draft)
        val fields = changes.map { it.fieldName() }
        assertTrue("name" in fields)
        assertTrue("notes" in fields)
        assertTrue("favorite" in fields)
        assertTrue("changePassword" in fields)
        assertTrue("username" in fields)
        assertTrue("website" in fields)
        assertTrue("totp" in fields)
    }

    @Test
    fun buildEditChangesPersistsCardAndIdentityFields() {
        val card = VaultItemSummary(
            id = "00000000-0000-0000-0000-000000000002",
            name = "Corporate Card",
            subtitle = "Card",
            kind = VaultCategory.Cards,
            cardFields = listOf(
                VaultFieldEntry("cardholderName", "Cardholder", "Alice"),
                VaultFieldEntry("expYear", "Year", "2026"),
            ),
        )
        val cardDraft = ItemEditDraft(
            itemId = card.id,
            name = "Updated Card",
            username = "",
            password = "",
            uri = "",
            notes = "Updated notes",
            cardFields = mapOf("cardholderName" to "Alice Smith", "expYear" to "2029", "code" to "999"),
        )
        val cardChanges = buildEditChanges(card, cardDraft).map { it.fieldName() }
        assertTrue("name" in cardChanges)
        assertTrue("notes" in cardChanges)
        assertTrue("card.cardholderName" in cardChanges)
        assertTrue("card.expYear" in cardChanges)
        assertTrue("card.code" in cardChanges)

        val identity = VaultItemSummary(
            id = "00000000-0000-0000-0000-000000000003",
            name = "Work ID",
            subtitle = "Identity",
            kind = VaultCategory.Identities,
            identityFields = listOf(VaultFieldEntry("email", "Email", "old@corp.com")),
        )
        val idDraft = ItemEditDraft(
            itemId = identity.id,
            name = "Updated Work ID",
            username = "",
            password = "",
            uri = "",
            identityFields = mapOf("email" to "new@corp.com", "phone" to "+15551234567"),
        )
        val idChanges = buildEditChanges(identity, idDraft).map { it.fieldName() }
        assertTrue("name" in idChanges)
        assertTrue("identity.email" in idChanges)
        assertTrue("identity.phone" in idChanges)
    }

    @Test
    fun resolveMasterPasswordProofForcesPromptForBiometricAndPinSessions() {
        // Biometric & PIN sessions must NEVER silently pass raw unlock-key bytes as UTF-8 proof
        assertNull(
            resolveMasterPasswordProof(
                unlockMethod = UnlockMethod.Biometric,
                verifiedProof = "",
                sessionMasterPassword = "raw-binary-bytes",
                requiresExplicitPrompt = false,
            ),
        )
        assertNull(
            resolveMasterPasswordProof(
                unlockMethod = UnlockMethod.Pin,
                verifiedProof = "",
                sessionMasterPassword = "raw-binary-bytes",
                requiresExplicitPrompt = false,
            ),
        )
        // Once the user completes the master-password reprompt, the verified proof is accepted
        assertEquals(
            "entered-master-pw",
            resolveMasterPasswordProof(
                unlockMethod = UnlockMethod.Biometric,
                verifiedProof = "entered-master-pw",
                sessionMasterPassword = null,
                requiresExplicitPrompt = true,
            ),
        )
        // MasterPassword session still prompts when item.reprompt is true
        assertNull(
            resolveMasterPasswordProof(
                unlockMethod = UnlockMethod.MasterPassword,
                verifiedProof = "",
                sessionMasterPassword = "session-pw",
                requiresExplicitPrompt = true,
            ),
        )
        assertEquals(
            "session-pw",
            resolveMasterPasswordProof(
                unlockMethod = UnlockMethod.MasterPassword,
                verifiedProof = "",
                sessionMasterPassword = "session-pw",
                requiresExplicitPrompt = false,
            ),
        )
    }

    // -------------------------------------------------------------------------
    // P0-8: Archive & Trash views
    // -------------------------------------------------------------------------

    @Test
    fun archiveAndTrashCategoriesIsolateInactiveItemsFromActiveVault() {
        val vm = VaultViewModel()
        vm.attachSessionHandle(
            newSession = StubSessionHandle(),
            initialItems = listOf(
                VaultItemSummary("a1", "Active Login", "u", VaultCategory.Logins, lifecycleState = "active"),
                VaultItemSummary("ar1", "Archived Login", "Archived", VaultCategory.Logins, lifecycleState = "archived"),
                VaultItemSummary("tr1", "Trashed Login", "In Trash", VaultCategory.Logins, lifecycleState = "trash"),
            ),
        )

        assertEquals(listOf("a1"), vm.uiState.value.filteredItems.map { it.id })
        assertEquals(1, vm.uiState.value.archivedCount)
        assertEquals(1, vm.uiState.value.trashCount)
        assertEquals(1, vm.uiState.value.primaryTrashCount)

        vm.selectCategory(VaultCategory.Archived)
        assertEquals(listOf("ar1"), vm.uiState.value.filteredItems.map { it.id })

        vm.selectCategory(VaultCategory.Trash)
        assertEquals(listOf("tr1"), vm.uiState.value.filteredItems.map { it.id })

        // Secondary mounted read-only vault items in Trash are excluded from primaryTrashCount.
        val multiVaultState = VaultUiState(
            items = listOf(
                VaultItemSummary("tr1", "Primary Trash", "In Trash", VaultCategory.Logins, lifecycleState = "trash", vaultId = "primary"),
                VaultItemSummary("tr-sec", "Secondary Trash", "In Trash", VaultCategory.Logins, lifecycleState = "trash", vaultId = "secondary-ro"),
            ),
        )
        assertEquals(2, multiVaultState.trashCount)
        assertEquals(1, multiVaultState.primaryTrashCount)
    }

    // -------------------------------------------------------------------------
    // P0-10: JNI bridge NULL & INT32_MAX guards
    // -------------------------------------------------------------------------

    @Test
    fun jniBridgeGuardsNullByteArraysAndAttachmentSizeOverflow() {
        val bridgeC = File(androidRoot(), "native/bridge.c").readText()
        assertTrue(bridgeC.contains("if (!request) return 0;"))
        assertTrue(bridgeC.contains("if (!metadata || !contents) return 0;"))
        assertTrue(bridgeC.contains("if (size <= INT32_MAX)"))
    }

    // -------------------------------------------------------------------------
    // P1-7: Auto-lock timeout, Folder/Collection filter, Sign Out
    // -------------------------------------------------------------------------

    @Test
    fun autoLockTimeoutRespectsElapsedBackgroundTime() {
        var nowMs = 10_000L
        val vm = VaultViewModel(clockElapsedMs = { nowMs })
        val session = StubSessionHandle()
        vm.setAutoLockTimeoutSeconds(AutoLockTimeout.FiveMinutes.seconds)
        vm.attachSessionHandle(session, emptyList())

        // Background for 2 minutes (< 5m) -> remains unlocked on foreground
        vm.onAppBackgrounded()
        assertTrue(vm.uiState.value.unlocked)
        assertFalse(session.closed)

        nowMs += 120_000L
        vm.onAppForegrounded()
        assertTrue(vm.uiState.value.unlocked)
        assertFalse(session.closed)

        // Background for 5 minutes (>= 5m) -> locks on foreground
        vm.onAppBackgrounded()
        nowMs += 300_000L
        vm.onAppForegrounded()
        assertFalse(vm.uiState.value.unlocked)
        assertTrue(session.closed)
    }

    @Test
    fun folderCollectionFilterAndSignOutWorkCleanly() {
        val vm = VaultViewModel()
        val session = StubSessionHandle()
        vm.setAuthDefaults("https://vault.example.com", "caesar@example.com", hasCachedVault = true)
        vm.attachSessionHandle(
            newSession = session,
            initialItems = listOf(
                VaultItemSummary("1", "Work", "w", VaultCategory.Logins, folderId = "f1"),
                VaultItemSummary("2", "Shared", "s", VaultCategory.Logins, collectionIds = listOf("c1")),
            ),
            folders = listOf(VaultFolderSummary("f1", "Work Folder")),
            collections = listOf(VaultCollectionSummary("c1", "Team Collection")),
        )

        vm.selectFolder("f1")
        assertEquals(listOf("1"), vm.uiState.value.filteredItems.map { it.id })

        vm.selectCollection("c1")
        assertEquals(listOf("2"), vm.uiState.value.filteredItems.map { it.id })

        vm.signOut()
        assertFalse(vm.uiState.value.unlocked)
        assertFalse(vm.uiState.value.hasCachedVault)
        assertEquals("", vm.uiState.value.email)
        assertEquals("", vm.uiState.value.serverUrl)
        assertTrue(AutofillSessionCache.snapshot().isEmpty())
    }
}
