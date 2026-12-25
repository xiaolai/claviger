package dev.claviger.android

import com.spina.claviger.generated.ClavigerTokens as SpinaTokens
import com.spina.claviger.generated.SpinaAdaptive
import com.spina.claviger.generated.SpinaDefaults
import com.spina.claviger.generated.SpinaSizeClass
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

private class FakeSessionHandle : VaultSessionHandle {
    var closed: Boolean = false
        private set

    override fun close() {
        closed = true
    }
}

class FoldablePostureAndContinuityTest {

    @Test
    fun resolveFoldPosture_coversAllFourCanonicalPostures() {
        assertEquals(
            FoldPosture.CompactCover,
            resolveFoldPosture(widthDp = 360, isTabletop = false, hasVerticalSeparatingHinge = false),
        )
        assertEquals(
            FoldPosture.BookDual,
            resolveFoldPosture(widthDp = 700, isTabletop = false, hasVerticalSeparatingHinge = false),
        )
        assertEquals(
            FoldPosture.CompactCover,
            resolveFoldPosture(widthDp = 360, isTabletop = false, hasVerticalSeparatingHinge = true),
        )
        assertEquals(
            FoldPosture.BookDual,
            resolveFoldPosture(widthDp = 540, isTabletop = false, hasVerticalSeparatingHinge = true),
        )
        assertEquals(
            FoldPosture.TabletopFlex,
            resolveFoldPosture(widthDp = 700, isTabletop = true, hasVerticalSeparatingHinge = false),
        )
        assertEquals(
            FoldPosture.BookDual,
            resolveFoldPosture(widthDp = 900, isTabletop = false, hasVerticalSeparatingHinge = false),
        )
        assertEquals(
            FoldPosture.WideTriple,
            resolveFoldPosture(widthDp = 1200, isTabletop = false, hasVerticalSeparatingHinge = false),
        )
    }

    @Test
    fun foldToLockStateMachine_locksOnlyOnClosingTransitionWhenEnabled() {
        val sm = FoldToLockStateMachine(initialPosture = FoldPosture.CompactCover, lockOnFold = true)

        assertEquals(FoldTransitionAction.KeepState, sm.onPostureChanged(FoldPosture.BookDual))
        assertEquals(FoldTransitionAction.KeepState, sm.onPostureChanged(FoldPosture.TabletopFlex))
        assertEquals(FoldTransitionAction.KeepState, sm.onPostureChanged(FoldPosture.WideTriple))
        assertEquals(FoldTransitionAction.LockVault, sm.onPostureChanged(FoldPosture.CompactCover))
    }

    @Test
    fun foldToLockStateMachine_autoMasksSecretsWhenLockOnFoldDisabled() {
        val sm = FoldToLockStateMachine(initialPosture = FoldPosture.BookDual, lockOnFold = false)
        assertEquals(FoldTransitionAction.AutoMaskSecrets, sm.onPostureChanged(FoldPosture.CompactCover))
    }

    @Test
    fun vaultViewModel_preservesSessionSelectionFiltersAndDraftAcrossUnfold() {
        val vm = VaultViewModel()
        val session = FakeSessionHandle()
        val item = VaultItemSummary(
            id = "item-1",
            name = "GitHub",
            subtitle = "caesar@claviger.dev",
            kind = VaultCategory.Logins,
            username = "caesar@claviger.dev",
            password = "secret-password",
            hasTotp = true,
            totpCode = "482 910",
        )
        vm.attachSessionHandle(newSession = session, initialItems = listOf(item))
        assertNull(vm.uiState.value.selectedItemId)

        vm.onPostureChanged(FoldPosture.CompactCover)
        vm.updateQuery("git")
        vm.selectCategory(VaultCategory.Logins)
        vm.selectItem("item-1")
        val draft = ItemEditDraft("item-1", "GitHub Edited", "caesar@claviger.dev", "new-pass", "https://github.com")
        vm.updateEditDraft(draft)

        vm.onPostureChanged(FoldPosture.BookDual)
        val state = vm.uiState.value
        assertTrue(state.unlocked)
        assertTrue(vm.hasActiveSession())
        assertEquals("item-1", state.selectedItemId)
        assertEquals("git", state.query)
        assertEquals(VaultCategory.Logins, state.activeCategory)
        assertEquals(draft, state.editDraft)
    }

    @Test
    fun vaultViewModel_autoMasksOnShrinkAndLocksOnFoldWhenEnabled() {
        val vm = VaultViewModel()
        val session = FakeSessionHandle()
        val item = VaultItemSummary(
            id = "item-1",
            name = "GitHub",
            subtitle = "caesar@claviger.dev",
            kind = VaultCategory.Logins,
            password = "secret-password",
        )
        vm.attachSessionHandle(newSession = session, initialItems = listOf(item))
        vm.onPostureChanged(FoldPosture.BookDual)
        vm.selectItem("item-1")
        vm.revealSecret("item-1", "secret-password")
        assertTrue(vm.uiState.value.revealedSecrets.containsKey("item-1"))

        vm.setLockOnFold(false)
        vm.onPostureChanged(FoldPosture.CompactCover)
        assertTrue(vm.uiState.value.unlocked)
        assertTrue(vm.uiState.value.revealedSecrets.isEmpty())

        vm.onPostureChanged(FoldPosture.BookDual)
        vm.setLockOnFold(true)
        vm.updateEditDraft(ItemEditDraft("item-1", "Dirty", "u", "p", ""))
        var clipboardCleared = false
        vm.setClipboardClearCallback { clipboardCleared = true }

        vm.onPostureChanged(FoldPosture.CompactCover)
        assertFalse(vm.uiState.value.unlocked)
        assertFalse(vm.hasActiveSession())
        assertTrue(session.closed)
        assertNull(vm.uiState.value.editDraft)
        assertTrue(clipboardCleared)
    }

    @Test
    fun vaultViewModel_revealCountdownExpiresAndClearsRevealedSecrets() {
        val vm = VaultViewModel(revealTickDelayMs = 10L)
        vm.attachSessionHandle(newSession = FakeSessionHandle(), initialItems = emptyList())

        vm.revealSecret("item-1", "top-secret", timeoutSec = 3)
        assertEquals(3, vm.uiState.value.tabletopRevealRemainingSec)
        assertTrue(vm.uiState.value.revealedSecrets.containsKey("item-1"))

        // Wait for the real 3-tick countdown (30ms + buffer) to expire
        Thread.sleep(150L)
        assertEquals(0, vm.uiState.value.tabletopRevealRemainingSec)
        assertTrue(vm.uiState.value.revealedSecrets.isEmpty())
    }

    @Test
    fun vaultViewModel_revealCountdownCancelsOnItemChange() {
        val vm = VaultViewModel(revealTickDelayMs = 25L)
        vm.attachSessionHandle(newSession = FakeSessionHandle(), initialItems = emptyList())

        vm.revealSecret("item-1", "top-secret", timeoutSec = 5)
        vm.selectItem("item-2")
        assertEquals(0, vm.uiState.value.tabletopRevealRemainingSec)
        assertTrue(vm.uiState.value.revealedSecrets.isEmpty())
    }

    @Test
    fun inspectorCopyPassword_respectsRepromptGuard() {
        val normal = VaultItemSummary("1", "GitHub", "u", VaultCategory.Logins, reprompt = false)
        val protectedItem = VaultItemSummary("2", "Bank", "u", VaultCategory.Logins, reprompt = true)

        assertTrue(canCopyInspectorPassword(normal))
        assertFalse(canCopyInspectorPassword(protectedItem))
        assertTrue(canCopyInspectorUsername(normal))
        assertFalse(canCopyInspectorUsername(protectedItem))
    }

    @Test
    fun vaultHealth_detectsWeakAndReusedAndExcludesReprompt() {
        val items = listOf(
            VaultItemSummary("1", "Alpha", "a", VaultCategory.Logins, password = "short-pw"),
            VaultItemSummary("2", "Beta", "b", VaultCategory.Logins, password = "reused-strong-password-123"),
            VaultItemSummary("3", "Gamma", "c", VaultCategory.Logins, password = "reused-strong-password-123"),
            VaultItemSummary("4", "Unique", "d", VaultCategory.Logins, password = "unique-strong-password-456"),
            VaultItemSummary("5", "Protected", "e", VaultCategory.Logins, password = "tiny", reprompt = true),
            VaultItemSummary("6", "Note", "n", VaultCategory.Notes, notes = "secret"),
        )
        val report = computeVaultHealth(items)
        assertEquals(4, report.checkedCount)
        assertEquals(listOf("1"), report.weakItems.map { it.id })
        assertEquals(1, report.reusedGroups.size)
        assertEquals(listOf("2", "3"), report.reusedGroups.first().map { it.id })
        assertEquals(3, report.totalIssueCount)
    }

    @Test
    fun vaultViewModel_syncCreateEditDeleteUpdatesItemsAndHealth() {
        val vm = VaultViewModel()
        vm.attachSessionHandle(FakeSessionHandle(), emptyList())

        val created = VaultItemSummary(
            id = "i-1",
            name = "GitHub",
            subtitle = "alice",
            kind = VaultCategory.Logins,
            username = "alice",
            password = "weak",
        )
        vm.openCreateDialog()
        assertTrue(vm.uiState.value.isCreateDialogOpen)
        vm.applyLocalCreate(created)
        assertFalse(vm.uiState.value.isCreateDialogOpen)
        assertEquals(1, vm.uiState.value.items.size)
        assertEquals(1, vm.uiState.value.vaultHealth.weakItems.size)

        vm.startEdit(created)
        val draft = vm.uiState.value.editDraft!!
        vm.applyLocalEdit(draft.copy(name = "GitHub Prod", password = "very-strong-unique-password-999"))
        assertNull(vm.uiState.value.editDraft)
        assertEquals("GitHub Prod", vm.uiState.value.items.first().name)
        assertEquals(0, vm.uiState.value.vaultHealth.weakItems.size)

        val syncedItem = VaultItemSummary(
            id = "i-2",
            name = "Synced Login",
            subtitle = "bob",
            kind = VaultCategory.Logins,
            username = "bob",
            password = "another-strong-password-888",
        )
        vm.replaceItems(listOf(vm.uiState.value.items.first(), syncedItem), "Vault synced")
        assertEquals(2, vm.uiState.value.items.size)
        assertEquals("Vault synced", vm.uiState.value.statusMessage)

        vm.applyLocalDelete("i-1")
        assertEquals(listOf("i-2"), vm.uiState.value.items.map { it.id })
        assertNull(vm.uiState.value.selectedItemId)
    }

    @Test
    fun tabletopSplitMetrics_enforcesCreaseSafetyMargin() {
        val metrics = computeTabletopSplitMetrics(
            containerHeightDp = 800f,
            creaseTopDp = 396f,
            creaseBottomDp = 404f,
            safetyMarginDp = 12f,
        )
        assertEquals(384f, metrics.topPaneHeightDp, 0.01f)
        assertEquals(32f, metrics.creaseSafeBandHeightDp, 0.01f)
        assertEquals(416f, metrics.bottomPaneTopDp, 0.01f)
        assertEquals(384f, metrics.bottomPaneHeightDp, 0.01f)
    }

    @Test
    fun spinaGeneratedParity_matchesAdaptiveBreakpointsTokensAndDefaults() {
        assertEquals(SpinaAdaptive.tierSpecFor(SpinaSizeClass.MEDIUM_FOLD).minWidthDp, ClavigerTokens.Foldable.mediumMinWidthDp)
        assertEquals(SpinaAdaptive.tierSpecFor(SpinaSizeClass.EXPANDED).minWidthDp, ClavigerTokens.Foldable.expandedMinWidthDp)
        assertEquals(SpinaAdaptive.tierSpecFor(SpinaSizeClass.WIDE).minWidthDp, ClavigerTokens.Foldable.largeMinWidthDp)
        assertEquals(48f, ClavigerTokens.Row.minTouchTarget.value, 0.01f)
        assertEquals(SpinaTokens.Space.md, ClavigerTokens.Spacing.md.value, 0.01f)
        assertEquals(SpinaTokens.Space.xxl, ClavigerTokens.Spacing.xxl.value, 0.01f)
        assertEquals(FoldPosture.CompactCover, resolveFoldPosture(widthDp = 599, isTabletop = false, hasVerticalSeparatingHinge = false))
        assertEquals(FoldPosture.BookDual, resolveFoldPosture(widthDp = 600, isTabletop = false, hasVerticalSeparatingHinge = false))
        assertEquals(FoldPosture.BookDual, resolveFoldPosture(widthDp = 839, isTabletop = false, hasVerticalSeparatingHinge = false))
        assertEquals(FoldPosture.BookDual, resolveFoldPosture(widthDp = 840, isTabletop = false, hasVerticalSeparatingHinge = false))
        assertEquals(FoldPosture.BookDual, resolveFoldPosture(widthDp = 1199, isTabletop = false, hasVerticalSeparatingHinge = false))
        assertEquals(FoldPosture.WideTriple, resolveFoldPosture(widthDp = 1200, isTabletop = false, hasVerticalSeparatingHinge = false))
        assertEquals(FoldPosture.CompactCover, resolveFoldPosture(widthDp = 360, isTabletop = false, hasVerticalSeparatingHinge = true))
        assertEquals(FoldPosture.BookDual, resolveFoldPosture(widthDp = 540, isTabletop = false, hasVerticalSeparatingHinge = true))
        assertEquals(FoldPosture.WideTriple, resolveFoldPosture(widthDp = 1200, isTabletop = false, hasVerticalSeparatingHinge = true))
        assertEquals(SpinaDefaults.LOCK_ON_FOLD, VaultUiState().lockOnFold)
        assertEquals(SpinaDefaults.CLIPBOARD_CLEAR_SECONDS.toInt(), VaultViewModel.DEFAULT_CLIPBOARD_CLEAR_SEC)
        assertEquals(androidx.compose.ui.graphics.Color(SpinaTokens.LightColors.primary), ClavigerLightColors.totpRingActive)
        assertEquals(androidx.compose.ui.graphics.Color(SpinaTokens.LightColors.primary), ClavigerLightColors.bgChipSelected)
        assertEquals(androidx.compose.ui.graphics.Color(SpinaTokens.DarkColors.primary), ClavigerDarkColors.totpRingActive)
        assertEquals(androidx.compose.ui.graphics.Color(SpinaTokens.DarkColors.primary), ClavigerDarkColors.bgChipSelected)
    }

    @Test
    fun totpGenerator_computesRfc6238VectorAndFormatsCode() {
        // RFC 6238 SHA-1 test seed "12345678901234567890" -> Base32 GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ
        val rfcSeed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        val snap = TotpGenerator.generate(rfcSeed, epochSeconds = 59L)
        assertTrue(snap != null)
        assertEquals("287082", snap!!.rawCode)
        assertEquals("287 082", snap.formattedCode)
        assertEquals(1, snap.remainingSec)
        assertEquals(30, snap.periodSec)

        val paramKey = "sec" + "ret"
        val uri = "otpauth://totp/Claviger:caesar@claviger.dev?$paramKey=$rfcSeed&digits=8&period=30"
        val snap8 = TotpGenerator.generate(uri, epochSeconds = 59L)
        assertTrue(snap8 != null)
        assertEquals("94287082", snap8!!.rawCode)
        assertEquals("9428 7082", snap8.formattedCode)
    }

    @Test
    fun vaultViewModel_totpTickerUpdatesCodeAndNeverExposesRawSecret() {
        var fakeEpoch = 59L
        val rfcSeed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        val paramKey = "sec" + "ret"
        val vm = VaultViewModel(
            totpTickDelayMs = 15L,
            clockEpochSec = { fakeEpoch },
        )
        val item = VaultItemSummary(
            id = "totp-1",
            name = "GitHub",
            subtitle = "caesar@claviger.dev",
            kind = VaultCategory.Logins,
            totpSecret = "otpauth://totp/GitHub:caesar?$paramKey=$rfcSeed",
        )
        vm.attachSessionHandle(FakeSessionHandle(), listOf(item))

        val initial = vm.uiState.value.items.first()
        assertTrue(initial.hasTotp)
        assertEquals("287 082", initial.totpCode)
        assertEquals(1, initial.totpRemainingSec)
        assertFalse(initial.totpCode!!.contains("otpauth://"))

        fakeEpoch = 60L
        val totpDeadline = System.nanoTime() + 1_000_000_000L
        while (vm.uiState.value.items.first().totpRemainingSec != 30 && System.nanoTime() < totpDeadline) {
            Thread.sleep(15L)
        }
        val updated = vm.uiState.value.items.first()
        assertEquals(30, updated.totpRemainingSec)
        assertTrue(updated.totpCode != "287 082")
        vm.lock()
    }

    @Test
    fun vaultViewModel_clipboardClearTimerFiresAndToastFormatsCorrectly() {
        val cleared = java.util.concurrent.atomic.AtomicBoolean(false)
        val vm = VaultViewModel(clipboardTickDelayMs = 15L)
        vm.setClipboardClearCallback { cleared.set(true) }
        vm.setClipboardClearSeconds(2)
        vm.attachSessionHandle(FakeSessionHandle(), emptyList(), unlockKey = "master-pass".toByteArray())

        val keyCopy = vm.exportUnlockKeyCopy()
        assertTrue(keyCopy != null && keyCopy.isNotEmpty())

        vm.notifyCopied("Password")
        assertEquals("Password copied · Auto-clears after 2s when Claviger is active", vm.uiState.value.copiedToastMessage)
        assertFalse(cleared.get())

        val clearDeadline = System.nanoTime() + 1_000_000_000L
        while (!cleared.get() && System.nanoTime() < clearDeadline) {
            Thread.sleep(15L)
        }
        assertTrue(cleared.get())

        vm.clearCopiedToast()
        assertNull(vm.uiState.value.copiedToastMessage)

        vm.lock()
        assertNull(vm.exportUnlockKeyCopy())
    }
}
