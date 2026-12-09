package dev.claviger.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ClipboardAutoClearManagerTest {

    private class StubSessionHandle : VaultSessionHandle {
        var closed: Boolean = false
            private set

        override fun close() {
            closed = true
        }
    }

    private class FakeClipboardBackend : ClipboardBackend {
        var currentLabel: String? = null
        var currentValue: String? = null
        var currentToken: Long? = null
        var currentTimestamp: Long? = null
        var simulateBackgroundNullMetadata: Boolean = false
        var clearCalls: Int = 0
        private var nextTimestamp: Long = 1000L

        override fun writeSensitive(label: String, value: String, token: Long): Long {
            currentLabel = label
            currentValue = value
            currentToken = token
            nextTimestamp += 10L
            currentTimestamp = nextTimestamp
            return nextTimestamp
        }

        fun simulateExternalCopy(text: String) {
            currentLabel = "External"
            currentValue = text
            currentToken = null
            nextTimestamp += 10L
            currentTimestamp = nextTimestamp
        }

        override fun currentClipMetadata(): ClipOwnershipMetadata? {
            if (simulateBackgroundNullMetadata) return null
            if (currentValue == null) return null
            return ClipOwnershipMetadata(token = currentToken, timestamp = currentTimestamp)
        }

        override fun clearClipboard() {
            clearCalls += 1
            currentLabel = null
            currentValue = null
            currentToken = null
            currentTimestamp = null
        }
    }

    private class FakeClipboardScheduler : ClipboardScheduler {
        data class ScheduledTask(
            val delayMs: Long,
            val task: () -> Unit,
            var cancelled: Boolean = false,
            var executed: Boolean = false,
        )

        val tasks = mutableListOf<ScheduledTask>()

        override fun schedule(delayMs: Long, task: () -> Unit): () -> Unit {
            val entry = ScheduledTask(delayMs = delayMs, task = task)
            tasks += entry
            return { entry.cancelled = true }
        }

        fun runPending() {
            val snapshot = tasks.filter { !it.cancelled && !it.executed }
            for (entry in snapshot) {
                entry.executed = true
                entry.task()
            }
        }
    }

    @Test
    fun backgroundingVault_preservesClipboardUntilTimeoutFires() {
        val backend = FakeClipboardBackend()
        val scheduler = FakeClipboardScheduler()
        val clipboardManager = ClipboardAutoClearManager(backend = backend, scheduler = scheduler)

        val vm = VaultViewModel()
        vm.setClipboardClearCallback { clipboardManager.clearIfOwned() }
        vm.setClipboardClearSeconds(30)
        val session = StubSessionHandle()
        vm.attachSessionHandle(session, emptyList(), unlockKey = "master".toByteArray())

        assertTrue(clipboardManager.copySensitive("Password", "s3cr3t-pw", clearAfterSeconds = 30))
        vm.notifyCopied("Password", scheduleTimer = false)

        assertEquals("s3cr3t-pw", backend.currentValue)
        assertTrue(clipboardManager.hasPendingClear())
        assertEquals(30_000L, scheduler.tasks.single().delayMs)

        // Switching from Claviger to Chrome triggers ProcessLifecycleOwner ON_STOP -> onAppBackgrounded()
        vm.onAppBackgrounded()

        // Vault must lock, but clipboard MUST survive so user can paste into Chrome
        assertFalse(vm.uiState.value.unlocked)
        assertTrue(session.closed)
        assertEquals("s3cr3t-pw", backend.currentValue)
        assertEquals(0, backend.clearCalls)
        assertTrue(clipboardManager.hasPendingClear())

        // Android 10+ (API 29+) hides primaryClipDescription while backgrounded (returns null).
        // Must NOT unconditionally wipe the clipboard in case another app copied something else.
        backend.simulateBackgroundNullMetadata = true
        scheduler.runPending()

        assertEquals(0, backend.clearCalls)
        assertEquals("s3cr3t-pw", backend.currentValue)
        assertTrue(clipboardManager.hasPendingClear())

        // Once foregrounded again, metadata is readable and our own secret is cleared.
        backend.simulateBackgroundNullMetadata = false
        assertTrue(clipboardManager.clearPendingOnResume())
        assertEquals(1, backend.clearCalls)
        assertNull(backend.currentValue)
        assertFalse(clipboardManager.hasPendingClear())
    }

    @Test
    fun backgroundNullMetadata_doesNotWipeAnotherAppsClipboardOnResume() {
        val backend = FakeClipboardBackend()
        val scheduler = FakeClipboardScheduler()
        val clipboardManager = ClipboardAutoClearManager(backend = backend, scheduler = scheduler)

        assertTrue(clipboardManager.copySensitive("Password", "claviger-secret", clearAfterSeconds = 30))

        // Backgrounded: primaryClipDescription returns null, and user copies text in another app
        backend.simulateBackgroundNullMetadata = true
        backend.simulateExternalCopy("other-app-text")
        scheduler.runPending()

        assertEquals(0, backend.clearCalls)
        assertEquals("other-app-text", backend.currentValue)

        // Foregrounded again: ownership token does not match, so other app's clipboard is preserved
        backend.simulateBackgroundNullMetadata = false
        assertFalse(clipboardManager.clearPendingOnResume())
        assertEquals(0, backend.clearCalls)
        assertEquals("other-app-text", backend.currentValue)
    }

    @Test
    fun cancellingViewModelScope_doesNotImmediatelyClearClipboard() {
        val backend = FakeClipboardBackend()
        val scheduler = FakeClipboardScheduler()
        val clipboardManager = ClipboardAutoClearManager(backend = backend, scheduler = scheduler)

        var vm: VaultViewModel? = VaultViewModel(clipboardTickDelayMs = 10L)
        vm!!.setClipboardClearCallback { clipboardManager.clearIfOwned() }
        vm.setClipboardClearSeconds(30)
        vm.attachSessionHandle(StubSessionHandle(), emptyList())

        assertTrue(clipboardManager.copySensitive("TOTP", "123 456", clearAfterSeconds = 30))
        assertEquals("123456", backend.currentValue)
        vm.notifyCopied("TOTP", scheduleTimer = false)

        // Simulate Activity/ViewModel teardown while user is in another app
        vm.onAppBackgrounded()
        vm = null

        assertEquals("123456", backend.currentValue)
        assertEquals(0, backend.clearCalls)

        // Delayed app-scoped timer still clears on schedule
        scheduler.runPending()
        assertEquals(1, backend.clearCalls)
        assertNull(backend.currentValue)
    }

    @Test
    fun delayedClear_doesNotWipeExternalClipboardContentCopiedLater() {
        val backend = FakeClipboardBackend()
        val scheduler = FakeClipboardScheduler()
        val clipboardManager = ClipboardAutoClearManager(backend = backend, scheduler = scheduler)

        clipboardManager.copySensitive("Password", "claviger-secret", clearAfterSeconds = 30)
        assertEquals("claviger-secret", backend.currentValue)

        // User copies something else in Chrome before the 30s timer expires
        backend.simulateExternalCopy("https://example.com/article")

        scheduler.runPending()

        assertEquals(0, backend.clearCalls)
        assertEquals("https://example.com/article", backend.currentValue)
    }

    @Test
    fun newerClavigerCopy_cancelsPreviousTimerAndOnlyClearsAfterNewTimeout() {
        val backend = FakeClipboardBackend()
        val scheduler = FakeClipboardScheduler()
        val clipboardManager = ClipboardAutoClearManager(backend = backend, scheduler = scheduler)

        clipboardManager.copySensitive("Username", "alice@example.com", clearAfterSeconds = 30)
        val firstTask = scheduler.tasks[0]

        clipboardManager.copySensitive("Password", "pw-2", clearAfterSeconds = 30)
        val secondTask = scheduler.tasks[1]

        assertTrue(firstTask.cancelled)
        assertFalse(secondTask.cancelled)
        assertEquals("pw-2", backend.currentValue)

        // Even if the first callback somehow ran, token mismatch prevents clearing the newer copy
        firstTask.task()
        assertEquals(0, backend.clearCalls)
        assertEquals("pw-2", backend.currentValue)

        secondTask.task()
        assertEquals(1, backend.clearCalls)
        assertNull(backend.currentValue)
    }

    @Test
    fun clearAfterZero_neverSchedulesAutoClear() {
        val backend = FakeClipboardBackend()
        val scheduler = FakeClipboardScheduler()
        val clipboardManager = ClipboardAutoClearManager(backend = backend, scheduler = scheduler)

        clipboardManager.copySensitive("Password", "persist-me", clearAfterSeconds = 0)
        assertEquals("persist-me", backend.currentValue)
        assertFalse(clipboardManager.hasPendingClear())
        assertTrue(scheduler.tasks.isEmpty())
    }
}
