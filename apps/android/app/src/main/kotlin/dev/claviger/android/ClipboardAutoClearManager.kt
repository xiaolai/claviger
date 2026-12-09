package dev.claviger.android

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import java.util.concurrent.atomic.AtomicLong

/**
 * Snapshot of clipboard ownership metadata used to verify the clipboard still
 * holds Claviger's own copied secret before clearing it.
 */
data class ClipOwnershipMetadata(
    val token: Long?,
    val timestamp: Long?,
)

interface ClipboardScheduler {
    fun schedule(delayMs: Long, task: () -> Unit): () -> Unit
}

interface ClipboardBackend {
    fun writeSensitive(label: String, value: String, token: Long): Long?
    fun currentClipMetadata(): ClipOwnershipMetadata?
    fun clearClipboard()
}

class MainLooperClipboardScheduler(
    private val handler: Handler = Handler(Looper.getMainLooper()),
) : ClipboardScheduler {
    override fun schedule(delayMs: Long, task: () -> Unit): () -> Unit {
        val runnable = Runnable { task() }
        handler.postDelayed(runnable, delayMs)
        return { handler.removeCallbacks(runnable) }
    }
}

class AndroidClipboardBackend(
    context: Context,
) : ClipboardBackend {
    private val appContext = context.applicationContext

    override fun writeSensitive(label: String, value: String, token: Long): Long? {
        val clipboard = appContext.getSystemService(ClipboardManager::class.java) ?: return null
        val clip = ClipData.newPlainText(label, value)
        val extras = PersistableBundle().apply {
            putLong(ClipboardAutoClearManager.EXTRA_CLIP_TOKEN, token)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        clip.description.extras = extras
        clipboard.setPrimaryClip(clip)
        return clipboard.primaryClipDescription?.timestamp?.takeIf { it > 0L }
    }

    override fun currentClipMetadata(): ClipOwnershipMetadata? {
        val clipboard = appContext.getSystemService(ClipboardManager::class.java) ?: return null
        val desc = clipboard.primaryClipDescription ?: return null
        val extras = desc.extras
        val token = if (extras != null && extras.containsKey(ClipboardAutoClearManager.EXTRA_CLIP_TOKEN)) {
            extras.getLong(ClipboardAutoClearManager.EXTRA_CLIP_TOKEN)
        } else {
            null
        }
        val timestamp = desc.timestamp.takeIf { it > 0L }
        return ClipOwnershipMetadata(token = token, timestamp = timestamp)
    }

    override fun clearClipboard() {
        val clipboard = appContext.getSystemService(ClipboardManager::class.java) ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            runCatching { clipboard.clearPrimaryClip() }
        }
    }
}

/**
 * Application-scoped sensitive clipboard lease & auto-clear manager.
 *
 * Uses a process-wide main-Looper scheduler (independent of Activity and ViewModel
 * lifecycles) so copied secrets survive switching to another app (e.g., Chrome) and
 * are cleared only after the configured timeout—and only when the clipboard still
 * holds our own copied clip.
 */
class ClipboardAutoClearManager(
    private val backend: ClipboardBackend,
    private val scheduler: ClipboardScheduler = MainLooperClipboardScheduler(),
) {
    companion object {
        const val EXTRA_CLIP_TOKEN = "dev.claviger.android.EXTRA_CLIP_TOKEN"

        @Volatile
        private var instance: ClipboardAutoClearManager? = null

        fun getInstance(context: Context): ClipboardAutoClearManager {
            return instance ?: synchronized(this) {
                instance ?: ClipboardAutoClearManager(
                    backend = AndroidClipboardBackend(context.applicationContext),
                    scheduler = MainLooperClipboardScheduler(),
                ).also { instance = it }
            }
        }
    }

    private val lock = Any()
    private val tokenSeq = AtomicLong(0L)
    private var ownedToken: Long? = null
    private var ownedTimestamp: Long? = null
    private var pendingClearOnResume: Boolean = false
    private var cancelPending: (() -> Unit)? = null

    fun copySensitive(label: String, value: String, clearAfterSeconds: Int): Boolean {
        if (value.isEmpty()) return false
        val normalized = if (label.equals("TOTP", ignoreCase = true)) {
            value.replace(" ", "")
        } else {
            value
        }
        val token = tokenSeq.incrementAndGet()
        val timestamp = backend.writeSensitive(label, normalized, token)

        synchronized(lock) {
            cancelPending?.invoke()
            cancelPending = null
            ownedToken = token
            ownedTimestamp = timestamp
            pendingClearOnResume = false
            if (clearAfterSeconds > 0) {
                val delayMs = clearAfterSeconds.toLong() * 1_000L
                cancelPending = scheduler.schedule(delayMs) {
                    clearIfOwned(expectedToken = token)
                }
            }
        }
        return true
    }

    /**
     * Clears the system clipboard if it still holds the secret written by Claviger.
     * Returns true if a clear was issued, false if there was no active lease,
     * the lease was superseded by a newer copy, another app replaced the clipboard,
     * or ownership could not be verified (Android 10+ background restriction).
     */
    fun clearIfOwned(expectedToken: Long? = null): Boolean {
        val activeToken: Long
        val recordedTimestamp: Long?
        synchronized(lock) {
            val current = ownedToken ?: return false
            if (expectedToken != null && expectedToken != current) {
                return false
            }
            activeToken = current
            recordedTimestamp = ownedTimestamp
            cancelPending?.invoke()
            cancelPending = null
            ownedToken = null
            ownedTimestamp = null
            pendingClearOnResume = false
        }

        val metadata = backend.currentClipMetadata()
        if (metadata == null) {
            // Android 10+ (API 29+) returns null primaryClipDescription while backgrounded.
            // Never unconditionally wipe another app's clipboard; defer ownership verification
            // until the app returns to foreground.
            synchronized(lock) {
                if (ownedToken == null) {
                    ownedToken = activeToken
                    ownedTimestamp = recordedTimestamp
                    pendingClearOnResume = true
                }
            }
            return false
        }
        if (metadata.token != activeToken) {
            return false
        }
        if (recordedTimestamp != null && metadata.timestamp != null && metadata.timestamp != recordedTimestamp) {
            return false
        }

        backend.clearClipboard()
        return true
    }

    /**
     * Completes a deferred clipboard clear once the app returns to foreground and can
     * inspect [ClipboardManager.getPrimaryClipDescription] safely.
     */
    fun clearPendingOnResume(): Boolean {
        val shouldAttempt = synchronized(lock) { pendingClearOnResume }
        if (!shouldAttempt) return false
        return clearIfOwned()
    }

    fun hasPendingClear(): Boolean = synchronized(lock) { cancelPending != null || pendingClearOnResume }
}
