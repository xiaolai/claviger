package dev.claviger.android

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import java.security.MessageDigest
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

enum class VaultCategory(val label: String) {
    All("All"),
    Logins("Logins"),
    Notes("Notes"),
    Cards("Cards"),
    Identities("Identities"),
    Favorites("Favorites"),
}

enum class VaultExtraPaneMode {
    None,
    Generator,
    PasswordHistory,
    LargeType,
    EditDraft,
    CreateItem,
    VaultHealth,
}

data class VaultFieldEntry(
    val id: String,
    val label: String,
    val value: String,
    val hidden: Boolean = false,
)

data class PasswordHistoryEntry(
    val password: String,
    val lastUsedDate: String,
)

data class VaultAttachmentSummary(
    val id: String,
    val fileName: String,
    val sizeName: String,
)

data class VaultItemSummary(
    val id: String,
    val name: String,
    val subtitle: String,
    val kind: VaultCategory,
    val favorite: Boolean = false,
    val reprompt: Boolean = false,
    val hasTotp: Boolean = false,
    val totpCode: String? = null,
    val totpRemainingSec: Int = 30,
    val username: String = "",
    val password: String = "",
    val uri: String = "",
    val totpSecret: String? = null,
    val totpPeriodSec: Int = 30,
    val notes: String = "",
    val uris: List<String> = emptyList(),
    val cardFields: List<VaultFieldEntry> = emptyList(),
    val identityFields: List<VaultFieldEntry> = emptyList(),
    val customFields: List<VaultFieldEntry> = emptyList(),
    val passwordHistory: List<PasswordHistoryEntry> = emptyList(),
    val attachments: List<VaultAttachmentSummary> = emptyList(),
)

/**
 * In-memory dirty edit draft preserved across fold/unfold/rotate transitions.
 * Never persisted to SavedStateHandle or Bundle.
 */
data class ItemEditDraft(
    val itemId: String,
    val name: String,
    val username: String,
    val password: String,
    val uri: String,
    val notes: String = "",
    val dirty: Boolean = true,
)

data class AuthCredentials(
    val serverUrl: String,
    val email: String,
    val masterPassword: String,
    val otp: String = "",
    val cachedOnly: Boolean = false,
)

data class CreateItemRequest(
    val kind: VaultCategory,
    val name: String,
    val username: String = "",
    val password: String = "",
    val uri: String = "",
    val notes: String = "",
    val cardNumber: String = "",
    val cardExpMonth: String = "",
    val cardExpYear: String = "",
    val cardCode: String = "",
    val identityFirstName: String = "",
    val identityLastName: String = "",
    val identityEmail: String = "",
)

enum class ItemLifecycleAction {
    Archive,
    Trash,
    Restore,
    Unarchive,
}

data class VaultHealthReport(
    val checkedCount: Int = 0,
    val weakThreshold: Int = 15,
    val weakItems: List<VaultItemSummary> = emptyList(),
    val reusedGroups: List<List<VaultItemSummary>> = emptyList(),
) {
    val reusedItems: List<VaultItemSummary>
        get() = reusedGroups.flatten()

    val totalIssueCount: Int
        get() = weakItems.size + reusedItems.size
}

fun computeVaultHealth(
    items: List<VaultItemSummary>,
    weakThreshold: Int = 15,
): VaultHealthReport {
    val loginItems = items.filter { it.kind == VaultCategory.Logins && !it.reprompt && it.password.isNotEmpty() }
    val weak = loginItems.filter { it.password.length < weakThreshold }
    val digest = MessageDigest.getInstance("SHA-256")
    val byHash = linkedMapOf<String, MutableList<VaultItemSummary>>()
    for (item in loginItems) {
        val hash = digest.digest(item.password.toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }
        byHash.getOrPut(hash) { mutableListOf() }.add(item)
    }
    val reused = byHash.values.filter { it.size > 1 }.map { it.toList() }
    return VaultHealthReport(
        checkedCount = loginItems.size,
        weakThreshold = weakThreshold,
        weakItems = weak,
        reusedGroups = reused,
    )
}

enum class RepromptActionKind {
    RevealPassword,
    RevealTotp,
    CopyUsername,
    CopyPassword,
    CopyTotp,
    LargeType,
    RevealField,
    CopyField,
    DownloadAttachment,
    EditItem,
}

enum class PasswordStrength(val label: String, val fraction: Float) {
    Weak("Weak", 0.25f),
    Fair("Fair", 0.50f),
    Good("Good", 0.75f),
    Strong("Strong", 1.0f),
}

fun evaluatePasswordStrength(password: String): PasswordStrength {
    if (password.isEmpty()) return PasswordStrength.Weak
    var score = 0
    if (password.length >= 8) score += 1
    if (password.length >= 12) score += 1
    if (password.length >= 16) score += 1
    val hasLower = password.any { it.isLowerCase() }
    val hasUpper = password.any { it.isUpperCase() }
    val hasDigit = password.any { it.isDigit() }
    val hasSymbol = password.any { !it.isLetterOrDigit() }
    val classes = listOf(hasLower, hasUpper, hasDigit, hasSymbol).count { it }
    if (classes >= 2) score += 1
    if (classes >= 3) score += 1
    if (classes >= 4 && password.length >= 14) score += 1
    return when {
        score <= 2 -> PasswordStrength.Weak
        score == 3 -> PasswordStrength.Fair
        score == 4 -> PasswordStrength.Good
        else -> PasswordStrength.Strong
    }
}

data class GeneratorOptions(
    val passphraseMode: Boolean = false,
    val length: Int = 20,
    val wordCount: Int = 6,
    val useUpper: Boolean = true,
    val useLower: Boolean = true,
    val useDigits: Boolean = true,
    val useSymbols: Boolean = true,
    val avoidAmbiguous: Boolean = false,
    val passphraseSeparator: String = "-",
    val passphraseCapitalize: Boolean = false,
)

private val AMBIGUOUS_CHARS = setOf('O', '0', 'I', 'l', '1')

private val PASSPHRASE_FALLBACK_WORDS = listOf(
    "amber", "anchor", "atlas", "badge", "beacon", "cedar", "cipher", "cloud",
    "cobalt", "comet", "coral", "delta", "ember", "falcon", "flint", "forest",
    "glacier", "granite", "harbor", "horizon", "ivory", "jasper", "lantern", "linden",
    "marble", "meadow", "nebula", "nickel", "obsidian", "olive", "onyx", "orbit",
    "pebble", "phoenix", "prism", "quartz", "raven", "river", "saffron", "shield",
    "silver", "solstice", "spruce", "summit", "timber", "topaz", "velvet", "zephyr",
)

fun generateConfiguredPassword(
    options: GeneratorOptions,
    random: java.security.SecureRandom = java.security.SecureRandom(),
): String {
    if (options.passphraseMode) {
        val count = options.wordCount.coerceIn(4, 12)
        val raw = runCatching { VaultGenerator.passphrase(count) }
            .getOrElse {
                (1..count).joinToString("-") {
                    PASSPHRASE_FALLBACK_WORDS[random.nextInt(PASSPHRASE_FALLBACK_WORDS.size)]
                }
            }
        val words = raw.split("-", " ", "_", ".").filter { it.isNotBlank() }
        val normalized = if (words.size >= count) words.take(count) else {
            (1..count).map { PASSPHRASE_FALLBACK_WORDS[random.nextInt(PASSPHRASE_FALLBACK_WORDS.size)] }
        }
        val formatted = if (options.passphraseCapitalize) {
            normalized.map { w -> w.replaceFirstChar { it.uppercase() } }
        } else {
            normalized
        }
        return formatted.joinToString(options.passphraseSeparator)
    }

    val length = options.length.coerceIn(8, 64)
    val groups = mutableListOf<String>()
    if (options.useUpper) groups.add("ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    if (options.useLower) groups.add("abcdefghijklmnopqrstuvwxyz")
    if (options.useDigits) groups.add("0123456789")
    if (options.useSymbols) groups.add("!@#\$%^&*()-_=+?")
    if (groups.isEmpty()) groups.add("abcdefghijklmnopqrstuvwxyz")

    val filteredGroups = groups.map { group ->
        if (options.avoidAmbiguous) group.filterNot { it in AMBIGUOUS_CHARS } else group
    }.filter { it.isNotEmpty() }

    if (!options.avoidAmbiguous) {
        var mask = 0
        if (options.useUpper) mask = mask or 1
        if (options.useLower) mask = mask or 2
        if (options.useDigits) mask = mask or 4
        if (options.useSymbols) mask = mask or 8
        if (mask == 0) mask = 2
        return VaultGenerator.password(length, mask)
    }

    val alphabet = filteredGroups.joinToString("")
    val chars = CharArray(length)
    filteredGroups.forEachIndexed { idx, group ->
        if (idx < length) {
            chars[idx] = group[random.nextInt(group.length)]
        }
    }
    for (i in filteredGroups.size until length) {
        chars[i] = alphabet[random.nextInt(alphabet.length)]
    }
    for (i in length - 1 downTo 1) {
        val j = random.nextInt(i + 1)
        val tmp = chars[i]
        chars[i] = chars[j]
        chars[j] = tmp
    }
    return String(chars)
}

fun totpRevealKey(itemId: String): String = "$itemId:totp"

data class PendingRepromptRequest(
    val itemId: String,
    val itemName: String,
    val action: RepromptActionKind,
    val fieldKey: String = "",
    val fieldLabel: String = "",
    val fieldValue: String = "",
)

data class VaultUiState(
    val unlocked: Boolean = false,
    val posture: FoldPosture = FoldPosture.CompactCover,
    val lockOnFold: Boolean = true,
    val biometricAvailable: Boolean = false,
    val biometricEnabled: Boolean = false,
    val pinEnabled: Boolean = false,
    val pinLength: Int = PinVaultUnlock.DEFAULT_PIN_LENGTH,
    val pinFailedAttempts: Int = 0,
    val clipboardClearSeconds: Int = VaultViewModel.DEFAULT_CLIPBOARD_CLEAR_SEC,
    val autofillEnabled: Boolean = false,
    val localVaultName: String? = null,
    val hasPendingLocalVault: Boolean = false,
    val pendingLocalVaultVersion: Long = 0L,
    val pendingLocalVaultName: String? = null,
    val pendingLocalVaultServer: String = "",
    val pendingLocalVaultEmail: String = "",
    val serverUrl: String = "",
    val email: String = "",
    val hasCachedVault: Boolean = false,
    val isAuthenticating: Boolean = false,
    val isSyncing: Boolean = false,
    val isMutating: Boolean = false,
    val isCreateDialogOpen: Boolean = false,
    val authError: String? = null,
    val items: List<VaultItemSummary> = emptyList(),
    val vaultHealth: VaultHealthReport = VaultHealthReport(),
    val selectedItemId: String? = null,
    val query: String = "",
    val activeCategory: VaultCategory = VaultCategory.All,
    val favoritesOnly: Boolean = false,
    val revealedSecrets: Map<String, String> = emptyMap(),
    val tabletopRevealRemainingSec: Int = 0,
    val editDraft: ItemEditDraft? = null,
    val extraPaneMode: VaultExtraPaneMode = VaultExtraPaneMode.None,
    val generatorOptions: GeneratorOptions = GeneratorOptions(),
    val generatedHistory: List<String> = emptyList(),
    val statusMessage: String? = null,
    val copiedToastMessage: String? = null,
    val copiedToastSeq: Long = 0L,
    val pendingReprompt: PendingRepromptRequest? = null,
    val repromptToken: Long = 0L,
    val repromptError: String? = null,
    val isVerifyingReprompt: Boolean = false,
) {
    val filteredItems: List<VaultItemSummary>
        get() = items.filter { item ->
            val matchesCategory = when (activeCategory) {
                VaultCategory.All -> true
                VaultCategory.Favorites -> item.favorite
                else -> item.kind == activeCategory
            }
            val matchesFav = !favoritesOnly || item.favorite
            val q = query.trim().lowercase()
            val matchesQuery = q.isEmpty() ||
                item.name.lowercase().contains(q) ||
                (!item.reprompt && item.subtitle.lowercase().contains(q))
            matchesCategory && matchesFav && matchesQuery
        }

    val selectedItem: VaultItemSummary?
        get() = selectedItemId?.let { id -> items.firstOrNull { it.id == id } }

    val effectiveBiometricEnabled: Boolean
        get() = biometricEnabled && !hasPendingLocalVault

    val effectivePinEnabled: Boolean
        get() = pinEnabled && !hasPendingLocalVault

    val effectiveServerUrl: String
        get() = if (hasPendingLocalVault) pendingLocalVaultServer else serverUrl

    val effectiveEmail: String
        get() = if (hasPendingLocalVault) pendingLocalVaultEmail else email

    val effectiveLocalVaultName: String?
        get() = if (hasPendingLocalVault) pendingLocalVaultName else localVaultName

    val effectiveHasCachedVault: Boolean
        get() = hasCachedVault || hasPendingLocalVault
}

/**
 * Abstraction over an active unlocked vault session so VaultViewModel never
 * accepts a null session while remaining unit-testable on the JVM.
 */
interface VaultSessionHandle : AutoCloseable

internal class ClientVaultSessionHandle(
    val clientSession: VaultClient.Session,
) : VaultSessionHandle {
    override fun close() = clientSession.close()
}

/**
 * Volatile in-memory ViewModel holding an active VaultSessionHandle, selection, filters,
 * live TOTP ticker, clipboard auto-clear timer, and dirty edit drafts across fold/unfold/rotation
 * without writing secrets to SavedStateHandle.
 */
class VaultViewModel(
    private val timerDispatcher: CoroutineDispatcher = Dispatchers.Default,
    private val revealTickDelayMs: Long = 1_000L,
    private val totpTickDelayMs: Long = 1_000L,
    private val clipboardTickDelayMs: Long = 1_000L,
    private val clockEpochSec: () -> Long = { System.currentTimeMillis() / 1000L },
) : ViewModel() {
    companion object {
        const val PREF_LOCK_ON_FOLD = "pref_lock_on_fold"
        const val PREF_CLIPBOARD_CLEAR_SEC = "pref_clipboard_clear_sec"
        const val TABLETOP_REVEAL_TIMEOUT_SEC = 30
        const val DEFAULT_CLIPBOARD_CLEAR_SEC = 30
    }

    private var session: VaultSessionHandle? = null
    private var activeUnlockKey: ByteArray? = null
    private var revealCountdownJob: Job? = null
    private var totpTickerJob: Job? = null
    private var clipboardClearJob: Job? = null
    private val foldStateMachine = FoldToLockStateMachine(lockOnFold = true)
    private var clipboardClearCallback: (() -> Unit)? = null
    private var pendingLocalVault: PendingLocalVault? = null
    private var sessionEpoch: Long = 0L
    private var repromptTokenSeq: Long = 0L

    private val _uiState = MutableStateFlow(VaultUiState())
    val uiState: StateFlow<VaultUiState> = _uiState.asStateFlow()

    fun setClipboardClearCallback(callback: (() -> Unit)?) {
        clipboardClearCallback = callback
    }

    fun setClipboardClearSeconds(seconds: Int) {
        _uiState.update { it.copy(clipboardClearSeconds = seconds.coerceAtLeast(0)) }
    }

    internal fun attachSession(
        newSession: VaultClient.Session,
        initialItems: List<VaultItemSummary>,
        unlockKey: ByteArray? = null,
    ) {
        attachSessionHandle(ClientVaultSessionHandle(newSession), initialItems, unlockKey)
    }

    fun attachSessionHandle(
        newSession: VaultSessionHandle,
        initialItems: List<VaultItemSummary>,
        unlockKey: ByteArray? = null,
    ) {
        cancelRevealCountdown()
        cancelTotpTicker()
        session?.close()
        session = newSession
        sessionEpoch += 1L
        activeUnlockKey?.fill(0)
        activeUnlockKey = unlockKey?.copyOf()
        val computedItems = refreshTotpItems(initialItems, clockEpochSec())
        val health = computeVaultHealth(computedItems)
        _uiState.update { state ->
            state.copy(
                unlocked = true,
                isAuthenticating = false,
                isSyncing = false,
                isMutating = false,
                isCreateDialogOpen = false,
                authError = null,
                items = computedItems,
                vaultHealth = health,
                // Never auto-select items[0] on unlock/unfold (eliminates auto-disclosure leak)
                selectedItemId = state.selectedItemId?.takeIf { id -> computedItems.any { it.id == id } },
                revealedSecrets = emptyMap(),
                tabletopRevealRemainingSec = 0,
                statusMessage = null,
                pendingReprompt = null,
                repromptToken = 0L,
                repromptError = null,
                isVerifyingReprompt = false,
            )
        }
        if (computedItems.any { !it.totpSecret.isNullOrBlank() }) {
            startTotpTicker()
        }
    }

    internal fun activeClientSession(): VaultClient.Session? =
        (session as? ClientVaultSessionHandle)?.clientSession

    fun setSyncing(syncing: Boolean) {
        _uiState.update { it.copy(isSyncing = syncing) }
    }

    fun setMutating(mutating: Boolean) {
        _uiState.update { it.copy(isMutating = mutating) }
    }

    fun openCreateDialog() {
        _uiState.update { it.copy(isCreateDialogOpen = true) }
    }

    fun closeCreateDialog() {
        _uiState.update { it.copy(isCreateDialogOpen = false) }
    }

    fun startEdit(item: VaultItemSummary, repromptVerified: Boolean = false) {
        if (item.reprompt && !repromptVerified) {
            requestReprompt(
                PendingRepromptRequest(
                    itemId = item.id,
                    itemName = item.name,
                    action = RepromptActionKind.EditItem,
                ),
            )
            return
        }
        _uiState.update {
            it.copy(
                editDraft = ItemEditDraft(
                    itemId = item.id,
                    name = item.name,
                    username = item.username,
                    password = item.password,
                    uri = item.uri,
                    notes = item.notes,
                    dirty = false,
                ),
            )
        }
    }

    fun replaceItems(
        newItems: List<VaultItemSummary>,
        statusMessage: String? = null,
    ) {
        val computedItems = refreshTotpItems(newItems, clockEpochSec())
        val health = computeVaultHealth(computedItems)
        _uiState.update { state ->
            state.copy(
                isSyncing = false,
                isMutating = false,
                items = computedItems,
                vaultHealth = health,
                selectedItemId = state.selectedItemId?.takeIf { id -> computedItems.any { it.id == id } },
                statusMessage = statusMessage ?: state.statusMessage,
            )
        }
        if (computedItems.any { !it.totpSecret.isNullOrBlank() }) {
            if (totpTickerJob == null || totpTickerJob?.isActive != true) startTotpTicker()
        } else {
            cancelTotpTicker()
        }
    }

    fun applyLocalCreate(item: VaultItemSummary, statusMessage: String = "Item created") {
        val updated = _uiState.value.items + item
        replaceItems(updated, statusMessage)
        _uiState.update { it.copy(isCreateDialogOpen = false, selectedItemId = item.id) }
    }

    fun applyLocalEdit(draft: ItemEditDraft, statusMessage: String = "Item saved") {
        val updated = _uiState.value.items.map { existing ->
            if (existing.id != draft.itemId) existing else existing.copy(
                name = draft.name.trim().ifBlank { existing.name },
                username = draft.username,
                password = draft.password,
                uri = draft.uri,
                notes = draft.notes,
                subtitle = draft.username.ifBlank { draft.uri.ifBlank { existing.kind.label } },
            )
        }
        replaceItems(updated, statusMessage)
        _uiState.update { it.copy(editDraft = null) }
    }

    fun applyLocalDelete(itemId: String, statusMessage: String = "Item moved to Trash") {
        val updated = _uiState.value.items.filterNot { it.id == itemId }
        replaceItems(updated, statusMessage)
        _uiState.update { state ->
            state.copy(
                selectedItemId = if (state.selectedItemId == itemId) null else state.selectedItemId,
                editDraft = if (state.editDraft?.itemId == itemId) null else state.editDraft,
            )
        }
    }

    /**
     * Returns a defensive copy of the active vault unlock key for biometric/PIN wrapping,
     * or null if the vault is locked or no unlock key is loaded.
     */
    fun exportUnlockKeyCopy(): ByteArray? {
        if (session == null || !_uiState.value.unlocked) return null
        return activeUnlockKey?.copyOf()
    }

    fun hasActiveSession(): Boolean = session != null && _uiState.value.unlocked

    fun setLockOnFold(enabled: Boolean) {
        foldStateMachine.lockOnFold = enabled
        _uiState.update { it.copy(lockOnFold = enabled) }
    }

    fun setBiometricAvailability(available: Boolean) {
        _uiState.update { it.copy(biometricAvailable = available) }
    }

    fun setBiometricEnabled(enabled: Boolean) {
        _uiState.update { it.copy(biometricEnabled = enabled) }
    }

    fun setPinState(enabled: Boolean, length: Int, failedAttempts: Int = 0) {
        _uiState.update {
            it.copy(
                pinEnabled = enabled,
                pinLength = length,
                pinFailedAttempts = failedAttempts,
            )
        }
    }

    fun setAuthDefaults(serverUrl: String, email: String, hasCachedVault: Boolean) {
        _uiState.update {
            it.copy(
                serverUrl = serverUrl,
                email = email,
                hasCachedVault = hasCachedVault,
            )
        }
    }

    fun setAutofillEnabled(enabled: Boolean) {
        _uiState.update { it.copy(autofillEnabled = enabled) }
    }

    fun setLocalVaultName(name: String?) {
        _uiState.update { it.copy(localVaultName = name) }
    }

    internal fun pendingLocalVault(): PendingLocalVault? = pendingLocalVault

    internal fun stagePendingLocalVault(pending: PendingLocalVault) {
        pendingLocalVault = pending
        _uiState.update {
            it.copy(
                hasPendingLocalVault = pendingLocalVault != null,
                pendingLocalVaultVersion = it.pendingLocalVaultVersion + 1L,
                pendingLocalVaultName = pending.fileName,
                pendingLocalVaultServer = pending.server,
                pendingLocalVaultEmail = pending.email,
            )
        }
    }

    fun clearPendingLocalVault() {
        pendingLocalVault = null
        _uiState.update {
            it.copy(
                hasPendingLocalVault = pendingLocalVault != null,
                pendingLocalVaultName = null,
                pendingLocalVaultServer = "",
                pendingLocalVaultEmail = "",
            )
        }
    }

    fun updateGeneratorOptions(options: GeneratorOptions) {
        _uiState.update { it.copy(generatorOptions = options) }
    }

    fun recordGeneratedPassword(value: String) {
        if (value.isBlank()) return
        _uiState.update { state ->
            val updated = (listOf(value) + state.generatedHistory.filterNot { it == value }).take(10)
            state.copy(generatedHistory = updated)
        }
    }

    fun setAuthenticating(authenticating: Boolean, error: String? = null) {
        _uiState.update {
            it.copy(
                isAuthenticating = authenticating,
                authError = error,
            )
        }
    }

    fun clearAuthError() {
        _uiState.update { it.copy(authError = null) }
    }

    fun setStatusMessage(message: String?) {
        _uiState.update { it.copy(statusMessage = message) }
    }

    fun notifyCopied(label: String) {
        val clearSec = _uiState.value.clipboardClearSeconds
        val toast = if (clearSec > 0) {
            "$label copied · Clears in ${clearSec}s"
        } else {
            "$label copied"
        }
        _uiState.update {
            it.copy(
                copiedToastMessage = toast,
                copiedToastSeq = it.copiedToastSeq + 1L,
            )
        }
        scheduleClipboardClear(clearSec)
    }

    fun clearCopiedToast() {
        _uiState.update { it.copy(copiedToastMessage = null) }
    }

    private fun scheduleClipboardClear(clearSec: Int) {
        cancelClipboardClear()
        if (clearSec <= 0) return
        clipboardClearJob = viewModelScope.launch(timerDispatcher) {
            var remaining = clearSec
            while (remaining > 0 && isActive) {
                delay(clipboardTickDelayMs)
                remaining -= 1
            }
            if (isActive) {
                clipboardClearCallback?.invoke()
            }
        }
    }

    private fun cancelClipboardClear() {
        clipboardClearJob?.cancel()
        clipboardClearJob = null
    }

    fun requestReprompt(request: PendingRepromptRequest) {
        repromptTokenSeq += 1L
        val token = repromptTokenSeq
        _uiState.update {
            it.copy(
                pendingReprompt = request,
                repromptToken = token,
                repromptError = null,
                isVerifyingReprompt = false,
            )
        }
    }

    fun captureRepromptContext(): Pair<Long, Long>? {
        val state = _uiState.value
        if (!state.unlocked || session == null || state.pendingReprompt == null || state.repromptToken == 0L) {
            return null
        }
        return sessionEpoch to state.repromptToken
    }

    fun canCompleteReprompt(
        expectedSessionEpoch: Long,
        expectedPromptToken: Long,
        expectedRequest: PendingRepromptRequest,
    ): Boolean {
        val state = _uiState.value
        return state.unlocked &&
            session != null &&
            sessionEpoch == expectedSessionEpoch &&
            state.repromptToken == expectedPromptToken &&
            state.pendingReprompt == expectedRequest
    }

    fun setRepromptVerifying(verifying: Boolean, error: String? = null) {
        _uiState.update {
            it.copy(
                isVerifyingReprompt = verifying,
                repromptError = error,
            )
        }
    }

    fun dismissReprompt() {
        _uiState.update {
            it.copy(
                pendingReprompt = null,
                repromptToken = 0L,
                repromptError = null,
                isVerifyingReprompt = false,
            )
        }
    }

    fun updateQuery(query: String) {
        _uiState.update { it.copy(query = query) }
    }

    fun selectCategory(category: VaultCategory) {
        _uiState.update { it.copy(activeCategory = category) }
    }

    fun toggleFavoritesOnly() {
        _uiState.update { it.copy(favoritesOnly = !it.favoritesOnly) }
    }

    fun selectItem(itemId: String?) {
        cancelRevealCountdown()
        _uiState.update { state ->
            state.copy(
                selectedItemId = itemId,
                revealedSecrets = emptyMap(),
                tabletopRevealRemainingSec = 0,
                pendingReprompt = null,
                repromptError = null,
            )
        }
    }

    fun revealSecret(
        itemId: String,
        secret: String,
        timeoutSec: Int = TABLETOP_REVEAL_TIMEOUT_SEC,
    ) {
        cancelRevealCountdown()
        val initialRemaining = timeoutSec.coerceAtLeast(1)
        _uiState.update { state ->
            state.copy(
                revealedSecrets = state.revealedSecrets + (itemId to secret),
                tabletopRevealRemainingSec = initialRemaining,
            )
        }
        revealCountdownJob = viewModelScope.launch(timerDispatcher) {
            var remaining = initialRemaining
            while (remaining > 0) {
                delay(revealTickDelayMs)
                remaining -= 1
                if (remaining <= 0) {
                    clearRevealedSecrets()
                } else {
                    _uiState.update { it.copy(tabletopRevealRemainingSec = remaining) }
                }
            }
        }
    }

    fun clearRevealedSecrets() {
        cancelRevealCountdown()
        _uiState.update { state ->
            state.copy(
                revealedSecrets = emptyMap(),
                tabletopRevealRemainingSec = 0,
                extraPaneMode = if (state.extraPaneMode == VaultExtraPaneMode.LargeType) {
                    VaultExtraPaneMode.None
                } else {
                    state.extraPaneMode
                },
            )
        }
    }

    private fun cancelRevealCountdown() {
        revealCountdownJob?.cancel()
        revealCountdownJob = null
    }

    private fun startTotpTicker() {
        cancelTotpTicker()
        totpTickerJob = viewModelScope.launch(timerDispatcher) {
            while (isActive && _uiState.value.unlocked) {
                delay(totpTickDelayMs)
                if (!isActive || !_uiState.value.unlocked) break
                val now = clockEpochSec()
                _uiState.update { state ->
                    if (!state.unlocked) state else state.copy(items = refreshTotpItems(state.items, now))
                }
            }
        }
    }

    private fun cancelTotpTicker() {
        totpTickerJob?.cancel()
        totpTickerJob = null
    }

    private fun refreshTotpItems(items: List<VaultItemSummary>, epochSec: Long): List<VaultItemSummary> {
        return items.map { item ->
            val rawSecret = item.totpSecret
            if (rawSecret.isNullOrBlank()) {
                item
            } else {
                val snap = TotpGenerator.generate(rawSecret, epochSec)
                if (snap != null) {
                    item.copy(
                        hasTotp = true,
                        totpCode = snap.formattedCode,
                        totpRemainingSec = snap.remainingSec,
                        totpPeriodSec = snap.periodSec,
                    )
                } else {
                    item.copy(
                        hasTotp = false,
                        totpCode = null,
                    )
                }
            }
        }
    }

    fun updateEditDraft(draft: ItemEditDraft?) {
        _uiState.update { it.copy(editDraft = draft) }
    }

    fun openExtraPane(mode: VaultExtraPaneMode) {
        _uiState.update { it.copy(extraPaneMode = mode) }
    }

    fun onPostureChanged(newPosture: FoldPosture) {
        val action = foldStateMachine.onPostureChanged(newPosture)
        when (action) {
            FoldTransitionAction.LockVault -> {
                _uiState.update { it.copy(posture = newPosture) }
                lock("Vault locked on fold")
            }
            FoldTransitionAction.AutoMaskSecrets -> {
                _uiState.update { state ->
                    state.copy(
                        posture = newPosture,
                        revealedSecrets = emptyMap(),
                        tabletopRevealRemainingSec = 0,
                        extraPaneMode = if (state.extraPaneMode == VaultExtraPaneMode.LargeType) {
                            VaultExtraPaneMode.None
                        } else {
                            state.extraPaneMode
                        },
                    )
                }
            }
            FoldTransitionAction.KeepState -> {
                _uiState.update { it.copy(posture = newPosture) }
            }
        }
    }

    /**
     * Called on true app backgrounding (ProcessLifecycleOwner ON_STOP), NOT on
     * configuration/fold/unfold changes.
     */
    fun onAppBackgrounded() {
        if (_uiState.value.unlocked) {
            lock("Vault locked in background")
        }
    }

    fun lock(reason: String? = null) {
        cancelRevealCountdown()
        cancelTotpTicker()
        cancelClipboardClear()
        session?.close()
        session = null
        sessionEpoch += 1L
        activeUnlockKey?.fill(0)
        activeUnlockKey = null
        clipboardClearCallback?.invoke()
        _uiState.update { state ->
            VaultUiState(
                unlocked = false,
                posture = state.posture,
                lockOnFold = state.lockOnFold,
                biometricAvailable = state.biometricAvailable,
                biometricEnabled = state.biometricEnabled,
                pinEnabled = state.pinEnabled,
                pinLength = state.pinLength,
                pinFailedAttempts = state.pinFailedAttempts,
                clipboardClearSeconds = state.clipboardClearSeconds,
                autofillEnabled = state.autofillEnabled,
                localVaultName = state.localVaultName,
                hasPendingLocalVault = pendingLocalVault != null,
                pendingLocalVaultName = pendingLocalVault?.fileName,
                pendingLocalVaultServer = pendingLocalVault?.server.orEmpty(),
                pendingLocalVaultEmail = pendingLocalVault?.email.orEmpty(),
                serverUrl = state.serverUrl,
                email = state.email,
                hasCachedVault = state.hasCachedVault,
                generatorOptions = state.generatorOptions,
                generatedHistory = emptyList(),
                statusMessage = reason,
            )
        }
    }

    override fun onCleared() {
        cancelRevealCountdown()
        cancelTotpTicker()
        cancelClipboardClear()
        session?.close()
        session = null
        activeUnlockKey?.fill(0)
        activeUnlockKey = null
        super.onCleared()
    }
}
