package dev.claviger.android

import com.spina.claviger.generated.SpinaDefaults

import android.os.SystemClock
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import java.security.MessageDigest
import java.time.DateTimeException
import java.time.Instant
import java.time.LocalDateTime
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.time.format.FormatStyle
import java.time.temporal.TemporalQueries
import java.util.Locale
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
import org.json.JSONObject

enum class VaultCategory(val label: String) {
    All("All"),
    Logins("Logins"),
    Notes("Notes"),
    Cards("Cards"),
    Identities("Identities"),
    SshKeys("SSH Keys"),
    Favorites("Favorites"),
    Archived("Archive"),
    Trash("Trash"),
}

enum class UnlockMethod {
    MasterPassword,
    Biometric,
    Pin,
}

enum class AutoLockTimeout(val seconds: Int, val label: String) {
    Immediately(0, "Immediately"),
    OneMinute(60, "1 min"),
    FiveMinutes(300, "5 min"),
    FifteenMinutes(900, "15 min"),
    ;

    companion object {
        fun fromSeconds(seconds: Int): AutoLockTimeout =
            entries.firstOrNull { it.seconds == seconds } ?: Immediately
    }
}

data class VaultFolderSummary(
    val id: String,
    val name: String,
)

data class VaultCollectionSummary(
    val id: String,
    val name: String,
)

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
    /** Bitwarden custom field type: 0=Text, 1=Hidden, 2=Boolean, 3=Linked. */
    val fieldType: Int = if (hidden) 1 else 0,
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

data class VaultUriRule(
    val uri: String,
    /** Bitwarden URI match type: 0=Domain, 1=Host, 2=StartsWith, 3=Exact, 4=Regex, 5=Never, null=Default(Host). */
    val matchType: Int? = null,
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
    val uriRules: List<VaultUriRule> = emptyList(),
    val cardFields: List<VaultFieldEntry> = emptyList(),
    val identityFields: List<VaultFieldEntry> = emptyList(),
    val sshKeyFields: List<VaultFieldEntry> = emptyList(),
    val customFields: List<VaultFieldEntry> = emptyList(),
    val passwordHistory: List<PasswordHistoryEntry> = emptyList(),
    val attachments: List<VaultAttachmentSummary> = emptyList(),
    val lifecycleState: String = "active",
    val folderId: String? = null,
    val collectionIds: List<String> = emptyList(),
    val tags: List<String> = emptyList(),
    val vaultId: String = "primary",
    val vaultLabel: String = "",
    val creationDate: Instant? = null,
    val revisionDate: Instant? = null,
)

internal fun JSONObject.optItemTimestamp(key: String): Instant? {
    val value = opt(key) as? String ?: return null
    return try {
        val dateTime = DateTimeFormatter.ISO_DATE_TIME.parse(value)
        // Some Apple local vaults stored UTC timestamps without a zone suffix.
        val offset = dateTime.query(TemporalQueries.offset()) ?: ZoneOffset.UTC
        LocalDateTime.from(dateTime).toInstant(offset)
    } catch (_: DateTimeException) {
        null
    }
}

internal fun formatItemTimestamp(timestamp: Instant, locale: Locale, zone: ZoneId): String =
    DateTimeFormatter.ofLocalizedDateTime(FormatStyle.MEDIUM, FormatStyle.SHORT)
        .withLocale(locale)
        .withZone(zone)
        .format(timestamp)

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
    val primaryUriMatchType: Int? = null,
    val additionalUris: List<String> = emptyList(),
    val additionalUriMatchTypes: List<Int?> = emptyList(),
    val notes: String = "",
    val totp: String = "",
    val favorite: Boolean = false,
    val folderId: String? = null,
    val tagsInput: String = "",
    val cardFields: Map<String, String> = emptyMap(),
    val identityFields: Map<String, String> = emptyMap(),
    val sshKeyFields: Map<String, String> = emptyMap(),
    val customFields: List<VaultFieldEntry> = emptyList(),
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
    val uriMatchType: Int? = null,
    val additionalUriRules: List<VaultUriRule> = emptyList(),
    val totp: String = "",
    val notes: String = "",
    val tagsInput: String = "",
    val customFields: List<VaultFieldEntry> = emptyList(),
    val cardCardholderName: String = "",
    val cardBrand: String = "",
    val cardNumber: String = "",
    val cardExpMonth: String = "",
    val cardExpYear: String = "",
    val cardCode: String = "",
    val identityTitle: String = "",
    val identityFirstName: String = "",
    val identityMiddleName: String = "",
    val identityLastName: String = "",
    val identityCompany: String = "",
    val identityEmail: String = "",
    val identityPhone: String = "",
    val identityAddress1: String = "",
    val identityCity: String = "",
    val identityState: String = "",
    val identityPostalCode: String = "",
    val identityCountry: String = "",
    val identitySsn: String = "",
    val identityPassportNumber: String = "",
    val identityLicenseNumber: String = "",
    val sshPublicKey: String = "",
    val sshPrivateKey: String = "",
    val sshFingerprint: String = "",
)

sealed class QrScanOutcome {
    data class Success(
        val rawUri: String,
        val secret: String,
        val issuer: String,
    ) : QrScanOutcome()

    data object Cancelled : QrScanOutcome()

    data class Invalid(val message: String) : QrScanOutcome()
}

fun parseQrScanActivityResult(
    resultCode: Int,
    okResultCode: Int,
    canceledResultCode: Int,
    rawOtpExtra: String?,
): QrScanOutcome {
    if (resultCode == canceledResultCode) {
        return QrScanOutcome.Cancelled
    }
    if (resultCode != okResultCode) {
        return QrScanOutcome.Invalid("QR scanner did not return a result.")
    }
    val candidate = rawOtpExtra?.trim().orEmpty()
    if (candidate.isEmpty()) {
        return QrScanOutcome.Invalid("No authenticator URI was found in the scanned QR code.")
    }
    val parsed = OtpAuthParser.parse(candidate)
        ?: return QrScanOutcome.Invalid("Scanned QR code is not a valid authenticator URI.")
    return QrScanOutcome.Success(
        rawUri = parsed.rawValue,
        secret = parsed.secret,
        issuer = parsed.issuer ?: "",
    )
}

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
    val loginItems = items.filter {
        it.lifecycleState == "active" &&
            it.kind == VaultCategory.Logins &&
            !it.reprompt &&
            it.password.isNotEmpty()
    }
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
    SaveEdit,
    LifecycleAction,
    ToggleFavorite,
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
    val lifecycleAction: ItemLifecycleAction? = null,
    val editDraft: ItemEditDraft? = null,
)

data class OmniSearchHighlightRange(
    val start: Int,
    val end: Int,
)

data class OmniSearchHitMeta(
    val titleRanges: List<OmniSearchHighlightRange> = emptyList(),
    val subtitleRanges: List<OmniSearchHighlightRange> = emptyList(),
    val matchReasonField: String? = null,
    val matchReasonSnippet: String? = null,
    val matchReasonRedacted: Boolean = false,
    val lastUsedMs: Long = 0L,
)

data class OmniSearchScopeBuckets(
    val activeScopeCount: Int = 0,
    val allVaultCount: Int = 0,
    val archiveCount: Int = 0,
    val trashCount: Int = 0,
)

data class VaultImportSampleRow(
    val name: String,
    val kind: String,
    val subtitle: String,
    val isDuplicate: Boolean,
)

data class VaultImportWarningRow(
    val line: Int?,
    val code: String,
    val message: String,
)

data class VaultImportDialogState(
    val fileName: String = "",
    val selectedFormat: String = "auto",
    val detectedFormat: String = "",
    val totalCount: Int = 0,
    val loginCount: Int = 0,
    val noteCount: Int = 0,
    val cardCount: Int = 0,
    val identityCount: Int = 0,
    val sshKeyCount: Int = 0,
    val folderCount: Int = 0,
    val duplicateCount: Int = 0,
    val skippedCount: Int = 0,
    val skipDuplicates: Boolean = true,
    val warnings: List<VaultImportWarningRow> = emptyList(),
    val sampleItems: List<VaultImportSampleRow> = emptyList(),
    val isPreviewReady: Boolean = false,
    val isCommitting: Boolean = false,
    val progressMessage: String? = null,
    val errorMessage: String? = null,
)

data class VaultUiState(
    val unlocked: Boolean = false,
    val keyfileReadOnly: Boolean = false,
    val posture: FoldPosture = FoldPosture.CompactCover,
    val lockOnFold: Boolean = SpinaDefaults.LOCK_ON_FOLD,
    val autoLockTimeoutSeconds: Int = VaultViewModel.DEFAULT_AUTO_LOCK_TIMEOUT_SEC,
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
    val scannedCreateTotpUri: String? = null,
    val pendingCreatePrefill: ExtractedAutofillSave? = null,
    val watchtowerReport: WatchtowerLiteReport = WatchtowerLiteReport(),
    val unlockMethod: UnlockMethod = UnlockMethod.MasterPassword,
    val hibpChecking: Boolean = false,
    val hibpCheckedAt: Long? = null,
    val hibpBreachedCounts: Map<String, Int> = emptyMap(),
    val hibpError: String? = null,
    val mountedVaults: List<MountedVault> = emptyList(),
    val selectedVaultId: String? = null,
    val authError: String? = null,
    val items: List<VaultItemSummary> = emptyList(),
    val folders: List<VaultFolderSummary> = emptyList(),
    val collections: List<VaultCollectionSummary> = emptyList(),
    val selectedFolderId: String? = null,
    val selectedCollectionId: String? = null,
    val vaultHealth: VaultHealthReport = VaultHealthReport(),
    val selectedItemId: String? = null,
    val isSelectionMode: Boolean = false,
    val selectedItemIds: Set<String> = emptySet(),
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
    val vaultRevision: Long = 0L,
    val importDialogState: VaultImportDialogState? = null,
    val searchHitsById: Map<String, OmniSearchHitMeta> = emptyMap(),
    val searchBuckets: OmniSearchScopeBuckets = OmniSearchScopeBuckets(),
    val searchDidYouMean: String? = null,
    val filteredItems: List<VaultItemSummary> = computeFilteredVaultItems(
        items = items,
        query = query,
        activeCategory = activeCategory,
        favoritesOnly = favoritesOnly,
        selectedFolderId = selectedFolderId,
        selectedCollectionId = selectedCollectionId,
        folders = folders,
        collections = collections,
    ),
) {
    val archivedCount: Int
        get() = items.count { it.lifecycleState == "archived" }

    val trashCount: Int
        get() = items.count { it.lifecycleState == "trash" }

    val primaryTrashCount: Int
        get() = items.count { it.lifecycleState == "trash" && it.vaultId == "primary" }

    val healthScore: Int
        get() = computeVaultHealthScore(watchtowerReport, hibpBreachedCounts.size)

    val selectedItem: VaultItemSummary?
        get() = selectedItemId?.let { id -> items.firstOrNull { it.id == id } }

    val selectedItems: List<VaultItemSummary>
        get() {
            if (selectedItemIds.isEmpty()) return emptyList()
            val allVisiblePool = if (mountedVaults.size > 1) {
                MultiVaultWorkspace.mergeItems(mountedVaults, null)
            } else {
                items
            }
            val byId = allVisiblePool.associateBy { it.id }
            return selectedItemIds.mapNotNull { byId[it] }
        }

    val selectedVaultIds: Set<String>
        get() = selectedItems.map { it.vaultId }.toSet()

    val isCrossVaultSelection: Boolean
        get() = selectedVaultIds.size > 1 || selectedVaultIds.any { it != "primary" }

    val canBulkMoveSelected: Boolean
        get() = !keyfileReadOnly && !isMutating && selectedItemIds.isNotEmpty() && !isCrossVaultSelection

    val selectedHasFolder: Boolean
        get() = selectedItems.any { !it.folderId.isNullOrBlank() }

    val effectiveBiometricEnabled: Boolean
        get() = biometricEnabled && !hasPendingLocalVault

    val effectivePinEnabled: Boolean
        get() = pinEnabled && !hasPendingLocalVault

    val showsSyncAction: Boolean
        get() = !VaultClient.isLocalOrigin(serverUrl)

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
    private val clockElapsedMs: () -> Long = { defaultMonotonicClockMs() },
) : ViewModel() {
    companion object {
        const val PREF_LOCK_ON_FOLD = "pref_lock_on_fold"
        const val PREF_CLIPBOARD_CLEAR_SEC = "pref_clipboard_clear_sec"
        const val PREF_AUTO_LOCK_TIMEOUT_SEC = "pref_auto_lock_timeout_sec"
        const val TABLETOP_REVEAL_TIMEOUT_SEC = 30
        val DEFAULT_CLIPBOARD_CLEAR_SEC: Int = SpinaDefaults.CLIPBOARD_CLEAR_SECONDS.toInt()
        const val DEFAULT_AUTO_LOCK_TIMEOUT_SEC = 0

        private fun defaultMonotonicClockMs(): Long = try {
            SystemClock.elapsedRealtime()
        } catch (_: Throwable) {
            System.nanoTime() / 1_000_000L
        }
    }

    private var session: VaultSessionHandle? = null
    private var activeUnlockKey: ByteArray? = null
    private var activeUnlockMethod: UnlockMethod = UnlockMethod.MasterPassword
    private var backgroundedAtMs: Long? = null
    private var isInBackground: Boolean = false
    private var revealCountdownJob: Job? = null
    private var totpTickerJob: Job? = null
    private var clipboardClearJob: Job? = null
    private val foldStateMachine = FoldToLockStateMachine(lockOnFold = SpinaDefaults.LOCK_ON_FOLD)
    private var clipboardClearCallback: (() -> Unit)? = null
    private var pendingLocalVault: PendingLocalVault? = null
    // The document picker may recreate the Activity. Retain only the encrypted file, never the password.
    private var pendingLocalVaultCreation: ByteArray? = null
    private var pendingLocalVaultExport: ByteArray? = null
    private var pendingVaultImportBytes: ByteArray? = null
    private var sessionEpoch: Long = 0L
    @Volatile
    private var syncedLocalVaultRevision: Long = -1L
    private var repromptTokenSeq: Long = 0L
    private var nativeSearchHandle: NativeSdk.SearchHandle? = null
    private val lastUsedMsById: MutableMap<String, Long> = linkedMapOf()

    /** Monotonic counter of search/filter recomputations (used to verify TOTP ticks do not re-filter). */
    internal var filterEvaluationCount: Int = 0
        private set

    private val _uiState = MutableStateFlow(VaultUiState())
    val uiState: StateFlow<VaultUiState> = _uiState.asStateFlow()

    /** True when the Rust `claviger-search` JNI handle is live on device (false on JVM unit tests). */
    internal val isNativeSearchActive: Boolean
        get() = nativeSearchHandle != null

    private fun rebuildNativeSearchIfAvailable(
        items: List<VaultItemSummary>,
        folders: List<VaultFolderSummary>,
        collections: List<VaultCollectionSummary>,
    ) {
        val handle = nativeSearchHandle ?: runCatching { NativeSdk.openSearchIndex() }.getOrNull()
            ?: return
        nativeSearchHandle = handle
        val folderNames = folders.associate { it.id to it.name }
        val collectionNames = collections.associate { it.id to it.name }
        val health = computeVaultHealth(items)
        val weakIds = health.weakItems.map { it.id }.toSet()
        val reusedIds = health.reusedItems.map { it.id }.toSet()
        val arr = org.json.JSONArray()
        for (item in items) {
            val obj = org.json.JSONObject()
            obj.put("id", item.id)
            obj.put("name", item.name)
            obj.put(
                "kind",
                when (item.kind) {
                    VaultCategory.Logins -> "login"
                    VaultCategory.Notes -> "secure_note"
                    VaultCategory.Cards -> "card"
                    VaultCategory.Identities -> "identity"
                    VaultCategory.SshKeys -> "ssh_key"
                    else -> "login"
                },
            )
            item.folderId?.let { fid -> folderNames[fid]?.let { obj.put("folder_name", it) } }
            val cols = org.json.JSONArray()
            item.collectionIds.mapNotNull { collectionNames[it] }.forEach { cols.put(it) }
            obj.put("collection_names", cols)
            obj.put("favorite", item.favorite)
            obj.put("reprompt", item.reprompt)
            obj.put(
                "lifecycle_state",
                when (item.lifecycleState) {
                    "archived" -> "archived"
                    "trash", "trashed" -> "trashed"
                    else -> "active"
                },
            )
            obj.put("last_used_ms", lastUsedMsById[item.id] ?: 0L)
            if (!item.reprompt) {
                if (item.username.isNotBlank()) obj.put("username", item.username)
                obj.put("has_totp", item.hasTotp || !item.totpSecret.isNullOrBlank())
                val uris = org.json.JSONArray()
                if (item.uriRules.isNotEmpty()) {
                    item.uriRules.filter { it.matchType != 5 }.forEach { if (it.uri.isNotBlank()) uris.put(it.uri) }
                } else {
                    item.uris.forEach { if (it.isNotBlank()) uris.put(it) }
                    if (item.uri.isNotBlank()) uris.put(item.uri)
                }
                obj.put("uris", uris)
                if (item.notes.isNotBlank()) obj.put("notes", item.notes)
                val cfs = org.json.JSONArray()
                for (cf in item.customFields) {
                    val cfObj = org.json.JSONObject()
                    cfObj.put("label", cf.label)
                    cfObj.put("value", if (cf.hidden) "" else cf.value)
                    cfObj.put("field_type", if (cf.hidden) 1 else 0)
                    cfs.put(cfObj)
                }
                obj.put("custom_fields", cfs)
                val atts = org.json.JSONArray()
                item.attachments.forEach { if (it.fileName.isNotBlank()) atts.put(it.fileName) }
                obj.put("attachment_names", atts)
                for (card in item.cardFields) {
                    when (card.id.lowercase()) {
                        "brand" -> if (!card.hidden) obj.put("card_brand", card.value)
                        "cardholdername", "cardholder" -> if (!card.hidden) obj.put("card_holder", card.value)
                        "number" -> {
                            val digits = card.value.filter { it.isDigit() }
                            if (digits.length >= 4) obj.put("card_last4", digits.takeLast(4))
                        }
                    }
                }
                for (idField in item.identityFields) {
                    if (idField.hidden) continue
                    when (idField.id.lowercase()) {
                        "firstname" -> obj.put("identity_first_name", idField.value)
                        "lastname" -> obj.put("identity_last_name", idField.value)
                        "email" -> obj.put("identity_email", idField.value)
                        "company" -> obj.put("identity_company", idField.value)
                        "phone" -> obj.put("identity_phone", idField.value)
                        "city" -> obj.put("identity_city", idField.value)
                    }
                }
                obj.put("is_weak", item.id in weakIds)
                obj.put("is_reused", item.id in reusedIds)
            }
            arr.put(obj)
        }
        runCatching { handle.rebuild(arr.toString()) }
    }

    /** Records an item selection/copy/autofill action so recency-first sorting updates immediately. */
    fun recordItemUsed(itemId: String, query: String = _uiState.value.query) {
        if (itemId.isBlank()) return
        val nowSec = clockEpochSec().coerceAtLeast(1L)
        lastUsedMsById[itemId] = nowSec * 1_000L
        nativeSearchHandle?.let { handle ->
            val payload = org.json.JSONObject()
                .put("item_id", itemId)
                .put("query", query.trim())
                .put("now_epoch_secs", nowSec)
            runCatching { handle.recordUse(payload.toString()) }
        }
        _uiState.update { state -> withRecomputedFilter(state) }
    }

    private fun withRecomputedFilter(state: VaultUiState): VaultUiState {
        filterEvaluationCount += 1
        // Try Rust JNI `claviger-search` first when live on Android device
        val handle = nativeSearchHandle
        if (handle != null) {
            val req = org.json.JSONObject()
                .put("query", state.query.trim())
                .put("limit", maxOf(state.items.size, 200))
                .put("now_epoch_secs", clockEpochSec().coerceAtLeast(0L))
            val scope = org.json.JSONObject()
            when (state.activeCategory) {
                VaultCategory.Archived -> scope.put("lifecycle", "archived")
                VaultCategory.Trash -> scope.put("lifecycle", "trashed")
                VaultCategory.Logins -> scope.put("kind", "login")
                VaultCategory.Notes -> scope.put("kind", "secure_note")
                VaultCategory.Cards -> scope.put("kind", "card")
                VaultCategory.Identities -> scope.put("kind", "identity")
                VaultCategory.SshKeys -> scope.put("kind", "ssh_key")
                VaultCategory.Favorites -> scope.put("favorites_only", true)
                VaultCategory.All -> Unit
            }
            if (state.favoritesOnly) scope.put("favorites_only", true)
            state.selectedFolderId?.let { fid ->
                state.folders.firstOrNull { it.id == fid }?.let { scope.put("folder", it.name) }
            }
            req.put("scope", scope)
            val rawResp = runCatching { handle.query(req.toString()) }.getOrNull()
            if (rawResp != null) {
                val parsed = runCatching { org.json.JSONObject(rawResp) }.getOrNull()
                if (parsed != null) {
                    val byId = state.items.associateBy { it.id }
                    val hitsArr = parsed.optJSONArray("hits")
                    val ordered = mutableListOf<VaultItemSummary>()
                    val metaMap = linkedMapOf<String, OmniSearchHitMeta>()
                    if (hitsArr != null) {
                        for (i in 0 until hitsArr.length()) {
                            val h = hitsArr.optJSONObject(i) ?: continue
                            val id = h.optString("id", "")
                            val item = byId[id] ?: continue
                            if (state.selectedCollectionId != null && state.selectedCollectionId !in item.collectionIds) {
                                continue
                            }
                            ordered.add(item)
                            val titleRanges = parseHighlightRanges(h.optJSONArray("title_ranges"))
                            val subtitleRanges = parseHighlightRanges(h.optJSONArray("subtitle_ranges"))
                            val reason = h.optJSONObject("match_reason")
                            metaMap[id] = OmniSearchHitMeta(
                                titleRanges = titleRanges,
                                subtitleRanges = if (item.reprompt) emptyList() else subtitleRanges,
                                matchReasonField = if (item.reprompt) null else reason?.optString("field")?.takeIf { it.isNotBlank() },
                                matchReasonSnippet = if (item.reprompt) null else reason?.optString("snippet")?.takeIf { it.isNotBlank() },
                                matchReasonRedacted = reason?.optBoolean("redacted", false) ?: false,
                                lastUsedMs = h.optLong("last_used_ms", lastUsedMsById[id] ?: 0L),
                            )
                        }
                    }
                    val bucketsObj = parsed.optJSONObject("buckets")
                    val buckets = OmniSearchScopeBuckets(
                        activeScopeCount = ordered.size,
                        allVaultCount = bucketsObj?.optInt("all_vault_count", 0) ?: 0,
                        archiveCount = bucketsObj?.optInt("archive_count", 0) ?: 0,
                        trashCount = bucketsObj?.optInt("trash_count", 0) ?: 0,
                    )
                    val didYouMean = parsed.optString("did_you_mean", "").takeIf { it.isNotBlank() && it != "null" }
                    return state.copy(
                        filteredItems = ordered,
                        searchHitsById = metaMap,
                        searchBuckets = buckets,
                        searchDidYouMean = didYouMean,
                    )
                }
            }
        }

        // Kotlin fallback (active on JVM unit tests where arm64 Android libclaviger.so cannot load)
        val (vaultToken, queryAfterVault) = MultiVaultWorkspace.extractVaultFilter(state.query)
        val scopedByVault = if (state.mountedVaults.isNotEmpty()) {
            MultiVaultWorkspace.mergeItems(state.mountedVaults, state.selectedVaultId, vaultToken)
        } else {
            state.items.filter { item ->
                val matchesSelection = state.selectedVaultId == null || item.vaultId == state.selectedVaultId
                val matchesToken = vaultToken.isNullOrBlank() ||
                    item.vaultId.lowercase().contains(vaultToken) ||
                    item.vaultLabel.lowercase().contains(vaultToken)
                matchesSelection && matchesToken
            }
        }
        val tagRegex = Regex("(?i)(?:^|\\s)(?:#|tag:)([a-z0-9_\\-\\u4e00-\\u9fff]{1,48})")
        val requiredTags = tagRegex.findAll(queryAfterVault)
            .map { TagSupport.normalizeTag(it.groupValues[1]) }
            .filter { it.isNotEmpty() }
            .toList()
        val queryWithoutTags = if (requiredTags.isEmpty()) {
            queryAfterVault
        } else {
            tagRegex.replace(queryAfterVault, " ").trim()
        }
        val scopedByTags = if (requiredTags.isEmpty()) {
            scopedByVault
        } else {
            scopedByVault.filter { item ->
                val itemTags = TagSupport.extractItemTags(item)
                requiredTags.all { req -> req in itemTags }
            }
        }
        val result = computeOmniSearchFallback(
            items = scopedByTags,
            query = queryWithoutTags,
            activeCategory = state.activeCategory,
            favoritesOnly = state.favoritesOnly,
            selectedFolderId = state.selectedFolderId,
            selectedCollectionId = state.selectedCollectionId,
            folders = state.folders,
            collections = state.collections,
            lastUsedMsById = lastUsedMsById,
        )
        return state.copy(
            filteredItems = result.items,
            searchHitsById = result.hitsById,
            searchBuckets = result.buckets,
            searchDidYouMean = null,
        )
    }

    private fun parseHighlightRanges(arr: org.json.JSONArray?): List<OmniSearchHighlightRange> {
        if (arr == null || arr.length() == 0) return emptyList()
        val out = mutableListOf<OmniSearchHighlightRange>()
        for (i in 0 until arr.length()) {
            val r = arr.optJSONObject(i) ?: continue
            val s = r.optInt("utf16_start", 0)
            val e = r.optInt("utf16_end", 0)
            if (e > s) out.add(OmniSearchHighlightRange(s, e))
        }
        return out
    }

    fun setClipboardClearCallback(callback: (() -> Unit)?) {
        clipboardClearCallback = callback
    }

    fun setClipboardClearSeconds(seconds: Int) {
        _uiState.update { it.copy(clipboardClearSeconds = seconds.coerceAtLeast(0)) }
    }

    fun setAutoLockTimeoutSeconds(seconds: Int) {
        _uiState.update { it.copy(autoLockTimeoutSeconds = seconds.coerceAtLeast(0)) }
    }

    fun currentUnlockMethod(): UnlockMethod = activeUnlockMethod

    internal fun attachSession(
        newSession: VaultClient.Session,
        initialItems: List<VaultItemSummary>,
        unlockKey: ByteArray? = null,
        unlockMethod: UnlockMethod = UnlockMethod.MasterPassword,
        folders: List<VaultFolderSummary> = emptyList(),
        collections: List<VaultCollectionSummary> = emptyList(),
        syncedLocalVaultRevision: Long = -1L,
    ) {
        attachSessionHandle(
            newSession = ClientVaultSessionHandle(newSession),
            initialItems = initialItems,
            unlockKey = unlockKey,
            unlockMethod = unlockMethod,
            folders = folders,
            collections = collections,
            syncedLocalVaultRevision = syncedLocalVaultRevision,
        )
    }

    fun attachSessionHandle(
        newSession: VaultSessionHandle,
        initialItems: List<VaultItemSummary>,
        unlockKey: ByteArray? = null,
        unlockMethod: UnlockMethod = UnlockMethod.MasterPassword,
        folders: List<VaultFolderSummary> = emptyList(),
        collections: List<VaultCollectionSummary> = emptyList(),
        syncedLocalVaultRevision: Long = -1L,
    ) {
        cancelRevealCountdown()
        cancelTotpTicker()
        session?.close()
        session = newSession
        sessionEpoch += 1L
        this.syncedLocalVaultRevision = syncedLocalVaultRevision
        activeUnlockKey?.fill(0)
        activeUnlockKey = unlockKey?.copyOf()
        activeUnlockMethod = unlockMethod
        _uiState.update { it.copy(unlockMethod = unlockMethod) }
        val computedItems = refreshTotpItems(initialItems.distinctBy { it.id }, clockEpochSec())
        val uniqueFolders = folders.distinctBy { it.id }
        val uniqueCollections = collections.distinctBy { it.id }
        rebuildNativeSearchIfAvailable(computedItems, uniqueFolders, uniqueCollections)
        val health = computeVaultHealth(computedItems)
        val watchtower = WatchtowerLiteAnalyzer.analyze(computedItems)
        if (isInBackground) {
            val timeoutSec = _uiState.value.autoLockTimeoutSeconds
            if (timeoutSec <= 0) {
                lock("Vault locked in background", clearClipboard = false)
                return
            }
            val bgAt = backgroundedAtMs ?: clockElapsedMs()
            backgroundedAtMs = bgAt
            AutofillSessionCache.resetForFreshUnlock(computedItems)
            AutofillSessionCache.setBackgroundDeadline(bgAt + timeoutSec.toLong() * 1_000L)
        } else {
            backgroundedAtMs = null
            AutofillSessionCache.resetForFreshUnlock(computedItems)
        }
        _uiState.update { state ->
            val primaryKind = if (VaultClient.isLocalOrigin(state.serverUrl)) {
                VaultSourceKind.LocalClaviger
            } else {
                VaultSourceKind.RemoteVaultwarden
            }
            val primaryLabel = if (primaryKind == VaultSourceKind.LocalClaviger) {
                state.localVaultName ?: "Personal (.claviger)"
            } else {
                "Vaultwarden"
            }
            val primaryVault = MountedVault(
                id = "primary",
                label = primaryLabel,
                kind = primaryKind,
                items = computedItems,
                folders = uniqueFolders,
            )
            withRecomputedFilter(
                state.copy(
                    unlocked = true,
                    keyfileReadOnly = (newSession as? ClientVaultSessionHandle)?.clientSession?.let {
                        LocalVaultImport.requiresKeyfile(it.snapshot)
                    } == true,
                    isAuthenticating = false,
                    isSyncing = false,
                    isMutating = false,
                    isCreateDialogOpen = false,
                    scannedCreateTotpUri = null,
                    pendingCreatePrefill = null,
                    authError = null,
                    items = computedItems,
                    folders = uniqueFolders,
                    collections = uniqueCollections,
                    selectedFolderId = state.selectedFolderId?.takeIf { id -> uniqueFolders.any { it.id == id } },
                    selectedCollectionId = state.selectedCollectionId?.takeIf { id -> uniqueCollections.any { it.id == id } },
                    vaultHealth = health,
                    watchtowerReport = watchtower,
                    mountedVaults = listOf(primaryVault) + state.mountedVaults.filter { it.id != "primary" },
                    // Never auto-select items[0] on unlock/unfold (eliminates auto-disclosure leak)
                    selectedItemId = state.selectedItemId?.takeIf { id -> computedItems.any { it.id == id } },
                    revealedSecrets = emptyMap(),
                    tabletopRevealRemainingSec = 0,
                    statusMessage = null,
                    pendingReprompt = null,
                    repromptToken = 0L,
                    repromptError = null,
                    isVerifyingReprompt = false,
                    vaultRevision = state.vaultRevision + 1L,
                ),
            )
        }
        if (computedItems.any { !it.totpSecret.isNullOrBlank() }) {
            startTotpTicker()
        }
    }

    internal fun activeClientSession(): VaultClient.Session? =
        (session as? ClientVaultSessionHandle)?.clientSession

    internal fun clientSessionForCredentialPrompt(): VaultClient.Session? {
        val state = _uiState.value
        if (!state.unlocked) return null
        backgroundedAtMs?.let { start ->
            val elapsed = clockElapsedMs() - start
            if (elapsed < 0L || elapsed >= state.autoLockTimeoutSeconds.toLong() * 1_000L) return null
        }
        return activeClientSession()
    }

    fun setSyncing(syncing: Boolean) {
        _uiState.update { it.copy(isSyncing = syncing) }
    }

    fun setMutating(mutating: Boolean) {
        _uiState.update { it.copy(isMutating = mutating) }
    }

    fun openCreateDialog() {
        if (_uiState.value.keyfileReadOnly) return
        _uiState.update {
            it.copy(
                isCreateDialogOpen = true,
                scannedCreateTotpUri = null,
                pendingCreatePrefill = null,
            )
        }
    }

    internal fun openCreateDialogWithPrefill(save: ExtractedAutofillSave) {
        if (_uiState.value.keyfileReadOnly) return
        _uiState.update {
            it.copy(
                isCreateDialogOpen = true,
                scannedCreateTotpUri = null,
                pendingCreatePrefill = save,
                statusMessage = "Review and save captured login for ${save.title}",
            )
        }
    }

    fun closeCreateDialog() {
        _uiState.update {
            it.copy(
                isCreateDialogOpen = false,
                scannedCreateTotpUri = null,
                pendingCreatePrefill = null,
            )
        }
    }

    fun onQrScanResult(outcome: QrScanOutcome) {
        when (outcome) {
            is QrScanOutcome.Success -> {
                _uiState.update { state ->
                    val currentDraft = state.editDraft
                    if (currentDraft != null) {
                        state.copy(
                            editDraft = currentDraft.copy(totp = outcome.rawUri, dirty = true),
                            statusMessage = "Authenticator QR scanned",
                        )
                    } else if (state.isCreateDialogOpen) {
                        state.copy(
                            scannedCreateTotpUri = outcome.rawUri,
                            statusMessage = "Authenticator QR scanned",
                        )
                    } else {
                        state.copy(statusMessage = "Authenticator QR scanned")
                    }
                }
            }
            QrScanOutcome.Cancelled -> {
                _uiState.update { it.copy(statusMessage = "QR scan cancelled.") }
            }
            is QrScanOutcome.Invalid -> {
                _uiState.update { it.copy(statusMessage = outcome.message) }
            }
        }
    }

    fun startEdit(item: VaultItemSummary, repromptVerified: Boolean = false) {
        if (_uiState.value.keyfileReadOnly) return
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
            val rules = item.uriRules.ifEmpty {
                (listOf(item.uri) + item.uris.drop(1))
                    .map { u -> u.trim() }
                    .filter { u -> u.isNotEmpty() }
                    .map { u -> VaultUriRule(u, null) }
            }
            it.copy(
                editDraft = ItemEditDraft(
                    itemId = item.id,
                    name = item.name,
                    username = item.username,
                    password = item.password,
                    uri = rules.firstOrNull()?.uri ?: item.uri,
                    primaryUriMatchType = rules.firstOrNull()?.matchType,
                    additionalUris = rules.drop(1).map { r -> r.uri },
                    additionalUriMatchTypes = rules.drop(1).map { r -> r.matchType },
                    notes = item.notes,
                    totp = item.totpSecret.orEmpty(),
                    favorite = item.favorite,
                    folderId = item.folderId,
                    tagsInput = TagSupport.extractItemTags(item).joinToString(" ") { "#$it" },
                    cardFields = item.cardFields.associate { entry -> entry.id to entry.value },
                    identityFields = item.identityFields.associate { entry -> entry.id to entry.value },
                    sshKeyFields = item.sshKeyFields.associate { entry -> entry.id to entry.value },
                    customFields = item.customFields,
                    dirty = false,
                ),
            )
        }
    }

    fun currentSessionEpoch(): Long = sessionEpoch

    fun isSessionEpochCurrent(epoch: Long): Boolean = sessionEpoch == epoch && _uiState.value.unlocked

    fun attachPendingLocalKeyfile(fileName: String, bytes: ByteArray) {
        val current = pendingLocalVault ?: return
        pendingLocalVault = current.copy(keyfileBytes = bytes, keyfileName = fileName)
        _uiState.update { state ->
            state.copy(
                authError = null,
                statusMessage = "Keyfile attached: $fileName. Enter master password to unlock.",
            )
        }
    }

    fun replaceItems(
        newItems: List<VaultItemSummary>,
        statusMessage: String? = null,
        folders: List<VaultFolderSummary>? = null,
        collections: List<VaultCollectionSummary>? = null,
        expectedEpoch: Long? = null,
        expectedContentVersion: Long? = null,
        syncedLocalVaultRevision: Long? = null,
        clearMutating: Boolean = true,
    ) {
        if (expectedEpoch != null && (expectedEpoch != sessionEpoch || !_uiState.value.unlocked)) {
            return
        }
        if (!clearMutating && _uiState.value.isMutating) {
            return
        }
        if (expectedContentVersion != null &&
            AutofillSessionCache.currentContentVersion() != expectedContentVersion
        ) {
            return
        }
        if (syncedLocalVaultRevision != null && _uiState.value.unlocked) {
            this.syncedLocalVaultRevision = syncedLocalVaultRevision
        }
        val computedItems = refreshTotpItems(newItems.distinctBy { it.id }, clockEpochSec())
        val health = computeVaultHealth(computedItems)
        val watchtower = WatchtowerLiteAnalyzer.analyze(computedItems)
        if (_uiState.value.unlocked && expectedContentVersion == null) {
            AutofillSessionCache.update(computedItems)
        }
        _uiState.update { state ->
            val nextFolders = folders?.distinctBy { it.id } ?: state.folders
            val nextCollections = collections?.distinctBy { it.id } ?: state.collections
            val primaryKind = if (VaultClient.isLocalOrigin(state.serverUrl)) {
                VaultSourceKind.LocalClaviger
            } else {
                VaultSourceKind.RemoteVaultwarden
            }
            val primaryLabel = if (primaryKind == VaultSourceKind.LocalClaviger) {
                state.localVaultName ?: "Personal (.claviger)"
            } else {
                "Vaultwarden"
            }
            val primaryVault = MountedVault(
                id = "primary",
                label = primaryLabel,
                kind = primaryKind,
                items = computedItems,
                folders = nextFolders,
            )
            val secondaryVaults = state.mountedVaults.filter { it.id != "primary" }
            val nextMounted = listOf(primaryVault) + secondaryVaults
            val validIds = buildSet {
                computedItems.forEach { add(it.id) }
                secondaryVaults.forEach { vault -> vault.items.forEach { add(it.id) } }
            }
            val prunedSelection = state.selectedItemIds.intersect(validIds)
            rebuildNativeSearchIfAvailable(computedItems, nextFolders, nextCollections)
            withRecomputedFilter(
                state.copy(
                    isSyncing = false,
                    isMutating = if (clearMutating) false else state.isMutating,
                    items = computedItems,
                    folders = nextFolders,
                    collections = nextCollections,
                    selectedFolderId = state.selectedFolderId?.takeIf { id -> nextFolders.any { it.id == id } },
                    selectedCollectionId = state.selectedCollectionId?.takeIf { id -> nextCollections.any { it.id == id } },
                    vaultHealth = health,
                    watchtowerReport = watchtower,
                    mountedVaults = nextMounted,
                    selectedItemId = state.selectedItemId?.takeIf { id -> computedItems.any { it.id == id } },
                    isSelectionMode = state.isSelectionMode && prunedSelection.isNotEmpty(),
                    selectedItemIds = prunedSelection,
                    statusMessage = statusMessage ?: state.statusMessage,
                    vaultRevision = state.vaultRevision + 1L,
                ),
            )
        }
        if (computedItems.any { !it.totpSecret.isNullOrBlank() }) {
            if (totpTickerJob == null || totpTickerJob?.isActive != true) startTotpTicker()
        } else {
            cancelTotpTicker()
        }
    }

    fun selectFolder(folderId: String?) {
        _uiState.update { state ->
            withRecomputedFilter(
                state.copy(
                    selectedFolderId = if (state.selectedFolderId == folderId) null else folderId,
                    selectedCollectionId = null,
                ),
            )
        }
    }

    fun selectCollection(collectionId: String?) {
        _uiState.update { state ->
            withRecomputedFilter(
                state.copy(
                    selectedCollectionId = if (state.selectedCollectionId == collectionId) null else collectionId,
                    selectedFolderId = null,
                ),
            )
        }
    }

    fun selectVault(vaultId: String?) {
        _uiState.update { state ->
            withRecomputedFilter(
                state.copy(
                    selectedVaultId = if (vaultId == null || state.selectedVaultId == vaultId) null else vaultId,
                ),
            )
        }
    }

    fun mountSecondaryVault(vault: MountedVault) {
        _uiState.update { state ->
            val existing = state.mountedVaults.filterNot { it.id == vault.id }
            val nextMounted = if (existing.any { it.id == "primary" }) {
                existing + vault
            } else {
                val primaryKind = if (VaultClient.isLocalOrigin(state.serverUrl)) {
                    VaultSourceKind.LocalClaviger
                } else {
                    VaultSourceKind.RemoteVaultwarden
                }
                val primaryLabel = if (primaryKind == VaultSourceKind.LocalClaviger) {
                    state.localVaultName ?: "Personal (.claviger)"
                } else {
                    "Vaultwarden"
                }
                listOf(
                    MountedVault(
                        id = "primary",
                        label = primaryLabel,
                        kind = primaryKind,
                        items = state.items,
                        folders = state.folders,
                    ),
                    vault,
                )
            }
            val mergedAll = MultiVaultWorkspace.mergeItems(nextMounted, null)
            withRecomputedFilter(
                state.copy(
                    mountedVaults = nextMounted,
                    watchtowerReport = WatchtowerLiteAnalyzer.analyze(mergedAll),
                    statusMessage = "Mounted ${vault.label}",
                ),
            )
        }
    }

    fun unmountSecondaryVault(vaultId: String) {
        if (vaultId == "primary") return
        _uiState.update { state ->
            val nextMounted = state.mountedVaults.filterNot { it.id == vaultId }
            val mergedAll = MultiVaultWorkspace.mergeItems(nextMounted, null)
            val validIds = mergedAll.map { it.id }.toSet()
            val prunedSelection = state.selectedItemIds.intersect(validIds)
            withRecomputedFilter(
                state.copy(
                    mountedVaults = nextMounted,
                    selectedVaultId = if (state.selectedVaultId == vaultId) null else state.selectedVaultId,
                    isSelectionMode = state.isSelectionMode && prunedSelection.isNotEmpty(),
                    selectedItemIds = prunedSelection,
                    watchtowerReport = WatchtowerLiteAnalyzer.analyze(mergedAll),
                ),
            )
        }
    }

    fun enterSelectionMode(initialItemId: String? = null) {
        if (_uiState.value.keyfileReadOnly) return
        _uiState.update { state ->
            val nextSelected = if (!initialItemId.isNullOrBlank()) {
                state.selectedItemIds + initialItemId
            } else {
                state.selectedItemIds
            }
            state.copy(
                isSelectionMode = true,
                selectedItemIds = nextSelected,
            )
        }
    }

    fun toggleItemSelection(itemId: String) {
        if (_uiState.value.keyfileReadOnly || itemId.isBlank()) return
        _uiState.update { state ->
            val nextSelected = if (itemId in state.selectedItemIds) {
                state.selectedItemIds - itemId
            } else {
                state.selectedItemIds + itemId
            }
            state.copy(
                isSelectionMode = nextSelected.isNotEmpty(),
                selectedItemIds = nextSelected,
            )
        }
    }

    fun selectAllVisibleItems() {
        if (_uiState.value.keyfileReadOnly) return
        _uiState.update { state ->
            val visibleIds = state.filteredItems.map { it.id }.toSet()
            if (visibleIds.isEmpty()) {
                state
            } else {
                state.copy(
                    isSelectionMode = true,
                    selectedItemIds = visibleIds,
                )
            }
        }
    }

    fun clearSelection() {
        _uiState.update { state ->
            if (!state.isSelectionMode && state.selectedItemIds.isEmpty()) {
                state
            } else {
                state.copy(
                    isSelectionMode = false,
                    selectedItemIds = emptySet(),
                )
            }
        }
    }

    fun applySelectionAfterBulkMove(
        remainingFailedIds: Set<String>,
        expectedEpoch: Long? = null,
        submittedSelection: Set<String>? = null,
        expectedContentVersion: Long? = null,
    ) {
        if (expectedEpoch != null && !isSessionEpochCurrent(expectedEpoch)) {
            return
        }
        if (expectedContentVersion != null &&
            AutofillSessionCache.currentContentVersion() != expectedContentVersion
        ) {
            return
        }
        _uiState.update { state ->
            if (!state.unlocked) {
                return@update state.copy(isSelectionMode = false, selectedItemIds = emptySet())
            }
            // Do not overwrite selection if the user cleared or changed it while the batch was in flight.
            if (submittedSelection != null && state.selectedItemIds != submittedSelection) {
                return@update state
            }
            if (remainingFailedIds.isEmpty()) {
                state.copy(
                    isSelectionMode = false,
                    selectedItemIds = emptySet(),
                )
            } else {
                state.copy(
                    isSelectionMode = true,
                    selectedItemIds = remainingFailedIds,
                )
            }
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
                totpSecret = draft.totp.trim().ifBlank { null },
                favorite = draft.favorite,
                cardFields = existing.cardFields.map { entry ->
                    entry.copy(value = draft.cardFields[entry.id] ?: entry.value)
                },
                identityFields = existing.identityFields.map { entry ->
                    entry.copy(value = draft.identityFields[entry.id] ?: entry.value)
                },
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

    fun syncedLocalVaultRevision(): Long = syncedLocalVaultRevision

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

    internal fun prepareLocalVaultCreation(sealed: ByteArray) {
        if (pendingLocalVaultCreation !== sealed) {
            pendingLocalVaultCreation?.fill(0)
        }
        pendingLocalVaultCreation = sealed
    }

    internal fun takeLocalVaultCreation(): ByteArray? =
        pendingLocalVaultCreation.also { pendingLocalVaultCreation = null }

    internal fun clearPendingLocalVaultCreation() {
        pendingLocalVaultCreation?.fill(0)
        pendingLocalVaultCreation = null
    }

    internal fun prepareLocalVaultExport(sealed: ByteArray) {
        if (pendingLocalVaultExport !== sealed) {
            pendingLocalVaultExport?.fill(0)
        }
        pendingLocalVaultExport = sealed
    }

    internal fun takeLocalVaultExport(): ByteArray? =
        pendingLocalVaultExport.also { pendingLocalVaultExport = null }

    internal fun clearPendingLocalVaultExport() {
        pendingLocalVaultExport?.fill(0)
        pendingLocalVaultExport = null
    }

    private fun clearPendingLocalVaultPayloads() {
        clearPendingLocalVaultCreation()
        clearPendingLocalVaultExport()
        clearPendingVaultImport()
    }

    internal fun stagePendingVaultImportBytes(bytes: ByteArray, fileName: String, format: String = "auto") {
        pendingVaultImportBytes?.fill(0)
        pendingVaultImportBytes = bytes
        _uiState.update {
            it.copy(
                importDialogState = VaultImportDialogState(
                    fileName = fileName,
                    selectedFormat = format,
                ),
            )
        }
    }

    internal fun copyPendingVaultImportBytes(): ByteArray? =
        pendingVaultImportBytes?.copyOf()

    fun updateVaultImportFormat(format: String) {
        _uiState.update { state ->
            val current = state.importDialogState ?: return@update state
            state.copy(
                importDialogState = current.copy(
                    selectedFormat = format,
                    errorMessage = null,
                ),
            )
        }
    }

    fun updateVaultImportSkipDuplicates(skipDuplicates: Boolean) {
        _uiState.update { state ->
            val current = state.importDialogState ?: return@update state
            state.copy(importDialogState = current.copy(skipDuplicates = skipDuplicates))
        }
    }

    internal fun setVaultImportPreview(preview: VaultImportDialogState) {
        _uiState.update { state ->
            state.copy(importDialogState = preview)
        }
    }

    internal fun setVaultImportProgress(committing: Boolean, message: String? = null) {
        _uiState.update { state ->
            val current = state.importDialogState ?: return@update state
            state.copy(
                importDialogState = current.copy(
                    isCommitting = committing,
                    progressMessage = message,
                    errorMessage = if (committing) null else current.errorMessage,
                ),
            )
        }
    }

    internal fun setVaultImportError(message: String) {
        _uiState.update { state ->
            val current = state.importDialogState ?: VaultImportDialogState()
            state.copy(
                importDialogState = current.copy(
                    isCommitting = false,
                    isPreviewReady = false,
                    progressMessage = null,
                    errorMessage = message,
                ),
            )
        }
    }

    fun clearPendingVaultImport() {
        pendingVaultImportBytes?.fill(0)
        pendingVaultImportBytes = null
        _uiState.update { state ->
            if (state.importDialogState == null) state else state.copy(importDialogState = null)
        }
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

    fun notifyCopied(label: String, scheduleTimer: Boolean = true) {
        val clearSec = _uiState.value.clipboardClearSeconds
        val toast = if (clearSec > 0) {
            "$label copied · Auto-clears after ${clearSec}s when Claviger is active"
        } else {
            "$label copied"
        }
        val selectedId = _uiState.value.selectedItemId
        if (!selectedId.isNullOrBlank()) {
            recordUseSilently(selectedId, _uiState.value.query)
        }
        _uiState.update { state ->
            val updated = state.copy(
                copiedToastMessage = toast,
                copiedToastSeq = state.copiedToastSeq + 1L,
            )
            if (!selectedId.isNullOrBlank()) withRecomputedFilter(updated) else updated
        }
        if (scheduleTimer) {
            scheduleClipboardClear(clearSec)
        }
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
        _uiState.update { state ->
            if (state.query == query) state else withRecomputedFilter(state.copy(query = query))
        }
    }

    fun selectCategory(category: VaultCategory) {
        _uiState.update { state ->
            if (state.activeCategory == category) state else withRecomputedFilter(state.copy(activeCategory = category))
        }
    }

    fun runHibpBreachCheck(fetchRange: (String) -> String = HibpBreachChecker::defaultFetchRange) {
        if (_uiState.value.hibpChecking) return
        val epoch = sessionEpoch
        val snapshotItems = _uiState.value.items
        _uiState.update { it.copy(hibpChecking = true, hibpError = null) }
        viewModelScope.launch(Dispatchers.IO) {
            try {
                val result = HibpBreachChecker.checkVaultLogins(snapshotItems, fetchRange)
                if (sessionEpoch != epoch) return@launch
                _uiState.update {
                    it.copy(
                        hibpChecking = false,
                        hibpCheckedAt = System.currentTimeMillis(),
                        hibpBreachedCounts = result.breachedCountsByItemId,
                        hibpError = null,
                    )
                }
            } catch (e: Exception) {
                if (sessionEpoch != epoch) return@launch
                _uiState.update {
                    it.copy(
                        hibpChecking = false,
                        hibpError = e.message?.takeIf { msg -> msg.isNotBlank() } ?: "HIBP breach check failed.",
                    )
                }
            }
        }
    }

    fun toggleFavoritesOnly() {
        _uiState.update { state ->
            withRecomputedFilter(state.copy(favoritesOnly = !state.favoritesOnly))
        }
    }

    private fun recordUseSilently(itemId: String, query: String) {
        if (itemId.isBlank()) return
        val nowSec = clockEpochSec().coerceAtLeast(1L)
        lastUsedMsById[itemId] = nowSec * 1_000L
        nativeSearchHandle?.let { handle ->
            val payload = org.json.JSONObject()
                .put("item_id", itemId)
                .put("query", query.trim())
                .put("now_epoch_secs", nowSec)
            runCatching { handle.recordUse(payload.toString()) }
        }
    }

    fun selectItem(itemId: String?) {
        cancelRevealCountdown()
        if (!itemId.isNullOrBlank()) {
            recordUseSilently(itemId, _uiState.value.query)
        }
        _uiState.update { state ->
            val next = state.copy(
                selectedItemId = itemId,
                revealedSecrets = emptyMap(),
                tabletopRevealRemainingSec = 0,
                pendingReprompt = null,
                repromptError = null,
            )
            if (!itemId.isNullOrBlank()) withRecomputedFilter(next) else next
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
                    if (!state.unlocked) {
                        state
                    } else {
                        // Decoupled from search filtering: refresh TOTP fields in place without re-running search/filter.
                        val refreshedItems = refreshTotpItems(state.items, now)
                        val refreshedById = refreshedItems.associateBy { it.id }
                        val refreshedFiltered = state.filteredItems.map { existing ->
                            refreshedById[existing.id] ?: existing
                        }
                        state.copy(
                            items = refreshedItems,
                            filteredItems = refreshedFiltered,
                        )
                    }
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
     *
     * Respects the configured [VaultUiState.autoLockTimeoutSeconds]:
     * - 0 (Immediately): locks immediately while preserving any active clipboard secret.
     * - > 0: records the background timestamp and masks revealed secrets; [onAppForegrounded]
     *   locks if elapsed background time meets or exceeds the configured timeout.
     */
    fun onAppBackgrounded() {
        isInBackground = true
        val state = _uiState.value
        if (!state.unlocked) {
            if (state.isAuthenticating) {
                backgroundedAtMs = clockElapsedMs()
            }
            return
        }
        if (state.autoLockTimeoutSeconds <= 0) {
            lock("Vault locked in background", clearClipboard = false)
        } else {
            val now = clockElapsedMs()
            backgroundedAtMs = now
            AutofillSessionCache.setBackgroundDeadline(now + state.autoLockTimeoutSeconds.toLong() * 1_000L)
            clearRevealedSecrets()
        }
    }

    /**
     * Called when the process returns to foreground (ProcessLifecycleOwner ON_START).
     * Locks the vault if elapsed background time >= configured auto-lock timeout or clock moved backward.
     */
    fun onAppForegrounded() {
        isInBackground = false
        val bgAt = backgroundedAtMs
        backgroundedAtMs = null
        val state = _uiState.value
        if (!state.unlocked || bgAt == null) return
        val timeoutSec = state.autoLockTimeoutSeconds
        if (timeoutSec <= 0) return
        val elapsedMs = clockElapsedMs() - bgAt
        if (elapsedMs < 0L || elapsedMs >= timeoutSec.toLong() * 1_000L) {
            lock("Vault locked after timeout", clearClipboard = false)
        } else {
            AutofillSessionCache.setBackgroundDeadline(null)
        }
    }

    fun signOut() {
        pendingLocalVault = null
        syncedLocalVaultRevision = -1L
        clearPendingLocalVaultPayloads()
        lock(reason = "Signed out", clearClipboard = true)
        _uiState.update { state ->
            state.copy(
                biometricEnabled = false,
                pinEnabled = false,
                pinFailedAttempts = 0,
                localVaultName = null,
                hasPendingLocalVault = false,
                pendingLocalVaultName = null,
                pendingLocalVaultServer = "",
                pendingLocalVaultEmail = "",
                serverUrl = "",
                email = "",
                hasCachedVault = false,
                statusMessage = "Signed out",
            )
        }
    }

    /**
     * Debug-only synthetic state loader for Faber route/fixture captures.
     * Strictly no-op in release builds; never touches VaultStore or real unlock keys.
     */
    internal fun applyDebugFixtureState(
        unlocked: Boolean,
        items: List<VaultItemSummary>,
        folders: List<VaultFolderSummary>,
        selectedItemId: String? = null,
        statusMessage: String? = null,
    ) {
        if (!BuildConfig.DEBUG) return
        cancelRevealCountdown()
        cancelTotpTicker()
        session?.close()
        session = null
        nativeSearchHandle?.close()
        nativeSearchHandle = null
        sessionEpoch += 1L
        activeUnlockKey?.fill(0)
        activeUnlockKey = null
        _uiState.update { state ->
            val resolvedSelectedId = if (unlocked) {
                selectedItemId?.takeIf { id -> items.any { it.id == id } }
                    ?: items.firstOrNull()?.id
            } else {
                null
            }
            state.copy(
                unlocked = unlocked,
                keyfileReadOnly = true,
                serverUrl = if (unlocked) "https://fixture.invalid" else "https://fixture.invalid",
                email = if (unlocked) "fixture@example.com" else "fixture@example.com",
                hasCachedVault = true,
                hasPendingLocalVault = false,
                isAuthenticating = false,
                isSyncing = false,
                isMutating = false,
                authError = null,
                items = items,
                folders = folders,
                collections = emptyList(),
                selectedFolderId = null,
                selectedCollectionId = null,
                selectedItemId = resolvedSelectedId,
                isSelectionMode = false,
                selectedItemIds = emptySet(),
                query = "",
                activeCategory = VaultCategory.All,
                favoritesOnly = false,
                revealedSecrets = emptyMap(),
                editDraft = null,
                extraPaneMode = VaultExtraPaneMode.None,
                statusMessage = statusMessage,
                vaultRevision = state.vaultRevision + 1L,
                filteredItems = computeFilteredVaultItems(
                    items = items,
                    query = "",
                    activeCategory = VaultCategory.All,
                    favoritesOnly = false,
                    selectedFolderId = null,
                    selectedCollectionId = null,
                    folders = folders,
                    collections = emptyList(),
                ),
            )
        }
    }

    fun lock(reason: String? = null, clearClipboard: Boolean = true) {
        cancelRevealCountdown()
        cancelTotpTicker()
        backgroundedAtMs = null
        AutofillSessionCache.clear()
        if (clearClipboard) {
            cancelClipboardClear()
        }
        session?.close()
        session = null
        nativeSearchHandle?.close()
        nativeSearchHandle = null
        lastUsedMsById.clear()
        sessionEpoch += 1L
        syncedLocalVaultRevision = -1L
        activeUnlockKey?.fill(0)
        activeUnlockKey = null
        activeUnlockMethod = UnlockMethod.MasterPassword
        pendingVaultImportBytes?.fill(0)
        pendingVaultImportBytes = null
        if (clearClipboard) {
            clipboardClearCallback?.invoke()
        }
        _uiState.update { state ->
            VaultUiState(
                unlocked = false,
                posture = state.posture,
                lockOnFold = state.lockOnFold,
                autoLockTimeoutSeconds = state.autoLockTimeoutSeconds,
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
                vaultRevision = state.vaultRevision + 1L,
                filteredItems = emptyList(),
            )
        }
    }

    override fun onCleared() {
        cancelRevealCountdown()
        cancelTotpTicker()
        cancelClipboardClear()
        syncedLocalVaultRevision = -1L
        clearPendingLocalVaultPayloads()
        AutofillSessionCache.clear()
        session?.close()
        session = null
        activeUnlockKey?.fill(0)
        activeUnlockKey = null
        super.onCleared()
    }
}

private val CARD_EDIT_KEYS = mapOf(
    "cardholdername" to "cardholderName",
    "cardholder" to "cardholderName",
    "brand" to "brand",
    "number" to "number",
    "expmonth" to "expMonth",
    "expyear" to "expYear",
    "code" to "code",
    "cvv" to "code",
)

private val IDENTITY_EDIT_KEYS = mapOf(
    "title" to "title",
    "firstname" to "firstName",
    "middlename" to "middleName",
    "lastname" to "lastName",
    "username" to "username",
    "company" to "company",
    "email" to "email",
    "phone" to "phone",
    "address1" to "address1",
    "address2" to "address2",
    "address3" to "address3",
    "city" to "city",
    "state" to "state",
    "postalcode" to "postalCode",
    "country" to "country",
    "ssn" to "ssn",
    "passportnumber" to "passportNumber",
    "licensenumber" to "licenseNumber",
)

/**
 * Computes the complete ordered list of [VaultClient.EditChange] mutations required to
 * persist all modified fields in [draft] relative to [existing].
 */
internal fun buildEditChanges(
    existing: VaultItemSummary,
    draft: ItemEditDraft,
): List<VaultClient.EditChange> {
    val changes = mutableListOf<VaultClient.EditChange>()
    val trimmedName = draft.name.trim()
    if (trimmedName != existing.name && trimmedName.isNotEmpty()) {
        changes.add(VaultClient.EditChange.text(false, trimmedName))
    }
    val effectiveNotes = if (draft.tagsInput.isNotBlank() || TagSupport.extractItemTags(existing).isNotEmpty()) {
        val parsedTags = TagSupport.parseTagsInput(draft.tagsInput)
        TagSupport.upsertTagsInNotes(draft.notes, parsedTags)
    } else {
        draft.notes
    }
    if (effectiveNotes != existing.notes) {
        changes.add(VaultClient.EditChange.text(true, effectiveNotes))
    }
    if (draft.favorite != existing.favorite) {
        changes.add(VaultClient.EditChange.favorite(draft.favorite))
    }
    val existingFolder = existing.folderId?.trim()?.ifEmpty { null }
    val draftFolder = draft.folderId?.trim()?.ifEmpty { null }
    if (draftFolder != existingFolder) {
        val parsedUuid = draftFolder?.let { runCatching { java.util.UUID.fromString(it) }.getOrNull() }
        if (draftFolder == null || parsedUuid != null) {
            changes.add(VaultClient.EditChange.folder(parsedUuid))
        }
    }
    if (existing.kind == VaultCategory.Logins) {
        if (draft.username != existing.username) {
            changes.add(VaultClient.EditChange.username(draft.username))
        }
        if (draft.password != existing.password && draft.password.isNotEmpty()) {
            changes.add(VaultClient.EditChange.password(draft.password))
        }
        val existingRules = existing.uriRules.ifEmpty {
            (listOf(existing.uri) + existing.uris.drop(1))
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .map { VaultUriRule(it, null) }
        }
        val draftRules = buildList {
            val primary = draft.uri.trim()
            if (primary.isNotEmpty()) {
                add(VaultUriRule(primary, draft.primaryUriMatchType))
            }
            draft.additionalUris.forEachIndexed { idx, raw ->
                val trimmed = raw.trim()
                if (trimmed.isNotEmpty()) {
                    add(VaultUriRule(trimmed, draft.additionalUriMatchTypes.getOrNull(idx)))
                }
            }
        }
        val anyExplicitMatchRule = existingRules.any { it.matchType != null } || draftRules.any { it.matchType != null }
        val matchRulesChanged = anyExplicitMatchRule && (draftRules != existingRules)
        val urisChanged = draftRules.map { it.uri } != existingRules.map { it.uri }
        if (matchRulesChanged) {
            val arr = org.json.JSONArray()
            for (rule in draftRules) {
                arr.put(
                    org.json.JSONObject()
                        .put("uri", rule.uri)
                        .put("match", rule.matchType ?: org.json.JSONObject.NULL),
                )
            }
            changes.add(VaultClient.EditChange.replaceUris(arr))
        } else if (urisChanged) {
            if (draftRules.isEmpty()) {
                changes.add(VaultClient.EditChange.website(""))
            } else {
                changes.add(VaultClient.EditChange.website(""))
                changes.add(VaultClient.EditChange.website(draftRules.first().uri))
                for (extraRule in draftRules.drop(1)) {
                    changes.add(VaultClient.EditChange.additionalWebsite(extraRule.uri))
                }
            }
        }
        val existingTotp = existing.totpSecret.orEmpty().trim()
        val draftTotp = draft.totp.trim()
        if (draftTotp != existingTotp) {
            changes.add(VaultClient.EditChange.totp(draftTotp))
        }
    }
    if (existing.kind == VaultCategory.Cards) {
        val existingMap = existing.cardFields.associate { it.id to it.value }
        for ((key, value) in draft.cardFields) {
            val trimmed = value.trim()
            if (trimmed != existingMap[key].orEmpty().trim()) {
                changes.add(VaultClient.EditChange.cardField(key, trimmed))
            }
        }
    }
    if (existing.kind == VaultCategory.Identities) {
        val existingMap = existing.identityFields.associate { it.id to it.value }
        for ((key, value) in draft.identityFields) {
            val trimmed = value.trim()
            if (trimmed != existingMap[key].orEmpty().trim()) {
                changes.add(VaultClient.EditChange.identityField(key, trimmed))
            }
        }
    }
    if (existing.kind == VaultCategory.SshKeys) {
        val existingMap = existing.sshKeyFields.associate { it.id to it.value }
        for ((key, value) in draft.sshKeyFields) {
            val trimmed = value.trim()
            if (trimmed != existingMap[key].orEmpty().trim()) {
                changes.add(VaultClient.EditChange.sshKeyField(key, trimmed))
            }
        }
    }
    val normalizedExistingFields = existing.customFields.map { Triple(it.label.trim(), it.value, it.fieldType) }
    val normalizedDraftFields = draft.customFields
        .filter { it.label.isNotBlank() || it.value.isNotBlank() }
        .map { Triple(it.label.trim(), it.value, it.fieldType) }
    if (normalizedDraftFields != normalizedExistingFields) {
        val arr = org.json.JSONArray()
        for ((label, value, fieldType) in normalizedDraftFields) {
            arr.put(
                org.json.JSONObject()
                    .put("name", label.ifEmpty { "Field" })
                    .put("value", value)
                    .put("type", fieldType),
            )
        }
        changes.add(VaultClient.EditChange.replaceFields(arr))
    }
    return changes
}

/**
 * Resolves the master-password proof string for sensitive mutations (reprompt items,
 * password changes, lifecycle actions).
 *
 * Returns `null` when the caller MUST prompt the user for their master password —
 * including ALL Biometric and PIN sessions, so raw unlock-key bytes are never passed
 * as UTF-8 proof.
 */
internal fun resolveMasterPasswordProof(
    unlockMethod: UnlockMethod,
    verifiedProof: String,
    sessionMasterPassword: String?,
    requiresExplicitPrompt: Boolean,
): String? {
    if (verifiedProof.isNotEmpty()) return verifiedProof
    if (unlockMethod != UnlockMethod.MasterPassword) return null
    if (requiresExplicitPrompt) return null
    return sessionMasterPassword?.takeIf { it.isNotEmpty() }
}

private val NEVER_INDEX_SECRET_IDS = setOf(
    "password", "totp", "code", "cvv", "number", "ssn", "passportnumber", "licensenumber",
)

private val SEARCHABLE_CARD_FIELD_IDS = setOf(
    "brand", "cardholder", "cardholdername", "expmonth", "expyear",
)

private val SEARCHABLE_IDENTITY_FIELD_IDS = setOf(
    "title", "firstname", "middlename", "lastname", "username",
    "company", "email", "phone", "address1", "address2", "address3",
    "city", "state", "postalcode", "country",
)

private fun extractNormalizedHost(rawUri: String): String? {
    val trimmed = rawUri.trim()
    if (trimmed.isEmpty()) return null
    val lower = trimmed.lowercase()
    if (lower.startsWith("app://")) return lower
    return runCatching {
        val candidate = if ("://" in trimmed) trimmed else "https://$trimmed"
        val host = java.net.URI(candidate).host?.lowercase()?.trim().orEmpty()
        if (host.isEmpty()) null else host.removePrefix("www.")
    }.getOrNull()
}

private fun sanitizeUriHostAndPath(rawUri: String): String? {
    val trimmed = rawUri.trim()
    if (trimmed.isEmpty()) return null
    return runCatching {
        val candidate = if ("://" in trimmed) trimmed else "https://$trimmed"
        val parsed = java.net.URI(candidate)
        val host = parsed.host?.lowercase()?.removePrefix("www.").orEmpty()
        if (host.isEmpty()) return null
        val path = parsed.path?.trim('/').orEmpty()
        if (path.isEmpty()) host else "$host/$path"
    }.getOrNull()
}

private fun matchesWordPrefix(token: String, text: String): Boolean {
    var isWordStart = true
    for (i in text.indices) {
        val ch = text[i]
        val isAlnum = ch.isLetterOrDigit()
        if (isWordStart && isAlnum) {
            if (text.regionMatches(i, token, 0, token.length, ignoreCase = false)) {
                return true
            }
            isWordStart = false
        } else if (!isAlnum) {
            isWordStart = true
        }
    }
    return false
}

internal fun scoreVaultItemMatch(
    item: VaultItemSummary,
    tokens: List<String>,
    fullQueryLower: String,
    folderName: String?,
    collectionNames: List<String>,
): Int {
    if (tokens.isEmpty()) return 0

    val nameLower = item.name.lowercase()
    val kindLower = item.kind.label.lowercase()
    val folderLower = folderName?.trim()?.lowercase()?.takeIf { it.isNotEmpty() }
    val collectionLowers = collectionNames.mapNotNull { it.trim().lowercase().takeIf { s -> s.isNotEmpty() } }

    // Reprompt security invariant: search ONLY name, kind.label, folderName, collectionNames.
    val subtitleLower: String?
    val usernameLower: String?
    val hostLowers: List<String>
    val metadataLowers: List<String>
    val notesLower: String?

    if (item.reprompt) {
        subtitleLower = null
        usernameLower = null
        hostLowers = emptyList()
        metadataLowers = emptyList()
        notesLower = null
    } else {
        subtitleLower = item.subtitle.trim().lowercase().takeIf { it.isNotEmpty() }
        usernameLower = item.username.trim().lowercase().takeIf { it.isNotEmpty() }

        val rawUris = linkedSetOf<String>()
        if (item.uriRules.isNotEmpty()) {
            item.uriRules.filter { it.matchType != 5 }.forEach { rule ->
                val u = rule.uri.trim()
                if (u.isNotEmpty()) rawUris.add(u)
            }
        }
        item.uris.forEach { u ->
            val trimmed = u.trim()
            if (trimmed.isNotEmpty()) rawUris.add(trimmed)
        }
        val singleUri = item.uri.trim()
        if (singleUri.isNotEmpty()) rawUris.add(singleUri)

        val hosts = linkedSetOf<String>()
        val meta = linkedSetOf<String>()
        for (raw in rawUris) {
            extractNormalizedHost(raw)?.let { hosts.add(it) }
            sanitizeUriHostAndPath(raw)?.let { meta.add(it) }
        }
        hostLowers = hosts.toList()

        // Card fields: brand, cardholder, expiry, and last-4 digits ONLY (never full number or CVV/code).
        for (entry in item.cardFields) {
            val idLower = entry.id.lowercase()
            if (idLower == "number") {
                val digits = entry.value.filter { it.isDigit() }
                if (digits.length >= 4) {
                    meta.add(digits.takeLast(4))
                }
            } else if (!entry.hidden && idLower in SEARCHABLE_CARD_FIELD_IDS) {
                val v = entry.value.trim().lowercase()
                if (v.isNotEmpty()) meta.add(v)
            }
        }

        // Identity fields: non-secret profile fields ONLY (never SSN, passport, or license number).
        for (entry in item.identityFields) {
            val idLower = entry.id.lowercase()
            if (!entry.hidden && idLower in SEARCHABLE_IDENTITY_FIELD_IDS) {
                val v = entry.value.trim().lowercase()
                if (v.isNotEmpty()) meta.add(v)
            }
        }

        // Custom fields: always index label; index value ONLY when !hidden and not a secret ID.
        for (entry in item.customFields) {
            val label = entry.label.trim().lowercase()
            if (label.isNotEmpty()) meta.add(label)
            val idLower = entry.id.lowercase()
            if (!entry.hidden && idLower !in NEVER_INDEX_SECRET_IDS) {
                val v = entry.value.trim().lowercase()
                if (v.isNotEmpty()) meta.add(v)
            }
        }

        // Attachment filenames.
        for (att in item.attachments) {
            val fname = att.fileName.trim().lowercase()
            if (fname.isNotEmpty()) meta.add(fname)
        }

        metadataLowers = meta.toList()
        notesLower = item.notes.trim().lowercase().takeIf { it.isNotEmpty() }
    }

    var totalScore = 0
    var allInPrimary = true

    for (token in tokens) {
        var best = 0
        var matchedPrimary = false

        when {
            nameLower == token -> {
                best = maxOf(best, 1000)
                matchedPrimary = true
            }
            nameLower.startsWith(token) -> {
                best = maxOf(best, 850)
                matchedPrimary = true
            }
            matchesWordPrefix(token, nameLower) -> {
                best = maxOf(best, 600)
                matchedPrimary = true
            }
            nameLower.contains(token) -> {
                best = maxOf(best, 520)
                matchedPrimary = true
            }
        }

        for (host in hostLowers) {
            when {
                host == token -> {
                    best = maxOf(best, 740)
                    matchedPrimary = true
                }
                host.startsWith(token) || host.contains(".$token") -> {
                    best = maxOf(best, 700)
                    matchedPrimary = true
                }
                host.contains(token) -> {
                    best = maxOf(best, 620)
                    matchedPrimary = true
                }
            }
        }

        if (subtitleLower != null) {
            if (subtitleLower == token || subtitleLower.startsWith(token)) {
                best = maxOf(best, 580)
            } else if (subtitleLower.contains(token)) {
                best = maxOf(best, 480)
            }
        }

        if (usernameLower != null) {
            if (usernameLower == token || usernameLower.startsWith(token)) {
                best = maxOf(best, 580)
            } else if (usernameLower.contains(token)) {
                best = maxOf(best, 480)
            }
        }

        if (folderLower != null) {
            if (folderLower.startsWith(token)) {
                best = maxOf(best, 440)
            } else if (folderLower.contains(token)) {
                best = maxOf(best, 400)
            }
        }

        for (col in collectionLowers) {
            if (col.startsWith(token)) {
                best = maxOf(best, 440)
            } else if (col.contains(token)) {
                best = maxOf(best, 400)
            }
        }

        if (kindLower == token || kindLower.startsWith(token)) {
            best = maxOf(best, 360)
        } else if (kindLower.contains(token)) {
            best = maxOf(best, 320)
        }

        for (m in metadataLowers) {
            if (m.startsWith(token) || matchesWordPrefix(token, m)) {
                best = maxOf(best, 360)
            } else if (m.contains(token)) {
                best = maxOf(best, 300)
            }
        }

        if (notesLower != null && notesLower.contains(token)) {
            best = maxOf(best, 220)
        }

        if (best == 0) return 0
        totalScore += best
        if (!matchedPrimary) allInPrimary = false
    }

    if (nameLower == fullQueryLower) {
        totalScore += 1000
    } else if (nameLower.startsWith(fullQueryLower)) {
        totalScore += 400
    }
    if (allInPrimary) totalScore += 200
    if (item.favorite) totalScore += 20
    return totalScore
}

internal fun computeFilteredVaultItems(
    items: List<VaultItemSummary>,
    query: String,
    activeCategory: VaultCategory,
    favoritesOnly: Boolean,
    selectedFolderId: String?,
    selectedCollectionId: String?,
    folders: List<VaultFolderSummary>,
    collections: List<VaultCollectionSummary>,
): List<VaultItemSummary> {
    val scoped = items.filter { item ->
        val matchesLifecycle = when (activeCategory) {
            VaultCategory.Archived -> item.lifecycleState == "archived"
            VaultCategory.Trash -> item.lifecycleState == "trash"
            else -> item.lifecycleState == "active"
        }
        val matchesCategory = when (activeCategory) {
            VaultCategory.All, VaultCategory.Archived, VaultCategory.Trash -> true
            VaultCategory.Favorites -> item.favorite
            else -> item.kind == activeCategory
        }
        val matchesFav = !favoritesOnly || item.favorite
        val matchesFolder = selectedFolderId == null || item.folderId == selectedFolderId
        val matchesCollection = selectedCollectionId == null || selectedCollectionId in item.collectionIds
        matchesLifecycle && matchesCategory && matchesFav && matchesFolder && matchesCollection
    }

    val trimmedQuery = query.trim()
    if (trimmedQuery.isEmpty()) {
        return sortVaultItemsDeterministically(scoped)
    }

    val fullQueryLower = trimmedQuery.lowercase()
    val tokens = fullQueryLower.split(Regex("\\s+")).filter { it.isNotEmpty() }
    if (tokens.isEmpty()) {
        return sortVaultItemsDeterministically(scoped)
    }

    val folderNamesById = folders.associate { it.id to it.name }
    val collectionNamesById = collections.associate { it.id to it.name }

    return scoped.mapIndexedNotNull { index, item ->
        val folderName = item.folderId?.let { folderNamesById[it] }
        val collectionNames = item.collectionIds.mapNotNull { collectionNamesById[it] }
        val score = scoreVaultItemMatch(
            item = item,
            tokens = tokens,
            fullQueryLower = fullQueryLower,
            folderName = folderName,
            collectionNames = collectionNames,
        )
        if (score > 0) Triple(index, score, item) else null
    }
        .sortedWith(
            compareByDescending<Triple<Int, Int, VaultItemSummary>> { it.second }
                .thenBy { it.third.name.lowercase(Locale.ROOT) }
                .thenBy { it.third.id }
                .thenBy { it.first },
        )
        .map { it.third }
}

internal fun sortVaultItemsDeterministically(
    items: List<VaultItemSummary>,
    lastUsedMsById: Map<String, Long> = emptyMap(),
): List<VaultItemSummary> = items.sortedWith(
    compareByDescending<VaultItemSummary> { lastUsedMsById[it.id] ?: 0L }
        .thenByDescending { it.favorite }
        .thenBy { it.name.lowercase(Locale.ROOT) }
        .thenBy { it.id },
)

internal data class OmniSearchFallbackResult(
    val items: List<VaultItemSummary>,
    val hitsById: Map<String, OmniSearchHitMeta>,
    val buckets: OmniSearchScopeBuckets,
)

private fun findHighlightRanges(text: String, tokens: List<String>): List<OmniSearchHighlightRange> {
    if (text.isEmpty() || tokens.isEmpty()) return emptyList()
    val lower = text.lowercase()
    val out = mutableListOf<OmniSearchHighlightRange>()
    for (tok in tokens) {
        if (tok.isEmpty()) continue
        val idx = lower.indexOf(tok)
        if (idx >= 0) {
            out.add(OmniSearchHighlightRange(idx, idx + tok.length))
        }
    }
    return out.sortedBy { it.start }
}

private fun deriveFallbackMatchReason(
    item: VaultItemSummary,
    tokens: List<String>,
): Triple<String?, String?, Boolean> {
    if (item.reprompt || tokens.isEmpty()) return Triple(null, null, false)
    val nameLower = item.name.lowercase()
    val unmatchedInTitle = tokens.filterNot { nameLower.contains(it) }
    if (unmatchedInTitle.isEmpty()) return Triple("title", null, false)
    val probe = unmatchedInTitle.first()

    // Check hidden custom field labels first -> redacted badge
    for (cf in item.customFields) {
        if (cf.hidden && cf.label.lowercase().contains(probe)) {
            return Triple("custom_field", "Field: ${cf.label} (hidden)", true)
        }
    }
    for (cf in item.customFields) {
        if (!cf.hidden && (cf.label.lowercase().contains(probe) || cf.value.lowercase().contains(probe))) {
            return Triple("custom_field", "${cf.label}: ${cf.value.take(48)}", false)
        }
    }
    val hosts = (item.uriRules.filter { it.matchType != 5 }.map { it.uri } + item.uris + listOf(item.uri))
        .filter { it.isNotBlank() }
    for (u in hosts) {
        if (u.lowercase().contains(probe)) {
            val clean = u.substringAfter("://").take(56)
            return Triple("host", "URL: $clean", false)
        }
    }
    if (item.username.lowercase().contains(probe)) {
        return Triple("username", "User: ${item.username}", false)
    }
    for (att in item.attachments) {
        if (att.fileName.lowercase().contains(probe)) {
            return Triple("attachment", "File: ${att.fileName}", false)
        }
    }
    if (item.notes.lowercase().contains(probe)) {
        val single = item.notes.replace(Regex("\\s+"), " ").trim().take(56)
        return Triple("notes", "Note: $single", false)
    }
    return Triple(null, null, false)
}

internal fun computeOmniSearchFallback(
    items: List<VaultItemSummary>,
    query: String,
    activeCategory: VaultCategory,
    favoritesOnly: Boolean,
    selectedFolderId: String?,
    selectedCollectionId: String?,
    folders: List<VaultFolderSummary>,
    collections: List<VaultCollectionSummary>,
    lastUsedMsById: Map<String, Long>,
): OmniSearchFallbackResult {
    val trimmedQuery = query.trim()
    val fullQueryLower = trimmedQuery.lowercase()
    val tokens = if (fullQueryLower.isEmpty()) emptyList() else fullQueryLower.split(Regex("\\s+")).filter { it.isNotEmpty() }
    val folderNamesById = folders.associate { it.id to it.name }
    val collectionNamesById = collections.associate { it.id to it.name }

    // Cross-scope bucket calculation across all items matching the text query
    var allVaultMatches = 0
    var archiveMatches = 0
    var trashMatches = 0

    val scoredActiveScope = mutableListOf<Triple<Int, Long, VaultItemSummary>>()
    val hitsById = linkedMapOf<String, OmniSearchHitMeta>()

    for (item in items) {
        val folderName = item.folderId?.let { folderNamesById[it] }
        val collectionNames = item.collectionIds.mapNotNull { collectionNamesById[it] }
        val score = if (tokens.isEmpty()) {
            1
        } else {
            scoreVaultItemMatch(item, tokens, fullQueryLower, folderName, collectionNames)
        }
        if (score <= 0) continue

        when (item.lifecycleState) {
            "archived" -> archiveMatches += 1
            "trash", "trashed" -> trashMatches += 1
            else -> allVaultMatches += 1
        }

        val matchesLifecycle = when (activeCategory) {
            VaultCategory.Archived -> item.lifecycleState == "archived"
            VaultCategory.Trash -> item.lifecycleState == "trash" || item.lifecycleState == "trashed"
            else -> item.lifecycleState == "active"
        }
        val matchesCategory = when (activeCategory) {
            VaultCategory.All, VaultCategory.Archived, VaultCategory.Trash -> true
            VaultCategory.Favorites -> item.favorite
            else -> item.kind == activeCategory
        }
        val matchesFav = !favoritesOnly || item.favorite
        val matchesFolder = selectedFolderId == null || item.folderId == selectedFolderId
        val matchesCollection = selectedCollectionId == null || selectedCollectionId in item.collectionIds
        if (!(matchesLifecycle && matchesCategory && matchesFav && matchesFolder && matchesCollection)) continue

        val lastUsed = lastUsedMsById[item.id] ?: 0L
        scoredActiveScope.add(Triple(if (tokens.isEmpty()) 0 else score, lastUsed, item))
        val (field, snippet, redacted) = deriveFallbackMatchReason(item, tokens)
        hitsById[item.id] = OmniSearchHitMeta(
            titleRanges = findHighlightRanges(item.name, tokens),
            subtitleRanges = if (item.reprompt) emptyList() else findHighlightRanges(item.subtitle, tokens),
            matchReasonField = field,
            matchReasonSnippet = snippet,
            matchReasonRedacted = redacted,
            lastUsedMs = lastUsed,
        )
    }

    // Default empty-query: most recently used first (lastUsedMs desc), then favorite, then name
    // Active query: score desc, then most recently used (lastUsedMs desc) tie-breaker
    val sorted = if (tokens.isEmpty()) {
        scoredActiveScope.sortedWith(
            compareByDescending<Triple<Int, Long, VaultItemSummary>> { it.second }
                .thenByDescending { it.third.favorite }
                .thenBy { it.third.name.lowercase(Locale.ROOT) }
                .thenBy { it.third.id },
        )
    } else {
        scoredActiveScope.sortedWith(
            compareByDescending<Triple<Int, Long, VaultItemSummary>> { it.first }
                .thenByDescending { it.second }
                .thenBy { it.third.name.lowercase(Locale.ROOT) }
                .thenBy { it.third.id },
        )
    }.map { it.third }

    return OmniSearchFallbackResult(
        items = sorted,
        hitsById = hitsById,
        buckets = OmniSearchScopeBuckets(
            activeScopeCount = sorted.size,
            allVaultCount = allVaultMatches,
            archiveCount = archiveMatches,
            trashCount = trashMatches,
        ),
    )
}
