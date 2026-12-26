package dev.claviger.android

import com.spina.claviger.generated.SpinaDefaults

import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.graphics.Color as AndroidColor
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.provider.OpenableColumns
import android.provider.Settings
import android.view.WindowManager
import android.view.autofill.AutofillManager
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.lifecycleScope
import androidx.window.layout.FoldingFeature
import androidx.window.layout.WindowInfoTracker
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.lang.ref.WeakReference
import java.util.Locale
import java.util.UUID
import java.util.function.Supplier

/**
 * Adaptive foldable-ready VaultActivity with real Biometric & PIN Session Unlock.
 *
 * - Preserves VaultSession, selection, filters, and dirty edit drafts in VaultViewModel
 *   across fold/unfold/rotation (never locking in Activity.onStop() on config changes).
 * - Locks on true app backgrounding via ProcessLifecycleOwner ON_STOP, and on
 *   edge-triggered Fold-to-Lock transitions (pref_lock_on_fold, default true).
 * - Wraps/unwraps the vault unlock key using BiometricPrompt + AndroidKeyStore AES/GCM
 *   and PBKDF2-SHA256 Local PIN, attaching a real VaultClient.Session on unlock.
 * - Enforces FLAG_SECURE, ClipDescription.EXTRA_IS_SENSITIVE, and 30s clipboard auto-clear.
 */
class VaultActivity : FragmentActivity() {
    companion object {
        private const val PREF_SERVER_URL = "pref_server_url"
        private const val PREF_ACCOUNT_EMAIL = "pref_account_email"
        private const val PREF_LOCAL_VAULT_NAME = "pref_local_vault_name"
        private const val PREF_GEN_PASSPHRASE = "pref_gen_passphrase"
        private const val PREF_GEN_LENGTH = "pref_gen_length"
        private const val PREF_GEN_WORDS = "pref_gen_words"
        private const val PREF_GEN_UPPER = "pref_gen_upper"
        private const val PREF_GEN_LOWER = "pref_gen_lower"
        private const val PREF_GEN_DIGITS = "pref_gen_digits"
        private const val PREF_GEN_SYMBOLS = "pref_gen_symbols"
        private const val PREF_GEN_AVOID_AMBIGUOUS = "pref_gen_avoid_ambiguous"
        private const val PREF_GEN_SEPARATOR = "pref_gen_separator"
        private const val PREF_GEN_CAPITALIZE = "pref_gen_capitalize"
        private const val LOCAL_VAULT_MAX_BYTES = LocalVaultImport.MAX_LOCAL_VAULT_BYTES
        private const val IMPORT_MAX_BYTES = 64 * 1024 * 1024

        private val CARD_FIELD_IDS = setOf(
            "cardholder", "cardholdername", "brand", "number", "expmonth", "expyear", "expiry", "code", "cvv",
        )
        private val IDENTITY_FIELD_IDS = setOf(
            "title", "firstname", "middlename", "lastname", "company", "email", "phone",
            "address1", "address2", "address3", "city", "state", "postalcode", "country",
            "ssn", "passportnumber", "licensenumber",
        )
        private val SSH_KEY_FIELD_IDS = setOf(
            "publickey", "privatekey", "keyfingerprint", "fingerprint",
        )
        private val SENSITIVE_FIELD_IDS = setOf(
            "number", "code", "cvv", "ssn", "passportnumber", "licensenumber", "privatekey",
        )
    }

    private var pendingDecryptedExportBytes: ByteArray? = null
    private var pendingDecryptedExportEpoch: Long = -1L
    private var pendingEmergencyKitPdfBytes: ByteArray? = null
    private var pendingEmergencyKitExportEpoch: Long = -1L
    private var pendingAttachmentUploadItemId: String? = null
    private var pendingAttachmentUploadProof: String = ""

    private data class PendingAttachmentExport(
        val itemId: String,
        val attachment: VaultAttachmentSummary,
        val proof: String = "",
    )

    private data class LocalMutationOutcome(
        val vault: JSONObject,
        val revision: Long,
    )

    private data class MutationRefreshResult(
        val projection: ParsedVaultProjection,
        val contentVersion: Long,
        val syncedLocalVaultRevision: Long?,
    )

    private val viewModel: VaultViewModel by viewModels()
    private lateinit var biometricUnlock: BiometricVaultUnlock
    private lateinit var pinUnlock: PinVaultUnlock
    private lateinit var vaultStore: VaultStore
    private lateinit var clipboardAutoClear: ClipboardAutoClearManager
    private lateinit var appPrefs: SharedPreferences
    private val vaultClient = VaultClient(null)
    private var pendingAttachmentExport: PendingAttachmentExport? = null
    private var debugFixtureMode by mutableStateOf(false)
    private var debugDarkTheme by mutableStateOf<Boolean?>(null)
    private var debugRouteDirective by mutableStateOf<DebugRouteDirective?>(null)
    private var debugSyncConflict by mutableStateOf<DebugSyncConflictPreview?>(null)
    private var debugAutofillPreview by mutableStateOf<DebugAutofillPreview?>(null)

    private fun updateSecureFlag(intent: Intent?) {
        val disableForDebugFixture = BuildConfig.DEBUG && DebugRouteSupport.isFixtureIntent(intent)
        if (disableForDebugFixture) {
            window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    private fun applyDebugRouteIfPresent(intent: Intent?): Boolean {
        if (!BuildConfig.DEBUG) return false
        val directive = DebugRouteSupport.parseRouteIntent(intent) ?: return false
        applyDebugRouteDirective(directive)
        return true
    }

    private fun applyDebugRouteDirective(directive: DebugRouteDirective) {
        if (!BuildConfig.DEBUG) return
        val tokens = DebugRouteSupport.fixtureTokens(directive.fixture)
        val isEmpty = "empty" in tokens
        val items = DebugRouteSupport.syntheticItems(empty = isEmpty)
        val folders = DebugRouteSupport.syntheticFolders()
        debugFixtureMode = true
        debugDarkTheme = directive.darkThemeOverride
        debugRouteDirective = directive
        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)

        when (directive.route) {
            ClavigerRoute.Locked -> {
                debugSyncConflict = null
                debugAutofillPreview = null
                viewModel.applyDebugFixtureState(
                    unlocked = false,
                    items = emptyList(),
                    folders = emptyList(),
                    statusMessage = "Debug fixture: locked",
                )
            }
            ClavigerRoute.Vault,
            ClavigerRoute.ItemDetail,
            ClavigerRoute.Generator,
            ClavigerRoute.Settings,
            -> {
                debugSyncConflict = null
                debugAutofillPreview = null
                viewModel.applyDebugFixtureState(
                    unlocked = true,
                    items = items,
                    folders = folders,
                    selectedItemId = directive.itemId ?: items.firstOrNull()?.id,
                )
            }
            ClavigerRoute.SyncConflict -> {
                debugAutofillPreview = null
                debugSyncConflict = DebugRouteSupport.syntheticConflictPreview()
                viewModel.applyDebugFixtureState(
                    unlocked = true,
                    items = items,
                    folders = folders,
                    selectedItemId = items.firstOrNull()?.id,
                )
            }
            ClavigerRoute.Autofill -> {
                debugSyncConflict = null
                debugAutofillPreview = DebugRouteSupport.syntheticAutofillPreview(directive.fixture)
                viewModel.applyDebugFixtureState(
                    unlocked = "locked" !in tokens,
                    items = if ("locked" in tokens) emptyList() else items,
                    folders = if ("locked" in tokens) emptyList() else folders,
                )
            }
        }
    }

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(AppLocaleManager.wrapContext(newBase))
    }

    private fun saveSnapshotIfCurrent(epoch: Long, snapshot: JSONObject): Boolean {
        check(!VaultClient.isLocalOrigin(snapshot.optString("server")))
        return synchronized(VaultStore::class.java) {
            if (viewModel.isSessionEpochCurrent(epoch)) {
                vaultStore.save(snapshot)
                true
            } else {
                false
            }
        }
    }

    private val openLocalVaultLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            importLocalVaultFile(uri)
        }
    }

    private val createLocalVaultLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri ->
        val sealed = viewModel.takeLocalVaultCreation()
        when {
            uri == null -> {
                sealed?.fill(0)
                viewModel.setAuthenticating(false)
            }
            sealed == null -> viewModel.setAuthenticating(false, getString(R.string.status_local_vault_create_interrupted))
            else -> saveNewLocalVault(uri, sealed)
        }
    }

    private val openKeyfileLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            importLocalKeyfile(uri)
        }
    }

    private val saveAttachmentLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri ->
        val pending = pendingAttachmentExport
        pendingAttachmentExport = null
        if (uri != null && pending != null) {
            exportAttachmentToUri(pending, uri)
        }
    }

    private val qrScannerLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val rawUri = result.data?.getStringExtra(QrScannerActivity.EXTRA_OTP_URI)
        val outcome = parseQrScanActivityResult(
            resultCode = result.resultCode,
            okResultCode = android.app.Activity.RESULT_OK,
            canceledResultCode = android.app.Activity.RESULT_CANCELED,
            rawOtpExtra = rawUri,
        )
        viewModel.onQrScanResult(outcome)
    }

    private val exportLocalVaultLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream"),
    ) { uri ->
        val sealed = viewModel.takeLocalVaultExport()
        if (uri != null) {
            if (sealed != null) {
                saveLocalVaultExport(uri, sealed)
            } else {
                viewModel.setStatusMessage(getString(R.string.status_local_vault_export_interrupted))
            }
        } else {
            sealed?.fill(0)
        }
    }

    private val importVaultDataLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            loadVaultImportFile(uri)
        }
    }

    private val exportDecryptedJsonLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/json"),
    ) { uri ->
        val payload = pendingDecryptedExportBytes
        val exportEpoch = pendingDecryptedExportEpoch
        pendingDecryptedExportBytes = null
        pendingDecryptedExportEpoch = -1L
        if (uri != null && payload != null && viewModel.isSessionEpochCurrent(exportEpoch)) {
            saveGenericExportBytes(uri, payload, getString(R.string.status_export_decrypted_done))
        } else {
            payload?.fill(0)
            if (uri != null && payload != null) {
                viewModel.setStatusMessage(getString(R.string.status_local_vault_export_interrupted))
            }
        }
    }

    private val exportEmergencyKitPdfLauncher = registerForActivityResult(
        ActivityResultContracts.CreateDocument("application/pdf"),
    ) { uri ->
        val payload = pendingEmergencyKitPdfBytes
        val exportEpoch = pendingEmergencyKitExportEpoch
        pendingEmergencyKitPdfBytes = null
        pendingEmergencyKitExportEpoch = -1L
        if (uri != null && payload != null && viewModel.isSessionEpochCurrent(exportEpoch)) {
            saveGenericExportBytes(uri, payload, getString(R.string.status_export_emergency_kit_done))
        } else {
            payload?.fill(0)
            if (uri != null && payload != null) {
                viewModel.setStatusMessage(getString(R.string.status_local_vault_export_interrupted))
            }
        }
    }

    private val uploadAttachmentPickerLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        val itemId = pendingAttachmentUploadItemId
        val proof = pendingAttachmentUploadProof
        pendingAttachmentUploadItemId = null
        pendingAttachmentUploadProof = ""
        if (uri != null && !itemId.isNullOrBlank()) {
            performAttachmentUpload(itemId, uri, proof)
        }
    }

    private fun launchQrScanner() {
        try {
            qrScannerLauncher.launch(Intent(this, QrScannerActivity::class.java))
        } catch (_: android.content.ActivityNotFoundException) {
            viewModel.setStatusMessage(getString(R.string.status_qr_unavailable))
        } catch (_: SecurityException) {
            viewModel.setStatusMessage(getString(R.string.status_camera_denied))
        }
    }

    private val vaultMutationLock = Any()

    private val processObserver = object : DefaultLifecycleObserver {
        override fun onStart(owner: LifecycleOwner) {
            viewModel.onAppForegrounded()
        }

        override fun onStop(owner: LifecycleOwner) {
            viewModel.onAppBackgrounded()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Always enforce FLAG_SECURE by default; only BuildConfig.DEBUG fixture intents clear it.
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        updateSecureFlag(intent)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            val sessionOwner = WeakReference(viewModel)
            CredentialPromptActivity.unlockedVault = Supplier {
                sessionOwner.get()?.clientSessionForCredentialPrompt()
            }
        }

        biometricUnlock = BiometricVaultUnlock(this)
        pinUnlock = PinVaultUnlock(SharedPreferencesPinStorage(this))
        vaultStore = VaultStore(this)
        clipboardAutoClear = ClipboardAutoClearManager.getInstance(applicationContext)

        val prefs = getSharedPreferences("claviger_prefs", Context.MODE_PRIVATE)
        appPrefs = prefs
        val lockOnFold = prefs.getBoolean(VaultViewModel.PREF_LOCK_ON_FOLD, SpinaDefaults.LOCK_ON_FOLD)
        val autoLockTimeoutSec = prefs.getInt(
            VaultViewModel.PREF_AUTO_LOCK_TIMEOUT_SEC,
            VaultViewModel.DEFAULT_AUTO_LOCK_TIMEOUT_SEC,
        )
        val clipboardClearSec = prefs.getInt(
            VaultViewModel.PREF_CLIPBOARD_CLEAR_SEC,
            VaultViewModel.DEFAULT_CLIPBOARD_CLEAR_SEC,
        )
        viewModel.setLockOnFold(lockOnFold)
        viewModel.setAutoLockTimeoutSeconds(autoLockTimeoutSec)
        viewModel.setClipboardClearSeconds(clipboardClearSec)
        viewModel.setAuthDefaults(
            serverUrl = prefs.getString(PREF_SERVER_URL, "") ?: "",
            email = prefs.getString(PREF_ACCOUNT_EMAIL, "") ?: "",
            hasCachedVault = vaultStore.hasSnapshot(),
        )
        viewModel.setLocalVaultName(prefs.getString(PREF_LOCAL_VAULT_NAME, null))
        viewModel.updateGeneratorOptions(loadGeneratorOptions(prefs))
        refreshAutofillStatus()
        viewModel.setBiometricAvailability(biometricUnlock.isBiometricAvailable())
        viewModel.setBiometricEnabled(
            prefs.getBoolean(BiometricVaultUnlock.PREF_BIOMETRIC_ENABLED, false) &&
                biometricUnlock.hasEnrolledWrappedKey(),
        )
        viewModel.setPinState(
            enabled = pinUnlock.isEnrolled(),
            length = pinUnlock.pinLength(),
            failedAttempts = pinUnlock.failedAttempts(),
        )
        val clipboardManager = clipboardAutoClear
        viewModel.setClipboardClearCallback { clipboardManager.clearIfOwned() }

        ProcessLifecycleOwner.get().lifecycle.addObserver(processObserver)

        if (BuildConfig.DEBUG) {
            applyDebugRouteIfPresent(intent)
        }

        val windowInfoFlow = WindowInfoTracker.getOrCreate(this).windowLayoutInfo(this)

        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.auto(AndroidColor.TRANSPARENT, AndroidColor.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.auto(AndroidColor.TRANSPARENT, AndroidColor.TRANSPARENT),
        )

        setContent {
            val effectiveDarkTheme = if (BuildConfig.DEBUG) {
                debugDarkTheme ?: isSystemInDarkTheme()
            } else {
                isSystemInDarkTheme()
            }
            ClavigerTheme(darkTheme = effectiveDarkTheme) {
                val uiState by viewModel.uiState.collectAsStateWithLifecycle()
                val windowLayoutInfo by windowInfoFlow.collectAsStateWithLifecycle(initialValue = null)
                val foldingFeature = windowLayoutInfo?.displayFeatures
                    ?.filterIsInstance<FoldingFeature>()
                    ?.firstOrNull()

                var biometricAutoPromptedForLock by remember { mutableStateOf(false) }
                LaunchedEffect(
                    uiState.unlocked,
                    uiState.biometricAvailable,
                    uiState.effectiveBiometricEnabled,
                    uiState.hasCachedVault,
                    uiState.hasPendingLocalVault,
                ) {
                    if (uiState.unlocked) {
                        biometricAutoPromptedForLock = false
                    } else if (!(BuildConfig.DEBUG && debugFixtureMode) &&
                        !biometricAutoPromptedForLock &&
                        uiState.biometricAvailable &&
                        uiState.effectiveBiometricEnabled &&
                        uiState.hasCachedVault &&
                        !uiState.isAuthenticating
                    ) {
                        biometricAutoPromptedForLock = true
                        triggerBiometricUnlock(prefs)
                    }
                }

                AdaptiveVaultScreen(
                    uiState = uiState,
                    foldingFeature = foldingFeature,
                    onPostureChanged = viewModel::onPostureChanged,
                    onUnlock = { credentials ->
                        if (BuildConfig.DEBUG && debugFixtureMode) {
                            applyDebugRouteDirective(
                                DebugRouteDirective(
                                    route = ClavigerRoute.Vault,
                                    fixture = "populated",
                                    darkThemeOverride = debugDarkTheme,
                                    seq = (debugRouteDirective?.seq ?: 0L) + 1L,
                                ),
                            )
                        } else {
                            authenticateAndUnlock(credentials, prefs)
                        }
                    },
                    onOpenLocalVault = {
                        openLocalVaultLauncher.launch(arrayOf("*/*"))
                    },
                    onCreateLocalVault = ::createLocalVault,
                    onClearPendingLocalVault = viewModel::clearPendingLocalVault,
                    onClearAuthError = viewModel::clearAuthError,
                    onUnlockWithBiometrics = {
                        if (viewModel.pendingLocalVault() != null) {
                            viewModel.setStatusMessage("Enter your master password to unlock the selected local vault.")
                        } else {
                            triggerBiometricUnlock(prefs)
                        }
                    },
                    onUnlockWithPin = { enteredPin ->
                        if (viewModel.pendingLocalVault() != null) {
                            viewModel.setStatusMessage("Enter your master password to unlock the selected local vault.")
                            return@AdaptiveVaultScreen
                        }
                        when (val result = pinUnlock.unlockWithPin(enteredPin)) {
                            is PinUnlockResult.Success -> {
                                viewModel.setPinState(
                                    enabled = pinUnlock.isEnrolled(),
                                    length = pinUnlock.pinLength(),
                                    failedAttempts = 0,
                                )
                                if (result.unlockKey.isEmpty()) {
                                    viewModel.setAuthenticating(false, "Unwrapped PIN key is empty")
                                } else {
                                    unlockWithCachedKey(result.unlockKey, prefs, "PIN")
                                }
                            }
                            is PinUnlockResult.InvalidPin -> {
                                viewModel.setPinState(
                                    enabled = pinUnlock.isEnrolled(),
                                    length = pinUnlock.pinLength(),
                                    failedAttempts = pinUnlock.failedAttempts(),
                                )
                                viewModel.setStatusMessage(
                                    resources.getQuantityString(
                                        R.plurals.pin_attempts_remaining,
                                        result.remainingAttempts,
                                        result.remainingAttempts,
                                    ),
                                )
                            }
                            PinUnlockResult.WipedRequireMasterPassword -> {
                                viewModel.setPinState(
                                    enabled = false,
                                    length = pinUnlock.pinLength(),
                                    failedAttempts = 0,
                                )
                                viewModel.setStatusMessage(getString(R.string.status_pin_wiped))
                            }
                            PinUnlockResult.NotEnrolled -> {
                                viewModel.setPinState(false, pinUnlock.pinLength(), 0)
                                viewModel.setStatusMessage(getString(R.string.status_pin_not_enrolled))
                            }
                        }
                    },
                    onLock = { viewModel.lock("Locked by user") },
                    onQueryChange = viewModel::updateQuery,
                    onSelectCategory = viewModel::selectCategory,
                    onSelectItem = viewModel::selectItem,
                    onCopySecret = { label, value -> copySensitive(label, value) },
                    onClearCopiedToast = viewModel::clearCopiedToast,
                    onRevealSecret = viewModel::revealSecret,
                    onHideSecrets = viewModel::clearRevealedSecrets,
                    onRequestReprompt = viewModel::requestReprompt,
                    onSubmitReprompt = { password ->
                        val pending = viewModel.uiState.value.pendingReprompt ?: return@AdaptiveVaultScreen
                        verifyRepromptAndExecute(password, pending)
                    },
                    onDismissReprompt = viewModel::dismissReprompt,
                    onOpenUri = { rawUri -> openExternalUri(rawUri) },
                    onToggleLockOnFold = { enabled ->
                        prefs.edit().putBoolean(VaultViewModel.PREF_LOCK_ON_FOLD, enabled).apply()
                        viewModel.setLockOnFold(enabled)
                    },
                    onSelectAutoLockTimeoutSeconds = { seconds ->
                        prefs.edit().putInt(VaultViewModel.PREF_AUTO_LOCK_TIMEOUT_SEC, seconds).apply()
                        viewModel.setAutoLockTimeoutSeconds(seconds)
                    },
                    onSelectClipboardClearSeconds = { seconds ->
                        prefs.edit().putInt(VaultViewModel.PREF_CLIPBOARD_CLEAR_SEC, seconds).apply()
                        viewModel.setClipboardClearSeconds(seconds)
                    },
                    onSignOut = { signOut(prefs) },
                    onSelectFolder = viewModel::selectFolder,
                    onSelectCollection = viewModel::selectCollection,
                    onToggleFavorite = { item -> toggleFavorite(item) },
                    onToggleBiometricUnlock = { enabled ->
                        if (viewModel.uiState.value.keyfileReadOnly) {
                            viewModel.setStatusMessage(getString(R.string.local_vault_keyfile_read_only))
                            return@AdaptiveVaultScreen
                        }
                        if (enabled) {
                            val keyMaterial = viewModel.exportUnlockKeyCopy()
                            if (keyMaterial == null) {
                                viewModel.setStatusMessage("Unlock vault with master password before enabling biometrics")
                            } else {
                                biometricUnlock.enrollUnlockKey(
                                    activity = this,
                                    unlockKey = keyMaterial,
                                    onSuccess = {
                                        keyMaterial.fill(0)
                                        prefs.edit().putBoolean(BiometricVaultUnlock.PREF_BIOMETRIC_ENABLED, true).apply()
                                        viewModel.setBiometricEnabled(true)
                                        viewModel.setStatusMessage(getString(R.string.status_biometric_enabled))
                                    },
                                    onError = { message ->
                                        keyMaterial.fill(0)
                                        viewModel.setStatusMessage(message)
                                    },
                                )
                            }
                        } else {
                            biometricUnlock.clearEnrolledKey()
                            prefs.edit().putBoolean(BiometricVaultUnlock.PREF_BIOMETRIC_ENABLED, false).apply()
                            viewModel.setBiometricEnabled(false)
                        }
                    },
                    onTogglePinUnlock = { enabled, pin, selectedPinLength ->
                        if (viewModel.uiState.value.keyfileReadOnly) {
                            viewModel.setStatusMessage(getString(R.string.local_vault_keyfile_read_only))
                            return@AdaptiveVaultScreen
                        }
                        if (enabled) {
                            val keyMaterial = viewModel.exportUnlockKeyCopy()
                            if (keyMaterial == null) {
                                viewModel.setStatusMessage("Unlock vault with master password before enabling Local PIN")
                            } else {
                                try {
                                    pinUnlock.enrollPin(pin, selectedPinLength, keyMaterial)
                                    viewModel.setPinState(true, pinUnlock.pinLength(), 0)
                                } catch (e: IllegalArgumentException) {
                                    viewModel.setStatusMessage(e.message ?: "Invalid PIN")
                                } finally {
                                    keyMaterial.fill(0)
                                }
                            }
                        } else {
                            pinUnlock.wipePin()
                            viewModel.setPinState(false, pinUnlock.pinLength(), 0)
                        }
                    },
                    onOpenExtraPane = viewModel::openExtraPane,
                    onSyncVault = { syncVault() },
                    onOpenCreateItem = viewModel::openCreateDialog,
                    onCloseCreateItem = viewModel::closeCreateDialog,
                    onSubmitCreateItem = { request -> createVaultItem(request) },
                    onStartEditItem = { item -> viewModel.startEdit(item) },
                    onUpdateEditDraft = viewModel::updateEditDraft,
                    onSaveEditItem = { draft -> saveEditItem(draft) },
                    onCancelEditItem = { viewModel.updateEditDraft(null) },
                    onDeleteItem = { itemId -> deleteVaultItem(itemId, ItemLifecycleAction.Trash) },
                    onArchiveItem = { itemId -> deleteVaultItem(itemId, ItemLifecycleAction.Archive) },
                    onRestoreItem = { itemId -> deleteVaultItem(itemId, ItemLifecycleAction.Restore) },
                    onUnarchiveItem = { itemId -> deleteVaultItem(itemId, ItemLifecycleAction.Unarchive) },
                    onOpenAutofillSettings = { openAutofillSettings() },
                    onDownloadAttachment = { item, attachment -> startAttachmentDownload(item, attachment) },
                    onUploadAttachment = { item, proof -> startAttachmentUpload(item, proof) },
                    onRemoveAttachment = { item, attachment, proof -> performAttachmentRemove(item, attachment, proof) },
                    onUpdateGeneratorOptions = { options ->
                        saveGeneratorOptions(prefs, options)
                        viewModel.updateGeneratorOptions(options)
                    },
                    onRecordGeneratedPassword = viewModel::recordGeneratedPassword,
                    onScanTotpQr = { launchQrScanner() },
                    onCreateFolder = { name -> createVaultFolder(name) },
                    onRenameFolder = { id, newName -> renameVaultFolder(id, newName) },
                    onDeleteFolder = { id -> deleteVaultFolder(id) },
                    onExportLocalVault = { proof -> prepareEncryptedLocalVaultExport(proof) },
                    onExportDecryptedJson = { proof -> prepareDecryptedJsonExport(proof) },
                    onExportEmergencyKitPdf = { prepareEmergencyKitPdfExport() },
                    onRunHibpBreachCheck = { viewModel.runHibpBreachCheck() },
                    onImportVaultData = ::launchVaultDataImportPicker,
                    onEmptyTrash = ::emptyTrash,
                    onEnterSelectionMode = viewModel::enterSelectionMode,
                    onToggleItemSelection = viewModel::toggleItemSelection,
                    onSelectAllVisibleItems = viewModel::selectAllVisibleItems,
                    onClearSelection = viewModel::clearSelection,
                    onBulkMoveFolder = ::bulkMoveItemsToFolder,
                    onChangeImportFormat = { fmt ->
                        viewModel.updateVaultImportFormat(fmt)
                        runVaultImportPreview(fmt)
                    },
                    onToggleImportSkipDuplicates = viewModel::updateVaultImportSkipDuplicates,
                    onDismissImportDialog = viewModel::clearPendingVaultImport,
                    onConfirmImportVaultData = ::commitVaultDataImport,
                    onSelectVault = viewModel::selectVault,
                    selectedLanguageTag = AppLocaleManager.currentPreferredTag(this@VaultActivity),
                    onSelectLanguage = { tag ->
                        AppLocaleManager.applyPreferredTag(this@VaultActivity, tag)
                    },
                    debugFixtureMode = BuildConfig.DEBUG && debugFixtureMode,
                    debugRouteDirective = if (BuildConfig.DEBUG) debugRouteDirective else null,
                    debugSyncConflict = if (BuildConfig.DEBUG) debugSyncConflict else null,
                    debugAutofillPreview = if (BuildConfig.DEBUG) debugAutofillPreview else null,
                    onResolveDebugSyncConflict = {
                        if (BuildConfig.DEBUG && debugFixtureMode) {
                            debugSyncConflict = null
                            applyDebugRouteDirective(
                                DebugRouteDirective(
                                    route = ClavigerRoute.Vault,
                                    fixture = "populated",
                                    darkThemeOverride = debugDarkTheme,
                                    seq = (debugRouteDirective?.seq ?: 0L) + 1L,
                                ),
                            )
                        }
                    },
                    onDismissDebugAutofill = {
                        if (BuildConfig.DEBUG && debugFixtureMode) {
                            debugAutofillPreview = null
                            applyDebugRouteDirective(
                                DebugRouteDirective(
                                    route = ClavigerRoute.Vault,
                                    fixture = "populated",
                                    darkThemeOverride = debugDarkTheme,
                                    seq = (debugRouteDirective?.seq ?: 0L) + 1L,
                                ),
                            )
                        }
                    },
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refreshAutofillStatus()
        clipboardAutoClear.clearPendingOnResume()
        deliverPendingAutofillSaveIfUnlocked()
        refreshLocalVaultFromStoreIfStale()
    }

    private fun refreshLocalVaultFromStoreIfStale() {
        val state = viewModel.uiState.value
        val session = viewModel.activeClientSession() ?: return
        val server = session.snapshot.optString("server", "")
        if (!shouldReloadLocalVaultFromStore(
                unlocked = state.unlocked,
                isMutating = state.isMutating,
                serverOrigin = server,
                requiresKeyfile = LocalVaultImport.requiresKeyfile(session.snapshot),
                syncedRevision = viewModel.syncedLocalVaultRevision(),
                currentStoreRevision = VaultStore.revision(),
            )
        ) {
            return
        }
        val epoch = viewModel.currentSessionEpoch()
        val lockGen = AutofillSessionCache.currentLockGeneration()
        lifecycleScope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    synchronized(vaultMutationLock) {
                        synchronized(VaultStore::class.java) {
                            if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                            val snapshotState = vaultStore.readWithState()
                            val latest = snapshotState.snapshot ?: return@synchronized null
                            if (!LocalVaultTransaction.isSameLocalVault(session.snapshot, latest)) {
                                return@synchronized null
                            }
                            val refreshed = VaultClient.decryptLocalSnapshot(latest, session.key)
                            if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                            session.snapshot.put("sync", latest.getJSONObject("sync"))
                            session.vault = refreshed
                            val parsed = parseVaultProjection(refreshed)
                            val contentVer = AutofillSessionCache.updateIfLockGenerationMatches(lockGen, parsed.items)
                                ?: return@synchronized null
                            MutationRefreshResult(parsed, contentVer, snapshotState.revision)
                        }
                    }
                }
                if (result != null && !viewModel.uiState.value.isMutating) {
                    viewModel.replaceItems(
                        newItems = result.projection.items,
                        statusMessage = null,
                        folders = result.projection.folders,
                        collections = result.projection.collections,
                        expectedEpoch = epoch,
                        expectedContentVersion = result.contentVersion,
                        syncedLocalVaultRevision = result.syncedLocalVaultRevision,
                        clearMutating = false,
                    )
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // Best-effort refresh when resuming after Credential Manager writes.
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        updateSecureFlag(intent)
        if (BuildConfig.DEBUG && applyDebugRouteIfPresent(intent)) {
            return
        }
        deliverPendingAutofillSaveIfUnlocked()
    }

    private fun deliverPendingAutofillSaveIfUnlocked() {
        if (!viewModel.uiState.value.unlocked) return
        val pending = PendingAutofillSaveStore.consume() ?: return
        if (viewModel.uiState.value.keyfileReadOnly) {
            viewModel.setStatusMessage(getString(R.string.local_vault_keyfile_read_only))
            return
        }
        viewModel.openCreateDialogWithPrefill(pending)
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) {
            clipboardAutoClear.clearPendingOnResume()
        }
    }

    override fun onDestroy() {
        ProcessLifecycleOwner.get().lifecycle.removeObserver(processObserver)
        super.onDestroy()
    }

    private fun triggerBiometricUnlock(prefs: SharedPreferences) {
        biometricUnlock.unlockWithBiometrics(
            activity = this,
            onUnlocked = { unwrappedKey ->
                if (unwrappedKey.isEmpty()) {
                    viewModel.setAuthenticating(false, "Unwrapped biometric key is empty")
                } else {
                    unlockWithCachedKey(unwrappedKey, prefs, "Biometric")
                }
            },
            onError = { message ->
                viewModel.setStatusMessage(message)
            },
        )
    }

    private fun refreshAutofillStatus() {
        val enabled = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            runCatching {
                getSystemService(AutofillManager::class.java)?.hasEnabledAutofillServices() == true
            }.getOrDefault(false)
        } else {
            false
        }
        viewModel.setAutofillEnabled(enabled)
    }

    private fun openAutofillSettings() {
        val intent = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE).apply {
                data = Uri.parse("package:$packageName")
            }
        } else {
            Intent(Settings.ACTION_SETTINGS)
        }
        runCatching { startActivity(intent) }.onFailure {
            runCatching { startActivity(Intent(Settings.ACTION_SETTINGS)) }
        }
    }

    private fun loadGeneratorOptions(prefs: SharedPreferences): GeneratorOptions =
        GeneratorOptions(
            passphraseMode = prefs.getBoolean(PREF_GEN_PASSPHRASE, false),
            length = prefs.getInt(PREF_GEN_LENGTH, 20).coerceIn(8, 64),
            wordCount = prefs.getInt(PREF_GEN_WORDS, 6).coerceIn(4, 12),
            useUpper = prefs.getBoolean(PREF_GEN_UPPER, true),
            useLower = prefs.getBoolean(PREF_GEN_LOWER, true),
            useDigits = prefs.getBoolean(PREF_GEN_DIGITS, true),
            useSymbols = prefs.getBoolean(PREF_GEN_SYMBOLS, true),
            avoidAmbiguous = prefs.getBoolean(PREF_GEN_AVOID_AMBIGUOUS, false),
            passphraseSeparator = prefs.getString(PREF_GEN_SEPARATOR, "-") ?: "-",
            passphraseCapitalize = prefs.getBoolean(PREF_GEN_CAPITALIZE, false),
        )

    private fun saveGeneratorOptions(prefs: SharedPreferences, options: GeneratorOptions) {
        prefs.edit()
            .putBoolean(PREF_GEN_PASSPHRASE, options.passphraseMode)
            .putInt(PREF_GEN_LENGTH, options.length)
            .putInt(PREF_GEN_WORDS, options.wordCount)
            .putBoolean(PREF_GEN_UPPER, options.useUpper)
            .putBoolean(PREF_GEN_LOWER, options.useLower)
            .putBoolean(PREF_GEN_DIGITS, options.useDigits)
            .putBoolean(PREF_GEN_SYMBOLS, options.useSymbols)
            .putBoolean(PREF_GEN_AVOID_AMBIGUOUS, options.avoidAmbiguous)
            .putString(PREF_GEN_SEPARATOR, options.passphraseSeparator)
            .putBoolean(PREF_GEN_CAPITALIZE, options.passphraseCapitalize)
            .apply()
    }

    private fun createLocalVault(masterPassword: String) {
        val state = viewModel.uiState.value
        // Creating a new vault must not silently replace an existing cached vault.
        if (state.unlocked || state.isAuthenticating || state.effectiveHasCachedVault || vaultStore.hasSnapshot()) return
        viewModel.setAuthenticating(true)
        viewModel.setStatusMessage(getString(R.string.status_local_vault_preparing))
        lifecycleScope.launch {
            try {
                val sealed = withContext(Dispatchers.Default) {
                    LocalVaultCreate.createEncryptedBytes(masterPassword)
                }
                viewModel.prepareLocalVaultCreation(sealed)
                viewModel.setStatusMessage(null)
                createLocalVaultLauncher.launch(LocalVaultCreate.DEFAULT_FILE_NAME)
            } catch (e: CancellationException) {
                viewModel.clearPendingLocalVaultCreation()
                viewModel.setStatusMessage(null)
                viewModel.setAuthenticating(false)
                throw e
            } catch (_: Exception) {
                viewModel.clearPendingLocalVaultCreation()
                viewModel.setStatusMessage(null)
                viewModel.setAuthenticating(false, getString(R.string.status_local_vault_prepare_failed))
            }
        }
    }

    private fun saveNewLocalVault(uri: Uri, sealed: ByteArray) {
        lifecycleScope.launch {
            try {
                val loaded = withContext(Dispatchers.IO) {
                    requireEmptyNewVaultDocument(
                        reportedSize = resolveDocumentSize(uri),
                        peekFirstByte = { contentResolver.openInputStream(uri)?.use { it.read() } },
                    )
                    val displayName = resolveDocumentName(uri) ?: LocalVaultCreate.DEFAULT_FILE_NAME
                    val vault = LocalVaultImport.parseAndValidate(sealed, displayName)
                    writeSealedVaultDocument(uri, sealed)
                    vault
                }
                viewModel.stagePendingLocalVault(loaded)
                viewModel.setAuthenticating(false)
                viewModel.setStatusMessage(getString(R.string.status_local_vault_created, loaded.fileName))
            } catch (e: CancellationException) {
                viewModel.setAuthenticating(false)
                throw e
            } catch (_: ExistingLocalVaultFileException) {
                viewModel.setAuthenticating(false, getString(R.string.local_vault_exists))
            } catch (_: Exception) {
                viewModel.setAuthenticating(false, getString(R.string.status_local_vault_save_failed))
            } finally {
                sealed.fill(0)
            }
        }
    }

    private fun importLocalVaultFile(uri: Uri) {
        viewModel.setAuthenticating(true, error = null)
        lifecycleScope.launch {
            try {
                val loaded = withContext(Dispatchers.IO) {
                    val displayName = resolveDocumentName(uri) ?: "vault-backup.dat"
                    val rawBytes = contentResolver.openInputStream(uri)?.use { stream ->
                        LocalVaultImport.readBoundedBytes(stream, LOCAL_VAULT_MAX_BYTES)
                    } ?: throw IllegalStateException("Unable to open the selected local vault file.")
                    LocalVaultImport.parseAndValidate(
                        rawBytes = rawBytes,
                        displayName = displayName,
                        maxBytes = LOCAL_VAULT_MAX_BYTES,
                    )
                }
                viewModel.stagePendingLocalVault(loaded)
                viewModel.setAuthenticating(false, error = null)
                if (loaded.requiresKeyfile) {
                    viewModel.setStatusMessage(
                        "Loaded ${loaded.fileName}. Select its .clavigerkey file to continue.",
                    )
                    openKeyfileLauncher.launch(arrayOf("*/*"))
                } else {
                    viewModel.setStatusMessage(
                        "Loaded ${loaded.fileName} (device-local). Enter your master password to unlock.",
                    )
                }
            } catch (e: Exception) {
                viewModel.setAuthenticating(
                    authenticating = false,
                    error = e.message?.takeIf { it.isNotBlank() }
                        ?: "Unable to load local vault file.",
                )
            }
        }
    }

    private fun importLocalKeyfile(uri: Uri) {
        lifecycleScope.launch {
            try {
                val (fileName, bytes) = withContext(Dispatchers.IO) {
                    val name = resolveDocumentName(uri) ?: "vault.clavigerkey"
                    val raw = contentResolver.openInputStream(uri)?.use { stream ->
                        LocalVaultImport.readBoundedBytes(stream, 1024 * 1024)
                    } ?: throw IllegalStateException("Unable to open the selected keyfile.")
                    if (raw.isEmpty()) {
                        throw IllegalArgumentException("The selected keyfile is empty.")
                    }
                    name to raw
                }
                viewModel.attachPendingLocalKeyfile(fileName, bytes)
            } catch (e: Exception) {
                viewModel.setAuthenticating(
                    authenticating = false,
                    error = e.message?.takeIf { it.isNotBlank() } ?: "Unable to load keyfile.",
                )
            }
        }
    }

    private fun resolveDocumentName(uri: Uri): String? {
        return runCatching {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) cursor.getString(idx) else null
                } else {
                    null
                }
            }
        }.getOrNull() ?: uri.lastPathSegment
    }

    private fun startAttachmentDownload(
        item: VaultItemSummary,
        attachment: VaultAttachmentSummary,
        verifiedProof: String = "",
    ) {
        if (item.reprompt && verifiedProof.isEmpty()) {
            viewModel.requestReprompt(
                PendingRepromptRequest(
                    itemId = item.id,
                    itemName = item.name,
                    action = RepromptActionKind.DownloadAttachment,
                    fieldKey = attachment.id,
                    fieldLabel = attachment.fileName,
                    fieldValue = attachment.sizeName,
                ),
            )
            return
        }
        pendingAttachmentExport = PendingAttachmentExport(
            itemId = item.id,
            attachment = attachment,
            proof = verifiedProof,
        )
        saveAttachmentLauncher.launch(attachment.fileName.ifBlank { "attachment.bin" })
    }

    private fun exportAttachmentToUri(pending: PendingAttachmentExport, destination: Uri) {
        val session = viewModel.activeClientSession()
        if (session == null) {
            viewModel.setStatusMessage("Unlock your vault before downloading attachments.")
            return
        }
        lifecycleScope.launch {
            val unlockKey = if (pending.proof.isEmpty()) viewModel.exportUnlockKeyCopy() else null
            try {
                val proof = pending.proof.ifEmpty { unlockKey?.let { String(it, Charsets.UTF_8) } ?: "" }
                withContext(Dispatchers.IO) {
                    val uuid = UUID.fromString(pending.itemId)
                    val bytes = vaultClient.downloadAttachment(
                        session,
                        uuid,
                        pending.attachment.id,
                        proof,
                    ) { viewModel.hasActiveSession() }
                    contentResolver.openOutputStream(destination)?.use { out ->
                        out.write(bytes)
                    } ?: throw IllegalStateException("Unable to open destination file.")
                }
                viewModel.setStatusMessage("Saved ${pending.attachment.fileName}")
            } catch (e: Exception) {
                viewModel.setStatusMessage(
                    e.message?.takeIf { it.isNotBlank() } ?: "Unable to download attachment.",
                )
            } finally {
                unlockKey?.fill(0)
            }
        }
    }

    private data class ParsedVaultProjection(
        val items: List<VaultItemSummary>,
        val folders: List<VaultFolderSummary>,
        val collections: List<VaultCollectionSummary>,
    )

    private data class UnlockedSessionLoad(
        val session: VaultClient.Session,
        val projection: ParsedVaultProjection,
        val server: String,
        val email: String,
        val syncedLocalVaultRevision: Long,
    )

    private fun unlockWithCachedKey(
        unwrappedKey: ByteArray,
        prefs: SharedPreferences,
        sourceLabel: String,
    ) {
        if (viewModel.pendingLocalVault() != null) {
            unwrappedKey.fill(0)
            viewModel.setStatusMessage("Enter your master password to unlock the selected local vault.")
            return
        }
        if (viewModel.uiState.value.isAuthenticating) {
            unwrappedKey.fill(0)
            return
        }
        val method = if (sourceLabel.equals("Biometric", ignoreCase = true)) {
            UnlockMethod.Biometric
        } else {
            UnlockMethod.Pin
        }
        viewModel.setAuthenticating(true, error = null)
        lifecycleScope.launch {
            try {
                val loaded = withContext(Dispatchers.IO) {
                    val snapshotState = vaultStore.readWithState()
                    val cached = snapshotState.snapshot
                        ?: throw IllegalStateException("No cached vault found. Sign in with your master password first.")
                    val password = String(unwrappedKey, Charsets.UTF_8)
                    val session = vaultClient.unlock(cached, password)
                    val server = session.snapshot.optString("server", "")
                    val email = session.snapshot.optString("email", "")
                    val projection = parseVaultProjection(session.vault)
                    val localRev = if (
                        VaultClient.isLocalOrigin(server) && !LocalVaultImport.requiresKeyfile(session.snapshot)
                    ) snapshotState.revision else -1L
                    UnlockedSessionLoad(session, projection, server, email, localRev)
                }
                prefs.edit()
                    .putString(PREF_SERVER_URL, loaded.server)
                    .putString(PREF_ACCOUNT_EMAIL, loaded.email)
                    .apply()
                viewModel.setAuthDefaults(
                    serverUrl = loaded.server,
                    email = loaded.email,
                    hasCachedVault = true,
                )
                viewModel.attachSession(
                    newSession = loaded.session,
                    initialItems = loaded.projection.items,
                    unlockKey = unwrappedKey,
                    unlockMethod = method,
                    folders = loaded.projection.folders,
                    collections = loaded.projection.collections,
                    syncedLocalVaultRevision = loaded.syncedLocalVaultRevision,
                )
            } catch (e: Exception) {
                viewModel.setAuthenticating(
                    authenticating = false,
                    error = e.message?.takeIf { it.isNotBlank() }
                        ?: "$sourceLabel unlock failed. Enter your master password to unlock.",
                )
            } finally {
                unwrappedKey.fill(0)
            }
        }
    }

    private fun authenticateAndUnlock(
        credentials: AuthCredentials,
        prefs: SharedPreferences,
    ) {
        if (viewModel.uiState.value.isAuthenticating) return
        val preflightPending = viewModel.pendingLocalVault()
        if (shouldUnlockPendingLocalVault(preflightPending, credentials) &&
            preflightPending != null &&
            preflightPending.requiresKeyfile &&
            preflightPending.keyfileBytes == null
        ) {
            viewModel.setStatusMessage("Select this vault's .clavigerkey file to unlock.")
            openKeyfileLauncher.launch(arrayOf("*/*"))
            return
        }
        viewModel.setAuthenticating(true, error = null)
        lifecycleScope.launch {
            val unlockKey = credentials.masterPassword.toByteArray(Charsets.UTF_8)
            try {
                val pending = viewModel.pendingLocalVault()
                val usePendingLocal = shouldUnlockPendingLocalVault(pending, credentials)
                val loaded = withContext(Dispatchers.IO) {
                    val cachedState = if (!usePendingLocal) vaultStore.readWithState() else null
                    val cached = cachedState?.snapshot
                    val cachedRevision = cachedState?.revision ?: -1L
                    val useCached = cached != null &&
                        (credentials.serverUrl.isBlank() ||
                            cached.optString("server").equals(credentials.serverUrl, ignoreCase = true)) &&
                        (credentials.email.isBlank() ||
                            cached.optString("email").equals(credentials.email, ignoreCase = true))

                    val (session, localRev) = when {
                        usePendingLocal -> {
                            val localPending = requireNotNull(pending)
                            val resolvedSnapshot = if (localPending.encryptedEnvelope != null) {
                                if (localPending.requiresKeyfile && localPending.keyfileBytes == null) {
                                    throw IllegalStateException("Select this vault's .clavigerkey file before unlocking.")
                                }
                                val decrypted = LocalVaultImport.decryptEnvelope(
                                    envelope = localPending.encryptedEnvelope,
                                    masterPassword = credentials.masterPassword,
                                    keyfileData = localPending.keyfileBytes,
                                )
                                decrypted.use {
                                    LocalVaultImport.buildSnapshotFromDecryptedEnvelope(
                                        decrypted = it,
                                        serverOrigin = localPending.server,
                                    )
                                }
                            } else {
                                requireNotNull(localPending.snapshot)
                            }
                            val unlocked = vaultClient.unlock(resolvedSnapshot, credentials.masterPassword)
                            // Fail closed on unreadable VaultStore snapshots, and require explicit Sign Out
                            // before replacing or clearing any active local:// vault on this device.
                            try {
                                synchronized(VaultStore::class.java) {
                                    val existingState = vaultStore.readWithState()
                                    val plan = resolveLocalImportForDevice(existingState.snapshot, resolvedSnapshot)
                                    when {
                                        plan.requireSignOut -> {
                                            throw IllegalStateException(
                                                "Unlock and sign out of the current local vault in Settings before opening another vault.",
                                            )
                                        }
                                        plan.clearStore -> {
                                            vaultStore.clear()
                                            unlocked to -1L
                                        }
                                        else -> {
                                            val savedRevision = vaultStore.saveAndReturnRevision(plan.snapshot)
                                            unlocked to savedRevision
                                        }
                                    }
                                }
                            } catch (e: Exception) {
                                unlocked.close()
                                throw e
                            }
                        }
                        credentials.cachedOnly -> {
                            val snapshot = cached
                                ?: throw IllegalStateException("Cached vault is unavailable. Switch account to sign in.")
                            val unlocked = vaultClient.unlock(snapshot, credentials.masterPassword)
                            val rev = if (
                                VaultClient.isLocalOrigin(unlocked.snapshot.optString("server", "")) &&
                                !LocalVaultImport.requiresKeyfile(unlocked.snapshot)
                            ) cachedRevision else -1L
                            unlocked to rev
                        }
                        useCached -> {
                            val unlocked = vaultClient.unlock(cached, credentials.masterPassword)
                            val rev = if (
                                VaultClient.isLocalOrigin(unlocked.snapshot.optString("server", "")) &&
                                !LocalVaultImport.requiresKeyfile(unlocked.snapshot)
                            ) cachedRevision else -1L
                            unlocked to rev
                        }
                        else -> {
                            requireCanReplaceCachedVaultForOnlineSignIn(cached)
                            val signedIn = vaultClient.signIn(
                                credentials.serverUrl,
                                credentials.email,
                                credentials.masterPassword,
                                credentials.otp,
                                vaultStore.device(),
                            )
                            try {
                                synchronized(VaultStore::class.java) {
                                    requireCanReplaceCachedVaultForOnlineSignIn(vaultStore.readWithState().snapshot)
                                    vaultStore.save(signedIn.snapshot)
                                }
                            } catch (e: Exception) {
                                signedIn.close()
                                throw e
                            }
                            signedIn to -1L
                        }
                    }
                    val server = session.snapshot.optString("server", credentials.serverUrl)
                    val email = session.snapshot.optString("email", credentials.email)
                    val projection = parseVaultProjection(session.vault)
                    UnlockedSessionLoad(session, projection, server, email, localRev)
                }
                val session = loaded.session
                val projection = loaded.projection
                val account = loaded.server to loaded.email
                val editor = prefs.edit()
                    .putString(PREF_SERVER_URL, account.first)
                    .putString(PREF_ACCOUNT_EMAIL, account.second)
                if (usePendingLocal) {
                    val committedPending = requireNotNull(pending)
                    if (LocalVaultImport.requiresKeyfile(session.snapshot)) {
                        // Retain the encrypted envelope in-memory without keyfile bytes so in-process
                        // re-unlock prompts for the keyfile, and avoid persisting stale local vault prefs
                        // across process death (where the user cleanly re-opens the vault file).
                        viewModel.stagePendingLocalVault(
                            committedPending.copy(keyfileBytes = null, keyfileName = null),
                        )
                        editor
                            .remove(PREF_LOCAL_VAULT_NAME)
                            .remove(PREF_SERVER_URL)
                            .remove(PREF_ACCOUNT_EMAIL)
                            .putBoolean(BiometricVaultUnlock.PREF_BIOMETRIC_ENABLED, false)
                    } else {
                        viewModel.clearPendingLocalVault()
                        editor
                            .putString(PREF_LOCAL_VAULT_NAME, committedPending.fileName)
                            .putBoolean(BiometricVaultUnlock.PREF_BIOMETRIC_ENABLED, false)
                    }
                    biometricUnlock.clearEnrolledKey()
                    pinUnlock.wipePin()
                    viewModel.setBiometricEnabled(false)
                    viewModel.setPinState(
                        enabled = false,
                        length = pinUnlock.pinLength(),
                        failedAttempts = 0,
                    )
                    viewModel.setLocalVaultName(committedPending.fileName)
                } else if (pending != null) {
                    viewModel.clearPendingLocalVault()
                    editor.remove(PREF_LOCAL_VAULT_NAME)
                    viewModel.setLocalVaultName(null)
                }
                editor.apply()
                viewModel.setAuthDefaults(
                    serverUrl = account.first,
                    email = account.second,
                    hasCachedVault = vaultStore.hasSnapshot(),
                )
                viewModel.attachSession(
                    newSession = session,
                    initialItems = projection.items,
                    unlockKey = unlockKey,
                    unlockMethod = UnlockMethod.MasterPassword,
                    folders = projection.folders,
                    collections = projection.collections,
                    syncedLocalVaultRevision = loaded.syncedLocalVaultRevision,
                )
            } catch (e: Exception) {
                viewModel.setAuthenticating(
                    authenticating = false,
                    error = e.message?.takeIf { it.isNotBlank() }
                        ?: "Unable to unlock vault. Check your server URL, email, and master password.",
                )
            } finally {
                unlockKey.fill(0)
            }
        }
    }

    private fun verifyRepromptAndExecute(
        enteredPassword: String,
        request: PendingRepromptRequest,
    ) {
        if (enteredPassword.isEmpty()) {
            viewModel.setRepromptVerifying(false, "Enter your master password.")
            return
        }
        val activeSnapshot = viewModel.activeClientSession()?.snapshot
        val repromptContext = viewModel.captureRepromptContext()
        if (activeSnapshot == null || repromptContext == null) {
            viewModel.setRepromptVerifying(false, "Vault is locked.")
            return
        }
        val (expectedSessionEpoch, expectedPromptToken) = repromptContext
        viewModel.setRepromptVerifying(true, null)
        lifecycleScope.launch {
            val verified = withContext(Dispatchers.IO) {
                verifyRepromptWithActiveSession(activeSnapshot, enteredPassword) { snapshot, password ->
                    vaultClient.unlock(snapshot, password).use { true }
                }
            }
            if (!viewModel.canCompleteReprompt(expectedSessionEpoch, expectedPromptToken, request)) {
                return@launch
            }
            if (!verified) {
                viewModel.setRepromptVerifying(false, "The master password was not accepted.")
                return@launch
            }
            viewModel.dismissReprompt()
            val item = viewModel.uiState.value.items.firstOrNull { it.id == request.itemId } ?: return@launch
            when (request.action) {
                RepromptActionKind.RevealPassword -> {
                    viewModel.revealSecret(item.id, item.password)
                }
                RepromptActionKind.RevealTotp -> {
                    val code = item.totpCode ?: return@launch
                    viewModel.revealSecret(totpRevealKey(item.id), code)
                }
                RepromptActionKind.CopyUsername -> {
                    copySensitive("Username", item.username)
                }
                RepromptActionKind.CopyPassword -> {
                    copySensitive("Password", item.password)
                }
                RepromptActionKind.CopyTotp -> {
                    val code = item.totpCode?.replace(" ", "") ?: return@launch
                    copySensitive("TOTP", code)
                }
                RepromptActionKind.LargeType -> {
                    viewModel.revealSecret(item.id, item.password)
                    viewModel.openExtraPane(VaultExtraPaneMode.LargeType)
                }
                RepromptActionKind.RevealField -> {
                    viewModel.revealSecret(request.fieldKey, request.fieldValue)
                }
                RepromptActionKind.CopyField -> {
                    copySensitive(request.fieldLabel, request.fieldValue)
                }
                RepromptActionKind.DownloadAttachment -> {
                    val attachment = item.attachments.firstOrNull { it.id == request.fieldKey } ?: return@launch
                    startAttachmentDownload(item, attachment, verifiedProof = enteredPassword)
                }
                RepromptActionKind.EditItem -> {
                    viewModel.startEdit(item, repromptVerified = true)
                }
                RepromptActionKind.SaveEdit -> {
                    val draft = request.editDraft ?: return@launch
                    saveEditItem(draft, verifiedProof = enteredPassword)
                }
                RepromptActionKind.LifecycleAction -> {
                    val action = request.lifecycleAction ?: return@launch
                    deleteVaultItem(item.id, action, verifiedProof = enteredPassword)
                }
                RepromptActionKind.ToggleFavorite -> {
                    toggleFavorite(item, verifiedProof = enteredPassword)
                }
            }
        }
    }

    private fun parseVaultProjection(vault: JSONObject?): ParsedVaultProjection {
        val items = ArrayList<VaultItemSummary>()
        val rawItems = vault?.optJSONArray("items")
        if (rawItems != null) {
            for (i in 0 until rawItems.length()) {
                val obj = rawItems.optJSONObject(i) ?: continue
                parseActiveItem(obj)?.let { items.add(it) }
            }
        }
        val rawInactive = vault?.optJSONArray("inactive")
        if (rawInactive != null) {
            for (i in 0 until rawInactive.length()) {
                val obj = rawInactive.optJSONObject(i) ?: continue
                val id = obj.optString("id").takeIf { it.isNotBlank() } ?: continue
                val name = obj.optString("name").ifBlank { "Untitled" }
                val state = obj.optString("state", "archived").lowercase().let {
                    if (it == "trash") "trash" else "archived"
                }
                val kind = parseItemKind(obj)
                items.add(
                    VaultItemSummary(
                        id = id,
                        name = name,
                        subtitle = if (state == "trash") "In Trash" else "Archived",
                        kind = kind,
                        reprompt = obj.optBoolean("reprompt", false),
                        lifecycleState = state,
                        creationDate = obj.optItemTimestamp("creationDate"),
                        revisionDate = obj.optItemTimestamp("revisionDate"),
                    ),
                )
            }
        }
        val folders = mutableListOf<VaultFolderSummary>()
        val rawFolders = vault?.optJSONArray("folders")
        if (rawFolders != null) {
            for (i in 0 until rawFolders.length()) {
                val f = rawFolders.optJSONObject(i) ?: continue
                val id = f.optString("id").takeIf { it.isNotBlank() } ?: continue
                val name = f.optString("name").trim()
                if (name.isEmpty()) continue
                folders.add(VaultFolderSummary(id = id, name = name))
            }
        }
        val collections = mutableListOf<VaultCollectionSummary>()
        val rawCollections = vault?.optJSONArray("collections")
        if (rawCollections != null) {
            for (i in 0 until rawCollections.length()) {
                val c = rawCollections.optJSONObject(i) ?: continue
                val id = c.optString("id").takeIf { it.isNotBlank() } ?: continue
                val name = c.optString("name").trim()
                if (name.isEmpty()) continue
                collections.add(VaultCollectionSummary(id = id, name = name))
            }
        }
        return ParsedVaultProjection(
            items = items,
            folders = folders,
            collections = collections,
        )
    }

    private fun parseItemKind(obj: JSONObject): VaultCategory =
        when (obj.optString("kind").lowercase()) {
            "note", "secure_note" -> VaultCategory.Notes
            "card" -> VaultCategory.Cards
            "identity" -> VaultCategory.Identities
            "ssh_key", "sshkey", "ssh" -> VaultCategory.SshKeys
            else -> when (obj.optInt("type", 1)) {
                2 -> VaultCategory.Notes
                3 -> VaultCategory.Cards
                4 -> VaultCategory.Identities
                5 -> VaultCategory.SshKeys
                else -> VaultCategory.Logins
            }
        }

    private fun parseActiveItem(obj: JSONObject): VaultItemSummary? {
        val id = obj.optString("id").takeIf { it.isNotBlank() } ?: return null
        val name = obj.optString("name").ifBlank { "Untitled" }
        val kind = parseItemKind(obj)
        val folderId = obj.optString("folderId", "").takeIf { it.isNotBlank() && !obj.isNull("folderId") }
        val collectionIds = mutableListOf<String>()
        val rawCollectionIds = obj.optJSONArray("collectionIds")
        if (rawCollectionIds != null) {
            for (j in 0 until rawCollectionIds.length()) {
                val cid = rawCollectionIds.optString(j, "").trim()
                if (cid.isNotBlank()) collectionIds.add(cid)
            }
        }
        var username = ""
        var password = ""
        var notes = obj.optString("notes", "")
        var totpSecret: String? = null
        val uris = mutableListOf<String>()
        val uriRules = mutableListOf<VaultUriRule>()
        val cardFields = mutableListOf<VaultFieldEntry>()
        val identityFields = mutableListOf<VaultFieldEntry>()
        val sshKeyFields = mutableListOf<VaultFieldEntry>()
        val customFields = mutableListOf<VaultFieldEntry>()

        val fields = obj.optJSONArray("fields")
        if (fields != null) {
            for (j in 0 until fields.length()) {
                val field = fields.optJSONObject(j) ?: continue
                val fieldId = field.optString("id", "").trim()
                val fieldIdLower = fieldId.lowercase()
                val label = field.optString("label", field.optString("name", fieldId))
                    .ifBlank { fieldId.replaceFirstChar { it.uppercase() } }
                val value = field.optString("value", "")
                val rawType = field.optInt("type", -1)
                val resolvedFieldType = when {
                    rawType in 0..3 -> rawType
                    field.optString("type").equals("hidden", ignoreCase = true) -> 1
                    field.optString("type").equals("boolean", ignoreCase = true) -> 2
                    field.optString("type").equals("linked", ignoreCase = true) -> 3
                    else -> 0
                }
                val isHidden = field.optBoolean("hidden", false) ||
                    field.optBoolean("secret", false) ||
                    field.optBoolean("sensitive", false) ||
                    resolvedFieldType == 1 ||
                    fieldIdLower in SENSITIVE_FIELD_IDS

                when {
                    fieldIdLower == "username" -> username = value
                    fieldIdLower == "password" -> password = value
                    fieldIdLower == "notes" -> if (value.isNotBlank()) notes = value
                    fieldIdLower == "totp" -> if (value.isNotBlank()) totpSecret = value
                    fieldIdLower == "uri" || fieldIdLower == "url" ||
                        fieldIdLower.startsWith("uri-") || fieldIdLower.startsWith("url-") -> {
                        if (value.isNotBlank() && value !in uris) uris.add(value)
                    }
                    fieldIdLower in CARD_FIELD_IDS -> {
                        if (value.isNotBlank()) {
                            cardFields.add(VaultFieldEntry(fieldId, label, value, isHidden, resolvedFieldType))
                        }
                    }
                    fieldIdLower in IDENTITY_FIELD_IDS -> {
                        if (value.isNotBlank()) {
                            identityFields.add(VaultFieldEntry(fieldId, label, value, isHidden, resolvedFieldType))
                        }
                    }
                    fieldIdLower in SSH_KEY_FIELD_IDS -> {
                        if (value.isNotBlank()) {
                            sshKeyFields.add(VaultFieldEntry(fieldId, label, value, isHidden, resolvedFieldType))
                        }
                    }
                    value.isNotBlank() || label.isNotBlank() -> {
                        customFields.add(VaultFieldEntry(fieldId.ifBlank { "field-$j" }, label, value, isHidden, resolvedFieldType))
                    }
                }
            }
        }
        val rawSshKey = obj.optJSONObject("sshKey")
        if (rawSshKey != null && sshKeyFields.isEmpty()) {
            val pub = rawSshKey.optString("publicKey", "")
            val priv = rawSshKey.optString("privateKey", "")
            val fp = rawSshKey.optString("keyFingerprint", "")
            if (pub.isNotBlank()) sshKeyFields.add(VaultFieldEntry("publicKey", "Public Key", pub, false))
            if (priv.isNotBlank()) sshKeyFields.add(VaultFieldEntry("privateKey", "Private Key", priv, true))
            if (fp.isNotBlank()) sshKeyFields.add(VaultFieldEntry("keyFingerprint", "Fingerprint", fp, false))
        }

        for (arrayKey in listOf("credentialURIs", "uris")) {
            val rawUris = obj.optJSONArray(arrayKey) ?: continue
            for (j in 0 until rawUris.length()) {
                val uriObj = rawUris.optJSONObject(j)
                if (uriObj != null) {
                    val u = uriObj.optString("uri", "").trim()
                    val matchType = if (uriObj.has("match") && !uriObj.isNull("match")) {
                        uriObj.optInt("match", -1).takeIf { it >= 0 }
                    } else {
                        null
                    }
                    if (u.isNotBlank()) {
                        if (u !in uris) uris.add(u)
                        uriRules.add(VaultUriRule(uri = u, matchType = matchType))
                    }
                } else {
                    val u = rawUris.optString(j, "").trim()
                    if (u.isNotBlank()) {
                        if (u !in uris) uris.add(u)
                        uriRules.add(VaultUriRule(uri = u, matchType = null))
                    }
                }
            }
        }

        val passwordHistory = mutableListOf<PasswordHistoryEntry>()
        val rawHistory = obj.optJSONArray("passwordHistory")
        if (rawHistory != null) {
            for (j in 0 until rawHistory.length()) {
                val entry = rawHistory.optJSONObject(j) ?: continue
                val oldPw = entry.optString("password", "")
                val date = entry.optString("lastUsedDate", "")
                if (oldPw.isNotBlank()) {
                    passwordHistory.add(PasswordHistoryEntry(oldPw, date))
                }
            }
        }

        val attachments = mutableListOf<VaultAttachmentSummary>()
        val rawAttachments = obj.optJSONArray("attachments")
        if (rawAttachments != null) {
            for (j in 0 until rawAttachments.length()) {
                val att = rawAttachments.optJSONObject(j) ?: continue
                val attId = att.optString("id", "att-$j")
                val fileName = att.optString("fileName", att.optString("name", "Attachment"))
                val sizeName = att.optString("sizeName", att.optString("size", ""))
                attachments.add(VaultAttachmentSummary(attId, fileName, sizeName))
            }
        }

        val initialTotp = totpSecret?.let { TotpGenerator.generate(it) }
        val primaryUri = uris.firstOrNull().orEmpty()
        val subtitle = obj.optString("subtitle").ifBlank {
            username.ifBlank { primaryUri.ifBlank { kind.label } }
        }

        return VaultItemSummary(
            id = id,
            name = name,
            subtitle = subtitle,
            kind = kind,
            favorite = obj.optBoolean("favorite", false),
            reprompt = obj.optBoolean("reprompt", false),
            hasTotp = initialTotp != null,
            totpCode = initialTotp?.formattedCode,
            totpRemainingSec = initialTotp?.remainingSec ?: 30,
            totpPeriodSec = initialTotp?.periodSec ?: 30,
            totpSecret = totpSecret,
            username = username,
            password = password,
            uri = primaryUri,
            notes = notes,
            uris = uris,
            uriRules = uriRules,
            cardFields = cardFields,
            identityFields = identityFields,
            sshKeyFields = sshKeyFields,
            customFields = customFields,
            passwordHistory = passwordHistory,
            attachments = attachments,
            lifecycleState = "active",
            folderId = folderId,
            collectionIds = collectionIds,
            creationDate = obj.optItemTimestamp("creationDate"),
            revisionDate = obj.optItemTimestamp("revisionDate"),
        )
    }

    private fun copySensitive(label: String, value: String) {
        if (value.isEmpty()) return
        val clearSec = viewModel.uiState.value.clipboardClearSeconds
        if (clipboardAutoClear.copySensitive(label, value, clearSec)) {
            viewModel.notifyCopied(label, scheduleTimer = false)
        }
    }

    private fun openExternalUri(rawUri: String) {
        val trimmed = rawUri.trim()
        if (trimmed.isEmpty()) return
        val candidate = if (trimmed.startsWith("http://", ignoreCase = true) ||
            trimmed.startsWith("https://", ignoreCase = true)
        ) {
            trimmed
        } else {
            "https://$trimmed"
        }
        runCatching {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(candidate))
            startActivity(intent)
        }
    }

    private fun syncVault() {
        val session = viewModel.activeClientSession()
        if (session == null) {
            viewModel.setStatusMessage("Unlock your vault before syncing.")
            return
        }
        if (VaultClient.isLocalOrigin(session.snapshot.optString("server", ""))) return
        if (viewModel.uiState.value.isSyncing) return
        val epoch = viewModel.currentSessionEpoch()
        val lockGen = AutofillSessionCache.currentLockGeneration()
        viewModel.setSyncing(true)
        lifecycleScope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    synchronized(vaultMutationLock) {
                        val refreshed = vaultClient.refresh(session)
                        if (!viewModel.isSessionEpochCurrent(epoch)) {
                            return@synchronized null
                        }
                        session.vault = refreshed
                        val parsed = parseVaultProjection(refreshed)
                        if (!viewModel.isSessionEpochCurrent(epoch)) {
                            return@synchronized null
                        }
                        val contentVer = AutofillSessionCache.updateIfLockGenerationMatches(lockGen, parsed.items)
                            ?: return@synchronized null
                        if (saveSnapshotIfCurrent(epoch, session.snapshot)) {
                            AutofillSessionCache.clearRevokedItems(this@VaultActivity)
                        }
                        parsed to contentVer
                    }
                }
                if (result != null) {
                    val (projection, contentVer) = result
                    viewModel.replaceItems(
                        newItems = projection.items,
                        statusMessage = "Vault synced",
                        folders = projection.folders,
                        collections = projection.collections,
                        expectedEpoch = epoch,
                        expectedContentVersion = contentVer,
                    )
                }
            } catch (e: Exception) {
                if (viewModel.isSessionEpochCurrent(epoch)) {
                    viewModel.setSyncing(false)
                }
                viewModel.setStatusMessage(
                    e.message?.takeIf { it.isNotBlank() } ?: "Unable to sync vault.",
                )
            }
        }
    }

    private fun createVaultItem(request: CreateItemRequest) {
        val session = viewModel.activeClientSession()
        if (session == null) {
            viewModel.setStatusMessage("Unlock your vault before creating an item.")
            return
        }
        if (LocalVaultImport.requiresKeyfile(session.snapshot)) {
            viewModel.setStatusMessage(getString(R.string.local_vault_keyfile_read_only))
            return
        }
        if (viewModel.uiState.value.isMutating) return
        val epoch = viewModel.currentSessionEpoch()
        val lockGen = AutofillSessionCache.currentLockGeneration()
        viewModel.setMutating(true)
        lifecycleScope.launch {
            try {
                val items = withContext(Dispatchers.IO) {
                    val kind = when (request.kind) {
                        VaultCategory.Notes -> VaultCreate.Kind.NOTE
                        VaultCategory.Cards -> VaultCreate.Kind.CARD
                        VaultCategory.Identities -> VaultCreate.Kind.IDENTITY
                        VaultCategory.SshKeys -> VaultCreate.Kind.SSH_KEY
                        else -> VaultCreate.Kind.LOGIN
                    }
                    val fields = linkedMapOf<String, String>()
                    when (kind) {
                        VaultCreate.Kind.LOGIN -> {
                            fields["username"] = request.username.trim()
                            fields["password"] = request.password
                            if (request.uri.isNotBlank()) fields["website"] = request.uri.trim()
                            if (request.totp.isNotBlank()) fields["totp"] = request.totp.trim()
                        }
                        VaultCreate.Kind.NOTE -> {
                            val tags = TagSupport.parseTagsInput(request.tagsInput)
                            fields["notes"] = if (tags.isNotEmpty()) {
                                TagSupport.upsertTagsInNotes(request.notes, tags)
                            } else {
                                request.notes
                            }
                        }
                        VaultCreate.Kind.CARD -> {
                            if (request.cardCardholderName.isNotBlank()) fields["cardholderName"] = request.cardCardholderName.trim()
                            if (request.cardBrand.isNotBlank()) fields["brand"] = request.cardBrand.trim()
                            if (request.cardNumber.isNotBlank()) fields["number"] = request.cardNumber.trim()
                            if (request.cardExpMonth.isNotBlank()) fields["expMonth"] = request.cardExpMonth.trim()
                            if (request.cardExpYear.isNotBlank()) fields["expYear"] = request.cardExpYear.trim()
                            if (request.cardCode.isNotBlank()) fields["code"] = request.cardCode.trim()
                        }
                        VaultCreate.Kind.IDENTITY -> {
                            if (request.identityTitle.isNotBlank()) fields["title"] = request.identityTitle.trim()
                            if (request.identityFirstName.isNotBlank()) fields["firstName"] = request.identityFirstName.trim()
                            if (request.identityMiddleName.isNotBlank()) fields["middleName"] = request.identityMiddleName.trim()
                            if (request.identityLastName.isNotBlank()) fields["lastName"] = request.identityLastName.trim()
                            if (request.identityCompany.isNotBlank()) fields["company"] = request.identityCompany.trim()
                            if (request.identityEmail.isNotBlank()) fields["email"] = request.identityEmail.trim()
                            if (request.identityPhone.isNotBlank()) fields["phone"] = request.identityPhone.trim()
                            if (request.identityAddress1.isNotBlank()) fields["address1"] = request.identityAddress1.trim()
                            if (request.identityCity.isNotBlank()) fields["city"] = request.identityCity.trim()
                            if (request.identityState.isNotBlank()) fields["state"] = request.identityState.trim()
                            if (request.identityPostalCode.isNotBlank()) fields["postalCode"] = request.identityPostalCode.trim()
                            if (request.identityCountry.isNotBlank()) fields["country"] = request.identityCountry.trim()
                            if (request.identitySsn.isNotBlank()) fields["ssn"] = request.identitySsn.trim()
                            if (request.identityPassportNumber.isNotBlank()) fields["passportNumber"] = request.identityPassportNumber.trim()
                            if (request.identityLicenseNumber.isNotBlank()) fields["licenseNumber"] = request.identityLicenseNumber.trim()
                        }
                        VaultCreate.Kind.SSH_KEY -> {
                            if (request.sshPublicKey.isNotBlank()) fields["publicKey"] = request.sshPublicKey.trim()
                            if (request.sshPrivateKey.isNotBlank()) fields["privateKey"] = request.sshPrivateKey.trim()
                            if (request.sshFingerprint.isNotBlank()) fields["keyFingerprint"] = request.sshFingerprint.trim()
                        }
                    }
                    val prepared = VaultCreate.prepare(session, kind, request.name, fields)
                    if (kind == VaultCreate.Kind.LOGIN) {
                        val allUriRules = buildList {
                            if (request.uri.isNotBlank()) add(VaultUriRule(request.uri.trim(), request.uriMatchType))
                            addAll(request.additionalUriRules.filter { it.uri.isNotBlank() })
                        }
                        if (allUriRules.isNotEmpty() && (request.uriMatchType != null || request.additionalUriRules.isNotEmpty())) {
                            val encUris = JSONArray()
                            for (rule in allUriRules) {
                                encUris.put(
                                    JSONObject()
                                        .put("uri", VaultCreate.encryptText(session, rule.uri.trim()))
                                        .put("match", rule.matchType ?: JSONObject.NULL),
                                )
                            }
                            prepared.put("uris", encUris)
                        }
                    }
                    val validCustomFields = request.customFields.filter { it.label.isNotBlank() || it.value.isNotBlank() }
                    if (validCustomFields.isNotEmpty()) {
                        val encFields = JSONArray()
                        for (cf in validCustomFields) {
                            encFields.put(
                                JSONObject()
                                    .put("name", VaultCreate.encryptText(session, cf.label.trim().ifEmpty { "Field" }))
                                    .put("value", if (cf.value.isNotEmpty()) VaultCreate.encryptText(session, cf.value) else JSONObject.NULL)
                                    .put("type", cf.fieldType)
                                    .put("linkedId", JSONObject.NULL),
                            )
                        }
                        prepared.put("fields", encFields)
                    }
                    synchronized(vaultMutationLock) {
                        val isLocal = VaultClient.isLocalOrigin(session.snapshot.optString("server", ""))
                        val (refreshed, committedLocalRevision) = if (isLocal) {
                            val standardBody = StandardVaultWriteSupport.toStandardCreatePayload(prepared)
                            val outcome = commitLocalItemMutation(session, epoch) { latest ->
                                LocalVaultMutationSupport.createCipherInSnapshot(latest, standardBody).updatedSnapshot
                            } ?: return@synchronized null
                            outcome.vault to outcome.revision
                        } else {
                            vaultClient.submitCreate(session, prepared) { viewModel.isSessionEpochCurrent(epoch) }
                            vaultClient.refresh(session) to null
                        }
                        if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                        session.vault = refreshed
                        val parsed = parseVaultProjection(refreshed)
                        if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                        val contentVer = AutofillSessionCache.updateIfLockGenerationMatches(lockGen, parsed.items)
                            ?: return@synchronized null
                        if (!isLocal) saveSnapshotIfCurrent(epoch, session.snapshot)
                        MutationRefreshResult(parsed, contentVer, committedLocalRevision)
                    }
                }
                if (items != null) {
                    viewModel.closeCreateDialog()
                    viewModel.replaceItems(
                        newItems = items.projection.items,
                        statusMessage = "Item created",
                        folders = items.projection.folders,
                        collections = items.projection.collections,
                        expectedEpoch = epoch,
                        expectedContentVersion = items.contentVersion,
                        syncedLocalVaultRevision = items.syncedLocalVaultRevision,
                    )
                    refreshLocalVaultFromStoreIfStale()
                }
            } catch (e: Exception) {
                viewModel.setMutating(false)
                refreshLocalVaultFromStoreIfStale()
                viewModel.setStatusMessage(
                    e.message?.takeIf { it.isNotBlank() } ?: "Unable to create item.",
                )
            }
        }
    }

    private fun saveEditItem(draft: ItemEditDraft, verifiedProof: String = "") {
        val session = viewModel.activeClientSession()
        if (session == null) {
            viewModel.setStatusMessage("Unlock your vault before editing.")
            return
        }
        if (LocalVaultImport.requiresKeyfile(session.snapshot)) {
            viewModel.setStatusMessage(getString(R.string.local_vault_keyfile_read_only))
            return
        }
        val existing = viewModel.uiState.value.items.firstOrNull { it.id == draft.itemId } ?: return
        if (viewModel.uiState.value.isMutating) return
        val changes = try {
            buildEditChanges(existing, draft)
        } catch (e: Exception) {
            viewModel.setStatusMessage(e.message ?: "Invalid edit fields.")
            return
        }
        if (changes.isEmpty()) {
            viewModel.setStatusMessage("No changes to save.")
            return
        }
        val needsProof = existing.reprompt || changes.any { it.fieldName() == "changePassword" }
        val unlockMethod = viewModel.currentUnlockMethod()
        val sessionPasswordBytes = if (unlockMethod == UnlockMethod.MasterPassword && verifiedProof.isEmpty()) {
            viewModel.exportUnlockKeyCopy()
        } else {
            null
        }
        val resolvedProof = try {
            val sessionPassword = sessionPasswordBytes?.let { String(it, Charsets.UTF_8) }
            resolveMasterPasswordProof(
                unlockMethod = unlockMethod,
                verifiedProof = verifiedProof,
                sessionMasterPassword = sessionPassword,
                requiresExplicitPrompt = existing.reprompt,
            )
        } finally {
            sessionPasswordBytes?.fill(0)
        }
        if (needsProof && resolvedProof == null) {
            viewModel.requestReprompt(
                PendingRepromptRequest(
                    itemId = existing.id,
                    itemName = existing.name,
                    action = RepromptActionKind.SaveEdit,
                    editDraft = draft,
                ),
            )
            return
        }

        val epoch = viewModel.currentSessionEpoch()
        val lockGen = AutofillSessionCache.currentLockGeneration()
        viewModel.setMutating(true)
        lifecycleScope.launch {
            try {
                val proof = resolvedProof.orEmpty()
                val result = withContext(Dispatchers.IO) {
                    synchronized(vaultMutationLock) {
                        // Immediately evict and persist revocation for the edited item BEFORE saving
                        // so a superseded password/URI cannot be delivered if the post-edit refresh fails.
                        AutofillSessionCache.recordRevokedItem(this@VaultActivity, draft.itemId)
                        val uuid = UUID.fromString(draft.itemId)
                        val isLocal = VaultClient.isLocalOrigin(session.snapshot.optString("server", ""))
                        val (refreshed, committedLocalRevision) = if (isLocal) {
                            val outcome = commitLocalItemMutation(session, epoch) { latest ->
                                val baseCipher = LocalVaultMutationSupport.findCipherInSnapshot(latest, uuid)
                                val hasWebsiteChange = changes.any {
                                    it.fieldName() == "clearWebsite" ||
                                        it.fieldName() == "website" ||
                                        it.fieldName() == "additionalWebsite"
                                }
                                val encryptedChanges = mutableListOf<JSONObject>()
                                for (change in changes) {
                                    val fieldName = change.fieldName()
                                    if (hasWebsiteChange && (
                                            fieldName == "clearWebsite" ||
                                                fieldName == "website" ||
                                                fieldName == "additionalWebsite"
                                            )
                                    ) {
                                        continue
                                    }
                                    encryptedChanges += encryptEditChangeForLocal(baseCipher, change, session)
                                }
                                if (hasWebsiteChange) {
                                    val desiredUris = (listOf(draft.uri) + draft.additionalUris)
                                        .map { it.trim() }
                                        .filter { it.isNotEmpty() }
                                    val decryptedUris = decryptLocalCipherUrisByIndex(baseCipher, session)
                                    val preserved = LocalVaultMutationSupport.buildPreservedLocalUriEntries(
                                        baseCipher = baseCipher,
                                        decryptedUriByIndex = decryptedUris,
                                        desiredUris = desiredUris,
                                        encryptUri = { uri ->
                                            encryptEditChangeForLocal(
                                                baseCipher,
                                                VaultClient.EditChange.website(uri),
                                                session,
                                            ).getString("value")
                                        },
                                    )
                                    encryptedChanges += JSONObject().put("field", "replaceUris").put("value", preserved)
                                }
                                LocalVaultMutationSupport.updateCipherInSnapshot(latest, uuid, encryptedChanges)
                            } ?: return@synchronized null
                            outcome.vault to outcome.revision
                        } else {
                            for (change in changes) {
                                val prepared = vaultClient.prepareEdit(session, uuid, proof)
                                vaultClient.saveEdit(session, prepared, change, proof) { viewModel.isSessionEpochCurrent(epoch) }
                            }
                            vaultClient.refresh(session) to null
                        }
                        if (!viewModel.isSessionEpochCurrent(epoch)) {
                            return@synchronized null
                        }
                        session.vault = refreshed
                        val parsed = parseVaultProjection(refreshed)
                        if (!viewModel.isSessionEpochCurrent(epoch)) {
                            return@synchronized null
                        }
                        val contentVer = AutofillSessionCache.updateIfLockGenerationMatches(lockGen, parsed.items)
                            ?: return@synchronized null
                        if (isLocal || saveSnapshotIfCurrent(epoch, session.snapshot)) {
                            AutofillSessionCache.clearRevokedItems(this@VaultActivity)
                        }
                        MutationRefreshResult(parsed, contentVer, committedLocalRevision)
                    }
                }
                if (result != null) {
                    viewModel.updateEditDraft(null)
                    viewModel.replaceItems(
                        newItems = result.projection.items,
                        statusMessage = "Item saved",
                        folders = result.projection.folders,
                        collections = result.projection.collections,
                        expectedEpoch = epoch,
                        expectedContentVersion = result.contentVersion,
                        syncedLocalVaultRevision = result.syncedLocalVaultRevision,
                    )
                    refreshLocalVaultFromStoreIfStale()
                }
            } catch (e: VaultClient.EditProofRequired) {
                viewModel.setMutating(false)
                refreshLocalVaultFromStoreIfStale()
                viewModel.requestReprompt(
                    PendingRepromptRequest(
                        itemId = existing.id,
                        itemName = existing.name,
                        action = RepromptActionKind.SaveEdit,
                        editDraft = draft,
                    ),
                )
            } catch (e: Exception) {
                viewModel.setMutating(false)
                refreshLocalVaultFromStoreIfStale()
                viewModel.setStatusMessage(
                    e.message?.takeIf { it.isNotBlank() } ?: "Unable to save changes.",
                )
            }
        }
    }

    private fun toggleFavorite(item: VaultItemSummary, verifiedProof: String = "") {
        val session = viewModel.activeClientSession()
        if (session == null) {
            viewModel.setStatusMessage("Unlock your vault before updating favorites.")
            return
        }
        if (viewModel.uiState.value.isMutating) return
        if (LocalVaultImport.requiresKeyfile(session.snapshot)) {
            viewModel.setStatusMessage(getString(R.string.local_vault_keyfile_read_only))
            return
        }
        val unlockMethod = viewModel.currentUnlockMethod()
        val sessionPasswordBytes = if (unlockMethod == UnlockMethod.MasterPassword && verifiedProof.isEmpty()) {
            viewModel.exportUnlockKeyCopy()
        } else {
            null
        }
        val resolvedProof = try {
            val sessionPassword = sessionPasswordBytes?.let { String(it, Charsets.UTF_8) }
            resolveMasterPasswordProof(
                unlockMethod = unlockMethod,
                verifiedProof = verifiedProof,
                sessionMasterPassword = sessionPassword,
                requiresExplicitPrompt = item.reprompt,
            )
        } finally {
            sessionPasswordBytes?.fill(0)
        }
        if (item.reprompt && resolvedProof == null) {
            viewModel.requestReprompt(
                PendingRepromptRequest(
                    itemId = item.id,
                    itemName = item.name,
                    action = RepromptActionKind.ToggleFavorite,
                ),
            )
            return
        }
        val epoch = viewModel.currentSessionEpoch()
        val lockGen = AutofillSessionCache.currentLockGeneration()
        viewModel.setMutating(true)
        lifecycleScope.launch {
            try {
                val proof = resolvedProof.orEmpty()
                val nextFavorite = !item.favorite
                val result = withContext(Dispatchers.IO) {
                    synchronized(vaultMutationLock) {
                        val uuid = UUID.fromString(item.id)
                        if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                        val isLocal = VaultClient.isLocalOrigin(session.snapshot.optString("server", ""))
                        val (refreshed, committedLocalRevision) = if (isLocal) {
                            val outcome = commitLocalItemMutation(session, epoch) { latest ->
                                LocalVaultMutationSupport.setFavoriteInSnapshot(latest, uuid, nextFavorite)
                            } ?: return@synchronized null
                            outcome.vault to outcome.revision
                        } else {
                            val prepared = vaultClient.prepareEdit(session, uuid, proof)
                            vaultClient.saveEdit(
                                session,
                                prepared,
                                VaultClient.EditChange.favorite(nextFavorite),
                                proof,
                            ) { viewModel.isSessionEpochCurrent(epoch) }
                            vaultClient.refresh(session) to null
                        }
                        if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                        session.vault = refreshed
                        val parsed = parseVaultProjection(refreshed)
                        if (!viewModel.isSessionEpochCurrent(epoch)) {
                            return@synchronized null
                        }
                        val contentVer = AutofillSessionCache.updateIfLockGenerationMatches(lockGen, parsed.items)
                            ?: return@synchronized null
                        if (isLocal || saveSnapshotIfCurrent(epoch, session.snapshot)) {
                            AutofillSessionCache.clearRevokedItems(this@VaultActivity)
                        }
                        MutationRefreshResult(parsed, contentVer, committedLocalRevision)
                    }
                }
                if (result != null) {
                    viewModel.replaceItems(
                        newItems = result.projection.items,
                        statusMessage = if (nextFavorite) "Added to Favorites" else "Removed from Favorites",
                        folders = result.projection.folders,
                        collections = result.projection.collections,
                        expectedEpoch = epoch,
                        expectedContentVersion = result.contentVersion,
                        syncedLocalVaultRevision = result.syncedLocalVaultRevision,
                    )
                    refreshLocalVaultFromStoreIfStale()
                }
            } catch (e: VaultClient.EditProofRequired) {
                viewModel.setMutating(false)
                refreshLocalVaultFromStoreIfStale()
                viewModel.requestReprompt(
                    PendingRepromptRequest(
                        itemId = item.id,
                        itemName = item.name,
                        action = RepromptActionKind.ToggleFavorite,
                    ),
                )
            } catch (e: Exception) {
                viewModel.setMutating(false)
                refreshLocalVaultFromStoreIfStale()
                viewModel.setStatusMessage(
                    e.message?.takeIf { it.isNotBlank() } ?: "Unable to update favorite.",
                )
            }
        }
    }

    private fun deleteVaultItem(
        itemId: String,
        action: ItemLifecycleAction,
        verifiedProof: String = "",
    ) {
        val session = viewModel.activeClientSession()
        if (session == null) {
            viewModel.setStatusMessage("Unlock your vault before updating items.")
            return
        }
        if (viewModel.uiState.value.isMutating) return
        if (LocalVaultImport.requiresKeyfile(session.snapshot)) {
            viewModel.setStatusMessage(getString(R.string.local_vault_keyfile_read_only))
            return
        }
        val existing = viewModel.uiState.value.items.firstOrNull { it.id == itemId }
        val expectedState = existing?.lifecycleState ?: when (action) {
            ItemLifecycleAction.Restore -> "trash"
            ItemLifecycleAction.Unarchive -> "archived"
            else -> "active"
        }
        val unlockMethod = viewModel.currentUnlockMethod()
        val sessionPasswordBytes = if (unlockMethod == UnlockMethod.MasterPassword && verifiedProof.isEmpty()) {
            viewModel.exportUnlockKeyCopy()
        } else {
            null
        }
        val resolvedProof = try {
            val sessionPassword = sessionPasswordBytes?.let { String(it, Charsets.UTF_8) }
            resolveMasterPasswordProof(
                unlockMethod = unlockMethod,
                verifiedProof = verifiedProof,
                sessionMasterPassword = sessionPassword,
                requiresExplicitPrompt = existing?.reprompt == true,
            )
        } finally {
            sessionPasswordBytes?.fill(0)
        }
        if (resolvedProof == null) {
            viewModel.requestReprompt(
                PendingRepromptRequest(
                    itemId = itemId,
                    itemName = existing?.name ?: "Item",
                    action = RepromptActionKind.LifecycleAction,
                    lifecycleAction = action,
                ),
            )
            return
        }

        val epoch = viewModel.currentSessionEpoch()
        val lockGen = AutofillSessionCache.currentLockGeneration()
        viewModel.setMutating(true)
        lifecycleScope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    synchronized(vaultMutationLock) {
                        val uuid = UUID.fromString(itemId)
                        val lifecycle = when (action) {
                            ItemLifecycleAction.Archive -> VaultClient.LifecycleAction.ARCHIVE
                            ItemLifecycleAction.Trash -> VaultClient.LifecycleAction.TRASH
                            ItemLifecycleAction.Restore -> VaultClient.LifecycleAction.RESTORE
                            ItemLifecycleAction.Unarchive -> VaultClient.LifecycleAction.UNARCHIVE
                        }
                        if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                        val isLocal = VaultClient.isLocalOrigin(session.snapshot.optString("server", ""))
                        // Revoke before committing Archive/Trash so a stale cache cannot fill the item.
                        if (action == ItemLifecycleAction.Archive || action == ItemLifecycleAction.Trash) {
                            AutofillSessionCache.recordRevokedItem(this@VaultActivity, itemId)
                        }
                        val (refreshed, committedLocalRevision) = if (isLocal) {
                            val outcome = commitLocalItemMutation(session, epoch) { latest ->
                                LocalVaultMutationSupport.applyLifecycleInSnapshot(latest, uuid, action)
                            } ?: return@synchronized null
                            outcome.vault to outcome.revision
                        } else {
                            vaultClient.changeLifecycle(session, uuid, expectedState, lifecycle, resolvedProof) {
                                viewModel.isSessionEpochCurrent(epoch)
                            }
                            vaultClient.refresh(session) to null
                        }
                        if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                        session.vault = refreshed
                        val parsed = parseVaultProjection(refreshed)
                        if (!viewModel.isSessionEpochCurrent(epoch)) {
                            return@synchronized null
                        }
                        val contentVer = AutofillSessionCache.updateIfLockGenerationMatches(lockGen, parsed.items)
                            ?: return@synchronized null
                        if (isLocal || saveSnapshotIfCurrent(epoch, session.snapshot)) {
                            AutofillSessionCache.clearRevokedItems(this@VaultActivity)
                        }
                        MutationRefreshResult(parsed, contentVer, committedLocalRevision)
                    }
                }
                if (result != null) {
                    val msg = when (action) {
                        ItemLifecycleAction.Archive -> "Item archived"
                        ItemLifecycleAction.Trash -> "Item moved to Trash"
                        ItemLifecycleAction.Restore -> "Item restored"
                        ItemLifecycleAction.Unarchive -> "Item unarchived"
                    }
                    viewModel.replaceItems(
                        newItems = result.projection.items,
                        statusMessage = msg,
                        folders = result.projection.folders,
                        collections = result.projection.collections,
                        expectedEpoch = epoch,
                        expectedContentVersion = result.contentVersion,
                        syncedLocalVaultRevision = result.syncedLocalVaultRevision,
                    )
                    refreshLocalVaultFromStoreIfStale()
                }
            } catch (e: Exception) {
                viewModel.setMutating(false)
                refreshLocalVaultFromStoreIfStale()
                viewModel.setStatusMessage(
                    e.message?.takeIf { it.isNotBlank() } ?: "Unable to update item.",
                )
            }
        }
    }

    private fun emptyTrash(confirmedIds: List<String>) {
        val session = viewModel.activeClientSession()
        if (session == null) {
            viewModel.setStatusMessage("Unlock your vault before emptying Trash.")
            return
        }
        if (viewModel.uiState.value.isMutating) return
        if (LocalVaultImport.requiresKeyfile(session.snapshot)) {
            viewModel.setStatusMessage(getString(R.string.local_vault_keyfile_read_only))
            return
        }
        val selectedVault = viewModel.uiState.value.selectedVaultId
        if (selectedVault != null && selectedVault != "primary") return
        val confirmedSet = confirmedIds.map { it.lowercase() }.toSet()
        if (confirmedSet.isEmpty()) return
        val trashedItems = viewModel.uiState.value.items.filter {
            it.lifecycleState == "trash" && it.vaultId == "primary" && confirmedSet.contains(it.id.lowercase())
        }
        if (trashedItems.isEmpty()) return

        val isLocal = VaultClient.isLocalOrigin(session.snapshot.optString("server", ""))
        if (!isLocal && session.access == null) {
            viewModel.setStatusMessage("Connect to the server before emptying Trash.")
            return
        }
        val epoch = viewModel.currentSessionEpoch()
        val lockGen = AutofillSessionCache.currentLockGeneration()
        viewModel.setMutating(true)
        lifecycleScope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    synchronized(vaultMutationLock) {
                        if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                        for (trashed in trashedItems) {
                            AutofillSessionCache.recordRevokedItem(this@VaultActivity, trashed.id)
                        }
                        val (refreshed, committedLocalRevision) = if (isLocal) {
                            val outcome = commitLocalItemMutation(session, epoch) { latest ->
                                LocalVaultMutationSupport.emptyTrashInSnapshot(latest, targetIds = confirmedSet).snapshot
                            } ?: return@synchronized null
                            outcome.vault to outcome.revision
                        } else {
                            val uuids = trashedItems.mapNotNull { runCatching { UUID.fromString(it.id) }.getOrNull() }
                            if (uuids.isEmpty()) return@synchronized null
                            val synced = vaultClient.emptyTrashVerified(session, uuids) {
                                viewModel.isSessionEpochCurrent(epoch)
                            }
                            val nextVault = if (synced) session.vault else vaultClient.refresh(session)
                            nextVault to null
                        }
                        if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                        session.vault = refreshed
                        val parsed = parseVaultProjection(refreshed)
                        if (!viewModel.isSessionEpochCurrent(epoch)) {
                            return@synchronized null
                        }
                        val contentVer = AutofillSessionCache.updateIfLockGenerationMatches(lockGen, parsed.items)
                            ?: return@synchronized null
                        if (isLocal || saveSnapshotIfCurrent(epoch, session.snapshot)) {
                            AutofillSessionCache.clearRevokedItems(this@VaultActivity)
                        }
                        MutationRefreshResult(parsed, contentVer, committedLocalRevision)
                    }
                }
                if (result != null) {
                    viewModel.replaceItems(
                        newItems = result.projection.items,
                        statusMessage = getString(R.string.trash_empty_done),
                        folders = result.projection.folders,
                        collections = result.projection.collections,
                        expectedEpoch = epoch,
                        expectedContentVersion = result.contentVersion,
                        syncedLocalVaultRevision = result.syncedLocalVaultRevision,
                    )
                    refreshLocalVaultFromStoreIfStale()
                } else if (viewModel.isSessionEpochCurrent(epoch)) {
                    viewModel.setMutating(false)
                }
            } catch (e: Exception) {
                val errMsg = e.message?.takeIf { it.isNotBlank() } ?: "Unable to empty Trash."
                if (!isLocal && viewModel.isSessionEpochCurrent(epoch)) {
                    // Reconcile UI with any partial server deletes already applied to session.vault.
                    val reconciled = runCatching {
                        synchronized(vaultMutationLock) {
                            val parsed = parseVaultProjection(session.vault)
                            val contentVer = AutofillSessionCache.updateIfLockGenerationMatches(lockGen, parsed.items)
                            saveSnapshotIfCurrent(epoch, session.snapshot)
                            parsed to contentVer
                        }
                    }.getOrNull()
                    if (reconciled != null && reconciled.second != null) {
                        viewModel.replaceItems(
                            newItems = reconciled.first.items,
                            statusMessage = errMsg,
                            folders = reconciled.first.folders,
                            collections = reconciled.first.collections,
                            expectedEpoch = epoch,
                            expectedContentVersion = reconciled.second!!,
                            syncedLocalVaultRevision = null,
                        )
                        return@launch
                    }
                }
                viewModel.setMutating(false)
                refreshLocalVaultFromStoreIfStale()
                viewModel.setStatusMessage(errMsg)
            }
        }
    }

    private data class BulkMoveExecutionOutcome(
        val result: BulkMoveResult,
        val projection: ParsedVaultProjection?,
        val contentVersion: Long?,
        val syncedLocalVaultRevision: Long?,
        val authError: String? = null,
        val needsSync: Boolean = false,
    )

    private fun bulkMoveItemsToFolder(itemIds: List<String>, targetFolderId: String?) {
        val state = viewModel.uiState.value
        val dedupLower = itemIds.map { it.trim().lowercase(Locale.ROOT) }.filter { it.isNotEmpty() }.toSet()
        val hasProtectedMovable = state.items.any { item ->
            dedupLower.contains(item.id.lowercase(Locale.ROOT)) &&
                item.reprompt &&
                item.lifecycleState == "active" &&
                item.collectionIds.isEmpty()
        }
        if (hasProtectedMovable) {
            val epoch = viewModel.currentSessionEpoch()
            val input = android.widget.EditText(this).apply {
                inputType = android.text.InputType.TYPE_CLASS_TEXT or android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD
                hint = getString(R.string.local_vault_master_password)
            }
            android.app.AlertDialog.Builder(this)
                .setTitle(R.string.bulk_move_to_folder)
                .setView(input)
                .setNegativeButton(R.string.common_cancel) { dialog, _ ->
                    input.text?.clear()
                    dialog.dismiss()
                }
                .setPositiveButton(R.string.bulk_move_to_folder) { _, _ ->
                    val entered = input.text?.toString().orEmpty()
                    input.text?.clear()
                    if (viewModel.isSessionEpochCurrent(epoch) && entered.isNotEmpty()) {
                        executeBulkMoveItemsToFolder(itemIds, targetFolderId, entered)
                    }
                }
                .setOnCancelListener {
                    input.text?.clear()
                }
                .show()
            return
        }
        executeBulkMoveItemsToFolder(itemIds, targetFolderId, null)
    }

    private fun executeBulkMoveItemsToFolder(
        itemIds: List<String>,
        targetFolderId: String?,
        masterPasswordProof: String?,
    ) {
        val session = viewModel.activeClientSession()
        if (session == null) {
            viewModel.setStatusMessage("Unlock your vault before moving items.")
            return
        }
        val state = viewModel.uiState.value
        if (state.isMutating) return
        if (LocalVaultImport.requiresKeyfile(session.snapshot)) {
            viewModel.setStatusMessage(getString(R.string.local_vault_keyfile_read_only))
            return
        }
        val dedupIds = itemIds.map { it.trim() }.filter { it.isNotEmpty() }.distinctBy { it.lowercase(Locale.ROOT) }
        if (dedupIds.isEmpty()) return

        // Cross-vault ownership guard: folders belong strictly to a single vault.
        val itemPool = if (state.mountedVaults.size > 1) {
            MultiVaultWorkspace.mergeItems(state.mountedVaults, null)
        } else {
            state.items
        }
        val itemsById = itemPool.associateBy { it.id.lowercase(Locale.ROOT) }
        val selectedVaultIds = dedupIds.mapNotNull { itemsById[it.lowercase(Locale.ROOT)]?.vaultId }.toSet()
        if (selectedVaultIds.size > 1 || selectedVaultIds.any { it != "primary" }) {
            viewModel.setStatusMessage(getString(R.string.bulk_cross_vault_blocked))
            return
        }

        val normalizedFolderId = targetFolderId?.trim()?.ifEmpty { null }
        val targetFolderUuid: UUID? = if (normalizedFolderId == null) {
            null
        } else {
            if (state.folders.none { it.id.equals(normalizedFolderId, ignoreCase = true) }) {
                viewModel.setStatusMessage(getString(R.string.bulk_no_folders))
                return
            }
            val parsedUuid = runCatching { UUID.fromString(normalizedFolderId) }.getOrNull()
            if (parsedUuid == null) {
                viewModel.setStatusMessage("Invalid folder ID.")
                return
            }
            parsedUuid
        }

        val isLocal = VaultClient.isLocalOrigin(session.snapshot.optString("server", ""))
        if (!isLocal && (!VaultWriteMode.ENABLED || session.access == null)) {
            viewModel.setStatusMessage("Connect to the server before moving items.")
            return
        }

        val epoch = viewModel.currentSessionEpoch()
        val submittedSelection = state.selectedItemIds
        val lockGen = AutofillSessionCache.currentLockGeneration()
        val snapshotItemsById = state.items.associateBy { it.id.lowercase(Locale.ROOT) }
        viewModel.setMutating(true)
        lifecycleScope.launch {
            try {
                val outcome = withContext(Dispatchers.IO) {
                    synchronized(vaultMutationLock) {
                        if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                        val verifiedProof = if (!masterPasswordProof.isNullOrEmpty()) {
                            VaultClient.verifyMasterPassword(session.snapshot, masterPasswordProof)
                            masterPasswordProof
                        } else {
                            null
                        }
                        val allowReprompt = verifiedProof != null
                        if (isLocal) {
                            var moveResult: BulkMoveResult? = null
                            var refreshed: JSONObject? = null
                            var committedLocalRevision: Long? = null
                            synchronized(VaultStore::class.java) {
                                if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                                val latest = vaultStore.read()
                                check(LocalVaultTransaction.isSameLocalVault(session.snapshot, latest)) {
                                    "The local vault changed. Reopen it before saving."
                                }
                                LocalVaultImport.requireWritableSnapshot(latest)
                                val preview = LocalVaultMutationSupport.bulkMoveFolderInSnapshot(
                                    snapshot = latest,
                                    ids = dedupIds,
                                    targetFolderId = normalizedFolderId,
                                    allowReprompt = allowReprompt,
                                )
                                if (preview.result.movedCount == 0) {
                                    moveResult = preview.result
                                } else {
                                    val committed = commitLocalItemMutation(session, epoch) { fresh ->
                                        val applied = LocalVaultMutationSupport.bulkMoveFolderInSnapshot(
                                            snapshot = fresh,
                                            ids = dedupIds,
                                            targetFolderId = normalizedFolderId,
                                            allowReprompt = allowReprompt,
                                        )
                                        moveResult = applied.result
                                        applied.snapshot
                                    } ?: return@synchronized null
                                    refreshed = committed.vault
                                    committedLocalRevision = committed.revision
                                }
                            }
                            val finalResult = moveResult ?: return@synchronized null
                            val nextVault = refreshed
                            if (nextVault == null) {
                                BulkMoveExecutionOutcome(
                                    result = finalResult,
                                    projection = null,
                                    contentVersion = null,
                                    syncedLocalVaultRevision = null,
                                )
                            } else {
                                if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                                session.vault = nextVault
                                val parsed = parseVaultProjection(nextVault)
                                if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                                val contentVer = AutofillSessionCache.updateIfLockGenerationMatches(lockGen, parsed.items)
                                    ?: return@synchronized null
                                BulkMoveExecutionOutcome(
                                    result = finalResult,
                                    projection = parsed,
                                    contentVersion = contentVer,
                                    syncedLocalVaultRevision = committedLocalRevision,
                                )
                            }
                        } else {
                            val movedIds = mutableListOf<String>()
                            val skippedIds = mutableListOf<String>()
                            val failed = mutableListOf<BulkMoveFailure>()
                            var authError: String? = null
                            var needsSync = false
                            val change = VaultClient.EditChange.folder(targetFolderUuid)
                            val proofString = verifiedProof.orEmpty()

                            for ((idx, id) in dedupIds.withIndex()) {
                                if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                                val item = snapshotItemsById[id.lowercase(Locale.ROOT)]
                                if (item == null || item.lifecycleState != "active" || item.collectionIds.isNotEmpty()) {
                                    skippedIds.add(id)
                                    continue
                                }
                                val currentFolder = item.folderId?.trim()?.ifEmpty { null }
                                val alreadyInTarget = if (normalizedFolderId == null) {
                                    currentFolder == null
                                } else {
                                    currentFolder != null && currentFolder.equals(normalizedFolderId, ignoreCase = true)
                                }
                                if (alreadyInTarget) {
                                    skippedIds.add(id)
                                    continue
                                }
                                if (item.reprompt && !allowReprompt) {
                                    failed.add(BulkMoveFailure(id = id, code = "reprompt_required"))
                                    continue
                                }
                                val uuid = runCatching { UUID.fromString(id) }.getOrNull()
                                if (uuid == null) {
                                    failed.add(BulkMoveFailure(id = id, code = "invalid_item"))
                                    continue
                                }
                                try {
                                    val prepared = vaultClient.prepareEdit(session, uuid, proofString)
                                    val editSynced = vaultClient.saveEdit(session, prepared, change, proofString) {
                                        viewModel.isSessionEpochCurrent(epoch)
                                    }
                                    if (!editSynced) {
                                        needsSync = true
                                    }
                                    movedIds.add(id)
                                } catch (_: VaultClient.EditConflict) {
                                    failed.add(BulkMoveFailure(id = id, code = "revision_conflict"))
                                } catch (_: VaultClient.EditProofRequired) {
                                    failed.add(BulkMoveFailure(id = id, code = "reprompt_required"))
                                } catch (e: SecurityException) {
                                    authError = e.message?.takeIf { it.isNotBlank() } ?: "Sign in again before moving items."
                                    for (remainingId in dedupIds.subList(idx, dedupIds.size)) {
                                        failed.add(BulkMoveFailure(id = remainingId, code = "auth_required"))
                                    }
                                    break
                                } catch (_: Exception) {
                                    failed.add(BulkMoveFailure(id = id, code = "move_failed"))
                                }
                            }

                            val finalResult = BulkMoveResult(
                                ok = failed.isEmpty(),
                                movedCount = movedIds.size,
                                skippedCount = skippedIds.size,
                                failedCount = failed.size,
                                movedIds = movedIds,
                                skippedIds = skippedIds,
                                failed = failed,
                            )
                            if (movedIds.isEmpty()) {
                                BulkMoveExecutionOutcome(
                                    result = finalResult,
                                    projection = null,
                                    contentVersion = null,
                                    syncedLocalVaultRevision = null,
                                    authError = authError,
                                    needsSync = needsSync,
                                )
                            } else {
                                val refreshResult = runCatching { vaultClient.refresh(session) }
                                val nextVault = refreshResult.getOrNull()
                                if (nextVault == null) {
                                    needsSync = true
                                    val err = refreshResult.exceptionOrNull()
                                    if (err is SecurityException && authError == null) {
                                        authError = err.message?.takeIf { it.isNotBlank() } ?: "Sign in again to refresh moved items."
                                    }
                                    BulkMoveExecutionOutcome(
                                        result = finalResult,
                                        projection = null,
                                        contentVersion = null,
                                        syncedLocalVaultRevision = null,
                                        authError = authError,
                                        needsSync = true,
                                    )
                                } else {
                                    if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                                    session.vault = nextVault
                                    val parsed = parseVaultProjection(nextVault)
                                    if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                                    val contentVer = AutofillSessionCache.updateIfLockGenerationMatches(lockGen, parsed.items)
                                        ?: return@synchronized null
                                    saveSnapshotIfCurrent(epoch, session.snapshot)
                                    needsSync = false
                                    BulkMoveExecutionOutcome(
                                        result = finalResult,
                                        projection = parsed,
                                        contentVersion = contentVer,
                                        syncedLocalVaultRevision = null,
                                        authError = authError,
                                        needsSync = false,
                                    )
                                }
                            }
                        }
                    }
                }
                if (outcome != null && viewModel.isSessionEpochCurrent(epoch)) {
                    val res = outcome.result
                    val summary = if (res.skippedCount == 0 && res.failedCount == 0) {
                        getString(R.string.bulk_moved_result_fmt, res.movedCount)
                    } else {
                        getString(R.string.bulk_moved_partial_fmt, res.movedCount, res.skippedCount, res.failedCount)
                    }
                    val syncNote = if (outcome.needsSync) " · Sync required to refresh moved items." else ""
                    val statusMsg = (outcome.authError?.let { "$it · $summary" } ?: summary) + syncNote
                    if (outcome.projection != null && outcome.contentVersion != null) {
                        viewModel.replaceItems(
                            newItems = outcome.projection.items,
                            statusMessage = statusMsg,
                            folders = outcome.projection.folders,
                            collections = outcome.projection.collections,
                            expectedEpoch = epoch,
                            expectedContentVersion = outcome.contentVersion,
                            syncedLocalVaultRevision = outcome.syncedLocalVaultRevision,
                        )
                    } else {
                        viewModel.setMutating(false)
                        viewModel.setStatusMessage(statusMsg)
                    }
                    viewModel.applySelectionAfterBulkMove(
                        remainingFailedIds = res.failed.map { it.id }.toSet(),
                        expectedEpoch = epoch,
                        submittedSelection = submittedSelection,
                        expectedContentVersion = outcome.contentVersion,
                    )
                    refreshLocalVaultFromStoreIfStale()
                } else if (viewModel.isSessionEpochCurrent(epoch)) {
                    viewModel.setMutating(false)
                }
            } catch (e: Exception) {
                viewModel.setMutating(false)
                refreshLocalVaultFromStoreIfStale()
                viewModel.setStatusMessage(
                    e.message?.takeIf { it.isNotBlank() } ?: "Unable to move selected items.",
                )
            }
        }
    }

    private fun signOut(prefs: SharedPreferences) {
        // Defense-in-depth: while locked, never erase a readable persisted local:// vault
        // without authenticating first (unlock -> Settings -> Sign Out). Allow lock-screen
        // sign-out only when unlocked, for remote server caches, or for unreadable-store recovery.
        val wasUnlocked = viewModel.uiState.value.unlocked
        val cachedServerUrl = viewModel.uiState.value.serverUrl
        val allowSignOut = synchronized(VaultStore::class.java) {
            canClearPersistedVaultOnSignOut(
                unlocked = wasUnlocked,
                cachedServerUrl = cachedServerUrl,
                readStoredSnapshot = { vaultStore.readWithState().snapshot },
            )
        }
        if (!allowSignOut) {
            viewModel.setStatusMessage("Unlock your local vault before signing out.")
            return
        }
        // Invalidate the in-memory session and increment sessionEpoch FIRST so any in-flight
        // background sync/mutation cannot recreate the snapshot after vaultStore.clear().
        viewModel.signOut()
        synchronized(VaultStore::class.java) {
            if (canClearPersistedVaultOnSignOut(
                    unlocked = wasUnlocked,
                    cachedServerUrl = cachedServerUrl,
                    readStoredSnapshot = { vaultStore.readWithState().snapshot },
                )
            ) {
                vaultStore.clear()
            }
        }
        biometricUnlock.clearEnrolledKey()
        pinUnlock.wipePin()
        prefs.edit()
            .remove(PREF_SERVER_URL)
            .remove(PREF_ACCOUNT_EMAIL)
            .remove(PREF_LOCAL_VAULT_NAME)
            .putBoolean(BiometricVaultUnlock.PREF_BIOMETRIC_ENABLED, false)
            .apply()
    }

    private fun decryptLocalCipherUrisByIndex(
        baseCipher: JSONObject,
        session: VaultClient.Session,
    ): Map<Int, String> {
        val projection = NativeSdk.execute(
            JSONObject()
                .put("op", "decrypt")
                .put("ciphers", org.json.JSONArray().put(baseCipher))
                .put("folders", org.json.JSONArray()),
            session.key,
        ) as? JSONObject ?: return emptyMap()
        val item = projection.optJSONArray("items")?.optJSONObject(0) ?: return emptyMap()
        val fields = item.optJSONArray("fields") ?: return emptyMap()
        val out = mutableMapOf<Int, String>()
        for (i in 0 until fields.length()) {
            val field = fields.optJSONObject(i) ?: continue
            val id = field.optString("id", "")
            if (id.startsWith("uri-")) {
                val idx = id.removePrefix("uri-").toIntOrNull() ?: continue
                val value = field.optString("value", "").trim()
                if (value.isNotEmpty()) {
                    out[idx] = value
                }
            }
        }
        return out
    }

    private fun encryptEditChangeForLocal(
        baseCipher: JSONObject,
        change: VaultClient.EditChange,
        session: VaultClient.Session,
    ): JSONObject {
        val field = change.fieldName()
        if (field == "favorite" || field == "moveFolder" || field == "removeFolder") {
            return JSONObject().put("field", field).put("value", change.rawValue())
        }
        if (field == "replaceUris") {
            val plainUris = change.rawValue() as JSONArray
            val encUris = JSONArray()
            for (i in 0 until plainUris.length()) {
                val row = plainUris.getJSONObject(i)
                val uriPlain = row.optString("uri", "").trim()
                if (uriPlain.isEmpty()) continue
                val enc = NativeSdk.execute(
                    JSONObject().put("op", "encrypt-item-edit").put("item", baseCipher)
                        .put("change", JSONObject().put("field", "website").put("value", uriPlain)),
                    session.key,
                ) as JSONObject
                encUris.put(
                    JSONObject()
                        .put("uri", enc.getString("value"))
                        .put("match", if (row.has("match") && !row.isNull("match")) row.getInt("match") else JSONObject.NULL),
                )
            }
            return JSONObject().put("field", "replaceUris").put("value", encUris)
        }
        if (field == "replaceFields") {
            val plainFields = change.rawValue() as JSONArray
            val encFields = JSONArray()
            for (i in 0 until plainFields.length()) {
                val row = plainFields.getJSONObject(i)
                val namePlain = row.optString("name", "").trim()
                val valPlain = row.optString("value", "")
                val fieldType = row.optInt("type", 0)
                if (namePlain.isEmpty() && valPlain.isEmpty()) continue
                val encName = NativeSdk.execute(
                    JSONObject().put("op", "encrypt-item-edit").put("item", baseCipher)
                        .put("change", JSONObject().put("field", "name").put("value", namePlain.ifEmpty { "Field" })),
                    session.key,
                ) as JSONObject
                val encVal = if (valPlain.isEmpty()) {
                    JSONObject.NULL
                } else {
                    (NativeSdk.execute(
                        JSONObject().put("op", "encrypt-item-edit").put("item", baseCipher)
                            .put("change", JSONObject().put("field", "notes").put("value", valPlain)),
                        session.key,
                    ) as JSONObject).getString("value")
                }
                encFields.put(
                    JSONObject()
                        .put("name", encName.getString("value"))
                        .put("value", encVal)
                        .put("type", fieldType)
                        .put("linkedId", JSONObject.NULL),
                )
            }
            return JSONObject().put("field", "replaceFields").put("value", encFields)
        }
        if (field.startsWith("sshKey.")) {
            val plainVal = change.rawValue()?.toString().orEmpty()
            val encVal = if (plainVal.isEmpty()) {
                ""
            } else {
                (NativeSdk.execute(
                    JSONObject().put("op", "encrypt-item-edit").put("item", baseCipher)
                        .put("change", JSONObject().put("field", "notes").put("value", plainVal)),
                    session.key,
                ) as JSONObject).getString("value")
            }
            return JSONObject().put("field", field).put("value", encVal)
        }
        val nativeField = resolveLocalNativeEditField(baseCipher, field)
        val nativeChange = JSONObject().put("field", nativeField).put("value", change.rawValue())
        val encrypted = NativeSdk.execute(
            JSONObject().put("op", "encrypt-item-edit").put("item", baseCipher).put("change", nativeChange),
            session.key,
        ) as JSONObject
        if (field == "additionalWebsite") {
            encrypted.put("field", "additionalWebsite")
        }
        return encrypted
    }

    private fun commitLocalItemMutation(
        session: VaultClient.Session,
        epoch: Long,
        change: (JSONObject) -> JSONObject,
    ): LocalMutationOutcome? {
        lateinit var refreshed: JSONObject
        val committed = synchronized(VaultStore::class.java) {
            if (!viewModel.isSessionEpochCurrent(epoch)) return null
            vaultStore.updateLocalWithRevision(session.snapshot, { viewModel.isSessionEpochCurrent(epoch) }) { latest ->
                change(latest).also { refreshed = VaultClient.decryptLocalSnapshot(it, session.key) }
            }.also {
                session.snapshot.put("sync", it.snapshot.getJSONObject("sync"))
            }
        }
        if (viewModel.isSessionEpochCurrent(epoch) && viewModel.currentUnlockMethod() == UnlockMethod.MasterPassword) {
            viewModel.exportUnlockKeyCopy()?.let { bytes ->
                try {
                    vaultStore.mirrorLocalEnvelopeBestEffort(committed.snapshot, String(bytes, Charsets.UTF_8))
                } finally {
                    bytes.fill(0)
                }
            }
        }
        return LocalMutationOutcome(refreshed, committed.revision)
    }

    private fun launchVaultDataImportPicker() {
        val session = viewModel.activeClientSession() ?: return
        if (LocalVaultImport.requiresKeyfile(session.snapshot)) {
            viewModel.setStatusMessage(getString(R.string.local_vault_keyfile_read_only))
            return
        }
        val isLocal = VaultClient.isLocalOrigin(session.snapshot.optString("server", ""))
        if (!isLocal && (!VaultWriteMode.ENABLED || session.access == null)) {
            viewModel.setStatusMessage(getString(R.string.import_failed_fmt, "Vault is read-only"))
            return
        }
        importVaultDataLauncher.launch(arrayOf("*/*"))
    }

    private fun resolveImportDisplayName(uri: Uri): String {
        val queried = runCatching {
            contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
                val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0 && cursor.moveToFirst() && !cursor.isNull(idx)) cursor.getString(idx) else null
            }
        }.getOrNull()
        return queried?.takeIf { it.isNotBlank() } ?: uri.lastPathSegment?.substringAfterLast('/') ?: "export"
    }

    private fun buildExistingDuplicateKeysJson(): JSONArray {
        val keys = JSONArray()
        for (item in viewModel.uiState.value.items) {
            if (item.lifecycleState != "active") continue
            val itemType = when (item.kind) {
                VaultCategory.Logins -> 1
                VaultCategory.Notes -> 2
                VaultCategory.Cards -> 3
                VaultCategory.Identities -> 4
                else -> continue
            }
            keys.put(
                JSONObject()
                    .put("itemType", itemType)
                    .put("name", item.name)
                    .put("username", item.username)
                    .put("uri", item.uri),
            )
        }
        return keys
    }

    private fun buildExistingFoldersJson(): JSONArray {
        val arr = JSONArray()
        for (folder in viewModel.uiState.value.folders) {
            arr.put(JSONObject().put("id", folder.id).put("name", folder.name))
        }
        return arr
    }

    private fun loadVaultImportFile(uri: Uri) {
        val epoch = viewModel.currentSessionEpoch()
        val fileName = resolveImportDisplayName(uri)
        lifecycleScope.launch {
            try {
                val rawBytes = withContext(Dispatchers.IO) {
                    val stream = contentResolver.openInputStream(uri)
                        ?: throw IllegalStateException("Unable to read selected file.")
                    stream.use { LocalVaultImport.readBoundedBytes(it, IMPORT_MAX_BYTES) }
                }
                if (!viewModel.isSessionEpochCurrent(epoch)) {
                    rawBytes.fill(0)
                    return@launch
                }
                if (rawBytes.isEmpty()) {
                    viewModel.setVaultImportError(getString(R.string.import_error_empty))
                    return@launch
                }
                viewModel.stagePendingVaultImportBytes(rawBytes, fileName, "auto")
                runVaultImportPreview("auto")
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (viewModel.isSessionEpochCurrent(epoch)) {
                    viewModel.setVaultImportError(
                        getString(R.string.import_failed_fmt, e.message ?: "Read failed"),
                    )
                }
            }
        }
    }

    private fun runVaultImportPreview(format: String) {
        val epoch = viewModel.currentSessionEpoch()
        val currentState = viewModel.uiState.value.importDialogState ?: return
        val bytesCopy = viewModel.copyPendingVaultImportBytes() ?: return
        val existingKeys = buildExistingDuplicateKeysJson()
        lifecycleScope.launch {
            try {
                val previewJson = withContext(Dispatchers.IO) {
                    try {
                        val b64 = Base64.encodeToString(bytesCopy, Base64.NO_WRAP)
                        val req = JSONObject()
                            .put("format", format)
                            .put("dryRun", true)
                            .put("dataBase64", b64)
                            .put("existingKeys", existingKeys)
                        NativeSdk.importPreviewRequest(req)
                    } finally {
                        bytesCopy.fill(0)
                    }
                }
                if (!viewModel.isSessionEpochCurrent(epoch)) return@launch
                val counts = previewJson.optJSONObject("counts") ?: JSONObject()
                val warningsArr = previewJson.optJSONArray("warnings") ?: JSONArray()
                val warnings = buildList {
                    for (i in 0 until warningsArr.length()) {
                        val w = warningsArr.optJSONObject(i) ?: continue
                        add(
                            VaultImportWarningRow(
                                line = if (w.has("line") && !w.isNull("line")) w.optInt("line") else null,
                                code = w.optString("code", ""),
                                message = w.optString("message", ""),
                            ),
                        )
                    }
                }
                val sampleArr = previewJson.optJSONArray("sampleItems") ?: JSONArray()
                val samples = buildList {
                    for (i in 0 until sampleArr.length()) {
                        val s = sampleArr.optJSONObject(i) ?: continue
                        add(
                            VaultImportSampleRow(
                                name = s.optString("name", ""),
                                kind = s.optString("kind", ""),
                                subtitle = s.optString("subtitle", ""),
                                isDuplicate = s.optBoolean("isDuplicate", false),
                            ),
                        )
                    }
                }
                val total = counts.optInt("total", 0)
                viewModel.setVaultImportPreview(
                    currentState.copy(
                        selectedFormat = format,
                        detectedFormat = previewJson.optString("format", format),
                        totalCount = total,
                        loginCount = counts.optInt("login", 0),
                        noteCount = counts.optInt("note", 0),
                        cardCount = counts.optInt("card", 0),
                        identityCount = counts.optInt("identity", 0),
                        sshKeyCount = counts.optInt("sshKey", 0),
                        folderCount = previewJson.optInt("folderCount", 0),
                        duplicateCount = previewJson.optInt("duplicateCount", 0),
                        skippedCount = previewJson.optInt("skippedCount", 0),
                        warnings = warnings,
                        sampleItems = samples,
                        isPreviewReady = total > 0,
                        errorMessage = if (total == 0) getString(R.string.import_error_no_items) else null,
                    ),
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (viewModel.isSessionEpochCurrent(epoch)) {
                    val msg = e.message.orEmpty()
                    val localized = when {
                        msg.startsWith("empty_input") -> getString(R.string.import_error_empty)
                        msg.startsWith("encrypted_export_unsupported") ->
                            getString(R.string.import_error_encrypted_unsupported)
                        msg.startsWith("unsupported_format") -> getString(R.string.import_error_unsupported)
                        else -> getString(R.string.import_failed_fmt, msg.ifBlank { "Parse failed" })
                    }
                    viewModel.setVaultImportError(localized)
                }
            }
        }
    }

    private fun commitVaultDataImport() {
        val session = viewModel.activeClientSession() ?: return
        val dialogState = viewModel.uiState.value.importDialogState ?: return
        if (dialogState.isCommitting || viewModel.uiState.value.isMutating) return
        val bytesCopy = viewModel.copyPendingVaultImportBytes() ?: return
        val epoch = viewModel.currentSessionEpoch()
        val lockGen = AutofillSessionCache.currentLockGeneration()
        val existingKeys = buildExistingDuplicateKeysJson()
        val existingFolders = buildExistingFoldersJson()

        viewModel.setMutating(true)
        viewModel.setVaultImportProgress(true, getString(R.string.import_importing))
        lifecycleScope.launch {
            try {
                val (refreshResult, importedCount, foldersAdded, skippedDuplicates) = withContext(Dispatchers.IO) {
                    val batch = try {
                        val b64 = Base64.encodeToString(bytesCopy, Base64.NO_WRAP)
                        val req = JSONObject()
                            .put("format", dialogState.selectedFormat)
                            .put("skipDuplicates", dialogState.skipDuplicates)
                            .put("dataBase64", b64)
                            .put("existingKeys", existingKeys)
                            .put("existingFolders", existingFolders)
                        NativeSdk.prepareEncryptedImportBatch(req, session.key)
                    } finally {
                        bytesCopy.fill(0)
                    }

                    val foldersArr = batch.optJSONArray("foldersToCreate") ?: JSONArray()
                    val ciphersArr = batch.optJSONArray("ciphersToCreate") ?: JSONArray()
                    val duplicatesSkipped = batch.optInt("duplicatesSkipped", 0)
                    val isLocal = VaultClient.isLocalOrigin(session.snapshot.optString("server", ""))

                    if (isLocal) {
                        LocalVaultImport.requireWritableSnapshot(session.snapshot)
                        var createdFolders = 0
                        var createdCiphers = 0
                        val outcome = synchronized(vaultMutationLock) {
                            commitLocalItemMutation(session, epoch) { latest ->
                                var working = latest
                                val folderMap = mutableMapOf<String, String>()
                                for (i in 0 until foldersArr.length()) {
                                    val f = foldersArr.getJSONObject(i)
                                    val tempId = f.getString("tempId")
                                    val encName = f.getString("name")
                                    val fm = LocalVaultMutationSupport.createFolderInSnapshot(working, encName)
                                    working = fm.updatedSnapshot
                                    folderMap[tempId] = fm.targetId.toString()
                                    createdFolders += 1
                                }
                                for (i in 0 until ciphersArr.length()) {
                                    val cipher = JSONObject(ciphersArr.getJSONObject(i).toString())
                                    val rawFolder = cipher.optString("folderId", "")
                                    if (rawFolder.isNotEmpty() && folderMap.containsKey(rawFolder)) {
                                        cipher.put("folderId", folderMap[rawFolder])
                                    }
                                    val cm = LocalVaultMutationSupport.createCipherInSnapshot(working, cipher)
                                    working = cm.updatedSnapshot
                                    createdCiphers += 1
                                }
                                LocalVaultImport.requireLocalExportableSize(working)
                                working
                            }
                        } ?: return@withContext null
                        if (!viewModel.isSessionEpochCurrent(epoch)) return@withContext null
                        session.vault = outcome.vault
                        val parsed = parseVaultProjection(outcome.vault)
                        val contentVer = AutofillSessionCache.updateIfLockGenerationMatches(lockGen, parsed.items)
                            ?: return@withContext null
                        val refresh = MutationRefreshResult(parsed, contentVer, outcome.revision)
                        Quadruple(refresh, createdCiphers, createdFolders, duplicatesSkipped)
                    } else {
                        val currentCheck = java.util.function.BooleanSupplier {
                            viewModel.isSessionEpochCurrent(epoch)
                        }
                        synchronized(vaultMutationLock) {
                            val folderMap = mutableMapOf<String, String>()
                            var createdFolders = 0
                            var createdCiphers = 0
                            try {
                                for (i in 0 until foldersArr.length()) {
                                    if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                                    val f = foldersArr.getJSONObject(i)
                                    val realId = vaultClient.createFolderEncrypted(session, f.getString("name"), currentCheck)
                                    folderMap[f.getString("tempId")] = realId.toString()
                                    createdFolders += 1
                                }
                                val totalCiphers = ciphersArr.length()
                                for (i in 0 until totalCiphers) {
                                    if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                                    runOnUiThread {
                                        viewModel.setVaultImportProgress(
                                            true,
                                            "${getString(R.string.import_importing)} (${i + 1}/$totalCiphers)",
                                        )
                                    }
                                    val cipher = JSONObject(ciphersArr.getJSONObject(i).toString())
                                    val rawFolder = cipher.optString("folderId", "")
                                    if (rawFolder.isNotEmpty() && folderMap.containsKey(rawFolder)) {
                                        cipher.put("folderId", folderMap[rawFolder])
                                    }
                                    vaultClient.createCipherEncrypted(session, cipher, currentCheck)
                                    createdCiphers += 1
                                }
                                val refreshed = vaultClient.refresh(session)
                                if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                                session.vault = refreshed
                                val parsed = parseVaultProjection(refreshed)
                                val contentVer = AutofillSessionCache.updateIfLockGenerationMatches(lockGen, parsed.items)
                                    ?: return@synchronized null
                                saveSnapshotIfCurrent(epoch, session.snapshot)
                                val refresh = MutationRefreshResult(parsed, contentVer, null)
                                Quadruple(refresh, createdCiphers, createdFolders, duplicatesSkipped)
                            } catch (e: Exception) {
                                if ((createdFolders > 0 || createdCiphers > 0) && viewModel.isSessionEpochCurrent(epoch)) {
                                    runCatching {
                                        val reconciled = vaultClient.refresh(session)
                                        if (viewModel.isSessionEpochCurrent(epoch)) {
                                            session.vault = reconciled
                                            val parsed = parseVaultProjection(reconciled)
                                            val contentVer = AutofillSessionCache.updateIfLockGenerationMatches(lockGen, parsed.items)
                                            saveSnapshotIfCurrent(epoch, session.snapshot)
                                            if (contentVer != null) {
                                                runOnUiThread {
                                                    viewModel.replaceItems(
                                                        newItems = parsed.items,
                                                        statusMessage = null,
                                                        folders = parsed.folders,
                                                        collections = parsed.collections,
                                                        expectedEpoch = epoch,
                                                        expectedContentVersion = contentVer,
                                                        syncedLocalVaultRevision = null,
                                                    )
                                                }
                                            }
                                        }
                                    }
                                }
                                throw e
                            }
                        }
                    }
                } ?: return@launch

                viewModel.clearPendingVaultImport()
                val doneMsg = getString(R.string.import_done_fmt, importedCount, foldersAdded, skippedDuplicates)
                viewModel.replaceItems(
                    newItems = refreshResult.projection.items,
                    statusMessage = doneMsg,
                    folders = refreshResult.projection.folders,
                    collections = refreshResult.projection.collections,
                    expectedEpoch = epoch,
                    expectedContentVersion = refreshResult.contentVersion,
                    syncedLocalVaultRevision = refreshResult.syncedLocalVaultRevision,
                )
                refreshLocalVaultFromStoreIfStale()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (viewModel.isSessionEpochCurrent(epoch)) {
                    viewModel.setMutating(false)
                    viewModel.setVaultImportError(
                        getString(R.string.import_failed_fmt, e.message ?: "Import failed"),
                    )
                    refreshLocalVaultFromStoreIfStale()
                }
            } finally {
                bytesCopy.fill(0)
            }
        }
    }

    private data class Quadruple<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)

    private fun prepareEncryptedLocalVaultExport(masterPasswordProof: String? = null) {
        if (viewModel.uiState.value.isMutating) return
        val session = viewModel.activeClientSession() ?: return
        if (LocalVaultImport.requiresKeyfile(session.snapshot)) {
            viewModel.setStatusMessage(getString(R.string.local_vault_keyfile_read_only))
            return
        }
        val pwBytes = when {
            !masterPasswordProof.isNullOrEmpty() -> masterPasswordProof.toByteArray(Charsets.UTF_8)
            viewModel.currentUnlockMethod() == UnlockMethod.MasterPassword -> viewModel.exportUnlockKeyCopy()
            else -> null
        }
        if (pwBytes == null) {
            viewModel.setStatusMessage(getString(R.string.status_local_vault_export_require_password))
            return
        }
        val epoch = viewModel.currentSessionEpoch()
        viewModel.setMutating(true)
        lifecycleScope.launch {
            try {
                val snapshotToSeal = if (VaultClient.isLocalOrigin(session.snapshot.optString("server", ""))) {
                    withContext(Dispatchers.IO) {
                        synchronized(VaultStore::class.java) {
                            if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                            resolveAuthoritativeLocalExportSnapshot(
                                sessionSnapshot = session.snapshot,
                                readStoredSnapshot = { vaultStore.read() },
                            )
                        }
                    } ?: return@launch
                } else {
                    session.snapshot
                }
                if (LocalVaultImport.requiresKeyfile(snapshotToSeal)) {
                    viewModel.setStatusMessage(getString(R.string.local_vault_keyfile_read_only))
                    return@launch
                }
                val sealed = withContext(Dispatchers.Default) {
                    val bytes = LocalVaultMutationSupport.sealSnapshotBytes(snapshotToSeal, String(pwBytes, Charsets.UTF_8))
                    try {
                        validateExportedLocalVaultBytes(bytes, LOCAL_VAULT_MAX_BYTES)
                    } catch (e: Exception) {
                        bytes.fill(0)
                        throw e
                    }
                    bytes
                }
                if (!viewModel.isSessionEpochCurrent(epoch)) {
                    sealed.fill(0)
                    return@launch
                }
                // Files can background and lock Claviger; only the encrypted bytes cross that boundary.
                viewModel.prepareLocalVaultExport(sealed)
                exportLocalVaultLauncher.launch("claviger-vault.claviger")
            } catch (e: CancellationException) {
                viewModel.clearPendingLocalVaultExport()
                throw e
            } catch (_: Exception) {
                viewModel.clearPendingLocalVaultExport()
                viewModel.setStatusMessage(getString(R.string.status_local_vault_export_prepare_failed))
            } finally {
                pwBytes.fill(0)
                if (viewModel.isSessionEpochCurrent(epoch)) {
                    viewModel.setMutating(false)
                    refreshLocalVaultFromStoreIfStale()
                }
            }
        }
    }

    private fun saveLocalVaultExport(uri: Uri, sealed: ByteArray) {
        lifecycleScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    validateExportedLocalVaultBytes(sealed, LOCAL_VAULT_MAX_BYTES)
                    writeSealedVaultDocument(uri, sealed)
                }
                viewModel.setStatusMessage(getString(R.string.status_local_vault_exported))
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                viewModel.setStatusMessage(getString(R.string.status_local_vault_export_save_failed))
            } finally {
                sealed.fill(0)
            }
        }
    }

    private fun prepareDecryptedJsonExport(masterPasswordProof: String) {
        val session = viewModel.activeClientSession() ?: return
        val epoch = viewModel.currentSessionEpoch()
        viewModel.setMutating(true)
        lifecycleScope.launch {
            try {
                val jsonBytes = withContext(Dispatchers.Default) {
                    // Verify master password proof against the active vault snapshot before exporting plaintext JSON.
                    if (masterPasswordProof.isEmpty()) {
                        throw IllegalArgumentException(getString(R.string.status_local_vault_export_require_password))
                    }
                    VaultClient.verifyMasterPassword(session.snapshot, masterPasswordProof)
                    val state = viewModel.uiState.value
                    VaultExportBuilder.buildDecryptedJson(state.items, state.folders).toByteArray(Charsets.UTF_8)
                }
                if (!viewModel.isSessionEpochCurrent(epoch)) {
                    jsonBytes.fill(0)
                    return@launch
                }
                pendingDecryptedExportBytes?.fill(0)
                pendingDecryptedExportBytes = jsonBytes
                pendingDecryptedExportEpoch = epoch
                exportDecryptedJsonLauncher.launch("claviger-vault-export.json")
            } catch (e: Exception) {
                viewModel.setStatusMessage(e.message?.takeIf { it.isNotBlank() } ?: getString(R.string.status_export_failed))
            } finally {
                if (viewModel.isSessionEpochCurrent(epoch)) viewModel.setMutating(false)
            }
        }
    }

    private fun prepareEmergencyKitPdfExport() {
        val state = viewModel.uiState.value
        val epoch = viewModel.currentSessionEpoch()
        viewModel.setMutating(true)
        lifecycleScope.launch {
            try {
                val pdfBytes = withContext(Dispatchers.Default) {
                    val doc = android.graphics.pdf.PdfDocument()
                    val pageInfo = android.graphics.pdf.PdfDocument.PageInfo.Builder(595, 842, 1).create()
                    val page = doc.startPage(pageInfo)
                    val canvas = page.canvas
                    val titlePaint = android.graphics.Paint().apply {
                        color = android.graphics.Color.BLACK
                        textSize = 20f
                        isFakeBoldText = true
                        isAntiAlias = true
                    }
                    val bodyPaint = android.graphics.Paint().apply {
                        color = android.graphics.Color.DKGRAY
                        textSize = 12f
                        isAntiAlias = true
                    }
                    val lines = VaultExportBuilder.buildEmergencyKitLines(
                        accountEmail = state.email,
                        vaultSource = if (VaultClient.isLocalOrigin(state.serverUrl)) {
                            state.localVaultName.orEmpty().ifBlank { "Local .claviger file" }
                        } else {
                            state.serverUrl
                        },
                        activeItemCount = state.items.count { it.lifecycleState == "active" },
                        folderCount = state.folders.size,
                        generatedDate = java.time.LocalDate.now().toString(),
                    )
                    var y = 64f
                    lines.forEachIndexed { idx, line ->
                        canvas.drawText(line, 48f, y, if (idx == 0) titlePaint else bodyPaint)
                        y += if (idx == 0) 32f else 22f
                    }
                    doc.finishPage(page)
                    val out = java.io.ByteArrayOutputStream()
                    doc.writeTo(out)
                    doc.close()
                    out.toByteArray()
                }
                if (!viewModel.isSessionEpochCurrent(epoch)) return@launch
                pendingEmergencyKitPdfBytes?.fill(0)
                pendingEmergencyKitPdfBytes = pdfBytes
                pendingEmergencyKitExportEpoch = epoch
                exportEmergencyKitPdfLauncher.launch("Claviger-Emergency-Kit.pdf")
            } catch (e: Exception) {
                viewModel.setStatusMessage(e.message?.takeIf { it.isNotBlank() } ?: getString(R.string.status_export_failed))
            } finally {
                if (viewModel.isSessionEpochCurrent(epoch)) viewModel.setMutating(false)
            }
        }
    }

    private fun saveGenericExportBytes(uri: Uri, payload: ByteArray, successMessage: String) {
        lifecycleScope.launch {
            try {
                withContext(Dispatchers.IO) {
                    writeSealedVaultDocument(uri, payload)
                }
                viewModel.setStatusMessage(successMessage)
            } catch (_: Exception) {
                viewModel.setStatusMessage(getString(R.string.status_export_failed))
            } finally {
                payload.fill(0)
            }
        }
    }

    private fun startAttachmentUpload(item: VaultItemSummary, masterPasswordProof: String) {
        val session = viewModel.activeClientSession() ?: return
        if (VaultClient.isLocalOrigin(session.snapshot.optString("server", ""))) {
            viewModel.setStatusMessage(getString(R.string.status_attachment_server_only))
            return
        }
        val proof = masterPasswordProof.ifBlank {
            if (viewModel.currentUnlockMethod() == UnlockMethod.MasterPassword) {
                viewModel.exportUnlockKeyCopy()?.let { bytes ->
                    try { String(bytes, Charsets.UTF_8) } finally { bytes.fill(0) }
                }.orEmpty()
            } else {
                ""
            }
        }
        if (proof.isEmpty()) {
            viewModel.setStatusMessage(getString(R.string.status_attachment_proof_required))
            return
        }
        pendingAttachmentUploadItemId = item.id
        pendingAttachmentUploadProof = proof
        uploadAttachmentPickerLauncher.launch(arrayOf("*/*"))
    }

    private fun performAttachmentUpload(itemId: String, fileUri: Uri, proof: String) {
        val session = viewModel.activeClientSession() ?: return
        val epoch = viewModel.currentSessionEpoch()
        val lockGen = AutofillSessionCache.currentLockGeneration()
        viewModel.setMutating(true)
        lifecycleScope.launch {
            try {
                val refreshed = withContext(Dispatchers.IO) {
                    vaultClient.changeAttachment(
                        session,
                        vaultStore,
                        UUID.fromString(itemId),
                        null,
                        contentResolver,
                        fileUri,
                        proof,
                        false,
                    ) { viewModel.isSessionEpochCurrent(epoch) }
                    val parsed = parseVaultProjection(session.vault)
                    val contentVer = AutofillSessionCache.updateIfLockGenerationMatches(lockGen, parsed.items)
                        ?: return@withContext null
                    MutationRefreshResult(parsed, contentVer, null)
                }
                if (refreshed != null) {
                    viewModel.replaceItems(
                        newItems = refreshed.projection.items,
                        statusMessage = getString(R.string.status_attachment_uploaded),
                        folders = refreshed.projection.folders,
                        collections = refreshed.projection.collections,
                        expectedEpoch = epoch,
                        expectedContentVersion = refreshed.contentVersion,
                    )
                }
            } catch (e: Exception) {
                viewModel.setMutating(false)
                viewModel.setStatusMessage(e.message?.takeIf { it.isNotBlank() } ?: getString(R.string.status_attachment_upload_failed))
            }
        }
    }

    private fun performAttachmentRemove(item: VaultItemSummary, attachment: VaultAttachmentSummary, masterPasswordProof: String) {
        val session = viewModel.activeClientSession() ?: return
        if (VaultClient.isLocalOrigin(session.snapshot.optString("server", ""))) {
            viewModel.setStatusMessage(getString(R.string.status_attachment_server_only))
            return
        }
        val proof = masterPasswordProof.ifBlank {
            if (viewModel.currentUnlockMethod() == UnlockMethod.MasterPassword) {
                viewModel.exportUnlockKeyCopy()?.let { bytes ->
                    try { String(bytes, Charsets.UTF_8) } finally { bytes.fill(0) }
                }.orEmpty()
            } else {
                ""
            }
        }
        if (proof.isEmpty()) {
            viewModel.setStatusMessage(getString(R.string.status_attachment_proof_required))
            return
        }
        val epoch = viewModel.currentSessionEpoch()
        val lockGen = AutofillSessionCache.currentLockGeneration()
        viewModel.setMutating(true)
        lifecycleScope.launch {
            try {
                val refreshed = withContext(Dispatchers.IO) {
                    vaultClient.changeAttachment(
                        session,
                        vaultStore,
                        UUID.fromString(item.id),
                        attachment.id,
                        contentResolver,
                        null,
                        proof,
                        false,
                    ) { viewModel.isSessionEpochCurrent(epoch) }
                    val parsed = parseVaultProjection(session.vault)
                    val contentVer = AutofillSessionCache.updateIfLockGenerationMatches(lockGen, parsed.items)
                        ?: return@withContext null
                    MutationRefreshResult(parsed, contentVer, null)
                }
                if (refreshed != null) {
                    viewModel.replaceItems(
                        newItems = refreshed.projection.items,
                        statusMessage = getString(R.string.status_attachment_removed),
                        folders = refreshed.projection.folders,
                        collections = refreshed.projection.collections,
                        expectedEpoch = epoch,
                        expectedContentVersion = refreshed.contentVersion,
                    )
                }
            } catch (e: Exception) {
                viewModel.setMutating(false)
                viewModel.setStatusMessage(e.message?.takeIf { it.isNotBlank() } ?: getString(R.string.status_attachment_remove_failed))
            }
        }
    }

    private fun resolveDocumentSize(uri: Uri): Long? =
        runCatching {
            contentResolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use { cursor ->
                val idx = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (idx >= 0 && cursor.moveToFirst() && !cursor.isNull(idx)) cursor.getLong(idx) else null
            }
        }.getOrNull()

    private fun writeSealedVaultDocument(uri: Uri, sealed: ByteArray) {
        writeSealedBytesToStream(
            sealed = sealed,
            openStream = { mode -> contentResolver.openOutputStream(uri, mode) },
        )
    }

    private fun createVaultFolder(name: String) {
        val session = viewModel.activeClientSession() ?: return
        if (LocalVaultImport.requiresKeyfile(session.snapshot)) {
            viewModel.setStatusMessage(getString(R.string.local_vault_keyfile_read_only))
            return
        }
        if (viewModel.uiState.value.isMutating) return
        val epoch = viewModel.currentSessionEpoch()
        val lockGen = AutofillSessionCache.currentLockGeneration()
        viewModel.setMutating(true)
        lifecycleScope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    synchronized(vaultMutationLock) {
                        val isLocal = VaultClient.isLocalOrigin(session.snapshot.optString("server", ""))
                        val (refreshed, committedLocalRevision) = if (isLocal) {
                            val enc = NativeSdk.execute(
                                JSONObject().put("op", "encrypt-item").put("name", name.trim())
                                    .put("operation", UUID.randomUUID().toString()).put("notes", ""),
                                session.key,
                            ) as JSONObject
                            val outcome = commitLocalItemMutation(session, epoch) { latest ->
                                LocalVaultMutationSupport.createFolderInSnapshot(latest, enc.getString("name")).updatedSnapshot
                            } ?: return@synchronized null
                            outcome.vault to outcome.revision
                        } else {
                            vaultClient.createFolder(session, name) { viewModel.isSessionEpochCurrent(epoch) }
                            vaultClient.refresh(session) to null
                        }
                        if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                        session.vault = refreshed
                        val parsed = parseVaultProjection(refreshed)
                        val contentVer = AutofillSessionCache.updateIfLockGenerationMatches(lockGen, parsed.items)
                            ?: return@synchronized null
                        if (!isLocal) saveSnapshotIfCurrent(epoch, session.snapshot)
                        MutationRefreshResult(parsed, contentVer, committedLocalRevision)
                    }
                }
                if (result != null) {
                    viewModel.replaceItems(
                        newItems = result.projection.items,
                        statusMessage = "Folder created",
                        folders = result.projection.folders,
                        collections = result.projection.collections,
                        expectedEpoch = epoch,
                        expectedContentVersion = result.contentVersion,
                        syncedLocalVaultRevision = result.syncedLocalVaultRevision,
                    )
                    refreshLocalVaultFromStoreIfStale()
                }
            } catch (e: Exception) {
                viewModel.setMutating(false)
                refreshLocalVaultFromStoreIfStale()
                viewModel.setStatusMessage(e.message?.takeIf { it.isNotBlank() } ?: "Unable to create folder.")
            }
        }
    }

    private fun renameVaultFolder(folderId: String, newName: String) {
        val session = viewModel.activeClientSession() ?: return
        if (LocalVaultImport.requiresKeyfile(session.snapshot)) {
            viewModel.setStatusMessage(getString(R.string.local_vault_keyfile_read_only))
            return
        }
        if (viewModel.uiState.value.isMutating) return
        val epoch = viewModel.currentSessionEpoch()
        val lockGen = AutofillSessionCache.currentLockGeneration()
        viewModel.setMutating(true)
        lifecycleScope.launch {
            try {
                val uuid = UUID.fromString(folderId)
                val result = withContext(Dispatchers.IO) {
                    synchronized(vaultMutationLock) {
                        val isLocal = VaultClient.isLocalOrigin(session.snapshot.optString("server", ""))
                        val (refreshed, committedLocalRevision) = if (isLocal) {
                            val enc = NativeSdk.execute(
                                JSONObject().put("op", "encrypt-item").put("name", newName.trim())
                                    .put("operation", UUID.randomUUID().toString()).put("notes", ""),
                                session.key,
                            ) as JSONObject
                            val outcome = commitLocalItemMutation(session, epoch) { latest ->
                                LocalVaultMutationSupport.renameFolderInSnapshot(latest, uuid, enc.getString("name"))
                            } ?: return@synchronized null
                            outcome.vault to outcome.revision
                        } else {
                            vaultClient.updateFolder(session, uuid, newName) { viewModel.isSessionEpochCurrent(epoch) }
                            vaultClient.refresh(session) to null
                        }
                        if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                        session.vault = refreshed
                        val parsed = parseVaultProjection(refreshed)
                        val contentVer = AutofillSessionCache.updateIfLockGenerationMatches(lockGen, parsed.items)
                            ?: return@synchronized null
                        if (!isLocal) saveSnapshotIfCurrent(epoch, session.snapshot)
                        MutationRefreshResult(parsed, contentVer, committedLocalRevision)
                    }
                }
                if (result != null) {
                    viewModel.replaceItems(
                        newItems = result.projection.items,
                        statusMessage = "Folder renamed",
                        folders = result.projection.folders,
                        collections = result.projection.collections,
                        expectedEpoch = epoch,
                        expectedContentVersion = result.contentVersion,
                        syncedLocalVaultRevision = result.syncedLocalVaultRevision,
                    )
                    refreshLocalVaultFromStoreIfStale()
                }
            } catch (e: Exception) {
                viewModel.setMutating(false)
                refreshLocalVaultFromStoreIfStale()
                viewModel.setStatusMessage(e.message?.takeIf { it.isNotBlank() } ?: "Unable to rename folder.")
            }
        }
    }

    private fun deleteVaultFolder(folderId: String) {
        val session = viewModel.activeClientSession() ?: return
        if (LocalVaultImport.requiresKeyfile(session.snapshot)) {
            viewModel.setStatusMessage(getString(R.string.local_vault_keyfile_read_only))
            return
        }
        if (viewModel.uiState.value.isMutating) return
        val epoch = viewModel.currentSessionEpoch()
        val lockGen = AutofillSessionCache.currentLockGeneration()
        viewModel.setMutating(true)
        lifecycleScope.launch {
            try {
                val uuid = UUID.fromString(folderId)
                val result = withContext(Dispatchers.IO) {
                    synchronized(vaultMutationLock) {
                        val isLocal = VaultClient.isLocalOrigin(session.snapshot.optString("server", ""))
                        val (refreshed, committedLocalRevision) = if (isLocal) {
                            val outcome = commitLocalItemMutation(session, epoch) { latest ->
                                LocalVaultMutationSupport.deleteFolderFromSnapshot(latest, uuid)
                            } ?: return@synchronized null
                            outcome.vault to outcome.revision
                        } else {
                            vaultClient.deleteFolder(session, uuid) { viewModel.isSessionEpochCurrent(epoch) }
                            vaultClient.refresh(session) to null
                        }
                        if (!viewModel.isSessionEpochCurrent(epoch)) return@synchronized null
                        session.vault = refreshed
                        val parsed = parseVaultProjection(refreshed)
                        val contentVer = AutofillSessionCache.updateIfLockGenerationMatches(lockGen, parsed.items)
                            ?: return@synchronized null
                        if (!isLocal) saveSnapshotIfCurrent(epoch, session.snapshot)
                        MutationRefreshResult(parsed, contentVer, committedLocalRevision)
                    }
                }
                if (result != null) {
                    viewModel.replaceItems(
                        newItems = result.projection.items,
                        statusMessage = "Folder deleted",
                        folders = result.projection.folders,
                        collections = result.projection.collections,
                        expectedEpoch = epoch,
                        expectedContentVersion = result.contentVersion,
                        syncedLocalVaultRevision = result.syncedLocalVaultRevision,
                    )
                    refreshLocalVaultFromStoreIfStale()
                }
            } catch (e: Exception) {
                viewModel.setMutating(false)
                refreshLocalVaultFromStoreIfStale()
                viewModel.setStatusMessage(e.message?.takeIf { it.isNotBlank() } ?: "Unable to delete folder.")
            }
        }
    }
}

internal fun <T> verifyRepromptWithActiveSession(
    activeSessionSnapshot: T?,
    enteredPassword: String,
    unlockVerifier: (T, String) -> Boolean,
): Boolean {
    if (activeSessionSnapshot == null || enteredPassword.isEmpty()) return false
    return runCatching { unlockVerifier(activeSessionSnapshot, enteredPassword) }.getOrDefault(false)
}

internal fun shouldUnlockPendingLocalVault(
    pending: PendingLocalVault?,
    credentials: AuthCredentials,
): Boolean {
    if (pending == null) return false
    if (credentials.cachedOnly) return true
    return LocalVaultImport.matchesCredentials(
        pending = pending,
        serverUrl = credentials.serverUrl,
        email = credentials.email,
    )
}

internal class ExistingLocalVaultFileException : IllegalStateException("Selected file already contains data.")

internal fun requireEmptyNewVaultDocument(
    reportedSize: Long?,
    peekFirstByte: () -> Int?,
) {
    if (reportedSize != null && reportedSize > 0L) {
        throw ExistingLocalVaultFileException()
    }
    // Always verify emptiness from the stream even when a provider reports 0 bytes,
    // because stale size metadata must never authorize truncating an existing file.
    val firstByte = try {
        peekFirstByte()
    } catch (e: Exception) {
        throw IllegalStateException("Unable to verify that the destination file is empty.", e)
    } ?: throw IllegalStateException("Unable to verify that the destination file is empty.")
    if (firstByte >= 0) {
        throw ExistingLocalVaultFileException()
    }
}

internal data class LocalImportDevicePlan(
    val snapshot: JSONObject,
    val clearStore: Boolean,
    val requireSignOut: Boolean,
)

internal fun resolveLocalImportForDevice(
    existing: JSONObject?,
    imported: JSONObject,
): LocalImportDevicePlan {
    // Zero-data-loss Sign-Out gate: never overwrite or clear an active local:// vault on this device
    // (whether stale setup, newer backup, different local vault, or keyfile vault) without Sign Out.
    if (existing != null && VaultClient.isLocalOrigin(existing.optString("server", ""))) {
        return LocalImportDevicePlan(snapshot = existing, clearStore = false, requireSignOut = true)
    }
    if (LocalVaultImport.requiresKeyfile(imported)) {
        return LocalImportDevicePlan(snapshot = imported, clearStore = true, requireSignOut = false)
    }
    return LocalImportDevicePlan(snapshot = imported, clearStore = false, requireSignOut = false)
}

internal fun canSignOutFromLockScreen(
    hasPersistedVault: Boolean,
    cachedServerUrl: String,
): Boolean =
    hasPersistedVault && cachedServerUrl.isNotBlank() && !VaultClient.isLocalOrigin(cachedServerUrl)

internal fun canClearPersistedVaultOnSignOut(
    unlocked: Boolean,
    cachedServerUrl: String,
    readStoredSnapshot: () -> JSONObject?,
): Boolean {
    if (unlocked) return true
    return try {
        val stored = readStoredSnapshot()
        stored == null || !VaultClient.isLocalOrigin(stored.optString("server", ""))
    } catch (_: Exception) {
        // Allow recovery sign-out for an unreadable remote server cache;
        // fail closed for local:// or unknown origins so transient errors never erase local vaults.
        cachedServerUrl.isNotBlank() && !VaultClient.isLocalOrigin(cachedServerUrl)
    }
}

internal fun requireCanReplaceCachedVaultForOnlineSignIn(existing: JSONObject?) {
    if (existing != null && VaultClient.isLocalOrigin(existing.optString("server", ""))) {
        throw IllegalStateException(
            "Unlock and sign out of the current local vault in Settings before signing in to another account.",
        )
    }
}

internal fun validateExportedLocalVaultBytes(
    sealed: ByteArray,
    maxBytes: Int = LocalVaultImport.MAX_LOCAL_VAULT_BYTES,
) {
    if (sealed.isEmpty() || sealed.size > maxBytes) {
        throw IllegalStateException("Exported local vault exceeds the maximum supported archive size.")
    }
    LocalVaultImport.parseAndValidate(
        rawBytes = sealed,
        displayName = "claviger-vault.claviger",
        maxBytes = maxBytes,
    )
}

internal fun resolveLocalNativeEditField(baseCipher: JSONObject, field: String): String =
    when {
        field == "additionalWebsite" -> "website"
        field == "changePassword" && !LocalVaultMutationSupport.hasExistingEncryptedPassword(baseCipher) -> "password"
        else -> field
    }

internal fun shouldReloadLocalVaultFromStore(
    unlocked: Boolean,
    isMutating: Boolean,
    serverOrigin: String,
    requiresKeyfile: Boolean,
    syncedRevision: Long,
    currentStoreRevision: Long,
): Boolean =
    unlocked &&
        !isMutating &&
        VaultClient.isLocalOrigin(serverOrigin) &&
        !requiresKeyfile &&
        (syncedRevision < 0L || currentStoreRevision != syncedRevision)

internal fun writeSealedBytesToStream(
    sealed: ByteArray,
    openStream: (mode: String) -> java.io.OutputStream?,
    syncStream: (java.io.OutputStream) -> Unit = { stream ->
        if (stream is java.io.FileOutputStream) {
            try {
                stream.fd.sync()
            } catch (error: java.io.SyncFailedException) {
                val cause = error.cause
                val unsupportedTarget = cause is android.system.ErrnoException && (
                    cause.errno == android.system.OsConstants.EINVAL ||
                        cause.errno == android.system.OsConstants.ENOTSUP
                    )
                if (!unsupportedTarget) {
                    throw error
                }
            }
        }
    },
) {
    val stream = try {
        openStream("wt")
    } catch (_: UnsupportedOperationException) {
        null
    } catch (_: IllegalArgumentException) {
        null
    } ?: openStream("w")
        ?: throw IllegalStateException("Unable to open the destination file.")
    stream.use { out ->
        if (out is java.io.FileOutputStream) {
            runCatching { out.channel.truncate(0L) }
        }
        out.write(sealed)
        out.flush()
        syncStream(out)
    }
}

internal fun resolveAuthoritativeLocalExportSnapshot(
    sessionSnapshot: JSONObject,
    readStoredSnapshot: () -> JSONObject?,
): JSONObject {
    if (!VaultClient.isLocalOrigin(sessionSnapshot.optString("server", ""))) {
        return sessionSnapshot
    }
    val stored = readStoredSnapshot()
        ?: throw SecurityException("The authoritative local vault snapshot is unavailable.")
    if (!LocalVaultTransaction.isSameLocalVault(sessionSnapshot, stored)) {
        throw SecurityException("The active local vault changed. Reopen it before exporting.")
    }
    return stored
}
