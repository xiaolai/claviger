package dev.claviger.android

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.SharedPreferences
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.PersistableBundle
import android.provider.OpenableColumns
import android.provider.Settings
import android.view.WindowManager
import android.view.autofill.AutofillManager
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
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
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.util.UUID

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
        private const val LOCAL_VAULT_MAX_BYTES = 8 * 1024 * 1024

        private val CARD_FIELD_IDS = setOf(
            "cardholder", "cardholdername", "brand", "number", "expmonth", "expyear", "expiry", "code", "cvv",
        )
        private val IDENTITY_FIELD_IDS = setOf(
            "title", "firstname", "middlename", "lastname", "company", "email", "phone",
            "address1", "address2", "address3", "city", "state", "postalcode", "country",
            "ssn", "passportnumber", "licensenumber",
        )
        private val SENSITIVE_FIELD_IDS = setOf(
            "number", "code", "cvv", "ssn", "passportnumber", "licensenumber",
        )
    }

    private data class PendingAttachmentExport(
        val itemId: String,
        val attachment: VaultAttachmentSummary,
        val proof: String = "",
    )

    private val viewModel: VaultViewModel by viewModels()
    private lateinit var biometricUnlock: BiometricVaultUnlock
    private lateinit var pinUnlock: PinVaultUnlock
    private lateinit var vaultStore: VaultStore
    private lateinit var appPrefs: SharedPreferences
    private val vaultClient = VaultClient(null)
    private var pendingAttachmentExport: PendingAttachmentExport? = null

    private val openLocalVaultLauncher = registerForActivityResult(
        ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            importLocalVaultFile(uri)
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

    private val processObserver = object : DefaultLifecycleObserver {
        override fun onStop(owner: LifecycleOwner) {
            viewModel.onAppBackgrounded()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)

        biometricUnlock = BiometricVaultUnlock(this)
        pinUnlock = PinVaultUnlock(SharedPreferencesPinStorage(this))
        vaultStore = VaultStore(this)

        val prefs = getSharedPreferences("claviger_prefs", Context.MODE_PRIVATE)
        appPrefs = prefs
        val lockOnFold = prefs.getBoolean(VaultViewModel.PREF_LOCK_ON_FOLD, true)
        val clipboardClearSec = prefs.getInt(
            VaultViewModel.PREF_CLIPBOARD_CLEAR_SEC,
            VaultViewModel.DEFAULT_CLIPBOARD_CLEAR_SEC,
        )
        viewModel.setLockOnFold(lockOnFold)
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
        viewModel.setClipboardClearCallback { clearSensitiveClipboard() }

        ProcessLifecycleOwner.get().lifecycle.addObserver(processObserver)

        val windowInfoFlow = WindowInfoTracker.getOrCreate(this).windowLayoutInfo(this)

        setContent {
            ClavigerTheme {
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
                    } else if (!biometricAutoPromptedForLock &&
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
                        authenticateAndUnlock(credentials, prefs)
                    },
                    onOpenLocalVault = {
                        openLocalVaultLauncher.launch(arrayOf("*/*"))
                    },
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
                                viewModel.setStatusMessage("Incorrect PIN (${result.remainingAttempts} attempts left)")
                            }
                            PinUnlockResult.WipedRequireMasterPassword -> {
                                viewModel.setPinState(
                                    enabled = false,
                                    length = pinUnlock.pinLength(),
                                    failedAttempts = 0,
                                )
                                viewModel.setStatusMessage("PIN wiped after 5 failed attempts; enter Master Password")
                            }
                            PinUnlockResult.NotEnrolled -> {
                                viewModel.setPinState(false, pinUnlock.pinLength(), 0)
                                viewModel.setStatusMessage("No Local PIN enrolled")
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
                    onSelectClipboardClearSeconds = { seconds ->
                        prefs.edit().putInt(VaultViewModel.PREF_CLIPBOARD_CLEAR_SEC, seconds).apply()
                        viewModel.setClipboardClearSeconds(seconds)
                    },
                    onToggleBiometricUnlock = { enabled ->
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
                                        viewModel.setStatusMessage("Biometric unlock enabled")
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
                    onTogglePinUnlock = { enabled, pin ->
                        if (enabled) {
                            val keyMaterial = viewModel.exportUnlockKeyCopy()
                            if (keyMaterial == null) {
                                viewModel.setStatusMessage("Unlock vault with master password before enabling Local PIN")
                            } else {
                                try {
                                    pinUnlock.enrollPin(pin, uiState.pinLength, keyMaterial)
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
                    onSelectPinLength = { length ->
                        pinUnlock.setPreferredPinLength(length)
                        viewModel.setPinState(pinUnlock.isEnrolled(), length, pinUnlock.failedAttempts())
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
                    onOpenAutofillSettings = { openAutofillSettings() },
                    onDownloadAttachment = { item, attachment -> startAttachmentDownload(item, attachment) },
                    onUpdateGeneratorOptions = { options ->
                        saveGeneratorOptions(prefs, options)
                        viewModel.updateGeneratorOptions(options)
                    },
                    onRecordGeneratedPassword = viewModel::recordGeneratedPassword,
                )
            }
        }
    }

    override fun onResume() {
        super.onResume()
        refreshAutofillStatus()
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
                viewModel.setStatusMessage(
                    "Loaded ${loaded.fileName} (device-local). Enter your master password to unlock.",
                )
            } catch (e: Exception) {
                viewModel.setAuthenticating(
                    authenticating = false,
                    error = e.message?.takeIf { it.isNotBlank() }
                        ?: "Unable to load local vault file.",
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
        viewModel.setAuthenticating(true, error = null)
        lifecycleScope.launch {
            try {
                val result = withContext(Dispatchers.IO) {
                    val cached = if (vaultStore.hasSnapshot()) vaultStore.read() else null
                    if (cached == null) {
                        throw IllegalStateException("No cached vault found. Sign in with your master password first.")
                    }
                    val password = String(unwrappedKey, Charsets.UTF_8)
                    val session = vaultClient.unlock(cached, password)
                    val server = session.snapshot.optString("server", "")
                    val email = session.snapshot.optString("email", "")
                    val items = parseVaultItems(session.vault)
                    Triple(session, items, server to email)
                }
                val (session, items, account) = result
                prefs.edit()
                    .putString(PREF_SERVER_URL, account.first)
                    .putString(PREF_ACCOUNT_EMAIL, account.second)
                    .apply()
                viewModel.setAuthDefaults(
                    serverUrl = account.first,
                    email = account.second,
                    hasCachedVault = true,
                )
                viewModel.attachSession(session, items, unwrappedKey)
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
        viewModel.setAuthenticating(true, error = null)
        lifecycleScope.launch {
            val unlockKey = credentials.masterPassword.toByteArray(Charsets.UTF_8)
            try {
                val pending = viewModel.pendingLocalVault()
                val usePendingLocal = shouldUnlockPendingLocalVault(pending, credentials)
                val result = withContext(Dispatchers.IO) {
                    val cached = if (!usePendingLocal && vaultStore.hasSnapshot()) vaultStore.read() else null
                    val useCached = cached != null &&
                        (credentials.serverUrl.isBlank() ||
                            cached.optString("server").equals(credentials.serverUrl, ignoreCase = true)) &&
                        (credentials.email.isBlank() ||
                            cached.optString("email").equals(credentials.email, ignoreCase = true))

                    val session = when {
                        usePendingLocal -> {
                            val unlocked = vaultClient.unlock(pending!!.snapshot, credentials.masterPassword)
                            vaultStore.save(pending.snapshot)
                            unlocked
                        }
                        credentials.cachedOnly -> {
                            val snapshot = cached
                                ?: throw IllegalStateException("Cached vault is unavailable. Switch account to sign in.")
                            vaultClient.unlock(snapshot, credentials.masterPassword)
                        }
                        useCached -> {
                            vaultClient.unlock(cached, credentials.masterPassword)
                        }
                        else -> {
                            val signedIn = vaultClient.signIn(
                                credentials.serverUrl,
                                credentials.email,
                                credentials.masterPassword,
                                credentials.otp,
                                vaultStore.device(),
                            )
                            vaultStore.save(signedIn.snapshot)
                            signedIn
                        }
                    }
                    val server = session.snapshot.optString("server", credentials.serverUrl)
                    val email = session.snapshot.optString("email", credentials.email)
                    val items = parseVaultItems(session.vault)
                    Triple(session, items, server to email)
                }
                val (session, items, account) = result
                val editor = prefs.edit()
                    .putString(PREF_SERVER_URL, account.first)
                    .putString(PREF_ACCOUNT_EMAIL, account.second)
                if (usePendingLocal) {
                    val committedPending = requireNotNull(pending)
                    viewModel.clearPendingLocalVault()
                    biometricUnlock.clearEnrolledKey()
                    pinUnlock.wipePin()
                    editor
                        .putString(PREF_LOCAL_VAULT_NAME, committedPending.fileName)
                        .putBoolean(BiometricVaultUnlock.PREF_BIOMETRIC_ENABLED, false)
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
                    hasCachedVault = true,
                )
                viewModel.attachSession(session, items, unlockKey)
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
            }
        }
    }

    private fun parseVaultItems(vault: JSONObject?): List<VaultItemSummary> {
        val rawItems = vault?.optJSONArray("items") ?: return emptyList()
        val items = ArrayList<VaultItemSummary>(rawItems.length())
        for (i in 0 until rawItems.length()) {
            val obj = rawItems.optJSONObject(i) ?: continue
            val id = obj.optString("id").takeIf { it.isNotBlank() } ?: continue
            val name = obj.optString("name").ifBlank { "Untitled" }
            val kind = when (obj.optString("kind").lowercase()) {
                "note", "secure_note" -> VaultCategory.Notes
                "card" -> VaultCategory.Cards
                "identity" -> VaultCategory.Identities
                else -> when (obj.optInt("type", 1)) {
                    2 -> VaultCategory.Notes
                    3 -> VaultCategory.Cards
                    4 -> VaultCategory.Identities
                    else -> VaultCategory.Logins
                }
            }
            var username = ""
            var password = ""
            var notes = obj.optString("notes", "")
            var totpSecret: String? = null
            val uris = mutableListOf<String>()
            val cardFields = mutableListOf<VaultFieldEntry>()
            val identityFields = mutableListOf<VaultFieldEntry>()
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
                    val isHidden = field.optBoolean("hidden", false) ||
                        field.optBoolean("sensitive", false) ||
                        field.optString("type").equals("hidden", ignoreCase = true) ||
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
                                cardFields.add(VaultFieldEntry(fieldId, label, value, isHidden))
                            }
                        }
                        fieldIdLower in IDENTITY_FIELD_IDS -> {
                            if (value.isNotBlank()) {
                                identityFields.add(VaultFieldEntry(fieldId, label, value, isHidden))
                            }
                        }
                        value.isNotBlank() -> {
                            customFields.add(VaultFieldEntry(fieldId.ifBlank { "field-$j" }, label, value, isHidden))
                        }
                    }
                }
            }

            val rawUris = obj.optJSONArray("uris")
            if (rawUris != null) {
                for (j in 0 until rawUris.length()) {
                    val u = rawUris.optString(j, "").ifBlank {
                        rawUris.optJSONObject(j)?.optString("uri", "") ?: ""
                    }
                    if (u.isNotBlank() && u !in uris) uris.add(u)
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

            items.add(
                VaultItemSummary(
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
                    cardFields = cardFields,
                    identityFields = identityFields,
                    customFields = customFields,
                    passwordHistory = passwordHistory,
                    attachments = attachments,
                ),
            )
        }
        return items
    }

    private fun copySensitive(label: String, value: String) {
        if (value.isEmpty()) return
        val clipboard = getSystemService(ClipboardManager::class.java) ?: return
        val normalized = if (label.equals("TOTP", ignoreCase = true)) value.replace(" ", "") else value
        val clip = ClipData.newPlainText(label, normalized)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        clipboard.setPrimaryClip(clip)
        viewModel.notifyCopied(label)
    }

    private fun clearSensitiveClipboard() {
        val clipboard = getSystemService(ClipboardManager::class.java) ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            clipboard.clearPrimaryClip()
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
        if (viewModel.uiState.value.isSyncing) return
        viewModel.setSyncing(true)
        lifecycleScope.launch {
            try {
                val items = withContext(Dispatchers.IO) {
                    val refreshed = vaultClient.refresh(session)
                    session.vault = refreshed
                    vaultStore.save(session.snapshot)
                    parseVaultItems(refreshed)
                }
                viewModel.replaceItems(items, "Vault synced")
            } catch (e: Exception) {
                viewModel.setSyncing(false)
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
        if (viewModel.uiState.value.isMutating) return
        viewModel.setMutating(true)
        lifecycleScope.launch {
            try {
                val items = withContext(Dispatchers.IO) {
                    val kind = when (request.kind) {
                        VaultCategory.Notes -> VaultCreate.Kind.NOTE
                        VaultCategory.Cards -> VaultCreate.Kind.CARD
                        VaultCategory.Identities -> VaultCreate.Kind.IDENTITY
                        else -> VaultCreate.Kind.LOGIN
                    }
                    val fields = linkedMapOf<String, String>()
                    when (kind) {
                        VaultCreate.Kind.LOGIN -> {
                            fields["username"] = request.username.trim()
                            fields["password"] = request.password
                            if (request.uri.isNotBlank()) fields["website"] = request.uri.trim()
                        }
                        VaultCreate.Kind.NOTE -> {
                            fields["notes"] = request.notes
                        }
                        VaultCreate.Kind.CARD -> {
                            if (request.cardNumber.isNotBlank()) fields["number"] = request.cardNumber.trim()
                            if (request.cardExpMonth.isNotBlank()) fields["expMonth"] = request.cardExpMonth.trim()
                            if (request.cardExpYear.isNotBlank()) fields["expYear"] = request.cardExpYear.trim()
                            if (request.cardCode.isNotBlank()) fields["code"] = request.cardCode.trim()
                        }
                        VaultCreate.Kind.IDENTITY -> {
                            if (request.identityFirstName.isNotBlank()) fields["firstName"] = request.identityFirstName.trim()
                            if (request.identityLastName.isNotBlank()) fields["lastName"] = request.identityLastName.trim()
                            if (request.identityEmail.isNotBlank()) fields["email"] = request.identityEmail.trim()
                        }
                    }
                    val prepared = VaultCreate.prepare(session, kind, request.name, fields)
                    vaultClient.submitCreate(session, prepared) { viewModel.hasActiveSession() }
                    val refreshed = vaultClient.refresh(session)
                    session.vault = refreshed
                    vaultStore.save(session.snapshot)
                    parseVaultItems(refreshed)
                }
                viewModel.closeCreateDialog()
                viewModel.replaceItems(items, "Item created")
            } catch (e: Exception) {
                viewModel.setMutating(false)
                viewModel.setStatusMessage(
                    e.message?.takeIf { it.isNotBlank() } ?: "Unable to create item.",
                )
            }
        }
    }

    private fun saveEditItem(draft: ItemEditDraft) {
        val session = viewModel.activeClientSession()
        if (session == null) {
            viewModel.setStatusMessage("Unlock your vault before editing.")
            return
        }
        val existing = viewModel.uiState.value.items.firstOrNull { it.id == draft.itemId } ?: return
        if (viewModel.uiState.value.isMutating) return
        viewModel.setMutating(true)
        lifecycleScope.launch {
            val unlockKey = viewModel.exportUnlockKeyCopy()
            try {
                val proof = unlockKey?.let { String(it, Charsets.UTF_8) } ?: ""
                val items = withContext(Dispatchers.IO) {
                    val uuid = UUID.fromString(draft.itemId)
                    val changes = mutableListOf<VaultClient.EditChange>()
                    if (draft.name.trim() != existing.name && draft.name.isNotBlank()) {
                        changes.add(VaultClient.EditChange.text(false, draft.name))
                    }
                    if (draft.notes != existing.notes) {
                        changes.add(VaultClient.EditChange.text(true, draft.notes))
                    }
                    if (existing.kind == VaultCategory.Logins &&
                        draft.password != existing.password &&
                        draft.password.isNotEmpty()
                    ) {
                        changes.add(VaultClient.EditChange.password(draft.password))
                    }
                    if (changes.isEmpty()) {
                        throw IllegalArgumentException("No changes to save.")
                    }
                    for (change in changes) {
                        val prepared = vaultClient.prepareEdit(session, uuid, proof)
                        vaultClient.saveEdit(session, prepared, change, proof) { viewModel.hasActiveSession() }
                    }
                    val refreshed = vaultClient.refresh(session)
                    session.vault = refreshed
                    vaultStore.save(session.snapshot)
                    parseVaultItems(refreshed)
                }
                viewModel.updateEditDraft(null)
                viewModel.replaceItems(items, "Item saved")
            } catch (e: Exception) {
                viewModel.setMutating(false)
                viewModel.setStatusMessage(
                    e.message?.takeIf { it.isNotBlank() } ?: "Unable to save changes.",
                )
            } finally {
                unlockKey?.fill(0)
            }
        }
    }

    private fun deleteVaultItem(itemId: String, action: ItemLifecycleAction) {
        val session = viewModel.activeClientSession()
        if (session == null) {
            viewModel.setStatusMessage("Unlock your vault before updating items.")
            return
        }
        if (viewModel.uiState.value.isMutating) return
        viewModel.setMutating(true)
        lifecycleScope.launch {
            val unlockKey = viewModel.exportUnlockKeyCopy()
            try {
                val proof = unlockKey?.let { String(it, Charsets.UTF_8) } ?: ""
                val items = withContext(Dispatchers.IO) {
                    val uuid = UUID.fromString(itemId)
                    val lifecycle = when (action) {
                        ItemLifecycleAction.Archive -> VaultClient.LifecycleAction.ARCHIVE
                        ItemLifecycleAction.Trash -> VaultClient.LifecycleAction.TRASH
                        ItemLifecycleAction.Restore -> VaultClient.LifecycleAction.RESTORE
                        ItemLifecycleAction.Unarchive -> VaultClient.LifecycleAction.UNARCHIVE
                    }
                    vaultClient.changeLifecycle(session, uuid, "active", lifecycle, proof) {
                        viewModel.hasActiveSession()
                    }
                    val refreshed = vaultClient.refresh(session)
                    session.vault = refreshed
                    vaultStore.save(session.snapshot)
                    parseVaultItems(refreshed)
                }
                val msg = if (action == ItemLifecycleAction.Archive) "Item archived" else "Item moved to Trash"
                viewModel.replaceItems(items, msg)
            } catch (e: Exception) {
                viewModel.setMutating(false)
                viewModel.setStatusMessage(
                    e.message?.takeIf { it.isNotBlank() } ?: "Unable to update item.",
                )
            } finally {
                unlockKey?.fill(0)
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
