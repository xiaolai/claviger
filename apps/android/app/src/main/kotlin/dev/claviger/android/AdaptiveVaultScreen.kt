package dev.claviger.android

import androidx.activity.compose.BackHandler
import android.content.ClipData
import android.content.ClipboardManager
import android.graphics.Rect
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.combinedClickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyListState
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Archive
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.HealthAndSafety
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.SearchOff
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.Sync
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.automirrored.outlined.Backspace
import androidx.compose.material.icons.automirrored.outlined.DriveFileMove
import androidx.compose.material.icons.automirrored.outlined.Logout
import androidx.compose.material.icons.automirrored.outlined.OpenInNew
import androidx.compose.material.icons.outlined.AttachFile
import androidx.compose.material.icons.outlined.Checklist
import androidx.compose.material.icons.outlined.ContentCopy
import androidx.compose.material.icons.outlined.Download
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.FolderOff
import androidx.compose.material.icons.outlined.FolderOpen
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.MoreVert
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material.icons.outlined.RestoreFromTrash
import androidx.compose.material.icons.outlined.Schedule
import androidx.compose.material.icons.outlined.SelectAll
import androidx.compose.material.icons.outlined.StarOutline
import androidx.compose.material.icons.outlined.TextFields
import androidx.compose.material.icons.outlined.Unarchive
import androidx.compose.material.icons.outlined.VerifiedUser
import androidx.compose.material.icons.outlined.Visibility
import androidx.compose.material.icons.outlined.VisibilityOff
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Slider
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.SwipeToDismissBox
import androidx.compose.material3.SwipeToDismissBoxValue
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.material3.adaptive.ExperimentalMaterial3AdaptiveApi
import androidx.compose.material3.adaptive.currentWindowAdaptiveInfo
import androidx.compose.material3.adaptive.layout.AnimatedPane
import androidx.compose.material3.adaptive.layout.ListDetailPaneScaffoldRole
import androidx.compose.material3.adaptive.layout.PaneAdaptedValue
import androidx.compose.material3.adaptive.layout.PaneScaffoldDirective
import androidx.compose.material3.adaptive.layout.calculatePaneScaffoldDirective
import androidx.compose.material3.adaptive.navigation.NavigableListDetailPaneScaffold
import androidx.compose.material3.adaptive.navigation.rememberListDetailPaneScaffoldNavigator
import androidx.compose.material3.adaptive.navigationsuite.NavigationSuiteScaffold
import androidx.compose.material3.adaptive.navigationsuite.NavigationSuiteScaffoldDefaults
import androidx.compose.material3.adaptive.navigationsuite.NavigationSuiteType
import androidx.compose.material3.rememberSwipeToDismissBoxState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawWithContent
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.layout.onGloballyPositioned
import androidx.compose.ui.layout.positionInWindow
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.selected as semanticsSelected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.testTagsAsResourceId
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.window.core.layout.WindowSizeClass
import androidx.window.layout.FoldingFeature
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import java.net.URI
import java.time.ZoneId
import kotlin.math.roundToInt

enum class VaultNavSection(val label: String, val icon: ImageVector) {
    Vault("Vault", Icons.Default.Shield),
    Health("Health", Icons.Default.HealthAndSafety),
    Generator("Generator", Icons.Default.Key),
    Settings("Settings", Icons.Default.Settings),
}

@OptIn(ExperimentalMaterial3AdaptiveApi::class, ExperimentalComposeUiApi::class)
@Composable
fun AdaptiveVaultScreen(
    uiState: VaultUiState,
    foldingFeature: FoldingFeature?,
    onPostureChanged: (FoldPosture) -> Unit,
    onUnlock: (AuthCredentials) -> Unit,
    onClearPendingLocalVault: () -> Unit = {},
    onUnlockWithBiometrics: () -> Unit = {},
    onUnlockWithPin: (String) -> Unit = {},
    onClearAuthError: () -> Unit = {},
    onLock: () -> Unit,
    onQueryChange: (String) -> Unit,
    onSelectCategory: (VaultCategory) -> Unit,
    onSelectItem: (String?) -> Unit,
    onCopySecret: (label: String, value: String) -> Unit,
    onClearCopiedToast: () -> Unit = {},
    onRevealSecret: (itemId: String, secret: String) -> Unit,
    onHideSecrets: () -> Unit,
    onRequestReprompt: (PendingRepromptRequest) -> Unit = {},
    onSubmitReprompt: (String) -> Unit = {},
    onDismissReprompt: () -> Unit = {},
    onOpenUri: (String) -> Unit = {},
    onToggleLockOnFold: (Boolean) -> Unit,
    onSelectAutoLockTimeoutSeconds: (Int) -> Unit = {},
    onSelectClipboardClearSeconds: (Int) -> Unit = {},
    onSignOut: () -> Unit = {},
    onSelectFolder: (String?) -> Unit = {},
    onSelectCollection: (String?) -> Unit = {},
    onToggleFavorite: (VaultItemSummary) -> Unit = {},
    onToggleBiometricUnlock: (Boolean) -> Unit = {},
    onTogglePinUnlock: (enabled: Boolean, pin: String, pinLength: Int) -> Unit = { _, _, _ -> },
    onOpenExtraPane: (VaultExtraPaneMode) -> Unit,
    onSyncVault: () -> Unit = {},
    onOpenCreateItem: () -> Unit = {},
    onCloseCreateItem: () -> Unit = {},
    onSubmitCreateItem: (CreateItemRequest) -> Unit = {},
    onStartEditItem: (VaultItemSummary) -> Unit = {},
    onUpdateEditDraft: (ItemEditDraft?) -> Unit = {},
    onSaveEditItem: (ItemEditDraft) -> Unit = {},
    onCancelEditItem: () -> Unit = {},
    onDeleteItem: (String) -> Unit = {},
    onArchiveItem: (String) -> Unit = {},
    onRestoreItem: (String) -> Unit = {},
    onUnarchiveItem: (String) -> Unit = {},
    onOpenLocalVault: () -> Unit = {},
    onCreateLocalVault: (String) -> Unit = {},
    onOpenAutofillSettings: () -> Unit = {},
    onDownloadAttachment: (VaultItemSummary, VaultAttachmentSummary) -> Unit = { _, _ -> },
    onUploadAttachment: (VaultItemSummary, String) -> Unit = { _, _ -> },
    onRemoveAttachment: (VaultItemSummary, VaultAttachmentSummary, String) -> Unit = { _, _, _ -> },
    onUpdateGeneratorOptions: (GeneratorOptions) -> Unit = {},
    onRecordGeneratedPassword: (String) -> Unit = {},
    onScanTotpQr: () -> Unit = {},
    onCreateFolder: (String) -> Unit = {},
    onRenameFolder: (folderId: String, newName: String) -> Unit = { _, _ -> },
    onDeleteFolder: (folderId: String) -> Unit = {},
    onExportLocalVault: (String?) -> Unit = {},
    onExportDecryptedJson: (String) -> Unit = {},
    onExportEmergencyKitPdf: () -> Unit = {},
    onRunHibpBreachCheck: () -> Unit = {},
    onImportVaultData: () -> Unit = {},
    onEmptyTrash: (List<String>) -> Unit = {},
    onEnterSelectionMode: (String?) -> Unit = {},
    onToggleItemSelection: (String) -> Unit = {},
    onSelectAllVisibleItems: () -> Unit = {},
    onClearSelection: () -> Unit = {},
    onBulkMoveFolder: (List<String>, String?) -> Unit = { _, _ -> },
    onChangeImportFormat: (String) -> Unit = {},
    onToggleImportSkipDuplicates: (Boolean) -> Unit = {},
    onDismissImportDialog: () -> Unit = {},
    onConfirmImportVaultData: () -> Unit = {},
    onSelectVault: (String?) -> Unit = {},
    selectedLanguageTag: String = AppLocaleManager.SYSTEM_TAG,
    onSelectLanguage: (String) -> Unit = {},
    debugFixtureMode: Boolean = false,
    debugRouteDirective: DebugRouteDirective? = null,
    debugSyncConflict: DebugSyncConflictPreview? = null,
    debugAutofillPreview: DebugAutofillPreview? = null,
    onResolveDebugSyncConflict: () -> Unit = {},
    onDismissDebugAutofill: () -> Unit = {},
) {
    val adaptiveInfo = currentWindowAdaptiveInfo()
    val windowSizeClass = adaptiveInfo.windowSizeClass
    val posture = adaptiveInfo.windowPosture
    val haptic = LocalHapticFeedback.current
    val snackbarHostState = remember { SnackbarHostState() }

    val configWidthDp = LocalConfiguration.current.screenWidthDp
    val widthDpEstimate = when {
        configWidthDp >= ClavigerTokens.Foldable.largeMinWidthDp ->
            configWidthDp
        windowSizeClass.isWidthAtLeastBreakpoint(WindowSizeClass.WIDTH_DP_EXPANDED_LOWER_BOUND) ->
            ClavigerTokens.Foldable.expandedMinWidthDp
        windowSizeClass.isWidthAtLeastBreakpoint(WindowSizeClass.WIDTH_DP_MEDIUM_LOWER_BOUND) ->
            ClavigerTokens.Foldable.mediumMinWidthDp
        else -> configWidthDp.coerceAtMost(ClavigerTokens.Foldable.compactMaxWidthDp)
    }
    val hasVerticalSeparatingHinge = foldingFeature != null &&
        foldingFeature.orientation == FoldingFeature.Orientation.VERTICAL &&
        (foldingFeature.isSeparating || foldingFeature.state == FoldingFeature.State.HALF_OPENED)

    val resolvedPosture = remember(widthDpEstimate, posture.isTabletop, hasVerticalSeparatingHinge) {
        resolveFoldPosture(
            widthDp = widthDpEstimate,
            isTabletop = posture.isTabletop,
            hasVerticalSeparatingHinge = hasVerticalSeparatingHinge,
        )
    }

    LaunchedEffect(resolvedPosture) {
        onPostureChanged(resolvedPosture)
    }

    LaunchedEffect(uiState.copiedToastSeq, uiState.copiedToastMessage) {
        val message = uiState.copiedToastMessage ?: return@LaunchedEffect
        snackbarHostState.currentSnackbarData?.dismiss()
        snackbarHostState.showSnackbar(
            message = message,
            duration = SnackbarDuration.Short,
        )
        onClearCopiedToast()
    }

    val performCopy: (String, String) -> Unit = { label, value ->
        if (value.isNotEmpty()) {
            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
            onCopySecret(label, value)
        }
    }

    if (debugAutofillPreview != null) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .semantics { testTagsAsResourceId = true },
        ) {
            AutofillPreviewPane(
                preview = debugAutofillPreview,
                onDismiss = onDismissDebugAutofill,
            )
        }
        return
    }

    if (debugSyncConflict != null) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .semantics { testTagsAsResourceId = true },
        ) {
            SyncConflictPreviewPane(
                conflict = debugSyncConflict,
                onKeepLocal = onResolveDebugSyncConflict,
                onKeepRemote = onResolveDebugSyncConflict,
                onKeepBoth = onResolveDebugSyncConflict,
            )
        }
        return
    }

    if (!uiState.unlocked) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .semantics { testTagsAsResourceId = true },
        ) {
            LockedVaultScreen(
                posture = resolvedPosture,
                foldingFeature = foldingFeature,
                statusMessage = uiState.statusMessage,
                initialServerUrl = uiState.effectiveServerUrl,
                initialEmail = uiState.effectiveEmail,
                cachedServerUrl = uiState.serverUrl,
                cachedEmail = uiState.email,
                localVaultName = uiState.effectiveLocalVaultName,
                hasPendingLocalVault = uiState.hasPendingLocalVault,
                pendingLocalVaultVersion = uiState.pendingLocalVaultVersion,
                hasCachedVault = uiState.effectiveHasCachedVault,
                canSignOutWhileLocked = canSignOutFromLockScreen(
                    hasPersistedVault = uiState.hasCachedVault,
                    cachedServerUrl = uiState.serverUrl,
                ),
                isAuthenticating = uiState.isAuthenticating,
                authError = uiState.authError,
                biometricReady = !debugFixtureMode && uiState.biometricAvailable && uiState.effectiveBiometricEnabled,
                pinEnabled = !debugFixtureMode && uiState.effectivePinEnabled,
                pinLength = uiState.pinLength,
                pinFailedAttempts = uiState.pinFailedAttempts,
                debugFixtureMode = debugFixtureMode,
                onUnlock = onUnlock,
                onOpenLocalVault = onOpenLocalVault,
                onCreateLocalVault = onCreateLocalVault,
                onClearPendingLocalVault = onClearPendingLocalVault,
                onUnlockWithBiometrics = onUnlockWithBiometrics,
                onUnlockWithPin = onUnlockWithPin,
                onClearAuthError = onClearAuthError,
                onSignOut = onSignOut,
            )
        }
        return
    }

    uiState.pendingReprompt?.let { pending ->
        RepromptVerificationDialog(
            request = pending,
            isVerifying = uiState.isVerifyingReprompt,
            error = uiState.repromptError,
            onSubmit = onSubmitReprompt,
            onDismiss = onDismissReprompt,
        )
    }

    if (uiState.isCreateDialogOpen) {
        CreateItemDialog(
            isSubmitting = uiState.isMutating,
            generatorOptions = uiState.generatorOptions,
            generatedHistory = uiState.generatedHistory,
            scannedTotpUri = uiState.scannedCreateTotpUri,
            prefill = uiState.pendingCreatePrefill,
            onScanTotpQr = onScanTotpQr,
            onUpdateGeneratorOptions = onUpdateGeneratorOptions,
            onRecordGeneratedPassword = onRecordGeneratedPassword,
            onCopyGenerated = { performCopy("Generated Password", it) },
            onSubmit = onSubmitCreateItem,
            onDismiss = onCloseCreateItem,
        )
    }

    uiState.editDraft?.let { draft ->
        val editingKind = uiState.items.firstOrNull { it.id == draft.itemId }?.kind ?: VaultCategory.Logins
        EditItemDialog(
            draft = draft,
            itemKind = editingKind,
            folders = uiState.folders,
            isSubmitting = uiState.isMutating,
            generatorOptions = uiState.generatorOptions,
            generatedHistory = uiState.generatedHistory,
            onScanTotpQr = onScanTotpQr,
            onUpdateGeneratorOptions = onUpdateGeneratorOptions,
            onRecordGeneratedPassword = onRecordGeneratedPassword,
            onCopyGenerated = { performCopy("Generated Password", it) },
            onUpdateDraft = onUpdateEditDraft,
            onSave = { onSaveEditItem(draft) },
            onDismiss = onCancelEditItem,
        )
    }

    uiState.importDialogState?.let { importState ->
        VaultImportPreviewDialog(
            state = importState,
            onSelectFormat = onChangeImportFormat,
            onToggleSkipDuplicates = onToggleImportSkipDuplicates,
            onDismiss = onDismissImportDialog,
            onConfirm = onConfirmImportVaultData,
        )
    }

    var showManageFoldersDialog by remember { mutableStateOf(false) }
    if (showManageFoldersDialog && !uiState.keyfileReadOnly) {
        ManageFoldersDialog(
            folders = uiState.folders,
            isSubmitting = uiState.isMutating,
            onCreateFolder = onCreateFolder,
            onRenameFolder = onRenameFolder,
            onDeleteFolder = onDeleteFolder,
            onDismiss = { showManageFoldersDialog = false },
        )
    }

    var pendingArchiveItem by remember { mutableStateOf<VaultItemSummary?>(null) }
    pendingArchiveItem?.let { target ->
        AlertDialog(
            onDismissRequest = { if (!uiState.isMutating) pendingArchiveItem = null },
            icon = { Icon(Icons.Default.Archive, contentDescription = null) },
            title = { Text("Archive Item?") },
            text = { Text("Archive \"${target.name}\"? It will be hidden from your active vault until unarchived.") },
            confirmButton = {
                Button(
                    enabled = !uiState.isMutating,
                    onClick = {
                        pendingArchiveItem = null
                        onArchiveItem(target.id)
                    },
                ) {
                    Text("Archive")
                }
            },
            dismissButton = {
                TextButton(
                    enabled = !uiState.isMutating,
                    onClick = { pendingArchiveItem = null },
                ) {
                    Text("Cancel")
                }
            },
        )
    }

    var pendingDeleteItem by remember { mutableStateOf<VaultItemSummary?>(null) }
    pendingDeleteItem?.let { target ->
        AlertDialog(
            onDismissRequest = { if (!uiState.isMutating) pendingDeleteItem = null },
            icon = { Icon(Icons.Default.Delete, contentDescription = null) },
            title = { Text("Move to Trash?") },
            text = { Text("Move \"${target.name}\" to Trash? You can restore it later from Trash.") },
            confirmButton = {
                Button(
                    enabled = !uiState.isMutating,
                    onClick = {
                        pendingDeleteItem = null
                        onDeleteItem(target.id)
                    },
                ) {
                    Text("Move to Trash")
                }
            },
            dismissButton = {
                TextButton(
                    enabled = !uiState.isMutating,
                    onClick = { pendingDeleteItem = null },
                ) {
                    Text("Cancel")
                }
            },
        )
    }

    LaunchedEffect(uiState.statusMessage) {
        val msg = uiState.statusMessage
        if (uiState.unlocked && !msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(message = msg, duration = SnackbarDuration.Short)
        }
    }

    var activeNav by remember { mutableStateOf(VaultNavSection.Vault) }

    LaunchedEffect(debugRouteDirective?.seq) {
        when (debugRouteDirective?.route) {
            ClavigerRoute.Vault, ClavigerRoute.ItemDetail -> activeNav = VaultNavSection.Vault
            ClavigerRoute.Generator -> activeNav = VaultNavSection.Generator
            ClavigerRoute.Settings -> activeNav = VaultNavSection.Settings
            else -> Unit
        }
    }

    val layoutType = if (resolvedPosture == FoldPosture.TabletopFlex) {
        NavigationSuiteType.None
    } else {
        NavigationSuiteScaffoldDefaults.calculateFromAdaptiveInfo(adaptiveInfo)
    }

    val navLabels = mapOf(
        VaultNavSection.Vault to stringResource(R.string.nav_vault),
        VaultNavSection.Generator to stringResource(R.string.nav_generator),
        VaultNavSection.Health to stringResource(R.string.nav_health),
        VaultNavSection.Settings to stringResource(R.string.nav_settings),
    )

    Scaffold(
        modifier = Modifier.semantics { testTagsAsResourceId = true },
        containerColor = LocalClavigerColors.current.bgCanvas,
        snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
    ) { outerPadding ->
        Box(modifier = Modifier.fillMaxSize().padding(outerPadding)) {
            NavigationSuiteScaffold(
                layoutType = layoutType,
                navigationSuiteItems = {
                    VaultNavSection.entries.forEach { dest ->
                        val navLabel = navLabels[dest] ?: dest.label
                        val itemModifier = when (dest) {
                            VaultNavSection.Generator -> Modifier.testTag("generator-button")
                            VaultNavSection.Settings -> Modifier.testTag("settings-button")
                            else -> Modifier
                        }
                        item(
                            selected = activeNav == dest,
                            onClick = { activeNav = dest },
                            icon = { Icon(dest.icon, contentDescription = navLabel) },
                            modifier = itemModifier,
                            label = { Text(navLabel) },
                        )
                    }
                },
            ) {
                when (activeNav) {
                    VaultNavSection.Settings -> SettingsPane(
                        lockOnFold = uiState.lockOnFold,
                        autoLockTimeoutSeconds = uiState.autoLockTimeoutSeconds,
                        biometricAvailable = uiState.biometricAvailable,
                        biometricEnabled = uiState.biometricEnabled,
                        pinEnabled = uiState.pinEnabled,
                        pinLength = uiState.pinLength,
                        clipboardClearSeconds = uiState.clipboardClearSeconds,
                        autofillEnabled = uiState.autofillEnabled,
                        vaultHealth = uiState.vaultHealth,
                        accountEmail = uiState.email,
                        isLocalVault = VaultClient.isLocalOrigin(uiState.serverUrl),
                        unlockMethod = uiState.unlockMethod,
                        onToggleLockOnFold = onToggleLockOnFold,
                        onSelectAutoLockTimeoutSeconds = onSelectAutoLockTimeoutSeconds,
                        onSelectClipboardClearSeconds = onSelectClipboardClearSeconds,
                        onToggleBiometricUnlock = onToggleBiometricUnlock,
                        onTogglePinUnlock = onTogglePinUnlock,
                        onOpenAutofillSettings = onOpenAutofillSettings,
                        onOpenVaultHealth = { activeNav = VaultNavSection.Health },
                        onManageFolders = { showManageFoldersDialog = true },
                        onExportLocalVault = onExportLocalVault,
                        onExportDecryptedJson = onExportDecryptedJson,
                        onExportEmergencyKitPdf = onExportEmergencyKitPdf,
                        onImportVaultData = onImportVaultData,
                        keyfileReadOnly = uiState.keyfileReadOnly,
                        folderCount = uiState.folders.size,
                        selectedLanguageTag = selectedLanguageTag,
                        onSelectLanguage = onSelectLanguage,
                        onLock = onLock,
                        onSignOut = onSignOut,
                    )
                    VaultNavSection.Generator -> GeneratorPane(
                        options = uiState.generatorOptions,
                        history = uiState.generatedHistory,
                        onUpdateOptions = onUpdateGeneratorOptions,
                        onRecordGenerated = onRecordGeneratedPassword,
                        onCopyGenerated = { performCopy("Generated Password", it) },
                    )
                    VaultNavSection.Health -> VaultHealthPane(
                        report = uiState.vaultHealth,
                        watchtower = uiState.watchtowerReport,
                        healthScore = uiState.healthScore,
                        items = uiState.items,
                        hibpChecking = uiState.hibpChecking,
                        hibpCheckedAt = uiState.hibpCheckedAt,
                        hibpBreachedCounts = uiState.hibpBreachedCounts,
                        hibpError = uiState.hibpError,
                        onRunHibpBreachCheck = onRunHibpBreachCheck,
                        onSelectItem = { itemId ->
                            onSelectItem(itemId)
                            activeNav = VaultNavSection.Vault
                        },
                    )
                    VaultNavSection.Vault -> {
                        if (resolvedPosture == FoldPosture.TabletopFlex) {
                            val horizontalHinge = posture.hingeList.firstOrNull { !it.isVertical }
                            val hingeRect = horizontalHinge?.bounds?.let {
                                Rect(it.left.toInt(), it.top.toInt(), it.right.toInt(), it.bottom.toInt())
                            } ?: foldingFeature?.bounds
                            TabletopFoldContainer(
                                hingeBoundsInWindow = hingeRect,
                                safetyMargin = ClavigerTokens.Foldable.creaseSafetyMargin,
                                topDisplay = {
                                    TabletopCredentialStage(
                                        item = uiState.selectedItem,
                                        revealedSecret = uiState.selectedItem?.let { uiState.revealedSecrets[it.id] },
                                        revealRemainingSec = uiState.tabletopRevealRemainingSec,
                                    )
                                },
                                bottomControls = {
                                    TabletopActionDeck(
                                        query = uiState.query,
                                        items = uiState.filteredItems,
                                        selectedItem = uiState.selectedItem,
                                        isRevealed = uiState.selectedItem?.let { uiState.revealedSecrets.containsKey(it.id) } == true,
                                        onQueryChange = onQueryChange,
                                        onSelectItem = onSelectItem,
                                        onCopyUser = { item ->
                                            if (item.reprompt) {
                                                onRequestReprompt(
                                                    PendingRepromptRequest(item.id, item.name, RepromptActionKind.CopyUsername),
                                                )
                                            } else {
                                                performCopy("Username", item.username)
                                            }
                                        },
                                        onCopyPass = { item ->
                                            if (item.reprompt) {
                                                onRequestReprompt(
                                                    PendingRepromptRequest(item.id, item.name, RepromptActionKind.CopyPassword),
                                                )
                                            } else {
                                                performCopy("Password", item.password)
                                            }
                                        },
                                        onCopyOtp = { item ->
                                            if (item.reprompt) {
                                                onRequestReprompt(
                                                    PendingRepromptRequest(item.id, item.name, RepromptActionKind.CopyTotp),
                                                )
                                            } else {
                                                item.totpCode?.let { performCopy("TOTP", it) }
                                            }
                                        },
                                        onGenerate = { activeNav = VaultNavSection.Generator },
                                        onToggleReveal = { item ->
                                            if (uiState.revealedSecrets.containsKey(item.id)) {
                                                onHideSecrets()
                                            } else if (item.reprompt) {
                                                onRequestReprompt(
                                                    PendingRepromptRequest(item.id, item.name, RepromptActionKind.RevealPassword),
                                                )
                                            } else {
                                                onRevealSecret(item.id, item.password)
                                            }
                                        },
                                        onLock = onLock,
                                    )
                                },
                            )
                        } else {
                            val baseDirective = calculatePaneScaffoldDirective(adaptiveInfo)
                            val clavigerDirective = remember(baseDirective, posture.hingeList, resolvedPosture, widthDpEstimate) {
                                computeListDetailScaffoldDirective(
                                    baseDirective = baseDirective,
                                    resolvedPosture = resolvedPosture,
                                    widthDpEstimate = widthDpEstimate,
                                )
                            }
                            val navigator = rememberListDetailPaneScaffoldNavigator<String>(
                                scaffoldDirective = clavigerDirective,
                            )
                            val coroutineScope = rememberCoroutineScope()

                            LaunchedEffect(uiState.extraPaneMode) {
                                if (uiState.extraPaneMode == VaultExtraPaneMode.LargeType) {
                                    navigator.navigateTo(ListDetailPaneScaffoldRole.Extra, VaultExtraPaneMode.LargeType.name)
                                }
                            }

                            LaunchedEffect(debugRouteDirective?.seq) {
                                when (debugRouteDirective?.route) {
                                    ClavigerRoute.ItemDetail -> {
                                        val targetId = debugRouteDirective.itemId
                                            ?: uiState.selectedItemId
                                            ?: uiState.filteredItems.firstOrNull()?.id
                                        if (targetId != null) {
                                            onSelectItem(targetId)
                                            navigator.navigateTo(ListDetailPaneScaffoldRole.Detail, targetId)
                                        }
                                    }
                                    ClavigerRoute.Vault -> {
                                        navigator.navigateTo(ListDetailPaneScaffoldRole.List)
                                    }
                                    else -> Unit
                                }
                            }

                            NavigableListDetailPaneScaffold(
                                navigator = navigator,
                                listPane = {
                                    AnimatedPane {
                                        VaultListPane(
                                            uiState = uiState,
                                            isCompactCover = resolvedPosture == FoldPosture.CompactCover,
                                            onQueryChange = onQueryChange,
                                            onSelectCategory = onSelectCategory,
                                            onSelectFolder = onSelectFolder,
                                            onSelectCollection = onSelectCollection,
                                            onSelectVault = onSelectVault,
                                            onSelectItem = { itemId ->
                                                onSelectItem(itemId)
                                                coroutineScope.launch {
                                                    navigator.navigateTo(ListDetailPaneScaffoldRole.Detail, itemId)
                                                }
                                            },
                                            onCopySecret = performCopy,
                                            onRequestReprompt = onRequestReprompt,
                                            onSyncVault = onSyncVault,
                                            onOpenCreateItem = onOpenCreateItem,
                                            onImportVaultData = onImportVaultData,
                                            onEmptyTrash = onEmptyTrash,
                                            onEnterSelectionMode = onEnterSelectionMode,
                                            onToggleItemSelection = onToggleItemSelection,
                                            onSelectAllVisibleItems = onSelectAllVisibleItems,
                                            onClearSelection = onClearSelection,
                                            onBulkMoveFolder = onBulkMoveFolder,
                                            onLock = onLock,
                                        )
                                    }
                                },
                                detailPane = {
                                    AnimatedPane {
                                        val activeId = navigator.currentDestination?.contentKey ?: uiState.selectedItemId
                                        val item = uiState.filteredItems.firstOrNull { it.id == activeId }
                                            ?: uiState.items.firstOrNull { it.id == activeId }
                                        val showBackButton =
                                            navigator.scaffoldValue[ListDetailPaneScaffoldRole.List] == PaneAdaptedValue.Hidden
                                        VaultInspectorPane(
                                            item = item,
                                            revealedSecrets = uiState.revealedSecrets,
                                            revealRemainingSec = uiState.tabletopRevealRemainingSec,
                                            isMutating = uiState.isMutating,
                                            readOnly = uiState.keyfileReadOnly,
                                            showBackButton = showBackButton,
                                            onBack = {
                                                coroutineScope.launch {
                                                    navigator.navigateBack()
                                                }
                                            },
                                            onCopySecret = performCopy,
                                            onRevealSecret = onRevealSecret,
                                            onHideSecrets = onHideSecrets,
                                            onRequestReprompt = onRequestReprompt,
                                            onOpenUri = onOpenUri,
                                            onSelectTag = { tag -> onQueryChange("#$tag") },
                                            onEditItem = { target -> onStartEditItem(target) },
                                            onToggleFavorite = { target -> onToggleFavorite(target) },
                                            onArchiveItem = { target -> pendingArchiveItem = target },
                                            onDeleteItem = { target -> pendingDeleteItem = target },
                                            onRestoreItem = { target -> onRestoreItem(target.id) },
                                            onUnarchiveItem = { target -> onUnarchiveItem(target.id) },
                                            onDownloadAttachment = { target, att -> onDownloadAttachment(target, att) },
                                            onUploadAttachment = { target, proof -> onUploadAttachment(target, proof) },
                                            onRemoveAttachment = { target, att, proof -> onRemoveAttachment(target, att, proof) },
                                            isLocalVault = VaultClient.isLocalOrigin(uiState.serverUrl),
                                            unlockMethod = uiState.unlockMethod,
                                            onOpenExtra = { mode ->
                                                if (mode == VaultExtraPaneMode.LargeType && item != null && item.reprompt &&
                                                    uiState.revealedSecrets[item.id] == null
                                                ) {
                                                    onRequestReprompt(
                                                        PendingRepromptRequest(item.id, item.name, RepromptActionKind.LargeType),
                                                    )
                                                } else {
                                                    onOpenExtraPane(mode)
                                                    coroutineScope.launch {
                                                        navigator.navigateTo(ListDetailPaneScaffoldRole.Extra, mode.name)
                                                    }
                                                }
                                            },
                                        )
                                    }
                                },
                                extraPane = {
                                    AnimatedPane {
                                        VaultExtraPane(
                                            mode = uiState.extraPaneMode,
                                            item = uiState.selectedItem,
                                            revealedSecret = uiState.selectedItem?.let { uiState.revealedSecrets[it.id] },
                                            generatorOptions = uiState.generatorOptions,
                                            generatedHistory = uiState.generatedHistory,
                                            onUpdateGeneratorOptions = onUpdateGeneratorOptions,
                                            onRecordGeneratedPassword = onRecordGeneratedPassword,
                                            onCopySecret = performCopy,
                                            onRequestReprompt = onRequestReprompt,
                                        )
                                    }
                                },
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun ItemBadge(
    name: String,
    uri: String = "",
    uris: List<String> = emptyList(),
    size: Dp,
) {
    ItemBrandBadge(
        name = name,
        uri = uri,
        uris = uris,
        size = size,
    )
}

@Composable
private fun LtrData(content: @Composable () -> Unit) {
    CompositionLocalProvider(LocalLayoutDirection provides LayoutDirection.Ltr, content = content)
}

@Composable
private fun buildColorCodedSecret(
    secret: String,
    colors: ClavigerColors,
): AnnotatedString = remember(secret, colors) {
    buildAnnotatedString {
        secret.forEach { ch ->
            val color = when {
                ch.isDigit() -> colors.secretDigit
                ch.isLetter() -> colors.secretLetter
                else -> colors.secretSymbol
            }
            withStyle(SpanStyle(color = color)) {
                append(ch)
            }
        }
    }
}

@Composable
private fun RepromptVerificationDialog(
    request: PendingRepromptRequest,
    isVerifying: Boolean,
    error: String?,
    onSubmit: (String) -> Unit,
    onDismiss: () -> Unit,
) {
    var password by remember(request) { mutableStateOf("") }
    var visible by remember { mutableStateOf(false) }

    AlertDialog(
        onDismissRequest = { if (!isVerifying) onDismiss() },
        icon = { Icon(Icons.Default.Lock, contentDescription = null) },
        title = { Text("Master Password Required") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm)) {
                Text(
                    text = "Confirm your master password to access protected item \"${request.itemName}\".",
                    style = MaterialTheme.typography.bodyMedium,
                )
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    enabled = !isVerifying,
                    label = { Text("Master Password") },
                    visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                    trailingIcon = {
                        IconButton(
                            onClick = { visible = !visible },
                            modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                        ) {
                            Icon(
                                if (visible) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                contentDescription = if (visible) "Hide password" else "Show password",
                            )
                        }
                    },
                )
                if (!error.isNullOrBlank()) {
                    Text(
                        text = error,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val submitted = password
                    password = ""
                    onSubmit(submitted)
                },
                enabled = !isVerifying && password.isNotEmpty(),
            ) {
                if (isVerifying) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(ClavigerTokens.Icon.spinner),
                        strokeWidth = ClavigerTokens.Icon.spinnerStroke,
                        color = MaterialTheme.colorScheme.onPrimary,
                    )
                } else {
                    Text("Verify")
                }
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !isVerifying) {
                Text("Cancel")
            }
        },
    )
}

private enum class VaultOnboardingSource {
    SelfHostedServer,
    LocalFile,
}

internal data class UnlockFormFields(
    val serverUrl: String,
    val email: String,
    val masterPassword: String = "",
    val otpCode: String = "",
    val showTwoFactorField: Boolean = false,
    val useMasterPasswordFallback: Boolean = false,
)

internal fun resetUnlockFieldsForCachedVault(
    initialServerUrl: String,
    initialEmail: String,
): UnlockFormFields = UnlockFormFields(
    serverUrl = initialServerUrl,
    email = initialEmail,
    masterPassword = "",
    otpCode = "",
    showTwoFactorField = false,
    useMasterPasswordFallback = false,
)

@Composable
private fun CreateLocalVaultDialog(onDismiss: () -> Unit, onCreate: (String) -> Unit) {
    var password by remember { mutableStateOf("") }
    var confirmation by remember { mutableStateOf("") }
    var passwordVisible by remember { mutableStateOf(false) }
    val mismatch = confirmation.isNotEmpty() && password != confirmation
    val canConfirm = password.isNotBlank() && password == confirmation

    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { onDismiss() }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(stringResource(R.string.local_vault_create_title)) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
            ) {
                Text(stringResource(R.string.local_vault_create_prompt))
                OutlinedTextField(
                    value = password,
                    onValueChange = { password = it },
                    label = { Text(stringResource(R.string.local_vault_master_password)) },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    visualTransformation = if (passwordVisible) {
                        VisualTransformation.None
                    } else {
                        PasswordVisualTransformation()
                    },
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        imeAction = ImeAction.Next,
                    ),
                    trailingIcon = {
                        IconButton(
                            onClick = { passwordVisible = !passwordVisible },
                            modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                        ) {
                            Icon(
                                imageVector = if (passwordVisible) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                contentDescription = stringResource(
                                    if (passwordVisible) R.string.local_vault_hide_password else R.string.local_vault_show_password,
                                ),
                            )
                        }
                    },
                )
                OutlinedTextField(
                    value = confirmation,
                    onValueChange = { confirmation = it },
                    label = { Text(stringResource(R.string.local_vault_confirm_master_password)) },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    isError = mismatch,
                    supportingText = if (mismatch) {
                        { Text(stringResource(R.string.local_vault_passwords_mismatch)) }
                    } else {
                        null
                    },
                    visualTransformation = if (passwordVisible) {
                        VisualTransformation.None
                    } else {
                        PasswordVisualTransformation()
                    },
                    keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Password,
                        imeAction = ImeAction.Done,
                    ),
                    keyboardActions = KeyboardActions(
                        onDone = {
                            if (canConfirm) {
                                onCreate(password)
                            }
                        },
                    ),
                )
                Text(stringResource(R.string.local_vault_create_backup_note))
            }
        },
        confirmButton = {
            TextButton(
                enabled = canConfirm,
                onClick = { onCreate(password) },
            ) { Text(stringResource(R.string.local_vault_choose_save_location)) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text(stringResource(R.string.common_cancel)) }
        },
    )
}

@Composable
private fun LockedVaultScreen(
    posture: FoldPosture,
    foldingFeature: FoldingFeature?,
    statusMessage: String?,
    initialServerUrl: String,
    initialEmail: String,
    cachedServerUrl: String = initialServerUrl,
    cachedEmail: String = initialEmail,
    localVaultName: String?,
    hasCachedVault: Boolean,
    canSignOutWhileLocked: Boolean = false,
    isAuthenticating: Boolean,
    authError: String?,
    biometricReady: Boolean,
    pinEnabled: Boolean,
    pinLength: Int,
    pinFailedAttempts: Int,
    hasPendingLocalVault: Boolean = false,
    pendingLocalVaultVersion: Long = 0L,
    debugFixtureMode: Boolean = false,
    onUnlock: (AuthCredentials) -> Unit,
    onOpenLocalVault: () -> Unit,
    onCreateLocalVault: (String) -> Unit,
    onClearPendingLocalVault: () -> Unit = {},
    onUnlockWithBiometrics: () -> Unit,
    onUnlockWithPin: (String) -> Unit,
    onClearAuthError: () -> Unit,
    onSignOut: () -> Unit = {},
) {
    var pinInput by remember(pinLength) { mutableStateOf("") }
    var serverUrl by remember(initialServerUrl, hasPendingLocalVault, pendingLocalVaultVersion) { mutableStateOf(initialServerUrl) }
    var email by remember(initialEmail, hasPendingLocalVault, pendingLocalVaultVersion) { mutableStateOf(initialEmail) }
    var masterPassword by remember { mutableStateOf("") }
    var otpCode by remember { mutableStateOf("") }
    var passwordVisible by remember { mutableStateOf(false) }
    var showSwitchAccount by remember(hasCachedVault, hasPendingLocalVault, pendingLocalVaultVersion) {
        mutableStateOf(!hasPendingLocalVault && (!hasCachedVault || (initialEmail.isBlank() && localVaultName.isNullOrBlank())))
    }
    var useMasterPasswordFallback by remember(pinEnabled, hasCachedVault, hasPendingLocalVault, pendingLocalVaultVersion) {
        mutableStateOf(hasPendingLocalVault)
    }
    var onboardingSource by remember { mutableStateOf(VaultOnboardingSource.SelfHostedServer) }
    var showTwoFactorField by remember { mutableStateOf(false) }
    var showCreateLocalVault by remember { mutableStateOf(false) }
    var showSignOutConfirm by remember { mutableStateOf(false) }
    val colors = LocalClavigerColors.current

    LaunchedEffect(hasPendingLocalVault, pendingLocalVaultVersion) {
        if (hasPendingLocalVault) {
            showSwitchAccount = false
            useMasterPasswordFallback = true
        }
    }

    LaunchedEffect(authError) {
        val msg = authError?.lowercase().orEmpty()
        if (msg.contains("two-factor") || msg.contains("2fa") || msg.contains("authenticator") || msg.contains("otp")) {
            showTwoFactorField = true
        }
    }

    val isCachedUnlockView = hasCachedVault && !showSwitchAccount
    val isPinFocusMode = isCachedUnlockView && pinEnabled && !hasPendingLocalVault && !useMasterPasswordFallback
    val canSubmit = debugFixtureMode || (
        !isAuthenticating &&
            masterPassword.isNotEmpty() &&
            (isCachedUnlockView || (serverUrl.isNotBlank() && email.isNotBlank()))
        )

    val serverHost = remember(serverUrl) {
        runCatching { URI(serverUrl.trim()).host ?: serverUrl.trim() }.getOrDefault(serverUrl.trim())
    }
    val localVaultBadge = if (!localVaultName.isNullOrBlank() && VaultClient.isLocalOrigin(serverUrl)) {
        stringResource(R.string.local_vault_badge, localVaultName)
    } else {
        null
    }
    val accountBadgeLabel = remember(email, serverUrl, serverHost, localVaultName, localVaultBadge) {
        when {
            localVaultBadge != null -> localVaultBadge
            email.isNotBlank() && serverHost.isNotBlank() -> "$email · $serverHost"
            email.isNotBlank() -> email
            !localVaultName.isNullOrBlank() -> localVaultName
            else -> ""
        }
    }

    if (showCreateLocalVault) {
        CreateLocalVaultDialog(
            onDismiss = { showCreateLocalVault = false },
            onCreate = { password ->
                showCreateLocalVault = false
                onCreateLocalVault(password)
            },
        )
    }

    if (showSignOutConfirm) {
        AlertDialog(
            onDismissRequest = { showSignOutConfirm = false },
            title = { Text(stringResource(R.string.settings_sign_out_title)) },
            text = {
                Text(
                    stringResource(
                        if (VaultClient.isLocalOrigin(cachedServerUrl)) {
                            R.string.settings_sign_out_local_body
                        } else {
                            R.string.settings_sign_out_body
                        },
                    ),
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showSignOutConfirm = false
                        onSignOut()
                    },
                ) {
                    Text(stringResource(R.string.settings_sign_out))
                }
            },
            dismissButton = {
                TextButton(onClick = { showSignOutConfirm = false }) {
                    Text(stringResource(R.string.common_cancel))
                }
            },
        )
    }

    val content: @Composable () -> Unit = {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = ClavigerTokens.Spacing.xl, vertical = ClavigerTokens.Spacing.xl),
            contentAlignment = Alignment.Center,
        ) {
            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = ClavigerTokens.Card.authMaxWidth),
                shape = RoundedCornerShape(ClavigerTokens.Radius.panel),
                colors = CardDefaults.cardColors(containerColor = colors.bgSurface),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(ClavigerTokens.Spacing.xl),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    ClavigerBrandMark(size = ClavigerTokens.Badge.hero)
                    Spacer(Modifier.height(ClavigerTokens.Spacing.md))
                    Text(
                        text = if (isCachedUnlockView) "Claviger Locked" else "Sign in to Claviger",
                        style = MaterialTheme.typography.headlineSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    if (isCachedUnlockView && accountBadgeLabel.isNotBlank()) {
                        Spacer(Modifier.height(ClavigerTokens.Spacing.sm))
                        Surface(
                            shape = RoundedCornerShape(ClavigerTokens.Radius.pill),
                            color = colors.bgSurfaceElevated,
                        ) {
                            Text(
                                text = accountBadgeLabel,
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.padding(
                                    horizontal = ClavigerTokens.Spacing.md,
                                    vertical = ClavigerTokens.Spacing.tight,
                                ),
                            )
                        }
                    }
                    if (!statusMessage.isNullOrBlank()) {
                        Spacer(Modifier.height(ClavigerTokens.Spacing.xs))
                        Text(
                            text = statusMessage,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    if (!authError.isNullOrBlank()) {
                        Spacer(Modifier.height(ClavigerTokens.Spacing.md))
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(ClavigerTokens.Radius.control),
                            color = MaterialTheme.colorScheme.errorContainer,
                        ) {
                            Text(
                                text = authError,
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.padding(ClavigerTokens.Spacing.md),
                            )
                        }
                    }

                    if (isPinFocusMode) {
                        Spacer(Modifier.height(ClavigerTokens.Spacing.lg))
                        Row(horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Pin.dotSpacing)) {
                            repeat(pinLength) { index ->
                                Box(
                                    modifier = Modifier
                                        .size(ClavigerTokens.Pin.dotSize)
                                        .clip(CircleShape)
                                        .background(
                                            if (index < pinInput.length) colors.totpRingActive else colors.bgChip,
                                        ),
                                )
                            }
                        }
                        if (pinFailedAttempts > 0) {
                            Spacer(Modifier.height(ClavigerTokens.Spacing.sm))
                            val remaining = (ClavigerTokens.Pin.maxAttempts - pinFailedAttempts).coerceAtLeast(0)
                            Text(
                                text = "$remaining attempts remaining before PIN wipe",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                        Spacer(Modifier.height(ClavigerTokens.Spacing.lg))
                        PinKeypadGrid(
                            biometricReady = biometricReady,
                            enabled = !isAuthenticating,
                            onDigit = { digit ->
                                if (authError != null) onClearAuthError()
                                val next = (pinInput + digit).take(pinLength)
                                pinInput = next
                                if (next.length == pinLength && !isAuthenticating) {
                                    pinInput = ""
                                    onUnlockWithPin(next)
                                }
                            },
                            onBackspace = {
                                if (pinInput.isNotEmpty()) {
                                    pinInput = pinInput.dropLast(1)
                                }
                            },
                            onBiometric = onUnlockWithBiometrics,
                        )
                        Spacer(Modifier.height(ClavigerTokens.Spacing.md))
                        TextButton(
                            onClick = {
                                pinInput = ""
                                useMasterPasswordFallback = true
                            },
                            enabled = !isAuthenticating,
                        ) {
                            Text("Use Master Password")
                        }
                    } else if (isCachedUnlockView) {
                        Spacer(Modifier.height(ClavigerTokens.Spacing.lg))
                        OutlinedTextField(
                            value = masterPassword,
                            onValueChange = {
                                masterPassword = it
                                if (authError != null) onClearAuthError()
                            },
                            modifier = Modifier.fillMaxWidth(),
                            singleLine = true,
                            enabled = !isAuthenticating,
                            label = { Text("Master Password") },
                            placeholder = { Text("Enter master password") },
                            visualTransformation = if (passwordVisible) {
                                VisualTransformation.None
                            } else {
                                PasswordVisualTransformation()
                            },
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                            trailingIcon = {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    if (biometricReady) {
                                        IconButton(
                                            onClick = onUnlockWithBiometrics,
                                            enabled = !isAuthenticating,
                                            modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                                        ) {
                                            Icon(
                                                imageVector = Icons.Default.Fingerprint,
                                                contentDescription = "Unlock with Biometrics",
                                            )
                                        }
                                    }
                                    IconButton(
                                        onClick = { passwordVisible = !passwordVisible },
                                        modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                                    ) {
                                        Icon(
                                            imageVector = if (passwordVisible) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                            contentDescription = if (passwordVisible) "Hide password" else "Show password",
                                        )
                                    }
                                }
                            },
                        )
                        Spacer(Modifier.height(ClavigerTokens.Spacing.lg))
                        Button(
                            onClick = {
                                val submitted = AuthCredentials(
                                    serverUrl = serverUrl.trim(),
                                    email = email.trim(),
                                    masterPassword = masterPassword,
                                    otp = "",
                                    cachedOnly = true,
                                )
                                masterPassword = ""
                                onUnlock(submitted)
                            },
                            enabled = canSubmit,
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = ClavigerTokens.Row.itemMinHeight)
                                .testTag("unlock-submit-button"),
                        ) {
                            if (isAuthenticating) {
                                CircularProgressIndicator(
                                    modifier = Modifier.size(ClavigerTokens.Icon.spinner),
                                    strokeWidth = ClavigerTokens.Icon.spinnerStroke,
                                    color = MaterialTheme.colorScheme.onPrimary,
                                )
                                Spacer(Modifier.width(ClavigerTokens.Spacing.sm))
                                Text("Unlocking…")
                            } else {
                                Text("Unlock")
                            }
                        }
                        if (pinEnabled) {
                            Spacer(Modifier.height(ClavigerTokens.Spacing.sm))
                            TextButton(
                                onClick = { useMasterPasswordFallback = false },
                                enabled = !isAuthenticating,
                            ) {
                                Text("Use $pinLength-digit PIN")
                            }
                        }
                    } else {
                        Spacer(Modifier.height(ClavigerTokens.Spacing.lg))
                        Row(
                            horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            FilterChip(
                                selected = onboardingSource == VaultOnboardingSource.SelfHostedServer,
                                onClick = { onboardingSource = VaultOnboardingSource.SelfHostedServer },
                                label = { Text("Self-Hosted Server") },
                            )
                            FilterChip(
                                selected = onboardingSource == VaultOnboardingSource.LocalFile,
                                onClick = { onboardingSource = VaultOnboardingSource.LocalFile },
                                label = { Text("Local Vault") },
                            )
                        }

                        if (onboardingSource == VaultOnboardingSource.LocalFile) {
                            Spacer(Modifier.height(ClavigerTokens.Spacing.lg))
                            Surface(
                                modifier = Modifier.fillMaxWidth(),
                                shape = RoundedCornerShape(ClavigerTokens.Radius.control),
                                color = colors.bgSurfaceElevated,
                            ) {
                                Column(
                                    modifier = Modifier.padding(ClavigerTokens.Spacing.md),
                                    verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                                ) {
                                    Text(
                                        text = "Device-Local Vault",
                                        style = MaterialTheme.typography.titleSmall,
                                        fontWeight = FontWeight.SemiBold,
                                    )
                                    Text(
                                        text = stringResource(
                                            if (hasCachedVault) {
                                                R.string.local_vault_open_only_subtitle
                                            } else {
                                                R.string.local_vault_create_or_open_subtitle
                                            },
                                        ),
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                            Spacer(Modifier.height(ClavigerTokens.Spacing.lg))
                            if (!hasCachedVault) {
                                Button(
                                    onClick = {
                                        onClearAuthError()
                                        showCreateLocalVault = true
                                    },
                                    enabled = !isAuthenticating,
                                    modifier = Modifier.fillMaxWidth()
                                        .heightIn(min = ClavigerTokens.Row.itemMinHeight),
                                ) {
                                    Text(stringResource(R.string.local_vault_create_title))
                                }
                                Spacer(Modifier.height(ClavigerTokens.Spacing.sm))
                            }
                            OutlinedButton(
                                onClick = onOpenLocalVault,
                                enabled = !isAuthenticating,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = ClavigerTokens.Row.itemMinHeight),
                            ) {
                                Icon(Icons.Outlined.FolderOpen, contentDescription = null)
                                Spacer(Modifier.width(ClavigerTokens.Spacing.sm))
                                Text("Open Local Vault File")
                            }
                        } else {
                            Spacer(Modifier.height(ClavigerTokens.Spacing.lg))
                            OutlinedTextField(
                                value = serverUrl,
                                onValueChange = {
                                    serverUrl = it
                                    if (authError != null) onClearAuthError()
                                },
                                modifier = Modifier.fillMaxWidth(),
                                singleLine = true,
                                enabled = !isAuthenticating,
                                label = { Text("Server URL") },
                                placeholder = { Text("https://vault.example.com") },
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                            )
                            Spacer(Modifier.height(ClavigerTokens.Spacing.md))
                            OutlinedTextField(
                                value = email,
                                onValueChange = {
                                    email = it
                                    if (authError != null) onClearAuthError()
                                },
                                modifier = Modifier.fillMaxWidth(),
                                singleLine = true,
                                enabled = !isAuthenticating,
                                label = { Text("Email") },
                                placeholder = { Text("you@example.com") },
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                            )
                            Spacer(Modifier.height(ClavigerTokens.Spacing.md))
                            OutlinedTextField(
                                value = masterPassword,
                                onValueChange = {
                                    masterPassword = it
                                    if (authError != null) onClearAuthError()
                                },
                                modifier = Modifier.fillMaxWidth(),
                                singleLine = true,
                                enabled = !isAuthenticating,
                                label = { Text("Master Password") },
                                placeholder = { Text("Enter master password") },
                                visualTransformation = if (passwordVisible) {
                                    VisualTransformation.None
                                } else {
                                    PasswordVisualTransformation()
                                },
                                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                                trailingIcon = {
                                    IconButton(
                                        onClick = { passwordVisible = !passwordVisible },
                                        modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                                    ) {
                                        Icon(
                                            imageVector = if (passwordVisible) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                            contentDescription = if (passwordVisible) "Hide password" else "Show password",
                                        )
                                    }
                                },
                            )
                            if (showTwoFactorField) {
                                Spacer(Modifier.height(ClavigerTokens.Spacing.md))
                                OutlinedTextField(
                                    value = otpCode,
                                    onValueChange = { raw ->
                                        otpCode = raw.filter { it.isDigit() }.take(6)
                                        if (authError != null) onClearAuthError()
                                    },
                                    modifier = Modifier.fillMaxWidth(),
                                    singleLine = true,
                                    enabled = !isAuthenticating,
                                    label = { Text("Authenticator Code") },
                                    placeholder = { Text("6-digit 2FA code") },
                                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                                )
                            } else {
                                Spacer(Modifier.height(ClavigerTokens.Spacing.xs))
                                TextButton(
                                    onClick = { showTwoFactorField = true },
                                    enabled = !isAuthenticating,
                                ) {
                                    Text("Enter 2FA Authenticator Code")
                                }
                            }
                            Spacer(Modifier.height(ClavigerTokens.Spacing.md))
                            Button(
                                onClick = {
                                    val submitted = AuthCredentials(
                                        serverUrl = serverUrl.trim(),
                                        email = email.trim(),
                                        masterPassword = masterPassword,
                                        otp = otpCode.trim(),
                                    )
                                    masterPassword = ""
                                    otpCode = ""
                                    onUnlock(submitted)
                                },
                                enabled = canSubmit,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = ClavigerTokens.Row.itemMinHeight)
                                    .testTag("unlock-submit-button"),
                            ) {
                                if (isAuthenticating) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(ClavigerTokens.Icon.spinner),
                                        strokeWidth = ClavigerTokens.Icon.spinnerStroke,
                                        color = MaterialTheme.colorScheme.onPrimary,
                                    )
                                    Spacer(Modifier.width(ClavigerTokens.Spacing.sm))
                                    Text("Signing In…")
                                } else {
                                    Text("Sign In & Unlock")
                                }
                            }
                        }
                    }

                    if (hasCachedVault) {
                        Spacer(Modifier.height(ClavigerTokens.Spacing.sm))
                        TextButton(
                            onClick = {
                                showSwitchAccount = !showSwitchAccount
                                if (!showSwitchAccount) {
                                    if (hasPendingLocalVault) {
                                        onClearPendingLocalVault()
                                    }
                                    val reset = resetUnlockFieldsForCachedVault(
                                        initialServerUrl = cachedServerUrl,
                                        initialEmail = cachedEmail,
                                    )
                                    useMasterPasswordFallback = reset.useMasterPasswordFallback
                                    serverUrl = reset.serverUrl
                                    email = reset.email
                                    masterPassword = reset.masterPassword
                                    otpCode = reset.otpCode
                                    showTwoFactorField = reset.showTwoFactorField
                                    if (authError != null) onClearAuthError()
                                }
                            },
                            enabled = !isAuthenticating,
                        ) {
                            Text(
                                if (showSwitchAccount) "Back to Cached Vault" else "Sign In Online / Switch Account",
                            )
                        }
                    }
                    if (canSignOutWhileLocked && (showSwitchAccount || hasPendingLocalVault || !authError.isNullOrBlank())) {
                        Spacer(Modifier.height(ClavigerTokens.Spacing.xs))
                        TextButton(
                            onClick = { showSignOutConfirm = true },
                            enabled = !isAuthenticating,
                        ) {
                            Text(
                                text = stringResource(R.string.settings_sign_out),
                                color = MaterialTheme.colorScheme.error,
                            )
                        }
                    }
                }
            }
        }
    }

    if (posture == FoldPosture.TabletopFlex) {
        TabletopFoldContainer(
            hingeBoundsInWindow = foldingFeature?.bounds,
            safetyMargin = ClavigerTokens.Foldable.creaseSafetyMargin,
            topDisplay = {
                Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                    Column(horizontalAlignment = Alignment.CenterHorizontally) {
                        ClavigerBrandMark(size = ClavigerTokens.Badge.inspector)
                        Spacer(Modifier.height(ClavigerTokens.Spacing.sm))
                        Text("Claviger", style = MaterialTheme.typography.headlineSmall)
                    }
                }
            },
            bottomControls = content,
        )
    } else {
        Surface(modifier = Modifier.fillMaxSize(), color = LocalClavigerColors.current.bgCanvas) {
            content()
        }
    }
}

@Composable
private fun PinKeypadGrid(
    biometricReady: Boolean,
    enabled: Boolean,
    onDigit: (String) -> Unit,
    onBackspace: () -> Unit,
    onBiometric: () -> Unit,
) {
    val rows = listOf(
        listOf("1", "2", "3"),
        listOf("4", "5", "6"),
        listOf("7", "8", "9"),
    )
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Pin.keypadGap),
    ) {
        rows.forEach { row ->
            Row(horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Pin.keypadGap)) {
                row.forEach { digit ->
                    FilledTonalButton(
                        onClick = { onDigit(digit) },
                        enabled = enabled,
                        shape = CircleShape,
                        contentPadding = PaddingValues(0.dp),
                        modifier = Modifier.size(ClavigerTokens.Pin.keypadButtonSize),
                    ) {
                        Text(
                            text = digit,
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Pin.keypadGap)) {
            if (biometricReady) {
                IconButton(
                    onClick = onBiometric,
                    enabled = enabled,
                    modifier = Modifier.size(ClavigerTokens.Pin.keypadButtonSize),
                ) {
                    Icon(
                        imageVector = Icons.Default.Fingerprint,
                        contentDescription = "Unlock with Biometrics",
                    )
                }
            } else {
                Spacer(Modifier.size(ClavigerTokens.Pin.keypadButtonSize))
            }
            FilledTonalButton(
                onClick = { onDigit("0") },
                enabled = enabled,
                shape = CircleShape,
                contentPadding = PaddingValues(0.dp),
                modifier = Modifier.size(ClavigerTokens.Pin.keypadButtonSize),
            ) {
                Text(
                    text = "0",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Medium,
                )
            }
            IconButton(
                onClick = onBackspace,
                enabled = enabled,
                modifier = Modifier.size(ClavigerTokens.Pin.keypadButtonSize),
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Outlined.Backspace,
                    contentDescription = "Delete Digit",
                )
            }
        }
    }
}

@Composable
private fun PasswordStrengthBar(
    password: String,
    modifier: Modifier = Modifier,
) {
    val colors = LocalClavigerColors.current
    val strength = remember(password) { evaluatePasswordStrength(password) }
    val barColor = when (strength) {
        PasswordStrength.Weak -> colors.strengthWeak
        PasswordStrength.Fair -> colors.strengthFair
        PasswordStrength.Good -> colors.strengthGood
        PasswordStrength.Strong -> colors.strengthStrong
    }
    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
    ) {
        LinearProgressIndicator(
            progress = { strength.fraction },
            modifier = Modifier
                .fillMaxWidth()
                .height(ClavigerTokens.Spacing.tight)
                .clip(RoundedCornerShape(ClavigerTokens.Radius.pill)),
            color = barColor,
            trackColor = colors.bgChip,
        )
        Text(
            text = "Strength: ${strength.label}",
            style = MaterialTheme.typography.labelSmall,
            color = barColor,
        )
    }
}

@Composable
private fun VaultSyncAction(uiState: VaultUiState, onSyncVault: () -> Unit) {
    if (!uiState.showsSyncAction) return
    IconButton(
        onClick = onSyncVault,
        enabled = !uiState.isSyncing,
        modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
    ) {
        if (uiState.isSyncing) {
            CircularProgressIndicator(
                modifier = Modifier.size(ClavigerTokens.Icon.spinner),
                strokeWidth = ClavigerTokens.Icon.spinnerStroke,
            )
        } else {
            Icon(Icons.Default.Sync, contentDescription = "Sync Vault")
        }
    }
}

@OptIn(ExperimentalLayoutApi::class, ExperimentalMaterial3Api::class)
@Composable
private fun VaultListPane(
    uiState: VaultUiState,
    isCompactCover: Boolean,
    onQueryChange: (String) -> Unit,
    onSelectCategory: (VaultCategory) -> Unit,
    onSelectFolder: (String?) -> Unit = {},
    onSelectCollection: (String?) -> Unit = {},
    onSelectVault: (String?) -> Unit = {},
    onSelectItem: (String) -> Unit,
    onCopySecret: (String, String) -> Unit,
    onRequestReprompt: (PendingRepromptRequest) -> Unit,
    onSyncVault: () -> Unit,
    onOpenCreateItem: () -> Unit,
    onImportVaultData: () -> Unit = {},
    onEmptyTrash: (List<String>) -> Unit = {},
    onEnterSelectionMode: (String?) -> Unit = {},
    onToggleItemSelection: (String) -> Unit = {},
    onSelectAllVisibleItems: () -> Unit = {},
    onClearSelection: () -> Unit = {},
    onBulkMoveFolder: (List<String>, String?) -> Unit = { _, _ -> },
    onLock: () -> Unit,
) {
    val colors = LocalClavigerColors.current
    val haptic = LocalHapticFeedback.current
    var pendingEmptyTrashIds by rememberSaveable { mutableStateOf<List<String>>(emptyList()) }
    var showBulkMoveSheet by rememberSaveable { mutableStateOf(false) }
    val isPrimaryVaultScope = uiState.selectedVaultId == null || uiState.selectedVaultId == "primary"
    val primaryTrashedItems = uiState.items.filter { it.lifecycleState == "trash" && it.vaultId == "primary" }
    val primaryTrashCount = primaryTrashedItems.size
    LaunchedEffect(uiState.unlocked, primaryTrashCount, isPrimaryVaultScope) {
        if (!uiState.unlocked || primaryTrashCount == 0 || !isPrimaryVaultScope) {
            pendingEmptyTrashIds = emptyList()
        }
    }
    LaunchedEffect(uiState.unlocked, uiState.isSelectionMode) {
        if (!uiState.unlocked || !uiState.isSelectionMode) {
            showBulkMoveSheet = false
        }
    }
    BackHandler(enabled = uiState.isSelectionMode) {
        showBulkMoveSheet = false
        onClearSelection()
    }
    if (showBulkMoveSheet && uiState.isSelectionMode) {
        BulkMoveFolderBottomSheet(
            uiState = uiState,
            onDismiss = { showBulkMoveSheet = false },
            onMoveToFolder = { folderId ->
                showBulkMoveSheet = false
                onBulkMoveFolder(uiState.selectedItemIds.toList(), folderId)
            },
        )
    }
    if (pendingEmptyTrashIds.isNotEmpty()) {
        val confirmIds = pendingEmptyTrashIds
        AlertDialog(
            onDismissRequest = { if (!uiState.isMutating) pendingEmptyTrashIds = emptyList() },
            icon = {
                Icon(
                    imageVector = Icons.Default.Delete,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.error,
                )
            },
            title = { Text(stringResource(R.string.trash_empty_title)) },
            text = {
                Text(
                    pluralStringResource(
                        R.plurals.trash_empty_confirm_message,
                        confirmIds.size,
                        confirmIds.size,
                    ),
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingEmptyTrashIds = emptyList()
                        onEmptyTrash(confirmIds)
                    },
                    enabled = !uiState.isMutating,
                    colors = ButtonDefaults.buttonColors(
                        containerColor = MaterialTheme.colorScheme.error,
                        contentColor = MaterialTheme.colorScheme.onError,
                    ),
                ) {
                    Text(stringResource(R.string.trash_empty_confirm_button, confirmIds.size))
                }
            },
            dismissButton = {
                TextButton(
                    onClick = { pendingEmptyTrashIds = emptyList() },
                    enabled = !uiState.isMutating,
                ) {
                    Text(stringResource(R.string.common_cancel))
                }
            },
        )
    }
    Scaffold(
        containerColor = colors.bgCanvas,
        topBar = {
            if (uiState.isSelectionMode) {
                BulkSelectionTopBar(
                    uiState = uiState,
                    onClearSelection = {
                        showBulkMoveSheet = false
                        onClearSelection()
                    },
                    onSelectAll = onSelectAllVisibleItems,
                    onOpenMoveSheet = { showBulkMoveSheet = true },
                )
            } else if (!isCompactCover) {
                Column(modifier = Modifier.fillMaxWidth().padding(ClavigerTokens.Spacing.md)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text("Claviger", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                        ) {
                            VaultSyncAction(uiState, onSyncVault)
                            if (!uiState.keyfileReadOnly && uiState.filteredItems.isNotEmpty()) {
                                IconButton(
                                    onClick = { onEnterSelectionMode(null) },
                                    modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                                ) {
                                    Icon(
                                        Icons.Outlined.Checklist,
                                        contentDescription = "Select items",
                                    )
                                }
                            }
                            if (!uiState.keyfileReadOnly) {
                                IconButton(
                                    onClick = onOpenCreateItem,
                                    modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                                ) {
                                    Icon(Icons.Default.Add, contentDescription = "New Item")
                                }
                            }
                            IconButton(
                                onClick = onLock,
                                modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                            ) {
                                Icon(Icons.Default.Lock, contentDescription = "Lock Vault")
                            }
                        }
                    }
                    OutlinedTextField(
                        value = uiState.query,
                        onValueChange = onQueryChange,
                        singleLine = true,
                        leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                        trailingIcon = if (uiState.query.isNotEmpty()) {
                            {
                                IconButton(
                                    onClick = { onQueryChange("") },
                                    modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                                ) {
                                    Icon(Icons.Default.Close, contentDescription = "Clear search")
                                }
                            }
                        } else {
                            null
                        },
                        placeholder = { Text("Search vault…") },
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Spacer(Modifier.height(ClavigerTokens.Spacing.sm))
                    CategoryChipRow(
                        activeCategory = uiState.activeCategory,
                        archivedCount = uiState.archivedCount,
                        trashCount = uiState.trashCount,
                        onSelectCategory = onSelectCategory,
                    )
                    if (uiState.mountedVaults.size > 1) {
                        MultiVaultSwitcherRow(
                            vaults = uiState.mountedVaults,
                            selectedVaultId = uiState.selectedVaultId,
                            onSelectVault = onSelectVault,
                        )
                    }
                    if (uiState.folders.isNotEmpty() || uiState.collections.isNotEmpty()) {
                        Spacer(Modifier.height(ClavigerTokens.Spacing.xs))
                        FolderCollectionChipRow(
                            folders = uiState.folders,
                            collections = uiState.collections,
                            selectedFolderId = uiState.selectedFolderId,
                            selectedCollectionId = uiState.selectedCollectionId,
                            onSelectFolder = onSelectFolder,
                            onSelectCollection = onSelectCollection,
                        )
                    }
                }
            } else {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = ClavigerTokens.Spacing.md, vertical = ClavigerTokens.Spacing.sm),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Claviger", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                    ) {
                        VaultSyncAction(uiState, onSyncVault)
                        if (!uiState.keyfileReadOnly && uiState.filteredItems.isNotEmpty()) {
                            IconButton(
                                onClick = { onEnterSelectionMode(null) },
                                modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                            ) {
                                Icon(
                                    Icons.Outlined.Checklist,
                                    contentDescription = "Select items",
                                )
                            }
                        }
                        if (!uiState.keyfileReadOnly) {
                            IconButton(
                                onClick = onOpenCreateItem,
                                modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                            ) {
                                Icon(Icons.Default.Add, contentDescription = "New Item")
                            }
                        }
                        IconButton(
                            onClick = onLock,
                            modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                        ) {
                            Icon(Icons.Default.Lock, contentDescription = "Lock Vault")
                        }
                    }
                }
            }
        },
        bottomBar = {
            if (uiState.isSelectionMode) {
                BulkSelectionBottomBar(
                    uiState = uiState,
                    onOpenMoveSheet = { showBulkMoveSheet = true },
                    onRemoveFromFolder = {
                        onBulkMoveFolder(uiState.selectedItemIds.toList(), null)
                    },
                )
            } else if (isCompactCover) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(colors.bgSurface)
                        .imePadding()
                        .padding(horizontal = ClavigerTokens.Spacing.md, vertical = ClavigerTokens.Spacing.sm),
                ) {
                    CategoryChipRow(
                        activeCategory = uiState.activeCategory,
                        archivedCount = uiState.archivedCount,
                        trashCount = uiState.trashCount,
                        onSelectCategory = onSelectCategory,
                    )
                    if (uiState.mountedVaults.size > 1) {
                        MultiVaultSwitcherRow(
                            vaults = uiState.mountedVaults,
                            selectedVaultId = uiState.selectedVaultId,
                            onSelectVault = onSelectVault,
                        )
                    }
                    if (uiState.folders.isNotEmpty() || uiState.collections.isNotEmpty()) {
                        Spacer(Modifier.height(ClavigerTokens.Spacing.xs))
                        FolderCollectionChipRow(
                            folders = uiState.folders,
                            collections = uiState.collections,
                            selectedFolderId = uiState.selectedFolderId,
                            selectedCollectionId = uiState.selectedCollectionId,
                            onSelectFolder = onSelectFolder,
                            onSelectCollection = onSelectCollection,
                        )
                    }
                    Spacer(Modifier.height(ClavigerTokens.Spacing.xs))
                    OutlinedTextField(
                        value = uiState.query,
                        onValueChange = onQueryChange,
                        singleLine = true,
                        leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                        trailingIcon = if (uiState.query.isNotEmpty()) {
                            {
                                IconButton(
                                    onClick = { onQueryChange("") },
                                    modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                                ) {
                                    Icon(Icons.Default.Close, contentDescription = "Clear search")
                                }
                            }
                        } else {
                            null
                        },
                        placeholder = { Text("Search vault…") },
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(min = ClavigerTokens.Foldable.thumbBarHeight),
                    )
                }
            }
        },
    ) { innerPadding ->
        val visibleItems = uiState.filteredItems.distinctBy { it.id }
        if (visibleItems.isEmpty()) {
            val hasQuery = uiState.query.isNotBlank()
            val hasFilter = uiState.activeCategory != VaultCategory.All ||
                uiState.selectedFolderId != null ||
                uiState.selectedCollectionId != null
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
                    .padding(ClavigerTokens.Spacing.xl),
                contentAlignment = Alignment.Center,
            ) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.md),
                ) {
                    Icon(
                        imageVector = if (hasQuery || hasFilter) Icons.Default.SearchOff else Icons.Default.Lock,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                    )
                    Text(
                        text = if (hasQuery) {
                            "No matching items"
                        } else if (uiState.activeCategory == VaultCategory.Trash && uiState.selectedFolderId == null && uiState.selectedCollectionId == null) {
                            stringResource(R.string.trash_empty_state)
                        } else if (hasFilter) {
                            "No items in ${uiState.activeCategory.label}"
                        } else {
                            stringResource(R.string.vault_empty_no_items)
                        },
                        style = MaterialTheme.typography.titleMedium,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = if (hasQuery) {
                            "Nothing matched \"${uiState.query.trim()}\". Try another keyword or clear filters."
                        } else if (hasFilter) {
                            "Switch back to All items or clear active filters to view your vault."
                        } else {
                            stringResource(R.string.import_subtitle_supported)
                        },
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    FlowRow(
                        horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm, Alignment.CenterHorizontally),
                        verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                    ) {
                        if (!hasQuery && !hasFilter && uiState.items.isEmpty() && !uiState.keyfileReadOnly) {
                            Button(
                                onClick = onImportVaultData,
                                modifier = Modifier.heightIn(min = ClavigerTokens.Row.minTouchTarget),
                            ) {
                                Text(stringResource(R.string.import_title))
                            }
                            OutlinedButton(
                                onClick = onOpenCreateItem,
                                modifier = Modifier.heightIn(min = ClavigerTokens.Row.minTouchTarget),
                            ) {
                                Text(stringResource(R.string.vault_new_item))
                            }
                        }
                        if (hasQuery) {
                            FilledTonalButton(
                                onClick = { onQueryChange("") },
                                modifier = Modifier.heightIn(min = ClavigerTokens.Row.minTouchTarget),
                            ) {
                                Text("Clear search")
                            }
                        }
                        if (hasFilter) {
                            OutlinedButton(
                                onClick = {
                                    onSelectCategory(VaultCategory.All)
                                    if (uiState.selectedFolderId != null) onSelectFolder(null)
                                    if (uiState.selectedCollectionId != null) onSelectCollection(null)
                                },
                                modifier = Modifier.heightIn(min = ClavigerTokens.Row.minTouchTarget),
                            ) {
                                Text("Show all items")
                            }
                        }
                    }
                    if (hasQuery) {
                        val buckets = uiState.searchBuckets
                        if (buckets.allVaultCount > 0 || buckets.archiveCount > 0 || buckets.trashCount > 0) {
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm, Alignment.CenterHorizontally),
                                verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                            ) {
                                if (uiState.activeCategory != VaultCategory.All && buckets.allVaultCount > 0) {
                                    TextButton(
                                        onClick = {
                                            onSelectCategory(VaultCategory.All)
                                            if (uiState.selectedFolderId != null) onSelectFolder(null)
                                            if (uiState.selectedCollectionId != null) onSelectCollection(null)
                                        },
                                        modifier = Modifier.heightIn(min = ClavigerTokens.Row.minTouchTarget),
                                    ) {
                                        Text(
                                            "All Items (${buckets.allVaultCount})",
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                }
                                if (buckets.archiveCount > 0) {
                                    TextButton(
                                        onClick = { onSelectCategory(VaultCategory.Archived) },
                                        modifier = Modifier.heightIn(min = ClavigerTokens.Row.minTouchTarget),
                                    ) {
                                        Text(
                                            "Archive (${buckets.archiveCount})",
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                }
                                if (buckets.trashCount > 0) {
                                    TextButton(
                                        onClick = { onSelectCategory(VaultCategory.Trash) },
                                        modifier = Modifier.heightIn(min = ClavigerTokens.Row.minTouchTarget),
                                    ) {
                                        Text(
                                            "Trash (${buckets.trashCount})",
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                    }
                                }
                            }
                        }
                        uiState.searchDidYouMean?.let { suggestion ->
                            TextButton(
                                onClick = { onQueryChange(suggestion) },
                                modifier = Modifier.heightIn(min = ClavigerTokens.Row.minTouchTarget),
                            ) {
                                Text("Did you mean \"$suggestion\"?")
                            }
                        }
                    }
                }
            }
        } else {
            val showEmptyTrashBar = uiState.activeCategory == VaultCategory.Trash &&
                isPrimaryVaultScope &&
                primaryTrashCount > 0 &&
                !uiState.keyfileReadOnly
            LazyColumn(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding),
                contentPadding = PaddingValues(ClavigerTokens.Spacing.sm),
                verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
            ) {
                if (showEmptyTrashBar) {
                    item(key = "trash-empty-action-bar") {
                        Surface(
                            color = MaterialTheme.colorScheme.surfaceContainerLow,
                            shape = RoundedCornerShape(ClavigerTokens.Radius.row),
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(bottom = ClavigerTokens.Spacing.xs),
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(
                                        horizontal = ClavigerTokens.Spacing.md,
                                        vertical = ClavigerTokens.Spacing.xs,
                                    ),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = pluralStringResource(
                                        R.plurals.trash_items_in_trash,
                                        primaryTrashCount,
                                        primaryTrashCount,
                                    ),
                                    style = MaterialTheme.typography.labelLarge,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f),
                                )
                                TextButton(
                                    onClick = { pendingEmptyTrashIds = primaryTrashedItems.map { it.id } },
                                    enabled = !uiState.isMutating,
                                    colors = ButtonDefaults.textButtonColors(
                                        contentColor = MaterialTheme.colorScheme.error,
                                    ),
                                    modifier = Modifier.heightIn(min = ClavigerTokens.Row.minTouchTarget),
                                ) {
                                    Icon(
                                        imageVector = Icons.Default.Delete,
                                        contentDescription = null,
                                        modifier = Modifier.size(ClavigerTokens.Icon.action),
                                    )
                                    Spacer(Modifier.width(ClavigerTokens.Spacing.xs))
                                    Text(stringResource(R.string.trash_empty_action))
                                }
                            }
                        }
                    }
                }
                itemsIndexed(visibleItems, key = { _, it -> it.id }) { index, item ->
                    val hitMeta = uiState.searchHitsById[item.id]
                    val isChecked = item.id in uiState.selectedItemIds
                    VaultItemRow(
                        item = item,
                        hitMeta = hitMeta,
                        selected = if (uiState.isSelectionMode) isChecked else item.id == uiState.selectedItemId,
                        selectionMode = uiState.isSelectionMode,
                        checked = isChecked,
                        cardTestTag = if (index == 0) "vault-first-item" else null,
                        onClick = {
                            if (uiState.isSelectionMode) {
                                onToggleItemSelection(item.id)
                            } else {
                                onSelectItem(item.id)
                            }
                        },
                        onLongClick = {
                            if (!uiState.keyfileReadOnly) {
                                haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                                if (uiState.isSelectionMode) {
                                    onToggleItemSelection(item.id)
                                } else {
                                    onEnterSelectionMode(item.id)
                                }
                            }
                        },
                        onCopyUsername = {
                            if (item.reprompt) {
                                onRequestReprompt(
                                    PendingRepromptRequest(item.id, item.name, RepromptActionKind.CopyUsername),
                                )
                            } else if (item.username.isNotBlank()) {
                                onCopySecret("Username", item.username)
                            }
                        },
                        onCopyPassword = {
                            if (item.reprompt) {
                                onRequestReprompt(
                                    PendingRepromptRequest(item.id, item.name, RepromptActionKind.CopyPassword),
                                )
                            } else if (item.password.isNotBlank()) {
                                onCopySecret("Password", item.password)
                            }
                        },
                        onCopyOtp = {
                            if (item.reprompt) {
                                onRequestReprompt(
                                    PendingRepromptRequest(item.id, item.name, RepromptActionKind.CopyTotp),
                                )
                            } else {
                                item.totpCode?.let { onCopySecret("TOTP", it) }
                            }
                        },
                    )
                }
            }
        }
    }
}

@Composable
private fun localizedCategoryLabel(category: VaultCategory): String = when (category) {
    VaultCategory.All -> stringResource(R.string.category_all)
    VaultCategory.Logins -> stringResource(R.string.category_logins)
    VaultCategory.Notes -> stringResource(R.string.category_notes)
    VaultCategory.Cards -> stringResource(R.string.category_cards)
    VaultCategory.Identities -> stringResource(R.string.category_identities)
    VaultCategory.SshKeys -> stringResource(R.string.category_ssh_keys)
    VaultCategory.Favorites -> stringResource(R.string.category_favorites)
    VaultCategory.Archived -> stringResource(R.string.category_archived)
    VaultCategory.Trash -> stringResource(R.string.category_trash)
}

private fun Modifier.horizontalScrollFadeEdge(
    listState: LazyListState,
    fadeWidth: Dp = 24.dp,
): Modifier = this
    .graphicsLayer(compositingStrategy = CompositingStrategy.Offscreen)
    .drawWithContent {
        drawContent()
        val fadePx = fadeWidth.toPx().coerceAtMost(size.width / 2f)
        if (fadePx <= 0f) return@drawWithContent
        val isRtl = layoutDirection == LayoutDirection.Rtl
        val fadeLeft = if (isRtl) listState.canScrollForward else listState.canScrollBackward
        val fadeRight = if (isRtl) listState.canScrollBackward else listState.canScrollForward
        if (fadeLeft) {
            drawRect(
                brush = Brush.horizontalGradient(
                    colors = listOf(Color.Transparent, Color.Black),
                    startX = 0f,
                    endX = fadePx,
                ),
                blendMode = BlendMode.DstIn,
            )
        }
        if (fadeRight) {
            drawRect(
                brush = Brush.horizontalGradient(
                    colors = listOf(Color.Black, Color.Transparent),
                    startX = size.width - fadePx,
                    endX = size.width,
                ),
                blendMode = BlendMode.DstIn,
            )
        }
    }

@Composable
private fun CategoryChipRow(
    activeCategory: VaultCategory,
    archivedCount: Int = 0,
    trashCount: Int = 0,
    onSelectCategory: (VaultCategory) -> Unit,
) {
    val listState = rememberLazyListState()
    LazyRow(
        state = listState,
        contentPadding = PaddingValues(end = ClavigerTokens.Spacing.md),
        horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
        modifier = Modifier
            .fillMaxWidth()
            .horizontalScrollFadeEdge(listState),
    ) {
        items(VaultCategory.entries, key = { it.name }) { category ->
            val baseLabel = localizedCategoryLabel(category)
            val labelText = when (category) {
                VaultCategory.Archived -> if (archivedCount > 0) "$baseLabel ($archivedCount)" else baseLabel
                VaultCategory.Trash -> if (trashCount > 0) "$baseLabel ($trashCount)" else baseLabel
                else -> baseLabel
            }
            FilterChip(
                selected = activeCategory == category,
                onClick = { onSelectCategory(category) },
                label = { Text(labelText, maxLines = 1, overflow = TextOverflow.Ellipsis) },
            )
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FolderCollectionChipRow(
    folders: List<VaultFolderSummary>,
    collections: List<VaultCollectionSummary>,
    selectedFolderId: String?,
    selectedCollectionId: String?,
    onSelectFolder: (String?) -> Unit,
    onSelectCollection: (String?) -> Unit,
) {
    val distinctFolders = remember(folders) { folders.distinctBy { it.id } }
    val distinctCollections = remember(collections) { collections.distinctBy { it.id } }
    if (distinctFolders.size + distinctCollections.size <= 4) {
        FlowRow(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
            verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
        ) {
            distinctFolders.forEach { folder ->
                FilterChip(
                    selected = selectedFolderId == folder.id,
                    onClick = { onSelectFolder(folder.id) },
                    leadingIcon = {
                        Icon(
                            imageVector = Icons.Outlined.FolderOpen,
                            contentDescription = null,
                            modifier = Modifier.size(ClavigerTokens.Icon.indicator),
                        )
                    },
                    label = { Text(folder.name, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                )
            }
            distinctCollections.forEach { collection ->
                FilterChip(
                    selected = selectedCollectionId == collection.id,
                    onClick = { onSelectCollection(collection.id) },
                    label = { Text(collection.name, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                )
            }
        }
    } else {
        val listState = rememberLazyListState()
        LazyRow(
            state = listState,
            contentPadding = PaddingValues(end = ClavigerTokens.Spacing.md),
            horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScrollFadeEdge(listState),
        ) {
            items(distinctFolders, key = { "folder:${it.id}" }) { folder ->
                FilterChip(
                    selected = selectedFolderId == folder.id,
                    onClick = { onSelectFolder(folder.id) },
                    leadingIcon = {
                        Icon(
                            imageVector = Icons.Outlined.FolderOpen,
                            contentDescription = null,
                            modifier = Modifier.size(ClavigerTokens.Icon.indicator),
                        )
                    },
                    label = { Text(folder.name, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                )
            }
            items(distinctCollections, key = { "collection:${it.id}" }) { collection ->
                FilterChip(
                    selected = selectedCollectionId == collection.id,
                    onClick = { onSelectCollection(collection.id) },
                    label = { Text(collection.name, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                )
            }
        }
    }
}

private fun highlightedAnnotatedText(
    text: String,
    ranges: List<OmniSearchHighlightRange>,
) = buildAnnotatedString {
    append(text)
    for (range in ranges) {
        val s = range.start.coerceIn(0, text.length)
        val e = range.end.coerceIn(s, text.length)
        if (e > s) {
            addStyle(SpanStyle(fontWeight = FontWeight.Bold), s, e)
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalFoundationApi::class)
@Composable
private fun VaultItemRow(
    item: VaultItemSummary,
    hitMeta: OmniSearchHitMeta? = null,
    selected: Boolean,
    selectionMode: Boolean = false,
    checked: Boolean = false,
    cardTestTag: String? = null,
    onClick: () -> Unit,
    onLongClick: () -> Unit = {},
    onCopyUsername: () -> Unit,
    onCopyPassword: () -> Unit,
    onCopyOtp: () -> Unit,
) {
    val colors = LocalClavigerColors.current
    var menuExpanded by remember { mutableStateOf(false) }

    val rowCard: @Composable () -> Unit = {
        Card(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = ClavigerTokens.Row.itemMinHeight)
                .then(if (cardTestTag != null) Modifier.testTag(cardTestTag) else Modifier)
                .semantics(mergeDescendants = selectionMode) {
                    if (selectionMode) {
                        semanticsSelected = checked
                    }
                }
                .combinedClickable(
                    onClick = onClick,
                    onLongClick = onLongClick,
                ),
            shape = RoundedCornerShape(ClavigerTokens.Radius.row),
            colors = CardDefaults.cardColors(
                containerColor = when {
                    selectionMode && checked -> MaterialTheme.colorScheme.secondaryContainer
                    selectionMode -> colors.bgSurface
                    selected -> colors.bgSurfaceElevated
                    else -> colors.bgSurface
                },
            ),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(
                        start = ClavigerTokens.Spacing.md,
                        top = ClavigerTokens.Spacing.sm,
                        bottom = ClavigerTokens.Spacing.sm,
                        end = ClavigerTokens.Spacing.xs,
                    ),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (selectionMode) {
                    Checkbox(
                        checked = checked,
                        onCheckedChange = null,
                    )
                    Spacer(Modifier.width(ClavigerTokens.Spacing.sm))
                }
                ItemBadge(name = item.name, uri = item.uri, uris = item.uris, size = ClavigerTokens.Badge.row)
                Spacer(Modifier.width(ClavigerTokens.Spacing.md))
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = highlightedAnnotatedText(item.name, hitMeta?.titleRanges.orEmpty()),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        style = MaterialTheme.typography.bodyLarge,
                        fontWeight = FontWeight.Medium,
                    )
                    val subtitleText = if (item.reprompt) item.kind.label else item.subtitle
                    Text(
                        text = highlightedAnnotatedText(
                            subtitleText,
                            if (item.reprompt) emptyList() else hitMeta?.subtitleRanges.orEmpty(),
                        ),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    val reasonSnippet = if (item.reprompt) null else hitMeta?.matchReasonSnippet
                    if (!reasonSnippet.isNullOrBlank() && hitMeta?.matchReasonField != "title") {
                        Text(
                            text = reasonSnippet,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                ) {
                    if (item.favorite) {
                        Icon(
                            imageVector = Icons.Default.Star,
                            contentDescription = "Favorite",
                            tint = colors.totpRingExpiring,
                            modifier = Modifier.size(ClavigerTokens.Icon.indicator),
                        )
                    }
                    if (item.hasTotp) {
                        Icon(
                            imageVector = Icons.Outlined.Schedule,
                            contentDescription = "Has TOTP",
                            tint = colors.totpRingActive,
                            modifier = Modifier.size(ClavigerTokens.Icon.indicator),
                        )
                    }
                    if (item.reprompt) {
                        Icon(
                            imageVector = Icons.Default.Lock,
                            contentDescription = "Protected",
                            tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.size(ClavigerTokens.Icon.indicator),
                        )
                    }
                    if (!selectionMode && (item.username.isNotBlank() || item.password.isNotBlank() || item.hasTotp)) {
                        Box {
                            IconButton(
                                onClick = { menuExpanded = true },
                                modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.MoreVert,
                                    contentDescription = "Quick Actions",
                                )
                            }
                            DropdownMenu(
                                expanded = menuExpanded,
                                onDismissRequest = { menuExpanded = false },
                            ) {
                                if (item.username.isNotBlank() && !item.reprompt) {
                                    DropdownMenuItem(
                                        text = { Text("Copy Username") },
                                        leadingIcon = { Icon(Icons.Outlined.ContentCopy, contentDescription = null) },
                                        onClick = {
                                            menuExpanded = false
                                            onCopyUsername()
                                        },
                                    )
                                }
                                if (item.password.isNotBlank()) {
                                    DropdownMenuItem(
                                        text = { Text("Copy Password") },
                                        leadingIcon = { Icon(Icons.Outlined.ContentCopy, contentDescription = null) },
                                        onClick = {
                                            menuExpanded = false
                                            onCopyPassword()
                                        },
                                    )
                                }
                                if (item.hasTotp) {
                                    DropdownMenuItem(
                                        text = { Text("Copy One-Time Code") },
                                        leadingIcon = { Icon(Icons.Outlined.Schedule, contentDescription = null) },
                                        onClick = {
                                            menuExpanded = false
                                            onCopyOtp()
                                        },
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if (selectionMode) {
        rowCard()
    } else {
        val dismissState = rememberSwipeToDismissBoxState(
            confirmValueChange = { value ->
                when (value) {
                    SwipeToDismissBoxValue.StartToEnd -> {
                        if (!item.reprompt && item.username.isNotBlank()) {
                            onCopyUsername()
                        }
                        false
                    }
                    SwipeToDismissBoxValue.EndToStart -> {
                        if (item.password.isNotBlank()) {
                            onCopyPassword()
                        }
                        false
                    }
                    SwipeToDismissBoxValue.Settled -> false
                }
            },
        )
        SwipeToDismissBox(
            state = dismissState,
            enableDismissFromStartToEnd = !item.reprompt && item.username.isNotBlank(),
            enableDismissFromEndToStart = item.password.isNotBlank(),
            backgroundContent = {
                val isEndToStart = dismissState.dismissDirection == SwipeToDismissBoxValue.EndToStart
                val bg = if (isEndToStart) colors.totpRingActive else colors.bgChipSelected.copy(alpha = 0.85f)
                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .clip(RoundedCornerShape(ClavigerTokens.Radius.row))
                        .background(bg)
                        .padding(horizontal = ClavigerTokens.Spacing.lg),
                    contentAlignment = if (isEndToStart) Alignment.CenterEnd else Alignment.CenterStart,
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                    ) {
                        Icon(
                            imageVector = Icons.Outlined.ContentCopy,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onPrimary,
                            modifier = Modifier.size(ClavigerTokens.Icon.action),
                        )
                        Text(
                            text = if (isEndToStart) "Copy Password" else "Copy Username",
                            color = MaterialTheme.colorScheme.onPrimary,
                            style = MaterialTheme.typography.labelLarge,
                        )
                    }
                }
            },
            content = { rowCard() },
        )
    }
}

@Composable
private fun BulkSelectionTopBar(
    uiState: VaultUiState,
    onClearSelection: () -> Unit,
    onSelectAll: () -> Unit,
    onOpenMoveSheet: () -> Unit,
) {
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        tonalElevation = 2.dp,
        modifier = Modifier.fillMaxWidth(),
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = ClavigerTokens.Spacing.xs, vertical = ClavigerTokens.Spacing.xs),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
            ) {
                IconButton(
                    onClick = onClearSelection,
                    modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                ) {
                    Icon(
                        imageVector = Icons.Default.Close,
                        contentDescription = stringResource(R.string.bulk_clear_selection),
                    )
                }
                Text(
                    text = stringResource(R.string.bulk_selected_count_fmt, uiState.selectedItemIds.size),
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                IconButton(
                    onClick = onSelectAll,
                    enabled = !uiState.isMutating && uiState.filteredItems.isNotEmpty(),
                    modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.SelectAll,
                        contentDescription = stringResource(R.string.bulk_select_all),
                    )
                }
                IconButton(
                    onClick = onOpenMoveSheet,
                    enabled = uiState.canBulkMoveSelected,
                    modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                ) {
                    Icon(
                        imageVector = Icons.AutoMirrored.Outlined.DriveFileMove,
                        contentDescription = stringResource(R.string.bulk_move_to_folder),
                    )
                }
            }
            if (uiState.isCrossVaultSelection) {
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(
                                horizontal = ClavigerTokens.Spacing.md,
                                vertical = ClavigerTokens.Spacing.sm,
                            ),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                    ) {
                        Icon(
                            imageVector = Icons.Default.Warning,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onErrorContainer,
                            modifier = Modifier.size(ClavigerTokens.Icon.action),
                        )
                        Text(
                            text = stringResource(R.string.bulk_cross_vault_blocked),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun BulkSelectionBottomBar(
    uiState: VaultUiState,
    onOpenMoveSheet: () -> Unit,
    onRemoveFromFolder: () -> Unit,
) {
    Surface(
        color = MaterialTheme.colorScheme.surfaceContainerHigh,
        tonalElevation = 3.dp,
        modifier = Modifier
            .fillMaxWidth()
            .navigationBarsPadding(),
    ) {
        FlowRow(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = ClavigerTokens.Spacing.md, vertical = ClavigerTokens.Spacing.sm),
            horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
            verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
        ) {
            Button(
                onClick = onOpenMoveSheet,
                enabled = uiState.canBulkMoveSelected,
                modifier = Modifier.heightIn(min = ClavigerTokens.Row.minTouchTarget),
            ) {
                Icon(
                    imageVector = Icons.AutoMirrored.Outlined.DriveFileMove,
                    contentDescription = null,
                    modifier = Modifier.size(ClavigerTokens.Icon.action),
                )
                Spacer(Modifier.width(ClavigerTokens.Spacing.xs))
                Text(
                    text = stringResource(R.string.bulk_move_to_folder),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
            OutlinedButton(
                onClick = onRemoveFromFolder,
                enabled = uiState.canBulkMoveSelected && uiState.selectedHasFolder,
                modifier = Modifier.heightIn(min = ClavigerTokens.Row.minTouchTarget),
            ) {
                Icon(
                    imageVector = Icons.Outlined.FolderOff,
                    contentDescription = null,
                    modifier = Modifier.size(ClavigerTokens.Icon.action),
                )
                Spacer(Modifier.width(ClavigerTokens.Spacing.xs))
                Text(
                    text = stringResource(R.string.bulk_remove_from_folder),
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun BulkMoveFolderBottomSheet(
    uiState: VaultUiState,
    onDismiss: () -> Unit,
    onMoveToFolder: (String?) -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val folders = uiState.folders.distinctBy { it.id }
    val countByFolder = remember(uiState.items) {
        uiState.items
            .filter { it.lifecycleState == "active" && !it.folderId.isNullOrBlank() }
            .groupingBy { it.folderId!! }
            .eachCount()
    }
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = ClavigerTokens.Spacing.lg)
                .navigationBarsPadding(),
            verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
        ) {
            Text(
                text = stringResource(R.string.bulk_move_to_folder),
                style = MaterialTheme.typography.titleLarge,
                fontWeight = FontWeight.SemiBold,
            )
            Text(
                text = stringResource(R.string.bulk_selected_count_fmt, uiState.selectedItemIds.size),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (uiState.isCrossVaultSelection) {
                Surface(
                    color = MaterialTheme.colorScheme.errorContainer,
                    shape = RoundedCornerShape(ClavigerTokens.Radius.control),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(ClavigerTokens.Spacing.md),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                    ) {
                        Icon(
                            imageVector = Icons.Default.Warning,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onErrorContainer,
                            modifier = Modifier.size(ClavigerTokens.Icon.action),
                        )
                        Text(
                            text = stringResource(R.string.bulk_cross_vault_blocked),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                        )
                    }
                }
            }
            val removeEnabled = uiState.canBulkMoveSelected && uiState.selectedHasFolder
            Surface(
                color = MaterialTheme.colorScheme.surfaceContainerLow,
                shape = RoundedCornerShape(ClavigerTokens.Radius.row),
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = ClavigerTokens.Row.minTouchTarget)
                    .clickable(enabled = removeEnabled) { onMoveToFolder(null) },
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = ClavigerTokens.Spacing.md, vertical = ClavigerTokens.Spacing.sm),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.md),
                ) {
                    Icon(
                        imageVector = Icons.Outlined.FolderOff,
                        contentDescription = null,
                        tint = if (removeEnabled) {
                            MaterialTheme.colorScheme.onSurface
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f)
                        },
                        modifier = Modifier.size(ClavigerTokens.Icon.action),
                    )
                    Text(
                        text = stringResource(R.string.bulk_remove_from_folder),
                        style = MaterialTheme.typography.bodyLarge,
                        color = if (removeEnabled) {
                            MaterialTheme.colorScheme.onSurface
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f)
                        },
                    )
                }
            }
            HorizontalDivider()
            if (folders.isEmpty()) {
                Text(
                    text = stringResource(R.string.bulk_no_folders),
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(vertical = ClavigerTokens.Spacing.md),
                )
            } else {
                LazyColumn(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(max = 360.dp),
                    verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                ) {
                    items(folders, key = { it.id }) { folder ->
                        val moveEnabled = uiState.canBulkMoveSelected
                        val folderCount = countByFolder[folder.id] ?: 0
                        Surface(
                            color = MaterialTheme.colorScheme.surfaceContainerLow,
                            shape = RoundedCornerShape(ClavigerTokens.Radius.row),
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = ClavigerTokens.Row.minTouchTarget)
                                .clickable(enabled = moveEnabled) { onMoveToFolder(folder.id) },
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(
                                        horizontal = ClavigerTokens.Spacing.md,
                                        vertical = ClavigerTokens.Spacing.sm,
                                    ),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.md),
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.FolderOpen,
                                    contentDescription = null,
                                    tint = if (moveEnabled) {
                                        MaterialTheme.colorScheme.primary
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f)
                                    },
                                    modifier = Modifier.size(ClavigerTokens.Icon.action),
                                )
                                Text(
                                    text = folder.name,
                                    style = MaterialTheme.typography.bodyLarge,
                                    color = if (moveEnabled) {
                                        MaterialTheme.colorScheme.onSurface
                                    } else {
                                        MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.5f)
                                    },
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f),
                                )
                                if (folderCount > 0) {
                                    Text(
                                        text = folderCount.toString(),
                                        style = MaterialTheme.typography.labelMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }
                    }
                }
            }
            Spacer(Modifier.height(ClavigerTokens.Spacing.md))
        }
    }
}

/**
 * Returns true only when the inspector is allowed to copy the item's password
 * without a fresh master-password re-prompt.
 */
fun canCopyInspectorPassword(item: VaultItemSummary): Boolean = !item.reprompt

/**
 * Returns true only when the inspector is allowed to copy the item's username
 * without a fresh master-password re-prompt.
 */
fun canCopyInspectorUsername(item: VaultItemSummary): Boolean = !item.reprompt

internal fun computeListDetailScaffoldDirective(
    baseDirective: PaneScaffoldDirective,
    resolvedPosture: FoldPosture,
    widthDpEstimate: Int,
): PaneScaffoldDirective {
    val wantsTwoPane = resolvedPosture == FoldPosture.BookDual ||
        resolvedPosture == FoldPosture.WideTriple ||
        widthDpEstimate >= ClavigerTokens.Foldable.mediumMinWidthDp
    val listPreferredWidth = if (
        resolvedPosture == FoldPosture.BookDual &&
        widthDpEstimate < ClavigerTokens.Foldable.expandedMinWidthDp
    ) {
        280.dp
    } else {
        ClavigerTokens.Columns.listIdeal
    }
    return baseDirective.copy(
        maxHorizontalPartitions = if (wantsTwoPane) {
            maxOf(baseDirective.maxHorizontalPartitions, 2)
        } else {
            baseDirective.maxHorizontalPartitions
        },
        horizontalPartitionSpacerSize = maxOf(
            baseDirective.horizontalPartitionSpacerSize,
            ClavigerTokens.Foldable.minVirtualCreaseGutter,
        ),
        defaultPanePreferredWidth = listPreferredWidth,
    )
}

@Composable
private fun VaultInspectorPane(
    item: VaultItemSummary?,
    revealedSecrets: Map<String, String>,
    revealRemainingSec: Int,
    isMutating: Boolean = false,
    readOnly: Boolean = false,
    showBackButton: Boolean = false,
    onBack: () -> Unit = {},
    onCopySecret: (String, String) -> Unit,
    onRevealSecret: (String, String) -> Unit,
    onHideSecrets: () -> Unit,
    onRequestReprompt: (PendingRepromptRequest) -> Unit,
    onOpenUri: (String) -> Unit,
    onSelectTag: (String) -> Unit = {},
    onEditItem: (VaultItemSummary) -> Unit = {},
    onToggleFavorite: (VaultItemSummary) -> Unit = {},
    onArchiveItem: (VaultItemSummary) -> Unit = {},
    onDeleteItem: (VaultItemSummary) -> Unit = {},
    onRestoreItem: (VaultItemSummary) -> Unit = {},
    onUnarchiveItem: (VaultItemSummary) -> Unit = {},
    onDownloadAttachment: (VaultItemSummary, VaultAttachmentSummary) -> Unit = { _, _ -> },
    onUploadAttachment: (VaultItemSummary, String) -> Unit = { _, _ -> },
    onRemoveAttachment: (VaultItemSummary, VaultAttachmentSummary, String) -> Unit = { _, _, _ -> },
    isLocalVault: Boolean = false,
    unlockMethod: UnlockMethod = UnlockMethod.MasterPassword,
    onOpenExtra: (VaultExtraPaneMode) -> Unit,
) {
    val colors = LocalClavigerColors.current
    Surface(modifier = Modifier.fillMaxSize(), color = colors.bgCanvas) {
        if (item == null) {
            Column(modifier = Modifier.fillMaxSize()) {
                if (showBackButton) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = ClavigerTokens.Spacing.xs, vertical = ClavigerTokens.Spacing.xs),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        IconButton(
                            onClick = onBack,
                            modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                        ) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                                contentDescription = stringResource(R.string.common_back),
                            )
                        }
                        Text(
                            text = stringResource(R.string.nav_vault),
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                Box(Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
                    Text("Select an Item", style = MaterialTheme.typography.titleMedium)
                }
            }
            return@Surface
        }

        val revealedPassword = revealedSecrets[item.id]
        val isTotpRevealed = !item.reprompt || revealedPassword != null || revealedSecrets[totpRevealKey(item.id)] != null
        var historyExpanded by remember(item.id) { mutableStateOf(false) }
        var overflowMenuExpanded by remember(item.id) { mutableStateOf(false) }

        Column(modifier = Modifier.fillMaxSize()) {
            if (showBackButton) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = ClavigerTokens.Spacing.xs, vertical = ClavigerTokens.Spacing.xs),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    IconButton(
                        onClick = onBack,
                        modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                            contentDescription = stringResource(R.string.common_back),
                        )
                    }
                    Text(
                        text = stringResource(R.string.nav_vault),
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.SemiBold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
            Column(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .padding(ClavigerTokens.Spacing.lg),
                verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.md),
            ) {
            // Hero Header Card
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(ClavigerTokens.Radius.row),
                colors = CardDefaults.cardColors(containerColor = colors.bgSurface),
            ) {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(ClavigerTokens.Spacing.lg),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    ItemBadge(name = item.name, uri = item.uri, uris = item.uris, size = ClavigerTokens.Badge.inspector)
                    Spacer(Modifier.width(ClavigerTokens.Spacing.md))
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = item.name,
                            style = MaterialTheme.typography.titleLarge,
                            fontWeight = FontWeight.SemiBold,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                        ) {
                            Text(
                                text = item.kind.label,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            if (item.reprompt) {
                                Surface(
                                    shape = RoundedCornerShape(ClavigerTokens.Radius.pill),
                                    color = colors.bgSurfaceElevated,
                                ) {
                                    Row(
                                        modifier = Modifier.padding(
                                            horizontal = ClavigerTokens.Spacing.sm,
                                            vertical = ClavigerTokens.Spacing.xxs,
                                        ),
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                                    ) {
                                        Icon(
                                            Icons.Default.Lock,
                                            contentDescription = null,
                                            modifier = Modifier.size(ClavigerTokens.Icon.indicator),
                                        )
                                        Text("Protected", style = MaterialTheme.typography.labelSmall)
                                    }
                                }
                            }
                        }
                    }
                    if (!readOnly && item.lifecycleState == "active") {
                        IconButton(
                            onClick = { onToggleFavorite(item) },
                            enabled = !isMutating,
                            modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                        ) {
                            Icon(
                                imageVector = if (item.favorite) Icons.Default.Star else Icons.Outlined.StarOutline,
                                contentDescription = if (item.favorite) "Remove from Favorites" else "Add to Favorites",
                                tint = if (item.favorite) colors.totpRingExpiring else MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        IconButton(
                            onClick = { onEditItem(item) },
                            enabled = !isMutating,
                            modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                        ) {
                            Icon(Icons.Default.Edit, contentDescription = "Edit Item")
                        }
                    }
                    if (!readOnly) {
                        Box {
                            IconButton(
                                onClick = { overflowMenuExpanded = true },
                                enabled = !isMutating,
                                modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                            ) {
                                Icon(Icons.Outlined.MoreVert, contentDescription = "More Actions")
                            }
                            DropdownMenu(
                                expanded = overflowMenuExpanded,
                                onDismissRequest = { overflowMenuExpanded = false },
                            ) {
                                when (item.lifecycleState) {
                                    "archived" -> {
                                        DropdownMenuItem(
                                            text = { Text("Unarchive Item") },
                                            leadingIcon = { Icon(Icons.Outlined.Unarchive, contentDescription = null) },
                                            onClick = {
                                                overflowMenuExpanded = false
                                                onUnarchiveItem(item)
                                            },
                                        )
                                        DropdownMenuItem(
                                            text = { Text("Move to Trash") },
                                            leadingIcon = {
                                                Icon(
                                                    Icons.Default.Delete,
                                                    contentDescription = null,
                                                    tint = MaterialTheme.colorScheme.error,
                                                )
                                            },
                                            onClick = {
                                                overflowMenuExpanded = false
                                                onDeleteItem(item)
                                            },
                                        )
                                    }
                                    "trash" -> {
                                        DropdownMenuItem(
                                            text = { Text("Restore Item") },
                                            leadingIcon = { Icon(Icons.Outlined.RestoreFromTrash, contentDescription = null) },
                                            onClick = {
                                                overflowMenuExpanded = false
                                                onRestoreItem(item)
                                            },
                                        )
                                    }
                                    else -> {
                                        DropdownMenuItem(
                                            text = { Text("Archive Item") },
                                            leadingIcon = { Icon(Icons.Default.Archive, contentDescription = null) },
                                            onClick = {
                                                overflowMenuExpanded = false
                                                onArchiveItem(item)
                                            },
                                        )
                                        DropdownMenuItem(
                                            text = { Text("Move to Trash") },
                                            leadingIcon = {
                                                Icon(
                                                    Icons.Default.Delete,
                                                    contentDescription = null,
                                                    tint = MaterialTheme.colorScheme.error,
                                                )
                                            },
                                            onClick = {
                                                overflowMenuExpanded = false
                                                onDeleteItem(item)
                                            },
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }

            if (item.lifecycleState == "archived" || item.lifecycleState == "trash") {
                Card(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(ClavigerTokens.Radius.row),
                    colors = CardDefaults.cardColors(containerColor = colors.bgSurfaceElevated),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(ClavigerTokens.Spacing.lg),
                        verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                    ) {
                        Text(
                            text = if (item.lifecycleState == "trash") {
                                "This item is in Trash."
                            } else {
                                "This item is archived."
                            },
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                        )
                        if (!readOnly) {
                            Text(
                                text = if (item.lifecycleState == "trash") {
                                    "Restore it to return it to your active vault."
                                } else {
                                    "Unarchive it to restore it to your active vault, or move it to Trash."
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                            ) {
                                if (item.lifecycleState == "trash") {
                                    Button(
                                        enabled = !isMutating,
                                        onClick = { onRestoreItem(item) },
                                        modifier = Modifier
                                            .weight(1f)
                                            .heightIn(min = ClavigerTokens.Row.minTouchTarget),
                                    ) {
                                        Icon(Icons.Outlined.RestoreFromTrash, contentDescription = null)
                                        Spacer(Modifier.width(ClavigerTokens.Spacing.xs))
                                        Text("Restore")
                                    }
                                } else {
                                    Button(
                                        enabled = !isMutating,
                                        onClick = { onUnarchiveItem(item) },
                                        modifier = Modifier
                                            .weight(1f)
                                            .heightIn(min = ClavigerTokens.Row.minTouchTarget),
                                    ) {
                                        Icon(Icons.Outlined.Unarchive, contentDescription = null)
                                        Spacer(Modifier.width(ClavigerTokens.Spacing.xs))
                                        Text("Unarchive")
                                    }
                                    OutlinedButton(
                                        enabled = !isMutating,
                                        onClick = { onDeleteItem(item) },
                                        modifier = Modifier
                                            .weight(1f)
                                            .heightIn(min = ClavigerTokens.Row.minTouchTarget),
                                    ) {
                                        Icon(Icons.Default.Delete, contentDescription = null)
                                        Spacer(Modifier.width(ClavigerTokens.Spacing.xs))
                                        Text("Move to Trash")
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // Section 1: Credentials
            if (item.username.isNotBlank() || item.password.isNotBlank()) {
                InspectorSectionCard(title = "Credentials") {
                    if (item.username.isNotBlank()) {
                        val copyUsernameAction = {
                            if (canCopyInspectorUsername(item)) {
                                onCopySecret("Username", item.username)
                            } else {
                                onRequestReprompt(
                                    PendingRepromptRequest(item.id, item.name, RepromptActionKind.CopyUsername),
                                )
                            }
                        }
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { copyUsernameAction() }
                                .padding(
                                    horizontal = ClavigerTokens.Spacing.md,
                                    vertical = ClavigerTokens.Spacing.sm,
                                ),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    "Username",
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                                Text(
                                    if (item.reprompt && revealedPassword == null) "••••••••" else item.username,
                                    style = MaterialTheme.typography.bodyLarge,
                                    maxLines = 2,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            IconButton(
                                onClick = { copyUsernameAction() },
                                modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                            ) {
                                Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy Username")
                            }
                        }
                    }
                    if (item.username.isNotBlank() && item.password.isNotBlank()) {
                        HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                    }
                    if (item.password.isNotBlank()) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable {
                                    if (canCopyInspectorPassword(item)) {
                                        onCopySecret("Password", item.password)
                                    } else {
                                        onRequestReprompt(
                                            PendingRepromptRequest(item.id, item.name, RepromptActionKind.CopyPassword),
                                        )
                                    }
                                }
                                .padding(
                                    horizontal = ClavigerTokens.Spacing.md,
                                    vertical = ClavigerTokens.Spacing.sm,
                                ),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Row(
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                                ) {
                                    Text(
                                        "Password",
                                        style = MaterialTheme.typography.labelMedium,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                    if (revealedPassword != null && revealRemainingSec > 0) {
                                        Text(
                                            text = "Hides in ${revealRemainingSec}s",
                                            style = MaterialTheme.typography.labelSmall,
                                            color = colors.totpRingActive,
                                        )
                                    }
                                }
                                if (revealedPassword != null) {
                                    LtrData {
                                        Text(
                                            text = buildColorCodedSecret(revealedPassword, colors),
                                            fontFamily = FontFamily.Monospace,
                                            style = MaterialTheme.typography.bodyLarge,
                                        )
                                    }
                                    Spacer(Modifier.height(ClavigerTokens.Spacing.xs))
                                    PasswordStrengthBar(password = revealedPassword)
                                } else {
                                    Text(
                                        text = "••••••••••••",
                                        fontFamily = FontFamily.Monospace,
                                        style = MaterialTheme.typography.bodyLarge,
                                    )
                                }
                            }
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                IconButton(
                                    onClick = {
                                        if (revealedPassword != null) {
                                            onHideSecrets()
                                        } else if (item.reprompt) {
                                            onRequestReprompt(
                                                PendingRepromptRequest(item.id, item.name, RepromptActionKind.RevealPassword),
                                            )
                                        } else {
                                            onRevealSecret(item.id, item.password)
                                        }
                                    },
                                    modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                                ) {
                                    Icon(
                                        if (revealedPassword != null) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                        contentDescription = if (revealedPassword != null) "Hide Password" else "Reveal Password",
                                    )
                                }
                                IconButton(
                                    onClick = { onOpenExtra(VaultExtraPaneMode.LargeType) },
                                    modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                                ) {
                                    Icon(Icons.Outlined.TextFields, contentDescription = "Large Type")
                                }
                                IconButton(
                                    onClick = {
                                        if (canCopyInspectorPassword(item)) {
                                            onCopySecret("Password", item.password)
                                        } else {
                                            onRequestReprompt(
                                                PendingRepromptRequest(item.id, item.name, RepromptActionKind.CopyPassword),
                                            )
                                        }
                                    },
                                    modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                                ) {
                                    Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy Password")
                                }
                            }
                        }
                    }
                }
            }

            // Section 2: Verification Code (TOTP)
            if (item.hasTotp && (item.totpCode != null || item.reprompt)) {
                InspectorSectionCard(title = "Verification Code") {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                if (item.reprompt) {
                                    onRequestReprompt(
                                        PendingRepromptRequest(item.id, item.name, RepromptActionKind.CopyTotp),
                                    )
                                } else {
                                    item.totpCode?.let { onCopySecret("TOTP", it) }
                                }
                            }
                            .padding(
                                horizontal = ClavigerTokens.Spacing.md,
                                vertical = ClavigerTokens.Spacing.sm,
                            ),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            TotpRing(
                                remainingSec = item.totpRemainingSec,
                                periodSec = item.totpPeriodSec,
                                size = ClavigerTokens.Totp.ringSize,
                                strokeWidth = ClavigerTokens.Stroke.totpRing,
                            )
                            Spacer(Modifier.width(ClavigerTokens.Spacing.md))
                            LtrData {
                                Text(
                                    text = if (!isTotpRevealed || item.totpCode == null) "••• •••" else item.totpCode,
                                    fontFamily = FontFamily.Monospace,
                                    fontWeight = FontWeight.Bold,
                                    style = MaterialTheme.typography.headlineSmall,
                                )
                            }
                        }
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            if (item.reprompt) {
                                IconButton(
                                    onClick = {
                                        if (isTotpRevealed) {
                                            onHideSecrets()
                                        } else {
                                            onRequestReprompt(
                                                PendingRepromptRequest(item.id, item.name, RepromptActionKind.RevealTotp),
                                            )
                                        }
                                    },
                                    modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                                ) {
                                    Icon(
                                        imageVector = if (isTotpRevealed) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                        contentDescription = if (isTotpRevealed) "Hide Verification Code" else "Reveal Verification Code",
                                    )
                                }
                            }
                            IconButton(
                                onClick = {
                                    if (item.reprompt && !isTotpRevealed) {
                                        onRequestReprompt(
                                            PendingRepromptRequest(item.id, item.name, RepromptActionKind.CopyTotp),
                                        )
                                    } else {
                                        item.totpCode?.let { onCopySecret("TOTP", it) }
                                    }
                                },
                                modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                            ) {
                                Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy TOTP")
                            }
                        }
                    }
                }
            }

            // Section 3: Websites
            val effectiveUris = if (item.uris.isNotEmpty()) item.uris else listOfNotNull(item.uri.takeIf { it.isNotBlank() })
            if (effectiveUris.isNotEmpty()) {
                InspectorSectionCard(title = "Websites") {
                    effectiveUris.forEachIndexed { index, uri ->
                        if (index > 0) HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .clickable { onOpenUri(uri) }
                                .padding(
                                    horizontal = ClavigerTokens.Spacing.md,
                                    vertical = ClavigerTokens.Spacing.sm,
                                ),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Box(modifier = Modifier.weight(1f)) {
                                LtrData {
                                    Text(
                                        text = uri,
                                        style = MaterialTheme.typography.bodyMedium,
                                        color = colors.totpRingActive,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                            Row {
                                IconButton(
                                    onClick = { onOpenUri(uri) },
                                    modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                                ) {
                                    Icon(Icons.AutoMirrored.Outlined.OpenInNew, contentDescription = "Open Website")
                                }
                                IconButton(
                                    onClick = { onCopySecret("Website", uri) },
                                    modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                                ) {
                                    Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy Website")
                                }
                            }
                        }
                    }
                }
            }

            // Section 4: Card / Identity / Custom Fields
            if (item.cardFields.isNotEmpty()) {
                InspectorFieldSection(
                    title = "Card Details",
                    item = item,
                    fields = item.cardFields,
                    revealedSecrets = revealedSecrets,
                    onCopySecret = onCopySecret,
                    onRevealSecret = onRevealSecret,
                    onHideSecrets = onHideSecrets,
                    onRequestReprompt = onRequestReprompt,
                )
            }
            if (item.identityFields.isNotEmpty()) {
                InspectorFieldSection(
                    title = "Identity Details",
                    item = item,
                    fields = item.identityFields,
                    revealedSecrets = revealedSecrets,
                    onCopySecret = onCopySecret,
                    onRevealSecret = onRevealSecret,
                    onHideSecrets = onHideSecrets,
                    onRequestReprompt = onRequestReprompt,
                )
            }
            if (item.sshKeyFields.isNotEmpty()) {
                InspectorFieldSection(
                    title = stringResource(R.string.category_ssh_keys),
                    item = item,
                    fields = item.sshKeyFields,
                    revealedSecrets = revealedSecrets,
                    onCopySecret = onCopySecret,
                    onRevealSecret = onRevealSecret,
                    onHideSecrets = onHideSecrets,
                    onRequestReprompt = onRequestReprompt,
                )
            }
            if (item.customFields.isNotEmpty()) {
                InspectorFieldSection(
                    title = stringResource(R.string.custom_fields_title),
                    item = item,
                    fields = item.customFields,
                    revealedSecrets = revealedSecrets,
                    onCopySecret = onCopySecret,
                    onRevealSecret = onRevealSecret,
                    onHideSecrets = onHideSecrets,
                    onRequestReprompt = onRequestReprompt,
                )
            }

            // Section 5: Tags & Notes (Safe Markdown Preview + Raw Toggle)
            val itemTags = remember(item.id, item.tags, item.notes) {
                if (item.reprompt) emptyList() else TagSupport.extractItemTags(item)
            }
            if (itemTags.isNotEmpty()) {
                InspectorSectionCard(title = "Tags") {
                    FlowRow(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = ClavigerTokens.Spacing.md, vertical = ClavigerTokens.Spacing.sm),
                        horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                        verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                    ) {
                        for (tag in itemTags) {
                            FilterChip(
                                selected = false,
                                onClick = { onSelectTag(tag) },
                                label = { Text("#$tag") },
                            )
                        }
                    }
                }
            }
            if (item.notes.isNotBlank()) {
                var showRawNotes by remember(item.id) { mutableStateOf(false) }
                InspectorSectionCard(title = "Notes") {
                    if (!item.reprompt) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(horizontal = ClavigerTokens.Spacing.md, vertical = ClavigerTokens.Spacing.xs),
                            horizontalArrangement = Arrangement.End,
                        ) {
                            SingleChoiceSegmentedButtonRow {
                                SegmentedButton(
                                    selected = !showRawNotes,
                                    onClick = { showRawNotes = false },
                                    shape = SegmentedButtonDefaults.itemShape(index = 0, count = 2),
                                    label = { Text("Preview", maxLines = 1) },
                                )
                                SegmentedButton(
                                    selected = showRawNotes,
                                    onClick = { showRawNotes = true },
                                    shape = SegmentedButtonDefaults.itemShape(index = 1, count = 2),
                                    label = { Text("Raw", maxLines = 1) },
                                )
                            }
                        }
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable {
                                if (item.reprompt) {
                                    onRequestReprompt(
                                        PendingRepromptRequest(
                                            item.id,
                                            item.name,
                                            RepromptActionKind.CopyField,
                                            fieldLabel = "Notes",
                                            fieldValue = item.notes,
                                        ),
                                    )
                                } else {
                                    onCopySecret("Notes", item.notes)
                                }
                            }
                            .padding(
                                horizontal = ClavigerTokens.Spacing.md,
                                vertical = ClavigerTokens.Spacing.sm,
                            ),
                        verticalAlignment = Alignment.Top,
                    ) {
                        if (item.reprompt || showRawNotes) {
                            Text(
                                text = if (item.reprompt) "••••••••••••" else item.notes,
                                style = MaterialTheme.typography.bodyMedium,
                                modifier = Modifier.weight(1f),
                            )
                        } else {
                            MarkdownNotePreview(
                                markdown = item.notes,
                                onOpenUri = onOpenUri,
                                modifier = Modifier.weight(1f),
                            )
                        }
                        IconButton(
                            onClick = {
                                if (item.reprompt) {
                                    onRequestReprompt(
                                        PendingRepromptRequest(
                                            item.id,
                                            item.name,
                                            RepromptActionKind.CopyField,
                                            fieldLabel = "Notes",
                                            fieldValue = item.notes,
                                        ),
                                    )
                                } else {
                                    onCopySecret("Notes", item.notes)
                                }
                            },
                            modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                        ) {
                            Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy Notes")
                        }
                    }
                }
            }

            // Section 6: Password History
            if (item.passwordHistory.isNotEmpty()) {
                InspectorSectionCard(title = null) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { historyExpanded = !historyExpanded }
                            .padding(
                                horizontal = ClavigerTokens.Spacing.md,
                                vertical = ClavigerTokens.Spacing.sm,
                            ),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = "Password History (${item.passwordHistory.size})",
                            style = MaterialTheme.typography.titleSmall,
                        )
                        Icon(
                            imageVector = if (historyExpanded) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                            contentDescription = if (historyExpanded) "Collapse" else "Expand",
                        )
                    }
                    if (historyExpanded) {
                        item.passwordHistory.forEachIndexed { idx, entry ->
                            HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                            val key = "${item.id}:history:$idx"
                            val shown = revealedSecrets[key]
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(
                                        horizontal = ClavigerTokens.Spacing.md,
                                        vertical = ClavigerTokens.Spacing.sm,
                                    ),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(modifier = Modifier.weight(1f)) {
                                    if (entry.lastUsedDate.isNotBlank()) {
                                        Text(
                                            entry.lastUsedDate,
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        )
                                    }
                                    if (shown != null) {
                                        Text(
                                            buildColorCodedSecret(shown, colors),
                                            fontFamily = FontFamily.Monospace,
                                            style = MaterialTheme.typography.bodyMedium,
                                        )
                                    } else {
                                        Text(
                                            "••••••••••••",
                                            fontFamily = FontFamily.Monospace,
                                            style = MaterialTheme.typography.bodyMedium,
                                        )
                                    }
                                }
                                IconButton(
                                    onClick = {
                                        if (shown != null) {
                                            onHideSecrets()
                                        } else if (item.reprompt) {
                                            onRequestReprompt(
                                                PendingRepromptRequest(
                                                    item.id,
                                                    item.name,
                                                    RepromptActionKind.RevealField,
                                                    fieldKey = key,
                                                    fieldValue = entry.password,
                                                ),
                                            )
                                        } else {
                                            onRevealSecret(key, entry.password)
                                        }
                                    },
                                    modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                                ) {
                                    Icon(
                                        if (shown != null) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                        contentDescription = "Reveal Historical Password",
                                    )
                                }
                                IconButton(
                                    onClick = {
                                        if (item.reprompt) {
                                            onRequestReprompt(
                                                PendingRepromptRequest(
                                                    item.id,
                                                    item.name,
                                                    RepromptActionKind.CopyField,
                                                    fieldLabel = "Previous Password",
                                                    fieldValue = entry.password,
                                                ),
                                            )
                                        } else {
                                            onCopySecret("Previous Password", entry.password)
                                        }
                                    },
                                    modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                                ) {
                                    Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy Historical Password")
                                }
                            }
                        }
                    }
                }
            }

            // Section 7: Attachments (Download, Upload, Remove)
            var pendingRemoveAttachment by remember(item.id) { mutableStateOf<VaultAttachmentSummary?>(null) }
            var showAttachmentProofDialog by remember(item.id) { mutableStateOf(false) }
            var pendingAttachmentAction by remember(item.id) { mutableStateOf<((String) -> Unit)?>(null) }
            var attachmentProofInput by remember(item.id) { mutableStateOf("") }

            if (showAttachmentProofDialog && pendingAttachmentAction != null) {
                AlertDialog(
                    onDismissRequest = {
                        showAttachmentProofDialog = false
                        pendingAttachmentAction = null
                        attachmentProofInput = ""
                    },
                    title = { Text(stringResource(R.string.settings_export_proof_title)) },
                    text = {
                        Column(verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm)) {
                            Text(stringResource(R.string.status_attachment_proof_required), style = MaterialTheme.typography.bodySmall)
                            OutlinedTextField(
                                value = attachmentProofInput,
                                onValueChange = { attachmentProofInput = it },
                                label = { Text(stringResource(R.string.local_vault_master_password)) },
                                singleLine = true,
                                visualTransformation = PasswordVisualTransformation(),
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    },
                    confirmButton = {
                        Button(
                            enabled = attachmentProofInput.isNotEmpty(),
                            onClick = {
                                val proof = attachmentProofInput
                                val action = pendingAttachmentAction
                                showAttachmentProofDialog = false
                                pendingAttachmentAction = null
                                attachmentProofInput = ""
                                action?.invoke(proof)
                            },
                        ) {
                            Text(stringResource(R.string.common_done))
                        }
                    },
                    dismissButton = {
                        TextButton(
                            onClick = {
                                showAttachmentProofDialog = false
                                pendingAttachmentAction = null
                                attachmentProofInput = ""
                            },
                        ) {
                            Text(stringResource(R.string.common_cancel))
                        }
                    },
                )
            }

            pendingRemoveAttachment?.let { targetAtt ->
                AlertDialog(
                    onDismissRequest = { pendingRemoveAttachment = null },
                    title = { Text(stringResource(R.string.attachments_remove_title)) },
                    text = { Text(stringResource(R.string.attachments_remove_fmt, targetAtt.fileName)) },
                    confirmButton = {
                        Button(
                            colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                            onClick = {
                                pendingRemoveAttachment = null
                                if (unlockMethod == UnlockMethod.MasterPassword) {
                                    onRemoveAttachment(item, targetAtt, "")
                                } else {
                                    pendingAttachmentAction = { proof -> onRemoveAttachment(item, targetAtt, proof) }
                                    showAttachmentProofDialog = true
                                }
                            },
                        ) {
                            Text(stringResource(R.string.common_remove))
                        }
                    },
                    dismissButton = {
                        TextButton(onClick = { pendingRemoveAttachment = null }) {
                            Text(stringResource(R.string.common_cancel))
                        }
                    },
                )
            }

            if (item.attachments.isNotEmpty() || (!isLocalVault && !readOnly && item.lifecycleState == "active")) {
                InspectorSectionCard(title = "Attachments") {
                    if (item.attachments.isEmpty()) {
                        Text(
                            text = stringResource(R.string.attachments_none),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.padding(
                                horizontal = ClavigerTokens.Spacing.md,
                                vertical = ClavigerTokens.Spacing.sm,
                            ),
                        )
                    }
                    item.attachments.forEachIndexed { idx, att ->
                        if (idx > 0) HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(
                                    horizontal = ClavigerTokens.Spacing.md,
                                    vertical = ClavigerTokens.Spacing.sm,
                                ),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Icon(
                                Icons.Outlined.AttachFile,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Spacer(Modifier.width(ClavigerTokens.Spacing.sm))
                            Column(modifier = Modifier.weight(1f)) {
                                Text(att.fileName, style = MaterialTheme.typography.bodyMedium)
                                if (att.sizeName.isNotBlank()) {
                                    Text(
                                        att.sizeName,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                            IconButton(
                                onClick = { onDownloadAttachment(item, att) },
                                enabled = !isMutating,
                                modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                            ) {
                                Icon(
                                    imageVector = Icons.Outlined.Download,
                                    contentDescription = "Download ${att.fileName}",
                                )
                            }
                            if (!isLocalVault && !readOnly && item.lifecycleState == "active") {
                                IconButton(
                                    onClick = { pendingRemoveAttachment = att },
                                    enabled = !isMutating,
                                    modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                                ) {
                                    Icon(
                                        imageVector = Icons.Default.Delete,
                                        contentDescription = stringResource(R.string.attachments_remove_fmt, att.fileName),
                                        tint = MaterialTheme.colorScheme.error,
                                    )
                                }
                            }
                        }
                    }
                    if (!isLocalVault && !readOnly && item.lifecycleState == "active") {
                        HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                        TextButton(
                            enabled = !isMutating,
                            onClick = {
                                if (unlockMethod == UnlockMethod.MasterPassword) {
                                    onUploadAttachment(item, "")
                                } else {
                                    pendingAttachmentAction = { proof -> onUploadAttachment(item, proof) }
                                    showAttachmentProofDialog = true
                                }
                            },
                            modifier = Modifier.padding(horizontal = ClavigerTokens.Spacing.sm),
                        ) {
                            Icon(Icons.Outlined.AttachFile, contentDescription = null)
                            Spacer(Modifier.width(ClavigerTokens.Spacing.xs))
                            Text(stringResource(R.string.attachments_upload))
                        }
                    }
                }
            }

            ItemTimestampSection(item)
            }
        }
    }
}

@Composable
private fun ItemTimestampSection(item: VaultItemSummary) {
    val creationDate = item.creationDate
    val revisionDate = item.revisionDate
    if (creationDate == null && revisionDate == null) return

    val locale = LocalConfiguration.current.locales[0]
    val zone = ZoneId.systemDefault()
    InspectorSectionCard(title = stringResource(R.string.item_information)) {
        if (creationDate != null) {
            val value = remember(creationDate, locale, zone) { formatItemTimestamp(creationDate, locale, zone) }
            ItemTimestampRow(stringResource(R.string.item_created), value)
        }
        if (revisionDate != null) {
            if (creationDate != null) HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
            val value = remember(revisionDate, locale, zone) { formatItemTimestamp(revisionDate, locale, zone) }
            ItemTimestampRow(stringResource(R.string.item_modified), value)
        }
    }
}

@Composable
private fun ItemTimestampRow(label: String, value: String) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .semantics(mergeDescendants = true) { }
            .padding(horizontal = ClavigerTokens.Spacing.md, vertical = ClavigerTokens.Spacing.sm),
    ) {
        Text(label, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(value, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
private fun InspectorSectionCard(
    title: String?,
    content: @Composable () -> Unit,
) {
    val colors = LocalClavigerColors.current
    Column(verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs)) {
        if (!title.isNullOrBlank()) {
            Text(
                text = title.uppercase(),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = ClavigerTokens.Spacing.xs),
            )
        }
        Card(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(ClavigerTokens.Radius.row),
            colors = CardDefaults.cardColors(containerColor = colors.bgSurface),
        ) {
            Column(modifier = Modifier.fillMaxWidth()) {
                content()
            }
        }
    }
}

@Composable
private fun InspectorFieldSection(
    title: String,
    item: VaultItemSummary,
    fields: List<VaultFieldEntry>,
    revealedSecrets: Map<String, String>,
    onCopySecret: (String, String) -> Unit,
    onRevealSecret: (String, String) -> Unit,
    onHideSecrets: () -> Unit,
    onRequestReprompt: (PendingRepromptRequest) -> Unit,
) {
    val colors = LocalClavigerColors.current
    InspectorSectionCard(title = title) {
        fields.forEachIndexed { idx, field ->
            if (idx > 0) HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
            val key = "${item.id}:field:${field.id}:$idx"
            val revealed = revealedSecrets[key]
            val masked = field.hidden && revealed == null
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable {
                        if (item.reprompt && field.hidden) {
                            onRequestReprompt(
                                PendingRepromptRequest(
                                    item.id,
                                    item.name,
                                    RepromptActionKind.CopyField,
                                    fieldLabel = field.label,
                                    fieldValue = field.value,
                                ),
                            )
                        } else {
                            onCopySecret(field.label, field.value)
                        }
                    }
                    .padding(
                        horizontal = ClavigerTokens.Spacing.md,
                        vertical = ClavigerTokens.Spacing.sm,
                    ),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        field.label,
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (masked) {
                        Text("••••••••", fontFamily = FontFamily.Monospace, style = MaterialTheme.typography.bodyLarge)
                    } else if (field.hidden) {
                        Text(
                            buildColorCodedSecret(revealed ?: field.value, colors),
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.bodyLarge,
                        )
                    } else {
                        Text(field.value, style = MaterialTheme.typography.bodyLarge)
                    }
                }
                Row {
                    if (field.hidden) {
                        IconButton(
                            onClick = {
                                if (revealed != null) {
                                    onHideSecrets()
                                } else if (item.reprompt) {
                                    onRequestReprompt(
                                        PendingRepromptRequest(
                                            item.id,
                                            item.name,
                                            RepromptActionKind.RevealField,
                                            fieldKey = key,
                                            fieldValue = field.value,
                                        ),
                                    )
                                } else {
                                    onRevealSecret(key, field.value)
                                }
                            },
                            modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                        ) {
                            Icon(
                                if (revealed != null) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                                contentDescription = if (revealed != null) "Hide ${field.label}" else "Reveal ${field.label}",
                            )
                        }
                    }
                    IconButton(
                        onClick = {
                            if (item.reprompt && field.hidden) {
                                onRequestReprompt(
                                    PendingRepromptRequest(
                                        item.id,
                                        item.name,
                                        RepromptActionKind.CopyField,
                                        fieldLabel = field.label,
                                        fieldValue = field.value,
                                    ),
                                )
                            } else {
                                onCopySecret(field.label, field.value)
                            }
                        },
                        modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                    ) {
                        Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy ${field.label}")
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun VaultExtraPane(
    mode: VaultExtraPaneMode,
    item: VaultItemSummary?,
    revealedSecret: String?,
    generatorOptions: GeneratorOptions,
    generatedHistory: List<String>,
    onUpdateGeneratorOptions: (GeneratorOptions) -> Unit,
    onRecordGeneratedPassword: (String) -> Unit,
    onCopySecret: (String, String) -> Unit,
    onRequestReprompt: (PendingRepromptRequest) -> Unit,
) {
    val colors = LocalClavigerColors.current
    Surface(modifier = Modifier.fillMaxSize(), color = colors.bgCanvas) {
        when (mode) {
            VaultExtraPaneMode.Generator -> GeneratorPane(
                options = generatorOptions,
                history = generatedHistory,
                onUpdateOptions = onUpdateGeneratorOptions,
                onRecordGenerated = onRecordGeneratedPassword,
                onCopyGenerated = { onCopySecret("Password", it) },
            )
            VaultExtraPaneMode.LargeType -> {
                if (item == null || item.password.isEmpty()) {
                    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        Text("Select a login with a password", style = MaterialTheme.typography.titleMedium)
                    }
                } else if (item.reprompt && revealedSecret == null) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(ClavigerTokens.Spacing.xl),
                        verticalArrangement = Arrangement.Center,
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Icon(Icons.Default.Lock, contentDescription = null, modifier = Modifier.size(ClavigerTokens.Badge.inspector))
                        Spacer(Modifier.height(ClavigerTokens.Spacing.md))
                        Text("Protected Password", style = MaterialTheme.typography.titleLarge)
                        Spacer(Modifier.height(ClavigerTokens.Spacing.md))
                        Button(
                            onClick = {
                                onRequestReprompt(
                                    PendingRepromptRequest(item.id, item.name, RepromptActionKind.LargeType),
                                )
                            },
                        ) {
                            Text("Verify Master Password")
                        }
                    }
                } else {
                    val secret = revealedSecret ?: item.password
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .verticalScroll(rememberScrollState())
                            .padding(ClavigerTokens.Spacing.lg),
                        verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.md),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text("Large Type", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
                                Text(
                                    "${secret.length} characters",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            IconButton(
                                onClick = { onCopySecret("Password", secret) },
                                modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                            ) {
                                Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy Password")
                            }
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.md)) {
                            Text("Letters", color = colors.secretLetter, style = MaterialTheme.typography.labelMedium)
                            Text("Digits", color = colors.secretDigit, style = MaterialTheme.typography.labelMedium)
                            Text("Symbols", color = colors.secretSymbol, style = MaterialTheme.typography.labelMedium)
                        }
                        LtrData {
                            FlowRow(
                                horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                                verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                            ) {
                                secret.forEachIndexed { index, ch ->
                                    val charColor = when {
                                        ch.isDigit() -> colors.secretDigit
                                        ch.isLetter() -> colors.secretLetter
                                        else -> colors.secretSymbol
                                    }
                                    Surface(
                                        shape = RoundedCornerShape(ClavigerTokens.Radius.control),
                                        color = colors.bgSurface,
                                        modifier = Modifier.widthIn(min = ClavigerTokens.Card.largeTypeCell),
                                    ) {
                                        Column(
                                            modifier = Modifier.padding(
                                                horizontal = ClavigerTokens.Spacing.sm,
                                                vertical = ClavigerTokens.Spacing.tight,
                                            ),
                                            horizontalAlignment = Alignment.CenterHorizontally,
                                        ) {
                                            Text(
                                                text = ch.toString(),
                                                color = charColor,
                                                fontFamily = FontFamily.Monospace,
                                                fontWeight = FontWeight.Bold,
                                                style = MaterialTheme.typography.headlineSmall,
                                            )
                                            Text(
                                                text = "${index + 1}",
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                            )
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            else -> Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text("Extra Tools", style = MaterialTheme.typography.titleMedium)
            }
        }
    }
}

/**
 * Tabletop / Flex Mode container that splits strictly around horizontal hinge bounds
 * with a mandatory 12dp creaseSafetyMargin above and below the crease.
 */
@Composable
fun TabletopFoldContainer(
    hingeBoundsInWindow: Rect?,
    safetyMargin: Dp,
    topDisplay: @Composable () -> Unit,
    bottomControls: @Composable () -> Unit,
) {
    val density = LocalDensity.current
    var rootTopInWindowPx by remember { mutableIntStateOf(0) }
    var rootHeightPx by remember { mutableIntStateOf(0) }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .onGloballyPositioned { coords ->
                rootTopInWindowPx = coords.positionInWindow().y.toInt()
                rootHeightPx = coords.size.height
            },
    ) {
        val containerHeightDp = with(density) { rootHeightPx.toDp().value }
        val localCreaseTopDp = if (hingeBoundsInWindow != null) {
            with(density) { (hingeBoundsInWindow.top - rootTopInWindowPx).coerceAtLeast(0).toDp().value }
        } else {
            containerHeightDp / 2f
        }
        val localCreaseBottomDp = if (hingeBoundsInWindow != null) {
            with(density) { (hingeBoundsInWindow.bottom - rootTopInWindowPx).coerceAtLeast(0).toDp().value }
        } else {
            containerHeightDp / 2f
        }

        val metrics = computeTabletopSplitMetrics(
            containerHeightDp = containerHeightDp,
            creaseTopDp = localCreaseTopDp,
            creaseBottomDp = localCreaseBottomDp,
            safetyMarginDp = safetyMargin.value,
        )

        Column(modifier = Modifier.fillMaxSize()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(metrics.topPaneHeightDp.dp),
            ) {
                topDisplay()
            }
            Spacer(modifier = Modifier.height(metrics.creaseSafeBandHeightDp.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .weight(1f),
            ) {
                bottomControls()
            }
        }
    }
}

@Composable
private fun TabletopCredentialStage(
    item: VaultItemSummary?,
    revealedSecret: String?,
    revealRemainingSec: Int,
) {
    val colors = LocalClavigerColors.current
    Surface(modifier = Modifier.fillMaxSize(), color = colors.bgCanvas) {
        if (item == null) {
            Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                Text("Select an Item Below", style = MaterialTheme.typography.titleLarge)
            }
            return@Surface
        }
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(ClavigerTokens.Spacing.lg),
            verticalArrangement = Arrangement.Center,
        ) {
            Text(item.name, style = MaterialTheme.typography.headlineSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
            if (!item.reprompt) {
                Text(item.username, style = MaterialTheme.typography.bodyMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Spacer(Modifier.height(ClavigerTokens.Spacing.md))
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (item.hasTotp && item.totpCode != null && !item.reprompt) {
                    TotpRing(
                        remainingSec = item.totpRemainingSec,
                        periodSec = item.totpPeriodSec,
                        size = ClavigerTokens.Totp.ringSizeTabletop,
                        strokeWidth = ClavigerTokens.Stroke.totpRingTabletop,
                    )
                    Spacer(Modifier.width(ClavigerTokens.Spacing.md))
                    LtrData {
                        Text(
                            text = item.totpCode,
                            fontSize = ClavigerTokens.Totp.digitsTabletopSp,
                            fontFamily = FontFamily.Monospace,
                            fontWeight = FontWeight.Bold,
                        )
                    }
                    Spacer(Modifier.width(ClavigerTokens.Spacing.xl))
                }
                Column {
                    Text("PASSWORD", style = MaterialTheme.typography.labelSmall)
                    if (revealedSecret != null) {
                        LtrData {
                            Text(
                                text = buildColorCodedSecret(revealedSecret, colors),
                                fontFamily = FontFamily.Monospace,
                                style = MaterialTheme.typography.titleMedium,
                            )
                        }
                    } else {
                        Text(
                            text = "••••••••••••",
                            fontFamily = FontFamily.Monospace,
                            style = MaterialTheme.typography.titleMedium,
                        )
                    }
                    if (revealedSecret != null && revealRemainingSec > 0) {
                        Text("Auto-hides in ${revealRemainingSec}s", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun TabletopActionDeck(
    query: String,
    items: List<VaultItemSummary>,
    selectedItem: VaultItemSummary?,
    isRevealed: Boolean,
    onQueryChange: (String) -> Unit,
    onSelectItem: (String?) -> Unit,
    onCopyUser: (VaultItemSummary) -> Unit,
    onCopyPass: (VaultItemSummary) -> Unit,
    onCopyOtp: (VaultItemSummary) -> Unit,
    onGenerate: () -> Unit,
    onToggleReveal: (VaultItemSummary) -> Unit,
    onLock: () -> Unit,
) {
    Surface(modifier = Modifier.fillMaxSize(), color = LocalClavigerColors.current.bgSurface) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(ClavigerTokens.Spacing.md),
            verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm)) {
                OutlinedTextField(
                    value = query,
                    onValueChange = onQueryChange,
                    singleLine = true,
                    trailingIcon = if (query.isNotEmpty()) {
                        {
                            IconButton(
                                onClick = { onQueryChange("") },
                                modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                            ) {
                                Icon(Icons.Default.Close, contentDescription = "Clear search")
                            }
                        }
                    } else {
                        null
                    },
                    placeholder = { Text("Search or switch item…") },
                    modifier = Modifier.weight(1f),
                )
                val quickItems = items.take(4)
                LazyRow(horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs)) {
                    items(quickItems.distinctBy { it.id }, key = { it.id }) { item ->
                        FilterChip(
                            selected = item.id == selectedItem?.id,
                            onClick = { onSelectItem(item.id) },
                            label = { Text(item.name, maxLines = 1) },
                        )
                    }
                }
            }
            BoxWithConstraints(modifier = Modifier.fillMaxWidth()) {
                val useTwoByTwo = maxWidth < ClavigerTokens.Card.authMaxWidth
                if (useTwoByTwo) {
                    Column(
                        modifier = Modifier.fillMaxWidth(),
                        verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                    ) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                        ) {
                            Button(
                                onClick = { selectedItem?.let(onCopyUser) },
                                enabled = selectedItem != null && !selectedItem.reprompt,
                                modifier = Modifier.weight(1f).heightIn(min = ClavigerTokens.Row.itemMinHeight),
                            ) { Text("Copy User", maxLines = 1, overflow = TextOverflow.Ellipsis) }
                            Button(
                                onClick = { selectedItem?.let(onCopyPass) },
                                enabled = selectedItem != null,
                                modifier = Modifier.weight(1f).heightIn(min = ClavigerTokens.Row.itemMinHeight),
                            ) { Text("Copy Pass", maxLines = 1, overflow = TextOverflow.Ellipsis) }
                        }
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                        ) {
                            Button(
                                onClick = { selectedItem?.let(onCopyOtp) },
                                enabled = selectedItem != null && selectedItem.hasTotp,
                                modifier = Modifier.weight(1f).heightIn(min = ClavigerTokens.Row.itemMinHeight),
                            ) { Text("Copy OTP", maxLines = 1, overflow = TextOverflow.Ellipsis) }
                            Button(
                                onClick = onGenerate,
                                modifier = Modifier.weight(1f).heightIn(min = ClavigerTokens.Row.itemMinHeight),
                            ) { Text("Generate", maxLines = 1, overflow = TextOverflow.Ellipsis) }
                        }
                    }
                } else {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                    ) {
                        Button(
                            onClick = { selectedItem?.let(onCopyUser) },
                            enabled = selectedItem != null && !selectedItem.reprompt,
                            modifier = Modifier.weight(1f).heightIn(min = ClavigerTokens.Row.itemMinHeight),
                        ) { Text("Copy User", maxLines = 1, overflow = TextOverflow.Ellipsis) }
                        Button(
                            onClick = { selectedItem?.let(onCopyPass) },
                            enabled = selectedItem != null,
                            modifier = Modifier.weight(1f).heightIn(min = ClavigerTokens.Row.itemMinHeight),
                        ) { Text("Copy Pass", maxLines = 1, overflow = TextOverflow.Ellipsis) }
                        Button(
                            onClick = { selectedItem?.let(onCopyOtp) },
                            enabled = selectedItem != null && selectedItem.hasTotp,
                            modifier = Modifier.weight(1f).heightIn(min = ClavigerTokens.Row.itemMinHeight),
                        ) { Text("Copy OTP", maxLines = 1, overflow = TextOverflow.Ellipsis) }
                        Button(
                            onClick = onGenerate,
                            modifier = Modifier.weight(1f).heightIn(min = ClavigerTokens.Row.itemMinHeight),
                        ) { Text("Generate", maxLines = 1, overflow = TextOverflow.Ellipsis) }
                    }
                }
            }
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
            ) {
                OutlinedButton(
                    onClick = { selectedItem?.let(onToggleReveal) },
                    enabled = selectedItem != null,
                ) {
                    Text(
                        if (isRevealed) "Hide Password" else "Reveal Password (30s)",
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                OutlinedButton(onClick = onLock) {
                    Text("Lock", maxLines = 1, overflow = TextOverflow.Ellipsis)
                }
            }
        }
    }
}

@Composable
private fun TotpRing(
    remainingSec: Int,
    periodSec: Int = 30,
    size: Dp,
    strokeWidth: Dp,
) {
    val colors = LocalClavigerColors.current
    val safePeriod = periodSec.coerceAtLeast(1)
    val sweep = (remainingSec.coerceIn(0, safePeriod).toFloat() / safePeriod.toFloat()) * 360f
    val ringColor = if (remainingSec <= ClavigerTokens.Totp.expiringThresholdSec) {
        colors.totpRingExpiring
    } else {
        colors.totpRingActive
    }
    Box(modifier = Modifier.size(size), contentAlignment = Alignment.Center) {
        Canvas(modifier = Modifier.fillMaxSize()) {
            val stroke = Stroke(width = strokeWidth.toPx(), cap = StrokeCap.Round)
            drawArc(color = colors.totpRingTrack, startAngle = 0f, sweepAngle = 360f, useCenter = false, style = stroke)
            drawArc(color = ringColor, startAngle = -90f, sweepAngle = sweep, useCenter = false, style = stroke)
        }
        Text(text = remainingSec.toString(), style = MaterialTheme.typography.labelSmall)
    }
}

@Composable
private fun SettingsPane(
    lockOnFold: Boolean,
    autoLockTimeoutSeconds: Int = VaultViewModel.DEFAULT_AUTO_LOCK_TIMEOUT_SEC,
    biometricAvailable: Boolean,
    biometricEnabled: Boolean,
    pinEnabled: Boolean,
    pinLength: Int,
    clipboardClearSeconds: Int,
    autofillEnabled: Boolean,
    vaultHealth: VaultHealthReport = VaultHealthReport(),
    accountEmail: String = "",
    isLocalVault: Boolean = false,
    unlockMethod: UnlockMethod = UnlockMethod.MasterPassword,
    onToggleLockOnFold: (Boolean) -> Unit,
    onSelectAutoLockTimeoutSeconds: (Int) -> Unit = {},
    onSelectClipboardClearSeconds: (Int) -> Unit,
    onToggleBiometricUnlock: (Boolean) -> Unit,
    onTogglePinUnlock: (Boolean, String, Int) -> Unit,
    onOpenAutofillSettings: () -> Unit,
    onOpenVaultHealth: () -> Unit = {},
    onManageFolders: () -> Unit = {},
    onExportLocalVault: (String?) -> Unit = {},
    onExportDecryptedJson: (String) -> Unit = {},
    onExportEmergencyKitPdf: () -> Unit = {},
    onImportVaultData: () -> Unit = {},
    keyfileReadOnly: Boolean = false,
    folderCount: Int = 0,
    selectedLanguageTag: String = AppLocaleManager.SYSTEM_TAG,
    onSelectLanguage: (String) -> Unit = {},
    onLock: () -> Unit,
    onSignOut: () -> Unit = {},
) {
    var showPinSetupDialog by remember { mutableStateOf(false) }
    var showSignOutConfirm by remember { mutableStateOf(false) }
    var showEncryptedExportProofDialog by remember { mutableStateOf(false) }
    var showDecryptedExportDialog by remember { mutableStateOf(false) }
    var exportPasswordInput by remember { mutableStateOf("") }
    var copiedVersion by remember { mutableStateOf(false) }

    if (showEncryptedExportProofDialog) {
        AlertDialog(
            onDismissRequest = {
                showEncryptedExportProofDialog = false
                exportPasswordInput = ""
            },
            title = { Text(stringResource(R.string.settings_export_proof_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm)) {
                    Text(stringResource(R.string.settings_export_proof_message), style = MaterialTheme.typography.bodySmall)
                    OutlinedTextField(
                        value = exportPasswordInput,
                        onValueChange = { exportPasswordInput = it },
                        label = { Text(stringResource(R.string.local_vault_master_password)) },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    enabled = exportPasswordInput.isNotEmpty(),
                    onClick = {
                        val proof = exportPasswordInput
                        showEncryptedExportProofDialog = false
                        exportPasswordInput = ""
                        onExportLocalVault(proof)
                    },
                ) {
                    Text(stringResource(R.string.common_export))
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        showEncryptedExportProofDialog = false
                        exportPasswordInput = ""
                    },
                ) {
                    Text(stringResource(R.string.common_cancel))
                }
            },
        )
    }

    if (showDecryptedExportDialog) {
        AlertDialog(
            onDismissRequest = {
                showDecryptedExportDialog = false
                exportPasswordInput = ""
            },
            title = { Text(stringResource(R.string.settings_export_decrypted_title)) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm)) {
                    Text(stringResource(R.string.settings_export_decrypted_warning), style = MaterialTheme.typography.bodySmall)
                    OutlinedTextField(
                        value = exportPasswordInput,
                        onValueChange = { exportPasswordInput = it },
                        label = { Text(stringResource(R.string.local_vault_master_password)) },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                Button(
                    colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
                    enabled = exportPasswordInput.isNotEmpty(),
                    onClick = {
                        val proof = exportPasswordInput
                        showDecryptedExportDialog = false
                        exportPasswordInput = ""
                        onExportDecryptedJson(proof)
                    },
                ) {
                    Text(stringResource(R.string.common_export))
                }
            },
            dismissButton = {
                TextButton(
                    onClick = {
                        showDecryptedExportDialog = false
                        exportPasswordInput = ""
                    },
                ) {
                    Text(stringResource(R.string.common_cancel))
                }
            },
        )
    }
    val context = LocalContext.current
    val settingsScope = rememberCoroutineScope()
    val selfUpdateEnabled = remember(context) { AppUpdateManager.isSelfUpdateEnabled(context) }
    var updateUiState by remember {
        mutableStateOf<AppUpdateManager.AppUpdateUiState>(AppUpdateManager.AppUpdateUiState.Idle)
    }
    var activeUpdateJob by remember { mutableStateOf<kotlinx.coroutines.Job?>(null) }

    fun startUpdateCheck() {
        activeUpdateJob?.cancel()
        updateUiState = AppUpdateManager.AppUpdateUiState.Checking
        activeUpdateJob = settingsScope.launch {
            val result = AppUpdateManager.checkForUpdate(context)
            updateUiState = result.fold(
                onSuccess = { outcome ->
                    when (outcome) {
                        is AppUpdateManager.UpdateCheckResult.UpToDate ->
                            AppUpdateManager.AppUpdateUiState.UpToDate(outcome.currentVersion)
                        is AppUpdateManager.UpdateCheckResult.UpdateAvailable ->
                            AppUpdateManager.AppUpdateUiState.UpdateAvailable(outcome.release)
                    }
                },
                onFailure = { err ->
                    AppUpdateManager.AppUpdateUiState.Error(
                        message = err.message.orEmpty(),
                        release = null,
                    )
                },
            )
        }
    }

    fun startUpdateDownload(release: AppUpdateManager.UpdateReleaseInfo) {
        activeUpdateJob?.cancel()
        updateUiState = AppUpdateManager.AppUpdateUiState.Downloading(
            release = release,
            downloadedBytes = 0L,
            totalBytes = release.downloadSizeBytes,
        )
        activeUpdateJob = settingsScope.launch {
            val result = AppUpdateManager.downloadAndVerifyUpdate(
                context = context,
                release = release,
                onProgress = { downloaded, total ->
                    updateUiState = AppUpdateManager.AppUpdateUiState.Downloading(
                        release = release,
                        downloadedBytes = downloaded,
                        totalBytes = total,
                    )
                },
                onVerifying = {
                    updateUiState = AppUpdateManager.AppUpdateUiState.Verifying(release)
                },
            )
            result.fold(
                onSuccess = { verifiedApk ->
                    if (AppUpdateManager.canRequestPackageInstalls(context)) {
                        val launchResult = AppUpdateManager.launchApkInstaller(context, verifiedApk)
                        updateUiState = launchResult.fold(
                            onSuccess = { AppUpdateManager.AppUpdateUiState.Idle },
                            onFailure = { err ->
                                AppUpdateManager.AppUpdateUiState.Error(
                                    message = err.message.orEmpty(),
                                    release = release,
                                )
                            },
                        )
                    } else {
                        updateUiState = AppUpdateManager.AppUpdateUiState.NeedsInstallPermission(
                            release = release,
                            verifiedApkPath = verifiedApk.absolutePath,
                        )
                    }
                },
                onFailure = { err ->
                    updateUiState = AppUpdateManager.AppUpdateUiState.Error(
                        message = err.message.orEmpty(),
                        release = release,
                    )
                },
            )
        }
    }

    if (updateUiState !is AppUpdateManager.AppUpdateUiState.Idle) {
        AppUpdateDialog(
            state = updateUiState,
            onDismiss = {
                activeUpdateJob?.cancel()
                activeUpdateJob = null
                if (updateUiState is AppUpdateManager.AppUpdateUiState.Downloading ||
                    updateUiState is AppUpdateManager.AppUpdateUiState.Verifying ||
                    updateUiState is AppUpdateManager.AppUpdateUiState.NeedsInstallPermission
                ) {
                    AppUpdateManager.cleanupUpdatesDir(context)
                }
                updateUiState = AppUpdateManager.AppUpdateUiState.Idle
            },
            onStartDownload = { release -> startUpdateDownload(release) },
            onOpenInstallSettings = {
                runCatching { context.startActivity(AppUpdateManager.buildUnknownSourcesSettingsIntent(context)) }
            },
            onRetryInstall = { release, apkPath ->
                if (AppUpdateManager.canRequestPackageInstalls(context)) {
                    val launchResult = AppUpdateManager.launchApkInstaller(context, java.io.File(apkPath))
                    updateUiState = launchResult.fold(
                        onSuccess = { AppUpdateManager.AppUpdateUiState.Idle },
                        onFailure = { err ->
                            AppUpdateManager.AppUpdateUiState.Error(
                                message = err.message.orEmpty(),
                                release = release,
                            )
                        },
                    )
                } else {
                    runCatching { context.startActivity(AppUpdateManager.buildUnknownSourcesSettingsIntent(context)) }
                }
            },
            onRetry = { failedRelease ->
                if (failedRelease != null) {
                    startUpdateDownload(failedRelease)
                } else {
                    startUpdateCheck()
                }
            },
        )
    }

    if (showPinSetupDialog) {
        PinSetupDialog(
            initialPinLength = pinLength,
            onConfirm = { newPin, chosenLength ->
                showPinSetupDialog = false
                onTogglePinUnlock(true, newPin, chosenLength)
            },
            onDismiss = { showPinSetupDialog = false },
        )
    }

    if (showSignOutConfirm) {
        AlertDialog(
            onDismissRequest = { showSignOutConfirm = false },
            title = { Text(stringResource(R.string.settings_sign_out_title)) },
            text = {
                Text(
                    stringResource(
                        if (isLocalVault && !keyfileReadOnly) {
                            R.string.settings_sign_out_local_body
                        } else {
                            R.string.settings_sign_out_body
                        },
                    ),
                )
            },
            confirmButton = {
                Button(
                    onClick = {
                        showSignOutConfirm = false
                        onSignOut()
                    },
                ) {
                    Text(stringResource(R.string.settings_sign_out))
                }
            },
            dismissButton = {
                TextButton(onClick = { showSignOutConfirm = false }) {
                    Text(stringResource(R.string.common_cancel))
                }
            },
        )
    }

    Surface(modifier = Modifier.fillMaxSize(), color = LocalClavigerColors.current.bgCanvas) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(ClavigerTokens.Spacing.lg),
            verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.md),
        ) {
            Text(
                text = stringResource(R.string.nav_settings),
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.SemiBold,
            )
            if (keyfileReadOnly) {
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(ClavigerTokens.Radius.control),
                    color = LocalClavigerColors.current.bgSurfaceElevated,
                ) {
                    Text(
                        text = stringResource(R.string.local_vault_keyfile_read_only),
                        style = MaterialTheme.typography.bodyMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(ClavigerTokens.Spacing.md),
                    )
                }
            }
            Text(stringResource(R.string.settings_security_title), style = MaterialTheme.typography.titleLarge)
            Row(
                modifier = Modifier.fillMaxWidth().heightIn(min = ClavigerTokens.Row.itemMinHeight),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(stringResource(R.string.settings_biometric_title), style = MaterialTheme.typography.bodyLarge)
                    Text(
                        stringResource(
                            if (biometricAvailable) {
                                R.string.settings_biometric_available
                            } else {
                                R.string.settings_biometric_unavailable
                            },
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = biometricEnabled,
                    enabled = biometricAvailable && !keyfileReadOnly,
                    onCheckedChange = onToggleBiometricUnlock,
                )
            }
            HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
            Row(
                modifier = Modifier.fillMaxWidth().heightIn(min = ClavigerTokens.Row.itemMinHeight),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(stringResource(R.string.settings_pin_title), style = MaterialTheme.typography.bodyLarge)
                    Text(
                        stringResource(R.string.settings_pin_subtitle, ClavigerTokens.Pin.maxAttempts),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(
                    checked = pinEnabled,
                    enabled = !keyfileReadOnly,
                    onCheckedChange = { enabled ->
                        if (enabled) {
                            showPinSetupDialog = true
                        } else {
                            onTogglePinUnlock(false, "", pinLength)
                        }
                    },
                )
            }
            if (pinEnabled && !keyfileReadOnly) {
                OutlinedButton(onClick = { showPinSetupDialog = true }) {
                    Text(stringResource(R.string.settings_pin_change, pinLength))
                }
            }
            HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
            Column(verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs)) {
                Text(stringResource(R.string.settings_autolock_title), style = MaterialTheme.typography.bodyLarge)
                Text(
                    stringResource(R.string.settings_autolock_subtitle),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                LazyRow(horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm)) {
                    items(AutoLockTimeout.entries, key = { it.seconds }) { timeout ->
                        FilterChip(
                            selected = autoLockTimeoutSeconds == timeout.seconds,
                            onClick = { onSelectAutoLockTimeoutSeconds(timeout.seconds) },
                            label = { Text(timeout.label) },
                        )
                    }
                }
            }
            HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
            Column(verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs)) {
                Text(stringResource(R.string.settings_clipboard_title), style = MaterialTheme.typography.bodyLarge)
                Text(
                    stringResource(R.string.settings_clipboard_subtitle),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                val neverLabel = stringResource(R.string.common_never)
                LazyRow(horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm)) {
                    val options = listOf(15 to "15s", 30 to "30s", 60 to "60s", 0 to neverLabel)
                    items(options, key = { it.first }) { (seconds, label) ->
                        FilterChip(
                            selected = clipboardClearSeconds == seconds,
                            onClick = { onSelectClipboardClearSeconds(seconds) },
                            label = { Text(label) },
                        )
                    }
                }
            }
            HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
            Column(verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs)) {
                Text(stringResource(R.string.settings_language_title), style = MaterialTheme.typography.bodyLarge)
                Text(
                    stringResource(R.string.settings_language_subtitle),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                val systemLabel = stringResource(R.string.settings_language_system)
                val languageListState = rememberLazyListState()
                LaunchedEffect(selectedLanguageTag) {
                    val idx = AppLocaleManager.supportedLanguages.indexOfFirst { it.tag == selectedLanguageTag }
                    if (idx >= 0) {
                        languageListState.animateScrollToItem(idx)
                    }
                }
                LazyRow(
                    state = languageListState,
                    contentPadding = PaddingValues(end = ClavigerTokens.Spacing.lg),
                    horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                    modifier = Modifier
                        .fillMaxWidth()
                        .horizontalScrollFadeEdge(languageListState),
                ) {
                    items(AppLocaleManager.supportedLanguages, key = { it.tag }) { lang ->
                        FilterChip(
                            selected = selectedLanguageTag == lang.tag,
                            onClick = { onSelectLanguage(lang.tag) },
                            label = {
                                Text(
                                    text = if (lang.tag == AppLocaleManager.SYSTEM_TAG) systemLabel else lang.nativeLabel,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            },
                        )
                    }
                }
            }
            HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
            Row(
                modifier = Modifier.fillMaxWidth().heightIn(min = ClavigerTokens.Row.itemMinHeight),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(stringResource(R.string.settings_autofill_title), style = MaterialTheme.typography.bodyLarge)
                    Text(
                        stringResource(
                            if (autofillEnabled) {
                                R.string.settings_autofill_enabled
                            } else {
                                R.string.settings_autofill_disabled
                            },
                        ),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (autofillEnabled) {
                    Icon(
                        imageVector = Icons.Outlined.VerifiedUser,
                        contentDescription = stringResource(R.string.settings_autofill_cd),
                        tint = LocalClavigerColors.current.strengthStrong,
                    )
                } else {
                    OutlinedButton(onClick = onOpenAutofillSettings) {
                        Text(stringResource(R.string.common_enable))
                    }
                }
            }
            HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
            Row(
                modifier = Modifier.fillMaxWidth().heightIn(min = ClavigerTokens.Row.itemMinHeight),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(stringResource(R.string.settings_lock_on_fold_title), style = MaterialTheme.typography.bodyLarge)
                    Text(
                        stringResource(R.string.settings_lock_on_fold_subtitle),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Switch(checked = lockOnFold, onCheckedChange = onToggleLockOnFold)
            }
            HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
            Row(
                modifier = Modifier.fillMaxWidth().heightIn(min = ClavigerTokens.Row.itemMinHeight),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(stringResource(R.string.settings_vault_health_title), style = MaterialTheme.typography.bodyLarge)
                    Text(
                        if (vaultHealth.totalIssueCount == 0) {
                            stringResource(R.string.settings_vault_health_clean, vaultHealth.checkedCount)
                        } else {
                            stringResource(
                                R.string.settings_vault_health_issues,
                                vaultHealth.weakItems.size,
                                vaultHealth.reusedItems.size,
                                vaultHealth.checkedCount,
                            )
                        },
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                OutlinedButton(onClick = onOpenVaultHealth) {
                    Text(stringResource(R.string.common_inspect))
                }
            }
            if (!keyfileReadOnly) {
                HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                Row(
                    modifier = Modifier.fillMaxWidth().heightIn(min = ClavigerTokens.Row.itemMinHeight),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(stringResource(R.string.settings_folders_title), style = MaterialTheme.typography.bodyLarge)
                        Text(
                            pluralStringResource(R.plurals.settings_folders_summary, folderCount, folderCount),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    OutlinedButton(onClick = onManageFolders) {
                        Text(stringResource(R.string.common_manage))
                    }
                }
                HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                Row(
                    modifier = Modifier.fillMaxWidth().heightIn(min = ClavigerTokens.Row.itemMinHeight),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(stringResource(R.string.import_title), style = MaterialTheme.typography.bodyLarge)
                        Text(
                            stringResource(R.string.import_subtitle_supported),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    OutlinedButton(onClick = onImportVaultData) {
                        Text(stringResource(R.string.import_choose_file))
                    }
                }
                HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                Row(
                    modifier = Modifier.fillMaxWidth().heightIn(min = ClavigerTokens.Row.itemMinHeight),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(stringResource(R.string.settings_backup_title), style = MaterialTheme.typography.bodyLarge)
                        Text(
                            stringResource(R.string.settings_backup_subtitle),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    OutlinedButton(
                        onClick = {
                            if (unlockMethod == UnlockMethod.MasterPassword) {
                                onExportLocalVault(null)
                            } else {
                                exportPasswordInput = ""
                                showEncryptedExportProofDialog = true
                            }
                        },
                    ) {
                        Text(stringResource(R.string.common_export))
                    }
                }
                HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                Row(
                    modifier = Modifier.fillMaxWidth().heightIn(min = ClavigerTokens.Row.itemMinHeight),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(stringResource(R.string.settings_export_decrypted_title), style = MaterialTheme.typography.bodyLarge)
                        Text(
                            stringResource(R.string.settings_export_decrypted_warning),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 2,
                        )
                    }
                    OutlinedButton(
                        onClick = {
                            exportPasswordInput = ""
                            showDecryptedExportDialog = true
                        },
                    ) {
                        Text(stringResource(R.string.common_export))
                    }
                }
                HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                Row(
                    modifier = Modifier.fillMaxWidth().heightIn(min = ClavigerTokens.Row.itemMinHeight),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(stringResource(R.string.settings_export_emergency_kit_title), style = MaterialTheme.typography.bodyLarge)
                        Text(
                            stringResource(R.string.settings_export_emergency_kit_subtitle),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 2,
                        )
                    }
                    OutlinedButton(onClick = onExportEmergencyKitPdf) {
                        Text(stringResource(R.string.common_export))
                    }
                }
            }
            if (accountEmail.isNotBlank() && !isLocalVault) {
                HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                Text(
                    text = stringResource(R.string.settings_account, accountEmail),
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
            val uriHandler = LocalUriHandler.current
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = ClavigerTokens.Row.itemMinHeight)
                    .semantics(mergeDescendants = true) {},
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(stringResource(R.string.settings_about_title), style = MaterialTheme.typography.bodyLarge)
                    Text(
                        text = AppVersionInfo.currentDisplay,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Spacer(Modifier.width(ClavigerTokens.Spacing.sm))
                OutlinedButton(
                    onClick = {
                        val clipboard = context.getSystemService(ClipboardManager::class.java)
                        clipboard?.setPrimaryClip(
                            ClipData.newPlainText("Claviger Version", AppVersionInfo.currentCopyable)
                        )
                        copiedVersion = true
                        settingsScope.launch {
                            delay(2000L)
                            copiedVersion = false
                        }
                    },
                    modifier = Modifier.heightIn(min = ClavigerTokens.Row.minTouchTarget),
                ) {
                    Text(stringResource(if (copiedVersion) R.string.common_copied else R.string.common_copy))
                }
            }
            if (selfUpdateEnabled) {
                HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .heightIn(min = ClavigerTokens.Row.itemMinHeight)
                        .clickable(role = Role.Button) { startUpdateCheck() }
                        .semantics(mergeDescendants = true) {},
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = stringResource(R.string.settings_check_updates_title),
                            style = MaterialTheme.typography.bodyLarge,
                        )
                        Text(
                            text = stringResource(R.string.settings_check_updates_subtitle),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 2,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                    Spacer(Modifier.width(ClavigerTokens.Spacing.sm))
                    Icon(
                        imageVector = Icons.Outlined.Download,
                        contentDescription = stringResource(R.string.settings_check_updates_title),
                        tint = MaterialTheme.colorScheme.primary,
                    )
                }
            }
            HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = ClavigerTokens.Row.itemMinHeight)
                    .clickable(role = Role.Button) {
                        runCatching { uriHandler.openUri(AppVersionInfo.AUTHOR_URL) }
                    }
                    .semantics(mergeDescendants = true) {},
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(stringResource(R.string.settings_author), style = MaterialTheme.typography.bodyLarge)
                    Text(
                        text = AppVersionInfo.AUTHOR_DISPLAY,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Spacer(Modifier.width(ClavigerTokens.Spacing.sm))
                Icon(
                    imageVector = Icons.AutoMirrored.Outlined.OpenInNew,
                    contentDescription = stringResource(R.string.settings_open_author_cd),
                    tint = MaterialTheme.colorScheme.primary,
                )
            }
            HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = ClavigerTokens.Row.itemMinHeight)
                    .clickable(role = Role.Button) {
                        runCatching { uriHandler.openUri(AppVersionInfo.REPOSITORY_URL) }
                    }
                    .semantics(mergeDescendants = true) {},
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(stringResource(R.string.settings_github), style = MaterialTheme.typography.bodyLarge)
                    Text(
                        text = AppVersionInfo.REPOSITORY_DISPLAY,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.primary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Spacer(Modifier.width(ClavigerTokens.Spacing.sm))
                Icon(
                    imageVector = Icons.AutoMirrored.Outlined.OpenInNew,
                    contentDescription = stringResource(R.string.settings_open_github_cd),
                    tint = MaterialTheme.colorScheme.primary,
                )
            }
            Spacer(Modifier.height(ClavigerTokens.Spacing.sm))
            Button(
                onClick = onLock,
                modifier = Modifier.fillMaxWidth().heightIn(min = ClavigerTokens.Row.itemMinHeight),
            ) {
                Icon(Icons.Default.Lock, contentDescription = null)
                Spacer(Modifier.width(ClavigerTokens.Spacing.sm))
                Text(stringResource(R.string.settings_lock_vault_now))
            }
            OutlinedButton(
                onClick = { showSignOutConfirm = true },
                modifier = Modifier.fillMaxWidth().heightIn(min = ClavigerTokens.Row.itemMinHeight),
            ) {
                Icon(Icons.AutoMirrored.Outlined.Logout, contentDescription = null)
                Spacer(Modifier.width(ClavigerTokens.Spacing.sm))
                Text(stringResource(R.string.settings_sign_out))
            }
        }
    }
}

@Composable
private fun AppUpdateDialog(
    state: AppUpdateManager.AppUpdateUiState,
    onDismiss: () -> Unit,
    onStartDownload: (AppUpdateManager.UpdateReleaseInfo) -> Unit,
    onOpenInstallSettings: () -> Unit,
    onRetryInstall: (AppUpdateManager.UpdateReleaseInfo, String) -> Unit,
    onRetry: (AppUpdateManager.UpdateReleaseInfo?) -> Unit,
) {
    when (state) {
        AppUpdateManager.AppUpdateUiState.Idle -> Unit

        AppUpdateManager.AppUpdateUiState.Checking -> {
            AlertDialog(
                onDismissRequest = onDismiss,
                title = { Text(stringResource(R.string.update_dialog_title)) },
                text = {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.md),
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(24.dp), strokeWidth = 2.5.dp)
                        Text(
                            text = stringResource(R.string.update_checking),
                            style = MaterialTheme.typography.bodyMedium,
                        )
                    }
                },
                confirmButton = {
                    TextButton(onClick = onDismiss) {
                        Text(stringResource(R.string.common_cancel))
                    }
                },
            )
        }

        is AppUpdateManager.AppUpdateUiState.UpToDate -> {
            AlertDialog(
                onDismissRequest = onDismiss,
                title = { Text(stringResource(R.string.update_dialog_title)) },
                text = {
                    Text(
                        text = stringResource(R.string.update_up_to_date, state.currentVersion),
                        style = MaterialTheme.typography.bodyMedium,
                    )
                },
                confirmButton = {
                    Button(onClick = onDismiss) {
                        Text(stringResource(R.string.common_close))
                    }
                },
            )
        }

        is AppUpdateManager.AppUpdateUiState.UpdateAvailable -> {
            val release = state.release
            AlertDialog(
                onDismissRequest = onDismiss,
                title = {
                    Text(stringResource(R.string.update_available_title, release.version))
                },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm)) {
                        if (release.downloadSizeBytes > 0L) {
                            Text(
                                text = stringResource(
                                    R.string.update_download_size,
                                    AppUpdateVerifier.formatByteSize(release.downloadSizeBytes),
                                ),
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.primary,
                            )
                        }
                        Text(
                            text = stringResource(R.string.update_release_notes),
                            style = MaterialTheme.typography.titleSmall,
                        )
                        Surface(
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(max = 220.dp),
                            shape = RoundedCornerShape(ClavigerTokens.Radius.control),
                            color = MaterialTheme.colorScheme.surfaceContainerLow,
                        ) {
                            Text(
                                text = release.releaseNotes.ifBlank {
                                    stringResource(R.string.update_no_release_notes)
                                },
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier
                                    .verticalScroll(rememberScrollState())
                                    .padding(ClavigerTokens.Spacing.sm),
                            )
                        }
                    }
                },
                confirmButton = {
                    Button(onClick = { onStartDownload(release) }) {
                        Text(stringResource(R.string.update_download_action))
                    }
                },
                dismissButton = {
                    TextButton(onClick = onDismiss) {
                        Text(stringResource(R.string.common_cancel))
                    }
                },
            )
        }

        is AppUpdateManager.AppUpdateUiState.Downloading -> {
            val progressFraction = if (state.totalBytes > 0L) {
                (state.downloadedBytes.toFloat() / state.totalBytes.toFloat()).coerceIn(0f, 1f)
            } else {
                null
            }
            AlertDialog(
                onDismissRequest = onDismiss,
                title = { Text(stringResource(R.string.update_dialog_title)) },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.md)) {
                        Text(
                            text = if (state.totalBytes > 0L) {
                                stringResource(
                                    R.string.update_downloading_progress,
                                    AppUpdateVerifier.formatByteSize(state.downloadedBytes),
                                    AppUpdateVerifier.formatByteSize(state.totalBytes),
                                )
                            } else {
                                stringResource(R.string.update_downloading)
                            },
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        if (progressFraction != null) {
                            LinearProgressIndicator(
                                progress = { progressFraction },
                                modifier = Modifier.fillMaxWidth(),
                            )
                        } else {
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        }
                    }
                },
                confirmButton = {
                    TextButton(onClick = onDismiss) {
                        Text(stringResource(R.string.common_cancel))
                    }
                },
            )
        }

        is AppUpdateManager.AppUpdateUiState.Verifying -> {
            AlertDialog(
                onDismissRequest = onDismiss,
                title = { Text(stringResource(R.string.update_dialog_title)) },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.md)) {
                        Text(
                            text = stringResource(R.string.update_verifying),
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                    }
                },
                confirmButton = {
                    TextButton(onClick = onDismiss) {
                        Text(stringResource(R.string.common_cancel))
                    }
                },
            )
        }

        is AppUpdateManager.AppUpdateUiState.NeedsInstallPermission -> {
            AlertDialog(
                onDismissRequest = onDismiss,
                title = { Text(stringResource(R.string.update_permission_title)) },
                text = {
                    Column(verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.md)) {
                        Text(
                            text = stringResource(R.string.update_permission_body),
                            style = MaterialTheme.typography.bodyMedium,
                        )
                        OutlinedButton(
                            onClick = onOpenInstallSettings,
                            modifier = Modifier.fillMaxWidth().heightIn(min = ClavigerTokens.Row.minTouchTarget),
                        ) {
                            Text(stringResource(R.string.update_open_settings))
                        }
                    }
                },
                confirmButton = {
                    Button(onClick = { onRetryInstall(state.release, state.verifiedApkPath) }) {
                        Text(stringResource(R.string.update_install_now))
                    }
                },
                dismissButton = {
                    TextButton(onClick = onDismiss) {
                        Text(stringResource(R.string.common_cancel))
                    }
                },
            )
        }

        is AppUpdateManager.AppUpdateUiState.Error -> {
            AlertDialog(
                onDismissRequest = onDismiss,
                title = { Text(stringResource(R.string.update_error_title)) },
                text = {
                    Text(
                        text = state.message.ifBlank { stringResource(R.string.update_error_generic) },
                        style = MaterialTheme.typography.bodyMedium,
                    )
                },
                confirmButton = {
                    Button(onClick = { onRetry(state.release) }) {
                        Text(stringResource(R.string.update_retry))
                    }
                },
                dismissButton = {
                    TextButton(onClick = onDismiss) {
                        Text(stringResource(R.string.common_close))
                    }
                },
            )
        }
    }
}

@Composable
private fun PinSetupDialog(
    initialPinLength: Int,
    onConfirm: (pin: String, pinLength: Int) -> Unit,
    onDismiss: () -> Unit,
) {
    val normalizedInitial = initialPinLength
        .takeIf { it in PinVaultUnlock.SUPPORTED_PIN_LENGTHS }
        ?: PinVaultUnlock.DEFAULT_PIN_LENGTH
    var setupState by remember { mutableStateOf(PinSetupState(selectedLength = normalizedInitial)) }
    val colors = LocalClavigerColors.current

    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("Set Up Local PIN") },
        text = {
            Column(
                verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.md),
                horizontalAlignment = Alignment.CenterHorizontally,
            ) {
                Row(
                    horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    listOf(4, 6).forEach { length ->
                        FilterChip(
                            selected = setupState.selectedLength == length,
                            onClick = { setupState = setupState.selectLength(length) },
                            label = { Text("$length digits") },
                        )
                    }
                }
                Row(horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Pin.dotSpacing)) {
                    repeat(setupState.selectedLength) { index ->
                        Box(
                            modifier = Modifier
                                .size(ClavigerTokens.Pin.dotSize)
                                .clip(CircleShape)
                                .background(
                                    if (index < setupState.activeDotCount) colors.totpRingActive else colors.bgChip,
                                ),
                        )
                    }
                }
                OutlinedTextField(
                    value = setupState.pinInput,
                    onValueChange = { raw -> setupState = setupState.updatePin(raw) },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text("${setupState.selectedLength}-digit PIN") },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                )
                OutlinedTextField(
                    value = setupState.confirmInput,
                    onValueChange = { raw -> setupState = setupState.updateConfirm(raw) },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    isError = setupState.hasMismatch,
                    label = { Text("Confirm ${setupState.selectedLength}-digit PIN") },
                    supportingText = if (setupState.hasMismatch) {
                        { Text("PINs do not match") }
                    } else {
                        null
                    },
                    visualTransformation = PasswordVisualTransformation(),
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.NumberPassword),
                )
            }
        },
        confirmButton = {
            Button(
                onClick = {
                    val validated = setupState.validatedPin() ?: return@Button
                    setupState = PinSetupState(selectedLength = validated.second)
                    onConfirm(validated.first, validated.second)
                },
                enabled = setupState.canSubmit,
            ) {
                Text("Enable PIN")
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel")
            }
        },
    )
}

@Composable
private fun GeneratorPane(
    options: GeneratorOptions,
    history: List<String>,
    onUpdateOptions: (GeneratorOptions) -> Unit,
    onRecordGenerated: (String) -> Unit,
    onCopyGenerated: (String) -> Unit,
    onUsePassword: ((String) -> Unit)? = null,
) {
    val colors = LocalClavigerColors.current
    var generated by remember { mutableStateOf(generateConfiguredPassword(options)) }
    var showHistory by remember { mutableStateOf(false) }
    var draftLength by remember(options.length) { mutableStateOf(options.length) }
    var draftWordCount by remember(options.wordCount) { mutableStateOf(options.wordCount) }

    fun regenerate(nextOptions: GeneratorOptions) {
        onUpdateOptions(nextOptions)
        val value = generateConfiguredPassword(nextOptions)
        generated = value
        onRecordGenerated(value)
    }

    LaunchedEffect(Unit) {
        if (history.isEmpty()) {
            onRecordGenerated(generated)
        }
    }

    Surface(modifier = Modifier.fillMaxSize(), color = colors.bgCanvas) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(ClavigerTokens.Spacing.lg),
            verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.md),
        ) {
            Text("Password Generator", style = MaterialTheme.typography.titleLarge)

            Card(
                modifier = Modifier
                    .fillMaxWidth()
                    .clickable { onCopyGenerated(generated) },
                shape = RoundedCornerShape(ClavigerTokens.Radius.row),
                colors = CardDefaults.cardColors(containerColor = colors.bgSurface),
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(ClavigerTokens.Spacing.md),
                    verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Box(modifier = Modifier.weight(1f)) {
                            LtrData {
                                Text(
                                    text = buildColorCodedSecret(generated, colors),
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.titleMedium,
                                )
                            }
                        }
                        IconButton(
                            onClick = { regenerate(options) },
                            modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                        ) {
                            Icon(Icons.Outlined.Refresh, contentDescription = "Regenerate")
                        }
                        IconButton(
                            onClick = { onCopyGenerated(generated) },
                            modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                        ) {
                            Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy Generated")
                        }
                    }
                    PasswordStrengthBar(password = generated)
                    if (onUsePassword != null) {
                        Button(
                            onClick = {
                                onRecordGenerated(generated)
                                onUsePassword(generated)
                            },
                            modifier = Modifier
                                .fillMaxWidth()
                                .heightIn(min = ClavigerTokens.Row.itemMinHeight),
                        ) {
                            Text("Use Password")
                        }
                    }
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm)) {
                FilterChip(
                    selected = !options.passphraseMode,
                    onClick = { regenerate(options.copy(passphraseMode = false)) },
                    label = { Text("Password") },
                )
                FilterChip(
                    selected = options.passphraseMode,
                    onClick = { regenerate(options.copy(passphraseMode = true)) },
                    label = { Text("Passphrase") },
                )
            }

            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(ClavigerTokens.Radius.row),
                colors = CardDefaults.cardColors(containerColor = colors.bgSurface),
            ) {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(ClavigerTokens.Spacing.md),
                    verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                ) {
                    if (!options.passphraseMode) {
                        Text(
                            "Length: $draftLength",
                            style = MaterialTheme.typography.labelLarge,
                        )
                        Slider(
                            value = draftLength.toFloat(),
                            onValueChange = {
                                val nextLength = it.roundToInt().coerceIn(8, 64)
                                if (nextLength != draftLength) {
                                    draftLength = nextLength
                                    generated = generateConfiguredPassword(options.copy(length = nextLength))
                                }
                            },
                            onValueChangeFinished = {
                                val nextOptions = options.copy(length = draftLength)
                                onUpdateOptions(nextOptions)
                                onRecordGenerated(generated)
                            },
                            valueRange = 8f..64f,
                        )
                        GeneratorToggleRow("Uppercase (A–Z)", options.useUpper) {
                            if (it || options.useLower || options.useDigits || options.useSymbols) {
                                regenerate(options.copy(useUpper = it))
                            }
                        }
                        GeneratorToggleRow("Lowercase (a–z)", options.useLower) {
                            if (it || options.useUpper || options.useDigits || options.useSymbols) {
                                regenerate(options.copy(useLower = it))
                            }
                        }
                        GeneratorToggleRow("Digits (0–9)", options.useDigits) {
                            if (it || options.useUpper || options.useLower || options.useSymbols) {
                                regenerate(options.copy(useDigits = it))
                            }
                        }
                        GeneratorToggleRow("Symbols (!@#\$…)", options.useSymbols) {
                            if (it || options.useUpper || options.useLower || options.useDigits) {
                                regenerate(options.copy(useSymbols = it))
                            }
                        }
                        GeneratorToggleRow("Avoid Ambiguous (O0Il1)", options.avoidAmbiguous) {
                            regenerate(options.copy(avoidAmbiguous = it))
                        }
                    } else {
                        Text(
                            "Words: $draftWordCount",
                            style = MaterialTheme.typography.labelLarge,
                        )
                        Slider(
                            value = draftWordCount.toFloat(),
                            onValueChange = {
                                val nextWords = it.roundToInt().coerceIn(4, 12)
                                if (nextWords != draftWordCount) {
                                    draftWordCount = nextWords
                                    generated = generateConfiguredPassword(options.copy(wordCount = nextWords))
                                }
                            },
                            onValueChangeFinished = {
                                val nextOptions = options.copy(wordCount = draftWordCount)
                                onUpdateOptions(nextOptions)
                                onRecordGenerated(generated)
                            },
                            valueRange = 4f..12f,
                            steps = 7,
                        )
                        Text("Separator", style = MaterialTheme.typography.labelLarge)
                        val separators = listOf("-" to "Hyphen (-)", "_" to "Underscore (_)", "." to "Dot (.)", " " to "Space")
                        LazyRow(horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs)) {
                            items(separators, key = { it.first }) { (sep, label) ->
                                FilterChip(
                                    selected = options.passphraseSeparator == sep,
                                    onClick = { regenerate(options.copy(passphraseSeparator = sep)) },
                                    label = { Text(label) },
                                )
                            }
                        }
                        GeneratorToggleRow("Capitalize Words", options.passphraseCapitalize) {
                            regenerate(options.copy(passphraseCapitalize = it))
                        }
                    }
                }
            }

            if (history.isNotEmpty()) {
                InspectorSectionCard(title = "Session History (${history.size})") {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clickable { showHistory = !showHistory }
                            .padding(
                                horizontal = ClavigerTokens.Spacing.md,
                                vertical = ClavigerTokens.Spacing.sm,
                            ),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                        ) {
                            Icon(
                                imageVector = Icons.Outlined.History,
                                contentDescription = null,
                                tint = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Text(
                                text = "Recently generated (cleared on lock)",
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        }
                        Icon(
                            imageVector = if (showHistory) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                            contentDescription = if (showHistory) "Collapse History" else "Expand History",
                        )
                    }
                    if (showHistory) {
                        history.forEach { entry ->
                            HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clickable { onCopyGenerated(entry) }
                                    .padding(
                                        horizontal = ClavigerTokens.Spacing.md,
                                        vertical = ClavigerTokens.Spacing.sm,
                                    ),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Text(
                                    text = buildColorCodedSecret(entry, colors),
                                    fontFamily = FontFamily.Monospace,
                                    style = MaterialTheme.typography.bodySmall,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                    modifier = Modifier.weight(1f),
                                )
                                IconButton(
                                    onClick = { onCopyGenerated(entry) },
                                    modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                                ) {
                                    Icon(Icons.Outlined.ContentCopy, contentDescription = "Copy Historical Password")
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun GeneratorToggleRow(
    label: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth().heightIn(min = ClavigerTokens.Row.minTouchTarget),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(label, style = MaterialTheme.typography.bodyMedium)
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun VaultHealthPane(
    report: VaultHealthReport,
    watchtower: WatchtowerLiteReport = WatchtowerLiteReport(),
    healthScore: Int = 100,
    items: List<VaultItemSummary> = emptyList(),
    hibpChecking: Boolean = false,
    hibpCheckedAt: Long? = null,
    hibpBreachedCounts: Map<String, Int> = emptyMap(),
    hibpError: String? = null,
    onRunHibpBreachCheck: () -> Unit = {},
    onSelectItem: (String) -> Unit,
) {
    val colors = LocalClavigerColors.current
    val effectiveChecked = maxOf(report.checkedCount, watchtower.checkedCount)
    val effectiveTotal = (watchtower.totalIssueCount.takeIf { it > 0 || watchtower.checkedCount > 0 } ?: report.totalIssueCount) + hibpBreachedCounts.size
    val scoreColor = when {
        healthScore >= 80 -> colors.strengthStrong
        healthScore >= 50 -> colors.strengthFair
        else -> MaterialTheme.colorScheme.error
    }
    Surface(modifier = Modifier.fillMaxSize(), color = colors.bgCanvas) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(ClavigerTokens.Spacing.lg),
            verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.md),
        ) {
            Text(
                stringResource(R.string.settings_vault_health_title),
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.SemiBold,
            )
            // Security Health Score (0-100)
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(ClavigerTokens.Radius.row),
                colors = CardDefaults.cardColors(containerColor = colors.bgSurface),
            ) {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(ClavigerTokens.Spacing.lg),
                    verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = stringResource(R.string.health_score_title),
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            text = stringResource(R.string.health_score_line_fmt, healthScore),
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.Bold,
                            color = scoreColor,
                        )
                    }
                    LinearProgressIndicator(
                        progress = { (healthScore / 100f).coerceIn(0f, 1f) },
                        modifier = Modifier.fillMaxWidth().height(8.dp),
                        color = scoreColor,
                    )
                    Text(
                        text = if (effectiveTotal == 0) {
                            "All $effectiveChecked checked logins look strong"
                        } else {
                            "$effectiveTotal findings across $effectiveChecked checked logins"
                        },
                        style = MaterialTheme.typography.bodyMedium,
                    )
                    FlowRow(
                        modifier = Modifier.padding(top = ClavigerTokens.Spacing.xs),
                        horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.md),
                        verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                    ) {
                        Text("Reused: ${watchtower.reusedItems.size}", style = MaterialTheme.typography.labelLarge)
                        Text("Weak: ${watchtower.weakItems.size}", style = MaterialTheme.typography.labelLarge)
                        Text("HTTP URLs: ${watchtower.insecureHttpItems.size}", style = MaterialTheme.typography.labelLarge)
                        Text("Expiring Cards: ${watchtower.expiringCardItems.size}", style = MaterialTheme.typography.labelLarge)
                        Text("2FA Eligible: ${watchtower.missing2faItems.size}", style = MaterialTheme.typography.labelLarge)
                    }
                }
            }

            // HIBP k-Anonymity Breach Check Card
            Card(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(ClavigerTokens.Radius.row),
                colors = CardDefaults.cardColors(containerColor = colors.bgSurface),
            ) {
                Column(
                    modifier = Modifier.fillMaxWidth().padding(ClavigerTokens.Spacing.lg),
                    verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            text = stringResource(R.string.health_hibp_section),
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            modifier = Modifier.weight(1f),
                        )
                        Button(
                            onClick = onRunHibpBreachCheck,
                            enabled = !hibpChecking,
                        ) {
                            Text(
                                if (hibpChecking) {
                                    stringResource(R.string.health_hibp_checking)
                                } else {
                                    stringResource(R.string.health_hibp_button)
                                },
                            )
                        }
                    }
                    Text(
                        text = stringResource(R.string.health_hibp_privacy),
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    if (!hibpError.isNullOrBlank()) {
                        Text(
                            text = stringResource(R.string.health_hibp_unreachable),
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error,
                        )
                    } else if (hibpCheckedAt != null && hibpBreachedCounts.isEmpty()) {
                        Text(
                            text = stringResource(R.string.health_hibp_none),
                            style = MaterialTheme.typography.bodySmall,
                            color = colors.strengthStrong,
                        )
                    }
                }
            }

            if (hibpBreachedCounts.isNotEmpty()) {
                val itemsById = items.associateBy { it.id }
                InspectorSectionCard(title = stringResource(R.string.health_hibp_section)) {
                    hibpBreachedCounts.entries.forEachIndexed { index, (itemId, count) ->
                        val item = itemsById[itemId] ?: return@forEachIndexed
                        if (index > 0) HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                        HealthFindingRow(
                            item = item,
                            detail = "Exposed $count times in known data breaches",
                            onClick = { onSelectItem(item.id) },
                        )
                    }
                }
            }

            if (watchtower.insecureHttpItems.isNotEmpty()) {
                InspectorSectionCard(title = "Insecure http:// Logins") {
                    watchtower.insecureHttpItems.forEachIndexed { index, item ->
                        if (index > 0) HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                        HealthFindingRow(
                            item = item,
                            detail = "Uses unencrypted http:// URL",
                            onClick = { onSelectItem(item.id) },
                        )
                    }
                }
            }

            if (watchtower.expiringCardItems.isNotEmpty()) {
                InspectorSectionCard(title = "Expiring or Expired Cards") {
                    watchtower.expiringCardItems.forEachIndexed { index, (card, badge) ->
                        if (index > 0) HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                        HealthFindingRow(
                            item = card,
                            detail = badge,
                            onClick = { onSelectItem(card.id) },
                        )
                    }
                }
            }

            if (watchtower.missing2faItems.isNotEmpty()) {
                InspectorSectionCard(title = "2FA-Eligible Sites Without TOTP") {
                    watchtower.missing2faItems.forEachIndexed { index, (item, domain) ->
                        if (index > 0) HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                        HealthFindingRow(
                            item = item,
                            detail = "$domain supports TOTP 2FA",
                            onClick = { onSelectItem(item.id) },
                        )
                    }
                }
            }

            if (report.reusedGroups.isNotEmpty()) {
                InspectorSectionCard(title = "Reused Passwords") {
                    report.reusedGroups.forEachIndexed { groupIndex, group ->
                        if (groupIndex > 0) {
                            HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                        }
                        group.forEach { item ->
                            HealthFindingRow(
                                item = item,
                                detail = "Shared across ${group.size} logins",
                                onClick = { onSelectItem(item.id) },
                            )
                        }
                    }
                }
            }

            if (report.weakItems.isNotEmpty()) {
                InspectorSectionCard(title = "Weak Passwords (<${report.weakThreshold} chars)") {
                    report.weakItems.forEachIndexed { index, item ->
                        if (index > 0) {
                            HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                        }
                        HealthFindingRow(
                            item = item,
                            detail = "${item.password.length} characters",
                            onClick = { onSelectItem(item.id) },
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun HealthFindingRow(
    item: VaultItemSummary,
    detail: String,
    onClick: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(horizontal = ClavigerTokens.Spacing.md, vertical = ClavigerTokens.Spacing.sm),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.md),
    ) {
        Icon(
            Icons.Default.Warning,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.error,
        )
        Column(modifier = Modifier.weight(1f)) {
            Text(
                item.name,
                style = MaterialTheme.typography.bodyLarge,
                fontWeight = FontWeight.Medium,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                detail,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun PasswordFieldWithGenerator(
    value: String,
    onValueChange: (String) -> Unit,
    enabled: Boolean,
    generatorOptions: GeneratorOptions,
    generatedHistory: List<String>,
    onUpdateGeneratorOptions: (GeneratorOptions) -> Unit,
    onRecordGeneratedPassword: (String) -> Unit,
    onCopyGenerated: (String) -> Unit,
) {
    var passwordVisible by remember { mutableStateOf(false) }
    var showGeneratorSheet by remember { mutableStateOf(false) }

    if (showGeneratorSheet) {
        val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
        ModalBottomSheet(
            onDismissRequest = { showGeneratorSheet = false },
            sheetState = sheetState,
        ) {
            Box(modifier = Modifier.heightIn(max = 560.dp)) {
                GeneratorPane(
                    options = generatorOptions,
                    history = generatedHistory,
                    onUpdateOptions = onUpdateGeneratorOptions,
                    onRecordGenerated = onRecordGeneratedPassword,
                    onCopyGenerated = onCopyGenerated,
                    onUsePassword = { generated ->
                        onValueChange(generated)
                        showGeneratorSheet = false
                    },
                )
            }
        }
    }

    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        label = { Text("Password") },
        singleLine = true,
        enabled = enabled,
        visualTransformation = if (passwordVisible) VisualTransformation.None else PasswordVisualTransformation(),
        trailingIcon = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                IconButton(
                    onClick = { showGeneratorSheet = true },
                    enabled = enabled,
                    modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                ) {
                    Icon(Icons.Default.Key, contentDescription = "Generate Password")
                }
                IconButton(
                    onClick = { passwordVisible = !passwordVisible },
                    modifier = Modifier.size(ClavigerTokens.Row.minTouchTarget),
                ) {
                    Icon(
                        if (passwordVisible) Icons.Outlined.VisibilityOff else Icons.Outlined.Visibility,
                        contentDescription = if (passwordVisible) "Hide Password" else "Show Password",
                    )
                }
            }
        },
        modifier = Modifier.fillMaxWidth(),
    )
}

@Composable
private fun localizedUriMatchLabel(matchType: Int?): String = when (VaultUriMatchType.fromWireValue(matchType)) {
    VaultUriMatchType.Default -> stringResource(R.string.uri_match_default)
    VaultUriMatchType.Domain -> stringResource(R.string.uri_match_domain)
    VaultUriMatchType.Host -> stringResource(R.string.uri_match_host)
    VaultUriMatchType.StartsWith -> stringResource(R.string.uri_match_starts_with)
    VaultUriMatchType.Exact -> stringResource(R.string.uri_match_exact)
    VaultUriMatchType.Regex -> stringResource(R.string.uri_match_regex)
    VaultUriMatchType.Never -> stringResource(R.string.uri_match_never)
}

@Composable
private fun UriMatchRuleSelector(
    selectedMatchType: Int?,
    enabled: Boolean,
    onSelect: (Int?) -> Unit,
) {
    var expanded by remember { mutableStateOf(false) }
    Box {
        OutlinedButton(
            onClick = { expanded = true },
            enabled = enabled,
            contentPadding = PaddingValues(horizontal = ClavigerTokens.Spacing.sm, vertical = 4.dp),
        ) {
            Text(
                text = "${stringResource(R.string.uri_match_label)}: ${localizedUriMatchLabel(selectedMatchType)}",
                style = MaterialTheme.typography.labelSmall,
            )
        }
        DropdownMenu(expanded = expanded, onDismissRequest = { expanded = false }) {
            VaultUriMatchType.entries.forEach { option ->
                DropdownMenuItem(
                    text = { Text(localizedUriMatchLabel(option.wireValue)) },
                    onClick = {
                        expanded = false
                        onSelect(option.wireValue)
                    },
                )
            }
        }
    }
}

@Composable
private fun localizedCustomFieldTypeLabel(fieldType: Int): String = when (VaultCustomFieldType.fromWireValue(fieldType)) {
    VaultCustomFieldType.Text -> stringResource(R.string.custom_field_type_text)
    VaultCustomFieldType.Hidden -> stringResource(R.string.custom_field_type_hidden)
    VaultCustomFieldType.Boolean -> stringResource(R.string.custom_field_type_boolean)
    VaultCustomFieldType.Linked -> stringResource(R.string.custom_field_type_linked)
}

@Composable
private fun CustomFieldsEditorSection(
    fields: List<VaultFieldEntry>,
    enabled: Boolean,
    onChange: (List<VaultFieldEntry>) -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs)) {
        Text(
            text = stringResource(R.string.custom_fields_title),
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        fields.forEachIndexed { idx, field ->
            var typeMenuOpen by remember(idx, field.id) { mutableStateOf(false) }
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 2.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedTextField(
                        value = field.label,
                        onValueChange = { nextLabel ->
                            val updated = fields.toMutableList()
                            updated[idx] = field.copy(label = nextLabel)
                            onChange(updated)
                        },
                        label = { Text(stringResource(R.string.custom_field_name)) },
                        singleLine = true,
                        enabled = enabled,
                        modifier = Modifier.weight(1f),
                    )
                    Box {
                        OutlinedButton(
                            onClick = { typeMenuOpen = true },
                            enabled = enabled,
                            contentPadding = PaddingValues(horizontal = 8.dp, vertical = 4.dp),
                        ) {
                            Text(localizedCustomFieldTypeLabel(field.fieldType), style = MaterialTheme.typography.labelSmall)
                        }
                        DropdownMenu(expanded = typeMenuOpen, onDismissRequest = { typeMenuOpen = false }) {
                            VaultCustomFieldType.entries.forEach { ft ->
                                DropdownMenuItem(
                                    text = { Text(localizedCustomFieldTypeLabel(ft.wireValue)) },
                                    onClick = {
                                        typeMenuOpen = false
                                        val updated = fields.toMutableList()
                                        updated[idx] = field.copy(
                                            fieldType = ft.wireValue,
                                            hidden = ft == VaultCustomFieldType.Hidden,
                                            value = if (ft == VaultCustomFieldType.Boolean && field.value != "true" && field.value != "false") "false" else field.value,
                                        )
                                        onChange(updated)
                                    },
                                )
                            }
                        }
                    }
                    IconButton(
                        enabled = enabled,
                        onClick = {
                            val updated = fields.toMutableList()
                            updated.removeAt(idx)
                            onChange(updated)
                        },
                    ) {
                        Icon(Icons.Default.Close, contentDescription = stringResource(R.string.common_remove))
                    }
                }
                if (field.fieldType == VaultCustomFieldType.Boolean.wireValue) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(stringResource(R.string.custom_field_value), style = MaterialTheme.typography.bodySmall)
                        Switch(
                            checked = field.value.equals("true", ignoreCase = true),
                            enabled = enabled,
                            onCheckedChange = { checked ->
                                val updated = fields.toMutableList()
                                updated[idx] = field.copy(value = checked.toString())
                                onChange(updated)
                            },
                        )
                    }
                } else {
                    OutlinedTextField(
                        value = field.value,
                        onValueChange = { nextVal ->
                            val updated = fields.toMutableList()
                            updated[idx] = field.copy(value = nextVal)
                            onChange(updated)
                        },
                        label = { Text(stringResource(R.string.custom_field_value)) },
                        singleLine = true,
                        enabled = enabled,
                        visualTransformation = if (field.fieldType == VaultCustomFieldType.Hidden.wireValue) {
                            PasswordVisualTransformation()
                        } else {
                            VisualTransformation.None
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
        }
        TextButton(
            enabled = enabled,
            onClick = {
                val nextId = "custom-${fields.size + 1}"
                onChange(fields + VaultFieldEntry(id = nextId, label = "", value = "", hidden = false, fieldType = 0))
            },
        ) {
            Icon(Icons.Default.Add, contentDescription = null)
            Spacer(Modifier.width(ClavigerTokens.Spacing.xs))
            Text(stringResource(R.string.custom_fields_add))
        }
    }
}

@Composable
private fun CreateItemDialog(
    isSubmitting: Boolean,
    generatorOptions: GeneratorOptions,
    generatedHistory: List<String>,
    scannedTotpUri: String? = null,
    prefill: ExtractedAutofillSave? = null,
    onScanTotpQr: () -> Unit = {},
    onUpdateGeneratorOptions: (GeneratorOptions) -> Unit,
    onRecordGeneratedPassword: (String) -> Unit,
    onCopyGenerated: (String) -> Unit,
    onSubmit: (CreateItemRequest) -> Unit,
    onDismiss: () -> Unit,
) {
    var selectedKind by remember { mutableStateOf(VaultCategory.Logins) }
    var name by remember { mutableStateOf(prefill?.title.orEmpty()) }
    var username by remember { mutableStateOf(prefill?.username.orEmpty()) }
    var password by remember { mutableStateOf(prefill?.password.orEmpty()) }
    var uri by remember { mutableStateOf(prefill?.uri.orEmpty()) }
    var uriMatchType by remember { mutableStateOf<Int?>(null) }
    var additionalUriRules by remember { mutableStateOf<List<VaultUriRule>>(emptyList()) }
    var totp by remember { mutableStateOf("") }
    var notes by remember { mutableStateOf("") }
    var tagsInput by remember { mutableStateOf("") }
    var customFields by remember { mutableStateOf<List<VaultFieldEntry>>(emptyList()) }
    var cardCardholderName by remember { mutableStateOf("") }
    var cardBrand by remember { mutableStateOf("") }
    var cardNumber by remember { mutableStateOf("") }
    var cardExpMonth by remember { mutableStateOf("") }
    var cardExpYear by remember { mutableStateOf("") }
    var cardCode by remember { mutableStateOf("") }
    var identityTitle by remember { mutableStateOf("") }
    var identityFirst by remember { mutableStateOf("") }
    var identityMiddle by remember { mutableStateOf("") }
    var identityLast by remember { mutableStateOf("") }
    var identityCompany by remember { mutableStateOf("") }
    var identityEmail by remember { mutableStateOf("") }
    var identityPhone by remember { mutableStateOf("") }
    var identityAddress1 by remember { mutableStateOf("") }
    var identityCity by remember { mutableStateOf("") }
    var identityState by remember { mutableStateOf("") }
    var identityPostalCode by remember { mutableStateOf("") }
    var identityCountry by remember { mutableStateOf("") }
    var identitySsn by remember { mutableStateOf("") }
    var identityPassport by remember { mutableStateOf("") }
    var identityLicense by remember { mutableStateOf("") }
    var sshPublicKey by remember { mutableStateOf("") }
    var sshPrivateKey by remember { mutableStateOf("") }
    var sshFingerprint by remember { mutableStateOf("") }

    LaunchedEffect(prefill) {
        if (prefill != null) {
            selectedKind = VaultCategory.Logins
            if (name.isBlank()) name = prefill.title
            if (username.isBlank()) username = prefill.username
            if (password.isBlank()) password = prefill.password
            if (uri.isBlank()) uri = prefill.uri.orEmpty()
        }
    }

    LaunchedEffect(scannedTotpUri) {
        if (!scannedTotpUri.isNullOrBlank()) {
            totp = scannedTotpUri
        }
    }

    val creatableKinds = listOf(
        VaultCategory.Logins,
        VaultCategory.Notes,
        VaultCategory.Cards,
        VaultCategory.Identities,
        VaultCategory.SshKeys,
    )

    AlertDialog(
        onDismissRequest = { if (!isSubmitting) onDismiss() },
        title = { Text(stringResource(R.string.vault_new_item)) },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
            ) {
                LazyRow(horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs)) {
                    items(creatableKinds, key = { it.name }) { kind ->
                        FilterChip(
                            selected = selectedKind == kind,
                            onClick = { selectedKind = kind },
                            label = { Text(localizedCategoryLabel(kind)) },
                            enabled = !isSubmitting,
                        )
                    }
                }
                OutlinedTextField(
                    value = name,
                    onValueChange = { name = it },
                    label = { Text(stringResource(R.string.item_title_label)) },
                    singleLine = true,
                    enabled = !isSubmitting,
                    modifier = Modifier.fillMaxWidth(),
                )
                when (selectedKind) {
                    VaultCategory.Logins -> {
                        OutlinedTextField(
                            value = username,
                            onValueChange = { username = it },
                            label = { Text(stringResource(R.string.field_username)) },
                            singleLine = true,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        PasswordFieldWithGenerator(
                            value = password,
                            onValueChange = { password = it },
                            enabled = !isSubmitting,
                            generatorOptions = generatorOptions,
                            generatedHistory = generatedHistory,
                            onUpdateGeneratorOptions = onUpdateGeneratorOptions,
                            onRecordGeneratedPassword = onRecordGeneratedPassword,
                            onCopyGenerated = onCopyGenerated,
                        )
                        OutlinedTextField(
                            value = uri,
                            onValueChange = { uri = it },
                            label = { Text("Website (https://…)") },
                            singleLine = true,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        UriMatchRuleSelector(
                            selectedMatchType = uriMatchType,
                            enabled = !isSubmitting,
                            onSelect = { uriMatchType = it },
                        )
                        additionalUriRules.forEachIndexed { idx, rule ->
                            OutlinedTextField(
                                value = rule.uri,
                                onValueChange = { nextUri ->
                                    val updated = additionalUriRules.toMutableList()
                                    updated[idx] = rule.copy(uri = nextUri)
                                    additionalUriRules = updated
                                },
                                label = { Text("URI ${idx + 2}") },
                                singleLine = true,
                                enabled = !isSubmitting,
                                trailingIcon = {
                                    IconButton(
                                        enabled = !isSubmitting,
                                        onClick = {
                                            val updated = additionalUriRules.toMutableList()
                                            updated.removeAt(idx)
                                            additionalUriRules = updated
                                        },
                                    ) {
                                        Icon(Icons.Default.Close, contentDescription = stringResource(R.string.common_remove))
                                    }
                                },
                                modifier = Modifier.fillMaxWidth(),
                            )
                            UriMatchRuleSelector(
                                selectedMatchType = rule.matchType,
                                enabled = !isSubmitting,
                                onSelect = { nextMatch ->
                                    val updated = additionalUriRules.toMutableList()
                                    updated[idx] = rule.copy(matchType = nextMatch)
                                    additionalUriRules = updated
                                },
                            )
                        }
                        TextButton(
                            enabled = !isSubmitting,
                            onClick = { additionalUriRules = additionalUriRules + VaultUriRule("", null) },
                        ) {
                            Icon(Icons.Default.Add, contentDescription = null)
                            Spacer(Modifier.width(ClavigerTokens.Spacing.xs))
                            Text(stringResource(R.string.uri_add_website))
                        }
                        OutlinedTextField(
                            value = totp,
                            onValueChange = { totp = it },
                            label = { Text(stringResource(R.string.field_totp)) },
                            singleLine = true,
                            enabled = !isSubmitting,
                            trailingIcon = {
                                IconButton(
                                    onClick = onScanTotpQr,
                                    enabled = !isSubmitting,
                                ) {
                                    Icon(
                                        imageVector = Icons.Default.QrCodeScanner,
                                        contentDescription = "Scan TOTP QR",
                                    )
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    VaultCategory.Notes -> {
                        OutlinedTextField(
                            value = notes,
                            onValueChange = { notes = it },
                            label = { Text(stringResource(R.string.field_notes)) },
                            minLines = 3,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    VaultCategory.Cards -> {
                        OutlinedTextField(
                            value = cardCardholderName,
                            onValueChange = { cardCardholderName = it },
                            label = { Text(stringResource(R.string.field_cardholder_name)) },
                            singleLine = true,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = cardBrand,
                            onValueChange = { cardBrand = it },
                            label = { Text(stringResource(R.string.field_card_brand)) },
                            singleLine = true,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = cardNumber,
                            onValueChange = { cardNumber = it },
                            label = { Text(stringResource(R.string.field_card_number)) },
                            singleLine = true,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs)) {
                            OutlinedTextField(
                                value = cardExpMonth,
                                onValueChange = { cardExpMonth = it },
                                label = { Text("MM") },
                                singleLine = true,
                                enabled = !isSubmitting,
                                modifier = Modifier.weight(1f),
                            )
                            OutlinedTextField(
                                value = cardExpYear,
                                onValueChange = { cardExpYear = it },
                                label = { Text("YYYY") },
                                singleLine = true,
                                enabled = !isSubmitting,
                                modifier = Modifier.weight(1f),
                            )
                            OutlinedTextField(
                                value = cardCode,
                                onValueChange = { cardCode = it },
                                label = { Text("CVV") },
                                singleLine = true,
                                enabled = !isSubmitting,
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
                    VaultCategory.Identities -> {
                        OutlinedTextField(
                            value = identityTitle,
                            onValueChange = { identityTitle = it },
                            label = { Text(stringResource(R.string.field_identity_title)) },
                            singleLine = true,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = identityFirst,
                            onValueChange = { identityFirst = it },
                            label = { Text(stringResource(R.string.field_identity_first_name)) },
                            singleLine = true,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = identityMiddle,
                            onValueChange = { identityMiddle = it },
                            label = { Text(stringResource(R.string.field_identity_middle_name)) },
                            singleLine = true,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = identityLast,
                            onValueChange = { identityLast = it },
                            label = { Text(stringResource(R.string.field_identity_last_name)) },
                            singleLine = true,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = identityCompany,
                            onValueChange = { identityCompany = it },
                            label = { Text(stringResource(R.string.field_identity_company)) },
                            singleLine = true,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = identityEmail,
                            onValueChange = { identityEmail = it },
                            label = { Text(stringResource(R.string.field_identity_email)) },
                            singleLine = true,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = identityPhone,
                            onValueChange = { identityPhone = it },
                            label = { Text(stringResource(R.string.field_identity_phone)) },
                            singleLine = true,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = identityAddress1,
                            onValueChange = { identityAddress1 = it },
                            label = { Text(stringResource(R.string.field_identity_address1)) },
                            singleLine = true,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        Row(horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs)) {
                            OutlinedTextField(
                                value = identityCity,
                                onValueChange = { identityCity = it },
                                label = { Text(stringResource(R.string.field_identity_city)) },
                                singleLine = true,
                                enabled = !isSubmitting,
                                modifier = Modifier.weight(1f),
                            )
                            OutlinedTextField(
                                value = identityState,
                                onValueChange = { identityState = it },
                                label = { Text(stringResource(R.string.field_identity_state)) },
                                singleLine = true,
                                enabled = !isSubmitting,
                                modifier = Modifier.weight(1f),
                            )
                        }
                        Row(horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs)) {
                            OutlinedTextField(
                                value = identityPostalCode,
                                onValueChange = { identityPostalCode = it },
                                label = { Text(stringResource(R.string.field_identity_postal_code)) },
                                singleLine = true,
                                enabled = !isSubmitting,
                                modifier = Modifier.weight(1f),
                            )
                            OutlinedTextField(
                                value = identityCountry,
                                onValueChange = { identityCountry = it },
                                label = { Text(stringResource(R.string.field_identity_country)) },
                                singleLine = true,
                                enabled = !isSubmitting,
                                modifier = Modifier.weight(1f),
                            )
                        }
                        OutlinedTextField(
                            value = identitySsn,
                            onValueChange = { identitySsn = it },
                            label = { Text(stringResource(R.string.field_identity_ssn)) },
                            singleLine = true,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = identityPassport,
                            onValueChange = { identityPassport = it },
                            label = { Text(stringResource(R.string.field_identity_passport)) },
                            singleLine = true,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = identityLicense,
                            onValueChange = { identityLicense = it },
                            label = { Text(stringResource(R.string.field_identity_license)) },
                            singleLine = true,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    VaultCategory.SshKeys -> {
                        OutlinedTextField(
                            value = sshPublicKey,
                            onValueChange = { sshPublicKey = it },
                            label = { Text(stringResource(R.string.field_ssh_public_key)) },
                            minLines = 2,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = sshPrivateKey,
                            onValueChange = { sshPrivateKey = it },
                            label = { Text(stringResource(R.string.field_ssh_private_key)) },
                            minLines = 3,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                        OutlinedTextField(
                            value = sshFingerprint,
                            onValueChange = { sshFingerprint = it },
                            label = { Text(stringResource(R.string.field_ssh_fingerprint)) },
                            singleLine = true,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                    else -> Unit
                }
                CustomFieldsEditorSection(
                    fields = customFields,
                    enabled = !isSubmitting,
                    onChange = { customFields = it },
                )
                OutlinedTextField(
                    value = tagsInput,
                    onValueChange = { tagsInput = it },
                    label = { Text("Tags (#work #finance)") },
                    singleLine = true,
                    enabled = !isSubmitting,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            Button(
                enabled = !isSubmitting && name.isNotBlank(),
                onClick = {
                    onSubmit(
                        CreateItemRequest(
                            kind = selectedKind,
                            name = name.trim(),
                            username = username,
                            password = password,
                            uri = uri,
                            uriMatchType = uriMatchType,
                            additionalUriRules = additionalUriRules.filter { it.uri.isNotBlank() },
                            totp = totp,
                            notes = notes,
                            tagsInput = tagsInput,
                            customFields = customFields,
                            cardCardholderName = cardCardholderName,
                            cardBrand = cardBrand,
                            cardNumber = cardNumber,
                            cardExpMonth = cardExpMonth,
                            cardExpYear = cardExpYear,
                            cardCode = cardCode,
                            identityTitle = identityTitle,
                            identityFirstName = identityFirst,
                            identityMiddleName = identityMiddle,
                            identityLastName = identityLast,
                            identityCompany = identityCompany,
                            identityEmail = identityEmail,
                            identityPhone = identityPhone,
                            identityAddress1 = identityAddress1,
                            identityCity = identityCity,
                            identityState = identityState,
                            identityPostalCode = identityPostalCode,
                            identityCountry = identityCountry,
                            identitySsn = identitySsn,
                            identityPassportNumber = identityPassport,
                            identityLicenseNumber = identityLicense,
                            sshPublicKey = sshPublicKey,
                            sshPrivateKey = sshPrivateKey,
                            sshFingerprint = sshFingerprint,
                        ),
                    )
                },
            ) {
                Text(if (isSubmitting) "…" else stringResource(R.string.common_save))
            }
        },
        dismissButton = {
            TextButton(enabled = !isSubmitting, onClick = onDismiss) {
                Text(stringResource(R.string.common_cancel))
            }
        },
    )
}

@Composable
private fun EditItemDialog(
    draft: ItemEditDraft,
    itemKind: VaultCategory = VaultCategory.Logins,
    folders: List<VaultFolderSummary> = emptyList(),
    isSubmitting: Boolean,
    generatorOptions: GeneratorOptions,
    generatedHistory: List<String>,
    onScanTotpQr: () -> Unit = {},
    onUpdateGeneratorOptions: (GeneratorOptions) -> Unit,
    onRecordGeneratedPassword: (String) -> Unit,
    onCopyGenerated: (String) -> Unit,
    onUpdateDraft: (ItemEditDraft?) -> Unit,
    onSave: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = { if (!isSubmitting) onDismiss() },
        title = { Text("Edit Item") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
            ) {
                OutlinedTextField(
                    value = draft.name,
                    onValueChange = { onUpdateDraft(draft.copy(name = it, dirty = true)) },
                    label = { Text("Title") },
                    singleLine = true,
                    enabled = !isSubmitting,
                    modifier = Modifier.fillMaxWidth(),
                )
                Row(
                    modifier = Modifier.fillMaxWidth().heightIn(min = ClavigerTokens.Row.minTouchTarget),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text("Favorite", style = MaterialTheme.typography.bodyMedium)
                    Switch(
                        checked = draft.favorite,
                        enabled = !isSubmitting,
                        onCheckedChange = { onUpdateDraft(draft.copy(favorite = it, dirty = true)) },
                    )
                }
                if (folders.isNotEmpty()) {
                    Text(
                        text = "Folder",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    LazyRow(horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs)) {
                        item(key = "folder:none") {
                            FilterChip(
                                selected = draft.folderId.isNullOrBlank(),
                                onClick = { onUpdateDraft(draft.copy(folderId = null, dirty = true)) },
                                label = { Text("No Folder") },
                                enabled = !isSubmitting,
                            )
                        }
                        items(folders.distinctBy { it.id }, key = { "edit-folder:${it.id}" }) { folder ->
                            FilterChip(
                                selected = draft.folderId == folder.id,
                                onClick = { onUpdateDraft(draft.copy(folderId = folder.id, dirty = true)) },
                                label = { Text(folder.name, maxLines = 1) },
                                enabled = !isSubmitting,
                            )
                        }
                    }
                }
                if (itemKind == VaultCategory.Logins) {
                    OutlinedTextField(
                        value = draft.username,
                        onValueChange = { onUpdateDraft(draft.copy(username = it, dirty = true)) },
                        label = { Text("Username") },
                        singleLine = true,
                        enabled = !isSubmitting,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    PasswordFieldWithGenerator(
                        value = draft.password,
                        onValueChange = { onUpdateDraft(draft.copy(password = it, dirty = true)) },
                        enabled = !isSubmitting,
                        generatorOptions = generatorOptions,
                        generatedHistory = generatedHistory,
                        onUpdateGeneratorOptions = onUpdateGeneratorOptions,
                        onRecordGeneratedPassword = onRecordGeneratedPassword,
                        onCopyGenerated = onCopyGenerated,
                    )
                    OutlinedTextField(
                        value = draft.uri,
                        onValueChange = { onUpdateDraft(draft.copy(uri = it, dirty = true)) },
                        label = { Text("Website URL") },
                        singleLine = true,
                        enabled = !isSubmitting,
                        modifier = Modifier.fillMaxWidth(),
                    )
                    UriMatchRuleSelector(
                        selectedMatchType = draft.primaryUriMatchType,
                        enabled = !isSubmitting,
                        onSelect = { nextMatch ->
                            onUpdateDraft(draft.copy(primaryUriMatchType = nextMatch, dirty = true))
                        },
                    )
                    draft.additionalUris.forEachIndexed { idx, extraUri ->
                        OutlinedTextField(
                            value = extraUri,
                            onValueChange = { next ->
                                val updated = draft.additionalUris.toMutableList()
                                updated[idx] = next
                                onUpdateDraft(draft.copy(additionalUris = updated, dirty = true))
                            },
                            label = { Text("Additional URL ${idx + 2}") },
                            singleLine = true,
                            enabled = !isSubmitting,
                            trailingIcon = {
                                IconButton(
                                    enabled = !isSubmitting,
                                    onClick = {
                                        val updatedUris = draft.additionalUris.toMutableList()
                                        updatedUris.removeAt(idx)
                                        val updatedMatches = draft.additionalUriMatchTypes.toMutableList()
                                        if (idx < updatedMatches.size) updatedMatches.removeAt(idx)
                                        onUpdateDraft(
                                            draft.copy(
                                                additionalUris = updatedUris,
                                                additionalUriMatchTypes = updatedMatches,
                                                dirty = true,
                                            ),
                                        )
                                    },
                                ) {
                                    Icon(Icons.Default.Close, contentDescription = stringResource(R.string.common_remove))
                                }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        )
                        UriMatchRuleSelector(
                            selectedMatchType = draft.additionalUriMatchTypes.getOrNull(idx),
                            enabled = !isSubmitting,
                            onSelect = { nextMatch ->
                                val updatedMatches = draft.additionalUris.indices.map { i ->
                                    if (i == idx) nextMatch else draft.additionalUriMatchTypes.getOrNull(i)
                                }
                                onUpdateDraft(draft.copy(additionalUriMatchTypes = updatedMatches, dirty = true))
                            },
                        )
                    }
                    TextButton(
                        enabled = !isSubmitting,
                        onClick = {
                            onUpdateDraft(
                                draft.copy(
                                    additionalUris = draft.additionalUris + "",
                                    additionalUriMatchTypes = draft.additionalUriMatchTypes + null,
                                    dirty = true,
                                ),
                            )
                        },
                    ) {
                        Icon(Icons.Default.Add, contentDescription = null)
                        Spacer(Modifier.width(ClavigerTokens.Spacing.xs))
                        Text(stringResource(R.string.uri_add_website))
                    }
                    OutlinedTextField(
                        value = draft.totp,
                        onValueChange = { onUpdateDraft(draft.copy(totp = it, dirty = true)) },
                        label = { Text("Authenticator Key (TOTP)") },
                        singleLine = true,
                        enabled = !isSubmitting,
                        trailingIcon = {
                            IconButton(
                                onClick = onScanTotpQr,
                                enabled = !isSubmitting,
                            ) {
                                Icon(
                                    imageVector = Icons.Default.QrCodeScanner,
                                    contentDescription = "Scan TOTP QR",
                                )
                            }
                        },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
                if (itemKind == VaultCategory.Cards) {
                    val cardSpecs = listOf(
                        "cardholderName" to stringResource(R.string.field_cardholder_name),
                        "brand" to stringResource(R.string.field_card_brand),
                        "number" to stringResource(R.string.field_card_number),
                        "expMonth" to stringResource(R.string.field_card_exp_month),
                        "expYear" to stringResource(R.string.field_card_exp_year),
                        "code" to stringResource(R.string.field_card_code),
                    )
                    for ((key, label) in cardSpecs) {
                        OutlinedTextField(
                            value = draft.cardFields[key].orEmpty(),
                            onValueChange = { next ->
                                onUpdateDraft(draft.copy(cardFields = draft.cardFields + (key to next), dirty = true))
                            },
                            label = { Text(label) },
                            singleLine = true,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
                if (itemKind == VaultCategory.Identities) {
                    val identitySpecs = listOf(
                        "title" to stringResource(R.string.field_identity_title),
                        "firstName" to stringResource(R.string.field_identity_first_name),
                        "middleName" to stringResource(R.string.field_identity_middle_name),
                        "lastName" to stringResource(R.string.field_identity_last_name),
                        "company" to stringResource(R.string.field_identity_company),
                        "email" to stringResource(R.string.field_identity_email),
                        "phone" to stringResource(R.string.field_identity_phone),
                        "address1" to stringResource(R.string.field_identity_address1),
                        "city" to stringResource(R.string.field_identity_city),
                        "state" to stringResource(R.string.field_identity_state),
                        "postalCode" to stringResource(R.string.field_identity_postal_code),
                        "country" to stringResource(R.string.field_identity_country),
                        "ssn" to stringResource(R.string.field_identity_ssn),
                        "passportNumber" to stringResource(R.string.field_identity_passport),
                        "licenseNumber" to stringResource(R.string.field_identity_license),
                    )
                    for ((key, label) in identitySpecs) {
                        OutlinedTextField(
                            value = draft.identityFields[key].orEmpty(),
                            onValueChange = { next ->
                                onUpdateDraft(
                                    draft.copy(identityFields = draft.identityFields + (key to next), dirty = true),
                                )
                            },
                            label = { Text(label) },
                            singleLine = true,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
                if (itemKind == VaultCategory.SshKeys) {
                    val sshSpecs = listOf(
                        "publicKey" to stringResource(R.string.field_ssh_public_key),
                        "privateKey" to stringResource(R.string.field_ssh_private_key),
                        "keyFingerprint" to stringResource(R.string.field_ssh_fingerprint),
                    )
                    for ((key, label) in sshSpecs) {
                        OutlinedTextField(
                            value = draft.sshKeyFields[key].orEmpty(),
                            onValueChange = { next ->
                                onUpdateDraft(
                                    draft.copy(sshKeyFields = draft.sshKeyFields + (key to next), dirty = true),
                                )
                            },
                            label = { Text(label) },
                            minLines = if (key == "privateKey") 3 else 1,
                            enabled = !isSubmitting,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
                CustomFieldsEditorSection(
                    fields = draft.customFields,
                    enabled = !isSubmitting,
                    onChange = { nextFields ->
                        onUpdateDraft(draft.copy(customFields = nextFields, dirty = true))
                    },
                )
                OutlinedTextField(
                    value = draft.tagsInput,
                    onValueChange = { onUpdateDraft(draft.copy(tagsInput = it, dirty = true)) },
                    label = { Text("Tags (#work #finance)") },
                    singleLine = true,
                    enabled = !isSubmitting,
                    modifier = Modifier.fillMaxWidth(),
                )
                OutlinedTextField(
                    value = draft.notes,
                    onValueChange = { onUpdateDraft(draft.copy(notes = it, dirty = true)) },
                    label = { Text(stringResource(R.string.field_notes)) },
                    minLines = 3,
                    enabled = !isSubmitting,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        },
        confirmButton = {
            Button(
                enabled = !isSubmitting && draft.name.isNotBlank(),
                onClick = onSave,
            ) {
                Text(if (isSubmitting) "…" else stringResource(R.string.common_save))
            }
        },
        dismissButton = {
            TextButton(enabled = !isSubmitting, onClick = onDismiss) {
                Text(stringResource(R.string.common_cancel))
            }
        },
    )
}

@Composable
private fun ManageFoldersDialog(
    folders: List<VaultFolderSummary>,
    isSubmitting: Boolean,
    onCreateFolder: (String) -> Unit,
    onRenameFolder: (folderId: String, newName: String) -> Unit,
    onDeleteFolder: (folderId: String) -> Unit,
    onDismiss: () -> Unit,
) {
    var newFolderName by remember { mutableStateOf("") }
    var editingFolderId by remember { mutableStateOf<String?>(null) }
    var editingFolderName by remember { mutableStateOf("") }

    AlertDialog(
        onDismissRequest = { if (!isSubmitting) onDismiss() },
        title = { Text("Manage Folders") },
        text = {
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    OutlinedTextField(
                        value = newFolderName,
                        onValueChange = { newFolderName = it },
                        label = { Text("New folder name") },
                        singleLine = true,
                        enabled = !isSubmitting,
                        modifier = Modifier.weight(1f),
                    )
                    Button(
                        enabled = !isSubmitting && newFolderName.trim().isNotEmpty(),
                        onClick = {
                            val trimmed = newFolderName.trim()
                            if (trimmed.isNotEmpty()) {
                                onCreateFolder(trimmed)
                                newFolderName = ""
                            }
                        },
                    ) {
                        Text("Add")
                    }
                }
                if (folders.isEmpty()) {
                    Text(
                        "No folders yet.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    for (folder in folders.distinctBy { it.id }) {
                        HorizontalDivider(thickness = ClavigerTokens.Stroke.hairline)
                        if (editingFolderId == folder.id) {
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                OutlinedTextField(
                                    value = editingFolderName,
                                    onValueChange = { editingFolderName = it },
                                    singleLine = true,
                                    enabled = !isSubmitting,
                                    modifier = Modifier.weight(1f),
                                )
                                TextButton(
                                    enabled = !isSubmitting && editingFolderName.trim().isNotEmpty(),
                                    onClick = {
                                        onRenameFolder(folder.id, editingFolderName.trim())
                                        editingFolderId = null
                                    },
                                ) {
                                    Text("Save")
                                }
                            }
                        } else {
                            Row(
                                modifier = Modifier.fillMaxWidth().heightIn(min = ClavigerTokens.Row.minTouchTarget),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Icon(Icons.Outlined.FolderOpen, contentDescription = null)
                                Spacer(Modifier.width(ClavigerTokens.Spacing.sm))
                                Text(
                                    text = folder.name,
                                    style = MaterialTheme.typography.bodyMedium,
                                    modifier = Modifier.weight(1f),
                                )
                                IconButton(
                                    enabled = !isSubmitting,
                                    onClick = {
                                        editingFolderId = folder.id
                                        editingFolderName = folder.name
                                    },
                                ) {
                                    Icon(Icons.Default.Edit, contentDescription = "Rename ${folder.name}")
                                }
                                IconButton(
                                    enabled = !isSubmitting,
                                    onClick = { onDeleteFolder(folder.id) },
                                ) {
                                    Icon(Icons.Default.Delete, contentDescription = "Delete ${folder.name}")
                                }
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            TextButton(enabled = !isSubmitting, onClick = onDismiss) {
                Text("Done")
            }
        },
    )
}

@Composable
private fun MultiVaultSwitcherRow(
    vaults: List<MountedVault>,
    selectedVaultId: String?,
    onSelectVault: (String?) -> Unit,
) {
    LazyRow(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = ClavigerTokens.Spacing.md, vertical = ClavigerTokens.Spacing.xs),
        horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
    ) {
        item(key = "vault:all") {
            FilterChip(
                selected = selectedVaultId == null,
                onClick = { onSelectVault(null) },
                label = { Text("All Vaults", maxLines = 1) },
            )
        }
        items(vaults.distinctBy { it.id }, key = { "vault:${it.id}" }) { vault ->
            FilterChip(
                selected = selectedVaultId == vault.id,
                onClick = { onSelectVault(vault.id) },
                label = { Text(vault.label, maxLines = 1) },
            )
        }
    }
}

@Composable
private fun MarkdownNotePreview(
    markdown: String,
    onOpenUri: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val blocks = remember(markdown) { MarkdownNoteParser.parseBlocks(markdown) }
    val colors = LocalClavigerColors.current
    Column(
        modifier = modifier,
        verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
    ) {
        for (block in blocks) {
            when (block) {
                is MarkdownBlock.Heading -> {
                    val style = when (block.level) {
                        1 -> MaterialTheme.typography.titleMedium
                        2 -> MaterialTheme.typography.titleSmall
                        else -> MaterialTheme.typography.bodyLarge
                    }
                    MarkdownInlineRow(block.tokens, style, FontWeight.SemiBold, onOpenUri)
                }
                is MarkdownBlock.CodeBlock -> {
                    Surface(
                        color = colors.bgChip,
                        shape = RoundedCornerShape(ClavigerTokens.Radius.control),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Text(
                            text = block.code,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            modifier = Modifier.padding(ClavigerTokens.Spacing.sm),
                        )
                    }
                }
                is MarkdownBlock.BulletList -> {
                    for (itemTokens in block.items) {
                        Row(horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs)) {
                            Text("•", style = MaterialTheme.typography.bodyMedium)
                            MarkdownInlineRow(itemTokens, MaterialTheme.typography.bodyMedium, FontWeight.Normal, onOpenUri)
                        }
                    }
                }
                is MarkdownBlock.OrderedList -> {
                    block.items.forEachIndexed { idx, itemTokens ->
                        Row(horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs)) {
                            Text("${idx + 1}.", style = MaterialTheme.typography.bodyMedium)
                            MarkdownInlineRow(itemTokens, MaterialTheme.typography.bodyMedium, FontWeight.Normal, onOpenUri)
                        }
                    }
                }
                is MarkdownBlock.Paragraph -> {
                    MarkdownInlineRow(block.tokens, MaterialTheme.typography.bodyMedium, FontWeight.Normal, onOpenUri)
                }
            }
        }
    }
}

@Composable
private fun MarkdownInlineRow(
    tokens: List<MarkdownInline>,
    style: androidx.compose.ui.text.TextStyle,
    defaultWeight: FontWeight,
    onOpenUri: (String) -> Unit,
) {
    val safeLink = tokens.filterIsInstance<MarkdownInline.SafeLink>().firstOrNull()
    val plainText = buildString {
        for (t in tokens) {
            when (t) {
                is MarkdownInline.Plain -> append(t.text)
                is MarkdownInline.Code -> append(t.text)
                is MarkdownInline.Bold -> append(t.text)
                is MarkdownInline.Italic -> append(t.text)
                is MarkdownInline.SafeLink -> append(t.label)
            }
        }
    }
    if (safeLink != null && tokens.size == 1) {
        Text(
            text = safeLink.label,
            style = style,
            color = MaterialTheme.colorScheme.primary,
            fontWeight = defaultWeight,
            modifier = Modifier.clickable { onOpenUri(safeLink.url) },
        )
    } else {
        Text(
            text = plainText,
            style = style,
            fontWeight = defaultWeight,
            modifier = if (safeLink != null) Modifier.clickable { onOpenUri(safeLink.url) } else Modifier,
        )
    }
}

@Composable
private fun ClavigerBrandMark(
    size: androidx.compose.ui.unit.Dp,
    modifier: Modifier = Modifier,
) {
    Canvas(modifier = modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        val sx = w / 1024f
        val sy = h / 1024f
        val corner = w * 0.2237f

        drawRoundRect(
            brush = androidx.compose.ui.graphics.Brush.verticalGradient(
                colors = listOf(
                    ClavigerBrandColors.navyTop,
                    ClavigerBrandColors.navyBottom,
                ),
            ),
            cornerRadius = androidx.compose.ui.geometry.CornerRadius(corner, corner),
        )

        val keyholePath = androidx.compose.ui.graphics.Path().apply {
            fillType = androidx.compose.ui.graphics.PathFillType.EvenOdd
            // Outer circle: center (512, 512), radius 378
            addOval(
                androidx.compose.ui.geometry.Rect(
                    left = (512f - 378f) * sx,
                    top = (512f - 378f) * sy,
                    right = (512f + 378f) * sx,
                    bottom = (512f + 378f) * sy,
                ),
            )
            // Inner keyhole cutout matching Claviger.icon/Assets/keyhole.svg
            moveTo(404f * sx, 765.8f * sy)
            lineTo(451.25f * sx, 542.915f * sy)
            arcTo(
                rect = androidx.compose.ui.geometry.Rect(
                    left = (512f - 141.75f) * sx,
                    top = (414.843f - 141.75f) * sy,
                    right = (512f + 141.75f) * sx,
                    bottom = (414.843f + 141.75f) * sy,
                ),
                startAngleDegrees = 115.377f,
                sweepAngleDegrees = 309.246f,
                forceMoveTo = false,
            )
            lineTo(620f * sx, 765.8f * sy)
            close()
        }

        drawPath(
            path = keyholePath,
            brush = androidx.compose.ui.graphics.Brush.verticalGradient(
                colors = listOf(
                    ClavigerBrandColors.ivoryTop,
                    ClavigerBrandColors.ivoryBottom,
                ),
            ),
        )
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun VaultImportPreviewDialog(
    state: VaultImportDialogState,
    onSelectFormat: (String) -> Unit,
    onToggleSkipDuplicates: (Boolean) -> Unit,
    onDismiss: () -> Unit,
    onConfirm: () -> Unit,
) {
    val formats = listOf(
        "auto" to stringResource(R.string.import_format_auto),
        "1pux" to "1Password (.1pux)",
        "1pif" to "1Password 7 (.1pif)",
        "bitwarden-json" to "Bitwarden JSON",
        "bitwarden-csv" to "Bitwarden CSV",
        "chrome-csv" to "Chrome / Edge / Brave CSV",
        "apple-csv" to "Apple Passwords CSV",
    )
    var warningsExpanded by remember { mutableStateOf(false) }
    val toImport = if (state.skipDuplicates) {
        (state.totalCount - state.duplicateCount).coerceAtLeast(0)
    } else {
        state.totalCount
    }

    AlertDialog(
        onDismissRequest = { if (!state.isCommitting) onDismiss() },
        title = { Text(stringResource(R.string.import_preview_title)) },
        text = {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
            ) {
                if (state.fileName.isNotBlank()) {
                    Text(
                        text = state.fileName,
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Text(
                    text = stringResource(R.string.import_format_source),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                    verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                ) {
                    for ((code, label) in formats) {
                        FilterChip(
                            selected = state.selectedFormat == code,
                            onClick = { if (!state.isCommitting) onSelectFormat(code) },
                            label = { Text(label, maxLines = 1, overflow = TextOverflow.Ellipsis) },
                        )
                    }
                }

                if (state.isPreviewReady) {
                    Surface(
                        color = MaterialTheme.colorScheme.surfaceVariant,
                        shape = MaterialTheme.shapes.medium,
                    ) {
                        Column(
                            modifier = Modifier.fillMaxWidth().padding(ClavigerTokens.Spacing.sm),
                            verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                        ) {
                            if (state.detectedFormat.isNotBlank()) {
                                Text(
                                    text = state.detectedFormat,
                                    style = MaterialTheme.typography.labelMedium,
                                    color = MaterialTheme.colorScheme.primary,
                                )
                            }
                            Text(
                                text = "${stringResource(R.string.import_stat_total)}: ${state.totalCount} · " +
                                    "${stringResource(R.string.import_stat_folders)}: ${state.folderCount} · " +
                                    "${stringResource(R.string.import_stat_duplicates)}: ${state.duplicateCount} · " +
                                    "${stringResource(R.string.import_stat_skipped)}: ${state.skippedCount}",
                                style = MaterialTheme.typography.bodySmall,
                            )
                            Text(
                                text = "Logins: ${state.loginCount} · Notes: ${state.noteCount} · Cards: ${state.cardCount} · Identities: ${state.identityCount} · SSH: ${state.sshKeyCount}",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }

                    Text(
                        text = stringResource(R.string.import_when_matching),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs)) {
                        FilterChip(
                            selected = state.skipDuplicates,
                            onClick = { if (!state.isCommitting) onToggleSkipDuplicates(true) },
                            label = { Text(stringResource(R.string.import_strategy_skip)) },
                        )
                        FilterChip(
                            selected = !state.skipDuplicates,
                            onClick = { if (!state.isCommitting) onToggleSkipDuplicates(false) },
                            label = { Text(stringResource(R.string.import_strategy_keep_both)) },
                        )
                    }

                    if (state.sampleItems.isNotEmpty()) {
                        Column(verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xxs)) {
                            for (row in state.sampleItems.take(8)) {
                                Row(
                                    modifier = Modifier.fillMaxWidth(),
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                    verticalAlignment = Alignment.CenterVertically,
                                ) {
                                    Column(modifier = Modifier.weight(1f)) {
                                        Text(
                                            text = row.name.ifBlank { "Untitled" },
                                            style = MaterialTheme.typography.bodySmall,
                                            maxLines = 1,
                                            overflow = TextOverflow.Ellipsis,
                                        )
                                        if (row.subtitle.isNotBlank()) {
                                            Text(
                                                text = row.subtitle,
                                                style = MaterialTheme.typography.labelSmall,
                                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                            )
                                        }
                                    }
                                    if (row.isDuplicate) {
                                        Text(
                                            text = stringResource(R.string.import_stat_duplicates),
                                            style = MaterialTheme.typography.labelSmall,
                                            color = MaterialTheme.colorScheme.error,
                                        )
                                    }
                                }
                            }
                        }
                    }

                    if (state.warnings.isNotEmpty()) {
                        TextButton(onClick = { warningsExpanded = !warningsExpanded }) {
                            Text(stringResource(R.string.import_warnings_count_fmt, state.warnings.size))
                        }
                        if (warningsExpanded) {
                            Column(verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xxs)) {
                                for (w in state.warnings.take(25)) {
                                    val prefix = w.line?.let { "#$it · " } ?: ""
                                    Text(
                                        text = "$prefix${w.message.ifBlank { w.code }}",
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.error,
                                    )
                                }
                            }
                        }
                    }
                }

                Text(
                    text = stringResource(R.string.import_privacy_title),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                if (state.isCommitting) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
                    ) {
                        CircularProgressIndicator(modifier = Modifier.size(ClavigerTokens.Spacing.lg))
                        Text(
                            text = state.progressMessage ?: stringResource(R.string.import_importing),
                            style = MaterialTheme.typography.bodySmall,
                        )
                    }
                }

                state.errorMessage?.let { err ->
                    Text(
                        text = err,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.error,
                    )
                }
            }
        },
        confirmButton = {
            Button(
                onClick = onConfirm,
                enabled = state.isPreviewReady && !state.isCommitting && toImport > 0,
            ) {
                Text(stringResource(R.string.import_button_count_fmt, toImport))
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss, enabled = !state.isCommitting) {
                Text(stringResource(R.string.common_cancel))
            }
        },
    )
}

@Composable
private fun SyncConflictPreviewPane(
    conflict: DebugSyncConflictPreview,
    onKeepLocal: () -> Unit,
    onKeepRemote: () -> Unit,
    onKeepBoth: () -> Unit,
) {
    val colors = LocalClavigerColors.current
    Scaffold { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(ClavigerTokens.Spacing.xl),
            verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.md),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
            ) {
                Icon(
                    imageVector = Icons.Default.Warning,
                    contentDescription = null,
                    tint = colors.strengthFair,
                )
                Text(
                    text = "Sync Conflict",
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.SemiBold,
                )
            }
            Text(
                text = "${conflict.itemName} · ${conflict.fieldLabel}",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(ClavigerTokens.Radius.row),
                color = colors.bgSurface,
            ) {
                Column(
                    modifier = Modifier.padding(ClavigerTokens.Spacing.lg),
                    verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                ) {
                    Text(
                        text = "Local Revision (${conflict.localUpdatedAt})",
                        style = MaterialTheme.typography.labelLarge,
                        color = colors.totpRingActive,
                    )
                    Text(
                        text = conflict.localValue,
                        style = MaterialTheme.typography.bodyMedium,
                        fontFamily = FontFamily.Monospace,
                    )
                }
            }
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(ClavigerTokens.Radius.row),
                color = colors.bgSurfaceElevated,
            ) {
                Column(
                    modifier = Modifier.padding(ClavigerTokens.Spacing.lg),
                    verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                ) {
                    Text(
                        text = "Remote Revision (${conflict.remoteUpdatedAt})",
                        style = MaterialTheme.typography.labelLarge,
                        color = colors.strengthFair,
                    )
                    Text(
                        text = conflict.remoteValue,
                        style = MaterialTheme.typography.bodyMedium,
                        fontFamily = FontFamily.Monospace,
                    )
                }
            }
            Spacer(Modifier.height(ClavigerTokens.Spacing.sm))
            Button(
                onClick = onKeepLocal,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = ClavigerTokens.Row.itemMinHeight)
                    .testTag("conflict-keep-local-button"),
            ) {
                Text("Keep Local")
            }
            OutlinedButton(
                onClick = onKeepRemote,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = ClavigerTokens.Row.itemMinHeight),
            ) {
                Text("Keep Remote")
            }
            TextButton(
                onClick = onKeepBoth,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = ClavigerTokens.Row.minTouchTarget),
            ) {
                Text("Duplicate Both Revisions")
            }
        }
    }
}

@Composable
private fun AutofillPreviewPane(
    preview: DebugAutofillPreview,
    onDismiss: () -> Unit,
) {
    val colors = LocalClavigerColors.current
    Scaffold { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .verticalScroll(rememberScrollState())
                .padding(ClavigerTokens.Spacing.xl),
            verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.md),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.sm),
            ) {
                Icon(
                    imageVector = Icons.Default.Key,
                    contentDescription = null,
                    tint = colors.totpRingActive,
                )
                Text(
                    text = "Autofill Credentials",
                    style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.SemiBold,
                )
            }
            Surface(
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(ClavigerTokens.Radius.control),
                color = colors.bgSurfaceElevated,
            ) {
                Column(modifier = Modifier.padding(ClavigerTokens.Spacing.md)) {
                    Text(
                        text = "Requesting Origin",
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    LtrData {
                        Text(
                            text = preview.requestingOrigin,
                            style = MaterialTheme.typography.bodyMedium,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                }
            }
            when {
                preview.locked -> {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(ClavigerTokens.Radius.row),
                        color = colors.bgSurface,
                    ) {
                        Column(
                            modifier = Modifier.padding(ClavigerTokens.Spacing.lg),
                            verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                        ) {
                            Text("Vault is locked", style = MaterialTheme.typography.titleMedium)
                            Text(
                                "Unlock Claviger to fill credentials for this origin.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
                preview.matchingItems.isEmpty() -> {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        shape = RoundedCornerShape(ClavigerTokens.Radius.row),
                        color = colors.bgSurface,
                    ) {
                        Column(
                            modifier = Modifier.padding(ClavigerTokens.Spacing.lg),
                            verticalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.xs),
                        ) {
                            Text("No matching credentials", style = MaterialTheme.typography.titleMedium)
                            Text(
                                "Save a login for ${preview.requestingOrigin} to fill it here.",
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
                else -> {
                    preview.matchingItems.forEach { item ->
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(ClavigerTokens.Radius.row),
                            color = colors.bgSurface,
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(ClavigerTokens.Spacing.md),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(ClavigerTokens.Spacing.md),
                            ) {
                                ItemBadge(name = item.name, uri = item.uri, uris = item.uris, size = ClavigerTokens.Badge.row)
                                Column(modifier = Modifier.weight(1f)) {
                                    Text(item.name, style = MaterialTheme.typography.bodyLarge, fontWeight = FontWeight.Medium)
                                    Text(
                                        item.username.ifBlank { item.subtitle },
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    )
                                }
                            }
                        }
                    }
                }
            }
            OutlinedButton(
                onClick = onDismiss,
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = ClavigerTokens.Row.itemMinHeight),
            ) {
                Text("Open Vault")
            }
        }
    }
}
