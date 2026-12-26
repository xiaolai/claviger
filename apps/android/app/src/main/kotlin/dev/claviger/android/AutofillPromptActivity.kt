package dev.claviger.android

import android.app.Activity
import android.content.Context
import android.content.Intent
import android.graphics.Color as AndroidColor
import android.os.Build
import android.os.Bundle
import android.service.autofill.Dataset
import android.service.autofill.FillResponse
import android.view.WindowManager
import android.view.autofill.AutofillId
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.activity.SystemBarStyle
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

class AutofillPromptActivity : FragmentActivity() {
    private val vaultClient = VaultClient(null)

    override fun attachBaseContext(newBase: Context) {
        super.attachBaseContext(AppLocaleManager.wrapContext(newBase))
    }

    override fun onStop() {
        super.onStop()
        // Never allow decrypted chooser matches to outlive backgrounding or auto-lock.
        if (!isChangingConfigurations && !isFinishing) {
            setResult(Activity.RESULT_CANCELED)
            finish()
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)

        val usernameId = readAutofillId(ClavigerAutofillService.EXTRA_USERNAME_ID)
        val passwordId = readAutofillId(ClavigerAutofillService.EXTRA_PASSWORD_ID)
        val otpIds = readAutofillIds(ClavigerAutofillService.EXTRA_OTP_IDS)
        val webDomain = runCatching { intent?.getStringExtra(ClavigerAutofillService.EXTRA_WEB_DOMAIN) }.getOrNull()
        val webScheme = runCatching { intent?.getStringExtra(ClavigerAutofillService.EXTRA_WEB_SCHEME) }.getOrNull()
        val targetPackage = runCatching { intent?.getStringExtra(ClavigerAutofillService.EXTRA_PACKAGE_NAME) }.getOrNull()
        val selectedItemId = runCatching { intent?.getStringExtra(ClavigerAutofillService.EXTRA_SELECTED_ITEM_ID) }.getOrNull()
        val needsAppApproval = runCatching { intent?.getBooleanExtra(ClavigerAutofillService.EXTRA_NEEDS_APP_APPROVAL, false) == true }.getOrDefault(false)

        // Dataset-level selection recheck: re-verify live unlocked session & background deadline
        // at the exact moment the user taps an autofill suggestion.
        if (selectedItemId != null) {
            val revokedIds = AutofillSessionCache.revokedItemIds(this)
            val liveMatches = AutofillCredentialMatcher.match(
                items = AutofillSessionCache.snapshot().filterNot { it.id in revokedIds },
                webDomain = webDomain,
                packageName = targetPackage,
                webScheme = webScheme,
            )
            val chosen = liveMatches.firstOrNull {
                it.id == selectedItemId &&
                    AutofillCredentialMatcher.hasFillableValue(it, usernameId, passwordId, otpIds)
            }
            if (chosen != null) {
                completeWithSingleDataset(
                    item = chosen,
                    usernameId = usernameId,
                    passwordId = passwordId,
                    otpIds = otpIds,
                    fromLiveSession = true,
                    liveWebDomain = webDomain,
                    livePackageName = targetPackage,
                    liveWebScheme = webScheme,
                )
                return
            }
            // Session locked or expired since suggestion was offered -> fall through to unlock prompt.
        }
        val store = VaultStore(this)

        enableEdgeToEdge(
            statusBarStyle = SystemBarStyle.auto(AndroidColor.TRANSPARENT, AndroidColor.TRANSPARENT),
            navigationBarStyle = SystemBarStyle.auto(AndroidColor.TRANSPARENT, AndroidColor.TRANSPARENT),
        )

        setContent {
            ClavigerTheme {
                var password by remember { mutableStateOf("") }
                var error by remember { mutableStateOf<String?>(null) }
                var isUnlocking by remember { mutableStateOf(false) }
                var matchedItems by remember { mutableStateOf<List<VaultItemSummary>?>(null) }
                var allFillableLogins by remember { mutableStateOf<List<VaultItemSummary>>(emptyList()) }
                var searchAllMode by remember { mutableStateOf(false) }
                var searchQuery by remember { mutableStateOf("") }
                var unlockedAccount by remember { mutableStateOf<String?>(null) }
                var unlockedLockGen by remember { mutableStateOf<Long?>(null) }
                var unlockedContentVer by remember { mutableStateOf<Long?>(null) }
                var unlockedSnapshotDigest by remember { mutableStateOf<String?>(null) }

                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.surface,
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxSize()
                            .padding(24.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp),
                    ) {
                        Text(
                            text = stringResource(R.string.autofill_prompt_title),
                            style = MaterialTheme.typography.headlineSmall,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        val targetLabel = webDomain?.takeIf { it.isNotBlank() }
                            ?: targetPackage?.takeIf { it.isNotBlank() }
                            ?: stringResource(R.string.autofill_this_app)
                        Text(
                            text = stringResource(R.string.autofill_fill_for, targetLabel),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )

                        val choices = matchedItems
                        if (choices == null) {
                            if (needsAppApproval && !targetPackage.isNullOrBlank()) {
                                Text(
                                    text = stringResource(R.string.autofill_first_time_app, targetPackage),
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.primary,
                                )
                            }
                            OutlinedTextField(
                                value = password,
                                onValueChange = {
                                    password = it
                                    error = null
                                },
                                label = { Text(stringResource(R.string.autofill_master_password)) },
                                visualTransformation = PasswordVisualTransformation(),
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            if (error != null) {
                                Text(
                                    text = error!!,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error,
                                )
                            }
                            Row(
                                modifier = Modifier.fillMaxWidth(),
                                horizontalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                OutlinedButton(
                                    onClick = {
                                        setResult(Activity.RESULT_CANCELED)
                                        finish()
                                    },
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Text(stringResource(R.string.common_cancel))
                                }
                                Button(
                                    enabled = !isUnlocking && password.isNotEmpty(),
                                    onClick = {
                                        isUnlocking = true
                                        error = null
                                        val entered = password
                                        lifecycleScope.launch {
                                            try {
                                                val unlockGen = AutofillSessionCache.currentLockGeneration()
                                                val unlockContentVer = AutofillSessionCache.currentContentVersion()
                                                val (account, snapshotDigest, logins) = withContext(Dispatchers.IO) {
                                                    val snapshot = store.read()
                                                        ?: throw IllegalStateException("No cached vault found.")
                                                    val acct = snapshot.optString("account", "")
                                                    val digest = snapshotDigestHex(snapshot)
                                                    val parsedLogins = vaultClient.unlock(snapshot, entered).use { session ->
                                                        parseLoginsForAutofill(session.vault)
                                                    }
                                                    Triple(acct, digest, parsedLogins)
                                                }
                                                unlockedAccount = account
                                                unlockedLockGen = unlockGen
                                                unlockedContentVer = unlockContentVer
                                                unlockedSnapshotDigest = snapshotDigest
                                                val revokedIds = AutofillSessionCache.revokedItemIds(this@AutofillPromptActivity)
                                                val fillableLogins = logins
                                                    .filterNot { it.id in revokedIds }
                                                    .filter { item ->
                                                        AutofillCredentialMatcher.hasFillableValue(
                                                            item,
                                                            usernameId,
                                                            passwordId,
                                                            otpIds,
                                                        )
                                                    }
                                                allFillableLogins = fillableLogins
                                                val matched = AutofillCredentialMatcher.match(
                                                    items = fillableLogins,
                                                    webDomain = webDomain,
                                                    packageName = targetPackage,
                                                    webScheme = webScheme,
                                                )
                                                if (selectedItemId != null) {
                                                    val chosen = matched.firstOrNull { it.id == selectedItemId }
                                                    if (chosen != null) {
                                                        if (needsAppApproval && !targetPackage.isNullOrBlank()) {
                                                            AutofillCredentialMatcher.enrollNativeApp(this@AutofillPromptActivity, targetPackage)
                                                        }
                                                        completeWithSingleDataset(
                                                            item = chosen,
                                                            usernameId = usernameId,
                                                            passwordId = passwordId,
                                                            otpIds = otpIds,
                                                            expectedAccount = account,
                                                            expectedLockGen = unlockGen,
                                                            expectedContentVer = unlockContentVer,
                                                            expectedSnapshotDigest = snapshotDigest,
                                                        )
                                                    } else {
                                                        matchedItems = matched
                                                        isUnlocking = false
                                                    }
                                                } else if (matched.size == 1 && !needsAppApproval) {
                                                    completeWithSingleDataset(
                                                        item = matched.first(),
                                                        usernameId = usernameId,
                                                        passwordId = passwordId,
                                                        otpIds = otpIds,
                                                        expectedAccount = account,
                                                        expectedLockGen = unlockGen,
                                                        expectedContentVer = unlockContentVer,
                                                        expectedSnapshotDigest = snapshotDigest,
                                                    )
                                                } else {
                                                    matchedItems = matched
                                                    isUnlocking = false
                                                }
                                            } catch (e: Exception) {
                                                isUnlocking = false
                                                error = e.message?.takeIf { it.isNotBlank() }
                                                    ?: "Unable to unlock vault."
                                            }
                                        }
                                    },
                                    modifier = Modifier.weight(1f),
                                ) {
                                    Text(stringResource(if (isUnlocking) R.string.common_unlocking else R.string.common_unlock))
                                }
                            }
                        } else if (searchAllMode) {
                            OutlinedTextField(
                                value = searchQuery,
                                onValueChange = { searchQuery = it },
                                label = { Text(stringResource(R.string.autofill_search_all)) },
                                singleLine = true,
                                modifier = Modifier.fillMaxWidth(),
                            )
                            val filteredAll = remember(allFillableLogins, searchQuery) {
                                val trimmed = searchQuery.trim().lowercase()
                                if (trimmed.isEmpty()) {
                                    allFillableLogins.sortedWith(
                                        compareByDescending<VaultItemSummary> { it.favorite }
                                            .thenBy { it.name.lowercase() },
                                    )
                                } else {
                                    val tokens = trimmed.split(Regex("\\s+")).filter { it.isNotEmpty() }
                                    allFillableLogins.mapNotNull { item ->
                                        val s = scoreVaultItemMatch(
                                            item = item,
                                            tokens = tokens,
                                            fullQueryLower = trimmed,
                                            folderName = null,
                                            collectionNames = emptyList(),
                                        )
                                        if (s > 0) s to item else null
                                    }
                                        .sortedWith(
                                            compareByDescending<Pair<Int, VaultItemSummary>> { it.first }
                                                .thenBy { it.second.name.lowercase() },
                                        )
                                        .map { it.second }
                                }
                            }
                            if (filteredAll.isEmpty()) {
                                Text(
                                    text = stringResource(R.string.autofill_no_matches_query, searchQuery),
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            } else {
                                LazyColumn(
                                    modifier = Modifier.weight(1f),
                                    verticalArrangement = Arrangement.spacedBy(12.dp),
                                ) {
                                    items(filteredAll.distinctBy { it.id }, key = { it.id }) { item ->
                                        Card(
                                            onClick = {
                                                if (needsAppApproval && !targetPackage.isNullOrBlank()) {
                                                    AutofillCredentialMatcher.enrollNativeApp(this@AutofillPromptActivity, targetPackage)
                                                }
                                                completeWithSingleDataset(
                                                    item = item,
                                                    usernameId = usernameId,
                                                    passwordId = passwordId,
                                                    otpIds = otpIds,
                                                    expectedAccount = unlockedAccount,
                                                    expectedLockGen = unlockedLockGen,
                                                    expectedContentVer = unlockedContentVer,
                                                    expectedSnapshotDigest = unlockedSnapshotDigest,
                                                    liveWebDomain = webDomain,
                                                    livePackageName = targetPackage,
                                                    liveWebScheme = webScheme,
                                                )
                                            },
                                            modifier = Modifier.fillMaxWidth(),
                                        ) {
                                            Column(modifier = Modifier.padding(16.dp)) {
                                                Text(
                                                    text = item.name,
                                                    style = MaterialTheme.typography.titleMedium,
                                                    color = MaterialTheme.colorScheme.onSurface,
                                                )
                                                if (!item.reprompt && item.username.isNotBlank()) {
                                                    Text(
                                                        text = item.username,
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
                                onClick = {
                                    searchAllMode = false
                                    searchQuery = ""
                                },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(stringResource(R.string.autofill_back_to_matches))
                            }
                        } else if (choices.isEmpty()) {
                            Text(
                                text = stringResource(R.string.autofill_no_matches_target, targetLabel),
                                style = MaterialTheme.typography.bodyMedium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                            Spacer(modifier = Modifier.height(8.dp))
                            if (allFillableLogins.isNotEmpty()) {
                                Button(
                                    onClick = { searchAllMode = true },
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.autofill_search_all_count, allFillableLogins.size))
                                }
                            }
                            OutlinedButton(
                                onClick = {
                                    setResult(Activity.RESULT_CANCELED)
                                    finish()
                                },
                                modifier = Modifier.fillMaxWidth(),
                            ) {
                                Text(stringResource(R.string.common_close))
                            }
                        } else {
                            LazyColumn(
                                modifier = Modifier.weight(1f),
                                verticalArrangement = Arrangement.spacedBy(12.dp),
                            ) {
                                items(choices.distinctBy { it.id }, key = { it.id }) { item ->
                                    Card(
                                        onClick = {
                                            if (needsAppApproval && !targetPackage.isNullOrBlank()) {
                                                AutofillCredentialMatcher.enrollNativeApp(this@AutofillPromptActivity, targetPackage)
                                            }
                                            completeWithSingleDataset(
                                                item = item,
                                                usernameId = usernameId,
                                                passwordId = passwordId,
                                                otpIds = otpIds,
                                                expectedAccount = unlockedAccount,
                                                expectedLockGen = unlockedLockGen,
                                                expectedContentVer = unlockedContentVer,
                                                expectedSnapshotDigest = unlockedSnapshotDigest,
                                            )
                                        },
                                        modifier = Modifier.fillMaxWidth(),
                                    ) {
                                        Column(modifier = Modifier.padding(16.dp)) {
                                            Text(
                                                text = item.name,
                                                style = MaterialTheme.typography.titleMedium,
                                                color = MaterialTheme.colorScheme.onSurface,
                                            )
                                            if (item.username.isNotBlank()) {
                                                Text(
                                                    text = item.username,
                                                    style = MaterialTheme.typography.bodySmall,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                                )
                                            }
                                        }
                                    }
                                }
                            }
                            if (allFillableLogins.size > choices.size) {
                                OutlinedButton(
                                    onClick = { searchAllMode = true },
                                    modifier = Modifier.fillMaxWidth(),
                                ) {
                                    Text(stringResource(R.string.autofill_search_all))
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    @Suppress("DEPRECATION")
    private fun readAutofillId(extraKey: String): AutofillId? {
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent?.getParcelableExtra(extraKey, AutofillId::class.java)
            } else {
                intent?.getParcelableExtra(extraKey)
            }
        }.getOrNull()
    }

    @Suppress("DEPRECATION")
    private fun readAutofillIds(extraKey: String): List<AutofillId> {
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent?.getParcelableArrayListExtra(extraKey, AutofillId::class.java)
            } else {
                intent?.getParcelableArrayListExtra<AutofillId>(extraKey)
            }
        }.getOrNull().orEmpty()
    }

    /**
     * Completes dataset-level authentication (`Dataset.Builder.setAuthentication`)
     * by returning the selected [Dataset] directly after verifying session & deadline.
     */
    private fun snapshotDigestHex(snapshot: JSONObject): String {
        val digest = java.security.MessageDigest.getInstance("SHA-256")
            .digest(snapshot.toString().toByteArray(Charsets.UTF_8))
        return digest.joinToString("") { "%02x".format(it) }
    }

    private fun completeWithSingleDataset(
        item: VaultItemSummary,
        usernameId: AutofillId?,
        passwordId: AutofillId?,
        otpIds: List<AutofillId> = emptyList(),
        expectedAccount: String? = null,
        expectedLockGen: Long? = null,
        expectedContentVer: Long? = null,
        expectedSnapshotDigest: String? = null,
        fromLiveSession: Boolean = false,
        liveWebDomain: String? = null,
        livePackageName: String? = null,
        liveWebScheme: String? = null,
    ) {
        if (fromLiveSession) {
            // Live unlocked session fill (including keyfile vaults with no disk snapshot):
            // verify the item is still present in the non-expired live session cache with matching
            // credentials and URI rules, and still matches the requester origin/app.
            val revokedIds = AutofillSessionCache.revokedItemIds(this)
            val liveItem = AutofillSessionCache.snapshot()
                .filterNot { it.id in revokedIds }
                .firstOrNull { it.id == item.id }
            val stillMatches = liveItem != null &&
                liveItem.username == item.username &&
                liveItem.password == item.password &&
                liveItem.totpSecret == item.totpSecret &&
                liveItem.uris == item.uris &&
                liveItem.uriRules == item.uriRules &&
                AutofillCredentialMatcher.match(
                    items = listOf(liveItem),
                    webDomain = liveWebDomain,
                    packageName = livePackageName,
                    webScheme = liveWebScheme,
                ).isNotEmpty()
            if (!stillMatches) {
                setResult(Activity.RESULT_CANCELED)
                finish()
                return
            }
        } else {
            // Password-authenticated chooser fill: verify no lock/sign-out, live refresh/mutation,
            // account swap, or sync snapshot update occurred.
            val currentSnapshot = try {
                VaultStore(this).read()
            } catch (_: Exception) {
                null
            }
            val lockChanged = expectedLockGen != null &&
                AutofillSessionCache.currentLockGeneration() != expectedLockGen
            val contentChanged = expectedContentVer != null &&
                AutofillSessionCache.currentContentVersion() != expectedContentVer
            val snapshotChanged = expectedSnapshotDigest != null &&
                (currentSnapshot == null || snapshotDigestHex(currentSnapshot) != expectedSnapshotDigest)
            val itemRevoked = item.id in AutofillSessionCache.revokedItemIds(this)
            val hasUnverifiableRestriction = !liveWebDomain.isNullOrBlank() &&
                item.uriRules.any { rule ->
                    rule.matchType == 1 || rule.matchType == 2 || rule.matchType == 3 || rule.matchType == 4 || rule.matchType == 5
                } &&
                AutofillCredentialMatcher.match(
                    items = listOf(item),
                    webDomain = liveWebDomain,
                    packageName = livePackageName,
                    webScheme = liveWebScheme,
                ).isEmpty()
            if (itemRevoked ||
                lockChanged ||
                contentChanged ||
                snapshotChanged ||
                currentSnapshot == null ||
                hasUnverifiableRestriction ||
                (expectedAccount != null && currentSnapshot.optString("account", "") != expectedAccount)
            ) {
                setResult(Activity.RESULT_CANCELED)
                finish()
                return
            }
        }
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            val label = if (item.username.isNotBlank()) "${item.name} (${item.username})" else item.name
            setTextViewText(android.R.id.text1, label)
        }
        @Suppress("DEPRECATION")
        val builder = Dataset.Builder(presentation)
        var addedField = false
        var filledLogin = false
        if (usernameId != null && item.username.isNotBlank()) {
            builder.setValue(usernameId, AutofillValue.forText(item.username))
            addedField = true
            filledLogin = true
        }
        if (passwordId != null && item.password.isNotEmpty()) {
            builder.setValue(passwordId, AutofillValue.forText(item.password))
            addedField = true
            filledLogin = true
        }
        val otpValues = AutofillOtpFill.values(item.totpSecret, otpIds.size)
        if (otpValues != null && otpValues.size == otpIds.size) {
            otpIds.zip(otpValues).forEach { (id, value) ->
                builder.setValue(id, AutofillValue.forText(value))
            }
            addedField = true
        }
        if (filledLogin) {
            copyLoginTotp(item)
        }
        if (!addedField) {
            setResult(Activity.RESULT_CANCELED)
            finish()
            return
        }
        val reply = Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, builder.build()).apply {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT_EPHEMERAL_DATASET, true)
            }
        }
        setResult(Activity.RESULT_OK, reply)
        finish()
    }

    /**
     * Copies the live TOTP when a login (username or password) is filled.
     * [ClipboardAutoClearManager] marks the clip with [android.content.ClipDescription.EXTRA_IS_SENSITIVE].
     */
    private fun copyLoginTotp(item: VaultItemSummary) {
        val code = AutofillOtpFill.codeForLoginClipboard(item.totpSecret) ?: return
        val clearSec = getSharedPreferences("claviger_prefs", Context.MODE_PRIVATE)
            .getInt(
                VaultViewModel.PREF_CLIPBOARD_CLEAR_SEC,
                VaultViewModel.DEFAULT_CLIPBOARD_CLEAR_SEC,
            )
        ClipboardAutoClearManager.getInstance(applicationContext)
            .copySensitive("TOTP", code, clearSec)
    }

    private fun parseLoginsForAutofill(vault: JSONObject?): List<VaultItemSummary> {
        return AutofillLoginParser.parse(vault)
    }
}

internal object AutofillLoginParser {
    fun parse(vault: JSONObject?): List<VaultItemSummary> {
        val rawItems = vault?.optJSONArray("items") ?: return emptyList()
        val result = ArrayList<VaultItemSummary>()
        for (i in 0 until rawItems.length()) {
            val obj = rawItems.optJSONObject(i) ?: continue
            if (obj.optBoolean("reprompt", false)) continue
            val id = obj.optString("id").takeIf { it.isNotBlank() } ?: continue
            val kindStr = obj.optString("kind").lowercase()
            val isLogin = kindStr == "login" || (kindStr.isEmpty() && obj.optInt("type", 1) == 1)
            if (!isLogin) continue
            var username = ""
            var password = ""
            var totpSecret: String? = null
            val uris = mutableListOf<String>()
            val uriRules = mutableListOf<VaultUriRule>()
            val fields = obj.optJSONArray("fields")
            if (fields != null) {
                for (j in 0 until fields.length()) {
                    val f = fields.optJSONObject(j) ?: continue
                    val fieldIdLower = f.optString("id").lowercase()
                    when {
                        fieldIdLower == "username" -> username = f.optString("value", "")
                        fieldIdLower == "password" -> password = f.optString("value", "")
                        fieldIdLower == "totp" -> {
                            val value = f.optString("value", "")
                            if (value.isNotBlank()) totpSecret = value
                        }
                        fieldIdLower == "uri" || fieldIdLower == "url" ||
                            fieldIdLower.startsWith("uri-") || fieldIdLower.startsWith("url-") -> {
                            val v = f.optString("value", "").trim()
                            if (v.isNotBlank() && v !in uris) uris.add(v)
                        }
                    }
                }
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
            if (totpSecret.isNullOrBlank()) {
                val topLevel = obj.optString("totp", "")
                if (topLevel.isNotBlank()) totpSecret = topLevel
            }
            if (username.isNotBlank() || password.isNotEmpty() || !totpSecret.isNullOrBlank()) {
                result.add(
                    VaultItemSummary(
                        id = id,
                        name = obj.optString("name").ifBlank { "Untitled" },
                        subtitle = username,
                        kind = VaultCategory.Logins,
                        username = username,
                        password = password,
                        uri = uris.firstOrNull().orEmpty(),
                        uris = uris,
                        uriRules = uriRules,
                        totpSecret = totpSecret,
                        hasTotp = !totpSecret.isNullOrBlank(),
                    ),
                )
            }
        }
        return result
    }
}
