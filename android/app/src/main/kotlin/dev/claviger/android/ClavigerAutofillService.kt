package dev.claviger.android

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.os.CancellationSignal
import android.os.SystemClock
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import java.net.URI
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger

/**
 * In-memory cache of unlocked login items available to [ClavigerAutofillService].
 * Automatically wiped whenever the vault locks, signs out, or its background deadline expires.
 */
internal object AutofillSessionCache {
    @Volatile
    private var cachedLogins: List<VaultItemSummary> = emptyList()

    @Volatile
    private var expiresAtElapsedMs: Long? = null

    @Volatile
    private var expired: Boolean = false

    @Volatile
    private var lockGeneration: Long = 0L

    @Volatile
    private var contentVersion: Long = 0L

    fun currentLockGeneration(): Long = lockGeneration

    fun currentContentVersion(): Long = contentVersion

    /**
     * Resets cache for a fresh authorized unlock, clearing any latched expiry state.
     */
    @Synchronized
    fun resetForFreshUnlock(items: List<VaultItemSummary>) {
        lockGeneration += 1L
        expired = false
        expiresAtElapsedMs = null
        update(items)
    }

    /**
     * Updates cached unlocked logins WITHOUT erasing an active background auto-lock deadline
     * or clearing a latched expiry state.
     */
    @Synchronized
    fun update(items: List<VaultItemSummary>) {
        if (expired) return
        contentVersion += 1L
        cachedLogins = items.filter {
            it.kind == VaultCategory.Logins &&
                !it.reprompt &&
                it.lifecycleState == "active" &&
                (it.username.isNotBlank() || it.password.isNotEmpty())
        }
    }

    /**
     * Atomically updates cached logins only if no lock/sign-out/re-unlock occurred since [expectedLockGen].
     * Returns the resulting contentVersion if applied, or null if rejected.
     */
    @Synchronized
    fun updateIfLockGenerationMatches(expectedLockGen: Long, items: List<VaultItemSummary>): Long? {
        if (lockGeneration != expectedLockGen || expired) return null
        update(items)
        return contentVersion
    }

    private const val REVOKED_PREFS = "claviger_autofill_revoked_v1"
    private const val REVOKED_IDS_KEY = "revoked_item_ids"

    /**
     * Immediately removes a single item (e.g., before/after archive/trash) and persists its ID
     * so stale disk snapshots cannot offer it until a fresh snapshot is persisted.
     */
    @Synchronized
    fun recordRevokedItem(context: Context, itemId: String) {
        contentVersion += 1L
        cachedLogins = cachedLogins.filterNot { it.id == itemId }
        val prefs = context.applicationContext.getSharedPreferences(REVOKED_PREFS, Context.MODE_PRIVATE)
        val existing = prefs.getStringSet(REVOKED_IDS_KEY, emptySet())?.toMutableSet() ?: mutableSetOf()
        existing.add(itemId)
        prefs.edit().putStringSet(REVOKED_IDS_KEY, existing).commit()
    }

    @Synchronized
    fun clearRevokedItems(context: Context) {
        val prefs = context.applicationContext.getSharedPreferences(REVOKED_PREFS, Context.MODE_PRIVATE)
        if (!prefs.getStringSet(REVOKED_IDS_KEY, emptySet()).isNullOrEmpty()) {
            prefs.edit().remove(REVOKED_IDS_KEY).commit()
        }
    }

    @Synchronized
    fun revokedItemIds(context: Context): Set<String> {
        val prefs = context.applicationContext.getSharedPreferences(REVOKED_PREFS, Context.MODE_PRIVATE)
        return prefs.getStringSet(REVOKED_IDS_KEY, emptySet())?.toSet() ?: emptySet()
    }

    /**
     * Immediately removes a single item (e.g., after server-confirmed archive/trash) and bumps contentVersion.
     */
    @Synchronized
    fun removeItem(itemId: String) {
        contentVersion += 1L
        cachedLogins = cachedLogins.filterNot { it.id == itemId }
    }

    @Synchronized
    fun setBackgroundDeadline(deadlineElapsedMs: Long?) {
        if (expired && deadlineElapsedMs == null) return
        expiresAtElapsedMs = deadlineElapsedMs
    }

    @Synchronized
    fun clear() {
        lockGeneration += 1L
        contentVersion += 1L
        cachedLogins = emptyList()
        expiresAtElapsedMs = null
        expired = false
    }

    @Synchronized
    fun snapshot(nowElapsedMs: Long = defaultElapsedMs()): List<VaultItemSummary> {
        if (expired) return emptyList()
        val deadline = expiresAtElapsedMs
        if (deadline != null && nowElapsedMs >= deadline) {
            expired = true
            cachedLogins = emptyList()
            expiresAtElapsedMs = null
            return emptyList()
        }
        return cachedLogins
    }

    private fun defaultElapsedMs(): Long = try {
        SystemClock.elapsedRealtime()
    } catch (_: Throwable) {
        System.nanoTime() / 1_000_000L
    }
}

internal data class AutofillParsedFields(
    val usernameId: AutofillId?,
    val passwordId: AutofillId?,
    val webDomain: String?,
    val packageName: String?,
    val webScheme: String? = null,
) {
    val hasFillableFields: Boolean
        get() = usernameId != null || passwordId != null

    val allIds: Array<AutofillId>
        get() = listOfNotNull(usernameId, passwordId).toTypedArray()
}

internal object AutofillCredentialMatcher {
    /**
     * Known Android browser packages mapped to their official SHA-256 signing certificate digests
     * (lowercase hex without colons). On Android runtime, both package name AND signing certificate
     * are verified before trusting AssistStructure `webDomain`.
     */
    private val TRUSTED_BROWSER_SIGNING_DIGESTS: Map<String, Set<String>> = mapOf(
        // Google Chrome (Stable, Beta, Dev, Canary)
        "com.android.chrome" to setOf(
            "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83",
        ),
        "com.chrome.beta" to setOf(
            "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83",
        ),
        "com.chrome.dev" to setOf(
            "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83",
        ),
        "com.chrome.canary" to setOf(
            "f0fd6c5b410f25cb25c3b53346c8972fae30f8ee7411df910480ad6b2d60db83",
        ),
        // Mozilla Firefox
        "org.mozilla.firefox" to setOf(
            "a78b62a5165b4494b2fead9e76a280d22d937fee6251aece599446b2ea319b04",
        ),
        "org.mozilla.firefox_beta" to setOf(
            "a78b62a5165b4494b2fead9e76a280d22d937fee6251aece599446b2ea319b04",
        ),
        "org.mozilla.fenix" to setOf(
            "5004779088e7f988d5bc5cc5f8798febf4f8cd084a1b2a46efd4c8ee4aeaf211",
        ),
        // Microsoft Edge
        "com.microsoft.emmx" to setOf(
            "edd7a55b7054f3414275b563720d174c31029356e250865571216c55b0b6e49c",
        ),
        // Brave Browser
        "com.brave.browser" to setOf(
            "9c2db70513515fdbfbbc585b3edf3d7123d4dc67c94ffd306361c1d79bbf18ac",
        ),
        // Samsung Internet
        "com.sec.android.app.sbrowser" to setOf(
            "34df0e7a9f1cf1892e45c056b4973cd81ccf148a4050d11aea4ac5a65f900a42",
        ),
        // DuckDuckGo
        "com.duckduckgo.mobile.android" to setOf(
            "bb7bb31c573c46a1da7fc5c528a6acf432108456feec50810c7f33694eb3d2d4",
        ),
        // Vivaldi
        "com.vivaldi.browser" to setOf(
            "e8a78544655ba8c09817f732768f5689b1662ec4b2bc5a0bc0ec138d33ca3d1e",
        ),
        // Opera
        "com.opera.browser" to setOf(
            "698856301b924903f4448e910f7f29e044d63268295c812282a9923508e3d424",
        ),
    )

    fun isTrustedBrowserPackage(packageName: String?): Boolean {
        val normalized = packageName?.trim()?.lowercase(Locale.ROOT) ?: return false
        return normalized in TRUSTED_BROWSER_SIGNING_DIGESTS
    }

    /**
     * Verifies BOTH the package name AND its installed signing certificate SHA-256 digest
     * before trusting `webDomain` from a browser AssistStructure.
     */
    fun isVerifiedBrowser(context: Context, packageName: String?): Boolean {
        val normalized = packageName?.trim()?.lowercase(Locale.ROOT) ?: return false
        val expectedDigests = TRUSTED_BROWSER_SIGNING_DIGESTS[normalized] ?: return false
        val installedDigests = readPackageSigningDigests(context, normalized)
        return installedDigests.any { it in expectedDigests }
    }

    private const val APP_PINS_PREFS_V2 = "claviger_autofill_app_pins_v2"

    /**
     * Returns true ONLY if `packageName` has an explicitly user-approved signing certificate pin (v2)
     * that matches its currently installed signing certificate SHA-256 digest(s).
     * Never auto-enrolls silently and ignores any legacy unapproved v1 pins.
     */
    fun isVerifiedNativeApp(context: Context, packageName: String?): Boolean {
        val normalized = packageName?.trim()?.lowercase(Locale.ROOT) ?: return false
        val digests = readPackageSigningDigests(context, normalized)
        if (digests.isEmpty()) return false
        val currentPin = digests.sorted().joinToString(",")
        val prefs = context.getSharedPreferences(APP_PINS_PREFS_V2, Context.MODE_PRIVATE)
        val existingPin = prefs.getString(normalized, null) ?: return false
        return existingPin == currentPin
    }

    /**
     * Explicitly enrolls/pins a native app's current signing certificate SHA-256 digest(s)
     * after the user confirms first-use approval in [AutofillPromptActivity].
     */
    fun enrollNativeApp(context: Context, packageName: String?): Boolean {
        val normalized = packageName?.trim()?.lowercase(Locale.ROOT) ?: return false
        val digests = readPackageSigningDigests(context, normalized)
        if (digests.isEmpty()) return false
        val currentPin = digests.sorted().joinToString(",")
        val prefs = context.getSharedPreferences(APP_PINS_PREFS_V2, Context.MODE_PRIVATE)
        prefs.edit().putString(normalized, currentPin).apply()
        return true
    }

    fun hasReadableSigningCert(context: Context, packageName: String?): Boolean {
        val normalized = packageName?.trim()?.lowercase(Locale.ROOT) ?: return false
        return readPackageSigningDigests(context, normalized).isNotEmpty()
    }

    private fun readPackageSigningDigests(context: Context, packageName: String): Set<String> {
        return runCatching {
            val pm = context.packageManager
            val signatures = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val info = pm.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
                val signingInfo = info.signingInfo ?: return emptySet()
                if (signingInfo.hasMultipleSigners()) {
                    signingInfo.apkContentsSigners
                } else {
                    signingInfo.signingCertificateHistory
                }
            } else {
                @Suppress("DEPRECATION")
                pm.getPackageInfo(packageName, PackageManager.GET_SIGNATURES).signatures
            } ?: return emptySet()

            signatures.map { sig ->
                MessageDigest.getInstance("SHA-256")
                    .digest(sig.toByteArray())
                    .joinToString("") { "%02x".format(it) }
            }.toSet()
        }.getOrDefault(emptySet())
    }

    fun match(
        items: List<VaultItemSummary>,
        webDomain: String?,
        packageName: String?,
        webScheme: String? = null,
    ): List<VaultItemSummary> {
        val normalizedPkg = packageName?.trim()?.lowercase(Locale.ROOT)?.takeIf { it.isNotEmpty() }
        val normalizedScheme = webScheme?.trim()?.lowercase(Locale.ROOT)?.takeIf { it.isNotEmpty() }
        val isWebRequest = !webDomain.isNullOrBlank() || normalizedScheme != null
        // If this is a web request, NEVER fall back to native-app (androidapp://) matching when
        // the browser or scheme cannot be verified.
        val trustedDomain = if (
            isWebRequest &&
            (normalizedPkg == null || isTrustedBrowserPackage(normalizedPkg)) &&
            (normalizedScheme == "https" || normalizedScheme == "http")
        ) {
            normalizeDomain(webDomain)
        } else {
            null
        }
        if (isWebRequest && trustedDomain == null) return emptyList()
        if (!isWebRequest && normalizedPkg == null) return emptyList()

        return items.filter { item ->
            if (item.kind != VaultCategory.Logins || item.reprompt || item.lifecycleState != "active") {
                return@filter false
            }
            val rules: List<VaultUriRule> = if (item.uriRules.isNotEmpty()) {
                item.uriRules
            } else {
                buildList {
                    if (item.uri.isNotBlank()) add(VaultUriRule(item.uri, null))
                    for (u in item.uris) {
                        if (u.isNotBlank() && u != item.uri) add(VaultUriRule(u, null))
                    }
                }
            }
            rules.any { rule ->
                matchesUriRule(rule, trustedDomain, normalizedPkg, normalizedScheme)
            }
        }
    }

    fun hasFillableValue(
        item: VaultItemSummary,
        usernameId: AutofillId?,
        passwordId: AutofillId?,
    ): Boolean {
        val canFillUser = usernameId != null && item.username.isNotBlank()
        val canFillPass = passwordId != null && item.password.isNotEmpty()
        return canFillUser || canFillPass
    }

    private fun matchesUriRule(
        rule: VaultUriRule,
        targetDomain: String?,
        targetPackage: String?,
        targetScheme: String?,
    ): Boolean {
        // Respect Bitwarden URI match restrictions:
        // 5 = Never -> never autofill
        // 2 (StartsWith), 3 (Exact), 4 (Regex) -> fail closed for web when only host+scheme (no full path) is available
        if (rule.matchType == 5) return false
        val trimmed = rule.uri.trim()
        val lower = trimmed.lowercase(Locale.ROOT)
        // Web and native-app matching are mutually exclusive: never offer a browser's
        // androidapp:// credential to web content inside that browser.
        if (targetDomain == null && targetPackage != null && lower == "androidapp://$targetPackage") {
            return true
        }
        // Bitwarden URI match rules:
        // 5 = Never -> never autofill
        // 1 = Host -> requires verifying both host AND port; AssistStructure omits target port, so fail closed
        // 2 (StartsWith), 3 (Exact), 4 (Regex) -> fail closed without full URL
        // null (Default) or 0 (BaseDomain) -> match verified host + scheme without explicit port
        if (rule.matchType != null && rule.matchType != 0) {
            return false
        }
        if (targetDomain == null) return false
        val uriHost = extractHost(trimmed) ?: return false
        if (uriHost != targetDomain) return false
        // Fail closed if the stored URI specifies ANY explicit port (even :443 or :80),
        // because Android AssistStructure does not expose the target page port.
        val storedScheme = extractScheme(trimmed)
        if (extractExplicitPort(trimmed) != null) {
            return false
        }
        // Never offer an HTTPS (or scheme-less default-HTTPS) credential unless targetScheme is verified "https".
        if (targetScheme == "http") {
            return storedScheme == "http"
        }
        if (targetScheme == "https") {
            return storedScheme == "https" || storedScheme == "http"
        }
        return false
    }

    internal fun extractExplicitPort(rawUri: String): Int? {
        val lower = rawUri.lowercase(Locale.ROOT)
        if (lower.startsWith("androidapp://")) return null
        val candidate = if (rawUri.contains("://")) rawUri else "https://$rawUri"
        val port = runCatching { URI(candidate).port }.getOrDefault(-1)
        // URI.port returns -1 when absent; >= 0 catches explicit ports including :0.
        return port.takeIf { it >= 0 }
    }

    internal fun extractScheme(rawUri: String): String {
        val lower = rawUri.trim().lowercase(Locale.ROOT)
        val idx = lower.indexOf("://")
        return if (idx > 0) lower.substring(0, idx) else "https"
    }

    internal fun normalizeDomain(raw: String?): String? {
        // Exact lowercased hostname (do NOT strip www., honoring Bitwarden Host rule strictly).
        val cleaned = raw?.trim()?.lowercase(Locale.ROOT)?.trimEnd('.')
        return cleaned?.takeIf { it.isNotEmpty() }
    }

    internal fun extractHost(rawUri: String): String? {
        val lower = rawUri.lowercase(Locale.ROOT)
        if (lower.startsWith("androidapp://")) return null
        val candidate = if (rawUri.contains("://")) rawUri else "https://$rawUri"
        val host = runCatching { URI(candidate).host }.getOrNull()
        return normalizeDomain(host)
    }
}

internal object AutofillStructureParser {
    internal const val MAX_TRAVERSE_DEPTH = 40
    internal const val MAX_AUTOFILL_MATCHES = 20
    private val USERNAME_KEYWORDS = listOf("username", "user_name", "userid", "email", "identifier")
    private val PASSWORD_KEYWORDS = listOf("password", "passwd", "pwd")

    private data class CandidateField(
        val id: AutofillId,
        val isPassword: Boolean,
        val isFocused: Boolean,
        val documentDomain: String?,
        val documentScheme: String?,
    )

    fun parse(structure: AssistStructure): AutofillParsedFields {
        val packageName = structure.activityComponent?.packageName
        val candidates = ArrayList<CandidateField>()

        fun traverse(node: AssistStructure.ViewNode?, inheritedDomain: String?, inheritedScheme: String?, depth: Int = 0) {
            if (node == null || depth > MAX_TRAVERSE_DEPTH) return
            val ownDomain = node.webDomain?.trim()?.takeIf { it.isNotEmpty() }
            val rawScheme = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) node.webScheme else null
            val ownScheme = rawScheme?.trim()?.lowercase(Locale.ROOT)?.takeIf { it.isNotEmpty() }
            // Treat EITHER explicit webDomain OR explicit webScheme as a document boundary,
            // inheriting host and scheme strictly as a pair (never mixing an ancestor's host with a child's scheme or vice versa).
            val hasOwnOrigin = ownDomain != null || ownScheme != null
            val nodeDomain = if (hasOwnOrigin) ownDomain else inheritedDomain
            val nodeScheme = if (hasOwnOrigin) ownScheme else inheritedScheme
            val autofillId = node.autofillId
            // Only consider actual text-autofillable input views (skip buttons, titles, labels).
            if (autofillId != null && node.autofillType == View.AUTOFILL_TYPE_TEXT) {
                val hints = node.autofillHints?.map { it.lowercase(Locale.ROOT) }.orEmpty()
                val idEntry = node.idEntry?.lowercase(Locale.ROOT).orEmpty()
                val hintText = node.hint?.lowercase(Locale.ROOT).orEmpty()
                val inputType = node.inputType
                val inputClass = inputType and InputType.TYPE_MASK_CLASS
                val variation = inputType and InputType.TYPE_MASK_VARIATION

                val isTextClass = inputClass == InputType.TYPE_CLASS_TEXT
                val isNumberClass = inputClass == InputType.TYPE_CLASS_NUMBER
                val isUriInput = isTextClass && variation == InputType.TYPE_TEXT_VARIATION_URI

                val isPasswordInput = (isTextClass && (
                    variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                        variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                        variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                    )) || (isNumberClass && variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD)

                val isPassword = !isUriInput && (
                    hints.any { it == View.AUTOFILL_HINT_PASSWORD || it.contains("password") } ||
                        isPasswordInput ||
                        PASSWORD_KEYWORDS.any { idEntry.contains(it) || hintText.contains(it) }
                    )

                val isEmailInput = isTextClass && (
                    variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                        variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS
                    )

                val isUsername = !isPassword && !isUriInput && (
                    hints.any {
                        it == View.AUTOFILL_HINT_USERNAME ||
                            it == View.AUTOFILL_HINT_EMAIL_ADDRESS ||
                            it.contains("user") ||
                            it.contains("email")
                    } ||
                        isEmailInput ||
                        USERNAME_KEYWORDS.any { idEntry.contains(it) || hintText.contains(it) }
                    )

                if (isPassword) {
                    candidates.add(CandidateField(autofillId, isPassword = true, isFocused = node.isFocused, documentDomain = nodeDomain, documentScheme = nodeScheme))
                } else if (isUsername) {
                    candidates.add(CandidateField(autofillId, isPassword = false, isFocused = node.isFocused, documentDomain = nodeDomain, documentScheme = nodeScheme))
                }
            }
            for (i in 0 until node.childCount) {
                traverse(node.getChildAt(i), nodeDomain, nodeScheme, depth + 1)
            }
        }

        for (i in 0 until structure.windowNodeCount) {
            traverse(structure.getWindowNodeAt(i).rootViewNode, null, null)
        }

        if (candidates.isEmpty()) {
            return AutofillParsedFields(null, null, null, packageName, null)
        }

        val focusedCandidate = candidates.firstOrNull { it.isFocused }
        val selectedDomain: String? = if (focusedCandidate != null) {
            focusedCandidate.documentDomain
        } else {
            val distinctDomains = candidates.mapNotNull { it.documentDomain?.lowercase(Locale.ROOT) }.distinct()
            if (distinctDomains.size > 1) {
                return AutofillParsedFields(null, null, null, packageName, null)
            }
            candidates.firstNotNullOfOrNull { it.documentDomain }
        }
        val distinctSchemes = if (focusedCandidate != null) {
            listOfNotNull(focusedCandidate.documentScheme)
        } else {
            candidates
                .filter { candidate ->
                    if (selectedDomain == null) candidate.documentDomain == null
                    else candidate.documentDomain.equals(selectedDomain, ignoreCase = true)
                }
                .mapNotNull { it.documentScheme?.lowercase(Locale.ROOT) }
                .distinct()
        }
        if (focusedCandidate == null && distinctSchemes.size > 1) {
            return AutofillParsedFields(null, null, null, packageName, null)
        }
        val selectedScheme: String? = focusedCandidate?.documentScheme
            ?: distinctSchemes.firstOrNull()

        val scopedCandidates = candidates.filter { candidate ->
            val domainMatches = if (selectedDomain == null) {
                candidate.documentDomain == null
            } else {
                candidate.documentDomain.equals(selectedDomain, ignoreCase = true)
            }
            val schemeMatches = if (selectedScheme == null) {
                candidate.documentScheme == null
            } else {
                candidate.documentScheme.equals(selectedScheme, ignoreCase = true)
            }
            domainMatches && schemeMatches
        }

        val passwordId = scopedCandidates.firstOrNull { it.isPassword && it.isFocused }?.id
            ?: scopedCandidates.firstOrNull { it.isPassword }?.id
        val usernameId = scopedCandidates.firstOrNull { !it.isPassword && it.isFocused }?.id
            ?: scopedCandidates.firstOrNull { !it.isPassword }?.id

        return AutofillParsedFields(
            usernameId = usernameId,
            passwordId = passwordId,
            webDomain = selectedDomain,
            packageName = packageName,
            webScheme = selectedScheme,
        )
    }
}

class ClavigerAutofillService : AutofillService() {
    companion object {
        private val requestCounter = AtomicInteger(100)
        const val EXTRA_USERNAME_ID = "dev.claviger.android.autofill.USERNAME_ID"
        const val EXTRA_PASSWORD_ID = "dev.claviger.android.autofill.PASSWORD_ID"
        const val EXTRA_WEB_DOMAIN = "dev.claviger.android.autofill.WEB_DOMAIN"
        const val EXTRA_WEB_SCHEME = "dev.claviger.android.autofill.WEB_SCHEME"
        const val EXTRA_PACKAGE_NAME = "dev.claviger.android.autofill.PACKAGE_NAME"
        const val EXTRA_SELECTED_ITEM_ID = "dev.claviger.android.autofill.SELECTED_ITEM_ID"
        const val EXTRA_NEEDS_APP_APPROVAL = "dev.claviger.android.autofill.NEEDS_APP_APPROVAL"
    }

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        if (cancellationSignal.isCanceled) {
            callback.onSuccess(null)
            return
        }
        // Require API 31+ (Android 12+) where EXTRA_AUTHENTICATION_RESULT_EPHEMERAL_DATASET is
        // supported so Android cannot reuse plaintext autofill credentials after Claviger locks.
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            callback.onSuccess(null)
            return
        }
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }
        val parsed = AutofillStructureParser.parse(structure)
        if (!parsed.hasFillableFields) {
            callback.onSuccess(null)
            return
        }
        // Preserve web vs native-app classification independently of origin verification:
        // any request with webDomain OR webScheme is a web request and must NEVER fall back to native-app credentials.
        val isWebRequest = !parsed.webDomain.isNullOrBlank() || !parsed.webScheme.isNullOrBlank()
        val verifiedWebDomain = if (isWebRequest &&
            AutofillCredentialMatcher.isVerifiedBrowser(this, parsed.packageName) &&
            (parsed.webScheme == "https" || parsed.webScheme == "http")
        ) {
            parsed.webDomain
        } else {
            null
        }
        if (isWebRequest && verifiedWebDomain == null) {
            callback.onSuccess(null)
            return
        }
        val verifiedNativeApp = !isWebRequest &&
            parsed.packageName != null &&
            AutofillCredentialMatcher.isVerifiedNativeApp(this, parsed.packageName)
        val unapprovedNativeApp = !isWebRequest &&
            !verifiedNativeApp &&
            parsed.packageName != null &&
            AutofillCredentialMatcher.hasReadableSigningCert(this, parsed.packageName)
        val verifiedPackage = if (verifiedWebDomain != null || verifiedNativeApp) {
            parsed.packageName
        } else {
            null
        }
        if (verifiedWebDomain == null && verifiedPackage == null && !unapprovedNativeApp) {
            callback.onSuccess(null)
            return
        }

        val responseBuilder = FillResponse.Builder()
        val revokedIds = AutofillSessionCache.revokedItemIds(this)
        val cachedSnapshot = AutofillSessionCache.snapshot().filterNot { it.id in revokedIds }
        // Only offer cached suggestions automatically for verified browsers or already-enrolled native apps.
        val cachedMatches = if (unapprovedNativeApp) {
            emptyList()
        } else {
            AutofillCredentialMatcher.match(
                items = cachedSnapshot,
                webDomain = verifiedWebDomain,
                packageName = verifiedPackage,
                webScheme = parsed.webScheme,
            ).filter { item ->
                AutofillCredentialMatcher.hasFillableValue(item, parsed.usernameId, parsed.passwordId)
            }
        }

        if (cachedMatches.isNotEmpty()) {
            // Use dataset-level authentication so plaintext passwords are NEVER handed to the
            // Android Autofill framework ahead of user selection; selection re-verifies the live
            // session and deadline inside AutofillPromptActivity.
            var addedCount = 0
            for (item in cachedMatches.take(AutofillStructureParser.MAX_AUTOFILL_MATCHES)) {
                val dataset = buildGuardedDataset(
                    item = item,
                    usernameId = parsed.usernameId,
                    passwordId = parsed.passwordId,
                    webDomain = verifiedWebDomain,
                    webScheme = parsed.webScheme,
                    targetPackage = verifiedPackage,
                )
                if (dataset != null) {
                    responseBuilder.addDataset(dataset)
                    addedCount += 1
                }
            }
            if (addedCount > 0) {
                runCatching {
                    callback.onSuccess(responseBuilder.build())
                }.onFailure {
                    callback.onSuccess(null)
                }
                return
            }
        }

        if (!unapprovedNativeApp && (cachedSnapshot.isNotEmpty() || !VaultStore(this).hasSnapshot())) {
            callback.onSuccess(null)
            return
        }
        if (unapprovedNativeApp && !VaultStore(this).hasSnapshot()) {
            callback.onSuccess(null)
            return
        }

        val promptPackage = verifiedPackage ?: if (unapprovedNativeApp) parsed.packageName else null
        val authIntent = Intent(this, AutofillPromptActivity::class.java).apply {
            parsed.usernameId?.let { putExtra(EXTRA_USERNAME_ID, it) }
            parsed.passwordId?.let { putExtra(EXTRA_PASSWORD_ID, it) }
            verifiedWebDomain?.let { putExtra(EXTRA_WEB_DOMAIN, it) }
            parsed.webScheme?.let { putExtra(EXTRA_WEB_SCHEME, it) }
            promptPackage?.let { putExtra(EXTRA_PACKAGE_NAME, it) }
            if (unapprovedNativeApp) putExtra(EXTRA_NEEDS_APP_APPROVAL, true)
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            requestCounter.incrementAndGet(),
            authIntent,
            PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_MUTABLE,
        )
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            val target = verifiedWebDomain?.takeIf { it.isNotBlank() }
                ?: parsed.packageName?.takeIf { it.isNotBlank() }
                ?: "this app"
            setTextViewText(android.R.id.text1, "Unlock Claviger for $target")
        }
        // Use dataset-level authentication even when locked so AutofillPromptActivity always returns
        // a standalone ephemeral Dataset (never a cached plaintext FillResponse).
        @Suppress("DEPRECATION")
        val unlockDatasetBuilder = Dataset.Builder(presentation)
        unlockDatasetBuilder.setAuthentication(pendingIntent.intentSender)
        parsed.usernameId?.let { unlockDatasetBuilder.setValue(it, null) }
        parsed.passwordId?.let { unlockDatasetBuilder.setValue(it, null) }
        responseBuilder.addDataset(unlockDatasetBuilder.build())
        callback.onSuccess(responseBuilder.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        callback.onSuccess()
    }

    private fun buildGuardedDataset(
        item: VaultItemSummary,
        usernameId: AutofillId?,
        passwordId: AutofillId?,
        webDomain: String?,
        webScheme: String?,
        targetPackage: String?,
    ): Dataset? {
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            val label = if (item.username.isNotBlank()) "${item.name} (${item.username})" else item.name
            setTextViewText(android.R.id.text1, label)
        }
        val authIntent = Intent(this, AutofillPromptActivity::class.java).apply {
            usernameId?.let { putExtra(EXTRA_USERNAME_ID, it) }
            passwordId?.let { putExtra(EXTRA_PASSWORD_ID, it) }
            webDomain?.let { putExtra(EXTRA_WEB_DOMAIN, it) }
            webScheme?.let { putExtra(EXTRA_WEB_SCHEME, it) }
            targetPackage?.let { putExtra(EXTRA_PACKAGE_NAME, it) }
            putExtra(EXTRA_SELECTED_ITEM_ID, item.id)
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            requestCounter.incrementAndGet(),
            authIntent,
            PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_MUTABLE,
        )
        @Suppress("DEPRECATION")
        val builder = Dataset.Builder(presentation)
        builder.setAuthentication(pendingIntent.intentSender)
        var addedAny = false
        if (usernameId != null && item.username.isNotBlank()) {
            builder.setValue(usernameId, null)
            addedAny = true
        }
        if (passwordId != null && item.password.isNotEmpty()) {
            builder.setValue(passwordId, null)
            addedAny = true
        }
        return if (addedAny) builder.build() else null
    }
}
