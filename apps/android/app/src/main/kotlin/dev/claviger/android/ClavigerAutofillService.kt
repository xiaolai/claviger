package dev.claviger.android

import android.annotation.SuppressLint
import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.graphics.drawable.Icon
import android.os.Build
import android.os.CancellationSignal
import android.os.SystemClock
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.Presentations
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.view.inputmethod.InlineSuggestionsRequest
import android.widget.RemoteViews
import android.widget.inline.InlinePresentationSpec
import androidx.annotation.RequiresApi
import androidx.autofill.inline.v1.InlineSuggestionUi
import java.net.URI
import java.security.MessageDigest
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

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
                (it.username.isNotBlank() || it.password.isNotEmpty() || !it.totpSecret.isNullOrBlank())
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
    val otpIds: List<AutofillId> = emptyList(),
) {
    val hasFillableFields: Boolean
        get() = usernameId != null || passwordId != null || otpIds.isNotEmpty()

    val allIds: Array<AutofillId>
        get() = (listOfNotNull(usernameId, passwordId) + otpIds).distinct().toTypedArray()
}

/**
 * Framework-free description of one text input, so OTP detection can be unit-tested
 * without an [AssistStructure].
 */
internal data class AutofillOtpFieldSignal(
    val hints: List<String> = emptyList(),
    val idEntry: String = "",
    val hintText: String = "",
    val htmlAutocomplete: String = "",
    val isNumeric: Boolean = false,
    val maxLength: Int = -1,
    val isFocused: Boolean = false,
    val blocksSegment: Boolean = false,
)

internal object AutofillOtpDetector {
    const val MIN_SEGMENTED_BOXES = 4
    const val MAX_SEGMENTED_BOXES = 8

    private val EXPLICIT_TOKENS = listOf(
        "2faappotp",
        "one-time-code",
        "one_time_code",
        "otp",
        "totp",
        "verification",
    )

    fun isExplicit(signal: AutofillOtpFieldSignal): Boolean {
        val blobs = buildList {
            addAll(signal.hints)
            add(signal.idEntry)
            add(signal.hintText)
            add(signal.htmlAutocomplete)
        }
        return blobs.any { blob ->
            val lowered = blob.lowercase(Locale.ROOT)
            EXPLICIT_TOKENS.any { token -> token in lowered }
        }
    }

    fun isOneCharNumeric(signal: AutofillOtpFieldSignal): Boolean {
        return signal.maxLength == 1 && (signal.isNumeric || isExplicit(signal))
    }

    /**
     * Picks either one single-box OTP field or one 4–8 box digit group.
     * A focused field wins. Otherwise an explicit single box wins over a segmented group.
     */
    fun selectIndices(signals: List<AutofillOtpFieldSignal>): List<Int> {
        if (signals.isEmpty()) return emptyList()
        val explicitSingles = signals.mapIndexedNotNull { index, signal ->
            if (!signal.blocksSegment && isExplicit(signal) && signal.maxLength != 1) index else null
        }
        val oneChar = signals.indices.filter { index ->
            val signal = signals[index]
            !signal.blocksSegment && (isOneCharNumeric(signal) || (isExplicit(signal) && signal.maxLength == 1))
        }
        val runs = contiguousRuns(oneChar).filter { it.size in MIN_SEGMENTED_BOXES..MAX_SEGMENTED_BOXES }
        val focused = signals.indexOfFirst { it.isFocused }.takeIf { it >= 0 }
        if (focused != null) {
            if (focused in explicitSingles) return listOf(focused)
            runs.firstOrNull { focused in it }?.let { return it }
        }
        if (explicitSingles.isNotEmpty()) return listOf(explicitSingles.first())
        return runs.firstOrNull().orEmpty()
    }

    private fun contiguousRuns(indices: List<Int>): List<List<Int>> {
        if (indices.isEmpty()) return emptyList()
        val runs = mutableListOf<MutableList<Int>>()
        var current = mutableListOf(indices.first())
        for (index in indices.drop(1)) {
            if (index == current.last() + 1) {
                current.add(index)
            } else {
                runs.add(current)
                current = mutableListOf(index)
            }
        }
        runs.add(current)
        return runs
    }
}

internal object AutofillOtpFill {
    fun codeForLoginClipboard(
        secret: String?,
        epochSeconds: Long = System.currentTimeMillis() / 1000L,
    ): String? {
        val raw = secret?.trim().orEmpty()
        if (raw.isEmpty()) return null
        val digits = TotpGenerator.generate(raw, epochSeconds)?.rawCode?.filter { it.isDigit() }.orEmpty()
        return digits.takeIf { it.isNotEmpty() }
    }

    fun values(
        secret: String?,
        slotCount: Int,
        epochSeconds: Long = System.currentTimeMillis() / 1000L,
    ): List<String>? {
        if (slotCount <= 0) return null
        val code = codeForLoginClipboard(secret, epochSeconds) ?: return null
        if (slotCount == 1) return listOf(code)
        if (slotCount !in AutofillOtpDetector.MIN_SEGMENTED_BOXES..AutofillOtpDetector.MAX_SEGMENTED_BOXES) {
            return null
        }
        if (code.length != slotCount) return null
        return code.map { it.toString() }
    }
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
        otpIds: List<AutofillId> = emptyList(),
    ): Boolean {
        val canFillUser = usernameId != null && item.username.isNotBlank()
        val canFillPass = passwordId != null && item.password.isNotEmpty()
        val canFillOtp = otpIds.isNotEmpty() && !item.totpSecret.isNullOrBlank()
        return canFillUser || canFillPass || canFillOtp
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
        val isUsername: Boolean,
        val isFocused: Boolean,
        val documentDomain: String?,
        val documentScheme: String?,
        val signal: AutofillOtpFieldSignal,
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
                val isPhoneClass = inputClass == InputType.TYPE_CLASS_PHONE
                val isUriInput = isTextClass && variation == InputType.TYPE_TEXT_VARIATION_URI
                val htmlAutocomplete = htmlAttribute(node, "autocomplete").orEmpty()
                val htmlInputMode = htmlAttribute(node, "inputmode")?.lowercase(Locale.ROOT).orEmpty()
                val htmlMaxLength = htmlAttribute(node, "maxlength")?.toIntOrNull()
                val viewMaxLength = node.maxTextLength
                val maxLength = when {
                    viewMaxLength > 0 -> viewMaxLength
                    htmlMaxLength != null && htmlMaxLength > 0 -> htmlMaxLength
                    else -> -1
                }
                val isNumeric = isNumberClass || isPhoneClass ||
                    htmlInputMode == "numeric" || htmlInputMode == "decimal" || htmlInputMode == "tel"
                val probed = AutofillOtpFieldSignal(
                    hints = hints,
                    idEntry = idEntry,
                    hintText = hintText,
                    htmlAutocomplete = htmlAutocomplete,
                    isNumeric = isNumeric,
                    maxLength = maxLength,
                    isFocused = node.isFocused,
                )
                val explicitOtp = AutofillOtpDetector.isExplicit(probed)

                val isPasswordInput = (isTextClass && (
                    variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                        variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                        variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                    )) || (isNumberClass && variation == InputType.TYPE_NUMBER_VARIATION_PASSWORD)

                val isPassword = !explicitOtp && !isUriInput && (
                    hints.any { it == View.AUTOFILL_HINT_PASSWORD || it.contains("password") } ||
                        isPasswordInput ||
                        PASSWORD_KEYWORDS.any { idEntry.contains(it) || hintText.contains(it) }
                    )

                val isEmailInput = isTextClass && (
                    variation == InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS ||
                        variation == InputType.TYPE_TEXT_VARIATION_WEB_EMAIL_ADDRESS
                    )

                val isUsername = !explicitOtp && !isPassword && !isUriInput && (
                    hints.any {
                        it == View.AUTOFILL_HINT_USERNAME ||
                            it == View.AUTOFILL_HINT_EMAIL_ADDRESS ||
                            it.contains("user") ||
                            it.contains("email")
                    } ||
                        isEmailInput ||
                        USERNAME_KEYWORDS.any { idEntry.contains(it) || hintText.contains(it) }
                    )

                val signal = probed.copy(blocksSegment = isPassword || isUsername)
                val oneChar = AutofillOtpDetector.isOneCharNumeric(signal)
                if (!isUriInput && (isPassword || isUsername || explicitOtp || oneChar)) {
                    candidates.add(
                        CandidateField(
                            id = autofillId,
                            isPassword = isPassword,
                            isUsername = isUsername,
                            isFocused = node.isFocused,
                            documentDomain = nodeDomain,
                            documentScheme = nodeScheme,
                            signal = signal,
                        ),
                    )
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
        val usernameId = scopedCandidates.firstOrNull { it.isUsername && it.isFocused }?.id
            ?: scopedCandidates.firstOrNull { it.isUsername }?.id
        val otpIndexes = AutofillOtpDetector.selectIndices(scopedCandidates.map { it.signal })
        val otpIds = otpIndexes.map { scopedCandidates[it].id }

        return AutofillParsedFields(
            usernameId = usernameId,
            passwordId = passwordId,
            webDomain = selectedDomain,
            packageName = packageName,
            webScheme = selectedScheme,
            otpIds = otpIds,
        )
    }

    private fun htmlAttribute(node: AssistStructure.ViewNode, name: String): String? {
        val attributes = node.htmlInfo?.attributes ?: return null
        return attributes.firstOrNull { it.first.equals(name, ignoreCase = true) }?.second
    }
}

internal data class InlineChipModel(
    val title: String,
    val subtitle: String?,
    val contentDescription: String,
    val isPinned: Boolean = false,
)

internal object AutofillInlinePresentationSpec {
    private const val MAX_TITLE_CHARS = 32
    private const val MAX_SUBTITLE_CHARS = 36

    fun buildChipModelForItem(item: VaultItemSummary): InlineChipModel {
        val cleanTitle = item.name.trim().ifEmpty { "Claviger Login" }.take(MAX_TITLE_CHARS)
        val cleanSub = item.username.trim().takeIf { it.isNotEmpty() }?.take(MAX_SUBTITLE_CHARS)
        val desc = if (cleanSub != null) {
            "Fill $cleanTitle for $cleanSub with Claviger"
        } else {
            "Fill $cleanTitle with Claviger"
        }
        return InlineChipModel(
            title = cleanTitle,
            subtitle = cleanSub,
            contentDescription = desc,
            isPinned = false,
        )
    }

    fun buildChipModelForUnlock(targetLabel: String): InlineChipModel {
        val cleanTarget = targetLabel.trim().ifEmpty { "this app" }.take(MAX_SUBTITLE_CHARS)
        return InlineChipModel(
            title = "Claviger",
            subtitle = "Unlock for $cleanTarget",
            contentDescription = "Unlock Claviger for $cleanTarget",
            isPinned = true,
        )
    }

    fun resolveSpecIndex(specCount: Int, maxSuggestionCount: Int, suggestionIndex: Int): Int? {
        if (specCount <= 0 || suggestionIndex < 0) return null
        if (maxSuggestionCount >= 0 && suggestionIndex >= maxSuggestionCount) return null
        return if (suggestionIndex < specCount) suggestionIndex else specCount - 1
    }
}

data class ExtractedAutofillSave(
    val title: String,
    val username: String,
    val password: String,
    val uri: String?,
    val packageName: String?,
)

internal object AutofillSaveParser {
    fun extractFromFields(
        username: String?,
        password: String?,
        webDomain: String?,
        webScheme: String?,
        packageName: String?,
    ): ExtractedAutofillSave? {
        val cleanPassword = password?.takeIf { it.isNotEmpty() } ?: return null
        val cleanUsername = username?.trim().orEmpty()
        val normalizedDomain = webDomain?.trim()?.lowercase(Locale.ROOT)?.takeIf { it.isNotEmpty() }
        val normalizedScheme = when (webScheme?.trim()?.lowercase(Locale.ROOT)) {
            "http" -> "http"
            "https" -> "https"
            else -> if (normalizedDomain != null) "https" else null
        }
        val cleanPackage = packageName?.trim()?.takeIf { it.isNotEmpty() }
        val uri = when {
            normalizedDomain != null && normalizedScheme != null -> "$normalizedScheme://$normalizedDomain"
            cleanPackage != null -> "androidapp://$cleanPackage"
            else -> null
        }
        val title = normalizedDomain
            ?: cleanPackage?.substringAfterLast('.')?.replaceFirstChar { it.uppercaseChar() }
            ?: "Saved Login"
        return ExtractedAutofillSave(
            title = title,
            username = cleanUsername,
            password = cleanPassword,
            uri = uri,
            packageName = cleanPackage,
        )
    }

    fun parse(structure: AssistStructure): ExtractedAutofillSave? {
        val parsed = AutofillStructureParser.parse(structure)
        var capturedUsername: String? = null
        var capturedPassword: String? = null

        fun walk(node: AssistStructure.ViewNode) {
            val id = node.autofillId
            val text = node.autofillValue?.takeIf { it.isText }?.textValue?.toString()
                ?: node.text?.toString()
            if (id != null && !text.isNullOrEmpty()) {
                if (id == parsed.usernameId && capturedUsername == null) {
                    capturedUsername = text
                }
                if (id == parsed.passwordId && capturedPassword == null) {
                    capturedPassword = text
                }
            }
            for (i in 0 until node.childCount) {
                walk(node.getChildAt(i))
            }
        }

        for (i in 0 until structure.windowNodeCount) {
            structure.getWindowNodeAt(i).rootViewNode?.let(::walk)
        }
        return extractFromFields(
            username = capturedUsername,
            password = capturedPassword,
            webDomain = parsed.webDomain,
            webScheme = parsed.webScheme,
            packageName = parsed.packageName,
        )
    }
}

internal object PendingAutofillSaveStore {
    private val pending = AtomicReference<ExtractedAutofillSave?>(null)

    fun stage(save: ExtractedAutofillSave) {
        pending.set(save)
    }

    fun consume(): ExtractedAutofillSave? = pending.getAndSet(null)

    fun peek(): ExtractedAutofillSave? = pending.get()

    fun clear() {
        pending.set(null)
    }
}

class ClavigerAutofillService : AutofillService() {
    companion object {
        private val requestCounter = AtomicInteger(100)
        const val ACTION_SAVE_AUTOFILL_CREDENTIAL = "dev.claviger.android.action.SAVE_AUTOFILL_CREDENTIAL"
        const val EXTRA_USERNAME_ID = "dev.claviger.android.autofill.USERNAME_ID"
        const val EXTRA_PASSWORD_ID = "dev.claviger.android.autofill.PASSWORD_ID"
        const val EXTRA_WEB_DOMAIN = "dev.claviger.android.autofill.WEB_DOMAIN"
        const val EXTRA_WEB_SCHEME = "dev.claviger.android.autofill.WEB_SCHEME"
        const val EXTRA_PACKAGE_NAME = "dev.claviger.android.autofill.PACKAGE_NAME"
        const val EXTRA_SELECTED_ITEM_ID = "dev.claviger.android.autofill.SELECTED_ITEM_ID"
        const val EXTRA_NEEDS_APP_APPROVAL = "dev.claviger.android.autofill.NEEDS_APP_APPROVAL"
        const val EXTRA_OTP_IDS = "dev.claviger.android.autofill.OTP_IDS"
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

        val inlineRequest = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            request.inlineSuggestionsRequest
        } else {
            null
        }

        val responseBuilder = FillResponse.Builder()
        attachSaveInfo(responseBuilder, parsed.usernameId, parsed.passwordId)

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
                AutofillCredentialMatcher.hasFillableValue(
                    item,
                    parsed.usernameId,
                    parsed.passwordId,
                    parsed.otpIds,
                )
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
                    otpIds = parsed.otpIds,
                    webDomain = verifiedWebDomain,
                    webScheme = parsed.webScheme,
                    targetPackage = verifiedPackage,
                    inlineRequest = inlineRequest,
                    suggestionIndex = addedCount,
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
            // Even when no existing login matches, still return SaveInfo if a password field is present
            // so Android can offer to save a brand-new login!
            if (parsed.passwordId != null) {
                runCatching { callback.onSuccess(responseBuilder.build()) }
                    .onFailure { callback.onSuccess(null) }
            } else {
                callback.onSuccess(null)
            }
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
            putOtpIds(this, parsed.otpIds)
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
        val targetLabel = verifiedWebDomain?.takeIf { it.isNotBlank() }
            ?: parsed.packageName?.takeIf { it.isNotBlank() }
            ?: "this app"
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, "Unlock Claviger for $targetLabel")
        }
        val inlinePresentation = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            buildInlinePresentation(
                inlineRequest = inlineRequest,
                suggestionIndex = 0,
                chip = AutofillInlinePresentationSpec.buildChipModelForUnlock(targetLabel),
                attribution = pendingIntent,
            )
        } else {
            null
        }
        val unlockDataset = buildAuthenticatedDataset(
            menuPresentation = presentation,
            inlinePresentation = inlinePresentation,
            authSender = pendingIntent.intentSender,
            fieldIds = listOfNotNull(parsed.usernameId, parsed.passwordId) + parsed.otpIds,
        )
        responseBuilder.addDataset(unlockDataset)
        callback.onSuccess(responseBuilder.build())
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onFailure("No autofill context available to save.")
            return
        }
        val extracted = AutofillSaveParser.parse(structure)
        if (extracted == null) {
            callback.onFailure("No password field found to save in Claviger.")
            return
        }
        PendingAutofillSaveStore.stage(extracted)
        val saveIntent = Intent(this, VaultActivity::class.java).apply {
            action = ACTION_SAVE_AUTOFILL_CREDENTIAL
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP)
        }
        val pendingIntent = PendingIntent.getActivity(
            this,
            requestCounter.incrementAndGet(),
            saveIntent,
            PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_IMMUTABLE,
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            callback.onSuccess(pendingIntent.intentSender)
        } else {
            runCatching { startActivity(saveIntent) }
            callback.onSuccess()
        }
    }

    private fun attachSaveInfo(
        responseBuilder: FillResponse.Builder,
        usernameId: AutofillId?,
        passwordId: AutofillId?,
    ) {
        if (passwordId == null) return
        val saveType = if (usernameId != null) {
            SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD
        } else {
            SaveInfo.SAVE_DATA_TYPE_PASSWORD
        }
        val saveInfoBuilder = SaveInfo.Builder(saveType, arrayOf(passwordId))
        usernameId?.let { saveInfoBuilder.setOptionalIds(arrayOf(it)) }
        responseBuilder.setSaveInfo(saveInfoBuilder.build())
    }

    @RequiresApi(Build.VERSION_CODES.R)
    @SuppressLint("RestrictedApi")
    private fun buildInlinePresentation(
        inlineRequest: InlineSuggestionsRequest?,
        suggestionIndex: Int,
        chip: InlineChipModel,
        attribution: PendingIntent,
    ): InlinePresentation? {
        if (inlineRequest == null) return null
        val specs: List<InlinePresentationSpec> = inlineRequest.inlinePresentationSpecs
        val slot = AutofillInlinePresentationSpec.resolveSpecIndex(
            specCount = specs.size,
            maxSuggestionCount = inlineRequest.maxSuggestionCount,
            suggestionIndex = suggestionIndex,
        ) ?: return null
        return runCatching {
            val contentBuilder = InlineSuggestionUi.newContentBuilder(attribution)
                .setTitle(chip.title)
                .setContentDescription(chip.contentDescription)
                .setStartIcon(Icon.createWithResource(this, R.mipmap.ic_launcher))
            if (!chip.subtitle.isNullOrBlank()) {
                contentBuilder.setSubtitle(chip.subtitle)
            }
            InlinePresentation(contentBuilder.build().slice, specs[slot], chip.isPinned)
        }.getOrNull()
    }

    private fun buildAuthenticatedDataset(
        menuPresentation: RemoteViews,
        inlinePresentation: InlinePresentation?,
        authSender: android.content.IntentSender,
        fieldIds: List<AutofillId>,
    ): Dataset {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val presentationsBuilder = Presentations.Builder()
                .setMenuPresentation(menuPresentation)
            if (inlinePresentation != null) {
                presentationsBuilder.setInlinePresentation(inlinePresentation)
            }
            val builder = Dataset.Builder(presentationsBuilder.build())
            builder.setAuthentication(authSender)
            for (id in fieldIds) {
                builder.setField(id, null)
            }
            return builder.build()
        }
        @Suppress("DEPRECATION")
        val builder = Dataset.Builder(menuPresentation)
        builder.setAuthentication(authSender)
        for (id in fieldIds) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && inlinePresentation != null) {
                @Suppress("DEPRECATION")
                builder.setValue(id, null, menuPresentation, inlinePresentation)
            } else {
                @Suppress("DEPRECATION")
                builder.setValue(id, null)
            }
        }
        return builder.build()
    }

    private fun putOtpIds(intent: Intent, otpIds: List<AutofillId>) {
        if (otpIds.isEmpty()) return
        intent.putParcelableArrayListExtra(EXTRA_OTP_IDS, ArrayList(otpIds))
    }

    private fun buildGuardedDataset(
        item: VaultItemSummary,
        usernameId: AutofillId?,
        passwordId: AutofillId?,
        otpIds: List<AutofillId>,
        webDomain: String?,
        webScheme: String?,
        targetPackage: String?,
        inlineRequest: InlineSuggestionsRequest?,
        suggestionIndex: Int,
    ): Dataset? {
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            val label = if (item.username.isNotBlank()) "${item.name} (${item.username})" else item.name
            setTextViewText(android.R.id.text1, label)
        }
        val authIntent = Intent(this, AutofillPromptActivity::class.java).apply {
            usernameId?.let { putExtra(EXTRA_USERNAME_ID, it) }
            passwordId?.let { putExtra(EXTRA_PASSWORD_ID, it) }
            putOtpIds(this, otpIds)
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
        val canFillOtp = otpIds.isNotEmpty() && !item.totpSecret.isNullOrBlank()
        val fieldIds = buildList {
            if (usernameId != null && item.username.isNotBlank()) add(usernameId)
            if (passwordId != null && item.password.isNotEmpty()) add(passwordId)
            if (canFillOtp) addAll(otpIds)
        }
        if (fieldIds.isEmpty()) return null
        val inlinePresentation = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            buildInlinePresentation(
                inlineRequest = inlineRequest,
                suggestionIndex = suggestionIndex,
                chip = AutofillInlinePresentationSpec.buildChipModelForItem(item),
                attribution = pendingIntent,
            )
        } else {
            null
        }
        return buildAuthenticatedDataset(
            menuPresentation = presentation,
            inlinePresentation = inlinePresentation,
            authSender = pendingIntent.intentSender,
            fieldIds = fieldIds,
        )
    }
}
