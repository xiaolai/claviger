package dev.claviger.android

import android.app.Activity
import android.app.LocaleManager
import android.content.Context
import android.content.res.Configuration
import android.os.Build
import android.os.LocaleList
import java.util.Locale

data class AppLanguageOption(
    val tag: String,
    val nativeLabel: String,
)

/**
 * Per-app locale manager compatible with FragmentActivity (without AppCompatActivity):
 * - Android 13+ (API 33+): delegates to system [LocaleManager.setApplicationLocales].
 * - Android 9-12 (API 28-32): persists tag in SharedPreferences and wraps [Context] in attachBaseContext.
 */
object AppLocaleManager {
    const val SYSTEM_TAG = "system"
    private const val PREFS_NAME = "claviger_locale_prefs"
    private const val KEY_PREFERRED_LOCALE = "preferred_locale_tag"

    val supportedLanguages: List<AppLanguageOption> = listOf(
        AppLanguageOption(SYSTEM_TAG, ""),
        AppLanguageOption("en", "English"),
        AppLanguageOption("zh-Hans", "简体中文"),
        AppLanguageOption("zh-Hant", "繁體中文"),
        AppLanguageOption("ja", "日本語"),
        AppLanguageOption("ko", "한국어"),
        AppLanguageOption("de", "Deutsch"),
        AppLanguageOption("fr", "Français"),
        AppLanguageOption("es", "Español"),
        AppLanguageOption("pt-BR", "Português (Brasil)"),
        AppLanguageOption("it", "Italiano"),
        AppLanguageOption("ru", "Русский"),
        AppLanguageOption("nl", "Nederlands"),
        AppLanguageOption("pl", "Polski"),
        AppLanguageOption("tr", "Türkçe"),
        AppLanguageOption("uk", "Українська"),
        AppLanguageOption("vi", "Tiếng Việt"),
        AppLanguageOption("id", "Bahasa Indonesia"),
        AppLanguageOption("th", "ไทย"),
        AppLanguageOption("hi", "हिन्दी"),
        AppLanguageOption("sv", "Svenska"),
        AppLanguageOption("ar", "العربية"),
        AppLanguageOption("he", "עברית"),
    )

    val rtlTags: Set<String> = setOf("ar", "he")

    val supportedTags: Set<String> = supportedLanguages.map { it.tag }.toSet()

    fun isRtlTag(raw: String?): Boolean = normalizeTag(raw) in rtlTags

    fun normalizeTag(raw: String?): String {
        val cleaned = raw?.trim()?.replace('_', '-')?.takeIf { it.isNotEmpty() } ?: return SYSTEM_TAG
        if (cleaned == SYSTEM_TAG) return SYSTEM_TAG
        val lower = cleaned.lowercase(Locale.ROOT)
        return when {
            lower == "zh-hans" || lower == "zh-cn" || lower == "zh-sg" || lower.startsWith("zh-hans-") -> "zh-Hans"
            lower == "zh-hant" || lower == "zh-tw" || lower == "zh-hk" || lower == "zh-mo" || lower.startsWith("zh-hant-") -> "zh-Hant"
            lower == "zh" -> "zh-Hans"
            lower.startsWith("pt") -> "pt-BR"
            lower.startsWith("en") -> "en"
            lower.startsWith("ja") -> "ja"
            lower.startsWith("ko") -> "ko"
            lower.startsWith("de") -> "de"
            lower.startsWith("fr") -> "fr"
            lower.startsWith("es") -> "es"
            lower.startsWith("it") -> "it"
            lower.startsWith("ru") -> "ru"
            lower.startsWith("nl") -> "nl"
            lower.startsWith("pl") -> "pl"
            lower.startsWith("tr") -> "tr"
            lower.startsWith("uk") -> "uk"
            lower.startsWith("vi") -> "vi"
            lower.startsWith("id") || lower.startsWith("in") -> "id"
            lower.startsWith("th") -> "th"
            lower.startsWith("hi") -> "hi"
            lower.startsWith("sv") -> "sv"
            lower.startsWith("ar") -> "ar"
            lower.startsWith("he") || lower.startsWith("iw") -> "he"
            else -> SYSTEM_TAG
        }
    }

    fun currentPreferredTag(context: Context): String {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val localeManager = context.getSystemService(LocaleManager::class.java)
            val appLocales = localeManager?.applicationLocales
            if (appLocales != null && !appLocales.isEmpty) {
                return normalizeTag(appLocales.toLanguageTags().split(",").firstOrNull())
            }
            return SYSTEM_TAG
        }
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        return normalizeTag(prefs.getString(KEY_PREFERRED_LOCALE, SYSTEM_TAG))
    }

    fun applyPreferredTag(activity: Activity, rawTag: String) {
        val tag = normalizeTag(rawTag)
        val prefs = activity.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().putString(KEY_PREFERRED_LOCALE, tag).apply()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val localeManager = activity.getSystemService(LocaleManager::class.java)
            if (localeManager != null) {
                localeManager.applicationLocales = if (tag == SYSTEM_TAG) {
                    LocaleList.getEmptyLocaleList()
                } else {
                    LocaleList.forLanguageTags(tag)
                }
                return
            }
        }
        activity.recreate()
    }

    fun wrapContext(base: Context): Context {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return base
        }
        val tag = runCatching {
            base.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(KEY_PREFERRED_LOCALE, SYSTEM_TAG)
        }.getOrNull().let(::normalizeTag)
        if (tag == SYSTEM_TAG) return base

        val locale = Locale.forLanguageTag(tag)
        Locale.setDefault(locale)
        val config = Configuration(base.resources.configuration)
        config.setLocale(locale)
        config.setLocales(LocaleList(locale))
        return base.createConfigurationContext(config)
    }
}
