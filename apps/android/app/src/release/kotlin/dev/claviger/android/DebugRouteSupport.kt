package dev.claviger.android

import android.content.Intent

/**
 * Release no-op stub: release builds expose zero claviger route deep-link parsers,
 * zero synthetic fixture items, and never disable FLAG_SECURE.
 */
internal object DebugRouteSupport {
    fun isFixtureIntent(intent: Intent?): Boolean = false

    fun parseRouteIntent(intent: Intent?): DebugRouteDirective? = null

    fun fixtureTokens(fixture: String?): Set<String> = emptySet()

    fun syntheticFolders(): List<VaultFolderSummary> = emptyList()

    fun syntheticItems(empty: Boolean = false): List<VaultItemSummary> = emptyList()

    fun syntheticConflictPreview(): DebugSyncConflictPreview? = null

    fun syntheticAutofillPreview(fixture: String?): DebugAutofillPreview? = null
}
