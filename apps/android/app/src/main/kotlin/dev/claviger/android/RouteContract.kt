package dev.claviger.android

/**
 * Pure route and preview contract types shared across build variants.
 * Production release builds never activate debug fixture routes or synthetic bypasses.
 */
enum class ClavigerRoute(val wireName: String) {
    Locked("locked"),
    Vault("vault"),
    ItemDetail("item-detail"),
    Generator("generator"),
    Settings("settings"),
    SyncConflict("sync-conflict"),
    Autofill("autofill"),
    ;

    companion object {
        fun fromWireName(raw: String): ClavigerRoute? =
            entries.firstOrNull { it.wireName.equals(raw, ignoreCase = true) }
    }
}

data class DebugRouteDirective(
    val route: ClavigerRoute,
    val fixture: String? = null,
    val itemId: String? = null,
    val darkThemeOverride: Boolean? = null,
    val seq: Long = 0L,
)

data class DebugSyncConflictPreview(
    val itemName: String,
    val fieldLabel: String,
    val localValue: String,
    val remoteValue: String,
    val localUpdatedAt: String,
    val remoteUpdatedAt: String,
)

data class DebugAutofillPreview(
    val requestingOrigin: String,
    val matchingItems: List<VaultItemSummary>,
    val locked: Boolean,
)
