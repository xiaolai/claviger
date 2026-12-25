package dev.claviger.android

import android.content.Intent
import android.net.Uri
import java.time.Instant

/**
 * Debug-only deep-link parser and synthetic fixture provider for Faber UI verification.
 * Physically excluded from release builds (paired with a no-op release stub) and additionally
 * gated at every call site by BuildConfig.DEBUG.
 */
internal object DebugRouteSupport {
    private var directiveSeq = 0L

    fun isFixtureIntent(intent: Intent?): Boolean {
        if (!BuildConfig.DEBUG) return false
        val uri = intent?.data ?: return false
        return uri.scheme.equals("claviger", ignoreCase = true) &&
            uri.host.equals("route", ignoreCase = true)
    }

    fun parseRouteIntent(intent: Intent?): DebugRouteDirective? {
        if (!BuildConfig.DEBUG) return null
        val uri = intent?.data ?: return null
        return parseRouteUri(uri)
    }

    fun parseRouteUri(uri: Uri): DebugRouteDirective? {
        if (!BuildConfig.DEBUG) return null
        if (!uri.scheme.equals("claviger", ignoreCase = true)) return null
        if (!uri.host.equals("route", ignoreCase = true)) return null

        val segments = uri.pathSegments.filter { it.isNotBlank() }
        val routeName = segments.firstOrNull() ?: return null
        val route = ClavigerRoute.fromWireName(routeName) ?: return null
        val itemId = segments.getOrNull(1)?.takeIf { it.isNotBlank() }
        val rawFixture = uri.getQueryParameter("fixture")?.trim()?.lowercase()
        val fixtureTokens = rawFixture
            ?.split(',', ';')
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            .orEmpty()

        val darkThemeOverride = when {
            "dark" in fixtureTokens -> true
            "light" in fixtureTokens -> false
            else -> null
        }

        directiveSeq += 1L
        return DebugRouteDirective(
            route = route,
            fixture = rawFixture,
            itemId = itemId,
            darkThemeOverride = darkThemeOverride,
            seq = directiveSeq,
        )
    }

    fun fixtureTokens(fixture: String?): Set<String> =
        fixture
            ?.lowercase()
            ?.split(',', ';')
            ?.map { it.trim() }
            ?.filter { it.isNotEmpty() }
            ?.toSet()
            .orEmpty()

    fun syntheticFolders(): List<VaultFolderSummary> {
        if (!BuildConfig.DEBUG) return emptyList()
        return listOf(
            VaultFolderSummary(id = "fx-folder-work", name = "Work"),
            VaultFolderSummary(id = "fx-folder-personal", name = "Personal"),
            VaultFolderSummary(id = "fx-folder-infra", name = "Infrastructure"),
        )
    }

    fun syntheticItems(empty: Boolean = false): List<VaultItemSummary> {
        if (!BuildConfig.DEBUG || empty) return emptyList()
        val now = Instant.parse("2026-12-25T12:00:00Z")
        return listOf(
            VaultItemSummary(
                id = "fx-github-1",
                name = "GitHub Engineering",
                subtitle = "octocat@example.com",
                kind = VaultCategory.Logins,
                favorite = true,
                hasTotp = true,
                totpCode = "482 910",
                totpRemainingSec = 22,
                username = "octocat@example.com",
                password = "fixture-only-not-a-real-secret-94!",
                uri = "https://github.com/login",
                uris = listOf("https://github.com/login"),
                notes = "Synthetic Faber verification item with TOTP and long organization label.",
                folderId = "fx-folder-work",
                tags = listOf("engineering", "2fa"),
                creationDate = now.minusSeconds(86_400L * 45),
                revisionDate = now.minusSeconds(3_600L * 3),
            ),
            VaultItemSummary(
                id = "fx-passkey-2",
                name = "Cloudflare Dashboard",
                subtitle = "admin@example.org",
                kind = VaultCategory.Logins,
                favorite = false,
                username = "admin@example.org",
                password = "fixture-passkey-account-placeholder",
                uri = "https://dash.cloudflare.com/login",
                uris = listOf("https://dash.cloudflare.com/login"),
                notes = "Passkey enrolled for fixture preview.",
                folderId = "fx-folder-infra",
                tags = listOf("passkey", "dns"),
                creationDate = now.minusSeconds(86_400L * 30),
                revisionDate = now.minusSeconds(7_200L),
            ),
            VaultItemSummary(
                id = "fx-card-3",
                name = "Corporate Travel Card",
                subtitle = "•••• 4242",
                kind = VaultCategory.Cards,
                cardFields = listOf(
                    VaultFieldEntry("cardholder", "Cardholder", "Fixture User"),
                    VaultFieldEntry("brand", "Brand", "Visa"),
                    VaultFieldEntry("number", "Number", "4242 4242 4242 4242", hidden = true),
                    VaultFieldEntry("expiry", "Expiry", "09/29"),
                ),
                folderId = "fx-folder-work",
                creationDate = now.minusSeconds(86_400L * 120),
                revisionDate = now.minusSeconds(86_400L * 4),
            ),
            VaultItemSummary(
                id = "fx-note-4",
                name = "Incident Recovery Checklist",
                subtitle = "Secure note",
                kind = VaultCategory.Notes,
                notes = "1. Rotate signing key\n2. Verify offline backup\n3. Confirm sync revision.",
                folderId = "fx-folder-infra",
                tags = listOf("runbook"),
                creationDate = now.minusSeconds(86_400L * 20),
                revisionDate = now.minusSeconds(86_400L),
            ),
            VaultItemSummary(
                id = "fx-identity-5",
                name = "Primary Identity",
                subtitle = "Fixture User · Example Corp",
                kind = VaultCategory.Identities,
                identityFields = listOf(
                    VaultFieldEntry("firstname", "First Name", "Fixture"),
                    VaultFieldEntry("lastname", "Last Name", "User"),
                    VaultFieldEntry("company", "Company", "Example Corp"),
                    VaultFieldEntry("email", "Email", "fixture@example.com"),
                ),
                folderId = "fx-folder-personal",
                creationDate = now.minusSeconds(86_400L * 90),
                revisionDate = now.minusSeconds(86_400L * 10),
            ),
            VaultItemSummary(
                id = "fx-ssh-6",
                name = "Build Fleet SSH Key",
                subtitle = "SHA256:fixtureKeyFingerprintExample000",
                kind = VaultCategory.SshKeys,
                sshKeyFields = listOf(
                    VaultFieldEntry("keyfingerprint", "Fingerprint", "SHA256:fixtureKeyFingerprintExample000"),
                    VaultFieldEntry("publickey", "Public Key", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFixtureOnlyKey"),
                ),
                folderId = "fx-folder-infra",
                tags = listOf("ssh"),
                creationDate = now.minusSeconds(86_400L * 60),
                revisionDate = now.minusSeconds(86_400L * 2),
            ),
        )
    }

    fun syntheticConflictPreview(): DebugSyncConflictPreview? {
        if (!BuildConfig.DEBUG) return null
        return DebugSyncConflictPreview(
            itemName = "GitHub Engineering",
            fieldLabel = "Password & Notes",
            localValue = "fixture-local-rev-14 (updated locally on this device)",
            remoteValue = "fixture-remote-rev-15 (updated from desktop sync)",
            localUpdatedAt = "2026-12-25 11:42 UTC",
            remoteUpdatedAt = "2026-12-25 11:49 UTC",
        )
    }

    fun syntheticAutofillPreview(fixture: String?): DebugAutofillPreview? {
        if (!BuildConfig.DEBUG) return null
        val tokens = fixtureTokens(fixture)
        val locked = "locked" in tokens
        val empty = "empty" in tokens
        return DebugAutofillPreview(
            requestingOrigin = "https://github.com/login",
            matchingItems = if (locked || empty) emptyList() else syntheticItems().take(2),
            locked = locked,
        )
    }
}
