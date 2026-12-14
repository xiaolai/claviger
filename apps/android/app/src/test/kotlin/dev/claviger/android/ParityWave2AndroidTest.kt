package dev.claviger.android

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ParityWave2AndroidTest {

    @Test
    fun hibpSha1AndKAnonymityRangeLookup() {
        // Known NIST SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        val hash = HibpBreachChecker.sha1HexUpper("password")
        assertEquals("5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8", hash)
        val prefix = hash.substring(0, 5)
        val suffix = hash.substring(5)

        val fetchedPrefixes = mutableListOf<String>()
        val items = listOf(
            VaultItemSummary(
                id = "login-1",
                name = "Breached Login",
                subtitle = "alice",
                kind = VaultCategory.Logins,
                password = "password",
            ),
            VaultItemSummary(
                id = "login-2",
                name = "Duplicate Breached Login",
                subtitle = "bob",
                kind = VaultCategory.Logins,
                password = "password",
            ),
            VaultItemSummary(
                id = "login-3",
                name = "Strong Login",
                subtitle = "carol",
                kind = VaultCategory.Logins,
                password = "correct-horse-battery-staple-9876!",
            ),
            VaultItemSummary(
                id = "login-reprompt",
                name = "Reprompt Login",
                subtitle = "dave",
                kind = VaultCategory.Logins,
                password = "password",
                reprompt = true,
            ),
        )

        val result = HibpBreachChecker.checkVaultLogins(items) { requestedPrefix ->
            assertEquals(5, requestedPrefix.length)
            fetchedPrefixes.add(requestedPrefix)
            if (requestedPrefix == prefix) {
                "$suffix:987654\n00000000000000000000000000000000000:0\n"
            } else {
                "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF:0\n"
            }
        }

        // Prefix deduplicated across login-1 & login-2; reprompt excluded -> 2 unique prefixes
        assertEquals(2, result.checkedPrefixCount)
        assertEquals(3, result.checkedPasswordCount)
        assertEquals(2, fetchedPrefixes.size)
        assertEquals(987654, result.breachedCountsByItemId["login-1"])
        assertEquals(987654, result.breachedCountsByItemId["login-2"])
        assertFalse(result.breachedCountsByItemId.containsKey("login-3"))
        assertFalse(result.breachedCountsByItemId.containsKey("login-reprompt"))
    }

    @Test
    fun healthScoreDropsWithFindingsAndClamps() {
        val clean = WatchtowerLiteReport(checkedCount = 5)
        assertEquals(100, computeVaultHealthScore(clean, breachedCount = 0))

        val item = VaultItemSummary(id = "1", name = "A", subtitle = "", kind = VaultCategory.Logins)
        val weakAndBreached = WatchtowerLiteReport(
            checkedCount = 5,
            weakItems = listOf(item, item),
            reusedGroups = listOf(listOf(item, item)),
            insecureHttpItems = listOf(item),
        )
        val score = computeVaultHealthScore(weakAndBreached, breachedCount = 2)
        // 100 - (30 breached + 16 weak + 12 reused + 4 http) = 38
        assertEquals(38, score)

        // Clamps cleanly at 0
        val extreme = WatchtowerLiteReport(
            checkedCount = 20,
            weakItems = List(10) { item },
            reusedGroups = listOf(List(10) { item }),
            insecureHttpItems = List(5) { item },
            missing2faItems = List(5) { item to "github.com" },
            expiringCardItems = List(3) { item to "Expired" },
        )
        assertEquals(0, computeVaultHealthScore(extreme, breachedCount = 5))
    }

    @Test
    fun decryptedJsonAndEmergencyKitExportParity() {
        val folders = listOf(VaultFolderSummary("f-1", "Work"))
        val items = listOf(
            VaultItemSummary(
                id = "l-1",
                name = "GitHub",
                subtitle = "octocat",
                kind = VaultCategory.Logins,
                username = "octocat",
                password = "super-secret-password",
                uri = "https://github.com",
                uriRules = listOf(VaultUriRule("https://github.com", 1)),
                totpSecret = "JBSWY3DPEHPK3PXP",
                folderId = "f-1",
                customFields = listOf(
                    VaultFieldEntry("cf-1", "Recovery Email", "backup@example.com", hidden = false, fieldType = 0),
                    VaultFieldEntry("cf-2", "PIN", "1234", hidden = true, fieldType = 1),
                ),
            ),
            VaultItemSummary(
                id = "s-1",
                name = "Prod SSH",
                subtitle = "SSH Keys",
                kind = VaultCategory.SshKeys,
                sshKeyFields = listOf(
                    VaultFieldEntry("publicKey", "Public Key", "ssh-ed25519 AAAA..."),
                    VaultFieldEntry("privateKey", "Private Key", "test-ssh-private-key-material", hidden = true),
                    VaultFieldEntry("keyFingerprint", "Fingerprint", "SHA256:abc123"),
                ),
            ),
            VaultItemSummary(
                id = "trashed-1",
                name = "Deleted Item",
                subtitle = "",
                kind = VaultCategory.Notes,
                lifecycleState = "trash",
            ),
        )

        val jsonStr = VaultExportBuilder.buildDecryptedJson(items, folders)
        val root = JSONObject(jsonStr)
        assertFalse(root.getBoolean("encrypted"))
        assertEquals(1, root.getJSONArray("folders").length())
        val exportedItems = root.getJSONArray("items")
        assertEquals(2, exportedItems.length()) // trashed item excluded

        val loginJson = exportedItems.getJSONObject(0)
        assertEquals(1, loginJson.getInt("type"))
        assertEquals(1, loginJson.getJSONObject("login").getJSONArray("uris").getJSONObject(0).getInt("match"))
        assertEquals(2, loginJson.getJSONArray("fields").length())

        val sshJson = exportedItems.getJSONObject(1)
        assertEquals(5, sshJson.getInt("type"))
        assertEquals("SHA256:abc123", sshJson.getJSONObject("sshKey").getString("keyFingerprint"))

        val kitLines = VaultExportBuilder.buildEmergencyKitLines(
            accountEmail = "caesar@example.com",
            vaultSource = "https://vault.example.com",
            activeItemCount = 2,
            folderCount = 1,
            generatedDate = "2026-12-14",
        )
        val kitText = kitLines.joinToString("\n")
        assertTrue(kitText.contains("caesar@example.com"))
        assertTrue(kitText.contains("2 items across 1 folders"))
        assertFalse(kitText.contains("super-secret-password"))
    }

    @Test
    fun buildEditChangesSupportsUriMatchRulesCustomFieldsAndSshKey() {
        val existingLogin = VaultItemSummary(
            id = "l-1",
            name = "Example",
            subtitle = "user",
            kind = VaultCategory.Logins,
            username = "user",
            password = "pw",
            uri = "https://example.com",
            uriRules = listOf(VaultUriRule("https://example.com", 0)),
            customFields = listOf(VaultFieldEntry("cf-1", "Env", "staging", false, 0)),
        )
        val draft = ItemEditDraft(
            itemId = "l-1",
            name = "Example",
            username = "user",
            password = "pw",
            uri = "https://example.com",
            primaryUriMatchType = 3, // Exact
            customFields = listOf(
                VaultFieldEntry("cf-1", "Env", "prod", false, 0),
                VaultFieldEntry("cf-2", "Secret Token", "tok_123", true, 1),
            ),
        )
        val changes = buildEditChanges(existingLogin, draft)
        assertTrue(changes.any { it.fieldName() == "replaceUris" })
        assertTrue(changes.any { it.fieldName() == "replaceFields" })

        val existingSsh = VaultItemSummary(
            id = "s-1",
            name = "Deploy Key",
            subtitle = "SSH Keys",
            kind = VaultCategory.SshKeys,
            sshKeyFields = listOf(VaultFieldEntry("publicKey", "Public Key", "ssh-ed25519 OLD")),
        )
        val sshDraft = ItemEditDraft(
            itemId = "s-1",
            name = "Deploy Key",
            username = "",
            password = "",
            uri = "",
            sshKeyFields = mapOf("publicKey" to "ssh-ed25519 NEW", "keyFingerprint" to "SHA256:xyz"),
        )
        val sshChanges = buildEditChanges(existingSsh, sshDraft)
        assertTrue(sshChanges.any { it.fieldName() == "sshKey.publicKey" })
        assertTrue(sshChanges.any { it.fieldName() == "sshKey.keyFingerprint" })
    }

    @Test
    fun standardWriteSupportHandlesSshKeyCustomFieldsAndUriMatch() {
        val prepared = JSONObject()
            .put("name", "2.encName")
            .put("fields", JSONArray().put(JSONObject().put("name", "2.cfName").put("value", "2.cfVal").put("type", 1)))
            .put(
                "item",
                JSONObject()
                    .put("type", "sshKey")
                    .put("fields", JSONObject().put("publicKey", "2.pub").put("privateKey", "2.priv")),
            )
        val cipher = StandardVaultWriteSupport.toStandardCreatePayload(prepared)
        assertEquals(5, cipher.getInt("type"))
        assertEquals("2.pub", cipher.getJSONObject("sshKey").getString("publicKey"))
        assertEquals(1, cipher.getJSONArray("fields").length())

        val mutated = StandardVaultWriteSupport.applyEncryptedEditToCipher(
            cipher,
            JSONObject().put("field", "sshKey.keyFingerprint").put("value", "2.fp"),
        )
        assertEquals("2.fp", mutated.getJSONObject("sshKey").getString("keyFingerprint"))

        val mutatedFields = StandardVaultWriteSupport.applyEncryptedEditToCipher(
            mutated,
            JSONObject().put("field", "replaceFields").put("value", JSONArray()),
        )
        assertTrue(mutatedFields.isNull("fields"))
    }
}
