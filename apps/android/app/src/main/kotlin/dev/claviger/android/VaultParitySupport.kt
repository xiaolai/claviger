package dev.claviger.android

import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.Locale

enum class VaultUriMatchType(val wireValue: Int?, val labelKey: String) {
    Default(null, "Default"),
    Domain(0, "Base domain"),
    Host(1, "Host"),
    StartsWith(2, "Starts with"),
    Exact(3, "Exact"),
    Regex(4, "Regular expression"),
    Never(5, "Never"),
    ;

    companion object {
        fun fromWireValue(value: Int?): VaultUriMatchType =
            entries.firstOrNull { it.wireValue == value } ?: Default
    }
}

enum class VaultCustomFieldType(val wireValue: Int) {
    Text(0),
    Hidden(1),
    Boolean(2),
    Linked(3),
    ;

    companion object {
        fun fromWireValue(value: Int): VaultCustomFieldType =
            entries.firstOrNull { it.wireValue == value } ?: Text
    }
}

data class HibpBreachResult(
    val breachedCountsByItemId: Map<String, Int> = emptyMap(),
    val checkedPasswordCount: Int = 0,
    val checkedPrefixCount: Int = 0,
) {
    val breachedCount: Int get() = breachedCountsByItemId.size
}

/**
 * Privacy-preserving Have I Been Pwned k-anonymity password breach checker.
 * Only the first 5 uppercase hex characters of each password's SHA-1 hash are transmitted
 * to `https://api.pwnedpasswords.com/range/{prefix}` with `Add-Padding: true`.
 */
object HibpBreachChecker {
    private const val RANGE_ENDPOINT = "https://api.pwnedpasswords.com/range/"

    fun sha1HexUpper(secret: String): String {
        val digest = MessageDigest.getInstance("SHA-1")
            .digest(secret.toByteArray(Charsets.UTF_8))
        return buildString(40) {
            for (b in digest) {
                append(String.format(Locale.ROOT, "%02X", b.toInt() and 0xFF))
            }
        }
    }

    fun parseRangeResponse(body: String): Map<String, Int> {
        val out = HashMap<String, Int>()
        for (rawLine in body.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty()) continue
            val colon = line.indexOf(':')
            if (colon <= 0 || colon >= line.length - 1) continue
            val suffix = line.substring(0, colon).trim().uppercase(Locale.ROOT)
            val count = line.substring(colon + 1).trim().toIntOrNull() ?: continue
            if (suffix.length == 35 && count > 0) {
                out[suffix] = count
            }
        }
        return out
    }

    fun defaultFetchRange(prefix: String): String {
        require(prefix.length == 5 && prefix.all { it in '0'..'9' || it in 'A'..'F' }) {
            "Invalid SHA-1 k-anonymity prefix."
        }
        val url = URL(RANGE_ENDPOINT + prefix)
        val conn = (url.openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 10_000
            readTimeout = 10_000
            setRequestProperty("Add-Padding", "true")
            setRequestProperty("User-Agent", "Claviger-Android")
        }
        try {
            val code = conn.responseCode
            if (code != 200) {
                throw IllegalStateException("HIBP range lookup failed (HTTP $code).")
            }
            BufferedReader(InputStreamReader(conn.inputStream, Charsets.UTF_8)).use { reader ->
                return reader.readText()
            }
        } finally {
            conn.disconnect()
        }
    }

    fun checkVaultLogins(
        items: List<VaultItemSummary>,
        fetchRange: (String) -> String = ::defaultFetchRange,
    ): HibpBreachResult {
        val eligible = items.filter {
            it.kind == VaultCategory.Logins &&
                it.lifecycleState == "active" &&
                !it.reprompt &&
                it.collectionIds.isEmpty() &&
                it.password.isNotEmpty()
        }
        if (eligible.isEmpty()) {
            return HibpBreachResult()
        }
        val hashesByItemId = LinkedHashMap<String, Pair<String, String>>(eligible.size)
        val uniquePrefixes = LinkedHashSet<String>()
        for (item in eligible) {
            val sha1 = sha1HexUpper(item.password)
            val prefix = sha1.substring(0, 5)
            val suffix = sha1.substring(5)
            hashesByItemId[item.id] = prefix to suffix
            uniquePrefixes.add(prefix)
        }
        val prefixTables = HashMap<String, Map<String, Int>>(uniquePrefixes.size)
        for (prefix in uniquePrefixes) {
            prefixTables[prefix] = parseRangeResponse(fetchRange(prefix))
        }
        val breached = LinkedHashMap<String, Int>()
        for ((itemId, pair) in hashesByItemId) {
            val (prefix, suffix) = pair
            val count = prefixTables[prefix]?.get(suffix) ?: 0
            if (count > 0) {
                breached[itemId] = count
            }
        }
        return HibpBreachResult(
            breachedCountsByItemId = breached,
            checkedPasswordCount = eligible.size,
            checkedPrefixCount = uniquePrefixes.size,
        )
    }
}

/**
 * Computes a 0-100 Vault Security Health Score matching Claviger Desktop / iOS Watchtower.
 */
fun computeVaultHealthScore(
    report: WatchtowerLiteReport,
    breachedCount: Int = 0,
): Int {
    if (report.checkedCount == 0 && report.expiringCardItems.isEmpty() && breachedCount == 0) {
        return 100
    }
    var penalty = 0
    penalty += (breachedCount * 15).coerceAtMost(45)
    penalty += (report.weakItems.size * 8).coerceAtMost(30)
    penalty += (report.reusedItems.size * 6).coerceAtMost(25)
    penalty += (report.insecureHttpItems.size * 4).coerceAtMost(12)
    penalty += (report.missing2faItems.size * 3).coerceAtMost(12)
    penalty += (report.expiringCardItems.size * 5).coerceAtMost(10)
    return (100 - penalty).coerceIn(0, 100)
}

/**
 * Decrypted Bitwarden-compatible JSON exporter and Emergency Kit HTML/text builder.
 */
object VaultExportBuilder {
    fun buildDecryptedJson(
        items: List<VaultItemSummary>,
        folders: List<VaultFolderSummary>,
    ): String {
        val root = JSONObject()
        root.put("encrypted", false)
        val foldersArray = JSONArray()
        for (folder in folders) {
            foldersArray.put(
                JSONObject()
                    .put("id", folder.id)
                    .put("name", folder.name),
            )
        }
        root.put("folders", foldersArray)

        val itemsArray = JSONArray()
        for (item in items) {
            if (item.lifecycleState != "active") continue
            val obj = JSONObject()
            obj.put("id", item.id)
            obj.put("organizationId", JSONObject.NULL)
            obj.put("folderId", item.folderId?.takeIf { it.isNotBlank() } ?: JSONObject.NULL)
            obj.put(
                "type",
                when (item.kind) {
                    VaultCategory.Logins -> 1
                    VaultCategory.Notes -> 2
                    VaultCategory.Cards -> 3
                    VaultCategory.Identities -> 4
                    VaultCategory.SshKeys -> 5
                    else -> 2
                },
            )
            obj.put("reprompt", if (item.reprompt) 1 else 0)
            obj.put("name", item.name)
            obj.put("notes", item.notes.ifEmpty { JSONObject.NULL })
            obj.put("favorite", item.favorite)

            if (item.customFields.isNotEmpty()) {
                val fieldsArray = JSONArray()
                for (cf in item.customFields) {
                    fieldsArray.put(
                        JSONObject()
                            .put("name", cf.label)
                            .put("value", cf.value)
                            .put("type", cf.fieldType),
                    )
                }
                obj.put("fields", fieldsArray)
            }

            when (item.kind) {
                VaultCategory.Logins -> {
                    val login = JSONObject()
                    login.put("username", item.username.ifEmpty { JSONObject.NULL })
                    login.put("password", item.password.ifEmpty { JSONObject.NULL })
                    login.put("totp", item.totpSecret?.takeIf { it.isNotBlank() } ?: JSONObject.NULL)
                    val urisArray = JSONArray()
                    val rules = if (item.uriRules.isNotEmpty()) {
                        item.uriRules
                    } else {
                        (listOf(item.uri) + item.uris).map { it.trim() }.filter { it.isNotEmpty() }.distinct()
                            .map { VaultUriRule(it, null) }
                    }
                    for (rule in rules) {
                        urisArray.put(
                            JSONObject()
                                .put("uri", rule.uri)
                                .put("match", rule.matchType ?: JSONObject.NULL),
                        )
                    }
                    login.put("uris", urisArray)
                    obj.put("login", login)
                }
                VaultCategory.Notes -> {
                    obj.put("secureNote", JSONObject().put("type", 0))
                }
                VaultCategory.Cards -> {
                    val card = JSONObject()
                    for (field in item.cardFields) {
                        if (field.value.isNotEmpty()) card.put(field.id, field.value)
                    }
                    obj.put("card", card)
                }
                VaultCategory.Identities -> {
                    val identity = JSONObject()
                    for (field in item.identityFields) {
                        if (field.value.isNotEmpty()) identity.put(field.id, field.value)
                    }
                    obj.put("identity", identity)
                }
                VaultCategory.SshKeys -> {
                    val ssh = JSONObject()
                    for (field in item.sshKeyFields) {
                        if (field.value.isNotEmpty()) ssh.put(field.id, field.value)
                    }
                    obj.put("sshKey", ssh)
                }
                else -> {
                    obj.put("secureNote", JSONObject().put("type", 0))
                }
            }
            itemsArray.put(obj)
        }
        root.put("items", itemsArray)
        return root.toString(2)
    }

    fun buildEmergencyKitLines(
        accountEmail: String,
        vaultSource: String,
        activeItemCount: Int,
        folderCount: Int,
        generatedDate: String,
    ): List<String> = listOf(
        "CLAVIGER EMERGENCY KIT",
        "Generated: $generatedDate",
        "",
        "Account / Vault: ${accountEmail.ifBlank { "Local Vault" }}",
        "Source: ${vaultSource.ifBlank { "Local .claviger file" }}",
        "Vault Summary: $activeItemCount items across $folderCount folders",
        "",
        "MASTER PASSWORD (write by hand below — never stored in this file):",
        "____________________________________________________________",
        "",
        "RECOVERY CHECKLIST:",
        "1. Store this printed sheet in a physically secure location (safe or lockbox).",
        "2. Keep an encrypted .claviger backup copy in offline storage.",
        "3. Never photograph or upload your handwritten master password.",
        "4. To restore: install Claviger, open your .claviger backup or sign in to your server,",
        "   and unlock with your master password.",
    )
}
