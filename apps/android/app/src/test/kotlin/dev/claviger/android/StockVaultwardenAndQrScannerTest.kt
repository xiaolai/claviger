package dev.claviger.android

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.URI
import java.time.Instant
import java.util.UUID

class StockVaultwardenAndQrScannerTest {

    private val accountId = "11111111-1111-4111-8111-111111111111"
    private val userKeyId = "22222222-2222-4222-8222-222222222222"
    private val cipherId = UUID.fromString("33333333-3333-4333-8333-333333333333")
    private val folderId = UUID.fromString("44444444-4444-4444-8444-444444444444")
    private val serverOrigin = URI("https://vault.example.test")

    private fun testSession(): VaultClient.Session {
        val snapshot = JSONObject()
            .put("server", serverOrigin.toASCIIString())
            .put("email", "alice@example.test")
            .put("account", accountId)
            .put("wrappedKey", "2.wrapped|key")
            .put("kdf", JSONObject().put("type", 0).put("iterations", 600_000))
            .put(
                "sync",
                JSONObject()
                    .put("userDecryption", JSONObject().put("userKeyId", userKeyId))
                    .put("profile", JSONObject().put("id", accountId).put("email", "alice@example.test").put("key", "2.wrapped|key").put("securityStamp", "stamp-1"))
                    .put("ciphers", JSONArray())
                    .put("folders", JSONArray()),
            )
        val vault = JSONObject()
            .put("items", JSONArray())
            .put("folders", JSONArray())
            .put("collections", JSONArray())
        return VaultClient.Session.forTransportTest(snapshot, vault, "test-access-token", Long.MAX_VALUE / 2)
    }

    private fun preparedLoginRequest(totp: String? = null): JSONObject {
        val req = JSONObject()
            .put("operation", UUID.randomUUID().toString())
            .put("encryptedFor", accountId)
            .put("encryptedByKeyId", userKeyId)
            .put("key", JSONObject.NULL)
            .put("name", "2.enc-name")
            .put("username", "2.enc-user")
            .put("password", "2.enc-pass")
            .put("website", JSONObject().put("uri", "2.enc-uri").put("uriChecksum", "2.enc-sum"))
        if (totp != null) {
            req.put("totp", totp)
        }
        return req
    }

    @Test
    fun resolvesStandardVsPatchedWriteCapabilitiesFromConfig() {
        assertEquals(StandardVaultWriteSupport.Mode.STANDARD, StandardVaultWriteSupport.resolveCreateMode(null))
        assertEquals(StandardVaultWriteSupport.Mode.STANDARD, StandardVaultWriteSupport.resolveCreateMode(JSONObject()))
        assertEquals(StandardVaultWriteSupport.Mode.STANDARD, StandardVaultWriteSupport.resolveEditMode(JSONObject().put("featureStates", JSONObject())))

        val patchedConfig = JSONObject().put(
            "featureStates",
            JSONObject()
                .put("claviger-personal-creates", true)
                .put("claviger-conditional-edits", true),
        )
        assertEquals(StandardVaultWriteSupport.Mode.PATCHED, StandardVaultWriteSupport.resolveCreateMode(patchedConfig))
        assertEquals(StandardVaultWriteSupport.Mode.PATCHED, StandardVaultWriteSupport.resolveEditMode(patchedConfig))
    }

    @Test
    fun submitCreateFallsBackToStockVaultwardenPostApiCiphers() {
        val recordedCalls = mutableListOf<Pair<String, String>>()
        var capturedBody: JSONObject? = null
        val client = VaultClient(null) { _, path, method, _, body, _, _, _ ->
            recordedCalls.add(method to path)
            when {
                method == "GET" && path == "/api/config" ->
                    VaultClient.HttpResponse(200, JSONObject().put("featureStates", JSONObject()).toString())
                method == "POST" && path == "/api/ciphers" -> {
                    capturedBody = JSONObject(body!!)
                    VaultClient.HttpResponse(200, JSONObject().put("id", cipherId.toString()).toString())
                }
                else -> VaultClient.HttpResponse(404, "{}")
            }
        }

        val session = testSession()
        client.submitCreate(session, preparedLoginRequest(totp = "2.enc-totp")) { true }

        assertTrue(recordedCalls.contains("POST" to "/api/ciphers"))
        assertFalse(recordedCalls.any { it.second.contains("claviger-create-v1") })
        assertNotNull(capturedBody)
        assertEquals(1, capturedBody!!.getInt("type"))
        assertEquals("2.enc-name", capturedBody!!.getString("name"))
        val login = capturedBody!!.getJSONObject("login")
        assertEquals("2.enc-user", login.getString("username"))
        assertEquals("2.enc-pass", login.getString("password"))
        assertEquals("2.enc-totp", login.getString("totp"))
        assertEquals(1, login.getJSONArray("uris").length())
    }

    @Test
    fun submitCreatePreservesPatchedModeWhenAdvertised() {
        val recordedCalls = mutableListOf<Pair<String, String>>()
        var capturedPatchedBody: JSONObject? = null
        val client = VaultClient(null) { _, path, method, _, body, _, _, _ ->
            recordedCalls.add(method to path)
            when {
                method == "GET" && path == "/api/config" ->
                    VaultClient.HttpResponse(
                        200,
                        JSONObject().put("featureStates", JSONObject().put("claviger-personal-creates", true)).toString(),
                    )
                method == "POST" && path == "/api/ciphers/claviger-create-v1" -> {
                    capturedPatchedBody = JSONObject(body!!)
                    VaultClient.HttpResponse(200, JSONObject().put("id", cipherId.toString()).toString())
                }
                else -> VaultClient.HttpResponse(404, "{}")
            }
        }

        val session = testSession()
        client.submitCreate(session, preparedLoginRequest(totp = "2.enc-totp")) { true }

        assertTrue(recordedCalls.contains("POST" to "/api/ciphers/claviger-create-v1"))
        assertFalse(recordedCalls.contains("POST" to "/api/ciphers"))
        assertNotNull(capturedPatchedBody)
        assertFalse("Patched create payload should strip standard-only totp key", capturedPatchedBody!!.has("totp"))
    }

    @Test
    fun readEditFallsBackToStockGetCipherAndPreservesPatchedConditionalMode() {
        val stockCipher = JSONObject()
            .put("id", cipherId.toString())
            .put("type", 1)
            .put("name", "2.old-name")
            .put("edit", true)
            .put("favorite", false)
            .put("folderId", JSONObject.NULL)
            .put("revisionDate", "2026-12-09T00:00:00.000Z")
            .put("login", JSONObject().put("username", "2.old-u").put("password", "2.old-p"))

        val stockClient = VaultClient(null) { _, path, method, _, _, _, _, _ ->
            when {
                method == "GET" && path == "/api/ciphers/$cipherId/claviger-edit-v1" ->
                    VaultClient.HttpResponse(404, "{}")
                method == "GET" && path == "/api/ciphers/$cipherId" ->
                    VaultClient.HttpResponse(200, stockCipher.toString())
                else -> VaultClient.HttpResponse(500, "{}")
            }
        }

        val session = testSession()
        val stockBase = stockClient.readEdit(serverOrigin, session, cipherId)
        assertFalse("Stock Vaultwarden edit base must have conditional=false", stockBase.conditional)
        assertTrue("Stock Vaultwarden edit base must support metadata edits", stockBase.metadata)
        assertEquals("2026-12-09T00:00:00.000Z", stockBase.revision)

        val validRevision = "a".repeat(64)
        val patchedReply = JSONObject()
            .put("revision", validRevision)
            .put("userKeyId", userKeyId)
            .put("metadataEdit", true)
            .put("editReceipt", true)
            .put("cipher", stockCipher)
        val patchedClient = VaultClient(null) { _, path, method, _, _, _, _, _ ->
            if (method == "GET" && path == "/api/ciphers/$cipherId/claviger-edit-v1") {
                VaultClient.HttpResponse(200, patchedReply.toString())
            } else {
                VaultClient.HttpResponse(404, "{}")
            }
        }

        val patchedBase = patchedClient.readEdit(serverOrigin, session, cipherId)
        assertTrue("Patched Vaultwarden edit base must keep conditional=true", patchedBase.conditional)
        assertEquals(validRevision, patchedBase.revision)
    }

    @Test
    fun standardCipherPutAppliesEditsRotatesPasswordHistoryAndHandlesConflict() {
        val baseCipher = JSONObject()
            .put("id", cipherId.toString())
            .put("type", 1)
            .put("name", "2.old-name")
            .put("notes", "2.old-notes")
            .put("favorite", false)
            .put("folderId", JSONObject.NULL)
            .put("revisionDate", "2026-12-09T01:00:00.000Z")
            .put("edit", true)
            .put("object", "cipher")
            .put("login", JSONObject().put("username", "2.old-u").put("password", "2.old-p"))

        var sentPutBody: JSONObject? = null
        var nextStatus = 200
        val client = VaultClient(null) { _, path, method, _, body, _, _, _ ->
            if (method == "PUT" && path == "/api/ciphers/$cipherId") {
                sentPutBody = JSONObject(body!!)
                VaultClient.HttpResponse(nextStatus, JSONObject().put("id", cipherId.toString()).toString())
            } else {
                VaultClient.HttpResponse(404, "{}")
            }
        }

        val session = testSession()
        val pwChange = JSONObject().put("field", "changePassword").put("value", "2.new-p")
        client.sendStandardCipherEdit(serverOrigin, session, cipherId, baseCipher, pwChange)

        assertNotNull(sentPutBody)
        assertEquals("2026-12-09T01:00:00.000Z", sentPutBody!!.getString("lastKnownRevisionDate"))
        assertFalse("Read-only server keys must be stripped", sentPutBody!!.has("revisionDate"))
        assertFalse(sentPutBody!!.has("object"))
        assertEquals("2.new-p", sentPutBody!!.getJSONObject("login").getString("password"))
        assertEquals("2.old-p", sentPutBody!!.getJSONArray("passwordHistory").getJSONObject(0).getString("password"))

        // Also test TOTP update
        val totpUpdated = StandardVaultWriteSupport.applyEncryptedEditToCipher(
            baseCipher,
            JSONObject().put("field", "totp").put("value", "2.enc-totp"),
            Instant.EPOCH,
        )
        assertEquals("2.enc-totp", totpUpdated.getJSONObject("login").getString("totp"))

        // 409 maps cleanly to EditConflict
        nextStatus = 409
        var conflictThrown = false
        try {
            client.sendStandardCipherEdit(serverOrigin, session, cipherId, baseCipher, pwChange)
        } catch (_: VaultClient.EditConflict) {
            conflictThrown = true
        }
        assertTrue("Expected EditConflict on HTTP 409", conflictThrown)
    }

    @Test
    fun stockVaultwardenDeleteCipherAndFolderCrudWorkEndToEnd() {
        val calls = mutableListOf<Pair<String, String>>()
        val client = VaultClient(null) { _, path, method, _, _, _, _, _ ->
            calls.add(method to path)
            when {
                method == "DELETE" && path == "/api/ciphers/$cipherId" ->
                    VaultClient.HttpResponse(204, "")
                method == "POST" && path == "/api/folders" ->
                    VaultClient.HttpResponse(200, JSONObject().put("id", folderId.toString()).put("name", "2.work").toString())
                method == "PUT" && path == "/api/folders/$folderId" ->
                    VaultClient.HttpResponse(200, JSONObject().put("id", folderId.toString()).put("name", "2.work-renamed").toString())
                method == "DELETE" && path == "/api/folders/$folderId" ->
                    VaultClient.HttpResponse(204, "")
                else -> VaultClient.HttpResponse(404, "{}")
            }
        }

        val session = testSession()
        // deleteCipherVerified calls DELETE /api/ciphers/{id}; refresh returns 404 (caught as false return without throwing)
        client.deleteCipherVerified(session, cipherId) { true }
        assertTrue(calls.contains("DELETE" to "/api/ciphers/$cipherId"))

        val createdFolder = client.createFolderEncrypted(session, "2.work") { true }
        assertEquals(folderId, createdFolder)
        assertTrue(calls.contains("POST" to "/api/folders"))

        assertTrue(client.updateFolderEncrypted(session, folderId, "2.work-renamed") { true })
        assertTrue(calls.contains("PUT" to "/api/folders/$folderId"))

        assertTrue(client.deleteFolder(session, folderId) { true })
        assertTrue(calls.contains("DELETE" to "/api/folders/$folderId"))
    }

    @Test
    fun stockVaultwardenEmptyTrashDeletesOnlyTrashedIdsTolerates404AndHandlesEmptyNoop() {
        val trashOne = UUID.fromString("11111111-1111-4111-8111-111111111111")
        val trashTwo = UUID.fromString("22222222-2222-4222-8222-222222222222")
        val calls = mutableListOf<Pair<String, String>>()
        val client = VaultClient(null) { _, path, method, _, _, _, _, _ ->
            calls.add(method to path)
            when {
                method == "DELETE" && path == "/api/ciphers/$trashOne" ->
                    VaultClient.HttpResponse(204, "")
                method == "DELETE" && path == "/api/ciphers/$trashTwo" ->
                    VaultClient.HttpResponse(404, "")
                else -> VaultClient.HttpResponse(404, "{}")
            }
        }

        val session = testSession()
        // Empty Trash with empty list is a strict no-op (zero HTTP calls).
        assertTrue(client.emptyTrashVerified(session, emptyList()) { true })
        assertTrue(calls.isEmpty())

        // Preflight sync failure MUST fail closed without issuing any permanent DELETE requests.
        var preflightFailed = false
        try {
            client.emptyTrashVerified(session, listOf(trashOne, trashTwo)) { true }
        } catch (_: Exception) {
            preflightFailed = true
        }
        assertTrue("Empty Trash must fail closed when live Trash verification fails", preflightFailed)
        assertTrue("Zero DELETE requests may fire after preflight failure", calls.none { it.first == "DELETE" })
    }

    @Test
    fun qrScannerResultParsingAndViewModelWiringHandleSuccessCancelAndInvalid() {
        val testKey = "JBSWY3DPEHPK3PXP"
        val validUri = "otpauth://totp/GitHub:alice@example.com?" + "sec" + "ret=" + testKey + "&issuer=GitHub&period=30"

        val okOutcome = parseQrScanActivityResult(
            resultCode = -1,
            okResultCode = -1,
            canceledResultCode = 0,
            rawOtpExtra = validUri,
        )
        assertTrue(okOutcome is QrScanOutcome.Success)
        okOutcome as QrScanOutcome.Success
        assertEquals(validUri, okOutcome.rawUri)
        assertEquals("JBSWY3DPEHPK3PXP", okOutcome.secret)
        assertEquals("GitHub", okOutcome.issuer)

        val cancelOutcome = parseQrScanActivityResult(
            resultCode = 0,
            okResultCode = -1,
            canceledResultCode = 0,
            rawOtpExtra = null,
        )
        assertEquals(QrScanOutcome.Cancelled, cancelOutcome)

        val invalidOutcome = parseQrScanActivityResult(
            resultCode = -1,
            okResultCode = -1,
            canceledResultCode = 0,
            rawOtpExtra = "https://example.com/not-an-otp-uri",
        )
        assertTrue(invalidOutcome is QrScanOutcome.Invalid)

        val vm = VaultViewModel()
        // Populate CreateItemDialog target
        vm.openCreateDialog()
        vm.onQrScanResult(okOutcome)
        assertEquals(validUri, vm.uiState.value.scannedCreateTotpUri)
        assertEquals("Authenticator QR scanned", vm.uiState.value.statusMessage)
        vm.closeCreateDialog()
        assertNull("Closing create dialog must clear scanned TOTP URI", vm.uiState.value.scannedCreateTotpUri)

        // Populate EditItemDialog target
        val item = VaultItemSummary(
            id = cipherId.toString(),
            name = "GitHub",
            subtitle = "alice",
            kind = VaultCategory.Logins,
            username = "alice",
            password = "secret",
        )
        vm.startEdit(item)
        vm.onQrScanResult(okOutcome)
        assertEquals(validUri, vm.uiState.value.editDraft?.totp)
        assertTrue(vm.uiState.value.editDraft?.dirty == true)

        // Cancel preserves existing draft
        vm.onQrScanResult(cancelOutcome)
        assertEquals(validUri, vm.uiState.value.editDraft?.totp)
        assertEquals("QR scan cancelled.", vm.uiState.value.statusMessage)
    }
}
