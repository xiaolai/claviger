package dev.claviger.android

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.nio.file.Files
import java.time.Instant
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit.SECONDS

class LocalVaultTransactionTest {
    private val now = Instant.parse("2026-12-11T10:00:00Z")

    @Test fun overlappingWritesPreservePasskeyFavoriteAndTrashInBothOrders() {
        val created = createLogin(snapshot(), "wire-name")
        val body = loginBody("passkey login").apply {
            getJSONObject("login").put("fido2Credentials", JSONArray().put(JSONObject().put("credentialId", "wire-id")))
        }
        val passkey: (JSONObject) -> JSONObject = {
            PasskeyWriteSupport.applyStandardCipherToSnapshot(it, body, null, "wire-id", now).updatedSnapshot
        }
        val item: (JSONObject) -> JSONObject = { latest ->
            val favorite = LocalVaultMutationSupport.setFavoriteInSnapshot(latest, created.targetId, true, now)
            LocalVaultMutationSupport.applyLifecycleInSnapshot(favorite, created.targetId, ItemLifecycleAction.Trash, now)
        }
        for ((first, second) in listOf(passkey to item, item to passkey)) {
            val reopened = overlap(created.updatedSnapshot, first, second)
            val ciphers = ciphers(reopened)
            assertEquals(2, ciphers.length())
            assertTrue(ciphers.getJSONObject(0).getBoolean("favorite"))
            assertEquals(now.toString(), ciphers.getJSONObject(0).getString("deletedDate"))
            assertTrue(PasskeyWriteSupport.containsEncryptedCredentialId(ciphers.getJSONObject(1).getJSONObject("login"), "wire-id"))
            // A browser result can be canceled after commit; retry doesn't add a duplicate.
            assertEquals(reopened.toString(), passkey(reopened).toString())
        }
    }

    @Test fun invalidationAndVaultReplacementRejectStaleWrites() {
        val opened = snapshot()
        var stored = JSONObject(opened.toString())
        var current = true
        val lock = Any()
        val read = LocalVaultTransaction.Read { stored }
        val write = LocalVaultTransaction.Write { stored = it }
        assertThrows(IllegalStateException::class.java) {
            LocalVaultTransaction.update(lock, opened, { current }, read, write) {
                current = false
                it.getJSONObject("sync").put("ciphers", JSONArray().put(JSONObject()))
                it
            }
        }
        assertEquals(0, ciphers(stored).length())
        stored.put("wrappedKey", "new vault key")
        assertThrows(SecurityException::class.java) {
            LocalVaultTransaction.update(lock, opened, { true }, read, write) { error("must not run") }
        }
    }

    // opt-in on hosts with the real JNI bridge built and linked to core/native-sdk
    @Test fun realNativeReaderReopensOverlappingChangesAndValidatesPasskey() {
        assumeTrue(!System.getenv("CLAVIGER_TEST_NATIVE_LIB_DIR").isNullOrBlank())
        val password = "synthetic native test only"
        val kdf = JSONObject().put("type", 0).put("iterations", 5000)
        val native = NativeSdk.execute(JSONObject().put("op", "create-local-vault")
            .put("password", password).put("kdf", kdf), null) as JSONObject
        val saltHex = java.util.Base64.getDecoder().decode(native.getString("salt"))
            .joinToString("") { "%02x".format(it) }
        val wrapped = native.getString("wrappedKey")
        val opened = snapshot().put("wrappedKey", wrapped).put("kdf", kdf).put("localSaltHex", saltHex)
        val profile = JSONObject().put("email", opened.getString("email"))
            .put("id", opened.getString("account")).put("key", wrapped).put("securityStamp", "test-stamp")
        opened.getJSONObject("sync").put("profile", profile)
        val client = VaultClient(null)
        for (append in listOf(false, true)) {
            client.unlock(JSONObject(opened.toString()), password).use { session ->
                val encrypted = NativeSdk.execute(JSONObject().put("op", "encrypt-item")
                    .put("name", "Example login").put("operation", UUID.randomUUID().toString()).put("notes", "")
                    .put("login", JSONObject().put("website", "https://example.test/")
                        .put("password", "fixture").put("username", "name")
                        .put("checksum", java.util.Base64.getEncoder().encodeToString(java.security.MessageDigest
                            .getInstance("SHA-256").digest("https://example.test/".toByteArray())))), session.key) as JSONObject
                val wireLogin = encrypted.getJSONObject("login")
                val loginRequest = JSONObject().put("name", encrypted.getString("name"))
                    .put("username", wireLogin.getString("username")).put("password", wireLogin.getString("password"))
                    .put("website", JSONObject().put("uri", wireLogin.getString("website"))
                        .put("uriChecksum", wireLogin.getString("checksum")))
                val login = LocalVaultMutationSupport.createCipherInSnapshot(session.snapshot,
                    StandardVaultWriteSupport.toStandardCreatePayload(loginRequest), now)
                lateinit var passkeyId: UUID
                lateinit var response: JSONObject
                val passkey: (JSONObject) -> JSONObject = { latest ->
                    val records = ciphers(latest)
                    val prepared = NativeSdk.execute(JSONObject().put("op", "website-passkey-registration")
                        .put("origin", "https://example.test").put("rpId", "example.test")
                        .put("clientDataHash", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
                        .put("userHandle", "AQID").put("userName", "fixture").put("userDisplayName", "Fixture")
                        .put("ciphers", records).put("excludedCredentialIds", JSONArray())
                        .put("item", if (append) records.getJSONObject(0) else JSONObject.NULL), session.key) as JSONObject
                    response = prepared.getJSONObject("response")
                    val wire = prepared.getJSONObject("standardCipher")
                    val applied = PasskeyWriteSupport.applyStandardCipherToSnapshot(latest, wire.getJSONObject("body"),
                        if (append) login.targetId else null, wire.getString("encryptedCredentialId"), now.plusSeconds(2))
                    passkeyId = applied.cipherId
                    PasskeyWriteSupport.requireLocalReadback(
                        VaultClient.decryptLocalSnapshot(applied.updatedSnapshot, session.key), passkeyId, response)
                    applied.updatedSnapshot
                }
                val item: (JSONObject) -> JSONObject = { latest ->
                    val favorite = LocalVaultMutationSupport.setFavoriteInSnapshot(latest, login.targetId, true, now.plusSeconds(3))
                    if (append) favorite else LocalVaultMutationSupport.applyLifecycleInSnapshot(
                        favorite, login.targetId, ItemLifecycleAction.Trash, now.plusSeconds(4))
                }
                for ((first, second) in listOf(passkey to item, item to passkey)) {
                    val committed = overlap(login.updatedSnapshot, first, second)
                    val envelope = LocalVaultMutationSupport.sealSnapshotBytes(committed, password)
                    LocalVaultImport.decryptEnvelope(LocalVaultImport.parseEnvelope(envelope), password).use { decrypted ->
                        val reopened = LocalVaultImport.buildSnapshotFromDecryptedEnvelope(decrypted)
                        client.unlock(reopened, password).use { reopenedSession ->
                            PasskeyWriteSupport.requireLocalReadback(reopenedSession.vault, passkeyId, response)
                            if (append) {
                                assertEquals(1, reopenedSession.vault.getJSONArray("items").length())
                                assertTrue(reopenedSession.vault.getJSONArray("items").getJSONObject(0).getBoolean("favorite"))
                            } else {
                                val trash = reopenedSession.vault.getJSONArray("inactive").getJSONObject(0)
                                assertEquals(login.targetId.toString(), trash.getString("id"))
                                assertEquals("trash", trash.getString("state"))
                                val restored = LocalVaultMutationSupport.applyLifecycleInSnapshot(reopened, login.targetId, ItemLifecycleAction.Restore)
                                val projection = VaultClient.decryptLocalSnapshot(restored, reopenedSession.key)
                                assertTrue(projection.getJSONArray("items").getJSONObject(0).getBoolean("favorite"))
                                PasskeyWriteSupport.requireLocalReadback(projection, passkeyId, response)
                            }
                        }
                    }
                }
            }
        }
    }

    private fun overlap(opened: JSONObject, first: (JSONObject) -> JSONObject, second: (JSONObject) -> JSONObject): JSONObject {
        val file = Files.createTempFile("claviger-local-transaction-test", ".json").toFile()
        file.writeText(opened.toString())
        val lock = Any()
        val firstInside = CountDownLatch(1)
        val secondThread = java.util.concurrent.atomic.AtomicReference<Thread>()
        val secondStarted = CountDownLatch(1)
        val release = CountDownLatch(1)
        val workers = Executors.newFixedThreadPool(2)
        val read = LocalVaultTransaction.Read { JSONObject(file.readText()) }
        val write = LocalVaultTransaction.Write { file.writeText(it.toString()) }
        try {
            val a = workers.submit {
                LocalVaultTransaction.update(lock, JSONObject(opened.toString()), { true }, read, write) {
                    firstInside.countDown()
                    assertTrue(release.await(10, SECONDS))
                    first(it)
                }
            }
            assertTrue(firstInside.await(10, SECONDS))
            val b = workers.submit {
                val stale = JSONObject(opened.toString())
                secondThread.set(Thread.currentThread())
                secondStarted.countDown()
                LocalVaultTransaction.update(lock, stale, { true }, read, write, second)
            }
            assertTrue(secondStarted.await(10, SECONDS))
            val deadline = System.nanoTime() + SECONDS.toNanos(5)
            while (secondThread.get().state != Thread.State.BLOCKED && !b.isDone && System.nanoTime() < deadline) {
                Thread.sleep(1)
            }
            assertEquals(Thread.State.BLOCKED, secondThread.get().state)
            release.countDown()
            a.get(20, SECONDS)
            b.get(20, SECONDS)
            return read.read()
        } finally {
            release.countDown()
            workers.shutdownNow()
            workers.awaitTermination(10, SECONDS)
            file.delete()
        }
    }

    private fun ciphers(snapshot: JSONObject) = snapshot.getJSONObject("sync").getJSONArray("ciphers")
    private fun snapshot() = JSONObject().put("server", "local://vault").put("email", "fixture@example.test")
        .put("account", "2c76b304-e080-49bb-9ecc-1777487e64e8").put("wrappedKey", "test-key")
        .put("kdf", JSONObject().put("type", 0).put("iterations", 5000))
        .put("sync", JSONObject().put("ciphers", JSONArray()).put("folders", JSONArray()))
    private fun loginBody(name: String) = JSONObject().put("type", 1).put("name", name).put("reprompt", 0)
        .put("favorite", false).put("login", JSONObject())
    private fun createLogin(snapshot: JSONObject, name: String) =
        LocalVaultMutationSupport.createCipherInSnapshot(snapshot, loginBody(name), now)
}
