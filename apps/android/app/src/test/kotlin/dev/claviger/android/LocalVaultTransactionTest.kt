package dev.claviger.android

import android.content.ContextWrapper
import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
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

    @Test fun keyfileVaultRejectsStorageExportMirrorAndRegistrationWithoutChangingTheEnvelope() {
        val dir = Files.createTempDirectory("claviger-keyfile-guard-test").toFile()
        val original = dir.resolve("local-vault.claviger")
        val password = "fixture password"
        val keyfile = "fixture keyfile".toByteArray()
        val derive = { pw: String, salt: String, _: LocalVaultKdf ->
            DerivedLocalKeys(java.security.MessageDigest.getInstance("SHA-256").digest("$pw:$salt".toByteArray()), "unused")
        }
        try {
            val base = createLogin(snapshot(), "fixture")
            // A prewrapped envelope deliberately claims no keyfile in its inner JSON.
            base.updatedSnapshot.put("localKeyfileRequired", false)
            val envelope = LocalVaultImport.sealEnvelope(base.updatedSnapshot.toString(), password,
                LocalVaultKdf(0, 5000), keyfileData = keyfile, keyDeriver = derive)
            original.writeBytes(envelope)
            val parsed = LocalVaultImport.parseAndValidate(original.readBytes(), original.name)
            assertTrue(parsed.requiresKeyfile)
            val opened = LocalVaultImport.decryptEnvelope(parsed.encryptedEnvelope!!, password, keyfile, derive).use {
                LocalVaultImport.buildSnapshotFromDecryptedEnvelope(it)
            }
            assertTrue(LocalVaultImport.requiresKeyfile(opened))
            val ctx = object : ContextWrapper(null) { override fun getNoBackupFilesDir() = dir }
            val storage = VaultStore(ctx)
            val session = VaultClient.Session(opened, null, null, null)
            val ui = VaultViewModel()
            ui.attachSession(session, emptyList())
            assertTrue(ui.uiState.value.keyfileReadOnly)
            ui.openCreateDialog()
            assertFalse(ui.uiState.value.isCreateDialogOpen)

            val folder = UUID.randomUUID()
            val mutations: List<(JSONObject) -> JSONObject> = listOf(
                { LocalVaultMutationSupport.createCipherInSnapshot(it, loginBody("new"), now).updatedSnapshot },
                { LocalVaultMutationSupport.updateCipherInSnapshot(it, base.targetId, listOf(JSONObject().put("field", "name").put("value", "edited")), now) },
                { LocalVaultMutationSupport.setFavoriteInSnapshot(it, base.targetId, true, now) },
                { LocalVaultMutationSupport.applyLifecycleInSnapshot(it, base.targetId, ItemLifecycleAction.Trash, now) },
                { LocalVaultMutationSupport.createFolderInSnapshot(it, "new folder", now).updatedSnapshot },
                { LocalVaultMutationSupport.renameFolderInSnapshot(it, folder, "renamed", now) },
                { LocalVaultMutationSupport.deleteFolderFromSnapshot(it, folder, now) },
            )
            for (change in mutations) {
                var called = false
                val denied = assertThrows(SecurityException::class.java) {
                    storage.updateLocal(opened, { true }) { called = true; change(it) }
                }
                assertEquals(LocalVaultImport.KEYFILE_READ_ONLY, denied.message)
                assertFalse(called)
            }
            assertThrows(SecurityException::class.java) { storage.save(opened) }
            assertThrows(SecurityException::class.java) {
                VaultClient(null).registerWebsitePasskey(session, null, null, password, storage) { true }
            }
            assertThrows(SecurityException::class.java) {
                LocalVaultMutationSupport.sealSnapshotBytes(
                    opened,
                    password,
                    keyDeriver = { _, _, _ -> error("must not derive") },
                )
            }
            val export = dir.resolve("export.claviger")
            assertThrows(SecurityException::class.java) {
                LocalVaultMutationSupport.sealAndWriteLocalVault(opened, password, export, derive)
            }
            assertFalse(export.exists())
            storage.mirrorLocalEnvelopeBestEffort(opened, password)
            assertArrayEquals(envelope, original.readBytes())
            assertFalse(dir.resolve("snapshot.v1").exists())
            val preserved = LocalVaultImport.parseEnvelope(original.readBytes())
            assertThrows(IllegalArgumentException::class.java) {
                LocalVaultImport.decryptEnvelope(preserved, password, keyDeriver = derive)
            }
            assertThrows(IllegalArgumentException::class.java) {
                LocalVaultImport.decryptEnvelope(preserved, password, "wrong keyfile".toByteArray(), derive)
            }
            LocalVaultImport.decryptEnvelope(preserved, password, keyfile, derive).use {
                assertTrue(LocalVaultImport.buildSnapshotFromDecryptedEnvelope(it).let(LocalVaultImport::requiresKeyfile))
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test fun stagedAppendRejectsAConcurrentFavoriteAndFreshAppendKeepsExistingCredentials() {
        val base = createLogin(snapshot(), "fixture")
        val first = append(base.updatedSnapshot, base.targetId, "first", now.toString(), now.plusSeconds(1))
        val staleRevision = ciphers(first).getJSONObject(0).getString("revisionDate")
        val favorite: (JSONObject) -> JSONObject = {
            // Simulate equal clock ticks for both writes; favorite must still advance the revision.
            LocalVaultMutationSupport.setFavoriteInSnapshot(it, base.targetId, true, Instant.parse(staleRevision))
        }
        val afterConflict = overlap(first, favorite, { latest ->
            assertThrows(VaultClient.EditConflict::class.java) {
                append(latest, base.targetId, "second", staleRevision, now.plusSeconds(2))
            }
            latest
        })
        val cipher = ciphers(afterConflict).getJSONObject(0)
        assertTrue(cipher.getBoolean("favorite"))
        assertEquals(listOf("first"), ids(afterConflict))
        // Even if the staged list omits existing credentials, the latest snapshot keeps them.
        val fresh = append(afterConflict, base.targetId, "second", cipher.getString("revisionDate"), now.plusSeconds(3))
        assertEquals(listOf("first", "second"), ids(fresh))
        assertTrue(ciphers(fresh).getJSONObject(0).getBoolean("favorite"))
        assertEquals(fresh.toString(), append(fresh, base.targetId, "second", staleRevision, now.plusSeconds(4)).toString())
    }

    @Test fun twoStagedAppendsWithoutRevisionsCannotReplaceAPasskey() {
        val base = createLogin(snapshot(), "fixture")
        val first = append(base.updatedSnapshot, base.targetId, "original", now.toString(), now.plusSeconds(1))
        ciphers(first).getJSONObject(0).remove("revisionDate") // Legacy/imported login.
        val rejectAppend: (String) -> (JSONObject) -> JSONObject = { id -> { latest ->
            assertThrows(VaultClient.EditConflict::class.java) {
                append(latest, base.targetId, id, null, now.plusSeconds(2))
            }
            latest
        } }
        val committed = overlap(first, rejectAppend("one"), rejectAppend("two"))
        assertEquals(first.toString(), committed.toString())
        assertEquals(listOf("original"), ids(committed))
        val revised = LocalVaultMutationSupport.setFavoriteInSnapshot(committed, base.targetId, true, now.plusSeconds(3))
        assertThrows(VaultClient.EditConflict::class.java) { append(revised, base.targetId, "one", null, now.plusSeconds(4)) }
        assertEquals(listOf("original"), ids(revised))
    }

    private fun append(snapshot: JSONObject, id: UUID, stagedId: String, revision: String?, at: Instant): JSONObject {
        val body = JSONObject().put("login", JSONObject().put("fido2Credentials",
            JSONArray().put(JSONObject().put("credentialId", stagedId))))
        if (revision != null) body.put("lastKnownRevisionDate", revision)
        return PasskeyWriteSupport.applyStandardCipherToSnapshot(snapshot, body, id, stagedId, at).updatedSnapshot
    }

    private fun ids(snapshot: JSONObject): List<String> {
        val credentials = ciphers(snapshot).getJSONObject(0).getJSONObject("login").getJSONArray("fido2Credentials")
        return List(credentials.length()) { credentials.getJSONObject(it).getString("credentialId") }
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
                fun stage(latest: JSONObject): JSONObject {
                    val records = ciphers(latest)
                    return NativeSdk.execute(JSONObject().put("op", "website-passkey-registration")
                        .put("origin", "https://example.test").put("rpId", "example.test")
                        .put("clientDataHash", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
                        .put("userHandle", "AQID").put("userName", "fixture").put("userDisplayName", "Fixture")
                        .put("ciphers", records).put("excludedCredentialIds", JSONArray())
                        .put("item", if (append) records.getJSONObject(0) else JSONObject.NULL), session.key) as JSONObject
                }
                fun apply(latest: JSONObject, prepared: JSONObject): PasskeyWriteSupport.LocalMutationResult {
                    val wire = prepared.getJSONObject("standardCipher")
                    return PasskeyWriteSupport.applyStandardCipherToSnapshot(latest, wire.getJSONObject("body"),
                        if (append) login.targetId else null, wire.getString("encryptedCredentialId"), now.plusSeconds(2))
                }
                val passkey: (JSONObject) -> JSONObject = { latest ->
                    val prepared = stage(latest)
                    response = prepared.getJSONObject("response")
                    val applied = apply(latest, prepared)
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
                    var committed = overlap(login.updatedSnapshot, first, second)
                    val secondResponse = if (append) {
                        val staged = stage(committed)
                        val changed = LocalVaultMutationSupport.setFavoriteInSnapshot(committed, login.targetId, true, now.plusSeconds(8))
                        assertThrows(VaultClient.EditConflict::class.java) { apply(changed, staged) }
                        val fresh = stage(changed)
                        committed = apply(changed, fresh).updatedSnapshot
                        fresh.getJSONObject("response")
                    } else null
                    val envelope = LocalVaultMutationSupport.sealSnapshotBytes(committed, password)
                    LocalVaultImport.decryptEnvelope(LocalVaultImport.parseEnvelope(envelope), password).use { decrypted ->
                        val reopened = LocalVaultImport.buildSnapshotFromDecryptedEnvelope(decrypted)
                        client.unlock(reopened, password).use { reopenedSession ->
                            PasskeyWriteSupport.requireLocalReadback(reopenedSession.vault, passkeyId, response)
                            if (secondResponse != null) {
                                PasskeyWriteSupport.requireLocalReadback(reopenedSession.vault, passkeyId, secondResponse)
                                val items = reopenedSession.vault.getJSONArray("items")
                                assertEquals(1, items.length())
                                assertTrue(items.getJSONObject(0).getBoolean("favorite"))
                                assertEquals(2, items.getJSONObject(0).getJSONArray("fido2Credentials").length())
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

    @Test
    fun clearRemovesLocalEnvelopeMirrorAndTempFile() {
        val dir = Files.createTempDirectory("claviger-clear-mirror-test").toFile()
        try {
            val ctx = object : ContextWrapper(null) { override fun getNoBackupFilesDir() = dir }
            val storage = VaultStore(ctx)
            val mirror = storage.localEnvelopeFile()
            val mirrorTmp = dir.resolve("local-vault.claviger.tmp")
            val hiddenAtomicTmp = dir.resolve(".local-vault.claviger.123456789.tmp")
            val unrelatedFile = dir.resolve("keep-me.tmp")
            mirror.writeText("encrypted-mirror")
            mirrorTmp.writeText("temp-mirror")
            hiddenAtomicTmp.writeText("interrupted-atomic-mirror")
            unrelatedFile.writeText("unrelated")
            assertTrue(mirror.exists())
            assertTrue(mirrorTmp.exists())
            assertTrue(hiddenAtomicTmp.exists())

            val resetBefore = VaultStore.resetEpoch()
            storage.clear()

            assertTrue("Sign-out clear() must advance resetEpoch", VaultStore.resetEpoch() > resetBefore)
            assertFalse("Sign-out clear() must delete local-vault.claviger mirror", mirror.exists())
            assertFalse("Sign-out clear() must delete local-vault.claviger.tmp", mirrorTmp.exists())
            assertFalse("Sign-out clear() must delete .local-vault.claviger.<nano>.tmp", hiddenAtomicTmp.exists())
            assertTrue("Unrelated files must not be deleted", unrelatedFile.exists())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun localTransactionRejectsWritesThatWouldExceedExportableBackupLimit() {
        val opened = snapshot()
        val oversized = JSONObject(opened.toString())
        val pad = "a".repeat(LocalVaultImport.MAX_LOCAL_SYNC_PLAINTEXT_BYTES + 1024)
        oversized.getJSONObject("sync").put("oversized", pad)

        assertThrows(IllegalStateException::class.java) {
            LocalVaultImport.requireLocalExportableSize(oversized)
        }
        // Remote snapshots are not subject to local backup cap during sync.
        val remoteOversized = JSONObject(oversized.toString()).put("server", "https://vault.example.com")
        LocalVaultImport.requireLocalExportableSize(remoteOversized)
        // Normal local snapshot passes cleanly.
        LocalVaultImport.requireLocalExportableSize(opened)
    }

    @Test
    fun commitWithAtomicRevisionCapturesExactCommitRevisionBeforeContendingWriterEntersLock() {
        val opened = snapshot()
        val lock = Any()
        var stored = JSONObject(opened.toString())
        var revision = 10L
        val firstCommitted = CountDownLatch(1)
        val workers = Executors.newFixedThreadPool(2)
        try {
            val second = workers.submit<VaultStore.LocalCommitResult> {
                assertTrue(firstCommitted.await(10, SECONDS))
                VaultStore.commitWithAtomicRevision(
                    lock,
                    JSONObject(opened.toString()),
                    { true },
                    { JSONObject(stored.toString()) },
                    { next ->
                        stored = JSONObject(next.toString())
                        revision += 1L
                    },
                    { revision },
                    { latest -> createLogin(latest, "2.second").updatedSnapshot },
                )
            }
            val first = VaultStore.commitWithAtomicRevision(
                lock,
                JSONObject(opened.toString()),
                { true },
                { JSONObject(stored.toString()) },
                { next ->
                    stored = JSONObject(next.toString())
                    revision += 1L
                    firstCommitted.countDown()
                    // Hold lock briefly after write; contending writer must wait until first captures revision 11.
                    Thread.sleep(20)
                },
                { revision },
                { latest -> createLogin(latest, "2.first").updatedSnapshot },
            )
            val secondResult = second.get(10, SECONDS)
            assertEquals(11L, first.revision)
            assertEquals(12L, secondResult.revision)
            assertEquals(2, ciphers(secondResult.snapshot).length())
        } finally {
            workers.shutdownNow()
            workers.awaitTermination(10, SECONDS)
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
