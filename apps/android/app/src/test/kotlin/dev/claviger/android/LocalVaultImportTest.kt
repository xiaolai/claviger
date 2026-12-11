package dev.claviger.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class LocalVaultImportTest {

    @Test
    fun syncActionIsHiddenForStandaloneVaults() {
        assertFalse(VaultUiState(serverUrl = "local://vault").showsSyncAction)
        assertFalse(VaultUiState(serverUrl = "local://device/backup.dat").showsSyncAction)
        assertTrue(VaultUiState(serverUrl = "https://vault.example.test").showsSyncAction)
    }

    @Test
    fun snapshotOriginAcceptsLocalSchemeWhileOnlineOriginRejectsIt() {
        val localUri = VaultClient.snapshotOrigin("local://vault")
        assertEquals("local", localUri.scheme)
        assertEquals("vault", localUri.host)
        assertTrue(VaultClient.isLocalOrigin("local://vault"))

        val nestedLocal = VaultClient.snapshotOrigin("local://device/backup.dat")
        assertEquals("local", nestedLocal.scheme)

        try {
            VaultClient.origin("local://vault")
            fail("Online VaultClient.origin must reject local:// origins")
        } catch (expected: IllegalArgumentException) {
            assertTrue(expected.message!!.contains("HTTPS"))
        }
    }

    @Test
    fun snapshotOriginRejectsMalformedLocalAndHttpOrigins() {
        val invalid = listOf(
            "local://",
            "local://vault?query=1",
            "local://vault#frag",
            "local://user@vault",
            "http://example.com",
            "",
        )
        for (origin in invalid) {
            try {
                VaultClient.snapshotOrigin(origin)
                fail("Expected snapshotOrigin to reject '$origin'")
            } catch (_: IllegalArgumentException) {
                // expected
            }
        }
    }

    @Test
    fun parseAndValidateAcceptsLocalSnapshotAndNormalizesBlankServer() {
        val json = """{"email":"caesar@example.com","wrappedKey":"2.abc|def","sync":{}}"""
            .toByteArray(Charsets.UTF_8)

        val pending = LocalVaultImport.parseAndValidate(json, "backup.json") {
            LocalVaultImport.SnapshotMetadata(
                hasSync = true,
                wrappedKey = "2.abc|def",
                server = "",
                email = "caesar@example.com",
            )
        }
        assertEquals("backup.json", pending.fileName)
        assertEquals(LocalVaultImport.DEFAULT_LOCAL_ORIGIN, pending.server)
        assertEquals("caesar@example.com", pending.email)
    }

    @Test
    fun parseAndValidateDetectsAppleClavigerVaultFormatNonDestructively() {
        val malformedBinary = "CLAVIGER_VAULT\u0001\u0000\u0000\u0000encrypted-payload".toByteArray(Charsets.US_ASCII)
        assertTrue(LocalVaultImport.isAppleEncryptedVault(malformedBinary))

        try {
            LocalVaultImport.parseAndValidate(malformedBinary, "apple-backup.dat")
            fail("Expected malformed binary CLAVIGER_VAULT to fail with clear error")
        } catch (expected: IllegalArgumentException) {
            assertTrue(expected.message!!.contains("CLAVIGER_VAULT"))
        }
    }

    @Test
    fun parseAndDecryptClavigerVaultAesGcmEnvelopeRoundTrip() {
        val saltBytes = ByteArray(32) { (it + 1).toByte() }
        val ivBytes = ByteArray(12) { (it + 10).toByte() }
        val keyBytes = ByteArray(32) { (it + 20).toByte() }
        val saltB64 = java.util.Base64.getEncoder().encodeToString(saltBytes)
        val ivB64 = java.util.Base64.getEncoder().encodeToString(ivBytes)
        val kdf = LocalVaultKdf(type = 1, iterations = 3, memory = 64, parallelism = 4)

        val placeholder = LocalVaultEnvelopeData(
            magic = LocalVaultImport.MAGIC,
            version = LocalVaultImport.EXPECTED_VERSION,
            kdf = kdf,
            salt = saltB64,
            iv = ivB64,
            ciphertext = "",
            hasKeyfile = false,
        )
        val plaintext = """{"profile":{"id":"acc-1","email":"caesar@example.com","key":"2.abc|def"},"ciphers":[],"folders":[]}"""
        val cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(
            javax.crypto.Cipher.ENCRYPT_MODE,
            javax.crypto.spec.SecretKeySpec(keyBytes, "AES"),
            javax.crypto.spec.GCMParameterSpec(128, ivBytes),
        )
        cipher.updateAAD(placeholder.canonicalAAD())
        val ctB64 = java.util.Base64.getEncoder().encodeToString(cipher.doFinal(plaintext.toByteArray(Charsets.UTF_8)))

        val envelopeJson = """{"ciphertext":"$ctB64","iv":"$ivB64","kdf":{"iterations":3,"memory":64,"parallelism":4,"type":1},"magic":"CLAVIGER_VAULT","salt":"$saltB64","version":1}"""
        val rawBytes = envelopeJson.toByteArray(Charsets.UTF_8)

        assertTrue(LocalVaultImport.isAppleEncryptedVault(rawBytes))
        val pending = LocalVaultImport.parseAndValidate(rawBytes, "vault.claviger")
        assertTrue(pending.isEncryptedEnvelope)
        assertEquals("vault.claviger", pending.fileName)
        assertEquals(LocalVaultImport.DEFAULT_LOCAL_ORIGIN, pending.server)

        val decrypted = LocalVaultImport.decryptEnvelope(
            envelope = pending.encryptedEnvelope!!,
            masterPassword = "correct-password",
            keyDeriver = { pw, salt, _ ->
                assertEquals("correct-password", pw)
                assertEquals(saltB64, salt)
                DerivedLocalKeys(keyBytes.copyOf(), "bWFzdGVyS2V5")
            },
        )
        assertEquals(plaintext, decrypted.plaintextJson)
        assertEquals(64, decrypted.effectiveSaltHex.length)

        // Wrong key must fail GCM authentication cleanly
        val wrongKey = ByteArray(32) { 0x55 }
        try {
            LocalVaultImport.decryptEnvelope(
                envelope = pending.encryptedEnvelope!!,
                masterPassword = "wrong-password",
                keyDeriver = { _, _, _ -> DerivedLocalKeys(wrongKey.copyOf(), "bWFzdGVyS2V5") },
            )
            fail("Expected wrong key to fail AES-GCM verification")
        } catch (expected: IllegalArgumentException) {
            assertTrue(expected.message!!.contains("master password"))
        }
    }

    @Test
    fun parseAndValidateRejectsOversizedAndInvalidSnapshots() {
        try {
            LocalVaultImport.parseAndValidate(ByteArray(32), "huge.json", maxBytes = 16)
            fail("Expected oversized file to be rejected")
        } catch (expected: IllegalArgumentException) {
            assertTrue(expected.message!!.contains("limit"))
        }

        try {
            LocalVaultImport.parseAndValidate("not-json".toByteArray(), "bad.json")
            fail("Expected invalid JSON to be rejected")
        } catch (expected: IllegalArgumentException) {
            assertTrue(expected.message!!.contains("not a valid Claviger vault snapshot"))
        }

        val missingWrappedKey = """{"sync": {}}""".toByteArray()
        try {
            LocalVaultImport.parseAndValidate(missingWrappedKey, "incomplete.json")
            fail("Expected snapshot without wrappedKey to be rejected")
        } catch (expected: IllegalArgumentException) {
            assertTrue(expected.message!!.contains("not a valid Claviger vault snapshot"))
        }
    }

    @Test
    fun matchesCredentialsOnlyWhenPendingVaultMatchesInput() {
        val json = """{"server":"local://backup","email":"caesar@example.com","wrappedKey":"2.abc|def","sync":{}}"""
            .toByteArray(Charsets.UTF_8)
        val pending = LocalVaultImport.parseAndValidate(json, "backup.json") {
            LocalVaultImport.SnapshotMetadata(
                hasSync = true,
                wrappedKey = "2.abc|def",
                server = "local://backup",
                email = "caesar@example.com",
            )
        }

        assertTrue(LocalVaultImport.matchesCredentials(pending, "", ""))
        assertTrue(LocalVaultImport.matchesCredentials(pending, "LOCAL://BACKUP", "CAESAR@EXAMPLE.COM"))
        assertFalse(LocalVaultImport.matchesCredentials(pending, "https://vault.example.com", "caesar@example.com"))
        assertFalse(LocalVaultImport.matchesCredentials(pending, "local://backup", "other@example.com"))
    }

    @Test
    fun readBoundedBytesCapsStreamAtMaxBytesPlusOneWithoutFullRead() {
        val exact = ByteArray(16) { it.toByte() }
        val exactRead = LocalVaultImport.readBoundedBytes(java.io.ByteArrayInputStream(exact), maxBytes = 16)
        assertEquals(16, exactRead.size)

        var bytesServed = 0
        val oversizedStream = object : java.io.InputStream() {
            override fun read(): Int {
                bytesServed += 1
                return 'x'.code
            }

            override fun read(b: ByteArray, off: Int, len: Int): Int {
                b.fill('x'.code.toByte(), off, off + len)
                bytesServed += len
                return len
            }
        }
        try {
            LocalVaultImport.readBoundedBytes(oversizedStream, maxBytes = 16)
            fail("Expected readBoundedBytes to fail fast when stream exceeds maxBytes")
        } catch (expected: IllegalArgumentException) {
            assertTrue(expected.message!!.contains("limit"))
            assertEquals(17, bytesServed)
        }
    }

    @Test
    fun parsesBomPrefixedEnvelopeUnicodeEscapesAndBracesInStrings() {
        assertEquals(32 * 1024 * 1024, LocalVaultImport.MAX_LOCAL_VAULT_BYTES)

        val saltB64 = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 1 })
        val ivB64 = java.util.Base64.getEncoder().encodeToString(ByteArray(12) { 2 })
        val ctB64 = java.util.Base64.getEncoder().encodeToString(ByteArray(32) { 3 })
        val bomJson = "\uFEFF{\"magic\":\"CLAVIGER_VAULT\",\"version\":1,\"kdf\":{\"type\":1,\"iterations\":3,\"memory\":64,\"parallelism\":4,\"note\":\"brace } inside string\"},\"salt\":\"$saltB64\",\"iv\":\"$ivB64\",\"ciphertext\":\"$ctB64\"}"
        val raw = bomJson.toByteArray(Charsets.UTF_8)

        assertTrue(LocalVaultImport.isAppleEncryptedVault(raw))
        val parsed = LocalVaultImport.parseEnvelope(raw)
        assertEquals(1, parsed.kdf.type)
        assertEquals(64, parsed.kdf.memory)

        assertEquals(
            "A\b\u000C\u4E2D",
            LocalVaultImport.extractJsonString("""{"v":"A\b\f\u4E2D"}""", "v"),
        )
        val obj = LocalVaultImport.extractJsonObject("""{"kdf":{"note":"} {","type":1}}""", "kdf")
        assertTrue(obj != null && obj.contains("\"type\":1"))
    }

    @Test
    fun decryptedEnvelopeZeroizeWipesPlaintextAndMasterKeyBuffers() {
        val env = DecryptedLocalEnvelope(
            plaintextJson = """{"secret":"super-secret-value"}""",
            effectiveSaltHex = "00",
            kdf = LocalVaultKdf(type = 0, iterations = 1000),
            masterKeyB64 = "c2VjcmV0LWtleQ==",
        )
        assertTrue(env.plaintextJson.contains("super-secret-value"))
        env.zeroize()
        assertFalse(env.plaintextJson.contains("super-secret-value"))
        assertFalse(env.masterKeyB64.contains("c2VjcmV0"))
    }
}
