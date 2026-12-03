package dev.claviger.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class LocalVaultImportTest {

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
        val appleBytes = "CLAVIGER_VAULT\u0001\u0000\u0000\u0000encrypted-payload".toByteArray(Charsets.US_ASCII)
        assertTrue(LocalVaultImport.isAppleEncryptedVault(appleBytes))

        try {
            LocalVaultImport.parseAndValidate(appleBytes, "apple-backup.dat")
            fail("Expected Apple CLAVIGER_VAULT format to fail with clear error")
        } catch (expected: IllegalArgumentException) {
            assertTrue(expected.message!!.contains("CLAVIGER_VAULT"))
            assertTrue(expected.message!!.contains("not yet supported"))
        }
    }

    @Test
    fun parseAndValidateRejectsOversizedAndInvalidSnapshots() {
        try {
            LocalVaultImport.parseAndValidate(ByteArray(32), "huge.json", maxBytes = 16)
            fail("Expected oversized file to be rejected")
        } catch (expected: IllegalArgumentException) {
            assertTrue(expected.message!!.contains("8 MB"))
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
            assertTrue(expected.message!!.contains("8 MB"))
            assertEquals(17, bytesServed)
        }
    }
}
