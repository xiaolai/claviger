package dev.claviger.android

import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AutofillOtpTest {
    private fun signal(
        hints: List<String> = emptyList(),
        idEntry: String = "",
        hintText: String = "",
        htmlAutocomplete: String = "",
        isNumeric: Boolean = false,
        maxLength: Int = -1,
        isFocused: Boolean = false,
        blocksSegment: Boolean = false,
    ) = AutofillOtpFieldSignal(
        hints = hints,
        idEntry = idEntry,
        hintText = hintText,
        htmlAutocomplete = htmlAutocomplete,
        isNumeric = isNumeric,
        maxLength = maxLength,
        isFocused = isFocused,
        blocksSegment = blocksSegment,
    )

    @Test
    fun explicitHintsCoverSingleBoxTotpFields() {
        val cases = listOf(
            signal(hints = listOf("2faAppOTP")),
            signal(htmlAutocomplete = "one-time-code"),
            signal(idEntry = "otp"),
            signal(hintText = "totp"),
            signal(hints = listOf("verification")),
        )
        for (field in cases) {
            assertTrue(AutofillOtpDetector.isExplicit(field))
            assertEquals(listOf(0), AutofillOtpDetector.selectIndices(listOf(field)))
        }
    }

    @Test
    fun segmentedNumericBoxesAreFilledDigitByDigit() {
        val boxes = (0 until 6).map { signal(isNumeric = true, maxLength = 1) }
        assertEquals(listOf(0, 1, 2, 3, 4, 5), AutofillOtpDetector.selectIndices(boxes))
        assertEquals((4..8).toList(), (4..8).map { count ->
            AutofillOtpDetector.selectIndices(
                (0 until count).map { signal(isNumeric = true, maxLength = 1) },
            ).size
        })
        assertTrue(
            AutofillOtpDetector.selectIndices(
                (0 until 3).map { signal(isNumeric = true, maxLength = 1) },
            ).isEmpty(),
        )
        assertTrue(
            AutofillOtpDetector.selectIndices(
                (0 until 9).map { signal(isNumeric = true, maxLength = 1) },
            ).isEmpty(),
        )
    }

    @Test
    fun focusedSegmentWinsOverAnExplicitSingleBox() {
        val fields = listOf(
            signal(hints = listOf("otp")),
            signal(isNumeric = true, maxLength = 1),
            signal(isNumeric = true, maxLength = 1, isFocused = true),
            signal(isNumeric = true, maxLength = 1),
            signal(isNumeric = true, maxLength = 1),
        )
        assertEquals(listOf(1, 2, 3, 4), AutofillOtpDetector.selectIndices(fields))
    }

    @Test
    fun passwordFieldBreaksADigitRun() {
        val fields = listOf(
            signal(isNumeric = true, maxLength = 1),
            signal(isNumeric = true, maxLength = 1),
            signal(idEntry = "password", blocksSegment = true),
            signal(isNumeric = true, maxLength = 1),
            signal(isNumeric = true, maxLength = 1),
            signal(isNumeric = true, maxLength = 1),
            signal(isNumeric = true, maxLength = 1),
        )
        assertEquals(listOf(3, 4, 5, 6), AutofillOtpDetector.selectIndices(fields))
    }

    @Test
    fun liveTotpFillsOneBoxOrMatchingDigitsOnly() {
        val secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
        assertEquals("287082", AutofillOtpFill.codeForLoginClipboard(secret, epochSeconds = 59L))
        assertEquals(listOf("287082"), AutofillOtpFill.values(secret, slotCount = 1, epochSeconds = 59L))
        assertEquals(
            listOf("2", "8", "7", "0", "8", "2"),
            AutofillOtpFill.values(secret, slotCount = 6, epochSeconds = 59L),
        )
        assertNull(AutofillOtpFill.values(secret, slotCount = 8, epochSeconds = 59L))
        assertNull(AutofillOtpFill.values(secret, slotCount = 3, epochSeconds = 59L))
        assertNull(AutofillOtpFill.codeForLoginClipboard("  ", epochSeconds = 59L))
        assertNull(AutofillOtpFill.codeForLoginClipboard(null, epochSeconds = 59L))
    }

    @Test
    fun unlockParserKeepsTotpSecretForOtpOnlyLogins() {
        val vault = JSONObject(
            """
            {"items":[
              {"id":"login-1","kind":"login","name":"GitHub","fields":[
                {"id":"username","value":"octocat"},
                {"id":"password","value":"secret"},
                {"id":"totp","value":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}
              ]},
              {"id":"otp-only","kind":"login","name":"Only code","totp":"JBSWY3DPEHPK3PXP"}
            ]}
            """.trimIndent(),
        )
        val parsed = AutofillLoginParser.parse(vault)
        assertEquals(listOf("login-1", "otp-only"), parsed.map { it.id })
        assertEquals("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", parsed[0].totpSecret)
        assertTrue(parsed[0].hasTotp)
        assertEquals("JBSWY3DPEHPK3PXP", parsed[1].totpSecret)
        assertEquals("", parsed[1].username)
    }
}
