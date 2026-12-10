package dev.claviger.android

import java.time.Instant
import java.time.ZoneId
import java.util.Locale
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Test

class VaultItemTimestampTest {
    @Test
    fun readsUtcAndFractionalOffsetTimestampsFromTheProjection() {
        val item = JSONObject(
            """{"creationDate":"2026-01-10T00:00:00Z","revisionDate":"2026-12-07T08:00:00.1234567+08:00"}""",
        )

        assertEquals(Instant.parse("2026-01-10T00:00:00Z"), item.optItemTimestamp("creationDate"))
        assertEquals(Instant.parse("2026-12-07T00:00:00.1234567Z"), item.optItemTimestamp("revisionDate"))
        item.put("revisionDate", "2026-12-07T00:00:00.125")
        assertEquals(Instant.parse("2026-12-07T00:00:00.125Z"), item.optItemTimestamp("revisionDate"))
    }

    @Test
    fun omitsMissingNullBlankAndMalformedValuesIndependently() {
        val item = JSONObject().put("revisionDate", "2026-12-07T00:00:00Z")
        assertNull(item.optItemTimestamp("creationDate"))
        for (invalid in listOf(JSONObject.NULL, "", "2026-12-07", "invalid", 1)) {
            item.put("creationDate", invalid)
            assertNull(item.optItemTimestamp("creationDate"))
            assertEquals(Instant.parse("2026-12-07T00:00:00Z"), item.optItemTimestamp("revisionDate"))
        }
    }

    @Test
    fun summaryCopiesPreserveDatesAndLegacyItemsDefaultToMissingDates() {
        val item = VaultItemSummary("id", "Item", "", VaultCategory.Notes)
        assertNull(item.creationDate)
        assertNull(item.revisionDate)

        val created = Instant.parse("2026-01-10T00:00:00Z")
        val modified = Instant.parse("2026-12-07T00:00:00Z")
        val favorite = item.copy(creationDate = created, revisionDate = modified).copy(favorite = true)
        assertEquals(created, favorite.creationDate)
        assertEquals(modified, favorite.revisionDate)
    }

    @Test
    fun formatsUsingTheAppLocaleAndDeviceTimeZone() {
        val timestamp = Instant.parse("2026-12-07T02:15:00Z")
        val utc = ZoneId.of("UTC")
        val losAngeles = ZoneId.of("America/Los_Angeles")
        val usLocal = formatItemTimestamp(timestamp, Locale.US, losAngeles)

        assertEquals(
            formatItemTimestamp(Instant.parse("2026-12-06T18:15:00Z"), Locale.US, utc),
            usLocal,
        )
        assertNotEquals(formatItemTimestamp(timestamp, Locale.US, utc), usLocal)
        assertNotEquals(formatItemTimestamp(timestamp, Locale.SIMPLIFIED_CHINESE, losAngeles), usLocal)
    }
}
