package `is`.su.chute

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.ZoneId
import java.time.ZonedDateTime

class ChuteLogicTest {

    @Test
    fun parseSetupLink_validAndEncoded() {
        val link = ChuteLogic.parseSetupLink(
            "chute://setup?url=https%3A%2F%2Fchute.su.is%2F&token=sec%2Bret%3D123",
        )
        assertNotNull(link)
        assertEquals("https://chute.su.is", link!!.serverUrl)
        assertEquals("sec+ret=123", link.token)
    }

    @Test
    fun parseSetupLink_httpWithPort() {
        val link = ChuteLogic.parseSetupLink("chute://setup?url=http://water:8421&token=abc")
        assertNotNull(link)
        assertEquals("http://water:8421", link!!.serverUrl)
        assertEquals("abc", link.token)
    }

    @Test
    fun parseSetupLink_rejectsInvalidInputs() {
        assertNull(ChuteLogic.parseSetupLink("https://chute.su.is"))
        assertNull(ChuteLogic.parseSetupLink("chute://other?url=https://chute.su.is&token=abc"))
        assertNull(ChuteLogic.parseSetupLink("chute://setup?url=https://chute.su.is&token="))
        assertNull(ChuteLogic.parseSetupLink("chute://setup?url=ftp://chute.su.is&token=abc"))
        assertNull(ChuteLogic.parseSetupLink("chute://setup?url=javascript:alert(1)&token=abc"))
        assertNull(ChuteLogic.parseSetupLink("plain-token-string"))
    }

    @Test
    fun parseItemsListJson_handlesEpochSecondsAndMillisAndNulls() {
        val json = """
            {
              "items": [
                {
                  "id": 42,
                  "kind": "text",
                  "mime": "text/plain; charset=utf-8",
                  "filename": null,
                  "size": 11,
                  "sha256": "deadbeef",
                  "preview": "hello world",
                  "text": "hello world",
                  "source_device": "water",
                  "created_at": 1700000000
                },
                {
                  "id": 41,
                  "kind": "image",
                  "mime": "image/png",
                  "filename": "shot.png",
                  "size": 2516582,
                  "sha256": "cafebabe",
                  "preview": "shot.png (2.4 MiB)",
                  "source_device": "Pixel 9",
                  "created_at": 1700000123000
                }
              ]
            }
        """.trimIndent()

        val items = ChuteLogic.parseItemsListJson(json)
        assertEquals(2, items.size)

        val first = items[0]
        assertEquals(42L, first.id)
        assertEquals("text", first.kind)
        assertNull(first.filename)
        assertEquals("hello world", first.text)
        assertEquals("water", first.sourceDevice)
        assertEquals(1700000000_000L, first.createdAtMs)

        val second = items[1]
        assertEquals(41L, second.id)
        assertEquals("image", second.kind)
        assertEquals("shot.png", second.filename)
        assertNull(second.text)
        assertEquals(1700000123000L, second.createdAtMs)

        // Round-trip serialization preserves items.
        val roundTripped = ChuteLogic.parseItemsListJson(ChuteLogic.itemsToJsonString(items))
        assertEquals(items, roundTripped)
    }

    @Test
    fun formatUrlAndHostAndSafety() {
        assertEquals("github.com/org/repo/pull/42", ChuteLogic.formatUrlDisplay("https://www.github.com/org/repo/pull/42/"))
        assertEquals("chute.su.is", ChuteLogic.formatUrlDisplay("https://chute.su.is/"))
        assertEquals("water:8421/api", ChuteLogic.formatUrlDisplay("http://water:8421/api"))
        assertEquals("chute.su.is", ChuteLogic.extractHost("https://chute.su.is/api/items"))

        assertTrue(ChuteLogic.isSafeHttpUrl("https://example.com/path?q=1"))
        assertTrue(ChuteLogic.isSafeHttpUrl("http://water:8421"))
        assertFalse(ChuteLogic.isSafeHttpUrl("javascript:alert(1)"))
        assertFalse(ChuteLogic.isSafeHttpUrl("file:///etc/passwd"))
        assertFalse(ChuteLogic.isSafeHttpUrl("https://example.com with spaces"))
    }

    @Test
    fun formatBytesAndFilenameMiddleEllipsize() {
        assertEquals("0 B", ChuteLogic.formatBytes(0))
        assertEquals("512 B", ChuteLogic.formatBytes(512))
        assertEquals("1.5 KB", ChuteLogic.formatBytes(1536))
        assertEquals("2.4 MB", ChuteLogic.formatBytes((2.4 * 1024 * 1024).toLong()))
        assertEquals("1.2 GB", ChuteLogic.formatBytes((1.2 * 1024 * 1024 * 1024).toLong()))

        assertEquals("short.pdf", ChuteLogic.middleEllipsize("short.pdf", 20))
        val longName = "very_long_quarterly_financial_report_2026_final.pdf"
        val ellipsized = ChuteLogic.middleEllipsize(longName, 24)
        assertTrue(ellipsized.endsWith(".pdf"))
        assertTrue(ellipsized.contains("…"))
        assertTrue(ellipsized.length <= 24)

        assertEquals("PDF", ChuteLogic.fileExtensionBadge("report.pdf", "application/pdf"))
        assertEquals("ZIP", ChuteLogic.fileExtensionBadge(null, "application/zip"))
        assertEquals("FILE", ChuteLogic.fileExtensionBadge("README", "application/octet-stream"))
    }

    @Test
    fun formatRelativeAndWidgetClockTime() {
        val zone = ZoneId.of("UTC")
        val now = ZonedDateTime.of(2026, 6, 15, 16, 45, 0, 0, zone).toInstant().toEpochMilli()

        // Relative times
        assertEquals("just now", ChuteLogic.formatRelativeTime(now - 20_000L, now))
        assertEquals("5 min", ChuteLogic.formatRelativeTime(now - 5 * 60_000L, now))
        assertEquals("3 hr", ChuteLogic.formatRelativeTime(now - 3 * 3600_000L, now))
        assertEquals("yesterday", ChuteLogic.formatRelativeTime(now - 26 * 3600_000L, now))

        // Widget clock times: HH:mm today, EEE this week, MMM d older
        val todayEarlier = ZonedDateTime.of(2026, 6, 15, 14, 32, 0, 0, zone).toInstant().toEpochMilli()
        val twoDaysAgo = ZonedDateTime.of(2026, 6, 13, 9, 10, 0, 0, zone).toInstant().toEpochMilli() // Sat
        val twoWeeksAgo = ZonedDateTime.of(2026, 5, 28, 12, 0, 0, 0, zone).toInstant().toEpochMilli()

        assertEquals("14:32", ChuteLogic.formatWidgetClockTime(todayEarlier, now, zone))
        assertEquals("Sat", ChuteLogic.formatWidgetClockTime(twoDaysAgo, now, zone))
        assertEquals("May 28", ChuteLogic.formatWidgetClockTime(twoWeeksAgo, now, zone))

        val binaryItem = ChuteItem(
            id = 7,
            kind = "image",
            mime = "image/jpeg",
            filename = "photo.jpg",
            size = (2.4 * 1024 * 1024).toLong(),
            sha256 = "abc",
            preview = "photo.jpg",
            text = null,
            sourceDevice = "water",
            createdAtMs = todayEarlier,
        )
        assertEquals("2.4 MB · water · 14:32", ChuteLogic.formatWidgetMeta(binaryItem, now, zone))
    }

    @Test
    fun widgetRowCountAndActionMapping() {
        // Formula: ((height - 52) / 52).coerceIn(1, 5)
        assertEquals(1, ChuteLogic.widgetRowCount(90f))
        assertEquals(1, ChuteLogic.widgetRowCount(110f))
        assertEquals(2, ChuteLogic.widgetRowCount(180f))
        assertEquals(3, ChuteLogic.widgetRowCount(210f))
        assertEquals(5, ChuteLogic.widgetRowCount(320f))
        assertEquals(5, ChuteLogic.widgetRowCount(600f))

        assertTrue(ChuteLogic.isNarrowWidget(220f))
        assertTrue(ChuteLogic.isNarrowWidget(259.9f))
        assertFalse(ChuteLogic.isNarrowWidget(260f))
        assertFalse(ChuteLogic.isNarrowWidget(320f))

        // Wide actions
        assertEquals(
            WidgetRowActions(body = WidgetAction.COPY, inner = WidgetAction.COPY, right = WidgetAction.SHARE),
            ChuteLogic.widgetActionsFor("text", narrow = false),
        )
        assertEquals(
            WidgetRowActions(body = WidgetAction.OPEN_URL, inner = WidgetAction.OPEN_URL, right = WidgetAction.SHARE),
            ChuteLogic.widgetActionsFor("url", narrow = false),
        )
        assertEquals(
            WidgetRowActions(body = WidgetAction.SHARE, inner = WidgetAction.OPEN_FILE, right = WidgetAction.SHARE),
            ChuteLogic.widgetActionsFor("image", narrow = false),
        )
        assertEquals(
            WidgetRowActions(body = WidgetAction.SHARE, inner = WidgetAction.OPEN_FILE, right = WidgetAction.SHARE),
            ChuteLogic.widgetActionsFor("file", narrow = false),
        )

        // Narrow actions (1 button per row)
        assertEquals(
            WidgetRowActions(body = WidgetAction.COPY, inner = null, right = WidgetAction.COPY),
            ChuteLogic.widgetActionsFor("text", narrow = true),
        )
        assertEquals(
            WidgetRowActions(body = WidgetAction.OPEN_URL, inner = null, right = WidgetAction.OPEN_URL),
            ChuteLogic.widgetActionsFor("url", narrow = true),
        )
        assertEquals(
            WidgetRowActions(body = WidgetAction.SHARE, inner = null, right = WidgetAction.SHARE),
            ChuteLogic.widgetActionsFor("image", narrow = true),
        )
        assertEquals(
            WidgetRowActions(body = WidgetAction.SHARE, inner = null, right = WidgetAction.SHARE),
            ChuteLogic.widgetActionsFor("file", narrow = true),
        )
    }

    @Test
    fun outboxSerializationAndSensitiveClipAndHeaderEncoding() {
        val entries = listOf(
            OutboxEntry(
                id = "e1",
                kind = "text",
                text = "hello\nworld",
                mime = "text/plain; charset=utf-8",
                size = 11,
                createdAtMs = 1700000000000L,
                status = OutboxEntry.STATUS_PENDING,
            ),
            OutboxEntry(
                id = "e2",
                kind = "image",
                filePath = "/cache/outbox/e2-photo.jpg",
                filename = "photo.jpg",
                mime = "image/jpeg",
                size = 98765,
                createdAtMs = 1700000005000L,
                status = OutboxEntry.STATUS_FAILED,
                error = "Too large for Chute",
                batchId = "b1",
                batchSize = 2,
            ),
        )

        val encoded = ChuteLogic.serializeOutbox(entries)
        val decoded = ChuteLogic.deserializeOutbox(encoded)
        assertEquals(entries, decoded)
        assertEquals(emptyList<OutboxEntry>(), ChuteLogic.deserializeOutbox(""))
        assertEquals(emptyList<OutboxEntry>(), ChuteLogic.deserializeOutbox("not-json"))

        assertFalse(ChuteLogic.isSensitiveClip(hasSensitiveExtra = false, hasCompatSensitiveExtra = false))
        assertTrue(ChuteLogic.isSensitiveClip(hasSensitiveExtra = true, hasCompatSensitiveExtra = false))
        assertTrue(ChuteLogic.isSensitiveClip(hasSensitiveExtra = false, hasCompatSensitiveExtra = true))

        assertEquals("hello%20world.png", ChuteLogic.percentEncodeHeaderValue("hello world.png"))
        assertEquals("passwd", ChuteLogic.sanitizeLocalFilename("../../etc/passwd", "fallback.bin"))
    }
}
