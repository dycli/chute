package `is`.su.chute

import org.json.JSONArray
import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit
import java.util.Locale

data class ChuteItem(
    val id: Long,
    val kind: String,
    val mime: String,
    val filename: String?,
    val size: Long,
    val sha256: String,
    val preview: String,
    val text: String?,
    val sourceDevice: String,
    val createdAtMs: Long,
)

data class ChuteConfig(
    val serverUrl: String,
    val token: String,
    val deviceName: String,
)

data class SetupLink(
    val serverUrl: String,
    val token: String,
)

data class OutboxEntry(
    val id: String,
    val kind: String,
    val text: String? = null,
    val filePath: String? = null,
    val filename: String? = null,
    val mime: String = "text/plain; charset=utf-8",
    val size: Long = 0L,
    val createdAtMs: Long,
    val status: String = STATUS_PENDING,
    val error: String? = null,
    val batchId: String? = null,
    val batchSize: Int = 1,
) {
    companion object {
        const val STATUS_PENDING = "pending"
        const val STATUS_UPLOADING = "uploading"
        const val STATUS_FAILED = "failed"
    }
}

enum class SyncStatus {
    OK,
    OFFLINE,
    UNAUTHORIZED,
}

enum class WidgetAction(val wireName: String) {
    COPY("copy"),
    SHARE("share"),
    OPEN_URL("open_url"),
    OPEN_FILE("open_file"),
}

data class WidgetRowActions(
    val body: WidgetAction,
    val inner: WidgetAction?,
    val right: WidgetAction,
)

object ChuteLogic {
    const val DEFAULT_SERVER_URL = "https://chute.su.is"
    private const val EPOCH_MS_THRESHOLD = 100_000_000_000L

    private val TIME_FMT = DateTimeFormatter.ofPattern("HH:mm", Locale.US)
    private val WEEKDAY_FMT = DateTimeFormatter.ofPattern("EEE", Locale.US)
    private val MONTH_DAY_FMT = DateTimeFormatter.ofPattern("MMM d", Locale.US)

    fun normalizeServerUrl(raw: String): String? {
        val trimmed = raw.trim().trimEnd('/')
        if (trimmed.isEmpty()) return null
        val uri = runCatching { URI(trimmed) }.getOrNull() ?: return null
        val scheme = uri.scheme?.lowercase(Locale.US) ?: return null
        if (scheme != "http" && scheme != "https") return null
        val host = uri.host ?: uri.rawAuthority?.takeIf { it.isNotBlank() } ?: return null
        if (host.isBlank()) return null
        return trimmed
    }

    fun isSafeHttpUrl(raw: String): Boolean {
        val trimmed = raw.trim()
        if (trimmed.isEmpty() || trimmed.any { it.isWhitespace() }) return false
        val uri = runCatching { URI(trimmed) }.getOrNull() ?: return false
        val scheme = uri.scheme?.lowercase(Locale.US) ?: return false
        if (scheme != "http" && scheme != "https") return false
        return !uri.host.isNullOrBlank()
    }

    fun parseSetupLink(raw: String): SetupLink? {
        val trimmed = raw.trim()
        if (!trimmed.startsWith("chute://", ignoreCase = true)) return null
        val uri = runCatching { URI(trimmed) }.getOrNull() ?: return null
        if (!uri.scheme.equals("chute", ignoreCase = true)) return null
        if (!uri.host.equals("setup", ignoreCase = true)) return null
        val query = uri.rawQuery ?: return null

        var url: String? = null
        var token: String? = null
        for (pair in query.split('&')) {
            if (pair.isEmpty()) continue
            val idx = pair.indexOf('=')
            val key = if (idx >= 0) pair.substring(0, idx) else pair
            val rawVal = if (idx >= 0) pair.substring(idx + 1) else ""
            val decoded = runCatching {
                URLDecoder.decode(rawVal, StandardCharsets.UTF_8.name())
            }.getOrDefault(rawVal)
            when (key) {
                "url" -> url = decoded
                "token" -> token = decoded
            }
        }

        val normalizedUrl = url?.let(::normalizeServerUrl) ?: return null
        val cleanToken = token?.trim()?.takeIf { it.isNotEmpty() } ?: return null
        return SetupLink(serverUrl = normalizedUrl, token = cleanToken)
    }

    fun normalizeEpochMs(raw: Long): Long {
        if (raw <= 0L) return 0L
        return if (raw < EPOCH_MS_THRESHOLD) raw * 1000L else raw
    }

    fun parseItemJson(obj: JSONObject): ChuteItem {
        val rawCreated = obj.optLong("created_at", 0L)
        val filename = if (obj.isNull("filename")) null else obj.optString("filename").takeIf { it.isNotEmpty() }
        val text = if (!obj.has("text") || obj.isNull("text")) null else obj.optString("text")
        return ChuteItem(
            id = obj.getLong("id"),
            kind = obj.optString("kind", "text"),
            mime = obj.optString("mime", "application/octet-stream"),
            filename = filename,
            size = obj.optLong("size", 0L).coerceAtLeast(0L),
            sha256 = obj.optString("sha256", ""),
            preview = obj.optString("preview", ""),
            text = text,
            sourceDevice = obj.optString("source_device", "unknown"),
            createdAtMs = normalizeEpochMs(rawCreated),
        )
    }

    fun parseItemsListJson(raw: String): List<ChuteItem> {
        val root = JSONObject(raw)
        val arr = root.getJSONArray("items")
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                add(parseItemJson(arr.getJSONObject(i)))
            }
        }
    }

    fun itemToJson(item: ChuteItem): JSONObject = JSONObject().apply {
        put("id", item.id)
        put("kind", item.kind)
        put("mime", item.mime)
        if (item.filename != null) put("filename", item.filename) else put("filename", JSONObject.NULL)
        put("size", item.size)
        put("sha256", item.sha256)
        put("preview", item.preview)
        if (item.text != null) put("text", item.text)
        put("source_device", item.sourceDevice)
        put("created_at", item.createdAtMs)
    }

    fun itemsToJsonString(items: List<ChuteItem>): String {
        val arr = JSONArray()
        for (item in items) {
            arr.put(itemToJson(item))
        }
        return JSONObject().put("items", arr).toString()
    }

    fun formatBytes(bytes: Long): String {
        val b = bytes.coerceAtLeast(0L).toDouble()
        val kb = 1024.0
        val mb = kb * 1024.0
        val gb = mb * 1024.0
        return when {
            b >= gb -> String.format(Locale.US, "%.1f GB", b / gb)
            b >= mb -> String.format(Locale.US, "%.1f MB", b / mb)
            b >= kb -> String.format(Locale.US, "%.1f KB", b / kb)
            else -> "${bytes.coerceAtLeast(0L)} B"
        }
    }

    fun extractHost(url: String): String {
        val uri = runCatching { URI(url.trim()) }.getOrNull()
        val host = uri?.host?.removePrefix("www.")
        if (!host.isNullOrBlank()) return host
        return url.trim()
            .removePrefix("https://")
            .removePrefix("http://")
            .substringBefore('/')
            .substringBefore('?')
            .removePrefix("www.")
    }

    fun formatUrlDisplay(url: String): String {
        val trimmed = url.trim()
        val uri = runCatching { URI(trimmed) }.getOrNull() ?: return collapseSingleLine(trimmed)
        val host = uri.host?.removePrefix("www.") ?: return collapseSingleLine(trimmed)
        val port = if (uri.port != -1 && uri.port != 80 && uri.port != 443) ":${uri.port}" else ""
        val path = uri.rawPath.orEmpty().trimEnd('/')
        val query = uri.rawQuery?.let { "?$it" }.orEmpty()
        return "$host$port$path$query"
    }

    fun collapseSingleLine(text: String, maxChars: Int = 140): String {
        val sb = StringBuilder()
        var prevSpace = false
        for (ch in text.trim()) {
            if (sb.length >= maxChars) {
                sb.append('…')
                break
            }
            when {
                ch.isWhitespace() -> {
                    if (!prevSpace && sb.isNotEmpty()) {
                        sb.append(' ')
                        prevSpace = true
                    }
                }
                !ch.isISOControl() -> {
                    sb.append(ch)
                    prevSpace = false
                }
            }
        }
        return sb.toString().trimEnd()
    }

    fun middleEllipsize(name: String, maxChars: Int = 34): String {
        if (name.length <= maxChars || maxChars < 6) return name
        val dot = name.lastIndexOf('.')
        val hasExt = dot > 0 && dot < name.length - 1 && (name.length - dot) <= 8
        if (hasExt) {
            val ext = name.substring(dot) // includes dot
            val avail = maxChars - ext.length - 1 // 1 for ellipsis
            if (avail >= 4) {
                val head = (avail * 2) / 3
                val tail = avail - head
                val stem = name.substring(0, dot)
                if (stem.length > head + tail) {
                    return stem.substring(0, head) + "…" + stem.substring(stem.length - tail) + ext
                }
            }
        }
        val head = (maxChars - 1) / 2
        val tail = maxChars - 1 - head
        return name.substring(0, head) + "…" + name.substring(name.length - tail)
    }

    fun fileExtensionBadge(filename: String?, mime: String): String {
        val ext = filename?.substringAfterLast('.', "")
            ?.takeIf { it.isNotBlank() && filename.contains('.') }
            ?.uppercase(Locale.US)
        if (ext != null && ext.length in 1..4) return ext
        val sub = mime.substringAfter('/', "").substringBefore(';').trim().uppercase(Locale.US)
        return when {
            sub == "PDF" -> "PDF"
            sub == "ZIP" || sub.contains("ZIP") -> "ZIP"
            sub == "PLAIN" -> "TXT"
            sub == "JSON" -> "JSON"
            sub == "OCTET-STREAM" || sub.isEmpty() -> "FILE"
            sub.length <= 4 -> sub
            else -> sub.take(4)
        }
    }

    fun formatRelativeTime(createdAtMs: Long, nowMs: Long): String {
        val diffSec = ((nowMs - createdAtMs) / 1000L).coerceAtLeast(0L)
        return when {
            diffSec < 60L -> "just now"
            diffSec < 3600L -> "${diffSec / 60L} min"
            diffSec < 86_400L -> "${diffSec / 3600L} hr"
            diffSec < 172_800L -> "yesterday"
            diffSec < 604_800L -> "${diffSec / 86_400L}d"
            else -> {
                val zdt = Instant.ofEpochMilli(createdAtMs).atZone(ZoneId.systemDefault())
                MONTH_DAY_FMT.format(zdt)
            }
        }
    }

    fun formatWidgetClockTime(createdAtMs: Long, nowMs: Long, zoneId: ZoneId = ZoneId.systemDefault()): String {
        val itemZdt = Instant.ofEpochMilli(createdAtMs).atZone(zoneId)
        val nowZdt = Instant.ofEpochMilli(nowMs).atZone(zoneId)
        val daysBetween = ChronoUnit.DAYS.between(itemZdt.toLocalDate(), nowZdt.toLocalDate())
        return when {
            daysBetween == 0L -> TIME_FMT.format(itemZdt)
            daysBetween in 1L..6L -> WEEKDAY_FMT.format(itemZdt)
            else -> MONTH_DAY_FMT.format(itemZdt)
        }
    }

    fun formatPrimaryLine(item: ChuteItem): String = when (item.kind) {
        "url" -> formatUrlDisplay(item.text ?: item.preview)
        "image", "file" -> middleEllipsize(item.filename ?: item.preview.ifBlank { item.kind })
        else -> collapseSingleLine(item.preview.ifBlank { item.text.orEmpty() })
    }

    fun formatWidgetMeta(item: ChuteItem, nowMs: Long, zoneId: ZoneId = ZoneId.systemDefault()): String {
        val clock = formatWidgetClockTime(item.createdAtMs, nowMs, zoneId)
        return if (item.kind == "image" || item.kind == "file") {
            "${formatBytes(item.size)} · ${item.sourceDevice} · $clock"
        } else {
            "${item.sourceDevice} · $clock"
        }
    }

    fun formatAppMeta(item: ChuteItem, nowMs: Long): String {
        val rel = formatRelativeTime(item.createdAtMs, nowMs)
        return if (item.kind == "image" || item.kind == "file") {
            "${formatBytes(item.size)} · ${item.sourceDevice} · $rel"
        } else {
            "${item.sourceDevice} · $rel"
        }
    }

    fun widgetRowCount(heightDp: Float): Int =
        ((heightDp - 52f) / 52f).toInt().coerceIn(1, 5)

    fun isNarrowWidget(widthDp: Float): Boolean = widthDp < 260f

    fun widgetActionsFor(kind: String, narrow: Boolean): WidgetRowActions = when (kind) {
        "text" -> if (narrow) {
            WidgetRowActions(body = WidgetAction.COPY, inner = null, right = WidgetAction.COPY)
        } else {
            WidgetRowActions(body = WidgetAction.COPY, inner = WidgetAction.COPY, right = WidgetAction.SHARE)
        }
        "url" -> if (narrow) {
            WidgetRowActions(body = WidgetAction.OPEN_URL, inner = null, right = WidgetAction.OPEN_URL)
        } else {
            WidgetRowActions(body = WidgetAction.OPEN_URL, inner = WidgetAction.OPEN_URL, right = WidgetAction.SHARE)
        }
        else -> if (narrow) {
            WidgetRowActions(body = WidgetAction.SHARE, inner = null, right = WidgetAction.SHARE)
        } else {
            WidgetRowActions(body = WidgetAction.SHARE, inner = WidgetAction.OPEN_FILE, right = WidgetAction.SHARE)
        }
    }

    fun isSensitiveClip(hasSensitiveExtra: Boolean, hasCompatSensitiveExtra: Boolean = false): Boolean =
        hasSensitiveExtra || hasCompatSensitiveExtra

    fun serializeOutbox(entries: List<OutboxEntry>): String {
        val arr = JSONArray()
        for (e in entries) {
            val obj = JSONObject()
            obj.put("id", e.id)
            obj.put("kind", e.kind)
            if (e.text != null) obj.put("text", e.text)
            if (e.filePath != null) obj.put("file_path", e.filePath)
            if (e.filename != null) obj.put("filename", e.filename)
            obj.put("mime", e.mime)
            obj.put("size", e.size)
            obj.put("created_at_ms", e.createdAtMs)
            obj.put("status", e.status)
            if (e.error != null) obj.put("error", e.error)
            if (e.batchId != null) obj.put("batch_id", e.batchId)
            obj.put("batch_size", e.batchSize)
            arr.put(obj)
        }
        return arr.toString()
    }

    fun deserializeOutbox(raw: String): List<OutboxEntry> {
        if (raw.isBlank()) return emptyList()
        val arr = runCatching { JSONArray(raw) }.getOrNull() ?: return emptyList()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                add(
                    OutboxEntry(
                        id = obj.optString("id"),
                        kind = obj.optString("kind", "text"),
                        text = if (!obj.has("text") || obj.isNull("text")) null else obj.optString("text"),
                        filePath = if (!obj.has("file_path") || obj.isNull("file_path")) null else obj.optString("file_path"),
                        filename = if (!obj.has("filename") || obj.isNull("filename")) null else obj.optString("filename"),
                        mime = obj.optString("mime", "application/octet-stream"),
                        size = obj.optLong("size", 0L),
                        createdAtMs = obj.optLong("created_at_ms", 0L),
                        status = obj.optString("status", OutboxEntry.STATUS_PENDING),
                        error = if (!obj.has("error") || obj.isNull("error")) null else obj.optString("error"),
                        batchId = if (!obj.has("batch_id") || obj.isNull("batch_id")) null else obj.optString("batch_id"),
                        batchSize = obj.optInt("batch_size", 1).coerceAtLeast(1),
                    )
                )
            }
        }
    }

    fun sanitizeLocalFilename(raw: String?, fallback: String = "chute-file"): String {
        if (raw.isNullOrBlank()) return fallback
        val segment = raw.replace('\\', '/').substringAfterLast('/')
        var cleaned = segment.filter { it != '\u0000' && !it.isISOControl() && it != '/' && it != '\\' }
        while (cleaned.contains("..")) {
            cleaned = cleaned.replace("..", ".")
        }
        cleaned = cleaned.trim().trimStart('.').trim()
        return cleaned.ifEmpty { fallback }.take(120)
    }

    fun percentEncodeHeaderValue(value: String): String {
        val bytes = value.toByteArray(StandardCharsets.UTF_8)
        val sb = StringBuilder(bytes.size)
        for (b in bytes) {
            val c = b.toInt() and 0xFF
            val unreserved = (c in 'A'.code..'Z'.code) ||
                (c in 'a'.code..'z'.code) ||
                (c in '0'.code..'9'.code) ||
                c == '-'.code || c == '_'.code || c == '.'.code || c == '~'.code
            if (unreserved) {
                sb.append(c.toChar())
            } else {
                sb.append(String.format(Locale.US, "%%%02X", c))
            }
        }
        return sb.toString()
    }
}
