package `is`.su.chute

import android.content.Context
import android.content.SharedPreferences
import android.os.Build
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import org.json.JSONObject
import java.io.File

class ChuteStore private constructor(context: Context) {
    private val appContext = context.applicationContext
    private val prefs: SharedPreferences =
        appContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    private val _config = MutableStateFlow(loadConfig())
    val configFlow: StateFlow<ChuteConfig?> = _config.asStateFlow()

    private val _items = MutableStateFlow(loadItems())
    val itemsFlow: StateFlow<List<ChuteItem>> = _items.asStateFlow()

    private val _outbox = MutableStateFlow(loadOutbox())
    val outboxFlow: StateFlow<List<OutboxEntry>> = _outbox.asStateFlow()

    private val _syncStatus = MutableStateFlow(loadSyncStatus())
    val syncStatusFlow: StateFlow<SyncStatus> = _syncStatus.asStateFlow()

    val outboxDir: File
        get() = File(appContext.cacheDir, "outbox").apply { mkdirs() }

    val sharedDir: File
        get() = File(appContext.cacheDir, "shared").apply { mkdirs() }

    @Synchronized
    fun getConfig(): ChuteConfig? = _config.value

    @Synchronized
    fun defaultDeviceName(): String = Build.MODEL?.trim()?.takeIf { it.isNotEmpty() } ?: "Android"

    @Synchronized
    fun saveConfig(serverUrl: String, token: String, deviceName: String? = null) {
        val cleanUrl = ChuteLogic.normalizeServerUrl(serverUrl) ?: serverUrl.trim().trimEnd('/')
        val cleanToken = token.trim()
        val dev = deviceName?.trim()?.takeIf { it.isNotEmpty() }
            ?: _config.value?.deviceName
            ?: defaultDeviceName()
        prefs.edit()
            .putString(KEY_SERVER_URL, cleanUrl)
            .putString(KEY_TOKEN, cleanToken)
            .putString(KEY_DEVICE_NAME, dev)
            .putString(KEY_SYNC_STATUS, SyncStatus.OK.name)
            .apply()
        _config.value = ChuteConfig(cleanUrl, cleanToken, dev)
        _syncStatus.value = SyncStatus.OK
    }

    @Synchronized
    fun updateDeviceName(deviceName: String) {
        val current = _config.value ?: return
        val dev = deviceName.trim().ifEmpty { defaultDeviceName() }
        prefs.edit().putString(KEY_DEVICE_NAME, dev).apply()
        _config.value = current.copy(deviceName = dev)
    }

    @Synchronized
    fun clearConfig() {
        prefs.edit()
            .remove(KEY_SERVER_URL)
            .remove(KEY_TOKEN)
            .remove(KEY_ITEMS)
            .remove(KEY_TEXT_CACHE)
            .remove(KEY_OUTBOX)
            .putString(KEY_SYNC_STATUS, SyncStatus.OK.name)
            .apply()
        outboxDir.deleteRecursively()
        sharedDir.deleteRecursively()
        _config.value = null
        _items.value = emptyList()
        _outbox.value = emptyList()
        _syncStatus.value = SyncStatus.OK
    }

    @Synchronized
    fun getItems(): List<ChuteItem> = _items.value

    @Synchronized
    fun getItemById(id: Long): ChuteItem? = _items.value.firstOrNull { it.id == id }

    @Synchronized
    fun saveItems(items: List<ChuteItem>) {
        val textMap = loadTextCacheMap()
        val merged = items.map { item ->
            val cachedText = item.text ?: textMap[item.id]
            if (cachedText != null && item.text == null) item.copy(text = cachedText) else item
        }
        // Keep text cache updated & bounded to current items.
        val validIds = merged.mapTo(HashSet()) { it.id }
        val updatedTextMap = mutableMapOf<Long, String>()
        for ((k, v) in textMap) {
            if (k in validIds) updatedTextMap[k] = v
        }
        for (item in merged) {
            val t = item.text
            if (t != null && t.length <= MAX_CACHED_TEXT_CHARS) {
                updatedTextMap[item.id] = t
            }
        }
        saveTextCacheMap(updatedTextMap)
        prefs.edit().putString(KEY_ITEMS, ChuteLogic.itemsToJsonString(merged)).apply()
        _items.value = merged
    }

    @Synchronized
    fun upsertItem(item: ChuteItem) {
        val current = _items.value
        val filtered = current.filter { existing ->
            existing.id != item.id && !(
                existing.sha256 == item.sha256 &&
                    existing.kind == item.kind &&
                    existing.filename == item.filename
                )
        }
        val updated = (listOf(item) + filtered).take(50)
        saveItems(updated)
    }

    @Synchronized
    fun removeItem(id: Long) {
        val updated = _items.value.filter { it.id != id }
        saveItems(updated)
    }

    @Synchronized
    fun clearItems() {
        saveItems(emptyList())
    }

    @Synchronized
    fun cacheItemText(id: Long, text: String) {
        if (text.length > MAX_CACHED_TEXT_CHARS) return
        val map = loadTextCacheMap().toMutableMap()
        map[id] = text
        saveTextCacheMap(map)
        val updated = _items.value.map { if (it.id == id) it.copy(text = text) else it }
        prefs.edit().putString(KEY_ITEMS, ChuteLogic.itemsToJsonString(updated)).apply()
        _items.value = updated
    }

    @Synchronized
    fun getCachedText(id: Long): String? {
        val fromItem = _items.value.firstOrNull { it.id == id }?.text
        if (fromItem != null) return fromItem
        return loadTextCacheMap()[id]
    }

    @Synchronized
    fun setSyncStatus(status: SyncStatus) {
        if (_syncStatus.value == status) return
        prefs.edit().putString(KEY_SYNC_STATUS, status.name).apply()
        _syncStatus.value = status
    }

    @Synchronized
    fun getSyncStatus(): SyncStatus = _syncStatus.value

    @Synchronized
    fun getOutbox(): List<OutboxEntry> = _outbox.value

    @Synchronized
    fun addOutboxEntries(newEntries: List<OutboxEntry>) {
        if (newEntries.isEmpty()) return
        val updated = newEntries + _outbox.value
        prefs.edit().putString(KEY_OUTBOX, ChuteLogic.serializeOutbox(updated)).apply()
        _outbox.value = updated
    }

    @Synchronized
    fun updateOutboxEntry(id: String, transform: (OutboxEntry) -> OutboxEntry) {
        val updated = _outbox.value.map { if (it.id == id) transform(it) else it }
        prefs.edit().putString(KEY_OUTBOX, ChuteLogic.serializeOutbox(updated)).apply()
        _outbox.value = updated
    }

    @Synchronized
    fun removeOutboxEntry(id: String) {
        val target = _outbox.value.firstOrNull { it.id == id }
        target?.filePath?.let { runCatching { File(it).delete() } }
        val updated = _outbox.value.filter { it.id != id }
        prefs.edit().putString(KEY_OUTBOX, ChuteLogic.serializeOutbox(updated)).apply()
        _outbox.value = updated
    }

    fun pruneOldSharedCache(maxAgeMs: Long = 24L * 60L * 60L * 1000L) {
        val cutoff = System.currentTimeMillis() - maxAgeMs
        sharedDir.listFiles()?.forEach { child ->
            if (child.lastModified() < cutoff) {
                child.deleteRecursively()
            }
        }
    }

    private fun loadConfig(): ChuteConfig? {
        val url = prefs.getString(KEY_SERVER_URL, null)?.takeIf { it.isNotBlank() } ?: return null
        val token = prefs.getString(KEY_TOKEN, null)?.takeIf { it.isNotBlank() } ?: return null
        val device = prefs.getString(KEY_DEVICE_NAME, null)?.takeIf { it.isNotBlank() }
            ?: (Build.MODEL?.trim()?.takeIf { it.isNotEmpty() } ?: "Android")
        return ChuteConfig(url, token, device)
    }

    private fun loadItems(): List<ChuteItem> {
        val raw = prefs.getString(KEY_ITEMS, null) ?: return emptyList()
        return runCatching { ChuteLogic.parseItemsListJson(raw) }.getOrDefault(emptyList())
    }

    private fun loadOutbox(): List<OutboxEntry> {
        val raw = prefs.getString(KEY_OUTBOX, null) ?: return emptyList()
        return ChuteLogic.deserializeOutbox(raw)
    }

    private fun loadSyncStatus(): SyncStatus {
        val raw = prefs.getString(KEY_SYNC_STATUS, SyncStatus.OK.name) ?: SyncStatus.OK.name
        return runCatching { SyncStatus.valueOf(raw) }.getOrDefault(SyncStatus.OK)
    }

    private fun loadTextCacheMap(): Map<Long, String> {
        val raw = prefs.getString(KEY_TEXT_CACHE, null) ?: return emptyMap()
        return runCatching {
            val obj = JSONObject(raw)
            buildMap {
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val key = keys.next()
                    val id = key.toLongOrNull() ?: continue
                    put(id, obj.getString(key))
                }
            }
        }.getOrDefault(emptyMap())
    }

    private fun saveTextCacheMap(map: Map<Long, String>) {
        val obj = JSONObject()
        for ((k, v) in map.entries.take(20)) {
            obj.put(k.toString(), v)
        }
        prefs.edit().putString(KEY_TEXT_CACHE, obj.toString()).apply()
    }

    companion object {
        private const val PREFS_NAME = "chute_prefs"
        private const val KEY_SERVER_URL = "server_url"
        private const val KEY_TOKEN = "token"
        private const val KEY_DEVICE_NAME = "device_name"
        private const val KEY_ITEMS = "cached_items_json"
        private const val KEY_TEXT_CACHE = "cached_text_map"
        private const val KEY_OUTBOX = "outbox_json"
        private const val KEY_SYNC_STATUS = "sync_status"
        private const val MAX_CACHED_TEXT_CHARS = 65_536

        @Volatile
        private var INSTANCE: ChuteStore? = null

        fun get(context: Context): ChuteStore =
            INSTANCE ?: synchronized(this) {
                INSTANCE ?: ChuteStore(context).also { INSTANCE = it }
            }
    }
}
