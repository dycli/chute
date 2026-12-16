package `is`.su.chute

import android.app.Application
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.Call
import java.util.UUID

enum class ConnectionIndicator {
    CONNECTED,
    RECONNECTING,
    OFFLINE,
    UNAUTHORIZED,
}

data class MainUiState(
    val setupUrl: String = ChuteLogic.DEFAULT_SERVER_URL,
    val setupToken: String = "",
    val setupBusy: Boolean = false,
    val setupError: String? = null,
    val pendingReplaceSetup: SetupLink? = null,
    val connection: ConnectionIndicator = ConnectionIndicator.RECONNECTING,
    val refreshing: Boolean = false,
    val hiddenItemIds: Set<Long> = emptySet(),
    val busyItemId: Long? = null,
    val settingsBusy: Boolean = false,
    val settingsError: String? = null,
    val nowTickMs: Long = System.currentTimeMillis(),
)

class ChuteViewModel(application: Application) : AndroidViewModel(application) {
    private val appContext = application.applicationContext
    private val store = ChuteStore.get(appContext)

    val configFlow: StateFlow<ChuteConfig?> = store.configFlow
    val itemsFlow: StateFlow<List<ChuteItem>> = store.itemsFlow
    val outboxFlow: StateFlow<List<OutboxEntry>> = store.outboxFlow

    private val _ui = MutableStateFlow(MainUiState())
    val ui: StateFlow<MainUiState> = _ui.asStateFlow()

    private var sseJob: Job? = null
    private var sseCall: Call? = null
    private var offlineTimerJob: Job? = null
    private var tickJob: Job? = null
    private val pendingDeletes = mutableMapOf<Long, Job>()

    init {
        startRelativeTimeTicker()
    }

    private fun startRelativeTimeTicker() {
        tickJob?.cancel()
        tickJob = viewModelScope.launch {
            while (isActive) {
                delay(30_000L)
                _ui.update { it.copy(nowTickMs = System.currentTimeMillis()) }
            }
        }
    }

    fun onForegroundStart() {
        _ui.update { it.copy(nowTickMs = System.currentTimeMillis()) }
        if (store.getConfig() != null) {
            refreshItems()
            startSse()
        }
    }

    fun onForegroundStop() {
        stopSse()
    }

    fun updateSetupUrl(url: String) {
        _ui.update { it.copy(setupUrl = url, setupError = null) }
    }

    fun updateSetupToken(token: String) {
        _ui.update { it.copy(setupToken = token, setupError = null) }
    }

    fun handleSetupPaste(raw: String): Boolean {
        val parsed = ChuteLogic.parseSetupLink(raw)
        return if (parsed != null) {
            _ui.update {
                it.copy(
                    setupUrl = parsed.serverUrl,
                    setupToken = parsed.token,
                    setupError = null,
                )
            }
            true
        } else {
            val cleaned = raw.trim()
            if (cleaned.isNotEmpty()) {
                _ui.update { it.copy(setupToken = cleaned, setupError = null) }
            }
            false
        }
    }

    fun handleDeepLink(uriString: String) {
        val parsed = ChuteLogic.parseSetupLink(uriString) ?: return
        val existing = store.getConfig()
        if (existing == null) {
            // Fill fields on Setup screen without auto-connecting.
            _ui.update {
                it.copy(
                    setupUrl = parsed.serverUrl,
                    setupToken = parsed.token,
                    setupError = null,
                )
            }
        } else {
            // Ask confirmation before replacing an existing connection.
            _ui.update { it.copy(pendingReplaceSetup = parsed) }
        }
    }

    fun dismissReplaceDialog() {
        _ui.update { it.copy(pendingReplaceSetup = null) }
    }

    fun confirmReplaceWithPendingLink() {
        val pending = _ui.value.pendingReplaceSetup ?: return
        stopSse()
        store.clearConfig()
        ChuteApplication.cancelPeriodicWidgetSync(appContext)
        ChuteWidgetProvider.updateAll(appContext)
        _ui.update {
            it.copy(
                pendingReplaceSetup = null,
                setupUrl = pending.serverUrl,
                setupToken = pending.token,
                setupError = null,
            )
        }
    }

    fun connect() {
        val rawUrl = _ui.value.setupUrl.trim()
        val rawToken = _ui.value.setupToken.trim()
        val normalized = ChuteLogic.normalizeServerUrl(rawUrl)
        if (normalized == null) {
            _ui.update { it.copy(setupError = "Can't reach server") }
            return
        }
        if (rawToken.isEmpty()) {
            _ui.update { it.copy(setupError = "Token rejected") }
            return
        }

        _ui.update { it.copy(setupBusy = true, setupError = null) }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                ChuteApi.verifyConnection(normalized, rawToken)
            }
            when (result) {
                VerifyResult.Ok -> {
                    store.saveConfig(normalized, rawToken)
                    ChuteApplication.schedulePeriodicWidgetSync(appContext)
                    _ui.update {
                        it.copy(
                            setupBusy = false,
                            setupError = null,
                            connection = ConnectionIndicator.RECONNECTING,
                        )
                    }
                    refreshItems()
                    startSse()
                }
                VerifyResult.TokenRejected -> _ui.update {
                    it.copy(setupBusy = false, setupError = "Token rejected")
                }
                VerifyResult.NotChuteServer -> _ui.update {
                    it.copy(setupBusy = false, setupError = "Not a Chute server")
                }
                VerifyResult.CantReach -> _ui.update {
                    it.copy(setupBusy = false, setupError = "Can't reach server")
                }
            }
        }
    }

    fun saveSettings(
        serverUrl: String,
        token: String,
        deviceName: String,
        onSaved: () -> Unit,
    ) {
        val current = store.getConfig() ?: return
        val normalized = ChuteLogic.normalizeServerUrl(serverUrl)
        val cleanToken = token.trim()
        if (normalized == null) {
            _ui.update { it.copy(settingsError = "Can't reach server") }
            return
        }
        if (cleanToken.isEmpty()) {
            _ui.update { it.copy(settingsError = "Token rejected") }
            return
        }

        val serverChanged = normalized != current.serverUrl || cleanToken != current.token
        if (!serverChanged) {
            store.updateDeviceName(deviceName)
            _ui.update { it.copy(settingsError = null) }
            onSaved()
            return
        }

        _ui.update { it.copy(settingsBusy = true, settingsError = null) }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) {
                ChuteApi.verifyConnection(normalized, cleanToken)
            }
            when (result) {
                VerifyResult.Ok -> {
                    stopSse()
                    store.saveConfig(normalized, cleanToken, deviceName)
                    ChuteApplication.schedulePeriodicWidgetSync(appContext)
                    _ui.update { it.copy(settingsBusy = false, settingsError = null) }
                    refreshItems()
                    startSse()
                    onSaved()
                }
                VerifyResult.TokenRejected -> _ui.update {
                    it.copy(settingsBusy = false, settingsError = "Token rejected")
                }
                VerifyResult.NotChuteServer -> _ui.update {
                    it.copy(settingsBusy = false, settingsError = "Not a Chute server")
                }
                VerifyResult.CantReach -> _ui.update {
                    it.copy(settingsBusy = false, settingsError = "Can't reach server")
                }
            }
        }
    }

    fun clearSettingsError() {
        _ui.update { it.copy(settingsError = null) }
    }

    fun disconnect() {
        val prev = store.getConfig()
        stopSse()
        pendingDeletes.values.forEach { it.cancel() }
        pendingDeletes.clear()
        store.clearConfig()
        ChuteApplication.cancelPeriodicWidgetSync(appContext)
        ChuteWidgetProvider.updateAll(appContext)
        _ui.update {
            MainUiState(
                setupUrl = prev?.serverUrl ?: ChuteLogic.DEFAULT_SERVER_URL,
                setupToken = "",
            )
        }
    }

    fun refreshItems() {
        if (store.getConfig() == null) return
        viewModelScope.launch {
            _ui.update { it.copy(refreshing = true) }
            when (ChuteSync.refreshAndUpdateWidgets(appContext)) {
                is ApiResult.Success -> {
                    _ui.update {
                        it.copy(
                            refreshing = false,
                            nowTickMs = System.currentTimeMillis(),
                        )
                    }
                    if (_ui.value.connection == ConnectionIndicator.UNAUTHORIZED ||
                        _ui.value.connection == ConnectionIndicator.OFFLINE
                    ) {
                        startSse()
                    }
                }
                is ApiResult.Unauthorized -> {
                    stopSse()
                    _ui.update {
                        it.copy(
                            refreshing = false,
                            connection = ConnectionIndicator.UNAUTHORIZED,
                        )
                    }
                }
                else -> {
                    _ui.update { it.copy(refreshing = false) }
                }
            }
        }
    }

    fun retryConnection() {
        refreshItems()
        startSse()
    }

    fun startSse() {
        val config = store.getConfig() ?: return
        stopSse()
        _ui.update { it.copy(connection = ConnectionIndicator.RECONNECTING) }
        scheduleOfflineEscalation()

        sseJob = viewModelScope.launch(Dispatchers.IO) {
            var backoffMs = 1_000L
            while (isActive) {
                val activeConfig = store.getConfig() ?: break
                var hitUnauthorized = false
                try {
                    ChuteApi.streamEvents(
                        config = activeConfig,
                        onCallCreated = { sseCall = it },
                        onConnected = {
                            backoffMs = 1_000L
                            offlineTimerJob?.cancel()
                            store.setSyncStatus(SyncStatus.OK)
                            _ui.update { it.copy(connection = ConnectionIndicator.CONNECTED) }
                        },
                        onEvent = { event ->
                            when (event) {
                                is SseEvent.Item -> {
                                    store.upsertItem(event.item)
                                    ChuteWidgetProvider.updateAll(appContext)
                                }
                                is SseEvent.Deleted -> {
                                    store.removeItem(event.id)
                                    ChuteWidgetProvider.updateAll(appContext)
                                }
                                is SseEvent.Cleared -> {
                                    store.clearItems()
                                    ChuteWidgetProvider.updateAll(appContext)
                                }
                            }
                            _ui.update { it.copy(nowTickMs = System.currentTimeMillis()) }
                        },
                        onUnauthorized = {
                            hitUnauthorized = true
                            offlineTimerJob?.cancel()
                            store.setSyncStatus(SyncStatus.UNAUTHORIZED)
                            ChuteWidgetProvider.updateAll(appContext)
                            _ui.update { it.copy(connection = ConnectionIndicator.UNAUTHORIZED) }
                        },
                    )
                } catch (_: Exception) {
                    // Reconnect with backoff if still active.
                }

                if (hitUnauthorized || !isActive) break

                if (_ui.value.connection == ConnectionIndicator.CONNECTED) {
                    _ui.update { it.copy(connection = ConnectionIndicator.RECONNECTING) }
                    scheduleOfflineEscalation()
                }
                delay(backoffMs)
                backoffMs = (backoffMs * 2L).coerceAtMost(15_000L)
            }
        }
    }

    private fun scheduleOfflineEscalation() {
        offlineTimerJob?.cancel()
        offlineTimerJob = viewModelScope.launch {
            delay(30_000L)
            if (_ui.value.connection == ConnectionIndicator.RECONNECTING) {
                store.setSyncStatus(SyncStatus.OFFLINE)
                ChuteWidgetProvider.updateAll(appContext)
                _ui.update { it.copy(connection = ConnectionIndicator.OFFLINE) }
            }
        }
    }

    private fun stopSse() {
        offlineTimerJob?.cancel()
        offlineTimerJob = null
        sseCall?.cancel()
        sseCall = null
        sseJob?.cancel()
        sseJob = null
    }

    fun uploadUris(uris: List<Uri>) {
        if (uris.isEmpty()) return
        viewModelScope.launch(Dispatchers.IO) {
            val batchId = UUID.randomUUID().toString()
            val staged = uris.mapNotNull { uri ->
                ChuteActions.stageUriToOutbox(
                    context = appContext,
                    uri = uri,
                    batchId = batchId,
                    batchSize = uris.size,
                )
            }
            if (staged.isNotEmpty()) {
                store.addOutboxEntries(staged)
                ChuteActions.enqueueUploadWorker(appContext)
            } else {
                ChuteActions.showToast(appContext, "Couldn't read selected file")
            }
        }
    }

    fun retryOutbox(id: String) {
        ChuteActions.retryOutboxEntry(appContext, id)
    }

    fun dismissOutbox(id: String) {
        store.removeOutboxEntry(id)
    }

    fun copyItem(item: ChuteItem, onFeedback: (String) -> Unit) {
        val cached = store.getCachedText(item.id)
        if (cached != null) {
            ChuteActions.copyTextToClipboard(appContext, cached, showToastFallback = false)
            onFeedback("Copied")
            return
        }
        val config = store.getConfig() ?: return
        viewModelScope.launch {
            _ui.update { it.copy(busyItemId = item.id) }
            val text = withContext(Dispatchers.IO) {
                when (val res = ChuteApi.fetchItemText(config, item.id)) {
                    is ApiResult.Success -> {
                        store.cacheItemText(item.id, res.data)
                        res.data
                    }
                    else -> null
                }
            }
            _ui.update { it.copy(busyItemId = null) }
            if (text != null) {
                ChuteActions.copyTextToClipboard(appContext, text, showToastFallback = false)
                onFeedback("Copied")
            } else {
                onFeedback("Couldn't reach Chute")
            }
        }
    }

    fun shareItem(item: ChuteItem, launch: (Intent) -> Unit, onFeedback: (String) -> Unit) {
        val config = store.getConfig() ?: return
        viewModelScope.launch {
            if (item.kind == "text" || item.kind == "url") {
                val cached = store.getCachedText(item.id)
                val fullText = cached ?: run {
                    _ui.update { it.copy(busyItemId = item.id) }
                    val res = withContext(Dispatchers.IO) { ChuteApi.fetchItemText(config, item.id) }
                    _ui.update { it.copy(busyItemId = null) }
                    if (res is ApiResult.Success) {
                        store.cacheItemText(item.id, res.data)
                        res.data
                    } else {
                        null
                    }
                }
                if (fullText != null) {
                    launch(ChuteActions.buildShareTextIntent(fullText))
                } else {
                    onFeedback("Couldn't reach Chute")
                }
            } else {
                val target = ChuteActions.cachedSharedFile(store, item)
                val ready = if (target.exists() && target.length() == item.size && item.size > 0L) {
                    target
                } else {
                    _ui.update { it.copy(busyItemId = item.id) }
                    val res = withContext(Dispatchers.IO) {
                        ChuteApi.downloadItemToFile(config, item.id, target)
                    }
                    _ui.update { it.copy(busyItemId = null) }
                    if (res is ApiResult.Success) res.data else null
                }
                if (ready != null) {
                    launch(ChuteActions.buildShareFileIntent(appContext, ready, item.mime))
                } else {
                    onFeedback("Couldn't download file")
                }
            }
        }
    }

    fun openItem(item: ChuteItem, launch: (Intent) -> Unit, onFeedback: (String) -> Unit) {
        val config = store.getConfig() ?: return
        viewModelScope.launch {
            if (item.kind == "url") {
                val cached = store.getCachedText(item.id)
                val rawUrl = cached ?: run {
                    _ui.update { it.copy(busyItemId = item.id) }
                    val res = withContext(Dispatchers.IO) { ChuteApi.fetchItemText(config, item.id) }
                    _ui.update { it.copy(busyItemId = null) }
                    if (res is ApiResult.Success) {
                        store.cacheItemText(item.id, res.data)
                        res.data
                    } else {
                        item.preview
                    }
                }
                if (ChuteLogic.isSafeHttpUrl(rawUrl)) {
                    try {
                        launch(Intent(Intent.ACTION_VIEW, Uri.parse(rawUrl.trim())))
                    } catch (_: ActivityNotFoundException) {
                        onFeedback("No app can open this link")
                    }
                } else {
                    onFeedback("Invalid URL")
                }
            } else if (item.kind == "image" || item.kind == "file") {
                val target = ChuteActions.cachedSharedFile(store, item)
                val ready = if (target.exists() && target.length() == item.size && item.size > 0L) {
                    target
                } else {
                    _ui.update { it.copy(busyItemId = item.id) }
                    val res = withContext(Dispatchers.IO) {
                        ChuteApi.downloadItemToFile(config, item.id, target)
                    }
                    _ui.update { it.copy(busyItemId = null) }
                    if (res is ApiResult.Success) res.data else null
                }
                if (ready != null) {
                    try {
                        launch(ChuteActions.buildOpenFileIntent(appContext, ready, item.mime))
                    } catch (_: ActivityNotFoundException) {
                        onFeedback("No app can open this file")
                    }
                } else {
                    onFeedback("Couldn't download file")
                }
            }
        }
    }

    fun scheduleDeleteItem(item: ChuteItem) {
        pendingDeletes[item.id]?.cancel()
        _ui.update { it.copy(hiddenItemIds = it.hiddenItemIds + item.id) }
        val job = viewModelScope.launch {
            delay(4_200L)
            commitDelete(item.id)
        }
        pendingDeletes[item.id] = job
    }

    fun undoDeleteItem(itemId: Long) {
        pendingDeletes.remove(itemId)?.cancel()
        _ui.update { it.copy(hiddenItemIds = it.hiddenItemIds - itemId) }
    }

    fun commitDeleteNow(itemId: Long) {
        pendingDeletes.remove(itemId)?.cancel()
        viewModelScope.launch {
            commitDelete(itemId)
        }
    }

    private suspend fun commitDelete(itemId: Long) {
        pendingDeletes.remove(itemId)
        val config = store.getConfig() ?: return
        val res = withContext(Dispatchers.IO) { ChuteApi.deleteItem(config, itemId) }
        if (res is ApiResult.Success) {
            store.removeItem(itemId)
            ChuteWidgetProvider.updateAll(appContext)
        }
        _ui.update { it.copy(hiddenItemIds = it.hiddenItemIds - itemId) }
    }

    fun clearHistoryEverywhere(onDone: (String) -> Unit) {
        val config = store.getConfig() ?: return
        viewModelScope.launch {
            val res = withContext(Dispatchers.IO) { ChuteApi.clearAll(config) }
            when (res) {
                is ApiResult.Success -> {
                    store.clearItems()
                    ChuteWidgetProvider.updateAll(appContext)
                    onDone("History cleared")
                }
                is ApiResult.Unauthorized -> onDone("Token rejected")
                else -> onDone("Couldn't reach Chute")
            }
        }
    }

    override fun onCleared() {
        stopSse()
        tickJob?.cancel()
        pendingDeletes.values.forEach { it.cancel() }
        super.onCleared()
    }
}
