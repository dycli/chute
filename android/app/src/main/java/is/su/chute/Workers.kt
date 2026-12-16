package `is`.su.chute

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.provider.OpenableColumns
import android.webkit.MimeTypeMap
import android.widget.Toast
import androidx.core.content.FileProvider
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.OutOfQuotaPolicy
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.UUID
import java.util.concurrent.TimeUnit

object ChuteSync {
    private const val PREFETCH_MAX_BYTES = 64L * 1024L

    suspend fun refreshAndUpdateWidgets(context: Context): ApiResult<List<ChuteItem>> =
        withContext(Dispatchers.IO) {
            val appCtx = context.applicationContext
            val store = ChuteStore.get(appCtx)
            val config = store.getConfig()
            if (config == null) {
                ChuteWidgetProvider.updateAll(appCtx)
                return@withContext ApiResult.Unauthorized
            }

            when (val res = ChuteApi.listItems(config, limit = 50)) {
                is ApiResult.Success -> {
                    val enriched = res.data.mapIndexed { idx, item ->
                        if (idx < 5 &&
                            (item.kind == "text" || item.kind == "url") &&
                            item.text == null &&
                            item.size in 1..PREFETCH_MAX_BYTES
                        ) {
                            val cached = store.getCachedText(item.id)
                            if (cached != null) {
                                item.copy(text = cached)
                            } else {
                                when (val fetched = ChuteApi.fetchItemText(config, item.id)) {
                                    is ApiResult.Success -> item.copy(text = fetched.data)
                                    else -> item
                                }
                            }
                        } else {
                            item
                        }
                    }
                    store.saveItems(enriched)
                    store.setSyncStatus(SyncStatus.OK)
                    ChuteWidgetProvider.updateAll(appCtx)
                    ApiResult.Success(enriched)
                }
                is ApiResult.Unauthorized -> {
                    store.setSyncStatus(SyncStatus.UNAUTHORIZED)
                    ChuteWidgetProvider.updateAll(appCtx)
                    res
                }
                is ApiResult.NetworkError -> {
                    store.setSyncStatus(SyncStatus.OFFLINE)
                    ChuteWidgetProvider.updateAll(appCtx)
                    res
                }
                is ApiResult.HttpError -> {
                    store.setSyncStatus(SyncStatus.OFFLINE)
                    ChuteWidgetProvider.updateAll(appCtx)
                    res
                }
            }
        }
}

object ChuteActions {
    private const val UPLOAD_WORK_NAME = "chute_outbox_upload"
    private val mainHandler = Handler(Looper.getMainLooper())

    fun showToast(context: Context, message: String) {
        val appCtx = context.applicationContext
        mainHandler.post {
            Toast.makeText(appCtx, message, Toast.LENGTH_SHORT).show()
        }
    }

    fun isClipSensitive(description: ClipDescription?): Boolean {
        val extras = description?.extras ?: return false
        val std = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            extras.getBoolean(ClipDescription.EXTRA_IS_SENSITIVE, false)
        } else {
            false
        }
        val compat = extras.getBoolean("android.content.extra.IS_SENSITIVE", false)
        return ChuteLogic.isSensitiveClip(std, compat)
    }

    fun copyTextToClipboard(context: Context, text: String, showToastFallback: Boolean = true) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        cm.setPrimaryClip(ClipData.newPlainText("Chute", text))
        if (showToastFallback && Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            showToast(context, "Copied")
        }
    }

    fun enqueueTextUpload(context: Context, text: String, batchId: String? = null, batchSize: Int = 1) {
        val store = ChuteStore.get(context)
        val kind = if (ChuteLogic.isSafeHttpUrl(text)) "url" else "text"
        val entry = OutboxEntry(
            id = UUID.randomUUID().toString(),
            kind = kind,
            text = text,
            mime = "text/plain; charset=utf-8",
            size = text.toByteArray(Charsets.UTF_8).size.toLong(),
            createdAtMs = System.currentTimeMillis(),
            status = OutboxEntry.STATUS_PENDING,
            batchId = batchId,
            batchSize = batchSize,
        )
        store.addOutboxEntries(listOf(entry))
        enqueueUploadWorker(context)
    }

    fun stageUriToOutbox(
        context: Context,
        uri: Uri,
        fallbackMime: String? = null,
        batchId: String? = null,
        batchSize: Int = 1,
    ): OutboxEntry? {
        val store = ChuteStore.get(context)
        val cr = context.contentResolver
        val rawMime = cr.getType(uri)
            ?: fallbackMime?.takeIf { it.isNotBlank() && it != "*/*" }
            ?: "application/octet-stream"

        var displayName: String? = null
        runCatching {
            cr.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
                if (cursor.moveToFirst()) {
                    val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                    if (idx >= 0) displayName = cursor.getString(idx)
                }
            }
        }
        val ext = MimeTypeMap.getSingleton().getExtensionFromMimeType(rawMime)
        val fallbackName = when {
            rawMime.startsWith("image/") && !ext.isNullOrBlank() -> "image.$ext"
            rawMime.startsWith("image/") -> "image.png"
            !ext.isNullOrBlank() -> "file.$ext"
            else -> "file.bin"
        }
        val safeName = ChuteLogic.sanitizeLocalFilename(displayName, fallbackName)
        val entryId = UUID.randomUUID().toString()
        val destFile = File(store.outboxDir, "$entryId-$safeName")

        val copiedSize = try {
            cr.openInputStream(uri)?.use { input ->
                destFile.outputStream().use { output ->
                    input.copyTo(output, bufferSize = 64 * 1024)
                }
            } ?: return null
        } catch (_: Exception) {
            destFile.delete()
            return null
        }

        val kind = if (rawMime.lowercase().startsWith("image/")) "image" else "file"
        return OutboxEntry(
            id = entryId,
            kind = kind,
            filePath = destFile.absolutePath,
            filename = safeName,
            mime = rawMime,
            size = copiedSize,
            createdAtMs = System.currentTimeMillis(),
            status = OutboxEntry.STATUS_PENDING,
            batchId = batchId,
            batchSize = batchSize,
        )
    }

    fun enqueueUploadWorker(context: Context) {
        val constraints = Constraints.Builder()
            .setRequiredNetworkType(NetworkType.CONNECTED)
            .build()
        val request = OneTimeWorkRequestBuilder<UploadWorker>()
            .setConstraints(constraints)
            .setExpedited(OutOfQuotaPolicy.RUN_AS_NON_EXPEDITED_WORK_REQUEST)
            .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 15, TimeUnit.SECONDS)
            .build()
        WorkManager.getInstance(context.applicationContext).enqueueUniqueWork(
            UPLOAD_WORK_NAME,
            ExistingWorkPolicy.APPEND_OR_REPLACE,
            request,
        )
    }

    fun retryOutboxEntry(context: Context, entryId: String) {
        val store = ChuteStore.get(context)
        store.updateOutboxEntry(entryId) {
            it.copy(status = OutboxEntry.STATUS_PENDING, error = null)
        }
        enqueueUploadWorker(context)
    }

    fun buildShareFileIntent(context: Context, file: File, mime: String): Intent {
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.files", file)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = mime.substringBefore(';').trim().ifEmpty { "*/*" }
            putExtra(Intent.EXTRA_STREAM, uri)
            clipData = ClipData.newRawUri(file.name, uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        return Intent.createChooser(send, null).apply {
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }

    fun buildOpenFileIntent(context: Context, file: File, mime: String): Intent {
        val uri = FileProvider.getUriForFile(context, "${context.packageName}.files", file)
        val cleanMime = mime.substringBefore(';').trim().ifEmpty { "*/*" }
        return Intent(Intent.ACTION_VIEW).apply {
            setDataAndType(uri, cleanMime)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
    }

    fun buildShareTextIntent(text: String): Intent {
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_TEXT, text)
        }
        return Intent.createChooser(send, null)
    }

    fun cachedSharedFile(store: ChuteStore, item: ChuteItem): File {
        val safeName = ChuteLogic.sanitizeLocalFilename(
            item.filename,
            if (item.kind == "image") "image.png" else "chute-${item.id}.bin",
        )
        return File(File(store.sharedDir, item.id.toString()), safeName)
    }
}

class UploadWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result = withContext(Dispatchers.IO) {
        val store = ChuteStore.get(applicationContext)
        val config = store.getConfig() ?: return@withContext Result.failure()

        val pending = store.getOutbox()
            .filter { it.status != OutboxEntry.STATUS_FAILED }
            .reversed() // FIFO order
        if (pending.isEmpty()) return@withContext Result.success()

        var sentCount = 0
        var needRetry = false
        var hitTooLarge = false
        var hitUnauthorized = false

        for (entry in pending) {
            store.updateOutboxEntry(entry.id) {
                it.copy(status = OutboxEntry.STATUS_UPLOADING, error = null)
            }
            val result = when {
                entry.filePath != null -> {
                    val file = File(entry.filePath)
                    if (!file.exists()) {
                        store.removeOutboxEntry(entry.id)
                        continue
                    }
                    ChuteApi.uploadFile(
                        config = config,
                        file = file,
                        filename = entry.filename ?: file.name,
                        mime = entry.mime,
                    )
                }
                entry.text != null -> ChuteApi.uploadText(config, entry.text)
                else -> {
                    store.removeOutboxEntry(entry.id)
                    continue
                }
            }

            when (result) {
                is UploadResult.Success -> {
                    val item = if (entry.text != null && result.item.text == null) {
                        result.item.copy(text = entry.text)
                    } else {
                        result.item
                    }
                    store.upsertItem(item)
                    store.removeOutboxEntry(entry.id)
                    store.setSyncStatus(SyncStatus.OK)
                    sentCount++
                }
                is UploadResult.TooLarge -> {
                    hitTooLarge = true
                    store.updateOutboxEntry(entry.id) {
                        it.copy(status = OutboxEntry.STATUS_FAILED, error = "Too large for Chute")
                    }
                }
                is UploadResult.Unauthorized -> {
                    hitUnauthorized = true
                    store.setSyncStatus(SyncStatus.UNAUTHORIZED)
                    store.updateOutboxEntry(entry.id) {
                        it.copy(status = OutboxEntry.STATUS_FAILED, error = "Token rejected")
                    }
                    break
                }
                is UploadResult.NetworkError -> {
                    needRetry = true
                    store.setSyncStatus(SyncStatus.OFFLINE)
                    if (runAttemptCount >= MAX_RETRIES) {
                        store.updateOutboxEntry(entry.id) {
                            it.copy(status = OutboxEntry.STATUS_FAILED, error = "Couldn't reach Chute")
                        }
                    } else {
                        store.updateOutboxEntry(entry.id) {
                            it.copy(status = OutboxEntry.STATUS_PENDING, error = "Couldn't reach Chute")
                        }
                    }
                }
                is UploadResult.HttpError -> {
                    store.updateOutboxEntry(entry.id) {
                        it.copy(status = OutboxEntry.STATUS_FAILED, error = result.message)
                    }
                }
            }
        }

        ChuteWidgetProvider.updateAll(applicationContext)

        when {
            hitUnauthorized -> ChuteActions.showToast(applicationContext, "Token rejected")
            hitTooLarge -> ChuteActions.showToast(applicationContext, "Too large for Chute")
            needRetry && runAttemptCount < MAX_RETRIES -> {
                if (runAttemptCount == 0) {
                    ChuteActions.showToast(applicationContext, "Couldn't reach Chute. Will retry.")
                }
                return@withContext Result.retry()
            }
            sentCount == 1 -> ChuteActions.showToast(applicationContext, "Sent to Chute")
            sentCount > 1 -> ChuteActions.showToast(applicationContext, "Sent $sentCount items to Chute")
        }

        Result.success()
    }

    companion object {
        private const val MAX_RETRIES = 4
    }
}

class WidgetSyncWorker(
    appContext: Context,
    params: WorkerParameters,
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        ChuteSync.refreshAndUpdateWidgets(applicationContext)
        return Result.success()
    }
}
