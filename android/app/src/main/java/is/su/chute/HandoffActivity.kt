package `is`.su.chute

import android.content.ActivityNotFoundException
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.View
import android.widget.TextView
import androidx.activity.ComponentActivity
import androidx.activity.OnBackPressedCallback
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.Call
import java.util.UUID

class HandoffActivity : ComponentActivity() {

    private var waitingForClipboardFocus = false
    private var clipboardHandled = false
    private var activeCall: Call? = null
    private var activeJob: Job? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        disableTransition()

        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                activeCall?.cancel()
                activeJob?.cancel()
                finishSilently()
            }
        })

        when (intent?.action) {
            Intent.ACTION_SEND -> handleIncomingSend(intent)
            Intent.ACTION_SEND_MULTIPLE -> handleIncomingSendMultiple(intent)
            ACTION_PUSH_CLIPBOARD -> {
                val store = ChuteStore.get(this)
                if (store.getConfig() == null) {
                    ChuteActions.showToast(this, "Set up Chute first")
                    openMainActivity()
                    finishSilently()
                    return
                }
                // Android 10+ restricts clipboard reads until the activity has window focus.
                waitingForClipboardFocus = true
            }
            ACTION_SHARE_ITEM -> {
                val itemId = intent.getLongExtra(EXTRA_ITEM_ID, -1L)
                if (itemId < 0L) {
                    finishSilently()
                } else {
                    setContentView(R.layout.handoff_pill)
                    handleShareOrOpen(itemId, isOpen = false)
                }
            }
            ACTION_OPEN_ITEM -> {
                val itemId = intent.getLongExtra(EXTRA_ITEM_ID, -1L)
                if (itemId < 0L) {
                    finishSilently()
                } else {
                    setContentView(R.layout.handoff_pill)
                    handleShareOrOpen(itemId, isOpen = true)
                }
            }
            else -> finishSilently()
        }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus && waitingForClipboardFocus && !clipboardHandled) {
            clipboardHandled = true
            waitingForClipboardFocus = false
            readAndPushClipboard()
        }
    }

    private fun readAndPushClipboard() {
        val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = cm.primaryClip
        if (clip == null || clip.itemCount == 0) {
            ChuteActions.showToast(this, "Clipboard is empty")
            finishSilently()
            return
        }
        if (ChuteActions.isClipSensitive(clip.description)) {
            ChuteActions.showToast(this, "Skipped: marked sensitive")
            finishSilently()
            return
        }

        val item = clip.getItemAt(0)
        val uri = item.uri
        if (uri != null) {
            val mime = clip.description.takeIf { it.mimeTypeCount > 0 }?.getMimeType(0)
            val staged = ChuteActions.stageUriToOutbox(this, uri, fallbackMime = mime)
            if (staged != null) {
                ChuteStore.get(this).addOutboxEntries(listOf(staged))
                ChuteActions.enqueueUploadWorker(this)
            } else {
                ChuteActions.showToast(this, "Couldn't read clipboard item")
            }
            finishSilently()
            return
        }

        val text = item.coerceToText(this)?.toString()
        if (text.isNullOrEmpty()) {
            ChuteActions.showToast(this, "Clipboard is empty")
            finishSilently()
            return
        }
        ChuteActions.enqueueTextUpload(this, text)
        finishSilently()
    }

    private fun handleIncomingSend(intent: Intent) {
        val store = ChuteStore.get(this)
        if (store.getConfig() == null) {
            ChuteActions.showToast(this, "Set up Chute first")
            openMainActivity()
            finishSilently()
            return
        }

        val streamUri = getParcelableExtraCompat<Uri>(intent, Intent.EXTRA_STREAM)
        if (streamUri != null) {
            val staged = ChuteActions.stageUriToOutbox(this, streamUri, fallbackMime = intent.type)
            if (staged != null) {
                store.addOutboxEntries(listOf(staged))
                ChuteActions.enqueueUploadWorker(this)
            } else {
                ChuteActions.showToast(this, "Couldn't read shared file")
            }
            finishSilently()
            return
        }

        val sharedText = intent.getCharSequenceExtra(Intent.EXTRA_TEXT)?.toString()
        if (!sharedText.isNullOrEmpty()) {
            ChuteActions.enqueueTextUpload(this, sharedText)
        } else {
            ChuteActions.showToast(this, "Nothing to send")
        }
        finishSilently()
    }

    private fun handleIncomingSendMultiple(intent: Intent) {
        val store = ChuteStore.get(this)
        if (store.getConfig() == null) {
            ChuteActions.showToast(this, "Set up Chute first")
            openMainActivity()
            finishSilently()
            return
        }

        val batchId = UUID.randomUUID().toString()
        val entries = mutableListOf<OutboxEntry>()

        val uris = getParcelableArrayListExtraCompat<Uri>(intent, Intent.EXTRA_STREAM)
        if (!uris.isNullOrEmpty()) {
            for (uri in uris) {
                val staged = ChuteActions.stageUriToOutbox(
                    context = this,
                    uri = uri,
                    fallbackMime = intent.type,
                    batchId = batchId,
                    batchSize = uris.size,
                )
                if (staged != null) entries.add(staged)
            }
        } else {
            val texts = intent.getCharSequenceArrayListExtra(Intent.EXTRA_TEXT)
            if (!texts.isNullOrEmpty()) {
                val nonEmpty = texts.mapNotNull { it?.toString()?.takeIf(String::isNotEmpty) }
                for (t in nonEmpty) {
                    val kind = if (ChuteLogic.isSafeHttpUrl(t)) "url" else "text"
                    entries.add(
                        OutboxEntry(
                            id = UUID.randomUUID().toString(),
                            kind = kind,
                            text = t,
                            mime = "text/plain; charset=utf-8",
                            size = t.toByteArray(Charsets.UTF_8).size.toLong(),
                            createdAtMs = System.currentTimeMillis(),
                            status = OutboxEntry.STATUS_PENDING,
                            batchId = batchId,
                            batchSize = nonEmpty.size,
                        )
                    )
                }
            }
        }

        if (entries.isNotEmpty()) {
            store.addOutboxEntries(entries)
            ChuteActions.enqueueUploadWorker(this)
        } else {
            ChuteActions.showToast(this, "Couldn't read shared items")
        }
        finishSilently()
    }

    private fun handleShareOrOpen(itemId: Long, isOpen: Boolean) {
        val store = ChuteStore.get(this)
        val config = store.getConfig()
        val item = store.getItemById(itemId)
        if (config == null || item == null) {
            ChuteActions.showToast(this, "Item unavailable")
            finishSilently()
            return
        }

        val pillView = findViewById<View>(R.id.handoff_pill)
        val pillText = findViewById<TextView>(R.id.handoff_pill_text)
        val labelName = item.filename ?: ChuteLogic.formatPrimaryLine(item)

        activeJob = lifecycleScope.launch {
            val showPillJob = launch {
                delay(400L)
                pillText.text = "Fetching ${ChuteLogic.middleEllipsize(labelName, 24)}…"
                pillView.visibility = View.VISIBLE
            }

            try {
                if (item.kind == "text" || item.kind == "url") {
                    val cached = store.getCachedText(item.id)
                    val fullText = if (cached != null) {
                        cached
                    } else {
                        withContext(Dispatchers.IO) {
                            when (val res = ChuteApi.fetchItemText(config, item.id) { activeCall = it }) {
                                is ApiResult.Success -> {
                                    store.cacheItemText(item.id, res.data)
                                    res.data
                                }
                                else -> null
                            }
                        }
                    }
                    showPillJob.cancel()
                    if (fullText == null) {
                        ChuteActions.showToast(this@HandoffActivity, "Couldn't reach Chute")
                        finishSilently()
                        return@launch
                    }
                    if (isOpen && item.kind == "url" && ChuteLogic.isSafeHttpUrl(fullText)) {
                        runCatching {
                            startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(fullText.trim())))
                        }.onFailure {
                            ChuteActions.showToast(this@HandoffActivity, "No app can open this link")
                        }
                    } else {
                        startActivity(ChuteActions.buildShareTextIntent(fullText))
                    }
                    finishSilently()
                } else {
                    val targetFile = ChuteActions.cachedSharedFile(store, item)
                    val readyFile = if (targetFile.exists() && targetFile.length() == item.size && item.size > 0L) {
                        targetFile
                    } else {
                        withContext(Dispatchers.IO) {
                            when (val res = ChuteApi.downloadItemToFile(config, item.id, targetFile) { activeCall = it }) {
                                is ApiResult.Success -> res.data
                                else -> null
                            }
                        }
                    }
                    showPillJob.cancel()
                    if (readyFile == null) {
                        ChuteActions.showToast(this@HandoffActivity, "Couldn't download file")
                        finishSilently()
                        return@launch
                    }
                    try {
                        val launchIntent = if (isOpen) {
                            ChuteActions.buildOpenFileIntent(this@HandoffActivity, readyFile, item.mime)
                        } else {
                            ChuteActions.buildShareFileIntent(this@HandoffActivity, readyFile, item.mime)
                        }
                        startActivity(launchIntent)
                    } catch (_: ActivityNotFoundException) {
                        ChuteActions.showToast(this@HandoffActivity, "No app can open this file")
                    }
                    finishSilently()
                }
            } finally {
                showPillJob.cancel()
            }
        }
    }

    private fun openMainActivity() {
        startActivity(
            Intent(this, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
            },
        )
    }

    private fun finishSilently() {
        finish()
        disableTransition()
    }

    private fun disableTransition() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            overrideActivityTransition(OVERRIDE_TRANSITION_OPEN, 0, 0)
            overrideActivityTransition(OVERRIDE_TRANSITION_CLOSE, 0, 0)
        } else {
            @Suppress("DEPRECATION")
            overridePendingTransition(0, 0)
        }
    }

    private inline fun <reified T : android.os.Parcelable> getParcelableExtraCompat(intent: Intent, key: String): T? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(key, T::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(key)
        }

    private inline fun <reified T : android.os.Parcelable> getParcelableArrayListExtraCompat(intent: Intent, key: String): ArrayList<T>? =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableArrayListExtra(key, T::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableArrayListExtra(key)
        }

    companion object {
        const val ACTION_PUSH_CLIPBOARD = "is.su.chute.action.PUSH_CLIPBOARD"
        const val ACTION_SHARE_ITEM = "is.su.chute.action.SHARE_ITEM"
        const val ACTION_OPEN_ITEM = "is.su.chute.action.OPEN_ITEM"
        const val EXTRA_ITEM_ID = "item_id"
    }
}
