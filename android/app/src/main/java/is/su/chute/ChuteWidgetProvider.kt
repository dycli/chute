package `is`.su.chute

import android.app.PendingIntent
import android.appwidget.AppWidgetManager
import android.appwidget.AppWidgetProvider
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.util.SizeF
import android.view.View
import android.widget.RemoteViews
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.ZoneId

class ChuteWidgetProvider : AppWidgetProvider() {

    override fun onUpdate(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetIds: IntArray,
    ) {
        updateWidgets(context, appWidgetManager, appWidgetIds)
    }

    override fun onAppWidgetOptionsChanged(
        context: Context,
        appWidgetManager: AppWidgetManager,
        appWidgetId: Int,
        newOptions: Bundle,
    ) {
        updateWidgets(context, appWidgetManager, intArrayOf(appWidgetId))
    }

    override fun onReceive(context: Context, intent: Intent) {
        super.onReceive(context, intent)
        when (intent.action) {
            ACTION_REFRESH -> {
                val pending = goAsync()
                CoroutineScope(Dispatchers.IO).launch {
                    try {
                        ChuteSync.refreshAndUpdateWidgets(context)
                    } finally {
                        pending.finish()
                    }
                }
            }
            ACTION_COPY -> {
                val itemId = intent.getLongExtra(EXTRA_ITEM_ID, -1L)
                if (itemId < 0L) return
                val store = ChuteStore.get(context)
                val cached = store.getCachedText(itemId)
                if (cached != null) {
                    ChuteActions.copyTextToClipboard(context, cached, showToastFallback = true)
                    return
                }
                val item = store.getItemById(itemId)
                val config = store.getConfig()
                if (config == null) {
                    item?.preview?.takeIf { it.isNotEmpty() }?.let {
                        ChuteActions.copyTextToClipboard(context, it, showToastFallback = true)
                    }
                    return
                }
                val pending = goAsync()
                CoroutineScope(Dispatchers.IO).launch {
                    try {
                        val text = when (val res = ChuteApi.fetchItemText(config, itemId)) {
                            is ApiResult.Success -> {
                                store.cacheItemText(itemId, res.data)
                                res.data
                            }
                            else -> item?.preview
                        }
                        withContext(Dispatchers.Main) {
                            if (text != null) {
                                ChuteActions.copyTextToClipboard(context, text, showToastFallback = true)
                            } else {
                                ChuteActions.showToast(context, "Couldn't reach Chute")
                            }
                        }
                    } finally {
                        pending.finish()
                    }
                }
            }
        }
    }

    companion object {
        const val ACTION_REFRESH = "is.su.chute.action.WIDGET_REFRESH"
        const val ACTION_COPY = "is.su.chute.action.WIDGET_COPY"
        const val EXTRA_ITEM_ID = "item_id"

        private data class RowViewIds(
            val row: Int,
            val dividerAbove: Int?,
            val body: Int,
            val kindIcon: Int,
            val title: Int,
            val meta: Int,
            val innerBtn: Int,
            val rightBtn: Int,
        )

        private val ROW_IDS = listOf(
            RowViewIds(R.id.row_0, null, R.id.row_0_body, R.id.row_0_kind_icon, R.id.row_0_title, R.id.row_0_meta, R.id.row_0_btn_inner, R.id.row_0_btn_right),
            RowViewIds(R.id.row_1, R.id.div_1, R.id.row_1_body, R.id.row_1_kind_icon, R.id.row_1_title, R.id.row_1_meta, R.id.row_1_btn_inner, R.id.row_1_btn_right),
            RowViewIds(R.id.row_2, R.id.div_2, R.id.row_2_body, R.id.row_2_kind_icon, R.id.row_2_title, R.id.row_2_meta, R.id.row_2_btn_inner, R.id.row_2_btn_right),
            RowViewIds(R.id.row_3, R.id.div_3, R.id.row_3_body, R.id.row_3_kind_icon, R.id.row_3_title, R.id.row_3_meta, R.id.row_3_btn_inner, R.id.row_3_btn_right),
            RowViewIds(R.id.row_4, R.id.div_4, R.id.row_4_body, R.id.row_4_kind_icon, R.id.row_4_title, R.id.row_4_meta, R.id.row_4_btn_inner, R.id.row_4_btn_right),
        )

        fun updateAll(context: Context) {
            val appCtx = context.applicationContext
            val manager = AppWidgetManager.getInstance(appCtx)
            val ids = manager.getAppWidgetIds(ComponentName(appCtx, ChuteWidgetProvider::class.java))
            if (ids.isNotEmpty()) {
                updateWidgets(appCtx, manager, ids)
            }
        }

        private fun updateWidgets(
            context: Context,
            manager: AppWidgetManager,
            widgetIds: IntArray,
        ) {
            val store = ChuteStore.get(context)
            val config = store.getConfig()
            val items = store.getItems()
            val status = store.getSyncStatus()
            val nowMs = System.currentTimeMillis()
            val zone = ZoneId.systemDefault()

            for (widgetId in widgetIds) {
                val options = manager.getAppWidgetOptions(widgetId)
                val sizes = extractSizes(options)
                val rv = if (sizes.isNotEmpty()) {
                    val mapping = LinkedHashMap<SizeF, RemoteViews>(sizes.size)
                    for (size in sizes) {
                        mapping[size] = buildRemoteViews(
                            context = context,
                            config = config,
                            items = items,
                            status = status,
                            widthDp = size.width,
                            heightDp = size.height,
                            nowMs = nowMs,
                            zone = zone,
                        )
                    }
                    RemoteViews(mapping)
                } else {
                    val w = options.getInt(AppWidgetManager.OPTION_APPWIDGET_MIN_WIDTH, 280).toFloat()
                    val h = options.getInt(AppWidgetManager.OPTION_APPWIDGET_MIN_HEIGHT, 180).toFloat()
                    buildRemoteViews(context, config, items, status, w, h, nowMs, zone)
                }
                manager.updateAppWidget(widgetId, rv)
            }
        }

        private fun extractSizes(options: Bundle): List<SizeF> {
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                options.getParcelableArrayList(AppWidgetManager.OPTION_APPWIDGET_SIZES, SizeF::class.java)
                    ?: emptyList()
            } else {
                @Suppress("DEPRECATION")
                options.getParcelableArrayList<SizeF>(AppWidgetManager.OPTION_APPWIDGET_SIZES)
                    ?: emptyList()
            }
        }

        private fun buildRemoteViews(
            context: Context,
            config: ChuteConfig?,
            items: List<ChuteItem>,
            status: SyncStatus,
            widthDp: Float,
            heightDp: Float,
            nowMs: Long,
            zone: ZoneId,
        ): RemoteViews {
            val rv = RemoteViews(context.packageName, R.layout.widget_chute)

            val openAppPi = mainActivityPendingIntent(context)
            rv.setOnClickPendingIntent(R.id.widget_header_open, openAppPi)
            rv.setOnClickPendingIntent(R.id.widget_setup_btn, openAppPi)
            rv.setOnClickPendingIntent(R.id.widget_token_rejected, openAppPi)

            val configured = config != null
            rv.setViewVisibility(R.id.widget_push_btn, if (configured) View.VISIBLE else View.GONE)
            rv.setViewVisibility(R.id.widget_refresh_btn, if (configured) View.VISIBLE else View.GONE)
            rv.setViewVisibility(
                R.id.widget_offline_icon,
                if (configured && status == SyncStatus.OFFLINE) View.VISIBLE else View.GONE,
            )

            if (configured) {
                rv.setOnClickPendingIntent(R.id.widget_push_btn, pushClipboardPendingIntent(context))
                rv.setOnClickPendingIntent(R.id.widget_refresh_btn, refreshPendingIntent(context))
            }

            // Reset state views and rows.
            rv.setViewVisibility(R.id.widget_unconfigured, View.GONE)
            rv.setViewVisibility(R.id.widget_token_rejected, View.GONE)
            rv.setViewVisibility(R.id.widget_empty, View.GONE)
            for (slot in ROW_IDS) {
                rv.setViewVisibility(slot.row, View.GONE)
                slot.dividerAbove?.let { rv.setViewVisibility(it, View.GONE) }
            }

            if (!configured) {
                rv.setViewVisibility(R.id.widget_unconfigured, View.VISIBLE)
                return rv
            }

            if (status == SyncStatus.UNAUTHORIZED) {
                rv.setViewVisibility(R.id.widget_token_rejected, View.VISIBLE)
                return rv
            }

            if (items.isEmpty()) {
                rv.setViewVisibility(R.id.widget_empty, View.VISIBLE)
                return rv
            }

            val rowCount = ChuteLogic.widgetRowCount(heightDp)
            val narrow = ChuteLogic.isNarrowWidget(widthDp)
            val visibleItems = items.take(rowCount)

            visibleItems.forEachIndexed { index, item ->
                val slot = ROW_IDS[index]
                rv.setViewVisibility(slot.row, View.VISIBLE)
                if (index > 0) {
                    slot.dividerAbove?.let { rv.setViewVisibility(it, View.VISIBLE) }
                }

                rv.setImageViewResource(slot.kindIcon, kindIconRes(item.kind))
                rv.setTextViewText(slot.title, ChuteLogic.formatPrimaryLine(item))
                rv.setTextViewText(slot.meta, ChuteLogic.formatWidgetMeta(item, nowMs, zone))

                val actions = ChuteLogic.widgetActionsFor(item.kind, narrow)
                rv.setOnClickPendingIntent(slot.body, actionPendingIntent(context, item, actions.body))

                if (actions.inner != null) {
                    rv.setViewVisibility(slot.innerBtn, View.VISIBLE)
                    rv.setImageViewResource(slot.innerBtn, actionIconRes(actions.inner))
                    rv.setContentDescription(slot.innerBtn, context.getString(actionContentDescRes(actions.inner)))
                    rv.setOnClickPendingIntent(slot.innerBtn, actionPendingIntent(context, item, actions.inner))
                } else {
                    rv.setViewVisibility(slot.innerBtn, View.GONE)
                }

                rv.setViewVisibility(slot.rightBtn, View.VISIBLE)
                rv.setImageViewResource(slot.rightBtn, actionIconRes(actions.right))
                rv.setContentDescription(slot.rightBtn, context.getString(actionContentDescRes(actions.right)))
                rv.setOnClickPendingIntent(slot.rightBtn, actionPendingIntent(context, item, actions.right))
            }

            return rv
        }

        private fun kindIconRes(kind: String): Int = when (kind) {
            "url" -> R.drawable.ic_kind_url
            "image" -> R.drawable.ic_kind_image
            "file" -> R.drawable.ic_kind_file
            else -> R.drawable.ic_kind_text
        }

        private fun actionIconRes(action: WidgetAction): Int = when (action) {
            WidgetAction.COPY -> R.drawable.ic_action_copy
            WidgetAction.SHARE -> R.drawable.ic_action_share
            WidgetAction.OPEN_URL, WidgetAction.OPEN_FILE -> R.drawable.ic_action_open
        }

        private fun actionContentDescRes(action: WidgetAction): Int = when (action) {
            WidgetAction.COPY -> R.string.cd_copy
            WidgetAction.SHARE -> R.string.cd_share
            WidgetAction.OPEN_URL, WidgetAction.OPEN_FILE -> R.string.cd_open
        }

        private fun mainActivityPendingIntent(context: Context): PendingIntent {
            val intent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_CLEAR_TOP
                data = Uri.parse("chute://widget/main")
            }
            return PendingIntent.getActivity(
                context,
                0,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        }

        private fun pushClipboardPendingIntent(context: Context): PendingIntent {
            val intent = Intent(context, HandoffActivity::class.java).apply {
                action = HandoffActivity.ACTION_PUSH_CLIPBOARD
                data = Uri.parse("chute://widget/push")
                flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_NO_ANIMATION
            }
            return PendingIntent.getActivity(
                context,
                0,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        }

        private fun refreshPendingIntent(context: Context): PendingIntent {
            val intent = Intent(context, ChuteWidgetProvider::class.java).apply {
                action = ACTION_REFRESH
                data = Uri.parse("chute://widget/refresh")
            }
            return PendingIntent.getBroadcast(
                context,
                0,
                intent,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE,
            )
        }

        private fun actionPendingIntent(
            context: Context,
            item: ChuteItem,
            action: WidgetAction,
        ): PendingIntent {
            val uniqueUri = Uri.parse("chute://widget/${item.id}/${action.wireName}")
            val flags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            return when (action) {
                WidgetAction.COPY -> {
                    val intent = Intent(context, ChuteWidgetProvider::class.java).apply {
                        this.action = ACTION_COPY
                        data = uniqueUri
                        putExtra(EXTRA_ITEM_ID, item.id)
                    }
                    PendingIntent.getBroadcast(context, 0, intent, flags)
                }
                WidgetAction.OPEN_URL -> {
                    val rawUrl = (item.text ?: item.preview).trim()
                    if (ChuteLogic.isSafeHttpUrl(rawUrl)) {
                        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(rawUrl)).apply {
                            this.flags = Intent.FLAG_ACTIVITY_NEW_TASK
                        }
                        PendingIntent.getActivity(
                            context,
                            item.id.toInt(),
                            intent,
                            flags,
                        )
                    } else {
                        val intent = Intent(context, HandoffActivity::class.java).apply {
                            this.action = HandoffActivity.ACTION_OPEN_ITEM
                            data = uniqueUri
                            putExtra(HandoffActivity.EXTRA_ITEM_ID, item.id)
                            this.flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_NO_ANIMATION
                        }
                        PendingIntent.getActivity(context, 0, intent, flags)
                    }
                }
                WidgetAction.SHARE -> {
                    val intent = Intent(context, HandoffActivity::class.java).apply {
                        this.action = HandoffActivity.ACTION_SHARE_ITEM
                        data = uniqueUri
                        putExtra(HandoffActivity.EXTRA_ITEM_ID, item.id)
                        this.flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_NO_ANIMATION
                    }
                    PendingIntent.getActivity(context, 0, intent, flags)
                }
                WidgetAction.OPEN_FILE -> {
                    val intent = Intent(context, HandoffActivity::class.java).apply {
                        this.action = HandoffActivity.ACTION_OPEN_ITEM
                        data = uniqueUri
                        putExtra(HandoffActivity.EXTRA_ITEM_ID, item.id)
                        this.flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_NO_ANIMATION
                    }
                    PendingIntent.getActivity(context, 0, intent, flags)
                }
            }
        }
    }
}
