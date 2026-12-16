package `is`.su.chute

import android.app.Application
import android.content.Context
import androidx.work.Constraints
import androidx.work.ExistingPeriodicWorkPolicy
import androidx.work.NetworkType
import androidx.work.PeriodicWorkRequestBuilder
import androidx.work.WorkManager
import coil3.ImageLoader
import coil3.SingletonImageLoader
import coil3.network.okhttp.OkHttpNetworkFetcherFactory
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import java.util.concurrent.TimeUnit

class ChuteApplication : Application(), SingletonImageLoader.Factory {

    override fun onCreate() {
        super.onCreate()
        val store = ChuteStore.get(this)
        store.pruneOldSharedCache()
        if (store.getConfig() != null) {
            schedulePeriodicWidgetSync(this)
        }
    }

    override fun newImageLoader(context: Context): ImageLoader {
        val store = ChuteStore.get(context)
        val authedClient = ChuteApi.httpClient.newBuilder()
            .addInterceptor { chain ->
                val req = chain.request()
                val cfg = store.getConfig()
                val serverHttpUrl = cfg?.serverUrl?.toHttpUrlOrNull()
                val sameOrigin = serverHttpUrl != null &&
                    req.url.scheme == serverHttpUrl.scheme &&
                    req.url.host == serverHttpUrl.host &&
                    req.url.port == serverHttpUrl.port
                val nextReq = if (sameOrigin) {
                    req.newBuilder()
                        .header("Authorization", "Bearer ${cfg.token}")
                        .build()
                } else {
                    req
                }
                chain.proceed(nextReq)
            }
            .build()

        return ImageLoader.Builder(context)
            .components {
                add(OkHttpNetworkFetcherFactory(callFactory = { authedClient }))
            }
            .build()
    }

    companion object {
        private const val PERIODIC_SYNC_WORK = "chute_widget_periodic_sync"

        fun schedulePeriodicWidgetSync(context: Context) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .build()
            val req = PeriodicWorkRequestBuilder<WidgetSyncWorker>(15, TimeUnit.MINUTES)
                .setConstraints(constraints)
                .build()
            WorkManager.getInstance(context.applicationContext).enqueueUniquePeriodicWork(
                PERIODIC_SYNC_WORK,
                ExistingPeriodicWorkPolicy.KEEP,
                req,
            )
        }

        fun cancelPeriodicWidgetSync(context: Context) {
            WorkManager.getInstance(context.applicationContext)
                .cancelUniqueWork(PERIODIC_SYNC_WORK)
        }
    }
}
