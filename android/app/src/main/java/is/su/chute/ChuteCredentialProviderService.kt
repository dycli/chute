package `is`.su.chute

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.AuthenticationAction
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePasswordCredentialRequest
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPasswordOption
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.PasswordCredentialEntry
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.util.concurrent.atomic.AtomicInteger

/**
 * Android 14+ (API 34+) Credential Manager provider for Chute Vault.
 *
 * Exposes zero-knowledge Passkeys (FIDO2 / WebAuthn) and Passwords natively to
 * Android apps and privileged browsers (Brave, Chrome, Firefox, Vanadium, Vivaldi, Edge, etc.).
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class ChuteCredentialProviderService : CredentialProviderService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        if (ChuteStore.get(applicationContext).getConfig() == null) {
            callback.onResult(BeginCreateCredentialResponse())
            return
        }

        try {
            when (request) {
                is BeginCreatePublicKeyCredentialRequest -> {
                    val reqJson = JSONObject(request.requestJson)
                    val rpObj = reqJson.optJSONObject("rp")
                    val rpId = rpObj?.optString("id", "").orEmpty()
                        .ifBlank { rpObj?.optString("name", "").orEmpty() }
                        .ifBlank { request.callingAppInfo?.packageName.orEmpty() }
                    val userObj = reqJson.optJSONObject("user")
                    val userName = userObj?.optString("name", "").orEmpty()
                    val pi = makePendingIntent(
                        context = this,
                        action = CredentialProviderActivity.ACTION_CREATE_PASSKEY,
                    )
                    val entry = CreateEntry.Builder(
                        accountName = "Chute Vault",
                        pendingIntent = pi,
                    )
                        .setDescription(
                            if (userName.isNotBlank()) "Save passkey for $rpId ($userName)"
                            else "Save passkey for $rpId (E2EE)"
                        )
                        .build()
                    callback.onResult(BeginCreateCredentialResponse(listOf(entry)))
                }

                is BeginCreatePasswordCredentialRequest -> {
                    val pi = makePendingIntent(
                        context = this,
                        action = CredentialProviderActivity.ACTION_CREATE_PASSWORD,
                    )
                    val entry = CreateEntry.Builder(
                        accountName = "Chute Vault",
                        pendingIntent = pi,
                    )
                        .setDescription("Save password in Chute Vault (E2EE)")
                        .build()
                    callback.onResult(BeginCreateCredentialResponse(listOf(entry)))
                }

                else -> callback.onResult(BeginCreateCredentialResponse())
            }
        } catch (e: Exception) {
            callback.onError(CreateCredentialUnknownException(e.message ?: "Create request failed"))
        }
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        val config = ChuteStore.get(applicationContext).getConfig()
        if (config == null) {
            callback.onResult(BeginGetCredentialResponse())
            return
        }

        if (!VaultSession.isUnlocked()) {
            val unlockPi = makePendingIntent(
                context = this,
                action = CredentialProviderActivity.ACTION_UNLOCK_GET,
            )
            val authAction = AuthenticationAction(
                title = "Unlock Chute Vault",
                pendingIntent = unlockPi,
            )
            callback.onResult(
                BeginGetCredentialResponse.Builder()
                    .setAuthenticationActions(listOf(authAction))
                    .build()
            )
            return
        }

        serviceScope.launch {
            try {
                VaultSession.refreshIfStale(config, maxAgeMs = 30_000L)
                val response = buildUnlockedGetResponse(this@ChuteCredentialProviderService, request)
                callback.onResult(response)
            } catch (e: Exception) {
                callback.onError(GetCredentialUnknownException(e.message ?: "Credential lookup failed"))
            }
        }
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        callback.onResult(null)
    }

    companion object {
        private val reqCodeGen = AtomicInteger(5000)

        @Volatile
        private var cachedAllowlist: String? = null

        fun loadPrivilegedAllowlist(context: Context): String {
            cachedAllowlist?.let { return it }
            val text = context.resources.openRawResource(R.raw.privileged_browsers)
                .bufferedReader()
                .use { it.readText() }
            cachedAllowlist = text
            return text
        }

        /**
         * Resolves the verified calling origin:
         * - For privileged browsers (Brave, Chrome, Firefox, etc.): returns the verified web origin
         *   (e.g. `https://github.com`) after validating the browser's signing certificate against
         *   Google's official GPM privileged allowlist.
         * - For native Android apps: computes `android:apk-key-hash:<b64url(sha256(cert))>`.
         */
        fun resolveCallingOrigin(context: Context, callingAppInfo: CallingAppInfo?): String? {
            if (callingAppInfo == null) return null
            val allowlist = runCatching { loadPrivilegedAllowlist(context) }.getOrNull()
            if (!allowlist.isNullOrBlank()) {
                val browserOrigin = runCatching { callingAppInfo.getOrigin(allowlist) }.getOrNull()
                if (!browserOrigin.isNullOrBlank()) return browserOrigin
            }
            val sigBytes = runCatching {
                val info = callingAppInfo.signingInfo
                if (info.hasMultipleSigners()) {
                    info.apkContentsSigners?.firstOrNull()?.toByteArray()
                } else {
                    info.signingCertificateHistory?.firstOrNull()?.toByteArray()
                }
            }.getOrNull() ?: return null
            return "android:apk-key-hash:${VaultCrypto.b64UrlEnc(VaultCrypto.sha256(sigBytes))}"
        }

        fun makePendingIntent(
            context: Context,
            action: String,
            itemId: String? = null,
        ): PendingIntent {
            val intent = Intent(context, CredentialProviderActivity::class.java).apply {
                this.action = action
                if (itemId != null) putExtra(CredentialProviderActivity.EXTRA_ITEM_ID, itemId)
            }
            return PendingIntent.getActivity(
                context,
                reqCodeGen.incrementAndGet(),
                intent,
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
        }

        fun buildUnlockedGetResponse(
            context: Context,
            request: BeginGetCredentialRequest,
        ): BeginGetCredentialResponse {
            val callingApp = request.callingAppInfo
            val origin = resolveCallingOrigin(context, callingApp)
            val webOrigin = origin?.takeIf { it.startsWith("http://", true) || it.startsWith("https://", true) }
            val packageName = callingApp?.packageName
            val entries = mutableListOf<CredentialEntry>()

            for (option in request.beginGetCredentialOptions) {
                when (option) {
                    is BeginGetPublicKeyCredentialOption -> {
                        val reqJson = runCatching { JSONObject(option.requestJson) }.getOrNull() ?: continue
                        val rpId = reqJson.optString("rpId", "").ifBlank {
                            webOrigin?.let {
                                runCatching { java.net.URI(it).host }.getOrNull().orEmpty()
                            }.orEmpty()
                        }
                        if (rpId.isBlank()) continue
                        val allowArr = reqJson.optJSONArray("allowCredentials")
                        val allowIds = buildSet {
                            if (allowArr != null) {
                                for (i in 0 until allowArr.length()) {
                                    val id = allowArr.optJSONObject(i)?.optString("id", "").orEmpty()
                                    if (id.isNotBlank()) add(id)
                                }
                            }
                        }
                        val matches = VaultSession.matchPasskeysForRp(rpId, origin, allowIds)
                        for (pk in matches.take(8)) {
                            val pi = makePendingIntent(
                                context = context,
                                action = CredentialProviderActivity.ACTION_GET_PASSKEY,
                                itemId = pk.id,
                            )
                            val entry = PublicKeyCredentialEntry.Builder(
                                context = context,
                                username = pk.userName.ifBlank { pk.title },
                                pendingIntent = pi,
                                beginGetPublicKeyCredentialOption = option,
                            )
                                .setDisplayName(pk.userDisplayName.ifBlank { pk.rpId })
                                .build()
                            entries.add(entry)
                        }
                    }

                    is BeginGetPasswordOption -> {
                        val matches = VaultSession.matchLoginsForAutofill(webOrigin, packageName)
                        val allowedUsers = option.allowedUserIds
                        for (login in matches.take(8)) {
                            if (login.username.isBlank() || login.password.isBlank()) continue
                            if (allowedUsers.isNotEmpty() && login.username !in allowedUsers) continue
                            val pi = makePendingIntent(
                                context = context,
                                action = CredentialProviderActivity.ACTION_GET_PASSWORD,
                                itemId = login.id,
                            )
                            val entry = PasswordCredentialEntry.Builder(
                                context = context,
                                username = login.username,
                                pendingIntent = pi,
                                beginGetPasswordOption = option,
                            )
                                .setDisplayName(login.title)
                                .build()
                            entries.add(entry)
                        }
                    }
                }
            }

            return BeginGetCredentialResponse.Builder()
                .setCredentialEntries(entries)
                .build()
        }
    }
}
