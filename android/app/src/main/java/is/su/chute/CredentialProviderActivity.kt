package `is`.su.chute

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import androidx.activity.compose.setContent
import androidx.annotation.RequiresApi
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.credentials.CreatePasswordRequest
import androidx.credentials.CreatePasswordResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PasswordCredential
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.provider.PendingIntentHandler
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * Handles PendingIntents dispatched by [ChuteCredentialProviderService] for Android 14+
 * Passkey creation, Passkey sign-in, Password save/get, and Biometric/Master-Password unlock.
 */
@RequiresApi(Build.VERSION_CODES.UPSIDE_DOWN_CAKE)
class CredentialProviderActivity : FragmentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val action = intent.action.orEmpty()
        val itemId = intent.getStringExtra(EXTRA_ITEM_ID)
        val config = ChuteStore.get(applicationContext).getConfig()
        if (config == null) {
            failRequest(action, "Open Chute to connect your server first.")
            return
        }

        // If already unlocked and this is a direct get/create action, complete immediately without extra UI!
        if (VaultSession.isUnlocked() && action != ACTION_UNLOCK_GET) {
            setContent {
                ChuteTheme {
                    var statusText by remember { mutableStateOf("Completing with Chute Vault…") }
                    LaunchedEffect(Unit) {
                        val err = withContext(Dispatchers.IO) { executeAction(config, action, itemId) }
                        if (err != null) {
                            statusText = err
                            failRequest(action, err)
                        }
                    }
                    Box(
                        modifier = Modifier
                            .fillMaxSize()
                            .background(Ink.paper)
                            .padding(24.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Column(
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(12.dp),
                        ) {
                            CircularProgressIndicator(color = Ink.ink, strokeWidth = 2.dp)
                            Text(statusText, color = Ink.mid, fontSize = 14.sp)
                        }
                    }
                }
            }
            return
        }

        val subtitle = when (action) {
            ACTION_CREATE_PASSKEY -> "Save passkey to Chute Vault"
            ACTION_CREATE_PASSWORD -> "Save password to Chute Vault"
            ACTION_GET_PASSKEY -> "Sign in with Chute Passkey"
            ACTION_GET_PASSWORD -> "Fill password from Chute Vault"
            else -> "Unlock Chute Vault for Passkeys & Passwords"
        }

        setContent {
            ChuteTheme {
                var password by remember { mutableStateOf("") }
                var busy by remember { mutableStateOf(false) }
                var error by remember { mutableStateOf<String?>(null) }
                val bioEnrolled = remember { BiometricVaultLock.isEnrolled(this@CredentialProviderActivity) }
                val scope = rememberCoroutineScope()

                fun finishAfterUnlock() {
                    scope.launch {
                        val err = withContext(Dispatchers.IO) { executeAction(config, action, itemId) }
                        if (err != null) {
                            busy = false
                            error = err
                        }
                    }
                }

                fun triggerBiometric() {
                    if (!BiometricVaultLock.isEnrolled(this@CredentialProviderActivity)) return
                    BiometricVaultLock.authenticateAndUnwrap(
                        activity = this@CredentialProviderActivity,
                        subtitle = subtitle,
                        onUnlocked = { mk ->
                            busy = true
                            error = null
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    VaultSession.unlockWithMasterKey(config, mk)
                                }
                                if (res.isSuccess) {
                                    finishAfterUnlock()
                                } else {
                                    busy = false
                                    error = res.exceptionOrNull()?.message ?: "Biometric unlock failed."
                                }
                            }
                        },
                        onFallbackToPassword = {},
                        onError = { msg -> error = msg },
                    )
                }

                LaunchedEffect(Unit) {
                    if (bioEnrolled) triggerBiometric()
                }

                fun doPasswordUnlock() {
                    if (password.isBlank()) return
                    busy = true
                    error = null
                    scope.launch {
                        val res = withContext(Dispatchers.IO) {
                            VaultSession.unlock(config, password)
                        }
                        if (res.isSuccess) {
                            finishAfterUnlock()
                        } else {
                            busy = false
                            error = res.exceptionOrNull()?.message ?: "Wrong master password."
                        }
                    }
                }

                Box(
                    modifier = Modifier
                        .fillMaxSize()
                        .background(Ink.paper)
                        .imePadding()
                        .padding(24.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Surface(
                        modifier = Modifier.fillMaxWidth(),
                        color = Ink.lift,
                        shape = RoundedCornerShape(16.dp),
                        border = BorderStroke(1.dp, Ink.hair),
                    ) {
                        Column(
                            modifier = Modifier.padding(22.dp),
                            verticalArrangement = Arrangement.spacedBy(14.dp),
                        ) {
                            Text(
                                text = "Chute Vault",
                                fontFamily = Faces.serif,
                                fontSize = 22.sp,
                                color = Ink.ink,
                            )
                            Text(
                                text = subtitle,
                                fontSize = 13.sp,
                                color = Ink.soft,
                            )
                            if (bioEnrolled) {
                                OutlinedButton(
                                    onClick = { triggerBiometric() },
                                    enabled = !busy,
                                    modifier = Modifier.fillMaxWidth().height(44.dp),
                                    shape = RoundedCornerShape(22.dp),
                                    border = BorderStroke(1.dp, Ink.frame),
                                ) {
                                    Text("Unlock with Biometrics", color = Ink.ink)
                                }
                            }
                            OutlinedTextField(
                                value = password,
                                onValueChange = {
                                    password = it
                                    error = null
                                },
                                modifier = Modifier.fillMaxWidth(),
                                singleLine = true,
                                enabled = !busy,
                                placeholder = { Text("Master password", color = Ink.soft) },
                                visualTransformation = PasswordVisualTransformation(),
                                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                                keyboardActions = KeyboardActions(onDone = { doPasswordUnlock() }),
                                shape = RoundedCornerShape(12.dp),
                                colors = OutlinedTextFieldDefaults.colors(
                                    focusedTextColor = Ink.ink,
                                    unfocusedTextColor = Ink.ink,
                                    focusedContainerColor = Ink.paper,
                                    unfocusedContainerColor = Ink.paper,
                                    focusedBorderColor = Ink.ink,
                                    unfocusedBorderColor = Ink.frame,
                                    cursorColor = Ink.ink,
                                ),
                            )
                            if (error != null) {
                                Text(text = error!!, color = Ink.accent, fontSize = 13.sp)
                            }
                            Button(
                                onClick = { doPasswordUnlock() },
                                enabled = !busy && password.isNotBlank(),
                                modifier = Modifier.fillMaxWidth().height(46.dp),
                                shape = RoundedCornerShape(23.dp),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = Ink.ink,
                                    contentColor = Ink.paper,
                                ),
                            ) {
                                if (busy) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(18.dp),
                                        color = Ink.paper,
                                        strokeWidth = 2.dp,
                                    )
                                } else {
                                    Text("Unlock & Continue", fontWeight = FontWeight.Medium)
                                }
                            }
                            TextButton(
                                onClick = { cancelRequest(action) },
                                modifier = Modifier.align(Alignment.End),
                            ) {
                                Text("Cancel", color = Ink.mid)
                            }
                        }
                    }
                }
            }
        }
    }

    private fun executeAction(config: ChuteConfig, action: String, itemId: String?): String? {
        return try {
            when (action) {
                ACTION_UNLOCK_GET -> {
                    val beginReq = PendingIntentHandler.retrieveBeginGetCredentialRequest(intent)
                        ?: return "Missing credential lookup request."
                    VaultSession.refreshIfStale(config, maxAgeMs = 30_000L)
                    val resp = ChuteCredentialProviderService.buildUnlockedGetResponse(this, beginReq)
                    val resultIntent = Intent()
                    PendingIntentHandler.setBeginGetCredentialResponse(resultIntent, resp)
                    setResult(Activity.RESULT_OK, resultIntent)
                    finish()
                    null
                }

                ACTION_CREATE_PASSKEY -> {
                    val req = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
                        ?: return "Missing passkey create request."
                    val pkReq = req.callingRequest as? CreatePublicKeyCredentialRequest
                        ?: return "Expected public-key create request."
                    val reqJson = JSONObject(pkReq.requestJson)
                    val callingApp = req.callingAppInfo
                    val origin = ChuteCredentialProviderService.resolveCallingOrigin(this, callingApp)
                        ?: return "Could not verify calling app origin."
                    val rpObj = reqJson.optJSONObject("rp")
                    val rpId = rpObj?.optString("id", "").orEmpty()
                        .ifBlank {
                            if (origin.startsWith("http", ignoreCase = true)) {
                                runCatching { java.net.URI(origin).host }.getOrNull().orEmpty()
                            } else ""
                        }
                        .ifBlank { return "Missing RP ID in passkey request." }
                    val userObj = reqJson.optJSONObject("user")
                    val userName = userObj?.optString("name", "").orEmpty()
                    val userDisplay = userObj?.optString("displayName", "").orEmpty()
                    val userHandle = userObj?.optString("id", "").orEmpty()
                    val challenge = reqJson.optString("challenge", "")

                    val created = VaultCrypto.createPasskeyCredential(
                        origin = origin,
                        rpId = rpId,
                        challengeB64Url = challenge,
                        userName = userName,
                        userDisplayName = userDisplay,
                        userHandleB64Url = userHandle,
                        clientDataHash = pkReq.clientDataHash,
                        androidPackageName = callingApp.packageName,
                    )
                    val saved = VaultSession.saveItem(
                        config = config,
                        vaultId = null,
                        existingId = null,
                        kind = "passkey",
                        payload = created.vaultPayload,
                    )
                    if (saved.isFailure) {
                        return saved.exceptionOrNull()?.message ?: "Failed saving passkey to Vault."
                    }
                    val resultIntent = Intent()
                    PendingIntentHandler.setCreateCredentialResponse(
                        resultIntent,
                        CreatePublicKeyCredentialResponse(created.registrationResponseJson),
                    )
                    setResult(Activity.RESULT_OK, resultIntent)
                    finish()
                    null
                }

                ACTION_CREATE_PASSWORD -> {
                    val req = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
                        ?: return "Missing password create request."
                    val pwReq = req.callingRequest as? CreatePasswordRequest
                        ?: return "Expected password create request."
                    val origin = ChuteCredentialProviderService.resolveCallingOrigin(this, req.callingAppInfo)
                    val pkg = req.callingAppInfo.packageName
                    val webUrl = origin?.takeIf { it.startsWith("http://", true) || it.startsWith("https://", true) }
                    val title = webUrl?.let {
                        runCatching { VaultCrypto.extractRegistrableDomain(java.net.URI(it).host.orEmpty()) }.getOrNull()
                    }?.takeIf { it.isNotBlank() } ?: pkg
                    val payload = JSONObject()
                        .put("title", title)
                        .put("username", pwReq.id)
                        .put("password", pwReq.password)
                        .put("url", webUrl ?: "androidapp://$pkg")
                        .put("notes", "Saved via Android Credential Manager ($pkg)")
                    val saved = VaultSession.saveItem(
                        config = config,
                        vaultId = null,
                        existingId = null,
                        kind = "login",
                        payload = payload,
                    )
                    if (saved.isFailure) {
                        return saved.exceptionOrNull()?.message ?: "Failed saving password."
                    }
                    val resultIntent = Intent()
                    PendingIntentHandler.setCreateCredentialResponse(resultIntent, CreatePasswordResponse())
                    setResult(Activity.RESULT_OK, resultIntent)
                    finish()
                    null
                }

                ACTION_GET_PASSKEY -> {
                    val req = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
                        ?: return "Missing passkey sign-in request."
                    val pkOpt = req.credentialOptions.filterIsInstance<GetPublicKeyCredentialOption>().firstOrNull()
                        ?: return "Expected public-key get option."
                    val item = itemId?.let { VaultSession.findItemById(it) }
                        ?: return "Passkey not found in Vault."
                    val reqJson = JSONObject(pkOpt.requestJson)
                    val callingApp = req.callingAppInfo
                    val origin = ChuteCredentialProviderService.resolveCallingOrigin(this, callingApp)
                        ?: return "Could not verify calling app origin."
                    val rpId = reqJson.optString("rpId", "").ifBlank { item.rpId }
                    val challenge = reqJson.optString("challenge", "")
                    val assertionJson = VaultCrypto.signPasskeyAssertion(
                        origin = origin,
                        rpId = rpId,
                        challengeB64Url = challenge,
                        credentialIdB64Url = item.credentialId,
                        privateKeyRaw = item.privateJwk,
                        userHandleB64Url = item.userHandle,
                        clientDataHash = pkOpt.clientDataHash,
                        androidPackageName = callingApp.packageName,
                    )
                    val resultIntent = Intent()
                    PendingIntentHandler.setGetCredentialResponse(
                        resultIntent,
                        GetCredentialResponse(PublicKeyCredential(assertionJson)),
                    )
                    setResult(Activity.RESULT_OK, resultIntent)
                    finish()
                    null
                }

                ACTION_GET_PASSWORD -> {
                    val item = itemId?.let { VaultSession.findItemById(it) }
                        ?: return "Login not found in Vault."
                    val resultIntent = Intent()
                    PendingIntentHandler.setGetCredentialResponse(
                        resultIntent,
                        GetCredentialResponse(PasswordCredential(item.username, item.password)),
                    )
                    setResult(Activity.RESULT_OK, resultIntent)
                    finish()
                    null
                }

                else -> "Unknown credential action: $action"
            }
        } catch (e: Exception) {
            e.message ?: "Credential operation failed"
        }
    }

    private fun failRequest(action: String, message: String) {
        val resultIntent = Intent()
        if (action == ACTION_CREATE_PASSKEY || action == ACTION_CREATE_PASSWORD) {
            PendingIntentHandler.setCreateCredentialException(
                resultIntent,
                CreateCredentialUnknownException(message),
            )
        } else {
            PendingIntentHandler.setGetCredentialException(
                resultIntent,
                GetCredentialUnknownException(message),
            )
        }
        setResult(Activity.RESULT_OK, resultIntent)
        finish()
    }

    private fun cancelRequest(action: String) {
        val resultIntent = Intent()
        if (action == ACTION_CREATE_PASSKEY || action == ACTION_CREATE_PASSWORD) {
            PendingIntentHandler.setCreateCredentialException(
                resultIntent,
                CreateCredentialCancellationException("User cancelled"),
            )
        } else {
            PendingIntentHandler.setGetCredentialException(
                resultIntent,
                GetCredentialCancellationException("User cancelled"),
            )
        }
        setResult(Activity.RESULT_OK, resultIntent)
        finish()
    }

    companion object {
        const val ACTION_UNLOCK_GET = "is.su.chute.CRED_UNLOCK_GET"
        const val ACTION_CREATE_PASSKEY = "is.su.chute.CRED_CREATE_PASSKEY"
        const val ACTION_CREATE_PASSWORD = "is.su.chute.CRED_CREATE_PASSWORD"
        const val ACTION_GET_PASSKEY = "is.su.chute.CRED_GET_PASSKEY"
        const val ACTION_GET_PASSWORD = "is.su.chute.CRED_GET_PASSWORD"
        const val EXTRA_ITEM_ID = "item_id"
    }
}
