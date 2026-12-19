package `is`.su.chute

import android.app.Activity
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.autofill.AutofillManager
import androidx.activity.compose.setContent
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
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Unlock prompt launched on-demand by Android Autofill when Chute Vault is locked.
 * Unlocks [VaultSession] in RAM and returns the populated FillResponse directly to Android.
 */
class AutofillUnlockActivity : FragmentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val structure: AssistStructure? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE, AssistStructure::class.java)
        } else {
            @Suppress("DEPRECATION")
            intent.getParcelableExtra(AutofillManager.EXTRA_ASSIST_STRUCTURE)
        }
        val targetLabel = intent.getStringExtra(EXTRA_WEB_DOMAIN)
            ?: intent.getStringExtra(EXTRA_PACKAGE_NAME)
            ?: "Autofill"

        setContent {
            ChuteTheme {
                var password by remember { mutableStateOf("") }
                var busy by remember { mutableStateOf(false) }
                var error by remember { mutableStateOf<String?>(null) }
                val bioEnrolled = remember { BiometricVaultLock.isEnrolled(this@AutofillUnlockActivity) }
                val scope = rememberCoroutineScope()

                fun finishWithUnlockedVault() {
                    val response = structure?.let {
                        val fields = ChuteAutofillService.parseStructure(it)
                        ChuteAutofillService.buildUnlockedFillResponse(this@AutofillUnlockActivity, fields)
                    }
                    val reply = Intent().apply {
                        if (response != null) {
                            putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, response)
                        }
                    }
                    setResult(Activity.RESULT_OK, reply)
                    finish()
                }

                fun triggerBiometric() {
                    val config = ChuteStore.get(applicationContext).getConfig() ?: return
                    if (!BiometricVaultLock.isEnrolled(this@AutofillUnlockActivity)) return
                    BiometricVaultLock.authenticateAndUnwrap(
                        activity = this@AutofillUnlockActivity,
                        subtitle = "Autofill for $targetLabel",
                        onUnlocked = { mk ->
                            busy = true
                            error = null
                            scope.launch {
                                val res = withContext(Dispatchers.IO) {
                                    VaultSession.unlockWithMasterKey(config, mk)
                                }
                                if (res.isSuccess) {
                                    finishWithUnlockedVault()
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

                fun doUnlock() {
                    val config = ChuteStore.get(applicationContext).getConfig()
                    if (config == null) {
                        error = "Open Chute to connect your server first."
                        return
                    }
                    if (password.isBlank()) return
                    busy = true
                    error = null
                    scope.launch {
                        val res = withContext(Dispatchers.IO) {
                            VaultSession.unlock(config, password)
                        }
                        if (res.isSuccess) {
                            finishWithUnlockedVault()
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
                                text = "Unlock Chute Vault",
                                fontFamily = Faces.serif,
                                fontSize = 22.sp,
                                color = Ink.ink,
                            )
                            Text(
                                text = "Autofill for $targetLabel",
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
                                keyboardActions = KeyboardActions(onDone = { doUnlock() }),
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
                                onClick = { doUnlock() },
                                enabled = !busy && password.isNotBlank(),
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(46.dp),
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
                                    Text("Unlock & Fill", fontWeight = FontWeight.Medium)
                                }
                            }
                            TextButton(
                                onClick = {
                                    setResult(Activity.RESULT_CANCELED)
                                    finish()
                                },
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

    companion object {
        const val EXTRA_WEB_DOMAIN = "web_domain"
        const val EXTRA_PACKAGE_NAME = "package_name"
    }
}
