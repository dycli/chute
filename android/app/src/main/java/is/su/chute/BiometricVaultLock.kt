package `is`.su.chute

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Hardware-backed Android Keystore biometric unlock for Chute Vault.
 *
 * Wraps only the derived 32-byte AES master key (never the raw master password) under a
 * non-exportable Android Keystore AES-256-GCM key gated by per-use BIOMETRIC_STRONG
 * authentication and automatically invalidated on new biometric enrollment.
 */
object BiometricVaultLock {
    private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
    private const val KEY_ALIAS = "chute_vault_bio_v1"
    private const val PREFS_NAME = "chute_bio_vault"
    private const val KEY_IV = "mk_iv_b64"
    private const val KEY_CT = "mk_ct_b64"

    fun canUseBiometrics(context: Context): Boolean {
        val bm = BiometricManager.from(context)
        return bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    fun isEnrolled(context: Context): Boolean {
        if (!canUseBiometrics(context)) return false
        val prefs = context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val hasBlob = !prefs.getString(KEY_IV, null).isNullOrBlank() &&
            !prefs.getString(KEY_CT, null).isNullOrBlank()
        if (!hasBlob) return false
        return getExistingKey() != null
    }

    fun clear(context: Context) {
        context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit().clear().apply()
        runCatching {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) ks.deleteEntry(KEY_ALIAS)
        }
    }

    private fun getExistingKey(): SecretKey? = runCatching {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        ks.getKey(KEY_ALIAS, null) as? SecretKey
    }.getOrNull()

    private fun generateFreshKey(): SecretKey {
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            .setInvalidatedByBiometricEnrollment(true)
            .build()
        val kg = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        kg.init(spec)
        return kg.generateKey()
    }

    fun enroll(
        activity: FragmentActivity,
        masterKeyCopy: ByteArray,
        onSuccess: () -> Unit,
        onError: (String) -> Unit,
    ) {
        val cipher = try {
            val key = generateFreshKey()
            Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.ENCRYPT_MODE, key)
            }
        } catch (e: Exception) {
            masterKeyCopy.fill(0)
            onError(e.message ?: "Biometric hardware unavailable")
            return
        }

        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    try {
                        val encCipher = result.cryptoObject?.cipher ?: error("Missing crypto object")
                        val ct = encCipher.doFinal(masterKeyCopy)
                        val iv = encCipher.iv
                        activity.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE).edit()
                            .putString(KEY_IV, VaultCrypto.b64Enc(iv))
                            .putString(KEY_CT, VaultCrypto.b64Enc(ct))
                            .apply()
                        onSuccess()
                    } catch (e: Exception) {
                        clear(activity)
                        onError(e.message ?: "Biometric enrollment failed")
                    } finally {
                        masterKeyCopy.fill(0)
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    masterKeyCopy.fill(0)
                    if (errorCode != BiometricPrompt.ERROR_USER_CANCELED &&
                        errorCode != BiometricPrompt.ERROR_NEGATIVE_BUTTON
                    ) {
                        onError(errString.toString())
                    }
                }
            },
        )

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Enable Biometric Unlock")
            .setSubtitle("Unlock Chute Vault, Autofill & Passkeys with biometrics")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText("Cancel")
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }

    fun authenticateAndUnwrap(
        activity: FragmentActivity,
        subtitle: String,
        onUnlocked: (ByteArray) -> Unit,
        onFallbackToPassword: () -> Unit,
        onError: (String) -> Unit,
    ) {
        val prefs = activity.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val ivB64 = prefs.getString(KEY_IV, null)
        val ctB64 = prefs.getString(KEY_CT, null)
        val key = getExistingKey()
        if (ivB64.isNullOrBlank() || ctB64.isNullOrBlank() || key == null) {
            clear(activity)
            onFallbackToPassword()
            return
        }

        val cipher = try {
            val iv = VaultCrypto.b64Dec(ivB64)
            Cipher.getInstance("AES/GCM/NoPadding").apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            }
        } catch (_: KeyPermanentlyInvalidatedException) {
            clear(activity)
            onFallbackToPassword()
            return
        } catch (e: Exception) {
            clear(activity)
            onError(e.message ?: "Biometric key unavailable — enter master password")
            onFallbackToPassword()
            return
        }

        val executor = ContextCompat.getMainExecutor(activity)
        val prompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    try {
                        val decCipher = result.cryptoObject?.cipher ?: error("Missing crypto object")
                        val mk = decCipher.doFinal(VaultCrypto.b64Dec(ctB64))
                        onUnlocked(mk)
                    } catch (e: Exception) {
                        clear(activity)
                        onError(e.message ?: "Biometric unlock failed")
                        onFallbackToPassword()
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON ||
                        errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
                        errorCode == BiometricPrompt.ERROR_CANCELED
                    ) {
                        onFallbackToPassword()
                    } else {
                        onError(errString.toString())
                        onFallbackToPassword()
                    }
                }
            },
        )

        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Unlock Chute Vault")
            .setSubtitle(subtitle)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButtonText("Use Master Password")
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }
}
