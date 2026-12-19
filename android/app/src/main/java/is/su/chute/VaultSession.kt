package `is`.su.chute

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import org.json.JSONArray
import org.json.JSONObject
import java.nio.charset.StandardCharsets

data class VaultSessionState(
    val unlocked: Boolean = false,
    val profileLoaded: Boolean = false,
    val hasProfile: Boolean = false,
    val vaults: List<VaultSummary> = emptyList(),
    val items: List<DecryptedVaultItem> = emptyList(),
    val pendingApprovals: List<VaultApproval> = emptyList(),
    val busy: Boolean = false,
    val error: String? = null,
    val lastRecoveryKey: String? = null,
)

/**
 * Process-wide in-memory Zero-Knowledge Vault state shared between the Compose UI
 * and Android's native [ChuteAutofillService] / [AutofillUnlockActivity].
 * Secret keys live strictly in RAM and are zeroed on [lock].
 */
object VaultSession {
    private val _state = MutableStateFlow(VaultSessionState())
    val state: StateFlow<VaultSessionState> = _state.asStateFlow()

    @Volatile
    private var masterKey: ByteArray? = null

    @Volatile
    private var privateKeyPkcs8: ByteArray? = null

    @Volatile
    private var profile: VaultProfile? = null

    @Volatile
    private var lastSyncedAtMs: Long = 0L

    private val vaultKeys = mutableMapOf<String, ByteArray>()

    @Synchronized
    fun isUnlocked(): Boolean = masterKey != null && privateKeyPkcs8 != null

    @Synchronized
    fun exportMasterKeyCopy(): ByteArray? = masterKey?.copyOf()

    @Synchronized
    fun lock() {
        masterKey?.fill(0)
        privateKeyPkcs8?.fill(0)
        vaultKeys.values.forEach { it.fill(0) }
        masterKey = null
        privateKeyPkcs8 = null
        lastSyncedAtMs = 0L
        vaultKeys.clear()
        _state.update {
            it.copy(
                unlocked = false,
                vaults = emptyList(),
                items = emptyList(),
                busy = false,
                error = null,
                lastRecoveryKey = null,
            )
        }
    }

    fun clearRecoveryKey() {
        _state.update { it.copy(lastRecoveryKey = null) }
    }

    fun clearError() {
        _state.update { it.copy(error = null) }
    }

    fun checkProfileAndApprovals(config: ChuteConfig) {
        when (val res = ChuteApi.getVaultProfile(config)) {
            is ApiResult.Success -> {
                profile = res.data
                _state.update {
                    it.copy(
                        profileLoaded = true,
                        hasProfile = res.data != null,
                        error = null,
                    )
                }
            }
            is ApiResult.Unauthorized -> _state.update { it.copy(error = "Unauthorized") }
            is ApiResult.NetworkError -> _state.update { it.copy(error = res.message) }
            is ApiResult.HttpError -> _state.update { it.copy(error = res.message) }
        }
        refreshPendingApprovals(config)
    }

    fun refreshPendingApprovals(config: ChuteConfig) {
        val res = ChuteApi.listPendingApprovals(config)
        if (res is ApiResult.Success) {
            _state.update { it.copy(pendingApprovals = res.data) }
        }
    }

    fun unlockWithMasterKey(config: ChuteConfig, mk: ByteArray): Result<Unit> {
        _state.update { it.copy(busy = true, error = null) }
        return try {
            val prof = when (val res = ChuteApi.getVaultProfile(config)) {
                is ApiResult.Success -> res.data
                is ApiResult.Unauthorized -> error("Unauthorized")
                is ApiResult.NetworkError -> error(res.message)
                is ApiResult.HttpError -> error(res.message)
            } ?: error("No Vault profile found yet.")
            profile = prof

            val checkBytes = runCatching {
                VaultCrypto.aesGcmDecrypt(
                    key = mk,
                    nonce = VaultCrypto.b64Dec(prof.keyCheckNonce),
                    aad = "chute-vault-check".toByteArray(StandardCharsets.UTF_8),
                    ciphertext = VaultCrypto.b64Dec(prof.keyCheckCt),
                )
            }.getOrElse {
                mk.fill(0)
                error("Biometric key mismatch — enter master password.")
            }
            if (String(checkBytes, StandardCharsets.UTF_8) != "chute-ok-v1") {
                mk.fill(0)
                error("Biometric key mismatch — enter master password.")
            }

            val privDer = VaultCrypto.aesGcmDecrypt(
                key = mk,
                nonce = VaultCrypto.b64Dec(prof.encPrivateNonce),
                aad = "chute-vault-privkey".toByteArray(StandardCharsets.UTF_8),
                ciphertext = VaultCrypto.b64Dec(prof.encPrivateKey),
            )

            synchronized(this) {
                masterKey?.fill(0)
                privateKeyPkcs8?.fill(0)
                vaultKeys.values.forEach { it.fill(0) }
                vaultKeys.clear()
                masterKey = mk
                privateKeyPkcs8 = privDer
            }

            reloadVaultsAndItems(config)
            _state.update { it.copy(unlocked = true, profileLoaded = true, hasProfile = true, busy = false, error = null) }
            Result.success(Unit)
        } catch (e: Exception) {
            mk.fill(0)
            val msg = e.message ?: "Unlock failed"
            _state.update { it.copy(busy = false, error = msg) }
            Result.failure(e)
        }
    }

    fun unlock(config: ChuteConfig, password: String): Result<Unit> {
        _state.update { it.copy(busy = true, error = null) }
        return try {
            val prof = when (val res = ChuteApi.getVaultProfile(config)) {
                is ApiResult.Success -> res.data
                is ApiResult.Unauthorized -> error("Unauthorized")
                is ApiResult.NetworkError -> error(res.message)
                is ApiResult.HttpError -> error(res.message)
            } ?: error("No Vault profile found yet.")
            profile = prof

            val mk = VaultCrypto.deriveMasterKey(
                password = password,
                salt = VaultCrypto.b64Dec(prof.saltB64),
                iterations = prof.kdfIters,
            )
            val checkBytes = runCatching {
                VaultCrypto.aesGcmDecrypt(
                    key = mk,
                    nonce = VaultCrypto.b64Dec(prof.keyCheckNonce),
                    aad = "chute-vault-check".toByteArray(StandardCharsets.UTF_8),
                    ciphertext = VaultCrypto.b64Dec(prof.keyCheckCt),
                )
            }.getOrElse {
                mk.fill(0)
                error("Wrong master password.")
            }
            if (String(checkBytes, StandardCharsets.UTF_8) != "chute-ok-v1") {
                mk.fill(0)
                error("Wrong master password.")
            }

            val privDer = VaultCrypto.aesGcmDecrypt(
                key = mk,
                nonce = VaultCrypto.b64Dec(prof.encPrivateNonce),
                aad = "chute-vault-privkey".toByteArray(StandardCharsets.UTF_8),
                ciphertext = VaultCrypto.b64Dec(prof.encPrivateKey),
            )

            synchronized(this) {
                masterKey?.fill(0)
                privateKeyPkcs8?.fill(0)
                vaultKeys.values.forEach { it.fill(0) }
                vaultKeys.clear()
                masterKey = mk
                privateKeyPkcs8 = privDer
            }

            reloadVaultsAndItems(config)
            _state.update { it.copy(unlocked = true, profileLoaded = true, hasProfile = true, busy = false, error = null) }
            Result.success(Unit)
        } catch (e: Exception) {
            val msg = e.message ?: "Unlock failed"
            _state.update { it.copy(busy = false, error = msg) }
            Result.failure(e)
        }
    }

    fun createVaultProfile(config: ChuteConfig, password: String): Result<String> {
        if (password.length < 10) {
            val msg = "Use at least 10 characters for your master password."
            _state.update { it.copy(error = msg) }
            return Result.failure(IllegalArgumentException(msg))
        }
        _state.update { it.copy(busy = true, error = null) }
        return try {
            val salt = VaultCrypto.randomBytes(16)
            val mk = VaultCrypto.deriveMasterKey(password, salt, VaultCrypto.DEFAULT_PBKDF2_ITERS)
            val (pubSpkiB64, privPkcs8) = VaultCrypto.generateP256KeyPair()
            val (privNonce, privCt) = VaultCrypto.aesGcmEncrypt(
                mk,
                "chute-vault-privkey".toByteArray(StandardCharsets.UTF_8),
                privPkcs8,
            )
            val (checkNonce, checkCt) = VaultCrypto.aesGcmEncrypt(
                mk,
                "chute-vault-check".toByteArray(StandardCharsets.UTF_8),
                "chute-ok-v1".toByteArray(StandardCharsets.UTF_8),
            )
            val (rkRaw, rkFormatted) = VaultCrypto.generateRecoveryKey()
            val (recNonce, recCt) = VaultCrypto.aesGcmEncrypt(
                rkRaw,
                "chute-recovery".toByteArray(StandardCharsets.UTF_8),
                mk,
            )

            val payload = JSONObject()
                .put("kdf_alg", "pbkdf2-sha256")
                .put("kdf_iters", VaultCrypto.DEFAULT_PBKDF2_ITERS)
                .put("salt_b64", VaultCrypto.b64Enc(salt))
                .put("public_key_spki", pubSpkiB64)
                .put("enc_private_key", VaultCrypto.b64Enc(privCt))
                .put("enc_private_nonce", VaultCrypto.b64Enc(privNonce))
                .put("recovery_wrapped_mk", VaultCrypto.b64Enc(recCt))
                .put("recovery_nonce", VaultCrypto.b64Enc(recNonce))
                .put("key_check_ct", VaultCrypto.b64Enc(checkCt))
                .put("key_check_nonce", VaultCrypto.b64Enc(checkNonce))

            val savedProfile = when (val res = ChuteApi.putVaultProfile(config, payload)) {
                is ApiResult.Success -> res.data
                is ApiResult.Unauthorized -> error("Unauthorized")
                is ApiResult.NetworkError -> error(res.message)
                is ApiResult.HttpError -> error(res.message)
            }
            profile = savedProfile

            val vkRaw = VaultCrypto.randomBytes(32)
            val wrapped = VaultCrypto.ecdhSealToPublicKey(pubSpkiB64, vkRaw)
            ChuteApi.createVault(config, "Personal", "personal", wrapped.toJson().toString())

            synchronized(this) {
                masterKey = mk
                privateKeyPkcs8 = privPkcs8
                vaultKeys.clear()
            }
            reloadVaultsAndItems(config)
            _state.update {
                it.copy(
                    unlocked = true,
                    profileLoaded = true,
                    hasProfile = true,
                    busy = false,
                    error = null,
                    lastRecoveryKey = rkFormatted,
                )
            }
            Result.success(rkFormatted)
        } catch (e: Exception) {
            val msg = e.message ?: "Create Vault failed"
            _state.update { it.copy(busy = false, error = msg) }
            Result.failure(e)
        }
    }

    fun reloadVaultsAndItems(config: ChuteConfig) {
        val priv = synchronized(this) { privateKeyPkcs8 } ?: return
        val vRes = ChuteApi.listVaults(config)
        if (vRes !is ApiResult.Success) return
        val vaults = vRes.data
        val allDecrypted = mutableListOf<DecryptedVaultItem>()

        for (v in vaults) {
            val vKey = synchronized(this) { vaultKeys[v.id] } ?: runCatching {
                val env = EcdhEnvelope.fromJson(JSONObject(v.myWrappedKey))
                VaultCrypto.ecdhOpenWithPrivateKey(priv, env)
            }.getOrNull()?.also { k ->
                synchronized(this) { vaultKeys[v.id] = k }
            } ?: continue

            val iRes = ChuteApi.listVaultItems(config, v.id)
            if (iRes !is ApiResult.Success) continue
            for (env in iRes.data) {
                runCatching {
                    val aad = "${v.id}:${env.id}".toByteArray(StandardCharsets.UTF_8)
                    val plain = VaultCrypto.aesGcmDecrypt(
                        key = vKey,
                        nonce = VaultCrypto.b64Dec(env.nonce),
                        aad = aad,
                        ciphertext = VaultCrypto.b64Dec(env.ciphertext),
                    )
                    val obj = JSONObject(String(plain, StandardCharsets.UTF_8))
                    allDecrypted.add(DecryptedVaultItem(v.id, v.name, env, obj))
                }
            }
        }

        val approvals = (ChuteApi.listPendingApprovals(config) as? ApiResult.Success)?.data
            ?: _state.value.pendingApprovals

        lastSyncedAtMs = System.currentTimeMillis()
        _state.update {
            it.copy(
                unlocked = true,
                vaults = vaults,
                items = allDecrypted,
                pendingApprovals = approvals,
            )
        }
    }

    fun refreshIfStale(config: ChuteConfig, maxAgeMs: Long = 30_000L) {
        if (!isUnlocked()) return
        if (_state.value.items.isEmpty() || System.currentTimeMillis() - lastSyncedAtMs > maxAgeMs) {
            runCatching { reloadVaultsAndItems(config) }
        }
    }

    fun saveItem(
        config: ChuteConfig,
        vaultId: String?,
        existingId: String?,
        kind: String,
        payload: JSONObject,
        agentPolicy: String = "never",
    ): Result<String> {
        val targetVaultId = vaultId ?: _state.value.vaults.firstOrNull()?.id
            ?: return Result.failure(IllegalStateException("No unlocked vault available"))
        val vKey = synchronized(this) { vaultKeys[targetVaultId] }
            ?: return Result.failure(IllegalStateException("Vault key not loaded"))

        return try {
            val itemId = existingId ?: (
                "vi_" + VaultCrypto.b64Enc(VaultCrypto.randomBytes(9))
                    .replace('+', 'x').replace('/', 'x').replace("=", "")
                )
            payload.put("kind", kind)
            val aad = "$targetVaultId:$itemId".toByteArray(StandardCharsets.UTF_8)
            val (nonce, ct) = VaultCrypto.aesGcmEncrypt(
                key = vKey,
                aad = aad,
                plaintext = payload.toString().toByteArray(StandardCharsets.UTF_8),
            )
            val envKeys = JSONArray()
            val envMap = payload.optJSONObject("env_map")
            if (envMap != null && agentPolicy != "never") {
                val keys = envMap.keys()
                while (keys.hasNext()) envKeys.put(keys.next())
            }
            val req = JSONObject()
                .put("id", itemId)
                .put("kind", kind)
                .put("agent_policy", agentPolicy)
                .put("agent_label", if (agentPolicy != "never") payload.optString("title", "") else JSONObject.NULL)
                .put("agent_env_keys", envKeys)
                .put("ciphertext", VaultCrypto.b64Enc(ct))
                .put("nonce", VaultCrypto.b64Enc(nonce))
                .put("device", config.deviceName)

            when (val res = ChuteApi.upsertVaultItem(config, targetVaultId, req)) {
                is ApiResult.Success -> {
                    reloadVaultsAndItems(config)
                    Result.success(itemId)
                }
                is ApiResult.Unauthorized -> error("Unauthorized")
                is ApiResult.NetworkError -> error(res.message)
                is ApiResult.HttpError -> error(res.message)
            }
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    fun deleteItem(config: ChuteConfig, vaultId: String, itemId: String): Result<Unit> {
        return when (val res = ChuteApi.deleteVaultItem(config, vaultId, itemId)) {
            is ApiResult.Success -> {
                reloadVaultsAndItems(config)
                Result.success(Unit)
            }
            is ApiResult.Unauthorized -> Result.failure(IllegalStateException("Unauthorized"))
            is ApiResult.NetworkError -> Result.failure(IllegalStateException(res.message))
            is ApiResult.HttpError -> Result.failure(IllegalStateException(res.message))
        }
    }

    fun resolveApproval(config: ChuteConfig, approval: VaultApproval, approve: Boolean): Result<Unit> {
        if (!approve) {
            return when (val res = ChuteApi.resolveApproval(config, approval.id, false, null)) {
                is ApiResult.Success -> {
                    refreshPendingApprovals(config)
                    Result.success(Unit)
                }
                is ApiResult.Unauthorized -> Result.failure(IllegalStateException("Unauthorized"))
                is ApiResult.NetworkError -> Result.failure(IllegalStateException(res.message))
                is ApiResult.HttpError -> Result.failure(IllegalStateException(res.message))
            }
        }
        if (!isUnlocked()) {
            return Result.failure(IllegalStateException("Unlock your Vault first to seal the approval."))
        }
        return try {
            var item = _state.value.items.firstOrNull { it.id == approval.itemId }
            if (item == null) {
                reloadVaultsAndItems(config)
                item = _state.value.items.firstOrNull { it.id == approval.itemId }
            }
            if (item == null) error("Item not found in unlocked Vault")

            val d = item.data
            val outMap = JSONObject()
            when (item.kind) {
                "api_key" -> {
                    val envMap = d.optJSONObject("env_map")
                    if (envMap != null && envMap.length() > 0) {
                        val keys = envMap.keys()
                        while (keys.hasNext()) {
                            val k = keys.next()
                            outMap.put(k, envMap.optString(k, ""))
                        }
                    } else if (item.secret.isNotEmpty()) {
                        val envName = item.title.uppercase().replace(Regex("[^A-Z0-9]+"), "_") + "_API_KEY"
                        outMap.put(envName, item.secret)
                    }
                }
                "login" -> {
                    if (item.username.isNotEmpty()) outMap.put("USERNAME", item.username)
                    if (item.password.isNotEmpty()) outMap.put("PASSWORD", item.password)
                }
                "card" -> {
                    outMap.put("CARD_NUMBER", item.cardNumber)
                    outMap.put("CARD_EXP", "${item.expMonth}/${item.expYear}")
                    outMap.put("CARD_CVV", item.cvv)
                }
                "ssh_key" -> outMap.put("SSH_PRIVATE_KEY", item.privateKey)
            }

            val finalMap = if (approval.fields.isNotEmpty()) {
                val filtered = JSONObject()
                for (f in approval.fields) {
                    if (outMap.has(f)) filtered.put(f, outMap.get(f))
                    else if (d.has(f)) filtered.put(f, d.optString(f, ""))
                }
                if (filtered.length() > 0) filtered else outMap
            } else {
                outMap
            }

            val sealed = VaultCrypto.ecdhSealToPublicKey(
                recipientSpkiB64 = approval.ephemeralPubkeySpki,
                plaintext = finalMap.toString().toByteArray(StandardCharsets.UTF_8),
            )
            when (val res = ChuteApi.resolveApproval(config, approval.id, true, sealed)) {
                is ApiResult.Success -> {
                    refreshPendingApprovals(config)
                    Result.success(Unit)
                }
                is ApiResult.Unauthorized -> error("Unauthorized")
                is ApiResult.NetworkError -> error(res.message)
                is ApiResult.HttpError -> error(res.message)
            }
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    /** Returns origin-matched logins (URL matches sorted ahead of unbound title matches) for Android AutofillService. */
    fun matchLoginsForAutofill(webDomain: String?, packageName: String?): List<DecryptedVaultItem> {
        val logins = _state.value.items.filter { it.kind == "login" }
        if (!webDomain.isNullOrBlank()) {
            return logins
                .mapNotNull { item ->
                    val score = VaultCrypto.matchLoginForWebDomain(item.title, item.url, item.urls, webDomain)
                    if (score > 0) score to item else null
                }
                .sortedByDescending { it.first }
                .map { it.second }
        }
        if (!packageName.isNullOrBlank()) {
            return logins
                .mapNotNull { item ->
                    val score = VaultCrypto.matchLoginForPackage(item.title, item.url, item.urls, packageName)
                    if (score > 0) score to item else null
                }
                .sortedByDescending { it.first }
                .map { it.second }
        }
        return emptyList()
    }

    fun matchPasskeysForRp(
        rpId: String,
        origin: String? = null,
        allowCredentialIds: Set<String> = emptySet(),
    ): List<DecryptedVaultItem> {
        val targetRp = rpId.trim().lowercase()
        return _state.value.items.filter { item ->
            if (item.kind != "passkey" || item.privateJwk.isBlank()) return@filter false
            val itemRp = item.rpId.trim().lowercase()
            val rpOk = itemRp == targetRp ||
                (!origin.isNullOrBlank() && itemRp.isNotBlank() && VaultCrypto.rpIdMatchesOrigin(itemRp, origin))
            if (!rpOk) return@filter false
            allowCredentialIds.isEmpty() || item.credentialId in allowCredentialIds
        }
    }

    fun findItemById(itemId: String): DecryptedVaultItem? =
        _state.value.items.firstOrNull { it.id == itemId }

    fun allCards(): List<DecryptedVaultItem> = _state.value.items.filter { it.kind == "card" }
}
