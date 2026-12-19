package `is`.su.chute

import org.json.JSONArray
import org.json.JSONObject

data class EcdhEnvelope(
    val alg: String,
    val epk: String,
    val nonce: String,
    val ct: String,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("alg", alg)
        put("epk", epk)
        put("nonce", nonce)
        put("ct", ct)
    }

    companion object {
        fun fromJson(obj: JSONObject): EcdhEnvelope = EcdhEnvelope(
            alg = obj.getString("alg"),
            epk = obj.getString("epk"),
            nonce = obj.getString("nonce"),
            ct = obj.getString("ct"),
        )
    }
}

data class TotpCode(
    val raw: String,
    val formatted: String,
    val remainingSec: Int,
)

data class DriveNode(
    val space: String,
    val path: String,
    val kind: String, // "file" | "dir"
    val mime: String?,
    val size: Long,
    val sha256: String,
    val rev: Long,
    val updatedAtMs: Long,
    val updatedBy: String,
) {
    val name: String
        get() = path.trimEnd('/').substringAfterLast('/')
}

data class SharedSpace(
    val id: String,
    val name: String,
    val myRole: String,
    val mySyncMode: String,
    val memberHandles: List<String>,
)

data class VaultProfile(
    val userId: Long,
    val kdfAlg: String,
    val kdfIters: Int,
    val saltB64: String,
    val publicKeySpki: String,
    val encPrivateKey: String,
    val encPrivateNonce: String,
    val recoveryWrappedMk: String?,
    val recoveryNonce: String?,
    val keyCheckCt: String,
    val keyCheckNonce: String,
)

data class VaultSummary(
    val id: String,
    val name: String,
    val kind: String,
    val myRole: String,
    val myWrappedKey: String,
)

data class VaultItemEnvelope(
    val id: String,
    val vaultId: String,
    val kind: String,
    val agentPolicy: String,
    val agentLabel: String?,
    val ciphertext: String,
    val nonce: String,
    val rev: Long,
    val updatedAtMs: Long,
)

data class DecryptedVaultItem(
    val vaultId: String,
    val vaultName: String,
    val envelope: VaultItemEnvelope,
    val data: JSONObject,
) {
    val id: String get() = envelope.id
    val kind: String get() = envelope.kind
    val title: String get() = data.optString("title", "").ifBlank { "(untitled)" }
    val username: String get() = data.optString("username", "")
    val password: String get() = data.optString("password", "")
    val url: String get() = data.optString("url", "")
    val urls: List<String>
        get() {
            val arr = data.optJSONArray("urls") ?: return emptyList()
            return buildList(arr.length()) {
                for (i in 0 until arr.length()) {
                    val u = arr.optString(i, "").trim()
                    if (u.isNotEmpty()) add(u)
                }
            }
        }
    val totp: String get() = data.optString("totp", "")
    val cardholder: String get() = data.optString("cardholder", "")
    val cardNumber: String get() = data.optString("number", "")
    val cardBrand: String get() = data.optString("brand", "").ifBlank { VaultCrypto.detectCardBrand(cardNumber) }
    val expMonth: String get() = data.optString("exp_month", "")
    val expYear: String get() = data.optString("exp_year", "")
    val cvv: String get() = data.optString("cvv", "")
    val provider: String get() = data.optString("provider", "")
    val endpoint: String get() = data.optString("endpoint", "")
    val secret: String get() = data.optString("secret", "")
    val rpId: String get() = data.optString("rp_id", "")
    val userName: String get() = data.optString("user_name", "")
    val userDisplayName: String get() = data.optString("user_display_name", "").ifBlank { userName }
    val userHandle: String get() = data.optString("user_handle", "")
    val credentialId: String get() = data.optString("credential_id", "")
    val privateJwk: String get() = data.optString("private_jwk", "")
    val publicKey: String get() = data.optString("public_key", "")
    val privateKey: String get() = data.optString("private_key", "")
    val notes: String get() = data.optString("notes", "")
    val last4: String
        get() {
            val digits = cardNumber.filter { it.isDigit() }
            return if (digits.length >= 4) digits.takeLast(4) else "????"
        }
}

data class VaultApproval(
    val id: String,
    val vaultId: String,
    val itemId: String,
    val itemLabel: String,
    val requesterDevice: String,
    val requesterAgent: String,
    val mode: String,
    val fields: List<String>,
    val reason: String,
    val ephemeralPubkeySpki: String,
    val status: String,
    val expiresAtSec: Long,
)

object VaultParsers {
    fun parseDriveNodes(raw: String): List<DriveNode> {
        val arr = JSONObject(raw).optJSONArray("nodes") ?: JSONArray()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                if (!o.isNull("deleted_at") && o.optLong("deleted_at", 0L) > 0L) continue
                add(
                    DriveNode(
                        space = o.optString("space", ""),
                        path = o.optString("path", ""),
                        kind = o.optString("kind", "file"),
                        mime = if (o.isNull("mime")) null else o.optString("mime").takeIf { it.isNotEmpty() },
                        size = o.optLong("size", 0L).coerceAtLeast(0L),
                        sha256 = o.optString("sha256", ""),
                        rev = o.optLong("rev", 0L),
                        updatedAtMs = ChuteLogic.normalizeEpochMs(o.optLong("updated_at", 0L)),
                        updatedBy = o.optString("updated_by", ""),
                    )
                )
            }
        }
    }

    fun parseSharedSpaces(raw: String): List<SharedSpace> {
        val arr = JSONObject(raw).optJSONArray("spaces") ?: JSONArray()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                val memArr = o.optJSONArray("members") ?: JSONArray()
                val handles = buildList(memArr.length()) {
                    for (j in 0 until memArr.length()) {
                        val h = memArr.getJSONObject(j).optString("handle", "")
                        if (h.isNotEmpty()) add(h)
                    }
                }
                add(
                    SharedSpace(
                        id = o.getString("id"),
                        name = o.optString("name", "Shared"),
                        myRole = o.optString("my_role", "editor"),
                        mySyncMode = o.optString("my_sync_mode", "crate"),
                        memberHandles = handles,
                    )
                )
            }
        }
    }

    fun parseVaultProfile(obj: JSONObject): VaultProfile = VaultProfile(
        userId = obj.optLong("user_id", 0L),
        kdfAlg = obj.optString("kdf_alg", "pbkdf2-sha256"),
        kdfIters = obj.optInt("kdf_iters", VaultCrypto.DEFAULT_PBKDF2_ITERS),
        saltB64 = obj.getString("salt_b64"),
        publicKeySpki = obj.getString("public_key_spki"),
        encPrivateKey = obj.getString("enc_private_key"),
        encPrivateNonce = obj.getString("enc_private_nonce"),
        recoveryWrappedMk = if (obj.isNull("recovery_wrapped_mk")) null else obj.optString("recovery_wrapped_mk").takeIf { it.isNotEmpty() },
        recoveryNonce = if (obj.isNull("recovery_nonce")) null else obj.optString("recovery_nonce").takeIf { it.isNotEmpty() },
        keyCheckCt = obj.getString("key_check_ct"),
        keyCheckNonce = obj.getString("key_check_nonce"),
    )

    fun parseVaults(raw: String): List<VaultSummary> {
        val arr = JSONObject(raw).optJSONArray("vaults") ?: JSONArray()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                add(
                    VaultSummary(
                        id = o.getString("id"),
                        name = o.optString("name", "Personal"),
                        kind = o.optString("kind", "personal"),
                        myRole = o.optString("my_role", "owner"),
                        myWrappedKey = o.getString("my_wrapped_key"),
                    )
                )
            }
        }
    }

    fun parseVaultItems(raw: String): List<VaultItemEnvelope> {
        val arr = JSONObject(raw).optJSONArray("items") ?: JSONArray()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                if (!o.isNull("deleted_at") && o.optLong("deleted_at", 0L) > 0L) continue
                add(
                    VaultItemEnvelope(
                        id = o.getString("id"),
                        vaultId = o.getString("vault_id"),
                        kind = o.optString("kind", "login"),
                        agentPolicy = o.optString("agent_policy", "never"),
                        agentLabel = if (o.isNull("agent_label")) null else o.optString("agent_label").takeIf { it.isNotEmpty() },
                        ciphertext = o.getString("ciphertext"),
                        nonce = o.getString("nonce"),
                        rev = o.optLong("rev", 1L),
                        updatedAtMs = ChuteLogic.normalizeEpochMs(o.optLong("updated_at", 0L)),
                    )
                )
            }
        }
    }

    fun parsePendingApprovals(raw: String): List<VaultApproval> {
        val arr = JSONObject(raw).optJSONArray("approvals") ?: JSONArray()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val o = arr.getJSONObject(i)
                val fieldsArr = o.optJSONArray("fields") ?: JSONArray()
                val fields = buildList(fieldsArr.length()) {
                    for (j in 0 until fieldsArr.length()) {
                        add(fieldsArr.getString(j))
                    }
                }
                add(
                    VaultApproval(
                        id = o.getString("id"),
                        vaultId = o.getString("vault_id"),
                        itemId = o.getString("item_id"),
                        itemLabel = o.optString("item_label", "Secret"),
                        requesterDevice = o.optString("requester_device", "device"),
                        requesterAgent = o.optString("requester_agent", "agent"),
                        mode = o.optString("mode", "inject_only"),
                        fields = fields,
                        reason = o.optString("reason", ""),
                        ephemeralPubkeySpki = o.getString("ephemeral_pubkey_spki"),
                        status = o.optString("status", "pending"),
                        expiresAtSec = o.optLong("expires_at", 0L),
                    )
                )
            }
        }
    }
}
