package `is`.su.chute

import okhttp3.Call
import okhttp3.MediaType
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.MediaType.Companion.toMediaTypeOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okio.BufferedSink
import okio.source
import org.json.JSONObject
import java.io.File
import java.io.IOException
import java.util.concurrent.TimeUnit

sealed class VerifyResult {
    data object Ok : VerifyResult()
    data object TokenRejected : VerifyResult()
    data object NotChuteServer : VerifyResult()
    data object CantReach : VerifyResult()
}

sealed class ApiResult<out T> {
    data class Success<T>(val data: T) : ApiResult<T>()
    data object Unauthorized : ApiResult<Nothing>()
    data class NetworkError(val message: String) : ApiResult<Nothing>()
    data class HttpError(val code: Int, val message: String) : ApiResult<Nothing>()
}

sealed class UploadResult {
    data class Success(val item: ChuteItem) : UploadResult()
    data object TooLarge : UploadResult()
    data object Unauthorized : UploadResult()
    data class NetworkError(val message: String) : UploadResult()
    data class HttpError(val code: Int, val message: String) : UploadResult()
}

sealed class SseEvent {
    data class Item(val item: ChuteItem) : SseEvent()
    data class Deleted(val id: Long) : SseEvent()
    data object Cleared : SseEvent()
    data class DriveChanged(val space: String) : SseEvent()
    data class VaultChanged(val vaultId: String) : SseEvent()
    data class ApprovalUpdated(val id: String, val status: String) : SseEvent()
}

object ChuteApi {
    private val JSON_MEDIA = "application/json; charset=utf-8".toMediaType()

    val httpClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .writeTimeout(60, TimeUnit.SECONDS)
        .build()

    private val sseClient: OkHttpClient = OkHttpClient.Builder()
        .connectTimeout(15, TimeUnit.SECONDS)
        .readTimeout(0, TimeUnit.MILLISECONDS)
        .retryOnConnectionFailure(true)
        .build()

    fun verifyConnection(serverUrl: String, token: String): VerifyResult {
        val base = ChuteLogic.normalizeServerUrl(serverUrl) ?: return VerifyResult.CantReach
        val req = Request.Builder()
            .url("$base/api/items?limit=1")
            .header("Authorization", "Bearer ${token.trim()}")
            .get()
            .build()
        return try {
            httpClient.newCall(req).execute().use { resp ->
                when (resp.code) {
                    200 -> {
                        val body = resp.body.string()
                        val valid = runCatching {
                            val obj = JSONObject(body)
                            obj.has("items") && obj.optJSONArray("items") != null
                        }.getOrDefault(false)
                        if (valid) VerifyResult.Ok else VerifyResult.NotChuteServer
                    }
                    401, 403 -> VerifyResult.TokenRejected
                    else -> VerifyResult.NotChuteServer
                }
            }
        } catch (_: IOException) {
            VerifyResult.CantReach
        } catch (_: IllegalArgumentException) {
            VerifyResult.CantReach
        }
    }

    fun listItems(config: ChuteConfig, limit: Int = 50): ApiResult<List<ChuteItem>> {
        val req = Request.Builder()
            .url("${config.serverUrl}/api/items?limit=$limit")
            .header("Authorization", "Bearer ${config.token}")
            .get()
            .build()
        return try {
            httpClient.newCall(req).execute().use { resp ->
                when (resp.code) {
                    200 -> {
                        val body = resp.body.string()
                        val items = ChuteLogic.parseItemsListJson(body)
                        ApiResult.Success(items)
                    }
                    401, 403 -> ApiResult.Unauthorized
                    else -> ApiResult.HttpError(resp.code, "HTTP ${resp.code}")
                }
            }
        } catch (e: IOException) {
            ApiResult.NetworkError(e.message ?: "Network error")
        } catch (e: Exception) {
            ApiResult.HttpError(0, e.message ?: "Parse error")
        }
    }

    fun fetchItemText(
        config: ChuteConfig,
        id: Long,
        onCallCreated: ((Call) -> Unit)? = null,
    ): ApiResult<String> {
        val req = Request.Builder()
            .url("${config.serverUrl}/api/items/$id/content")
            .header("Authorization", "Bearer ${config.token}")
            .get()
            .build()
        val call = httpClient.newCall(req)
        onCallCreated?.invoke(call)
        return try {
            call.execute().use { resp ->
                when (resp.code) {
                    200 -> ApiResult.Success(resp.body.string())
                    401, 403 -> ApiResult.Unauthorized
                    else -> ApiResult.HttpError(resp.code, "HTTP ${resp.code}")
                }
            }
        } catch (e: IOException) {
            ApiResult.NetworkError(e.message ?: "Network error")
        }
    }

    fun downloadItemToFile(
        config: ChuteConfig,
        id: Long,
        targetFile: File,
        onCallCreated: ((Call) -> Unit)? = null,
    ): ApiResult<File> {
        val req = Request.Builder()
            .url("${config.serverUrl}/api/items/$id/content")
            .header("Authorization", "Bearer ${config.token}")
            .get()
            .build()
        val call = httpClient.newCall(req)
        onCallCreated?.invoke(call)
        return try {
            call.execute().use { resp ->
                when (resp.code) {
                    200 -> {
                        targetFile.parentFile?.mkdirs()
                        val tmp = File(targetFile.parentFile, "${targetFile.name}.part")
                        try {
                            resp.body.byteStream().use { input ->
                                tmp.outputStream().use { output ->
                                    input.copyTo(output, bufferSize = 64 * 1024)
                                }
                            }
                            if (targetFile.exists()) targetFile.delete()
                            if (!tmp.renameTo(targetFile)) {
                                tmp.copyTo(targetFile, overwrite = true)
                                tmp.delete()
                            }
                            ApiResult.Success(targetFile)
                        } catch (e: IOException) {
                            tmp.delete()
                            throw e
                        }
                    }
                    401, 403 -> ApiResult.Unauthorized
                    else -> ApiResult.HttpError(resp.code, "HTTP ${resp.code}")
                }
            }
        } catch (e: IOException) {
            ApiResult.NetworkError(e.message ?: "Network error")
        }
    }

    fun uploadText(config: ChuteConfig, text: String): UploadResult {
        val payload = JSONObject()
            .put("text", text)
            .put("source_device", config.deviceName)
            .toString()
        val req = Request.Builder()
            .url("${config.serverUrl}/api/items")
            .header("Authorization", "Bearer ${config.token}")
            .post(payload.toRequestBody(JSON_MEDIA))
            .build()
        return executeUpload(req)
    }

    fun uploadFile(
        config: ChuteConfig,
        file: File,
        filename: String,
        mime: String,
    ): UploadResult {
        val mediaType: MediaType = mime.toMediaTypeOrNull() ?: "application/octet-stream".toMediaType()
        val body = object : RequestBody() {
            override fun contentType(): MediaType = mediaType
            override fun contentLength(): Long = file.length()
            override fun writeTo(sink: BufferedSink) {
                file.source().use { source ->
                    sink.writeAll(source)
                }
            }
        }
        val req = Request.Builder()
            .url("${config.serverUrl}/api/items")
            .header("Authorization", "Bearer ${config.token}")
            .header("X-Chute-Filename", ChuteLogic.percentEncodeHeaderValue(filename))
            .header("X-Chute-Device", config.deviceName)
            .post(body)
            .build()
        return executeUpload(req)
    }

    private fun executeUpload(req: Request): UploadResult = try {
        httpClient.newCall(req).execute().use { resp ->
            when (resp.code) {
                200, 201 -> {
                    val item = ChuteLogic.parseItemJson(JSONObject(resp.body.string()))
                    UploadResult.Success(item)
                }
                401, 403 -> UploadResult.Unauthorized
                413 -> UploadResult.TooLarge
                else -> UploadResult.HttpError(resp.code, "HTTP ${resp.code}")
            }
        }
    } catch (e: IOException) {
        UploadResult.NetworkError(e.message ?: "Network error")
    } catch (e: Exception) {
        UploadResult.HttpError(0, e.message ?: "Upload failed")
    }

    fun deleteItem(config: ChuteConfig, id: Long): ApiResult<Unit> {
        val req = Request.Builder()
            .url("${config.serverUrl}/api/items/$id")
            .header("Authorization", "Bearer ${config.token}")
            .delete()
            .build()
        return try {
            httpClient.newCall(req).execute().use { resp ->
                when (resp.code) {
                    200, 204, 404 -> ApiResult.Success(Unit)
                    401, 403 -> ApiResult.Unauthorized
                    else -> ApiResult.HttpError(resp.code, "HTTP ${resp.code}")
                }
            }
        } catch (e: IOException) {
            ApiResult.NetworkError(e.message ?: "Network error")
        }
    }

    fun clearAll(config: ChuteConfig): ApiResult<Unit> {
        val req = Request.Builder()
            .url("${config.serverUrl}/api/items")
            .header("Authorization", "Bearer ${config.token}")
            .delete()
            .build()
        return try {
            httpClient.newCall(req).execute().use { resp ->
                when (resp.code) {
                    200, 204 -> ApiResult.Success(Unit)
                    401, 403 -> ApiResult.Unauthorized
                    else -> ApiResult.HttpError(resp.code, "HTTP ${resp.code}")
                }
            }
        } catch (e: IOException) {
            ApiResult.NetworkError(e.message ?: "Network error")
        }
    }

    fun streamEvents(
        config: ChuteConfig,
        onCallCreated: (Call) -> Unit,
        onConnected: () -> Unit,
        onEvent: (SseEvent) -> Unit,
        onUnauthorized: () -> Unit,
    ) {
        val req = Request.Builder()
            .url("${config.serverUrl}/api/events")
            .header("Authorization", "Bearer ${config.token}")
            .header("Accept", "text/event-stream")
            .get()
            .build()
        val call = sseClient.newCall(req)
        onCallCreated(call)
        call.execute().use { resp ->
            if (resp.code == 401 || resp.code == 403) {
                onUnauthorized()
                return
            }
            if (!resp.isSuccessful) {
                throw IOException("SSE HTTP ${resp.code}")
            }
            onConnected()
            val reader = resp.body.charStream().buffered()
            var eventName = "message"
            val dataLines = mutableListOf<String>()

            fun dispatch() {
                if (dataLines.isEmpty()) {
                    eventName = "message"
                    return
                }
                val payload = dataLines.joinToString("\n")
                val ev = eventName
                eventName = "message"
                dataLines.clear()
                runCatching {
                    when (ev) {
                        "item" -> onEvent(SseEvent.Item(ChuteLogic.parseItemJson(JSONObject(payload))))
                        "deleted" -> {
                            val id = JSONObject(payload).optLong("id", -1L)
                            if (id >= 0L) onEvent(SseEvent.Deleted(id))
                        }
                        "cleared" -> onEvent(SseEvent.Cleared)
                        "drive" -> {
                            val sp = JSONObject(payload).optString("space", "")
                            onEvent(SseEvent.DriveChanged(sp))
                        }
                        "vault" -> {
                            val vid = JSONObject(payload).optString("vault_id", "")
                            onEvent(SseEvent.VaultChanged(vid))
                        }
                        "approval" -> {
                            val obj = JSONObject(payload)
                            onEvent(SseEvent.ApprovalUpdated(obj.optString("id", ""), obj.optString("status", "")))
                        }
                    }
                }
            }

            while (true) {
                val line = reader.readLine() ?: break
                when {
                    line.isEmpty() -> dispatch()
                    line.startsWith(":") -> Unit // keepalive comment
                    line.startsWith("event:") -> eventName = line.substring(6).trim()
                    line.startsWith("data:") -> {
                        val rest = line.substring(5)
                        dataLines.add(if (rest.startsWith(" ")) rest.substring(1) else rest)
                    }
                }
            }
        }
    }

    // =========================================================================
    // DRIVE (SYNC, CRATE, SHARED SPACES)
    // =========================================================================

    private fun enc(seg: String): String = ChuteLogic.percentEncodeHeaderValue(seg)

    fun listSpaces(config: ChuteConfig): ApiResult<List<SharedSpace>> {
        val req = Request.Builder()
            .url("${config.serverUrl}/api/spaces")
            .header("Authorization", "Bearer ${config.token}")
            .get()
            .build()
        return execJson(req) { VaultParsers.parseSharedSpaces(it) }
    }

    fun listDrive(
        config: ChuteConfig,
        space: String,
        prefix: String = "",
        query: String = "",
    ): ApiResult<List<DriveNode>> {
        val qs = buildList {
            if (query.isNotBlank()) {
                add("q=${enc(query)}")
                add("recursive=true")
            } else if (prefix.isNotBlank()) {
                add("prefix=${enc(prefix)}")
            }
        }.joinToString("&")
        val url = "${config.serverUrl}/api/drive/${enc(space)}/list" + if (qs.isNotEmpty()) "?$qs" else ""
        val req = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer ${config.token}")
            .get()
            .build()
        return execJson(req) { VaultParsers.parseDriveNodes(it) }
    }

    fun uploadDriveFile(
        config: ChuteConfig,
        space: String,
        remotePath: String,
        file: File,
        mime: String,
    ): ApiResult<Unit> {
        val mediaType: MediaType = mime.toMediaTypeOrNull() ?: "application/octet-stream".toMediaType()
        val body = object : RequestBody() {
            override fun contentType(): MediaType = mediaType
            override fun contentLength(): Long = file.length()
            override fun writeTo(sink: BufferedSink) {
                file.source().use { sink.writeAll(it) }
            }
        }
        val url = "${config.serverUrl}/api/drive/${enc(space)}/file?path=${enc(remotePath)}&device=${enc(config.deviceName)}"
        val req = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer ${config.token}")
            .put(body)
            .build()
        return execUnit(req)
    }

    fun downloadDriveFile(
        config: ChuteConfig,
        space: String,
        remotePath: String,
        targetFile: File,
    ): ApiResult<File> {
        val url = "${config.serverUrl}/api/drive/${enc(space)}/content?path=${enc(remotePath)}"
        val req = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer ${config.token}")
            .get()
            .build()
        return try {
            httpClient.newCall(req).execute().use { resp ->
                when (resp.code) {
                    200 -> {
                        targetFile.parentFile?.mkdirs()
                        val tmp = File(targetFile.parentFile, "${targetFile.name}.part")
                        try {
                            resp.body.byteStream().use { input ->
                                tmp.outputStream().use { output ->
                                    input.copyTo(output, bufferSize = 64 * 1024)
                                }
                            }
                            if (targetFile.exists()) targetFile.delete()
                            if (!tmp.renameTo(targetFile)) {
                                tmp.copyTo(targetFile, overwrite = true)
                                tmp.delete()
                            }
                            ApiResult.Success(targetFile)
                        } catch (e: IOException) {
                            tmp.delete()
                            throw e
                        }
                    }
                    401, 403 -> ApiResult.Unauthorized
                    else -> ApiResult.HttpError(resp.code, "HTTP ${resp.code}")
                }
            }
        } catch (e: IOException) {
            ApiResult.NetworkError(e.message ?: "Network error")
        }
    }

    fun moveDriveNode(
        config: ChuteConfig,
        fromSpace: String,
        fromPath: String,
        toSpace: String,
        toPath: String,
    ): ApiResult<Unit> {
        val payload = JSONObject()
            .put("from_space", fromSpace)
            .put("from_path", fromPath)
            .put("to_space", toSpace)
            .put("to_path", toPath)
            .put("device", config.deviceName)
            .toString()
        val req = Request.Builder()
            .url("${config.serverUrl}/api/drive/move")
            .header("Authorization", "Bearer ${config.token}")
            .post(payload.toRequestBody(JSON_MEDIA))
            .build()
        return execUnit(req)
    }

    fun deleteDriveNode(config: ChuteConfig, space: String, remotePath: String): ApiResult<Unit> {
        val url = "${config.serverUrl}/api/drive/${enc(space)}/node?path=${enc(remotePath)}&device=${enc(config.deviceName)}&permanent=false"
        val req = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer ${config.token}")
            .delete()
            .build()
        return execUnit(req)
    }

    fun createShareLink(config: ChuteConfig, space: String, remotePath: String): ApiResult<String> {
        val payload = JSONObject()
            .put("space", space)
            .put("path", remotePath)
            .put("expires_in_secs", 7 * 86400)
            .toString()
        val req = Request.Builder()
            .url("${config.serverUrl}/api/shares")
            .header("Authorization", "Bearer ${config.token}")
            .post(payload.toRequestBody(JSON_MEDIA))
            .build()
        return execJson(req) { body ->
            val url = JSONObject(body).optString("url", "")
            if (url.startsWith("/")) "${config.serverUrl}$url" else url
        }
    }

    // =========================================================================
    // ZERO-KNOWLEDGE VAULT & JIT AGENT APPROVALS
    // =========================================================================

    fun getVaultProfile(config: ChuteConfig): ApiResult<VaultProfile?> {
        val req = Request.Builder()
            .url("${config.serverUrl}/api/vault/profile")
            .header("Authorization", "Bearer ${config.token}")
            .get()
            .build()
        return execJson(req) { body ->
            val root = JSONObject(body)
            if (root.isNull("profile")) null else VaultParsers.parseVaultProfile(root.getJSONObject("profile"))
        }
    }

    fun putVaultProfile(config: ChuteConfig, payload: JSONObject): ApiResult<VaultProfile> {
        val req = Request.Builder()
            .url("${config.serverUrl}/api/vault/profile")
            .header("Authorization", "Bearer ${config.token}")
            .put(payload.toString().toRequestBody(JSON_MEDIA))
            .build()
        return execJson(req) { VaultParsers.parseVaultProfile(JSONObject(it)) }
    }

    fun listVaults(config: ChuteConfig): ApiResult<List<VaultSummary>> {
        val req = Request.Builder()
            .url("${config.serverUrl}/api/vault/vaults")
            .header("Authorization", "Bearer ${config.token}")
            .get()
            .build()
        return execJson(req) { VaultParsers.parseVaults(it) }
    }

    fun createVault(config: ChuteConfig, name: String, kind: String, wrappedKeyJson: String): ApiResult<Unit> {
        val payload = JSONObject()
            .put("name", name)
            .put("kind", kind)
            .put("wrapped_key", wrappedKeyJson)
            .toString()
        val req = Request.Builder()
            .url("${config.serverUrl}/api/vault/vaults")
            .header("Authorization", "Bearer ${config.token}")
            .post(payload.toRequestBody(JSON_MEDIA))
            .build()
        return execUnit(req)
    }

    fun listVaultItems(config: ChuteConfig, vaultId: String): ApiResult<List<VaultItemEnvelope>> {
        val req = Request.Builder()
            .url("${config.serverUrl}/api/vault/vaults/${enc(vaultId)}/items")
            .header("Authorization", "Bearer ${config.token}")
            .get()
            .build()
        return execJson(req) { VaultParsers.parseVaultItems(it) }
    }

    fun upsertVaultItem(config: ChuteConfig, vaultId: String, payload: JSONObject): ApiResult<Unit> {
        val req = Request.Builder()
            .url("${config.serverUrl}/api/vault/vaults/${enc(vaultId)}/items")
            .header("Authorization", "Bearer ${config.token}")
            .post(payload.toString().toRequestBody(JSON_MEDIA))
            .build()
        return execUnit(req)
    }

    fun deleteVaultItem(config: ChuteConfig, vaultId: String, itemId: String): ApiResult<Unit> {
        val url = "${config.serverUrl}/api/vault/vaults/${enc(vaultId)}/items/${enc(itemId)}?device=${enc(config.deviceName)}"
        val req = Request.Builder()
            .url(url)
            .header("Authorization", "Bearer ${config.token}")
            .delete()
            .build()
        return execUnit(req)
    }

    fun listPendingApprovals(config: ChuteConfig): ApiResult<List<VaultApproval>> {
        val req = Request.Builder()
            .url("${config.serverUrl}/api/vault/approvals/pending")
            .header("Authorization", "Bearer ${config.token}")
            .get()
            .build()
        return execJson(req) { VaultParsers.parsePendingApprovals(it) }
    }

    fun resolveApproval(
        config: ChuteConfig,
        approvalId: String,
        approve: Boolean,
        sealedResponse: EcdhEnvelope?,
    ): ApiResult<Unit> {
        val payload = JSONObject().apply {
            put("approve", approve)
            put("resolved_by", config.deviceName)
            if (sealedResponse != null) put("sealed_response", sealedResponse.toJson())
        }
        val req = Request.Builder()
            .url("${config.serverUrl}/api/vault/approvals/${enc(approvalId)}/resolve")
            .header("Authorization", "Bearer ${config.token}")
            .post(payload.toString().toRequestBody(JSON_MEDIA))
            .build()
        return execUnit(req)
    }

    private fun <T> execJson(req: Request, parse: (String) -> T): ApiResult<T> = try {
        httpClient.newCall(req).execute().use { resp ->
            when (resp.code) {
                in 200..299 -> ApiResult.Success(parse(resp.body.string()))
                401, 403 -> ApiResult.Unauthorized
                else -> ApiResult.HttpError(resp.code, "HTTP ${resp.code}")
            }
        }
    } catch (e: IOException) {
        ApiResult.NetworkError(e.message ?: "Network error")
    } catch (e: Exception) {
        ApiResult.HttpError(0, e.message ?: "Parse error")
    }

    private fun execUnit(req: Request): ApiResult<Unit> = try {
        httpClient.newCall(req).execute().use { resp ->
            when (resp.code) {
                in 200..299, 404 -> ApiResult.Success(Unit)
                401, 403 -> ApiResult.Unauthorized
                else -> ApiResult.HttpError(resp.code, "HTTP ${resp.code}")
            }
        }
    } catch (e: IOException) {
        ApiResult.NetworkError(e.message ?: "Network error")
    }
}
