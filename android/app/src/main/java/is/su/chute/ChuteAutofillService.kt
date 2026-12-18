package `is`.su.chute

import android.app.PendingIntent
import android.app.assist.AssistStructure
import android.content.Context
import android.content.Intent
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.text.InputType
import android.view.View
import android.view.autofill.AutofillId
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.util.Locale

data class ParsedAutofillFields(
    val packageName: String?,
    val webDomain: String?,
    val usernameId: AutofillId? = null,
    val passwordId: AutofillId? = null,
    val otpId: AutofillId? = null,
    val cardNameId: AutofillId? = null,
    val cardNumberId: AutofillId? = null,
    val cardExpMonthId: AutofillId? = null,
    val cardExpYearId: AutofillId? = null,
    val cardExpDateId: AutofillId? = null,
    val cardCvvId: AutofillId? = null,
) {
    val hasLoginFields: Boolean get() = usernameId != null || passwordId != null || otpId != null
    val hasCardFields: Boolean get() = cardNumberId != null || cardCvvId != null
    val allIds: Array<AutofillId>
        get() = listOfNotNull(
            usernameId,
            passwordId,
            otpId,
            cardNameId,
            cardNumberId,
            cardExpMonthId,
            cardExpYearId,
            cardExpDateId,
            cardCvvId,
        ).toTypedArray()
}

/**
 * Native zero-knowledge Android AutofillService for Chute Vault.
 * Strictly zero-polling / zero-FGS: only invoked by Android when focusing a login or payment form.
 */
class ChuteAutofillService : AutofillService() {
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    override fun onFillRequest(
        request: FillRequest,
        cancellationSignal: CancellationSignal,
        callback: FillCallback,
    ) {
        val structure = request.fillContexts.lastOrNull()?.structure
        if (structure == null) {
            callback.onSuccess(null)
            return
        }
        val fields = parseStructure(structure)
        if (fields.packageName == packageName || (!fields.hasLoginFields && !fields.hasCardFields)) {
            callback.onSuccess(null)
            return
        }

        if (ChuteStore.get(applicationContext).getConfig() == null) {
            callback.onSuccess(null)
            return
        }

        if (!VaultSession.isUnlocked()) {
            val ids = fields.allIds
            if (ids.isEmpty()) {
                callback.onSuccess(null)
                return
            }
            val authIntent = Intent(this, AutofillUnlockActivity::class.java).apply {
                putExtra(AutofillUnlockActivity.EXTRA_WEB_DOMAIN, fields.webDomain)
                putExtra(AutofillUnlockActivity.EXTRA_PACKAGE_NAME, fields.packageName)
            }
            val sender = PendingIntent.getActivity(
                this,
                1001,
                authIntent,
                PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            ).intentSender

            val presentation = makeRowPresentation(
                context = this,
                title = "Unlock Chute Vault",
                subtitle = fields.webDomain ?: fields.packageName ?: "Zero-knowledge autofill",
            )
            @Suppress("DEPRECATION")
            val response = FillResponse.Builder()
                .setAuthentication(ids, sender, presentation)
                .build()
            callback.onSuccess(response)
            return
        }

        val response = buildUnlockedFillResponse(this, fields)
        callback.onSuccess(response)
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        val config = ChuteStore.get(applicationContext).getConfig()
        if (structure == null || config == null || !VaultSession.isUnlocked()) {
            callback.onFailure("Unlock Chute Vault to save logins.")
            return
        }

        val extracted = extractValuesForSave(structure)
        if (extracted.password.isBlank()) {
            callback.onSuccess()
            return
        }

        serviceScope.launch {
            val domain = extracted.webDomain ?: extracted.packageName ?: "Saved Login"
            val url = extracted.webDomain?.let { if (it.contains("://")) it else "https://$it" } ?: ""
            val payload = JSONObject()
                .put("title", domain)
                .put("username", extracted.username)
                .put("password", extracted.password)
                .put("url", url)
                .put("notes", extracted.packageName?.let { "Android app: $it" } ?: "")
            val res = VaultSession.saveItem(
                config = config,
                vaultId = null,
                existingId = null,
                kind = "login",
                payload = payload,
            )
            if (res.isSuccess) callback.onSuccess()
            else callback.onFailure(res.exceptionOrNull()?.message ?: "Save failed")
        }
    }

    companion object {
        fun makeRowPresentation(context: Context, title: String, subtitle: String): RemoteViews =
            RemoteViews(context.packageName, R.layout.autofill_row).apply {
                setTextViewText(R.id.autofill_title, title)
                setTextViewText(R.id.autofill_subtitle, subtitle)
            }

        @Suppress("DEPRECATION")
        fun buildUnlockedFillResponse(context: Context, fields: ParsedAutofillFields): FillResponse? {
            val builder = FillResponse.Builder()
            var datasetCount = 0

            if (fields.hasLoginFields) {
                val matches = VaultSession.matchLoginsForAutofill(fields.webDomain, fields.packageName)
                for (item in matches.take(8)) {
                    val ds = Dataset.Builder()
                    val presentation = makeRowPresentation(
                        context = context,
                        title = item.title,
                        subtitle = item.username.ifBlank { item.url.ifBlank { "Chute Vault" } },
                    )
                    var anyField = false
                    if (fields.usernameId != null && item.username.isNotEmpty()) {
                        ds.setValue(fields.usernameId, AutofillValue.forText(item.username), presentation)
                        anyField = true
                    }
                    if (fields.passwordId != null && item.password.isNotEmpty()) {
                        ds.setValue(fields.passwordId, AutofillValue.forText(item.password), presentation)
                        anyField = true
                    }
                    if (fields.otpId != null && item.totp.isNotEmpty()) {
                        val code = VaultCrypto.computeTotp(item.totp)?.raw
                        if (!code.isNullOrEmpty()) {
                            ds.setValue(fields.otpId, AutofillValue.forText(code), presentation)
                            anyField = true
                        }
                    }
                    if (anyField) {
                        builder.addDataset(ds.build())
                        datasetCount++
                    }
                }
            }

            if (fields.hasCardFields) {
                val cards = VaultSession.allCards()
                for (card in cards.take(6)) {
                    val ds = Dataset.Builder()
                    val presentation = makeRowPresentation(
                        context = context,
                        title = card.title,
                        subtitle = "${card.cardBrand.uppercase(Locale.US)} •••• ${card.last4} · ${card.expMonth}/${card.expYear}",
                    )
                    var anyField = false
                    val cleanNum = card.cardNumber.filter { it.isDigit() }
                    if (fields.cardNumberId != null && cleanNum.isNotEmpty()) {
                        ds.setValue(fields.cardNumberId, AutofillValue.forText(cleanNum), presentation)
                        anyField = true
                    }
                    if (fields.cardNameId != null && card.cardholder.isNotEmpty()) {
                        ds.setValue(fields.cardNameId, AutofillValue.forText(card.cardholder), presentation)
                        anyField = true
                    }
                    if (fields.cardExpMonthId != null && card.expMonth.isNotEmpty()) {
                        ds.setValue(fields.cardExpMonthId, AutofillValue.forText(card.expMonth.padStart(2, '0')), presentation)
                        anyField = true
                    }
                    if (fields.cardExpYearId != null && card.expYear.isNotEmpty()) {
                        ds.setValue(fields.cardExpYearId, AutofillValue.forText(card.expYear), presentation)
                        anyField = true
                    }
                    if (fields.cardExpDateId != null && card.expMonth.isNotEmpty() && card.expYear.isNotEmpty()) {
                        val mm = card.expMonth.padStart(2, '0')
                        val yy = card.expYear.takeLast(2)
                        ds.setValue(fields.cardExpDateId, AutofillValue.forText("$mm/$yy"), presentation)
                        anyField = true
                    }
                    if (fields.cardCvvId != null && card.cvv.isNotEmpty()) {
                        ds.setValue(fields.cardCvvId, AutofillValue.forText(card.cvv), presentation)
                        anyField = true
                    }
                    if (anyField) {
                        builder.addDataset(ds.build())
                        datasetCount++
                    }
                }
            }

            // Attach SaveInfo for login forms so Android offers to save newly entered logins.
            if (fields.passwordId != null) {
                val required = listOfNotNull(fields.usernameId, fields.passwordId).toTypedArray()
                val saveType = if (fields.usernameId != null) {
                    SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD
                } else {
                    SaveInfo.SAVE_DATA_TYPE_PASSWORD
                }
                builder.setSaveInfo(SaveInfo.Builder(saveType, required).build())
            }

            return if (datasetCount > 0 || fields.passwordId != null) builder.build() else null
        }

        fun parseStructure(structure: AssistStructure): ParsedAutofillFields {
            val pkg = structure.activityComponent?.packageName
            var webDomain: String? = null
            var usernameId: AutofillId? = null
            var passwordId: AutofillId? = null
            var otpId: AutofillId? = null
            var cardNameId: AutofillId? = null
            var cardNumberId: AutofillId? = null
            var cardExpMonthId: AutofillId? = null
            var cardExpYearId: AutofillId? = null
            var cardExpDateId: AutofillId? = null
            var cardCvvId: AutofillId? = null

            fun walk(node: AssistStructure.ViewNode) {
                if (webDomain == null && !node.webDomain.isNullOrBlank()) {
                    webDomain = node.webDomain
                }

                val afId = node.autofillId
                if (afId != null && node.visibility == View.VISIBLE) {
                    val hints = node.autofillHints?.map { it.lowercase(Locale.US) }.orEmpty()
                    val htmlAttrs = node.htmlInfo?.attributes?.associate {
                        it.first.lowercase(Locale.US) to it.second.lowercase(Locale.US)
                    }.orEmpty()
                    val hintText = listOfNotNull(
                        node.idEntry,
                        node.hint,
                        node.contentDescription?.toString(),
                        htmlAttrs["name"],
                        htmlAttrs["id"],
                        htmlAttrs["autocomplete"],
                        htmlAttrs["placeholder"],
                    ).joinToString(" ").lowercase(Locale.US)

                    val inputType = node.inputType
                    val variation = inputType and InputType.TYPE_MASK_VARIATION
                    val isPasswordType =
                        (inputType and InputType.TYPE_MASK_CLASS) == InputType.TYPE_CLASS_TEXT &&
                            (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD ||
                                variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD ||
                                variation == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD)
                    val isHtmlPassword = htmlAttrs["type"] == "password"
                    val isEditable = node.autofillType != View.AUTOFILL_TYPE_NONE &&
                        (node.className?.contains("EditText") == true || node.htmlInfo?.tag == "input")

                    when {
                        passwordId == null && (
                            View.AUTOFILL_HINT_PASSWORD in hints ||
                                "new-password" in hints ||
                                "current-password" in hints ||
                                isPasswordType ||
                                isHtmlPassword
                            ) -> passwordId = afId

                        cardNumberId == null && (
                            View.AUTOFILL_HINT_CREDIT_CARD_NUMBER in hints ||
                                htmlAttrs["autocomplete"] == "cc-number" ||
                                (isEditable && Regex("\\b(card.?num|cc.?num|cardnumber)\\b").containsMatchIn(hintText))
                            ) -> cardNumberId = afId

                        cardCvvId == null && (
                            View.AUTOFILL_HINT_CREDIT_CARD_SECURITY_CODE in hints ||
                                htmlAttrs["autocomplete"] == "cc-csc" ||
                                (isEditable && Regex("\\b(cvv|cvc|csc|security.?code)\\b").containsMatchIn(hintText))
                            ) -> cardCvvId = afId

                        cardExpMonthId == null && (
                            View.AUTOFILL_HINT_CREDIT_CARD_EXPIRATION_MONTH in hints ||
                                htmlAttrs["autocomplete"] == "cc-exp-month"
                            ) -> cardExpMonthId = afId

                        cardExpYearId == null && (
                            View.AUTOFILL_HINT_CREDIT_CARD_EXPIRATION_YEAR in hints ||
                                htmlAttrs["autocomplete"] == "cc-exp-year"
                            ) -> cardExpYearId = afId

                        cardExpDateId == null && (
                            View.AUTOFILL_HINT_CREDIT_CARD_EXPIRATION_DATE in hints ||
                                htmlAttrs["autocomplete"] == "cc-exp" ||
                                (isEditable && Regex("\\b(expir|mm\\s*/\\s*yy)\\b").containsMatchIn(hintText))
                            ) -> cardExpDateId = afId

                        cardNameId == null && (
                            htmlAttrs["autocomplete"] == "cc-name" ||
                                (isEditable && Regex("\\b(cardholder|name.?on.?card)\\b").containsMatchIn(hintText))
                            ) -> cardNameId = afId

                        otpId == null && (
                            "smsotpcode" in hints ||
                                "one-time-code" in hints ||
                                htmlAttrs["autocomplete"] == "one-time-code" ||
                                (isEditable && Regex("\\b(otp|totp|2fa|verification.?code|auth.?code)\\b").containsMatchIn(hintText))
                            ) -> otpId = afId

                        usernameId == null && (
                            View.AUTOFILL_HINT_USERNAME in hints ||
                                View.AUTOFILL_HINT_EMAIL_ADDRESS in hints ||
                                htmlAttrs["type"] == "email" ||
                                (isEditable && Regex("\\b(username|email|e-mail|login|userid|account)\\b").containsMatchIn(hintText))
                            ) -> usernameId = afId
                    }
                }

                for (i in 0 until node.childCount) {
                    walk(node.getChildAt(i))
                }
            }

            for (i in 0 until structure.windowNodeCount) {
                walk(structure.getWindowNodeAt(i).rootViewNode)
            }

            return ParsedAutofillFields(
                packageName = pkg,
                webDomain = webDomain,
                usernameId = usernameId,
                passwordId = passwordId,
                otpId = otpId,
                cardNameId = cardNameId,
                cardNumberId = cardNumberId,
                cardExpMonthId = cardExpMonthId,
                cardExpYearId = cardExpYearId,
                cardExpDateId = cardExpDateId,
                cardCvvId = cardCvvId,
            )
        }

        private data class SaveExtracted(
            val webDomain: String?,
            val packageName: String?,
            val username: String,
            val password: String,
        )

        private fun extractValuesForSave(structure: AssistStructure): SaveExtracted {
            val parsed = parseStructure(structure)
            var user = ""
            var pass = ""
            fun walk(node: AssistStructure.ViewNode) {
                val id = node.autofillId
                val v = node.autofillValue?.takeIf { it.isText }?.textValue?.toString()
                if (id != null && v != null) {
                    if (id == parsed.usernameId) user = v.trim()
                    if (id == parsed.passwordId) pass = v
                }
                for (i in 0 until node.childCount) walk(node.getChildAt(i))
            }
            for (i in 0 until structure.windowNodeCount) {
                walk(structure.getWindowNodeAt(i).rootViewNode)
            }
            return SaveExtracted(parsed.webDomain, parsed.packageName, user, pass)
        }
    }
}
