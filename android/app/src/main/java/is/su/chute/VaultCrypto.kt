package `is`.su.chute

import java.net.URI
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.spec.ECGenParameterSpec
import java.security.spec.PKCS8EncodedKeySpec
import java.security.spec.X509EncodedKeySpec
import java.util.Base64
import java.util.Locale
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Pure JCA Zero-Knowledge cryptography matching chute/src/vault.rs and
 * chute/extension/crypto.js byte-for-byte (zero third-party dependencies).
 */
object VaultCrypto {
    const val DEFAULT_PBKDF2_ITERS = 600_000
    const val ECDH_ALG = "ecdh-p256-hkdf-aes256gcm"
    private val WRAP_HKDF_INFO = "chute-vault-wrap-v1".toByteArray(StandardCharsets.UTF_8)
    private val rng = SecureRandom()

    private val TWO_PART_TLDS = setOf(
        "co.uk", "org.uk", "gov.uk", "ac.uk", "com.au", "net.au", "org.au",
        "co.jp", "ne.jp", "or.jp", "co.nz", "com.br", "com.mx", "co.za",
    )
    private val REVERSE_DNS_ROOTS = setOf("com", "org", "net", "io", "edu", "gov")
    private val COMMON_WEB_TLDS = setOf(
        "com", "org", "net", "io", "dev", "app", "ai", "co", "is", "uk", "de",
        "fr", "jp", "au", "ca", "us", "edu", "gov", "me", "tv", "gg", "xyz",
        "info", "biz", "cloud", "tech", "site", "online", "sh", "so", "to",
    )
    private val GENERIC_TITLE_LABELS = setOf(
        "www", "app", "web", "mail", "login", "auth", "sso", "api", "com", "org", "net", "account",
    )

    fun b64Enc(bytes: ByteArray): String = Base64.getEncoder().encodeToString(bytes)

    fun b64Dec(str: String): ByteArray = Base64.getDecoder().decode(str.trim())

    fun randomBytes(len: Int): ByteArray = ByteArray(len).also { rng.nextBytes(it) }

    fun deriveMasterKey(
        password: String,
        salt: ByteArray,
        iterations: Int = DEFAULT_PBKDF2_ITERS,
    ): ByteArray {
        val spec = PBEKeySpec(password.toCharArray(), salt, iterations, 256)
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        return try {
            factory.generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    fun aesGcmEncrypt(
        key: ByteArray,
        aad: ByteArray,
        plaintext: ByteArray,
    ): Pair<ByteArray, ByteArray> {
        val nonce = randomBytes(12)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        val ct = cipher.doFinal(plaintext)
        return nonce to ct
    }

    fun aesGcmDecrypt(
        key: ByteArray,
        nonce: ByteArray,
        aad: ByteArray,
        ciphertext: ByteArray,
    ): ByteArray {
        require(nonce.size == 12) { "invalid AES-GCM nonce length ${nonce.size}" }
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce))
        if (aad.isNotEmpty()) cipher.updateAAD(aad)
        return cipher.doFinal(ciphertext)
    }

    /** Generates a NIST P-256 keypair. Returns (publicSpkiB64, privatePkcs8Der). */
    fun generateP256KeyPair(): Pair<String, ByteArray> {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), rng)
        val kp = kpg.generateKeyPair()
        return b64Enc(kp.public.encoded) to kp.private.encoded
    }

    /** RFC 5869 HKDF-SHA256. */
    fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: ByteArray, length: Int = 32): ByteArray {
        val actualSalt = if (salt.isEmpty()) ByteArray(32) else salt
        val extractMac = Mac.getInstance("HmacSHA256")
        extractMac.init(SecretKeySpec(actualSalt, "HmacSHA256"))
        val prk = extractMac.doFinal(ikm)

        val expandMac = Mac.getInstance("HmacSHA256")
        expandMac.init(SecretKeySpec(prk, "HmacSHA256"))
        val out = ByteArray(length)
        var t = ByteArray(0)
        var offset = 0
        var counter = 1
        while (offset < length) {
            expandMac.reset()
            expandMac.update(t)
            expandMac.update(info)
            expandMac.update(counter.toByte())
            t = expandMac.doFinal()
            val take = minOf(t.size, length - offset)
            System.arraycopy(t, 0, out, offset, take)
            offset += take
            counter++
        }
        return out
    }

    /**
     * Seals plaintext to recipient's Base64 DER P-256 SPKI public key using ephemeral ECDH +
     * HKDF-SHA256(salt = epkSpkiDer, info = "chute-vault-wrap-v1") + AES-256-GCM(aad = epkSpkiDer).
     */
    fun ecdhSealToPublicKey(recipientSpkiB64: String, plaintext: ByteArray): EcdhEnvelope {
        val kf = KeyFactory.getInstance("EC")
        val recipientPub = kf.generatePublic(X509EncodedKeySpec(b64Dec(recipientSpkiB64)))

        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"), rng)
        val eph = kpg.generateKeyPair()
        val epkDer = eph.public.encoded

        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(eph.private)
        ka.doPhase(recipientPub, true)
        val shared = ka.generateSecret()

        val wrapKey = hkdfSha256(shared, epkDer, WRAP_HKDF_INFO, 32)
        val (nonce, ct) = aesGcmEncrypt(wrapKey, epkDer, plaintext)
        return EcdhEnvelope(
            alg = ECDH_ALG,
            epk = b64Enc(epkDer),
            nonce = b64Enc(nonce),
            ct = b64Enc(ct),
        )
    }

    /** Opens an EcdhEnvelope using the recipient's P-256 PKCS#8 private key DER bytes. */
    fun ecdhOpenWithPrivateKey(privPkcs8Der: ByteArray, env: EcdhEnvelope): ByteArray {
        require(env.alg == ECDH_ALG) { "unsupported envelope algorithm ${env.alg}" }
        val kf = KeyFactory.getInstance("EC")
        val priv = kf.generatePrivate(PKCS8EncodedKeySpec(privPkcs8Der))
        val epkDer = b64Dec(env.epk)
        val epk = kf.generatePublic(X509EncodedKeySpec(epkDer))

        val ka = KeyAgreement.getInstance("ECDH")
        ka.init(priv)
        ka.doPhase(epk, true)
        val shared = ka.generateSecret()

        val wrapKey = hkdfSha256(shared, epkDer, WRAP_HKDF_INFO, 32)
        return aesGcmDecrypt(wrapKey, b64Dec(env.nonce), epkDer, b64Dec(env.ct))
    }

    /** Generates a 256-bit printable Recovery Key matching Rust `generate_recovery_key`. */
    fun generateRecoveryKey(): Pair<ByteArray, String> {
        val raw = randomBytes(32)
        val b32 = base32Encode(raw)
        val formatted = "CHUTE-" + b32.chunked(4).joinToString("-")
        return raw to formatted
    }

    private const val B32_ALPHA = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

    private fun base32Encode(bytes: ByteArray): String {
        val sb = StringBuilder((bytes.size * 8 + 4) / 5)
        var buf = 0
        var bits = 0
        for (b in bytes) {
            buf = (buf shl 8) or (b.toInt() and 0xFF)
            bits += 8
            while (bits >= 5) {
                sb.append(B32_ALPHA[(buf ushr (bits - 5)) and 0x1F])
                bits -= 5
            }
        }
        if (bits > 0) {
            sb.append(B32_ALPHA[(buf shl (5 - bits)) and 0x1F])
        }
        return sb.toString()
    }

    private fun base32Decode(str: String): ByteArray {
        val clean = str.uppercase(Locale.US).filter { it in B32_ALPHA }
        if (clean.isEmpty()) return ByteArray(0)
        val out = ArrayList<Byte>((clean.length * 5) / 8)
        var buf = 0
        var bits = 0
        for (c in clean) {
            val idx = B32_ALPHA.indexOf(c)
            if (idx < 0) continue
            buf = (buf shl 5) or idx
            bits += 5
            if (bits >= 8) {
                out.add(((buf ushr (bits - 8)) and 0xFF).toByte())
                bits -= 8
            }
        }
        return ByteArray(out.size) { out[it] }
    }

    fun parseTotpSecret(raw: String): String {
        val s = raw.trim()
        if (s.startsWith("otpauth://", ignoreCase = true)) {
            val query = runCatching { URI(s).rawQuery }.getOrNull().orEmpty()
            for (pair in query.split('&')) {
                val idx = pair.indexOf('=')
                if (idx > 0 && pair.substring(0, idx).equals("secret", ignoreCase = true)) {
                    return pair.substring(idx + 1)
                }
            }
        }
        return s
    }

    /** RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30-second period). */
    fun computeTotp(
        rawSecret: String,
        unixSecs: Long = System.currentTimeMillis() / 1000L,
        digits: Int = 6,
        period: Long = 30L,
    ): TotpCode? {
        val secret = parseTotpSecret(rawSecret)
        if (secret.isBlank()) return null
        val keyBytes = base32Decode(secret)
        if (keyBytes.isEmpty()) return null

        val step = period.coerceAtLeast(1L)
        val safeSecs = unixSecs.coerceAtLeast(0L)
        val counter = safeSecs / step
        val rem = (step - (safeSecs % step)).toInt()

        val msg = ByteBuffer.allocate(8).putLong(counter).array()
        val mac = Mac.getInstance("HmacSHA1")
        mac.init(SecretKeySpec(keyBytes, "HmacSHA1"))
        val hash = mac.doFinal(msg)
        val off = hash[19].toInt() and 0x0F
        val bin = ((hash[off].toInt() and 0x7F) shl 24) or
            ((hash[off + 1].toInt() and 0xFF) shl 16) or
            ((hash[off + 2].toInt() and 0xFF) shl 8) or
            (hash[off + 3].toInt() and 0xFF)
        val d = digits.coerceIn(6, 8)
        var mod = 1
        repeat(d) { mod *= 10 }
        val code = (bin % mod).toString().padStart(d, '0')
        val formatted = if (d == 6) "${code.substring(0, 3)} ${code.substring(3)}" else code
        return TotpCode(raw = code, formatted = formatted, remainingSec = rem)
    }

    fun validateLuhn(raw: String): Boolean {
        val digits = raw.filter { it.isDigit() }.map { it - '0' }
        if (digits.size !in 12..19) return false
        var sum = 0
        var dbl = false
        for (i in digits.lastIndex downTo 0) {
            var v = digits[i]
            if (dbl) {
                v *= 2
                if (v > 9) v -= 9
            }
            sum += v
            dbl = !dbl
        }
        return sum % 10 == 0
    }

    fun detectCardBrand(raw: String): String {
        val d = raw.filter { it.isDigit() }
        return when {
            d.startsWith("34") || d.startsWith("37") -> "amex"
            d.startsWith("4") -> "visa"
            d.length >= 2 && (
                d.substring(0, 2) in setOf("51", "52", "53", "54", "55") ||
                    (d.length >= 4 && d.substring(0, 4).toIntOrNull()?.let { it in 2221..2720 } == true)
                ) -> "mastercard"
            d.startsWith("6011") || d.startsWith("65") || d.startsWith("644") -> "discover"
            d.startsWith("35") -> "jcb"
            d.startsWith("36") || d.startsWith("38") || d.startsWith("30") -> "diners"
            else -> "card"
        }
    }

    fun generatePassword(length: Int = 24, includeSymbols: Boolean = true): String {
        val base = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
        val pool = if (includeSymbols) "$base!@#\$%^&*-_=+?" else base
        val n = length.coerceIn(8, 128)
        val rnd = randomBytes(n)
        return buildString(n) {
            for (b in rnd) {
                append(pool[(b.toInt() and 0xFF) % pool.length])
            }
        }
    }

    fun extractRegistrableDomain(hostname: String): String {
        val h = hostname.trim().lowercase(Locale.US).trimEnd('.')
        if (h.isEmpty() || h == "localhost" || h.contains(':') || h.all { it.isDigit() || it == '.' }) {
            return h
        }
        val parts = h.split('.')
        if (parts.size <= 2) return h
        val lastTwo = "${parts[parts.size - 2]}.${parts.last()}"
        if (lastTwo in TWO_PART_TLDS && parts.size >= 3) {
            return "${parts[parts.size - 3]}.$lastTwo"
        }
        return lastTwo
    }

    fun extractAndroidAppDomain(raw: String): String? {
        val s = raw.trim()
        if (s.isEmpty()) return null
        val pkg = when {
            s.startsWith("androidapp://", ignoreCase = true) -> {
                s.substring("androidapp://".length)
                    .split('/', '?', '#', ' ', '\t')[0]
                    .lowercase(Locale.US)
                    .trimEnd('.')
            }
            !s.contains("://") && !s.contains('/') && !s.any { it.isWhitespace() } -> {
                val lower = s.lowercase(Locale.US).trimEnd('.')
                val parts = lower.split('.')
                if (parts.size >= 3 &&
                    parts[0] in REVERSE_DNS_ROOTS &&
                    parts.last() !in COMMON_WEB_TLDS &&
                    parts.all { it.matches(Regex("[a-z0-9_-]+")) }
                ) lower else ""
            }
            else -> ""
        }
        if (pkg.isEmpty()) return null
        val parts = pkg.split('.').filter { it.isNotEmpty() }
        if (parts.size < 2) return null
        if (parts.size >= 3 && parts[0].length == 2 && parts[1] in setOf("co", "org", "com")) {
            return "${parts[2]}.${parts[1]}.${parts[0]}"
        }
        return "${parts[1]}.${parts[0]}"
    }

    private fun splitCandidateUrls(raw: String): List<String> {
        if (raw.isBlank()) return emptyList()
        val out = mutableListOf<String>()
        for (part in raw.split(Regex("[\\r\\n,;]+"))) {
            val t = part.trim()
            if (t.isEmpty()) continue
            for (sub in t.split(Regex("\\s+(?=(?:https?|androidapp|ssh|git)://)", RegexOption.IGNORE_CASE))) {
                val clean = sub.trim()
                if (clean.isNotEmpty()) out.add(clean)
            }
        }
        return out
    }

    private fun extractHostFromCandidate(raw: String): String {
        val s = raw.trim()
        if (s.isEmpty()) return ""
        extractAndroidAppDomain(s)?.let { return it }
        if (Regex("^(javascript|data|file|about|mailto):", RegexOption.IGNORE_CASE).containsMatchIn(s)) return ""
        Regex("^[^@\\s:/]+@([a-z0-9.-]+\\.[a-z]{2,}):", RegexOption.IGNORE_CASE).find(s)?.let {
            return it.groupValues[1].lowercase(Locale.US).trimEnd('.')
        }
        return runCatching {
            val normalized = if (Regex("^[a-z][a-z0-9+.-]*://", RegexOption.IGNORE_CASE).containsMatchIn(s)) {
                s.replace(Regex("^(ssh|git|ftp|sftp)://", RegexOption.IGNORE_CASE), "https://")
            } else {
                "https://${s.trimStart('/')}"
            }
            val u = URI(normalized)
            val scheme = u.scheme?.lowercase(Locale.US) ?: "https"
            if (scheme != "http" && scheme != "https") "" else u.host?.lowercase(Locale.US)?.trimEnd('.').orEmpty()
        }.getOrDefault("")
    }

    private fun parsePageHost(pageOrDomain: String): String {
        val p = pageOrDomain.trim()
        if (p.isEmpty()) return ""
        return runCatching {
            val pageUri = URI(if (p.contains("://")) p else "https://$p")
            val scheme = pageUri.scheme?.lowercase(Locale.US) ?: "https"
            if (scheme != "http" && scheme != "https") "" else pageUri.host?.lowercase(Locale.US)?.trimEnd('.').orEmpty()
        }.getOrDefault("")
    }

    /** Strict eTLD+1 matching — blocks phishing subdomains like github.com.evil.com. */
    fun urlMatchesOrigin(storedUrl: String, pageOrDomain: String): Boolean {
        if (storedUrl.isBlank() || pageOrDomain.isBlank()) return false
        val pageHost = parsePageHost(pageOrDomain)
        if (pageHost.isEmpty()) return false
        val pageReg = extractRegistrableDomain(pageHost)
        for (tok in splitCandidateUrls(storedUrl)) {
            val candHost = extractHostFromCandidate(tok)
            if (candHost.isEmpty()) continue
            if (pageHost == candHost) return true
            val candReg = extractRegistrableDomain(candHost)
            if (pageReg.isNotEmpty() && candReg.isNotEmpty() && pageReg == candReg) return true
        }
        return false
    }

    /** Matches an Android app package name (e.g. com.github.android) against a stored domain or androidapp:// URI. */
    fun packageMatchesDomain(storedUrl: String, packageName: String): Boolean {
        val pkg = packageName.trim().lowercase(Locale.US)
        if (pkg.isEmpty() || storedUrl.isBlank()) return false
        for (tok in splitCandidateUrls(storedUrl)) {
            val clean = tok.lowercase(Locale.US).removePrefix("androidapp://").substringBefore('/').trimEnd('.')
            if (clean == pkg) return true
            val host = extractHostFromCandidate(tok)
            if (host.isEmpty()) continue
            val reg = extractRegistrableDomain(host)
            val label = reg.substringBefore('.')
            if (label.length >= 3 && pkg.split('.').any { it == label }) return true
        }
        return false
    }

    /**
     * Matches a login item against a web domain using primary url, extra urls,
     * androidapp:// reverse-DNS mapping, or (only when unbound to another site) title match.
     * Returns 2 for URL match, 1 for title match, 0 for no match.
     */
    fun matchLoginForWebDomain(title: String, url: String, extraUrls: List<String>, webDomain: String): Int {
        val pageHost = parsePageHost(webDomain)
        if (pageHost.isEmpty()) return 0
        val allUrls = buildList {
            if (url.isNotBlank()) add(url)
            addAll(extraUrls.filter { it.isNotBlank() })
        }
        var hasBoundHost = false
        for (u in allUrls) {
            if (urlMatchesOrigin(u, pageHost)) return 2
            if (splitCandidateUrls(u).any { extractHostFromCandidate(it).isNotEmpty() }) {
                hasBoundHost = true
            }
        }
        val t = title.trim()
        if (!hasBoundHost && t.isNotEmpty()) {
            if (!t.any { it.isWhitespace() } && t.contains('.') && urlMatchesOrigin(t, pageHost)) {
                return 2
            }
            val brand = extractRegistrableDomain(pageHost).substringBefore('.')
            if (brand.length >= 3 && brand !in GENERIC_TITLE_LABELS) {
                val titleNorm = t.lowercase(Locale.US).replace(Regex("[^a-z0-9]+"), " ").trim()
                val titleCompact = t.lowercase(Locale.US).replace(Regex("[^a-z0-9]+"), "")
                val firstWord = titleNorm.substringBefore(' ')
                if (titleNorm == brand || titleCompact == brand || firstWord == brand) return 1
            }
        }
        return 0
    }

    /** Matches a login item against an Android app package name (e.g. com.github.android). */
    fun matchLoginForPackage(title: String, url: String, extraUrls: List<String>, packageName: String): Int {
        val pkg = packageName.trim().lowercase(Locale.US)
        if (pkg.isEmpty()) return 0
        val allUrls = buildList {
            if (url.isNotBlank()) add(url)
            addAll(extraUrls.filter { it.isNotBlank() })
        }
        var hasBoundHost = false
        for (u in allUrls) {
            if (packageMatchesDomain(u, pkg)) return 2
            if (splitCandidateUrls(u).any { extractHostFromCandidate(it).isNotEmpty() }) {
                hasBoundHost = true
            }
        }
        val reversedDomain = extractAndroidAppDomain("androidapp://$pkg") ?: return 0
        if (!hasBoundHost && title.isNotBlank()) {
            return matchLoginForWebDomain(title, "", emptyList(), reversedDomain)
        }
        return 0
    }
}
