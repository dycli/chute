package `is`.su.chute

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.charset.StandardCharsets

class VaultCryptoTest {

    @Test
    fun pbkdf2AndAesGcm_roundtripAndTamperRejection() {
        val salt = VaultCrypto.randomBytes(16)
        val mk = VaultCrypto.deriveMasterKey("correct-horse-battery-staple", salt, iterations = 10_000)
        assertEquals(32, mk.size)

        val aad = "v_personal:vi_123".toByteArray(StandardCharsets.UTF_8)
        val plain = """{"title":"GitHub","password":"super-secret"}""".toByteArray(StandardCharsets.UTF_8)
        val (nonce, ct) = VaultCrypto.aesGcmEncrypt(mk, aad, plain)
        assertEquals(12, nonce.size)

        val opened = VaultCrypto.aesGcmDecrypt(mk, nonce, aad, ct)
        assertArrayEquals(plain, opened)

        // Wrong AAD must fail AEAD authentication.
        assertThrows(Exception::class.java) {
            VaultCrypto.aesGcmDecrypt(mk, nonce, "v_personal:vi_999".toByteArray(StandardCharsets.UTF_8), ct)
        }

        // Wrong password must fail AEAD authentication.
        val wrongMk = VaultCrypto.deriveMasterKey("wrong-password", salt, iterations = 10_000)
        assertThrows(Exception::class.java) {
            VaultCrypto.aesGcmDecrypt(wrongMk, nonce, aad, ct)
        }
    }

    @Test
    fun ecdhP256Envelope_sealOpenAndWrongKeyRejection() {
        val (alicePub, alicePriv) = VaultCrypto.generateP256KeyPair()
        val (_, bobPriv) = VaultCrypto.generateP256KeyPair()

        val secret = """{"STRIPE_SECRET_KEY":"sk_live_chute_test"}""".toByteArray(StandardCharsets.UTF_8)
        val env = VaultCrypto.ecdhSealToPublicKey(alicePub, secret)
        assertEquals(VaultCrypto.ECDH_ALG, env.alg)

        val opened = VaultCrypto.ecdhOpenWithPrivateKey(alicePriv, env)
        assertArrayEquals(secret, opened)

        // Different recipient private key must fail to unwrap.
        assertThrows(Exception::class.java) {
            VaultCrypto.ecdhOpenWithPrivateKey(bobPriv, env)
        }
    }

    @Test
    fun totp_rfc6238TestVectorAndOtpauthUri() {
        // RFC 6238 Appendix B: SHA-1 secret "12345678901234567890" (Base32: GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ)
        // at unix time 59s -> 6-digit TOTP is 287082 (matches Rust src/vault.rs test).
        val code = VaultCrypto.computeTotp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", unixSecs = 59L)
        assertNotNull(code)
        assertEquals("287082", code!!.raw)
        assertEquals("287 082", code.formatted)
        assertEquals(1, code.remainingSec)

        val fromUri = VaultCrypto.computeTotp(
            "otpauth://totp/GitHub:dylan?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=GitHub",
            unixSecs = 59L,
        )
        assertNotNull(fromUri)
        assertEquals("287082", fromUri!!.raw)
    }

    @Test
    fun luhnAndCardBrandDetection() {
        assertTrue(VaultCrypto.validateLuhn("3782 822463 10005"))
        assertEquals("amex", VaultCrypto.detectCardBrand("3782 822463 10005"))

        assertTrue(VaultCrypto.validateLuhn("4111 1111 1111 1111"))
        assertEquals("visa", VaultCrypto.detectCardBrand("4111 1111 1111 1111"))

        assertFalse(VaultCrypto.validateLuhn("4111 1111 1111 1112"))
        assertFalse(VaultCrypto.validateLuhn("12345"))
    }

    @Test
    fun strictOriginAndPackageMatching_blocksPhishingSubdomains() {
        assertTrue(VaultCrypto.urlMatchesOrigin("https://github.com/login", "github.com"))
        assertTrue(VaultCrypto.urlMatchesOrigin("https://github.com", "https://gist.github.com/new"))
        assertFalse(VaultCrypto.urlMatchesOrigin("https://github.com", "https://github.com.evil.com/login"))
        assertFalse(VaultCrypto.urlMatchesOrigin("https://github.com", "https://evil-github.com/login"))
        assertFalse(VaultCrypto.urlMatchesOrigin("https://bank.co.uk", "https://other.co.uk"))
        assertTrue(VaultCrypto.urlMatchesOrigin("https://bank.co.uk", "https://login.bank.co.uk"))
        assertFalse(VaultCrypto.urlMatchesOrigin("https://github.com", "javascript:alert(1)"))

        assertTrue(VaultCrypto.packageMatchesDomain("https://github.com", "com.github.android"))
        assertTrue(VaultCrypto.packageMatchesDomain("androidapp://com.github.android", "com.github.android"))
        assertFalse(VaultCrypto.packageMatchesDomain("https://github.com", "com.evil.app"))

        // Reverse-DNS Android packages, multi-URLs, and unbound title matching
        assertTrue(VaultCrypto.urlMatchesOrigin("androidapp://com.github.android", "github.com"))
        assertTrue(VaultCrypto.urlMatchesOrigin("com.github.android", "github.com"))
        assertTrue(VaultCrypto.urlMatchesOrigin("com.openai.chatgpt", "chatgpt.openai.com"))
        assertFalse(VaultCrypto.urlMatchesOrigin("androidapp://com.evil.github", "github.com"))
        assertTrue(VaultCrypto.urlMatchesOrigin("https://gist.github.com, https://api.github.com", "github.com"))
        assertEquals(2, VaultCrypto.matchLoginForWebDomain("GitHub", "https://github.com/login", emptyList(), "github.com"))
        assertEquals(2, VaultCrypto.matchLoginForWebDomain("Work", "https://example.org", listOf("https://github.com"), "github.com"))
        assertEquals(1, VaultCrypto.matchLoginForWebDomain("GitHub Work", "", emptyList(), "github.com"))
        assertEquals(0, VaultCrypto.matchLoginForWebDomain("GitHub", "https://gitlab.com", emptyList(), "github.com"))
        assertEquals(0, VaultCrypto.matchLoginForWebDomain("GitHub", "", emptyList(), "github.com.evil.com"))
        assertEquals(2, VaultCrypto.matchLoginForPackage("GitHub", "https://github.com", emptyList(), "com.github.android"))
        assertEquals(1, VaultCrypto.matchLoginForPackage("GitHub", "", emptyList(), "com.github.android"))
    }

    @Test
    fun webAuthnPasskey_createSignAndVerify_nativeAndPrivilegedBrowser() {
        val challenge1 = VaultCrypto.b64UrlEnc(VaultCrypto.randomBytes(32))
        val userHandle = VaultCrypto.b64UrlEnc("dylan-42".toByteArray(StandardCharsets.UTF_8))

        val created = VaultCrypto.createPasskeyCredential(
            origin = "https://github.com",
            rpId = "github.com",
            challengeB64Url = challenge1,
            userName = "ddcleary1",
            userDisplayName = "Dylan",
            userHandleB64Url = userHandle,
        )
        assertEquals("github.com", created.vaultPayload.getString("rp_id"))
        val credId = created.vaultPayload.getString("credential_id")
        val privJwk = created.vaultPayload.getString("private_jwk")
        val pubSpkiBytes = VaultCrypto.b64Dec(created.vaultPayload.getString("public_spki"))
        val pubKey = java.security.KeyFactory.getInstance("EC")
            .generatePublic(java.security.spec.X509EncodedKeySpec(pubSpkiBytes))

        // 1) Native origin assertion (clientDataHash == null)
        val challenge2 = VaultCrypto.b64UrlEnc(VaultCrypto.randomBytes(32))
        val assertJson = VaultCrypto.signPasskeyAssertion(
            origin = "https://github.com",
            rpId = "github.com",
            challengeB64Url = challenge2,
            credentialIdB64Url = credId,
            privateKeyRaw = privJwk,
            userHandleB64Url = userHandle,
        )
        val assertObj = org.json.JSONObject(assertJson).getJSONObject("response")
        val authData = VaultCrypto.b64UrlDec(assertObj.getString("authenticatorData"))
        val clientData = VaultCrypto.b64UrlDec(assertObj.getString("clientDataJSON"))
        val sig = VaultCrypto.b64UrlDec(assertObj.getString("signature"))
        val ver = java.security.Signature.getInstance("SHA256withECDSA").apply {
            initVerify(pubKey)
            update(authData)
            update(VaultCrypto.sha256(clientData))
        }
        assertTrue("Native WebAuthn assertion must verify under JCA", ver.verify(sig))

        // 2) Privileged browser assertion (browser-supplied clientDataHash != null)
        val browserClientDataHash = VaultCrypto.sha256("{\"type\":\"webauthn.get\",\"challenge\":\"abc\"}".toByteArray())
        val browserAssertJson = VaultCrypto.signPasskeyAssertion(
            origin = "https://github.com",
            rpId = "github.com",
            challengeB64Url = "abc",
            credentialIdB64Url = credId,
            privateKeyRaw = privJwk,
            userHandleB64Url = userHandle,
            clientDataHash = browserClientDataHash,
        )
        val bResp = org.json.JSONObject(browserAssertJson).getJSONObject("response")
        val bVer = java.security.Signature.getInstance("SHA256withECDSA").apply {
            initVerify(pubKey)
            update(VaultCrypto.b64UrlDec(bResp.getString("authenticatorData")))
            update(browserClientDataHash)
        }
        assertTrue("Privileged browser WebAuthn assertion must verify against clientDataHash", bVer.verify(VaultCrypto.b64UrlDec(bResp.getString("signature"))))

        // 3) KeePassXC PKCS#8 PEM passkey signing
        val (pemPubSpki, pemPrivDer) = VaultCrypto.generateP256KeyPair()
        val pemStr = "-----BEGIN PRIVATE KEY-----\n${VaultCrypto.b64Enc(pemPrivDer)}\n-----END PRIVATE KEY-----"
        val pemAssert = VaultCrypto.signPasskeyAssertion(
            origin = "android:apk-key-hash:abc123",
            rpId = "github.com",
            challengeB64Url = challenge2,
            credentialIdB64Url = "kp_cred_1",
            privateKeyRaw = pemStr,
            androidPackageName = "com.github.android",
        )
        val pResp = org.json.JSONObject(pemAssert).getJSONObject("response")
        val pemPub = java.security.KeyFactory.getInstance("EC")
            .generatePublic(java.security.spec.X509EncodedKeySpec(VaultCrypto.b64Dec(pemPubSpki)))
        val pVer = java.security.Signature.getInstance("SHA256withECDSA").apply {
            initVerify(pemPub)
            update(VaultCrypto.b64UrlDec(pResp.getString("authenticatorData")))
            update(VaultCrypto.sha256(VaultCrypto.b64UrlDec(pResp.getString("clientDataJSON"))))
        }
        assertTrue("KeePassXC PKCS#8 PEM passkey must verify", pVer.verify(VaultCrypto.b64UrlDec(pResp.getString("signature"))))

        // 4) Phishing RP ID rejection
        assertFalse(VaultCrypto.rpIdMatchesOrigin("github.com", "https://github.com.evil.com"))
        assertFalse(VaultCrypto.rpIdMatchesOrigin("com", "https://github.com"))
        assertThrows(IllegalArgumentException::class.java) {
            VaultCrypto.signPasskeyAssertion(
                origin = "https://github.com.evil.com",
                rpId = "github.com",
                challengeB64Url = challenge2,
                credentialIdB64Url = credId,
                privateKeyRaw = privJwk,
            )
        }
    }
}
