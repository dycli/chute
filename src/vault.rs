//! Chute Vault: True client-side Zero-Knowledge E2EE password, credit card,
//! API key, passkey, and SSH key manager + 1Password/Anomaly-style JIT
//! multi-device agent secret approvals & single-file encrypted backups.
//!
//! Cryptographic contract (100% WebCrypto `crypto.subtle` + RustCrypto interoperable):
//! - Master Key: PBKDF2-HMAC-SHA256 (600,000 iterations, 16-byte salt) -> 32-byte AES-256-GCM key.
//! - Item encryption: AES-256-GCM (12-byte CSPRNG nonce, AAD = `vault_id:item_id`).
//! - Key wrapping (shared family vaults & ephemeral agent approval sealing):
//!   ECDH P-256 -> HKDF-SHA256(salt = ephemeral SPKI DER, info = "chute-vault-wrap-v1") -> AES-256-GCM.
//! - Server is strictly blind to plaintext: Water NEVER holds a master key, vault key, or raw secret.

use crate::crypto::random_token;
use crate::store::{Store, unix_now};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::ecdh::EphemeralSecret;
use p256::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use p256::{PublicKey, SecretKey};
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use rand::rngs::OsRng;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

pub const DEFAULT_PBKDF2_ITERS: u32 = 600_000;
pub const MIN_PBKDF2_ITERS: u32 = 100_000;
pub const MAX_PBKDF2_ITERS: u32 = 5_000_000;
const WRAP_HKDF_INFO: &[u8] = b"chute-vault-wrap-v1";
const BACKUP_MAGIC: &str = "chute-vault-backup-v1";

// ============================================================================
// CRYPTO PRIMITIVES (CLIENT-SIDE — INTEROPERABLE WITH WEBCRYPTO)
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EcdhWrappedEnvelope {
    pub alg: String,   // "ecdh-p256-hkdf-aes256gcm"
    pub epk: String,   // base64 SPKI DER of ephemeral P-256 public key
    pub nonce: String, // base64 12-byte AES-GCM nonce
    pub ct: String,    // base64 AES-GCM ciphertext + tag
}

/// Derives a 32-byte Master Key from `password` and `salt` via PBKDF2-HMAC-SHA256.
pub fn derive_master_key(password: &str, salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, &mut out);
    out
}

/// Encrypts `plaintext` with `key` (AES-256-GCM) and `aad`. Returns `(nonce_12, ciphertext)`.
pub fn aes_gcm_encrypt(
    key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; 12], Vec<u8>)> {
    let cipher = Aes256Gcm::new_from_slice(key).context("invalid AES-256 key")?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("AES-256-GCM encrypt failed"))?;
    Ok((nonce_bytes, ct))
}

/// Decrypts `ciphertext` with `key`, 12-byte `nonce`, and `aad`.
pub fn aes_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    if nonce.len() != 12 {
        bail!("invalid AES-GCM nonce length {}", nonce.len());
    }
    let cipher = Aes256Gcm::new_from_slice(key).context("invalid AES-256 key")?;
    cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| anyhow::anyhow!("AES-256-GCM decrypt failed (wrong key or tampered data)"))
}

/// Generates a new NIST P-256 keypair. Returns `(public_spki_b64, private_pkcs8_der)`.
pub fn generate_p256_keypair() -> Result<(String, Vec<u8>)> {
    let sk = SecretKey::random(&mut OsRng);
    let pk = sk.public_key();
    let spki = pk
        .to_public_key_der()
        .map_err(|e| anyhow::anyhow!("encoding P-256 SPKI: {e}"))?;
    let pkcs8 = sk
        .to_pkcs8_der()
        .map_err(|e| anyhow::anyhow!("encoding P-256 PKCS8: {e}"))?;
    Ok((B64.encode(spki.as_bytes()), pkcs8.as_bytes().to_vec()))
}

/// Seals `plaintext` directly to a recipient's P-256 SPKI public key (Base64 DER)
/// using ephemeral ECDH + HKDF-SHA256 + AES-256-GCM (matches browser WebCrypto byte-for-byte).
pub fn ecdh_seal_to_public_key(
    recipient_spki_b64: &str,
    plaintext: &[u8],
) -> Result<EcdhWrappedEnvelope> {
    let spki_der = B64
        .decode(recipient_spki_b64.trim())
        .context("decoding recipient SPKI base64")?;
    let recipient_pk = PublicKey::from_public_key_der(&spki_der)
        .map_err(|e| anyhow::anyhow!("parsing recipient P-256 SPKI: {e}"))?;

    let eph_sk = EphemeralSecret::random(&mut OsRng);
    let eph_pk = eph_sk.public_key();
    let eph_spki = eph_pk
        .to_public_key_der()
        .map_err(|e| anyhow::anyhow!("encoding ephemeral SPKI: {e}"))?;

    let shared = eph_sk.diffie_hellman(&recipient_pk);
    let hk = Hkdf::<Sha256>::new(Some(eph_spki.as_bytes()), shared.raw_secret_bytes());
    let mut wrap_key = Zeroizing::new([0u8; 32]);
    hk.expand(WRAP_HKDF_INFO, &mut *wrap_key)
        .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?;

    let (nonce, ct) = aes_gcm_encrypt(&wrap_key, eph_spki.as_bytes(), plaintext)?;
    Ok(EcdhWrappedEnvelope {
        alg: "ecdh-p256-hkdf-aes256gcm".to_owned(),
        epk: B64.encode(eph_spki.as_bytes()),
        nonce: B64.encode(nonce),
        ct: B64.encode(ct),
    })
}

/// Opens an [`EcdhWrappedEnvelope`] using the recipient's P-256 PKCS#8 private key DER bytes.
pub fn ecdh_open_with_private_key(
    private_pkcs8_der: &[u8],
    env: &EcdhWrappedEnvelope,
) -> Result<Vec<u8>> {
    if env.alg != "ecdh-p256-hkdf-aes256gcm" {
        bail!("unsupported envelope algorithm '{}'", env.alg);
    }
    let sk = SecretKey::from_pkcs8_der(private_pkcs8_der)
        .map_err(|e| anyhow::anyhow!("parsing P-256 PKCS8 private key: {e}"))?;
    let epk_der = B64.decode(&env.epk).context("decoding ephemeral SPKI")?;
    let epk = PublicKey::from_public_key_der(&epk_der)
        .map_err(|e| anyhow::anyhow!("parsing ephemeral SPKI: {e}"))?;
    let nonce = B64.decode(&env.nonce).context("decoding nonce")?;
    let ct = B64.decode(&env.ct).context("decoding ciphertext")?;

    let shared = p256::ecdh::diffie_hellman(sk.to_nonzero_scalar(), epk.as_affine());
    let hk = Hkdf::<Sha256>::new(Some(&epk_der), shared.raw_secret_bytes());
    let mut wrap_key = Zeroizing::new([0u8; 32]);
    hk.expand(WRAP_HKDF_INFO, &mut *wrap_key)
        .map_err(|_| anyhow::anyhow!("HKDF expand failed"))?;

    aes_gcm_decrypt(&wrap_key, &nonce, &epk_der, &ct)
}

/// Generates a 256-bit printable Recovery Key (`CHUTE-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`).
pub fn generate_recovery_key() -> ([u8; 32], String) {
    let mut raw = [0u8; 32];
    OsRng.fill_bytes(&mut raw);
    let b32 = data_encoding::BASE32_NOPAD.encode(&raw);
    let grouped: Vec<&str> = b32
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect();
    (raw, format!("CHUTE-{}", grouped.join("-")))
}

/// Parses a printable `CHUTE-XXXX-...` recovery key back to its 32-byte key.
pub fn parse_recovery_key(formatted: &str) -> Result<[u8; 32]> {
    let stripped: String = formatted
        .trim()
        .trim_start_matches("CHUTE-")
        .chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    let bytes = data_encoding::BASE32_NOPAD
        .decode(stripped.as_bytes())
        .context("invalid recovery key encoding")?;
    if bytes.len() != 32 {
        bail!(
            "invalid recovery key length ({} bytes, expected 32)",
            bytes.len()
        );
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Computes an RFC 6238 TOTP code (default 6 digits, 30-second step, HMAC-SHA1).
/// Returns `(code_string, seconds_remaining)`.
pub fn compute_totp(
    secret_b32: &str,
    unix_secs: i64,
    digits: u32,
    period: u64,
) -> Result<(String, u64)> {
    let clean: String = secret_b32
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if clean.is_empty() {
        bail!("empty TOTP secret");
    }
    let key = data_encoding::BASE32_NOPAD
        .decode(clean.as_bytes())
        .context("invalid Base32 TOTP secret")?;
    let step = period.max(1);
    let counter = (unix_secs.max(0) as u64) / step;
    let remaining = step - ((unix_secs.max(0) as u64) % step);

    // RFC 6238 uses HMAC-SHA1 by default for universal authenticator compatibility.
    let hash = hmac_sha1(&key, &counter.to_be_bytes());
    let offset = (hash[19] & 0x0f) as usize;
    let bin = ((hash[offset] as u32 & 0x7f) << 24)
        | ((hash[offset + 1] as u32) << 16)
        | ((hash[offset + 2] as u32) << 8)
        | (hash[offset + 3] as u32);
    let d = digits.clamp(6, 8);
    let modulo = 10u32.pow(d);
    let code = format!("{:0width$}", bin % modulo, width = d as usize);
    Ok((code, remaining))
}

/// Minimal RFC 2104 HMAC-SHA1 for RFC 6238 TOTP without adding another crate dependency.
fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut k = Zeroizing::new([0u8; 64]);
    if key.len() > 64 {
        let h = sha1_digest(key);
        k[..20].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Zeroizing::new([0x36u8; 64]);
    let mut opad = Zeroizing::new([0x5cu8; 64]);
    for i in 0..64 {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Zeroizing::new(Vec::with_capacity(64 + msg.len()));
    inner.extend_from_slice(&*ipad);
    inner.extend_from_slice(msg);
    let inner_hash = sha1_digest(&inner);

    let mut outer = Zeroizing::new(Vec::with_capacity(64 + 20));
    outer.extend_from_slice(&*opad);
    outer.extend_from_slice(&inner_hash);
    sha1_digest(&outer)
}

fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xEFCDAB89;
    let mut h2: u32 = 0x98BADCFE;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xC3D2E1F0;

    let bit_len = (data.len() as u64) * 8;
    let mut padded = data.to_vec();
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }
    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Validates a credit card number using the Luhn checksum algorithm.
pub fn validate_luhn(raw: &str) -> bool {
    let digits: Vec<u32> = raw
        .chars()
        .filter(|c| c.is_ascii_digit())
        .filter_map(|c| c.to_digit(10))
        .collect();
    if digits.len() < 12 || digits.len() > 19 {
        return false;
    }
    let mut sum = 0u32;
    let mut dbl = false;
    for &d in digits.iter().rev() {
        let mut v = d;
        if dbl {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        dbl = !dbl;
    }
    sum.is_multiple_of(10)
}

/// Detects card network from IIN prefix (Amex, Visa, Mastercard, Discover, JCB, Diners).
pub fn detect_card_brand(raw: &str) -> &'static str {
    let d: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if d.starts_with("34") || d.starts_with("37") {
        "amex"
    } else if d.starts_with('4') {
        "visa"
    } else if d.len() >= 2
        && (matches!(&d[..2], "51" | "52" | "53" | "54" | "55")
            || (d.len() >= 4
                && d[..4]
                    .parse::<u32>()
                    .is_ok_and(|n| (2221..=2720).contains(&n))))
    {
        "mastercard"
    } else if d.starts_with("6011") || d.starts_with("65") || d.starts_with("644") {
        "discover"
    } else if d.starts_with("35") {
        "jcb"
    } else if d.starts_with("36") || d.starts_with("38") || d.starts_with("30") {
        "diners"
    } else {
        "card"
    }
}

/// Generates a strong random password with guaranteed character class diversity.
pub fn generate_password(length: usize, include_symbols: bool) -> String {
    let len = length.clamp(8, 128);
    let lower = b"abcdefghijkmnopqrstuvwxyz";
    let upper = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    let digits = b"23456789";
    let symbols = b"!@#$%^&*-_=+?";
    let mut pool = Vec::new();
    pool.extend_from_slice(lower);
    pool.extend_from_slice(upper);
    pool.extend_from_slice(digits);
    if include_symbols {
        pool.extend_from_slice(symbols);
    }
    let mut out = Vec::with_capacity(len);
    let mut rnd = [0u8; 256];
    OsRng.fill_bytes(&mut rnd);
    for &b in rnd.iter().take(len) {
        out.push(pool[(b as usize) % pool.len()]);
    }
    String::from_utf8(out).unwrap_or_default()
}

/// Single-file portable encrypted backup bundle (KeePass-style disaster recovery).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SingleFileBackup {
    pub format: String, // "chute-vault-backup-v1"
    pub kdf_iters: u32,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
    pub created_at: i64,
}

pub fn seal_single_file_backup(
    passphrase: &str,
    plaintext_json: &[u8],
) -> Result<SingleFileBackup> {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let key = Zeroizing::new(derive_master_key(passphrase, &salt, DEFAULT_PBKDF2_ITERS));
    let (nonce, ct) = aes_gcm_encrypt(&key, BACKUP_MAGIC.as_bytes(), plaintext_json)?;
    Ok(SingleFileBackup {
        format: BACKUP_MAGIC.to_owned(),
        kdf_iters: DEFAULT_PBKDF2_ITERS,
        salt: B64.encode(salt),
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(ct),
        created_at: unix_now(),
    })
}

pub fn open_single_file_backup(passphrase: &str, backup: &SingleFileBackup) -> Result<Vec<u8>> {
    if backup.format != BACKUP_MAGIC {
        bail!("unsupported backup format '{}'", backup.format);
    }
    if backup.kdf_iters < MIN_PBKDF2_ITERS || backup.kdf_iters > MAX_PBKDF2_ITERS {
        bail!(
            "backup kdf_iters {} out of allowed range {}..={}",
            backup.kdf_iters,
            MIN_PBKDF2_ITERS,
            MAX_PBKDF2_ITERS
        );
    }
    let salt = B64.decode(&backup.salt).context("decoding backup salt")?;
    let nonce = B64.decode(&backup.nonce).context("decoding backup nonce")?;
    let ct = B64
        .decode(&backup.ciphertext)
        .context("decoding backup ciphertext")?;
    let key = Zeroizing::new(derive_master_key(passphrase, &salt, backup.kdf_iters));
    aes_gcm_decrypt(&key, &nonce, BACKUP_MAGIC.as_bytes(), &ct)
}

/// Computes a HMAC-SHA256 verification tag (useful for key-check or tamper proofs).
pub fn hmac_sha256_hex(key: &[u8], msg: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC key");
    mac.update(msg);
    hex::encode(mac.finalize().into_bytes())
}

// ============================================================================
// BLIND SERVER STORAGE RECORDS & SCHEMA
// ============================================================================

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultProfile {
    pub user_id: i64,
    pub kdf_alg: String,
    pub kdf_iters: u32,
    pub salt_b64: String,
    pub public_key_spki: String,
    pub enc_private_key: String,
    pub enc_private_nonce: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_wrapped_mk: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recovery_nonce: Option<String>,
    pub key_check_ct: String,
    pub key_check_nonce: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultMemberRecord {
    pub user_id: i64,
    pub handle: String,
    pub display_name: String,
    pub role: String,
    pub wrapped_key: String,
    pub added_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultSummary {
    pub id: String,
    pub name: String,
    pub kind: String, // "personal" | "shared"
    pub owner_id: i64,
    pub my_role: String,
    pub my_wrapped_key: String,
    pub created_at: i64,
    pub members: Vec<VaultMemberRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultItemEnvelope {
    pub id: String,
    pub vault_id: String,
    pub kind: String, // "login" | "card" | "api_key" | "passkey" | "ssh_key" | "note" | "identity"
    pub agent_policy: String, // "never" | "approve" | "inject_only"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent_label: Option<String>,
    #[serde(default)]
    pub agent_env_keys: Vec<String>,
    pub ciphertext: String, // base64 AES-256-GCM ciphertext
    pub nonce: String,      // base64 12-byte nonce
    pub rev: i64,
    pub updated_at: i64,
    pub updated_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentSecretRef {
    pub item_id: String,
    pub vault_id: String,
    pub vault_name: String,
    pub kind: String,
    pub label: String,
    pub policy: String,
    pub env_keys: Vec<String>,
    pub reference: String, // e.g. "chute://Personal/Stripe"
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultApprovalRecord {
    pub id: String,
    pub user_id: i64,
    pub vault_id: String,
    pub item_id: String,
    pub item_label: String,
    pub requester_device: String,
    pub requester_agent: String,
    pub mode: String, // "inject_only" | "reveal_once"
    pub fields: Vec<String>,
    pub reason: String,
    pub ephemeral_pubkey_spki: String,
    pub status: String, // "pending" | "approved" | "denied" | "expired"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sealed_response: Option<EcdhWrappedEnvelope>,
    pub created_at: i64,
    pub expires_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultAuditEntry {
    pub id: i64,
    pub user_id: i64,
    pub event_type: String,
    pub vault_id: String,
    pub item_id: String,
    pub actor: String,
    pub detail: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UpsertVaultItemInput {
    pub id: Option<String>,
    pub kind: String,
    pub agent_policy: Option<String>,
    pub agent_label: Option<String>,
    pub agent_env_keys: Option<Vec<String>>,
    pub ciphertext: String,
    pub nonce: String,
    pub expected_rev: Option<i64>,
    pub device: Option<String>,
}

#[derive(Debug, Clone)]
pub enum VaultUpsertOutcome {
    Committed(VaultItemEnvelope),
    Conflict(VaultItemEnvelope),
}

pub fn init_vault_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS vault_profiles (
            user_id             INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
            kdf_alg             TEXT NOT NULL DEFAULT 'pbkdf2-sha256',
            kdf_iters           INTEGER NOT NULL DEFAULT 600000,
            salt_b64            TEXT NOT NULL,
            public_key_spki     TEXT NOT NULL,
            enc_private_key     TEXT NOT NULL,
            enc_private_nonce   TEXT NOT NULL,
            recovery_wrapped_mk TEXT,
            recovery_nonce      TEXT,
            key_check_ct        TEXT NOT NULL,
            key_check_nonce     TEXT NOT NULL,
            created_at          INTEGER NOT NULL,
            updated_at          INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS vaults (
            id         TEXT PRIMARY KEY,
            name       TEXT NOT NULL,
            kind       TEXT NOT NULL DEFAULT 'personal',
            owner_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS vault_members (
            vault_id    TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
            user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            role        TEXT NOT NULL DEFAULT 'owner',
            wrapped_key TEXT NOT NULL,
            added_at    INTEGER NOT NULL,
            PRIMARY KEY (vault_id, user_id)
        );
        CREATE INDEX IF NOT EXISTS idx_vault_members_user ON vault_members(user_id);

        CREATE TABLE IF NOT EXISTS vault_items (
            id             TEXT PRIMARY KEY,
            vault_id       TEXT NOT NULL REFERENCES vaults(id) ON DELETE CASCADE,
            kind           TEXT NOT NULL,
            agent_policy   TEXT NOT NULL DEFAULT 'never',
            agent_label    TEXT,
            agent_env_keys TEXT NOT NULL DEFAULT '[]',
            ciphertext     TEXT NOT NULL,
            nonce          TEXT NOT NULL,
            rev            INTEGER NOT NULL,
            updated_at     INTEGER NOT NULL,
            updated_by     TEXT NOT NULL,
            deleted_at     INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_vault_items_vault_rev ON vault_items(vault_id, rev);

        CREATE TABLE IF NOT EXISTS vault_approvals (
            id                    TEXT PRIMARY KEY,
            user_id               INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            vault_id              TEXT NOT NULL,
            item_id               TEXT NOT NULL,
            item_label            TEXT NOT NULL,
            requester_device      TEXT NOT NULL,
            requester_agent       TEXT NOT NULL,
            mode                  TEXT NOT NULL DEFAULT 'inject_only',
            fields_json           TEXT NOT NULL DEFAULT '[]',
            reason                TEXT NOT NULL,
            ephemeral_pubkey_spki TEXT NOT NULL,
            status                TEXT NOT NULL DEFAULT 'pending',
            sealed_response       TEXT,
            created_at            INTEGER NOT NULL,
            expires_at            INTEGER NOT NULL,
            resolved_at           INTEGER,
            resolved_by           TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_vault_approvals_user_status ON vault_approvals(user_id, status);

        CREATE TABLE IF NOT EXISTS vault_audit (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id    INTEGER NOT NULL,
            event_type TEXT NOT NULL,
            vault_id   TEXT NOT NULL,
            item_id    TEXT NOT NULL,
            actor      TEXT NOT NULL,
            detail     TEXT NOT NULL,
            created_at INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_vault_audit_user ON vault_audit(user_id, created_at DESC);
        ",
    )?;
    Ok(())
}

fn next_vault_rev(tx: &rusqlite::Transaction<'_>) -> Result<i64> {
    tx.execute(
        "UPDATE drive_meta SET value = value + 1 WHERE key = 'latest_rev'",
        [],
    )?;
    let rev: i64 = tx.query_row(
        "SELECT value FROM drive_meta WHERE key = 'latest_rev'",
        [],
        |r| r.get(0),
    )?;
    Ok(rev)
}

fn row_to_vault_item(r: &rusqlite::Row<'_>) -> rusqlite::Result<VaultItemEnvelope> {
    let env_raw: String = r.get(5)?;
    let agent_env_keys: Vec<String> = serde_json::from_str(&env_raw).unwrap_or_default();
    Ok(VaultItemEnvelope {
        id: r.get(0)?,
        vault_id: r.get(1)?,
        kind: r.get(2)?,
        agent_policy: r.get(3)?,
        agent_label: r.get(4)?,
        agent_env_keys,
        ciphertext: r.get(6)?,
        nonce: r.get(7)?,
        rev: r.get(8)?,
        updated_at: r.get(9)?,
        updated_by: r.get(10)?,
        deleted_at: r.get(11)?,
    })
}

fn row_to_approval(r: &rusqlite::Row<'_>) -> rusqlite::Result<VaultApprovalRecord> {
    let fields_raw: String = r.get(8)?;
    let fields: Vec<String> = serde_json::from_str(&fields_raw).unwrap_or_default();
    let sealed_raw: Option<String> = r.get(12)?;
    let sealed_response: Option<EcdhWrappedEnvelope> = sealed_raw
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok());
    Ok(VaultApprovalRecord {
        id: r.get(0)?,
        user_id: r.get(1)?,
        vault_id: r.get(2)?,
        item_id: r.get(3)?,
        item_label: r.get(4)?,
        requester_device: r.get(5)?,
        requester_agent: r.get(6)?,
        mode: r.get(7)?,
        fields,
        reason: r.get(9)?,
        ephemeral_pubkey_spki: r.get(10)?,
        status: r.get(11)?,
        sealed_response,
        created_at: r.get(13)?,
        expires_at: r.get(14)?,
        resolved_at: r.get(15)?,
        resolved_by: r.get(16)?,
    })
}

impl Store {
    pub fn get_vault_profile(&self, user_id: i64) -> Result<Option<VaultProfile>> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        conn.query_row(
            "SELECT user_id, kdf_alg, kdf_iters, salt_b64, public_key_spki, enc_private_key,
                    enc_private_nonce, recovery_wrapped_mk, recovery_nonce, key_check_ct,
                    key_check_nonce, created_at, updated_at
             FROM vault_profiles WHERE user_id = ?1",
            [user_id],
            |r| {
                Ok(VaultProfile {
                    user_id: r.get(0)?,
                    kdf_alg: r.get(1)?,
                    kdf_iters: r.get(2)?,
                    salt_b64: r.get(3)?,
                    public_key_spki: r.get(4)?,
                    enc_private_key: r.get(5)?,
                    enc_private_nonce: r.get(6)?,
                    recovery_wrapped_mk: r.get(7)?,
                    recovery_nonce: r.get(8)?,
                    key_check_ct: r.get(9)?,
                    key_check_nonce: r.get(10)?,
                    created_at: r.get(11)?,
                    updated_at: r.get(12)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn upsert_vault_profile(&self, profile: &VaultProfile) -> Result<VaultProfile> {
        if profile.kdf_iters < MIN_PBKDF2_ITERS || profile.kdf_iters > MAX_PBKDF2_ITERS {
            bail!(
                "kdf_iters {} out of allowed range {}..={}",
                profile.kdf_iters,
                MIN_PBKDF2_ITERS,
                MAX_PBKDF2_ITERS
            );
        }
        let salt = B64
            .decode(profile.salt_b64.trim())
            .context("invalid salt_b64")?;
        if salt.len() < 16 {
            bail!("vault KDF salt must be at least 16 bytes");
        }
        for (label, b64) in [
            ("enc_private_nonce", profile.enc_private_nonce.as_str()),
            ("key_check_nonce", profile.key_check_nonce.as_str()),
        ] {
            let decoded = B64
                .decode(b64.trim())
                .with_context(|| format!("invalid {label} base64"))?;
            if decoded.len() != 12 {
                bail!("{label} must decode to 12 bytes");
            }
        }
        let now = unix_now();
        let conn = self.conn().lock().expect("store mutex poisoned");
        conn.execute(
            "INSERT INTO vault_profiles(
                user_id, kdf_alg, kdf_iters, salt_b64, public_key_spki, enc_private_key,
                enc_private_nonce, recovery_wrapped_mk, recovery_nonce, key_check_ct,
                key_check_nonce, created_at, updated_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(user_id) DO UPDATE SET
                kdf_alg = excluded.kdf_alg,
                kdf_iters = excluded.kdf_iters,
                salt_b64 = excluded.salt_b64,
                public_key_spki = excluded.public_key_spki,
                enc_private_key = excluded.enc_private_key,
                enc_private_nonce = excluded.enc_private_nonce,
                recovery_wrapped_mk = excluded.recovery_wrapped_mk,
                recovery_nonce = excluded.recovery_nonce,
                key_check_ct = excluded.key_check_ct,
                key_check_nonce = excluded.key_check_nonce,
                updated_at = excluded.updated_at",
            params![
                profile.user_id,
                profile.kdf_alg,
                profile.kdf_iters,
                profile.salt_b64,
                profile.public_key_spki,
                profile.enc_private_key,
                profile.enc_private_nonce,
                profile.recovery_wrapped_mk,
                profile.recovery_nonce,
                profile.key_check_ct,
                profile.key_check_nonce,
                now,
                now,
            ],
        )?;
        // Also mirror user's P-256 public key into `users.public_key` for shared-vault key wrapping.
        let _ = conn.execute(
            "UPDATE users SET public_key = ?1 WHERE id = ?2",
            params![profile.public_key_spki, profile.user_id],
        );
        drop(conn);
        self.get_vault_profile(profile.user_id)?
            .context("vault profile missing after upsert")
    }

    pub fn create_vault(
        &self,
        owner_id: i64,
        name: &str,
        kind: &str,
        owner_wrapped_key: &str,
    ) -> Result<VaultSummary> {
        let name = name.trim();
        if name.is_empty() || name.len() > 64 {
            bail!("vault name must be 1..=64 characters");
        }
        let kind = match kind {
            "personal" | "shared" => kind,
            other => bail!("invalid vault kind '{other}'"),
        };
        let id = format!("v_{}", random_token(12));
        let now = unix_now();
        {
            let conn = self.conn().lock().expect("store mutex poisoned");
            conn.execute(
                "INSERT INTO vaults(id, name, kind, owner_id, created_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![id, name, kind, owner_id, now],
            )?;
            conn.execute(
                "INSERT INTO vault_members(vault_id, user_id, role, wrapped_key, added_at)
                 VALUES (?1, ?2, 'owner', ?3, ?4)",
                params![id, owner_id, owner_wrapped_key, now],
            )?;
        }
        self.get_vault_summary(owner_id, &id)?
            .context("created vault missing")
    }

    pub fn get_vault_summary(&self, user_id: i64, vault_id: &str) -> Result<Option<VaultSummary>> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let row: Option<(String, String, String, i64, String, String, i64)> = conn
            .query_row(
                "SELECT v.id, v.name, v.kind, v.owner_id, m.role, m.wrapped_key, v.created_at
                 FROM vaults v
                 JOIN vault_members m ON m.vault_id = v.id
                 WHERE v.id = ?1 AND m.user_id = ?2",
                params![vault_id, user_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .optional()?;
        let Some((id, name, kind, owner_id, my_role, my_wrapped_key, created_at)) = row else {
            return Ok(None);
        };
        let members = load_vault_members(&conn, &id)?;
        Ok(Some(VaultSummary {
            id,
            name,
            kind,
            owner_id,
            my_role,
            my_wrapped_key,
            created_at,
            members,
        }))
    }

    pub fn list_user_vaults(&self, user_id: i64) -> Result<Vec<VaultSummary>> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT v.id, v.name, v.kind, v.owner_id, m.role, m.wrapped_key, v.created_at
             FROM vaults v
             JOIN vault_members m ON m.vault_id = v.id
             WHERE m.user_id = ?1
             ORDER BY v.created_at ASC",
        )?;
        let rows: Vec<_> = stmt
            .query_map([user_id], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                    r.get::<_, String>(5)?,
                    r.get::<_, i64>(6)?,
                ))
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut out = Vec::with_capacity(rows.len());
        for (id, name, kind, owner_id, my_role, my_wrapped_key, created_at) in rows {
            let members = load_vault_members(&conn, &id)?;
            out.push(VaultSummary {
                id,
                name,
                kind,
                owner_id,
                my_role,
                my_wrapped_key,
                created_at,
                members,
            });
        }
        Ok(out)
    }

    pub fn add_vault_member(
        &self,
        actor_id: i64,
        vault_id: &str,
        target_user_id: i64,
        role: &str,
        wrapped_key: &str,
    ) -> Result<VaultSummary> {
        if !matches!(role, "owner" | "editor" | "viewer") {
            bail!("invalid vault role '{role}'");
        }
        {
            let conn = self.conn().lock().expect("store mutex poisoned");
            let actor_role: Option<String> = conn
                .query_row(
                    "SELECT role FROM vault_members WHERE vault_id = ?1 AND user_id = ?2",
                    params![vault_id, actor_id],
                    |r| r.get(0),
                )
                .optional()?;
            if actor_role.as_deref() != Some("owner") {
                bail!("only vault owners can share a vault");
            }
            conn.execute(
                "UPDATE vaults SET kind = 'shared' WHERE id = ?1",
                [vault_id],
            )?;
            conn.execute(
                "INSERT INTO vault_members(vault_id, user_id, role, wrapped_key, added_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(vault_id, user_id) DO UPDATE SET
                    role = excluded.role,
                    wrapped_key = excluded.wrapped_key",
                params![vault_id, target_user_id, role, wrapped_key, unix_now()],
            )?;
        }
        self.get_vault_summary(actor_id, vault_id)?
            .context("vault missing")
    }

    pub fn list_vault_items(
        &self,
        user_id: i64,
        vault_id: &str,
        since_rev: Option<i64>,
        include_deleted: bool,
    ) -> Result<Vec<VaultItemEnvelope>> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let allowed: Option<String> = conn
            .query_row(
                "SELECT role FROM vault_members WHERE vault_id = ?1 AND user_id = ?2",
                params![vault_id, user_id],
                |r| r.get(0),
            )
            .optional()?;
        if allowed.is_none() {
            bail!("access denied to vault '{vault_id}'");
        }
        let min_rev = since_rev.unwrap_or(0);
        let sql = if include_deleted {
            "SELECT id, vault_id, kind, agent_policy, agent_label, agent_env_keys,
                    ciphertext, nonce, rev, updated_at, updated_by, deleted_at
             FROM vault_items
             WHERE vault_id = ?1 AND rev > ?2
             ORDER BY rev ASC"
        } else {
            "SELECT id, vault_id, kind, agent_policy, agent_label, agent_env_keys,
                    ciphertext, nonce, rev, updated_at, updated_by, deleted_at
             FROM vault_items
             WHERE vault_id = ?1 AND rev > ?2 AND deleted_at IS NULL
             ORDER BY updated_at DESC"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt
            .query_map(params![vault_id, min_rev], row_to_vault_item)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn upsert_vault_item(
        &self,
        user_id: i64,
        vault_id: &str,
        input: UpsertVaultItemInput,
    ) -> Result<VaultUpsertOutcome> {
        let kind = match input.kind.as_str() {
            "login" | "card" | "api_key" | "passkey" | "ssh_key" | "note" | "identity" => {
                input.kind.clone()
            }
            other => bail!("unsupported vault item kind '{other}'"),
        };
        let policy = match input.agent_policy.as_deref().unwrap_or("never") {
            "never" => "never",
            "approve" => "approve",
            "inject_only" => "inject_only",
            other => bail!("invalid agent_policy '{other}'"),
        };
        // Strictly clear agent discovery metadata when agent_policy == "never" (blind by default!).
        let agent_label = if policy == "never" {
            None
        } else {
            input
                .agent_label
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        };
        let agent_env_keys = if policy == "never" {
            Vec::new()
        } else {
            input.agent_env_keys.unwrap_or_default()
        };
        let env_keys_json = serde_json::to_string(&agent_env_keys)?;

        let nonce_raw = B64
            .decode(input.nonce.trim())
            .context("invalid vault item nonce base64")?;
        if nonce_raw.len() != 12 {
            bail!(
                "vault item nonce must be 12 bytes (got {})",
                nonce_raw.len()
            );
        }
        let ct_raw = B64
            .decode(input.ciphertext.trim())
            .context("invalid vault item ciphertext base64")?;
        if ct_raw.len() < 16 || ct_raw.len() > 2 * 1024 * 1024 {
            bail!(
                "vault item ciphertext length {} out of bounds",
                ct_raw.len()
            );
        }

        let item_id = input
            .id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(|| format!("vi_{}", random_token(12)));
        let device = input.device.unwrap_or_else(|| "web".to_owned());
        let now = unix_now();

        let mut conn = self.conn().lock().expect("store mutex poisoned");
        let tx = conn.transaction()?;

        let role: Option<String> = tx
            .query_row(
                "SELECT role FROM vault_members WHERE vault_id = ?1 AND user_id = ?2",
                params![vault_id, user_id],
                |r| r.get(0),
            )
            .optional()?;
        if !matches!(role.as_deref(), Some("owner") | Some("editor")) {
            bail!("write access denied to vault '{vault_id}'");
        }

        let existing: Option<VaultItemEnvelope> = tx
            .query_row(
                "SELECT id, vault_id, kind, agent_policy, agent_label, agent_env_keys,
                        ciphertext, nonce, rev, updated_at, updated_by, deleted_at
                 FROM vault_items WHERE id = ?1",
                [&item_id],
                row_to_vault_item,
            )
            .optional()?;

        if let Some(cur) = &existing {
            if cur.vault_id != vault_id {
                bail!("item id belongs to another vault");
            }
            if let Some(exp) = input.expected_rev
                && cur.rev != exp
            {
                tx.commit()?;
                return Ok(VaultUpsertOutcome::Conflict(cur.clone()));
            }
        }

        let rev = next_vault_rev(&tx)?;
        tx.execute(
            "INSERT INTO vault_items(
                id, vault_id, kind, agent_policy, agent_label, agent_env_keys,
                ciphertext, nonce, rev, updated_at, updated_by, deleted_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL)
             ON CONFLICT(id) DO UPDATE SET
                kind = excluded.kind,
                agent_policy = excluded.agent_policy,
                agent_label = excluded.agent_label,
                agent_env_keys = excluded.agent_env_keys,
                ciphertext = excluded.ciphertext,
                nonce = excluded.nonce,
                rev = excluded.rev,
                updated_at = excluded.updated_at,
                updated_by = excluded.updated_by,
                deleted_at = NULL",
            params![
                item_id,
                vault_id,
                kind,
                policy,
                agent_label,
                env_keys_json,
                input.ciphertext,
                input.nonce,
                rev,
                now,
                device,
            ],
        )?;
        let saved = tx.query_row(
            "SELECT id, vault_id, kind, agent_policy, agent_label, agent_env_keys,
                    ciphertext, nonce, rev, updated_at, updated_by, deleted_at
             FROM vault_items WHERE id = ?1",
            [&item_id],
            row_to_vault_item,
        )?;
        tx.commit()?;
        Ok(VaultUpsertOutcome::Committed(saved))
    }

    pub fn delete_vault_item(
        &self,
        user_id: i64,
        vault_id: &str,
        item_id: &str,
        device: &str,
        permanent: bool,
    ) -> Result<bool> {
        let mut conn = self.conn().lock().expect("store mutex poisoned");
        let tx = conn.transaction()?;
        let role: Option<String> = tx
            .query_row(
                "SELECT role FROM vault_members WHERE vault_id = ?1 AND user_id = ?2",
                params![vault_id, user_id],
                |r| r.get(0),
            )
            .optional()?;
        if !matches!(role.as_deref(), Some("owner") | Some("editor")) {
            bail!("write access denied to vault '{vault_id}'");
        }
        let changed = if permanent {
            tx.execute(
                "DELETE FROM vault_items WHERE id = ?1 AND vault_id = ?2",
                params![item_id, vault_id],
            )?
        } else {
            let rev = next_vault_rev(&tx)?;
            tx.execute(
                "UPDATE vault_items SET deleted_at = ?1, rev = ?2, updated_at = ?1, updated_by = ?3
                 WHERE id = ?4 AND vault_id = ?5 AND deleted_at IS NULL",
                params![unix_now(), rev, device, item_id, vault_id],
            )?
        };
        tx.commit()?;
        Ok(changed > 0)
    }

    // =========================================================================
    // 1PASSWORD / ANOMALY AGENTIC SECRET DISCOVERY & JIT MULTI-DEVICE APPROVALS
    // =========================================================================

    /// Returns ONLY metadata/references for items explicitly opted into agent discovery
    /// (`agent_policy != 'never'`). NEVER returns raw secret values!
    pub fn list_agent_secret_refs(&self, user_id: i64) -> Result<Vec<AgentSecretRef>> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT i.id, i.vault_id, v.name, i.kind, i.agent_label, i.agent_policy, i.agent_env_keys
             FROM vault_items i
             JOIN vaults v ON v.id = i.vault_id
             JOIN vault_members m ON m.vault_id = v.id
             WHERE m.user_id = ?1
               AND i.deleted_at IS NULL
               AND i.agent_policy != 'never'
             ORDER BY v.name COLLATE NOCASE ASC, i.agent_label COLLATE NOCASE ASC",
        )?;
        let rows = stmt
            .query_map([user_id], |r| {
                let item_id: String = r.get(0)?;
                let vault_id: String = r.get(1)?;
                let vault_name: String = r.get(2)?;
                let kind: String = r.get(3)?;
                let label: String = r
                    .get::<_, Option<String>>(4)?
                    .unwrap_or_else(|| item_id.clone());
                let policy: String = r.get(5)?;
                let env_raw: String = r.get(6)?;
                let env_keys: Vec<String> = serde_json::from_str(&env_raw).unwrap_or_default();
                let reference = format!("chute://{vault_name}/{label}");
                Ok(AgentSecretRef {
                    item_id,
                    vault_id,
                    vault_name,
                    kind,
                    label,
                    policy,
                    env_keys,
                    reference,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_vault_approval(
        &self,
        user_id: i64,
        item_id: &str,
        requester_device: &str,
        requester_agent: &str,
        mode: &str,
        fields: &[String],
        reason: &str,
        ephemeral_pubkey_spki: &str,
        ttl_secs: Option<i64>,
    ) -> Result<VaultApprovalRecord> {
        let mode = match mode {
            "inject_only" | "reveal_once" => mode,
            other => {
                bail!("invalid approval mode '{other}' (expected 'inject_only' or 'reveal_once')")
            }
        };
        let ttl = ttl_secs.unwrap_or(120).clamp(15, 600);
        let now = unix_now();
        let expires_at = now + ttl;
        let id = format!("apr_{}", random_token(12));

        let conn = self.conn().lock().expect("store mutex poisoned");
        let item_row: Option<(String, String, Option<String>)> = conn
            .query_row(
                "SELECT i.vault_id, i.agent_policy, i.agent_label
                 FROM vault_items i
                 JOIN vault_members m ON m.vault_id = i.vault_id
                 WHERE i.id = ?1 AND m.user_id = ?2 AND i.deleted_at IS NULL",
                params![item_id, user_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((vault_id, policy, label_opt)) = item_row else {
            bail!("vault item '{item_id}' not found");
        };
        if policy == "never" {
            bail!("item '{item_id}' has agent_policy='never' and cannot be requested by agents");
        }
        if policy == "inject_only" && mode == "reveal_once" {
            bail!(
                "item '{item_id}' only allows 'inject_only' mode (cannot reveal plaintext to agent)"
            );
        }
        let item_label = label_opt.unwrap_or_else(|| item_id.to_owned());
        let fields_json = serde_json::to_string(fields)?;

        conn.execute(
            "INSERT INTO vault_approvals(
                id, user_id, vault_id, item_id, item_label, requester_device, requester_agent,
                mode, fields_json, reason, ephemeral_pubkey_spki, status, created_at, expires_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, 'pending', ?12, ?13)",
            params![
                id,
                user_id,
                vault_id,
                item_id,
                item_label,
                requester_device,
                requester_agent,
                mode,
                fields_json,
                reason.trim(),
                ephemeral_pubkey_spki.trim(),
                now,
                expires_at,
            ],
        )?;
        let _ = conn.execute(
            "INSERT INTO vault_audit(user_id, event_type, vault_id, item_id, actor, detail, created_at)
             VALUES (?1, 'approval_requested', ?2, ?3, ?4, ?5, ?6)",
            params![user_id, vault_id, item_id, requester_agent, reason.trim(), now],
        );

        conn.query_row(
            "SELECT id, user_id, vault_id, item_id, item_label, requester_device, requester_agent,
                    mode, fields_json, reason, ephemeral_pubkey_spki, status, sealed_response,
                    created_at, expires_at, resolved_at, resolved_by
             FROM vault_approvals WHERE id = ?1",
            [&id],
            row_to_approval,
        )
        .map_err(Into::into)
    }

    pub fn list_pending_approvals(&self, user_id: i64) -> Result<Vec<VaultApprovalRecord>> {
        let now = unix_now();
        let conn = self.conn().lock().expect("store mutex poisoned");
        let _ = conn.execute(
            "UPDATE vault_approvals SET status = 'expired'
             WHERE user_id = ?1 AND status = 'pending' AND expires_at <= ?2",
            params![user_id, now],
        );
        let mut stmt = conn.prepare(
            "SELECT id, user_id, vault_id, item_id, item_label, requester_device, requester_agent,
                    mode, fields_json, reason, ephemeral_pubkey_spki, status, sealed_response,
                    created_at, expires_at, resolved_at, resolved_by
             FROM vault_approvals
             WHERE user_id = ?1 AND status = 'pending' AND expires_at > ?2
             ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map(params![user_id, now], row_to_approval)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get_vault_approval(
        &self,
        user_id: i64,
        approval_id: &str,
    ) -> Result<Option<VaultApprovalRecord>> {
        let now = unix_now();
        let conn = self.conn().lock().expect("store mutex poisoned");
        let _ = conn.execute(
            "UPDATE vault_approvals SET status = 'expired'
             WHERE id = ?1 AND status = 'pending' AND expires_at <= ?2",
            params![approval_id, now],
        );
        conn.query_row(
            "SELECT id, user_id, vault_id, item_id, item_label, requester_device, requester_agent,
                    mode, fields_json, reason, ephemeral_pubkey_spki, status, sealed_response,
                    created_at, expires_at, resolved_at, resolved_by
             FROM vault_approvals WHERE id = ?1 AND user_id = ?2",
            params![approval_id, user_id],
            row_to_approval,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn resolve_vault_approval(
        &self,
        user_id: i64,
        approval_id: &str,
        approve: bool,
        sealed_response: Option<&EcdhWrappedEnvelope>,
        resolved_by: &str,
    ) -> Result<VaultApprovalRecord> {
        let now = unix_now();
        let conn = self.conn().lock().expect("store mutex poisoned");
        let existing: Option<VaultApprovalRecord> = conn
            .query_row(
                "SELECT id, user_id, vault_id, item_id, item_label, requester_device, requester_agent,
                        mode, fields_json, reason, ephemeral_pubkey_spki, status, sealed_response,
                        created_at, expires_at, resolved_at, resolved_by
                 FROM vault_approvals WHERE id = ?1 AND user_id = ?2",
                params![approval_id, user_id],
                row_to_approval,
            )
            .optional()?;
        let Some(rec) = existing else {
            bail!("approval request not found");
        };
        if rec.status != "pending" || rec.expires_at <= now {
            bail!("approval request is no longer pending");
        }
        let next_status = if approve {
            if sealed_response.is_none() {
                bail!("approving requires a client-sealed ECDH response payload");
            }
            "approved"
        } else {
            "denied"
        };
        let sealed_json = sealed_response.map(serde_json::to_string).transpose()?;
        conn.execute(
            "UPDATE vault_approvals
             SET status = ?1, sealed_response = ?2, resolved_at = ?3, resolved_by = ?4
             WHERE id = ?5",
            params![next_status, sealed_json, now, resolved_by, approval_id],
        )?;
        let _ = conn.execute(
            "INSERT INTO vault_audit(user_id, event_type, vault_id, item_id, actor, detail, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                user_id,
                if approve {
                    "approval_granted"
                } else {
                    "approval_denied"
                },
                rec.vault_id,
                rec.item_id,
                resolved_by,
                rec.reason,
                now
            ],
        );
        conn.query_row(
            "SELECT id, user_id, vault_id, item_id, item_label, requester_device, requester_agent,
                    mode, fields_json, reason, ephemeral_pubkey_spki, status, sealed_response,
                    created_at, expires_at, resolved_at, resolved_by
             FROM vault_approvals WHERE id = ?1",
            [approval_id],
            row_to_approval,
        )
        .map_err(Into::into)
    }

    pub fn list_vault_audit(&self, user_id: i64, limit: usize) -> Result<Vec<VaultAuditEntry>> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, user_id, event_type, vault_id, item_id, actor, detail, created_at
             FROM vault_audit WHERE user_id = ?1 ORDER BY created_at DESC LIMIT ?2",
        )?;
        let rows = stmt
            .query_map(params![user_id, limit.clamp(1, 200) as i64], |r| {
                Ok(VaultAuditEntry {
                    id: r.get(0)?,
                    user_id: r.get(1)?,
                    event_type: r.get(2)?,
                    vault_id: r.get(3)?,
                    item_id: r.get(4)?,
                    actor: r.get(5)?,
                    detail: r.get(6)?,
                    created_at: r.get(7)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }
}

fn load_vault_members(conn: &Connection, vault_id: &str) -> Result<Vec<VaultMemberRecord>> {
    let mut stmt = conn.prepare(
        "SELECT m.user_id, u.handle, u.display_name, m.role, m.wrapped_key, m.added_at
         FROM vault_members m
         JOIN users u ON u.id = m.user_id
         WHERE m.vault_id = ?1
         ORDER BY m.added_at ASC",
    )?;
    let rows = stmt
        .query_map([vault_id], |r| {
            Ok(VaultMemberRecord {
                user_id: r.get(0)?,
                handle: r.get(1)?,
                display_name: r.get(2)?,
                role: r.get(3)?,
                wrapped_key: r.get(4)?,
                added_at: r.get(5)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn ecdh_seal_open_recovery_totp_luhn_and_single_file_backup() {
        let (pub_spki, priv_pkcs8) = generate_p256_keypair().unwrap();
        let secret_msg = b"{\"STRIPE_KEY\":\"sk_live_secret_123\"}";
        let env = ecdh_seal_to_public_key(&pub_spki, secret_msg).unwrap();
        let opened = ecdh_open_with_private_key(&priv_pkcs8, &env).unwrap();
        assert_eq!(opened, secret_msg);

        // Wrong key cannot open.
        let (_pub2, priv2) = generate_p256_keypair().unwrap();
        assert!(ecdh_open_with_private_key(&priv2, &env).is_err());

        // Recovery key round-trip.
        let (rk_raw, rk_str) = generate_recovery_key();
        assert!(rk_str.starts_with("CHUTE-"));
        assert_eq!(parse_recovery_key(&rk_str).unwrap(), rk_raw);

        // RFC 6238 SHA1 test vector: secret "12345678901234567890" (GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ) at t=59 -> 287082 (6 digits)
        let (code, rem) = compute_totp("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 59, 6, 30).unwrap();
        assert_eq!(code, "287082");
        assert_eq!(rem, 1);

        // Credit card Luhn & brand detection (synthetic test numbers).
        assert!(validate_luhn("3782 8224 6310 005"));
        assert_eq!(detect_card_brand("3782 8224 6310 005"), "amex");
        assert!(!validate_luhn("3782 8224 6310 006"));
        assert_eq!(detect_card_brand("4111-1111-1111-1111"), "visa");

        // Single-file portable encrypted backup roundtrip.
        let backup = seal_single_file_backup("my-strong-pass", br#"{"items":[1,2,3]}"#).unwrap();
        let restored = open_single_file_backup("my-strong-pass", &backup).unwrap();
        assert_eq!(restored, br#"{"items":[1,2,3]}"#);
        assert!(open_single_file_backup("wrong-pass", &backup).is_err());
    }

    #[test]
    fn blind_vault_items_agent_policy_and_jit_approvals() {
        let tmp = TempDir::new().unwrap();
        let store = Store::open(tmp.path(), 3600, 3600).unwrap();
        let v = store
            .create_vault(1, "Personal", "personal", "wrapped-owner-key")
            .unwrap();

        // Private login with agent_policy='never' strips any agent_label and NEVER shows in agent refs.
        let priv_item = match store
            .upsert_vault_item(
                1,
                &v.id,
                UpsertVaultItemInput {
                    id: None,
                    kind: "login".into(),
                    agent_policy: Some("never".into()),
                    agent_label: Some("My Bank".into()),
                    agent_env_keys: Some(vec!["BANK_PW".into()]),
                    ciphertext: "ZW5jcnlwdGVkX2NpcGhlcnRleHRfdGFn".into(),
                    nonce: "bm9uY2UxMjM0NTY3".into(),
                    expected_rev: None,
                    device: Some("water".into()),
                },
            )
            .unwrap()
        {
            VaultUpsertOutcome::Committed(i) => i,
            VaultUpsertOutcome::Conflict(_) => panic!("unexpected conflict"),
        };
        assert!(priv_item.agent_label.is_none());
        assert!(store.list_agent_secret_refs(1).unwrap().is_empty());

        // API key opted into inject_only appears in discovery metadata (zero plaintext!) and blocks reveal_once!
        let api_item = match store
            .upsert_vault_item(
                1,
                &v.id,
                UpsertVaultItemInput {
                    id: None,
                    kind: "api_key".into(),
                    agent_policy: Some("inject_only".into()),
                    agent_label: Some("Stripe Prod".into()),
                    agent_env_keys: Some(vec!["STRIPE_API_KEY".into()]),
                    ciphertext: "ZW5jcnlwdGVkX2FwaV9rZXk=".into(),
                    nonce: "bm9uY2UxMjM0NTY3".into(),
                    expected_rev: None,
                    device: Some("water".into()),
                },
            )
            .unwrap()
        {
            VaultUpsertOutcome::Committed(i) => i,
            VaultUpsertOutcome::Conflict(_) => panic!("unexpected conflict"),
        };
        let refs = store.list_agent_secret_refs(1).unwrap();
        assert_eq!(refs.len(), 1);
        assert_eq!(refs[0].reference, "chute://Personal/Stripe Prod");

        let (eph_pub, eph_priv) = generate_p256_keypair().unwrap();
        // inject_only item MUST reject reveal_once requests!
        assert!(
            store
                .create_vault_approval(
                    1,
                    &api_item.id,
                    "water",
                    "bridge-mcp",
                    "reveal_once",
                    &["secret".into()],
                    "test",
                    &eph_pub,
                    Some(60),
                )
                .is_err()
        );

        // inject_only request succeeds, user approves with client-sealed ECDH payload, requester opens it!
        let pending = store
            .create_vault_approval(
                1,
                &api_item.id,
                "water",
                "bridge-mcp",
                "inject_only",
                &["STRIPE_API_KEY".into()],
                "Run billing smoke test",
                &eph_pub,
                Some(60),
            )
            .unwrap();
        assert_eq!(pending.status, "pending");

        let sealed = ecdh_seal_to_public_key(
            &pending.ephemeral_pubkey_spki,
            br#"{"STRIPE_API_KEY":"sk_live_999"}"#,
        )
        .unwrap();
        let approved = store
            .resolve_vault_approval(1, &pending.id, true, Some(&sealed), "water-browser")
            .unwrap();
        assert_eq!(approved.status, "approved");

        let decrypted =
            ecdh_open_with_private_key(&eph_priv, approved.sealed_response.as_ref().unwrap())
                .unwrap();
        assert_eq!(decrypted, br#"{"STRIPE_API_KEY":"sk_live_999"}"#);
        assert_eq!(store.list_vault_audit(1, 10).unwrap().len(), 2);
    }
}
