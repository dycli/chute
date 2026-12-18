use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand::RngCore;
use rand::rngs::OsRng;
use scrypt::Params as ScryptParams;
use std::path::Path;
use subtle::ConstantTimeEq;

const CHUNK_MAGIC: &[u8; 6] = b"CHUTE1";
const NONCE_LEN: usize = 12;

/// Optional AES-256-GCM cipher for chunk encryption at rest.
#[derive(Clone)]
pub struct ChunkCipher {
    cipher: Option<Aes256Gcm>,
}

impl std::fmt::Debug for ChunkCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChunkCipher")
            .field("enabled", &self.cipher.is_some())
            .finish()
    }
}

impl ChunkCipher {
    pub fn disabled() -> Self {
        Self { cipher: None }
    }

    pub fn from_key_bytes(key: &[u8; 32]) -> Self {
        Self {
            cipher: Some(Aes256Gcm::new(key.into())),
        }
    }

    /// Loads a 32-byte encryption key from `path` (supports 64-char hex or raw 32 bytes).
    /// If the file does not exist yet, generates a fresh CSPRNG 32-byte key with 0600 permissions.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if path.exists() {
            let raw = std::fs::read(path)
                .with_context(|| format!("reading encryption key {}", path.display()))?;
            let key = parse_key_bytes(&raw)
                .with_context(|| format!("invalid encryption key in {}", path.display()))?;
            return Ok(Self::from_key_bytes(&key));
        }

        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating key directory {}", parent.display()))?;
        }
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        let hex_key = hex::encode(key);

        let tmp = path.with_extension("key.tmp");
        std::fs::write(&tmp, format!("{hex_key}\n"))
            .with_context(|| format!("writing temp key {}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
        }
        std::fs::rename(&tmp, path)
            .with_context(|| format!("installing encryption key {}", path.display()))?;
        Ok(Self::from_key_bytes(&key))
    }

    pub fn is_enabled(&self) -> bool {
        self.cipher.is_some()
    }

    /// Encrypts plaintext chunk bytes with a fresh 96-bit nonce and AAD = `chunk_sha256`.
    /// Returns `(stored_bytes, was_encrypted)`.
    pub fn seal(&self, chunk_sha256: &str, plaintext: &[u8]) -> Result<(Vec<u8>, bool)> {
        let Some(cipher) = &self.cipher else {
            return Ok((plaintext.to_vec(), false));
        };
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: plaintext,
                    aad: chunk_sha256.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("chunk encryption failed"))?;

        let mut out = Vec::with_capacity(CHUNK_MAGIC.len() + NONCE_LEN + ct.len());
        out.extend_from_slice(CHUNK_MAGIC);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok((out, true))
    }

    /// Decrypts stored chunk bytes if encrypted (`CHUTE1` magic), or passes plaintext through.
    pub fn open(&self, chunk_sha256: &str, stored: &[u8]) -> Result<Vec<u8>> {
        if !stored.starts_with(CHUNK_MAGIC) {
            return Ok(stored.to_vec());
        }
        let Some(cipher) = &self.cipher else {
            bail!(
                "chunk {chunk_sha256} is encrypted at rest, but CHUTE_ENCRYPTION_KEY_FILE is not configured"
            );
        };
        let header_len = CHUNK_MAGIC.len() + NONCE_LEN;
        if stored.len() < header_len + 16 {
            bail!("corrupt encrypted chunk {chunk_sha256}: truncated envelope");
        }
        let nonce = Nonce::from_slice(&stored[CHUNK_MAGIC.len()..header_len]);
        let ct = &stored[header_len..];
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ct,
                    aad: chunk_sha256.as_bytes(),
                },
            )
            .map_err(|_| {
                anyhow::anyhow!("chunk decryption/authentication failed for {chunk_sha256}")
            })
    }
}

fn parse_key_bytes(raw: &[u8]) -> Result<[u8; 32]> {
    if raw.len() == 32 {
        let mut out = [0u8; 32];
        out.copy_from_slice(raw);
        return Ok(out);
    }
    let text = std::str::from_utf8(raw)
        .context("key file must be 32 raw bytes or 64-character hex")?
        .trim();
    let decoded = hex::decode(text).context("decoding hex encryption key")?;
    if decoded.len() != 32 {
        bail!(
            "expected 32-byte key (64 hex chars), got {} bytes",
            decoded.len()
        );
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    Ok(out)
}

/// Generates a URL-safe random token with `num_bytes` bytes of OS entropy (default 24 bytes = 192 bits).
pub fn random_token(num_bytes: usize) -> String {
    let mut buf = vec![0u8; num_bytes];
    OsRng.fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Hashes a share-link password using scrypt (`log_n=14, r=8, p=1`) + random 16-byte salt.
/// Stored format: `scrypt1$<salt_b64>$<hash_b64>`.
pub fn hash_password(password: &str) -> Result<String> {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let params = ScryptParams::new(14, 8, 1, 32)
        .map_err(|e| anyhow::anyhow!("invalid scrypt params: {e}"))?;
    let mut dk = [0u8; 32];
    scrypt::scrypt(password.as_bytes(), &salt, &params, &mut dk)
        .map_err(|e| anyhow::anyhow!("scrypt hash failed: {e}"))?;
    Ok(format!(
        "scrypt1${}${}",
        URL_SAFE_NO_PAD.encode(salt),
        URL_SAFE_NO_PAD.encode(dk)
    ))
}

/// Constant-time verification of a password against a stored `scrypt1$...` hash.
pub fn verify_password(password: &str, stored: &str) -> bool {
    let parts: Vec<&str> = stored.split('$').collect();
    if parts.len() != 3 || parts[0] != "scrypt1" {
        return false;
    }
    let Ok(salt) = URL_SAFE_NO_PAD.decode(parts[1]) else {
        return false;
    };
    let Ok(expected) = URL_SAFE_NO_PAD.decode(parts[2]) else {
        return false;
    };
    if expected.len() != 32 {
        return false;
    }
    let Ok(params) = ScryptParams::new(14, 8, 1, 32) else {
        return false;
    };
    let mut computed = [0u8; 32];
    if scrypt::scrypt(password.as_bytes(), &salt, &params, &mut computed).is_err() {
        return false;
    }
    bool::from(computed.ct_eq(&expected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_cipher_roundtrip_and_aad_binding() {
        let dir = tempfile::tempdir().unwrap();
        let key_path = dir.path().join("chunk.key");
        let cipher = ChunkCipher::load_or_create(&key_path).unwrap();
        assert!(cipher.is_enabled());
        // Reloading same key works identically
        let cipher2 = ChunkCipher::load_or_create(&key_path).unwrap();

        let data = b"hello encrypted chute chunk";
        let (sealed, enc) = cipher.seal("abc123", data).unwrap();
        assert!(enc);
        assert_ne!(sealed, data);
        assert_eq!(cipher2.open("abc123", &sealed).unwrap(), data);
        // Wrong AAD must fail authentication
        assert!(cipher2.open("wrong_hash", &sealed).is_err());
    }

    #[test]
    fn scrypt_password_roundtrip() {
        let h = hash_password("correct-horse-battery").unwrap();
        assert!(verify_password("correct-horse-battery", &h));
        assert!(!verify_password("wrong-password", &h));
    }
}
