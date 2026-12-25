use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use scrypt::Params as ScryptParams;
use sha2::Sha256;
use std::io::Write;
use std::path::Path;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

const CHUNK_MAGIC_V1: &[u8; 6] = b"CHUTE1";
const CHUNK_MAGIC_V2: &[u8; 6] = b"CHUTE2";
const SALT_LEN_V2: usize = 16;
const NONCE_LEN: usize = 12;

/// Writes `data` atomically to `dest` via a sibling temp file with explicit permissions,
/// `sync_all()` on the file, atomic `rename()`, and best-effort `fsync()` on the parent dir.
pub fn atomic_write_file(dest: &Path, data: &[u8], unix_mode: Option<u32>) -> Result<()> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("creating parent directory {}", parent.display()))?;
    }
    let fname = dest.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let tmp = dest.with_file_name(format!(".{fname}.tmp.{}", random_token(6)));

    let write_res: Result<()> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if let Some(mode) = unix_mode {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(mode);
        }
        let mut f = opts
            .open(&tmp)
            .with_context(|| format!("creating temp file {}", tmp.display()))?;
        #[cfg(unix)]
        if let Some(mode) = unix_mode {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        }
        f.write_all(data)
            .with_context(|| format!("writing temp file {}", tmp.display()))?;
        f.sync_all()
            .with_context(|| format!("fsyncing temp file {}", tmp.display()))?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = std::fs::rename(&tmp, dest) {
        let _ = std::fs::remove_file(&tmp);
        return Err(e)
            .with_context(|| format!("renaming {} into {}", tmp.display(), dest.display()));
    }

    #[cfg(unix)]
    if let Some(parent) = dest.parent()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

/// Optional AES-256-GCM cipher for chunk encryption at rest.
///
/// New chunks are sealed with `CHUTE2`: a fresh 16-byte random salt derives a unique
/// per-chunk 256-bit subkey via `HKDF-SHA256(salt, master_key, "chute-chunk-v2:" || sha256)`,
/// eliminating single-key AES-GCM nonce wearout. Legacy `CHUTE1` chunks (direct master key)
/// and unencrypted legacy chunks remain transparently readable.
#[derive(Clone)]
pub struct ChunkCipher {
    master_key: Option<Zeroizing<[u8; 32]>>,
    legacy_v1: Option<Aes256Gcm>,
}

impl std::fmt::Debug for ChunkCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChunkCipher")
            .field("enabled", &self.master_key.is_some())
            .finish()
    }
}

impl ChunkCipher {
    pub fn disabled() -> Self {
        Self {
            master_key: None,
            legacy_v1: None,
        }
    }

    pub fn from_key_bytes(key: &[u8; 32]) -> Self {
        Self {
            master_key: Some(Zeroizing::new(*key)),
            legacy_v1: Some(Aes256Gcm::new(key.into())),
        }
    }

    /// Loads a 32-byte encryption key from `path` (supports 64-char hex or raw 32 bytes).
    /// If the file does not exist yet, generates a fresh CSPRNG 32-byte key directly with 0600 permissions.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        if path.exists() {
            let mut raw = std::fs::read(path)
                .with_context(|| format!("reading encryption key {}", path.display()))?;
            let key_res = parse_key_bytes(&raw)
                .with_context(|| format!("invalid encryption key in {}", path.display()));
            raw.zeroize();
            let key = Zeroizing::new(key_res?);
            return Ok(Self::from_key_bytes(&key));
        }

        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *key);
        let hex_line = Zeroizing::new(format!("{}\n", hex::encode(*key)));
        atomic_write_file(path, hex_line.as_bytes(), Some(0o600))
            .with_context(|| format!("installing encryption key {}", path.display()))?;
        Ok(Self::from_key_bytes(&key))
    }

    pub fn is_enabled(&self) -> bool {
        self.master_key.is_some()
    }

    fn derive_v2_subkey(
        master: &[u8; 32],
        salt: &[u8; SALT_LEN_V2],
        chunk_sha256: &str,
    ) -> Result<Zeroizing<[u8; 32]>> {
        let hk = Hkdf::<Sha256>::new(Some(salt), master);
        let mut info = Vec::with_capacity(15 + chunk_sha256.len());
        info.extend_from_slice(b"chute-chunk-v2:");
        info.extend_from_slice(chunk_sha256.as_bytes());
        let mut subkey = Zeroizing::new([0u8; 32]);
        hk.expand(&info, &mut *subkey)
            .map_err(|_| anyhow::anyhow!("chunk subkey HKDF expand failed"))?;
        Ok(subkey)
    }

    /// Encrypts plaintext chunk bytes with a per-chunk HKDF-derived 256-bit subkey,
    /// fresh 16-byte salt + 96-bit nonce, and AAD = `chunk_sha256` (`CHUTE2` envelope).
    /// Returns `(stored_bytes, was_encrypted)`.
    pub fn seal(&self, chunk_sha256: &str, plaintext: &[u8]) -> Result<(Vec<u8>, bool)> {
        let Some(master) = &self.master_key else {
            return Ok((plaintext.to_vec(), false));
        };
        let mut salt = [0u8; SALT_LEN_V2];
        let mut nonce_bytes = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce_bytes);

        let subkey = Self::derive_v2_subkey(master, &salt, chunk_sha256)?;
        let cipher = Aes256Gcm::new((&*subkey).into());
        let ct = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: plaintext,
                    aad: chunk_sha256.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("chunk encryption failed"))?;

        let mut out = Vec::with_capacity(CHUNK_MAGIC_V2.len() + SALT_LEN_V2 + NONCE_LEN + ct.len());
        out.extend_from_slice(CHUNK_MAGIC_V2);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok((out, true))
    }

    /// Decrypts stored chunk bytes if encrypted (`CHUTE2` or legacy `CHUTE1`),
    /// or passes plaintext through.
    pub fn open(&self, chunk_sha256: &str, stored: &[u8]) -> Result<Vec<u8>> {
        if stored.starts_with(CHUNK_MAGIC_V2) {
            let Some(master) = &self.master_key else {
                bail!(
                    "chunk {chunk_sha256} is encrypted at rest, but CHUTE_ENCRYPTION_KEY_FILE is not configured"
                );
            };
            let salt_end = CHUNK_MAGIC_V2.len() + SALT_LEN_V2;
            let header_len = salt_end + NONCE_LEN;
            if stored.len() < header_len + 16 {
                bail!("corrupt encrypted chunk {chunk_sha256}: truncated v2 envelope");
            }
            let mut salt = [0u8; SALT_LEN_V2];
            salt.copy_from_slice(&stored[CHUNK_MAGIC_V2.len()..salt_end]);
            let nonce = Nonce::from_slice(&stored[salt_end..header_len]);
            let ct = &stored[header_len..];

            let subkey = Self::derive_v2_subkey(master, &salt, chunk_sha256)?;
            let cipher = Aes256Gcm::new((&*subkey).into());
            return cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: ct,
                        aad: chunk_sha256.as_bytes(),
                    },
                )
                .map_err(|_| {
                    anyhow::anyhow!("chunk decryption/authentication failed for {chunk_sha256}")
                });
        }

        if stored.starts_with(CHUNK_MAGIC_V1) {
            let Some(cipher) = &self.legacy_v1 else {
                bail!(
                    "chunk {chunk_sha256} is encrypted at rest, but CHUTE_ENCRYPTION_KEY_FILE is not configured"
                );
            };
            let header_len = CHUNK_MAGIC_V1.len() + NONCE_LEN;
            if stored.len() < header_len + 16 {
                bail!("corrupt encrypted chunk {chunk_sha256}: truncated envelope");
            }
            let nonce = Nonce::from_slice(&stored[CHUNK_MAGIC_V1.len()..header_len]);
            let ct = &stored[header_len..];
            return cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: ct,
                        aad: chunk_sha256.as_bytes(),
                    },
                )
                .map_err(|_| {
                    anyhow::anyhow!("chunk decryption/authentication failed for {chunk_sha256}")
                });
        }

        Ok(stored.to_vec())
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
    let mut dk = Zeroizing::new([0u8; 32]);
    scrypt::scrypt(password.as_bytes(), &salt, &params, &mut *dk)
        .map_err(|e| anyhow::anyhow!("scrypt hash failed: {e}"))?;
    Ok(format!(
        "scrypt1${}${}",
        URL_SAFE_NO_PAD.encode(salt),
        URL_SAFE_NO_PAD.encode(*dk)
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
    let mut computed = Zeroizing::new([0u8; 32]);
    if scrypt::scrypt(password.as_bytes(), &salt, &params, &mut *computed).is_err() {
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
        assert!(sealed.starts_with(CHUNK_MAGIC_V2));
        assert_ne!(sealed, data);
        assert_eq!(cipher2.open("abc123", &sealed).unwrap(), data);
        // Two seals of identical plaintext produce distinct salts/nonces/ciphertexts
        let (sealed2, _) = cipher.seal("abc123", data).unwrap();
        assert_ne!(sealed, sealed2);
        // Wrong AAD must fail authentication
        assert!(cipher2.open("wrong_hash", &sealed).is_err());

        // Legacy CHUTE1 chunks must still decrypt transparently
        let v1_nonce = [7u8; NONCE_LEN];
        let v1_ct = cipher
            .legacy_v1
            .as_ref()
            .unwrap()
            .encrypt(
                Nonce::from_slice(&v1_nonce),
                Payload {
                    msg: data,
                    aad: b"legacy_hash",
                },
            )
            .unwrap();
        let mut legacy_env = Vec::new();
        legacy_env.extend_from_slice(CHUNK_MAGIC_V1);
        legacy_env.extend_from_slice(&v1_nonce);
        legacy_env.extend_from_slice(&v1_ct);
        assert_eq!(cipher2.open("legacy_hash", &legacy_env).unwrap(), data);
        assert!(cipher2.open("wrong_legacy", &legacy_env).is_err());

        // Legacy plaintext chunks pass through
        assert_eq!(cipher2.open("plain_hash", data).unwrap(), data);

        // Key file must have strict 0600 permissions on Unix
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn scrypt_password_roundtrip() {
        let h = hash_password("correct-horse-battery").unwrap();
        assert!(verify_password("correct-horse-battery", &h));
        assert!(!verify_password("wrong-password", &h));
    }
}
