use crate::crypto::{hash_password, random_token, verify_password};
use crate::store::{ItemContentSource, Store, sha256_hex, unix_now};
use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::PathBuf;

/// Fixed 4 MiB chunk size for content-addressed deduplication, resumable uploads,
/// and Cloudflare-safe multi-GB transfers (<100 MiB per HTTP request).
pub const CHUNK_SIZE: usize = 4 * 1024 * 1024;
pub const TRASH_RETENTION_SECS: i64 = 30 * 24 * 3600;
const MAX_PATH_LEN: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Space {
    /// Auto-synced folder across desktops (Syncthing/Dropbox-style).
    Sync,
    /// On-demand cloud crate (permanently stored, never auto-downloaded).
    Vault,
    /// Per-user isolated space (`u<id>:sync`, `u<id>:vault`) or shared folder (`shared-<slug>`).
    Custom(String),
}

impl Space {
    pub fn as_str(&self) -> &str {
        match self {
            Space::Sync => "sync",
            Space::Vault => "vault",
            Space::Custom(s) => s.as_str(),
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        let norm = s.trim().to_ascii_lowercase();
        match norm.as_str() {
            "sync" => Ok(Space::Sync),
            "vault" | "crate" => Ok(Space::Vault),
            other
                if other.starts_with("shared-")
                    || (other.starts_with('u')
                        && (other.ends_with(":sync") || other.ends_with(":vault"))) =>
            {
                if other.len() > 80
                    || !other.bytes().all(|b| {
                        b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || b == b'-'
                            || b == b'_'
                            || b == b':'
                    })
                {
                    bail!("invalid drive space identifier '{other}'");
                }
                Ok(Space::Custom(other.to_owned()))
            }
            other => {
                bail!(
                    "unsupported drive space '{other}' (expected 'sync', 'crate'/'vault', or 'shared-*')"
                )
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DriveNode {
    pub space: String,
    pub path: String,
    pub kind: String, // "file" | "dir"
    pub size: u64,
    pub mime: String,
    pub sha256: String,
    pub chunk_hashes: Vec<String>,
    pub rev: i64,
    pub updated_at: i64,
    pub updated_by: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveVersion {
    pub id: i64,
    pub space: String,
    pub path: String,
    pub rev: i64,
    pub size: u64,
    pub sha256: String,
    pub chunk_hashes: Vec<String>,
    pub updated_at: i64,
    pub updated_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitInput {
    pub path: String,
    pub kind: String,
    pub mime: Option<String>,
    pub size: u64,
    pub sha256: String,
    pub chunk_hashes: Vec<String>,
    pub expected_rev: Option<i64>,
    pub device: String,
}

#[derive(Debug, Clone)]
pub enum CommitOutcome {
    Committed(DriveNode),
    Conflict(DriveNode),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangesFeed {
    pub space: String,
    pub latest_rev: i64,
    pub changes: Vec<DriveNode>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareRecord {
    pub id: i64,
    pub token: String,
    pub space: String,
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_sha256: Option<String>,
    #[serde(skip_serializing)]
    pub snapshot_chunks: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_size: Option<u64>,
    pub has_password: bool,
    #[serde(skip_serializing)]
    pub password_hash: Option<String>,
    pub expires_at: Option<i64>,
    pub max_downloads: Option<i64>,
    pub downloads: i64,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
    pub label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadRequestRecord {
    pub id: i64,
    pub token: String,
    pub space: String,
    pub target_dir: String,
    pub has_password: bool,
    #[serde(skip_serializing)]
    pub password_hash: Option<String>,
    pub expires_at: Option<i64>,
    pub max_bytes: Option<u64>,
    pub used_bytes: u64,
    pub uploads_count: i64,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
    pub label: Option<String>,
}

pub fn init_drive_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS chunks (
            sha256 TEXT PRIMARY KEY,
            size INTEGER NOT NULL,
            encrypted INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS drive_meta (
            key TEXT PRIMARY KEY,
            value INTEGER NOT NULL
        );
        INSERT OR IGNORE INTO drive_meta(key, value) VALUES ('latest_rev', 0);

        CREATE TABLE IF NOT EXISTS drive_nodes (
            space TEXT NOT NULL,
            path TEXT NOT NULL,
            kind TEXT NOT NULL,
            size INTEGER NOT NULL DEFAULT 0,
            mime TEXT NOT NULL DEFAULT 'application/octet-stream',
            sha256 TEXT NOT NULL DEFAULT '',
            chunk_hashes TEXT NOT NULL DEFAULT '[]',
            rev INTEGER NOT NULL,
            updated_at INTEGER NOT NULL,
            updated_by TEXT NOT NULL,
            deleted_at INTEGER,
            PRIMARY KEY (space, path)
        );
        CREATE INDEX IF NOT EXISTS idx_drive_nodes_rev ON drive_nodes(space, rev);
        CREATE INDEX IF NOT EXISTS idx_drive_nodes_deleted ON drive_nodes(deleted_at);

        CREATE TABLE IF NOT EXISTS drive_versions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            space TEXT NOT NULL,
            path TEXT NOT NULL,
            rev INTEGER NOT NULL,
            size INTEGER NOT NULL,
            sha256 TEXT NOT NULL,
            chunk_hashes TEXT NOT NULL,
            updated_at INTEGER NOT NULL,
            updated_by TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_drive_versions_path ON drive_versions(space, path, rev DESC);

        CREATE TABLE IF NOT EXISTS shares (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token TEXT NOT NULL UNIQUE,
            space TEXT NOT NULL,
            path TEXT NOT NULL,
            snapshot_sha256 TEXT,
            snapshot_chunks TEXT,
            snapshot_size INTEGER,
            password_hash TEXT,
            expires_at INTEGER,
            max_downloads INTEGER,
            downloads INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL,
            revoked_at INTEGER,
            label TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_shares_token ON shares(token);

        CREATE TABLE IF NOT EXISTS upload_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            token TEXT NOT NULL UNIQUE,
            space TEXT NOT NULL,
            target_dir TEXT NOT NULL,
            password_hash TEXT,
            expires_at INTEGER,
            max_bytes INTEGER,
            used_bytes INTEGER NOT NULL DEFAULT 0,
            uploads_count INTEGER NOT NULL DEFAULT 0,
            created_at INTEGER NOT NULL,
            revoked_at INTEGER,
            label TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_upload_requests_token ON upload_requests(token);
        ",
    )
    .context("initializing drive/share SQLite schema")?;
    Ok(())
}

/// Validates and normalizes a relative POSIX Drive path (rejecting traversal, empty segments,
/// leading/trailing slashes, null bytes, and control characters).
pub fn normalize_drive_path(raw: &str) -> Result<String> {
    let trimmed = raw.trim().replace('\\', "/");
    let trimmed = trimmed.trim_matches('/');
    if trimmed.is_empty() {
        bail!("path cannot be empty");
    }
    if trimmed.len() > MAX_PATH_LEN {
        bail!("path exceeds maximum length of {MAX_PATH_LEN} bytes");
    }
    let mut parts = Vec::new();
    for seg in trimmed.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            bail!("invalid path segment '{seg}' in '{raw}'");
        }
        if seg.chars().any(|c| c == '\0' || c.is_control()) {
            bail!("control characters not allowed in path '{raw}'");
        }
        parts.push(seg);
    }
    Ok(parts.join("/"))
}

/// Normalizes an optional prefix/folder path (empty string allowed = root of space).
pub fn normalize_dir_prefix(raw: &str) -> Result<String> {
    let trimmed = raw.trim().replace('\\', "/");
    let trimmed = trimmed.trim_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    normalize_drive_path(trimmed)
}

pub fn validate_sha256_hex(hash: &str) -> Result<String> {
    let h = hash.trim().to_ascii_lowercase();
    if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("invalid sha256 hex digest");
    }
    Ok(h)
}

fn next_rev(tx: &Connection) -> Result<i64> {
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

fn row_to_drive_node(r: &rusqlite::Row<'_>) -> rusqlite::Result<DriveNode> {
    let chunks_raw: String = r.get(6)?;
    let chunk_hashes: Vec<String> = serde_json::from_str(&chunks_raw).unwrap_or_default();
    Ok(DriveNode {
        space: r.get(0)?,
        path: r.get(1)?,
        kind: r.get(2)?,
        size: r.get::<_, i64>(3)?.max(0) as u64,
        mime: r.get(4)?,
        sha256: r.get(5)?,
        chunk_hashes,
        rev: r.get(7)?,
        updated_at: r.get(8)?,
        updated_by: r.get(9)?,
        deleted_at: r.get(10)?,
    })
}

fn row_to_share(r: &rusqlite::Row<'_>) -> rusqlite::Result<ShareRecord> {
    let snapshot_chunks_raw: Option<String> = r.get(5)?;
    let snapshot_chunks = snapshot_chunks_raw
        .as_deref()
        .and_then(|s| serde_json::from_str::<Vec<String>>(s).ok());
    let password_hash: Option<String> = r.get(7)?;
    let has_password = password_hash.is_some();
    Ok(ShareRecord {
        id: r.get(0)?,
        token: r.get(1)?,
        space: r.get(2)?,
        path: r.get(3)?,
        snapshot_sha256: r.get(4)?,
        snapshot_chunks,
        snapshot_size: r.get::<_, Option<i64>>(6)?.map(|v| v.max(0) as u64),
        has_password,
        password_hash,
        expires_at: r.get(8)?,
        max_downloads: r.get(9)?,
        downloads: r.get(10)?,
        created_at: r.get(11)?,
        revoked_at: r.get(12)?,
        label: r.get(13)?,
    })
}

fn row_to_upload_request(r: &rusqlite::Row<'_>) -> rusqlite::Result<UploadRequestRecord> {
    let password_hash: Option<String> = r.get(4)?;
    let has_password = password_hash.is_some();
    Ok(UploadRequestRecord {
        id: r.get(0)?,
        token: r.get(1)?,
        space: r.get(2)?,
        target_dir: r.get(3)?,
        has_password,
        password_hash,
        expires_at: r.get(5)?,
        max_bytes: r.get::<_, Option<i64>>(6)?.map(|v| v.max(0) as u64),
        used_bytes: r.get::<_, i64>(7)?.max(0) as u64,
        uploads_count: r.get(8)?,
        created_at: r.get(9)?,
        revoked_at: r.get(10)?,
        label: r.get(11)?,
    })
}

impl Store {
    fn chunk_fs_path(&self, sha256: &str) -> PathBuf {
        self.chunks_dir().join(&sha256[..2]).join(sha256)
    }

    /// Returns the subset of `hashes` not yet present in the chunk store.
    pub fn find_missing_chunks(&self, hashes: &[String]) -> Result<Vec<String>> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let mut missing = Vec::new();
        let mut seen = HashSet::new();
        for raw in hashes {
            let h = validate_sha256_hex(raw)?;
            if !seen.insert(h.clone()) {
                continue;
            }
            let exists_db: bool = conn
                .query_row("SELECT 1 FROM chunks WHERE sha256 = ?1", [&h], |_| Ok(()))
                .optional()?
                .is_some();
            if !exists_db || !self.chunk_fs_path(&h).is_file() {
                missing.push(h);
            }
        }
        Ok(missing)
    }

    /// Stores a content-addressed chunk after verifying its SHA-256 digest and sealing with AES-256-GCM (if enabled).
    pub fn put_chunk(&self, expected_sha256: &str, plaintext: &[u8]) -> Result<String> {
        let expected = validate_sha256_hex(expected_sha256)?;
        if plaintext.len() > CHUNK_SIZE + 64 * 1024 {
            bail!(
                "chunk exceeds maximum allowed chunk size ({} bytes)",
                CHUNK_SIZE
            );
        }
        let actual = sha256_hex(plaintext);
        if actual != expected {
            bail!("chunk sha256 mismatch: expected {expected}, computed {actual}");
        }

        let dest = self.chunk_fs_path(&expected);
        if !dest.is_file() {
            if let Some(parent) = dest.parent() {
                std::fs::create_dir_all(parent)?;
            }
            let (stored_bytes, encrypted) = self.cipher().seal(&expected, plaintext)?;
            let tmp = dest.with_extension(format!("tmp.{}", random_token(6)));
            std::fs::write(&tmp, &stored_bytes)
                .with_context(|| format!("writing temp chunk {}", tmp.display()))?;
            if let Err(e) = std::fs::rename(&tmp, &dest) {
                let _ = std::fs::remove_file(&tmp);
                if !dest.is_file() {
                    return Err(e).context("renaming chunk into place");
                }
            }
            let conn = self.conn().lock().expect("store mutex poisoned");
            conn.execute(
                "INSERT OR REPLACE INTO chunks(sha256, size, encrypted, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![expected, plaintext.len() as i64, if encrypted { 1 } else { 0 }, unix_now()],
            )?;
        } else {
            let conn = self.conn().lock().expect("store mutex poisoned");
            conn.execute(
                "INSERT OR IGNORE INTO chunks(sha256, size, encrypted, created_at) VALUES (?1, ?2, ?3, ?4)",
                params![expected, plaintext.len() as i64, if self.cipher().is_enabled() { 1 } else { 0 }, unix_now()],
            )?;
        }
        Ok(expected)
    }

    /// Reads, decrypts, and verifies a chunk by SHA-256 digest.
    pub fn get_chunk(&self, sha256: &str) -> Result<Option<Vec<u8>>> {
        let h = validate_sha256_hex(sha256)?;
        let path = self.chunk_fs_path(&h);
        if !path.is_file() {
            return Ok(None);
        }
        let stored =
            std::fs::read(&path).with_context(|| format!("reading chunk {}", path.display()))?;
        let plain = self.cipher().open(&h, &stored)?;
        let actual = sha256_hex(&plain);
        if actual != h {
            bail!("chunk integrity check failed on disk for {h}");
        }
        Ok(Some(plain))
    }

    /// Splits a full byte slice into 4 MiB encrypted chunks and returns `(file_sha256, chunk_hashes)`.
    pub fn store_bytes_as_chunks(&self, data: &[u8]) -> Result<(String, Vec<String>)> {
        let mut full_hasher = Sha256::new();
        full_hasher.update(data);
        let file_sha = hex::encode(full_hasher.finalize());

        if data.is_empty() {
            return Ok((file_sha, Vec::new()));
        }
        let mut chunk_hashes = Vec::with_capacity(data.len().div_ceil(CHUNK_SIZE));
        for slice in data.chunks(CHUNK_SIZE) {
            let h = sha256_hex(slice);
            self.put_chunk(&h, slice)?;
            chunk_hashes.push(h);
        }
        Ok((file_sha, chunk_hashes))
    }

    /// Reads and reassembles a list of chunks into a single byte vector (for small/medium files & previews).
    pub fn read_chunks_bytes(&self, chunk_hashes: &[String]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for h in chunk_hashes {
            let Some(chunk) = self.get_chunk(h)? else {
                bail!("missing chunk {h}");
            };
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    /// Reads a byte range `[start, end_inclusive]` across chunk boundaries without loading the whole file.
    pub fn read_chunks_range(
        &self,
        chunk_hashes: &[String],
        total_size: u64,
        start: u64,
        end_inclusive: u64,
    ) -> Result<Vec<u8>> {
        if total_size == 0 || start > end_inclusive || start >= total_size {
            return Ok(Vec::new());
        }
        let end = end_inclusive.min(total_size - 1);
        let want_len = (end - start + 1) as usize;
        let mut out = Vec::with_capacity(want_len);
        let mut offset: u64 = 0;

        for h in chunk_hashes {
            // Query chunk size from DB (fast) or default CHUNK_SIZE
            let c_len: u64 = {
                let conn = self.conn().lock().expect("store mutex poisoned");
                conn.query_row("SELECT size FROM chunks WHERE sha256 = ?1", [h], |r| {
                    r.get::<_, i64>(0)
                })
                .optional()?
                .map(|v| v.max(0) as u64)
                .unwrap_or(CHUNK_SIZE as u64)
            };
            let chunk_end = offset + c_len;
            if chunk_end <= start {
                offset = chunk_end;
                continue;
            }
            if offset > end {
                break;
            }
            let Some(bytes) = self.get_chunk(h)? else {
                bail!("missing chunk {h}");
            };
            let real_end = offset + bytes.len() as u64;
            let local_start = start.saturating_sub(offset) as usize;
            let local_end = ((end + 1).min(real_end) - offset) as usize;
            if local_start < local_end && local_end <= bytes.len() {
                out.extend_from_slice(&bytes[local_start..local_end]);
            }
            offset = real_end;
        }
        Ok(out)
    }

    pub fn latest_drive_rev(&self) -> Result<i64> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let rev: i64 = conn.query_row(
            "SELECT value FROM drive_meta WHERE key = 'latest_rev'",
            [],
            |r| r.get(0),
        )?;
        Ok(rev)
    }

    pub fn get_drive_node(
        &self,
        space: Space,
        path: &str,
        include_deleted: bool,
    ) -> Result<Option<DriveNode>> {
        let norm = normalize_drive_path(path)?;
        let conn = self.conn().lock().expect("store mutex poisoned");
        let sql = if include_deleted {
            "SELECT space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at
             FROM drive_nodes WHERE space = ?1 AND path = ?2"
        } else {
            "SELECT space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at
             FROM drive_nodes WHERE space = ?1 AND path = ?2 AND deleted_at IS NULL"
        };
        conn.query_row(sql, params![space.as_str(), norm], row_to_drive_node)
            .optional()
            .map_err(Into::into)
    }

    /// Commits a file or directory node into `space` with optional optimistic concurrency (`expected_rev`).
    /// Automatically ensures ancestor directory entries exist and records file revision history.
    pub fn commit_drive_node(&self, space: Space, input: CommitInput) -> Result<CommitOutcome> {
        let norm = normalize_drive_path(&input.path)?;
        let kind = match input.kind.as_str() {
            "file" | "dir" => input.kind.clone(),
            other => bail!("invalid node kind '{other}' (expected 'file' or 'dir')"),
        };

        let mut verified_chunks = Vec::with_capacity(input.chunk_hashes.len());
        if kind == "file" {
            for h in &input.chunk_hashes {
                let vh = validate_sha256_hex(h)?;
                if !self.chunk_fs_path(&vh).is_file() {
                    bail!("referenced chunk {vh} does not exist on server");
                }
                verified_chunks.push(vh);
            }
        }

        // Compute whole-file SHA-256 on the server in constant 4 MiB RAM if omitted by a
        // browser client streaming large multi-chunk files.
        let resolved_sha256 = if kind == "file" && input.sha256.trim().is_empty() {
            use sha2::{Digest, Sha256};
            let mut hasher = Sha256::new();
            for h in &verified_chunks {
                let bytes = self
                    .get_chunk(h)?
                    .ok_or_else(|| anyhow::anyhow!("referenced chunk {h} disappeared"))?;
                hasher.update(&bytes);
            }
            hex::encode(hasher.finalize())
        } else {
            input.sha256.clone()
        };

        let mime = if kind == "dir" {
            "inode/directory".to_owned()
        } else {
            input
                .mime
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .unwrap_or_else(|| {
                    mime_guess::from_path(&norm)
                        .first_or_octet_stream()
                        .essence_str()
                        .to_owned()
                })
        };

        let now = unix_now();
        let mut conn = self.conn().lock().expect("store mutex poisoned");
        let tx = conn.transaction()?;

        let existing: Option<DriveNode> = tx
            .query_row(
                "SELECT space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at
                 FROM drive_nodes WHERE space = ?1 AND path = ?2",
                params![space.as_str(), norm],
                row_to_drive_node,
            )
            .optional()?;

        if let Some(exp_rev) = input.expected_rev
            && let Some(cur) = &existing
            && cur.deleted_at.is_none()
            && cur.rev != exp_rev
        {
            // Identical content hash -> idempotent convergence, not a conflict!
            if cur.kind == kind && cur.sha256 == resolved_sha256 && cur.size == input.size {
                tx.commit()?;
                return Ok(CommitOutcome::Committed(cur.clone()));
            }
            tx.commit()?;
            return Ok(CommitOutcome::Conflict(cur.clone()));
        }

        // Archive previous live file version if content changed.
        if let Some(cur) = &existing
            && cur.deleted_at.is_none()
            && cur.kind == "file"
            && (cur.sha256 != resolved_sha256 || cur.size != input.size)
        {
            let cur_chunks_json = serde_json::to_string(&cur.chunk_hashes)?;
            tx.execute(
                "INSERT INTO drive_versions(space, path, rev, size, sha256, chunk_hashes, updated_at, updated_by)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![
                    cur.space,
                    cur.path,
                    cur.rev,
                    cur.size as i64,
                    cur.sha256,
                    cur_chunks_json,
                    cur.updated_at,
                    cur.updated_by
                ],
            )?;
        }

        // Auto-create missing parent directories.
        let mut prefix = String::new();
        let segments: Vec<&str> = norm.split('/').collect();
        for seg in &segments[..segments.len().saturating_sub(1)] {
            if !prefix.is_empty() {
                prefix.push('/');
            }
            prefix.push_str(seg);
            let parent_live: Option<i64> = tx
                .query_row(
                    "SELECT rev FROM drive_nodes WHERE space = ?1 AND path = ?2 AND deleted_at IS NULL",
                    params![space.as_str(), prefix],
                    |r| r.get(0),
                )
                .optional()?;
            if parent_live.is_none() {
                let dir_rev = next_rev(&tx)?;
                tx.execute(
                    "INSERT INTO drive_nodes(space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at)
                     VALUES (?1, ?2, 'dir', 0, 'inode/directory', '', '[]', ?3, ?4, ?5, NULL)
                     ON CONFLICT(space, path) DO UPDATE SET
                        kind='dir', size=0, mime='inode/directory', sha256='', chunk_hashes='[]',
                        rev=excluded.rev, updated_at=excluded.updated_at, updated_by=excluded.updated_by, deleted_at=NULL",
                    params![space.as_str(), prefix, dir_rev, now, input.device],
                )?;
            }
        }

        let rev = next_rev(&tx)?;
        let chunks_json = serde_json::to_string(&verified_chunks)?;
        let sha = if kind == "dir" {
            String::new()
        } else {
            resolved_sha256
        };
        let size = if kind == "dir" { 0 } else { input.size };

        tx.execute(
            "INSERT INTO drive_nodes(space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL)
             ON CONFLICT(space, path) DO UPDATE SET
                kind=excluded.kind, size=excluded.size, mime=excluded.mime,
                sha256=excluded.sha256, chunk_hashes=excluded.chunk_hashes,
                rev=excluded.rev, updated_at=excluded.updated_at,
                updated_by=excluded.updated_by, deleted_at=NULL",
            params![
                space.as_str(),
                norm,
                kind,
                size as i64,
                mime,
                sha,
                chunks_json,
                rev,
                now,
                input.device
            ],
        )?;
        tx.commit()?;

        Ok(CommitOutcome::Committed(DriveNode {
            space: space.as_str().to_owned(),
            path: norm,
            kind,
            size,
            mime,
            sha256: sha,
            chunk_hashes: verified_chunks,
            rev,
            updated_at: now,
            updated_by: input.device,
            deleted_at: None,
        }))
    }

    pub fn list_drive_nodes(
        &self,
        space: Space,
        prefix: &str,
        recursive: bool,
        include_deleted: bool,
        query: Option<&str>,
    ) -> Result<Vec<DriveNode>> {
        let dir_prefix = normalize_dir_prefix(prefix)?;
        let conn = self.conn().lock().expect("store mutex poisoned");
        let sql = if include_deleted {
            "SELECT space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at
             FROM drive_nodes WHERE space = ?1 ORDER BY kind ASC, path ASC"
        } else {
            "SELECT space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at
             FROM drive_nodes WHERE space = ?1 AND deleted_at IS NULL ORDER BY kind ASC, path ASC"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map([space.as_str()], row_to_drive_node)?;
        let q_lower = query
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_lowercase);

        let mut out = Vec::new();
        let slash_prefix = if dir_prefix.is_empty() {
            String::new()
        } else {
            format!("{dir_prefix}/")
        };

        for row in rows {
            let node = row?;
            if let Some(q) = &q_lower {
                if !node.path.to_lowercase().contains(q) {
                    continue;
                }
                if !slash_prefix.is_empty() && !node.path.starts_with(&slash_prefix) {
                    continue;
                }
                out.push(node);
                continue;
            }
            if !slash_prefix.is_empty() {
                let Some(rel) = node.path.strip_prefix(&slash_prefix) else {
                    continue;
                };
                if !recursive && rel.contains('/') {
                    continue;
                }
            } else if !recursive && node.path.contains('/') {
                continue;
            }
            out.push(node);
        }
        Ok(out)
    }

    pub fn list_drive_changes(&self, space: Space, since_rev: i64) -> Result<ChangesFeed> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let latest_rev: i64 = conn.query_row(
            "SELECT value FROM drive_meta WHERE key = 'latest_rev'",
            [],
            |r| r.get(0),
        )?;
        let mut stmt = conn.prepare(
            "SELECT space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at
             FROM drive_nodes WHERE space = ?1 AND rev > ?2 ORDER BY rev ASC",
        )?;
        let rows = stmt.query_map(params![space.as_str(), since_rev], row_to_drive_node)?;
        let mut changes = Vec::new();
        for row in rows {
            changes.push(row?);
        }
        Ok(ChangesFeed {
            space: space.as_str().to_owned(),
            latest_rev,
            changes,
        })
    }

    /// Moves/renames a file or directory within a space OR across `sync <-> vault` in 1 ms (zero chunk re-upload!).
    pub fn move_drive_node(
        &self,
        from_space: Space,
        from_path: &str,
        to_space: Space,
        to_path: &str,
        device: &str,
    ) -> Result<DriveNode> {
        let src = normalize_drive_path(from_path)?;
        let dst = normalize_drive_path(to_path)?;
        if from_space == to_space && src == dst {
            let Some(n) = self.get_drive_node(from_space, &src, false)? else {
                bail!("source path '{src}' not found");
            };
            return Ok(n);
        }
        if from_space == to_space && dst.starts_with(&format!("{src}/")) {
            bail!("cannot move a directory inside itself");
        }

        let now = unix_now();
        let mut conn = self.conn().lock().expect("store mutex poisoned");
        let tx = conn.transaction()?;

        let root: DriveNode = tx
            .query_row(
                "SELECT space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at
                 FROM drive_nodes WHERE space = ?1 AND path = ?2 AND deleted_at IS NULL",
                params![from_space.as_str(), src],
                row_to_drive_node,
            )
            .optional()?
            .ok_or_else(|| anyhow::anyhow!("source '{}' not found in {}", src, from_space.as_str()))?;

        // Collect all affected nodes (the node itself + children if it's a directory).
        let mut to_move = vec![root.clone()];
        if root.kind == "dir" {
            let prefix = format!("{src}/");
            let mut stmt = tx.prepare(
                "SELECT space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at
                 FROM drive_nodes WHERE space = ?1 AND deleted_at IS NULL AND path LIKE ?2",
            )?;
            let rows = stmt.query_map(
                params![from_space.as_str(), format!("{prefix}%")],
                row_to_drive_node,
            )?;
            for r in rows {
                let n = r?;
                if n.path.starts_with(&prefix) {
                    to_move.push(n);
                }
            }
        }

        // Ensure parent dirs exist in destination space.
        let segments: Vec<&str> = dst.split('/').collect();
        let mut pfx = String::new();
        for seg in &segments[..segments.len().saturating_sub(1)] {
            if !pfx.is_empty() {
                pfx.push('/');
            }
            pfx.push_str(seg);
            let exists: Option<i64> = tx
                .query_row(
                    "SELECT rev FROM drive_nodes WHERE space = ?1 AND path = ?2 AND deleted_at IS NULL",
                    params![to_space.as_str(), pfx],
                    |r| r.get(0),
                )
                .optional()?;
            if exists.is_none() {
                let rev = next_rev(&tx)?;
                tx.execute(
                    "INSERT INTO drive_nodes(space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at)
                     VALUES (?1, ?2, 'dir', 0, 'inode/directory', '', '[]', ?3, ?4, ?5, NULL)
                     ON CONFLICT(space, path) DO UPDATE SET
                        kind='dir', size=0, mime='inode/directory', sha256='', chunk_hashes='[]',
                        rev=excluded.rev, updated_at=excluded.updated_at, updated_by=excluded.updated_by, deleted_at=NULL",
                    params![to_space.as_str(), pfx, rev, now, device],
                )?;
            }
        }

        let mut moved_root = None;
        for node in to_move {
            let new_path = if node.path == src {
                dst.clone()
            } else {
                let suffix = node.path.strip_prefix(&src).unwrap_or("");
                format!("{dst}{suffix}")
            };

            // Mark old location as soft-deleted tombstone so synced clients remove old local path!
            let del_rev = next_rev(&tx)?;
            tx.execute(
                "UPDATE drive_nodes SET deleted_at = ?1, rev = ?2, updated_at = ?1, updated_by = ?3
                 WHERE space = ?4 AND path = ?5",
                params![now, del_rev, device, from_space.as_str(), node.path],
            )?;

            // Insert/update at new location with fresh monotonic revision.
            let new_rev = next_rev(&tx)?;
            let chunks_json = serde_json::to_string(&node.chunk_hashes)?;
            tx.execute(
                "INSERT INTO drive_nodes(space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, NULL)
                 ON CONFLICT(space, path) DO UPDATE SET
                    kind=excluded.kind, size=excluded.size, mime=excluded.mime,
                    sha256=excluded.sha256, chunk_hashes=excluded.chunk_hashes,
                    rev=excluded.rev, updated_at=excluded.updated_at,
                    updated_by=excluded.updated_by, deleted_at=NULL",
                params![
                    to_space.as_str(),
                    new_path,
                    node.kind,
                    node.size as i64,
                    node.mime,
                    node.sha256,
                    chunks_json,
                    new_rev,
                    now,
                    device
                ],
            )?;

            if new_path == dst {
                moved_root = Some(DriveNode {
                    space: to_space.as_str().to_owned(),
                    path: new_path,
                    kind: node.kind,
                    size: node.size,
                    mime: node.mime,
                    sha256: node.sha256,
                    chunk_hashes: node.chunk_hashes,
                    rev: new_rev,
                    updated_at: now,
                    updated_by: device.to_owned(),
                    deleted_at: None,
                });
            }
        }
        tx.commit()?;
        Ok(moved_root.expect("root node always moved"))
    }

    /// Soft-deletes (30-day Trash tombstone) or permanently purges a file or directory tree.
    pub fn delete_drive_node(
        &self,
        space: Space,
        path: &str,
        device: &str,
        permanent: bool,
    ) -> Result<usize> {
        let norm = normalize_drive_path(path)?;
        let now = unix_now();
        let mut conn = self.conn().lock().expect("store mutex poisoned");
        let tx = conn.transaction()?;

        let prefix = format!("{norm}/");
        let mut stmt = tx.prepare(
            "SELECT path FROM drive_nodes WHERE space = ?1 AND (path = ?2 OR path LIKE ?3)",
        )?;
        let paths: Vec<String> = stmt
            .query_map(params![space.as_str(), norm, format!("{prefix}%")], |r| {
                r.get::<_, String>(0)
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|p| p == &norm || p.starts_with(&prefix))
            .collect();
        drop(stmt);

        if paths.is_empty() {
            tx.commit()?;
            return Ok(0);
        }

        for p in &paths {
            if permanent {
                tx.execute(
                    "DELETE FROM drive_nodes WHERE space = ?1 AND path = ?2",
                    params![space.as_str(), p],
                )?;
                tx.execute(
                    "DELETE FROM drive_versions WHERE space = ?1 AND path = ?2",
                    params![space.as_str(), p],
                )?;
            } else {
                let rev = next_rev(&tx)?;
                tx.execute(
                    "UPDATE drive_nodes SET deleted_at = ?1, rev = ?2, updated_at = ?1, updated_by = ?3
                     WHERE space = ?4 AND path = ?5 AND deleted_at IS NULL",
                    params![now, rev, device, space.as_str(), p],
                )?;
            }
        }
        tx.commit()?;
        Ok(paths.len())
    }

    pub fn restore_drive_node(&self, space: Space, path: &str, device: &str) -> Result<bool> {
        let norm = normalize_drive_path(path)?;
        let now = unix_now();
        let mut conn = self.conn().lock().expect("store mutex poisoned");
        let tx = conn.transaction()?;
        let exists: Option<i64> = tx
            .query_row(
                "SELECT rev FROM drive_nodes WHERE space = ?1 AND path = ?2 AND deleted_at IS NOT NULL",
                params![space.as_str(), norm],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            tx.commit()?;
            return Ok(false);
        }
        let rev = next_rev(&tx)?;
        tx.execute(
            "UPDATE drive_nodes SET deleted_at = NULL, rev = ?1, updated_at = ?2, updated_by = ?3
             WHERE space = ?4 AND path = ?5",
            params![rev, now, device, space.as_str(), norm],
        )?;
        tx.commit()?;
        Ok(true)
    }

    pub fn list_drive_versions(&self, space: Space, path: &str) -> Result<Vec<DriveVersion>> {
        let norm = normalize_drive_path(path)?;
        let conn = self.conn().lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, space, path, rev, size, sha256, chunk_hashes, updated_at, updated_by
             FROM drive_versions WHERE space = ?1 AND path = ?2 ORDER BY rev DESC LIMIT 30",
        )?;
        let rows = stmt.query_map(params![space.as_str(), norm], |r| {
            let chunks_raw: String = r.get(6)?;
            Ok(DriveVersion {
                id: r.get(0)?,
                space: r.get(1)?,
                path: r.get(2)?,
                rev: r.get(3)?,
                size: r.get::<_, i64>(4)?.max(0) as u64,
                sha256: r.get(5)?,
                chunk_hashes: serde_json::from_str(&chunks_raw).unwrap_or_default(),
                updated_at: r.get(7)?,
                updated_by: r.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Copies an ephemeral Stream item permanently into `sync`, `vault`, or a shared space.
    pub fn promote_stream_item(
        &self,
        item_id: i64,
        space: Space,
        dest_path: Option<&str>,
        device: &str,
    ) -> Result<DriveNode> {
        self.promote_stream_item_for_user(1, item_id, space, dest_path, device)
    }

    pub fn promote_stream_item_for_user(
        &self,
        owner_id: i64,
        item_id: i64,
        space: Space,
        dest_path: Option<&str>,
        device: &str,
    ) -> Result<DriveNode> {
        let Some(content) = self.get_item_content_for_user(owner_id, item_id)? else {
            bail!("stream item #{item_id} not found");
        };
        let bytes = match content.source {
            ItemContentSource::Inline(b) => b,
            ItemContentSource::BlobPath(p) => {
                std::fs::read(&p).with_context(|| format!("reading item blob {}", p.display()))?
            }
        };
        let default_name = content
            .meta
            .filename
            .clone()
            .unwrap_or_else(|| format!("item-{}.txt", content.meta.id));
        let path = dest_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&default_name);
        let (file_sha, chunks) = self.store_bytes_as_chunks(&bytes)?;
        match self.commit_drive_node(
            space,
            CommitInput {
                path: path.to_owned(),
                kind: "file".to_owned(),
                mime: Some(content.meta.mime),
                size: bytes.len() as u64,
                sha256: file_sha,
                chunk_hashes: chunks,
                expected_rev: None,
                device: device.to_owned(),
            },
        )? {
            CommitOutcome::Committed(n) | CommitOutcome::Conflict(n) => Ok(n),
        }
    }

    // =========================================================================
    // OUTBOUND PUBLIC SHARE LINKS (/s/<token>)
    // =========================================================================

    #[allow(clippy::too_many_arguments)]
    pub fn create_share(
        &self,
        space: Space,
        path: &str,
        snapshot: bool,
        password: Option<&str>,
        expires_in_secs: Option<i64>,
        max_downloads: Option<i64>,
        label: Option<&str>,
    ) -> Result<ShareRecord> {
        let norm = normalize_drive_path(path)?;
        let Some(node) = self.get_drive_node(space.clone(), &norm, false)? else {
            bail!("path '{norm}' does not exist in {}", space.as_str());
        };
        let now = unix_now();
        let token = random_token(24);
        let password_hash = match password.map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => Some(hash_password(p)?),
            None => None,
        };
        let expires_at = expires_in_secs
            .filter(|&s| s > 0)
            .map(|s| now.saturating_add(s));
        let max_dl = max_downloads.filter(|&m| m > 0);
        let (snap_sha, snap_chunks, snap_size) = if snapshot && node.kind == "file" {
            (
                Some(node.sha256),
                Some(serde_json::to_string(&node.chunk_hashes)?),
                Some(node.size as i64),
            )
        } else {
            (None, None, None)
        };

        let conn = self.conn().lock().expect("store mutex poisoned");
        conn.execute(
            "INSERT INTO shares(token, space, path, snapshot_sha256, snapshot_chunks, snapshot_size, password_hash, expires_at, max_downloads, downloads, created_at, revoked_at, label)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, ?10, NULL, ?11)",
            params![
                token,
                space.as_str(),
                norm,
                snap_sha,
                snap_chunks,
                snap_size,
                password_hash,
                expires_at,
                max_dl,
                now,
                label.map(str::trim).filter(|s| !s.is_empty()),
            ],
        )?;
        let id = conn.last_insert_rowid();
        conn.query_row(
            "SELECT id, token, space, path, snapshot_sha256, snapshot_chunks, snapshot_size, password_hash, expires_at, max_downloads, downloads, created_at, revoked_at, label
             FROM shares WHERE id = ?1",
            [id],
            row_to_share,
        )
        .map_err(Into::into)
    }

    pub fn list_shares(&self) -> Result<Vec<ShareRecord>> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, token, space, path, snapshot_sha256, snapshot_chunks, snapshot_size, password_hash, expires_at, max_downloads, downloads, created_at, revoked_at, label
             FROM shares WHERE revoked_at IS NULL ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], row_to_share)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_active_share(&self, token: &str) -> Result<Option<ShareRecord>> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let share: Option<ShareRecord> = conn
            .query_row(
                "SELECT id, token, space, path, snapshot_sha256, snapshot_chunks, snapshot_size, password_hash, expires_at, max_downloads, downloads, created_at, revoked_at, label
                 FROM shares WHERE token = ?1 AND revoked_at IS NULL",
                [token],
                row_to_share,
            )
            .optional()?;
        let Some(s) = share else {
            return Ok(None);
        };
        let now = unix_now();
        if s.expires_at.is_some_and(|e| e <= now) {
            return Ok(None);
        }
        if s.max_downloads.is_some_and(|m| s.downloads >= m) {
            return Ok(None);
        }
        Ok(Some(s))
    }

    pub fn verify_share_password(&self, share: &ShareRecord, provided: Option<&str>) -> bool {
        match share.password_hash.as_deref() {
            None => true,
            Some(hash) => provided.is_some_and(|p| verify_password(p, hash)),
        }
    }

    /// Atomically increments download count while enforcing `max_downloads` (prevents race on burn-after-1).
    pub fn consume_share_download(&self, share_id: i64) -> Result<bool> {
        let now = unix_now();
        let conn = self.conn().lock().expect("store mutex poisoned");
        let changed = conn.execute(
            "UPDATE shares SET downloads = downloads + 1
             WHERE id = ?1
               AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > ?2)
               AND (max_downloads IS NULL OR downloads < max_downloads)",
            params![share_id, now],
        )?;
        Ok(changed > 0)
    }

    pub fn revoke_share(&self, share_id: i64) -> Result<bool> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let changed = conn.execute(
            "UPDATE shares SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
            params![unix_now(), share_id],
        )?;
        Ok(changed > 0)
    }

    // =========================================================================
    // INBOUND BLIND FILE REQUESTS (/u/<token>)
    // =========================================================================

    pub fn create_upload_request(
        &self,
        space: Space,
        target_dir: &str,
        password: Option<&str>,
        expires_in_secs: Option<i64>,
        max_bytes: Option<u64>,
        label: Option<&str>,
    ) -> Result<UploadRequestRecord> {
        let dir = normalize_dir_prefix(target_dir)?;
        let now = unix_now();
        let token = random_token(24);
        let password_hash = match password.map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => Some(hash_password(p)?),
            None => None,
        };
        let expires_at = expires_in_secs
            .filter(|&s| s > 0)
            .map(|s| now.saturating_add(s));
        let max_b = max_bytes.filter(|&b| b > 0).map(|b| b as i64);

        let conn = self.conn().lock().expect("store mutex poisoned");
        conn.execute(
            "INSERT INTO upload_requests(token, space, target_dir, password_hash, expires_at, max_bytes, used_bytes, uploads_count, created_at, revoked_at, label)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, 0, 0, ?7, NULL, ?8)",
            params![
                token,
                space.as_str(),
                dir,
                password_hash,
                expires_at,
                max_b,
                now,
                label.map(str::trim).filter(|s| !s.is_empty()),
            ],
        )?;
        let id = conn.last_insert_rowid();
        conn.query_row(
            "SELECT id, token, space, target_dir, password_hash, expires_at, max_bytes, used_bytes, uploads_count, created_at, revoked_at, label
             FROM upload_requests WHERE id = ?1",
            [id],
            row_to_upload_request,
        )
        .map_err(Into::into)
    }

    pub fn list_upload_requests(&self) -> Result<Vec<UploadRequestRecord>> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, token, space, target_dir, password_hash, expires_at, max_bytes, used_bytes, uploads_count, created_at, revoked_at, label
             FROM upload_requests WHERE revoked_at IS NULL ORDER BY id DESC",
        )?;
        let rows = stmt.query_map([], row_to_upload_request)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    pub fn get_active_upload_request(&self, token: &str) -> Result<Option<UploadRequestRecord>> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let req: Option<UploadRequestRecord> = conn
            .query_row(
                "SELECT id, token, space, target_dir, password_hash, expires_at, max_bytes, used_bytes, uploads_count, created_at, revoked_at, label
                 FROM upload_requests WHERE token = ?1 AND revoked_at IS NULL",
                [token],
                row_to_upload_request,
            )
            .optional()?;
        let Some(r) = req else {
            return Ok(None);
        };
        if r.expires_at.is_some_and(|e| e <= unix_now()) {
            return Ok(None);
        }
        Ok(Some(r))
    }

    pub fn verify_request_password(
        &self,
        req: &UploadRequestRecord,
        provided: Option<&str>,
    ) -> bool {
        match req.password_hash.as_deref() {
            None => true,
            Some(hash) => provided.is_some_and(|p| verify_password(p, hash)),
        }
    }

    pub fn record_request_upload(&self, req_id: i64, bytes_added: u64) -> Result<bool> {
        let now = unix_now();
        let conn = self.conn().lock().expect("store mutex poisoned");
        let changed = conn.execute(
            "UPDATE upload_requests
             SET used_bytes = used_bytes + ?1, uploads_count = uploads_count + 1
             WHERE id = ?2
               AND revoked_at IS NULL
               AND (expires_at IS NULL OR expires_at > ?3)
               AND (max_bytes IS NULL OR used_bytes + ?1 <= max_bytes)",
            params![bytes_added as i64, req_id, now],
        )?;
        Ok(changed > 0)
    }

    pub fn revoke_upload_request(&self, req_id: i64) -> Result<bool> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let changed = conn.execute(
            "UPDATE upload_requests SET revoked_at = ?1 WHERE id = ?2 AND revoked_at IS NULL",
            params![unix_now(), req_id],
        )?;
        Ok(changed > 0)
    }

    /// Purges trash older than 30 days and garbage-collects unreferenced chunks older than 2 hours
    /// (2-hour grace window ensures in-flight multi-GB chunk uploads are never prematurely pruned).
    pub fn gc_drive_and_chunks(&self, now: i64) -> Result<usize> {
        let trash_cutoff = now - TRASH_RETENTION_SECS;
        let chunk_grace = now - 7200;

        let unreferenced: Vec<String> = {
            let mut conn = self.conn().lock().expect("store mutex poisoned");
            let tx = conn.transaction()?;

            tx.execute(
                "DELETE FROM drive_nodes WHERE deleted_at IS NOT NULL AND deleted_at <= ?1",
                [trash_cutoff],
            )?;

            let mut referenced = HashSet::new();
            let mut collect = |sql: &str| -> Result<()> {
                let mut stmt = tx.prepare(sql)?;
                let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
                for raw in rows {
                    if let Ok(list) = serde_json::from_str::<Vec<String>>(&raw?) {
                        referenced.extend(list);
                    }
                }
                Ok(())
            };
            collect("SELECT chunk_hashes FROM drive_nodes WHERE chunk_hashes != '[]'")?;
            collect("SELECT chunk_hashes FROM drive_versions WHERE chunk_hashes != '[]'")?;
            collect(
                "SELECT snapshot_chunks FROM shares WHERE revoked_at IS NULL AND snapshot_chunks IS NOT NULL",
            )?;

            let mut stmt = tx.prepare("SELECT sha256 FROM chunks WHERE created_at <= ?1")?;
            let old_chunks: Vec<String> = stmt
                .query_map([chunk_grace], |r| r.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            drop(stmt);

            let orphans: Vec<String> = old_chunks
                .into_iter()
                .filter(|h| !referenced.contains(h))
                .collect();
            for h in &orphans {
                tx.execute("DELETE FROM chunks WHERE sha256 = ?1", [h])?;
            }
            tx.commit()?;
            orphans
        };

        for h in &unreferenced {
            let p = self.chunk_fs_path(h);
            let _ = std::fs::remove_file(&p);
            if let Some(parent) = p.parent()
                && parent != self.chunks_dir()
            {
                let _ = std::fs::remove_dir(parent);
            }
        }
        Ok(unreferenced.len())
    }
}

/// Returns true only for MIME types safe to render inline in a browser without XSS risk.
pub fn is_safe_inline_mime(mime: &str) -> bool {
    let base = mime
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        base.as_str(),
        "image/png"
            | "image/jpeg"
            | "image/jpg"
            | "image/webp"
            | "image/gif"
            | "image/avif"
            | "application/pdf"
            | "video/mp4"
            | "video/webm"
            | "audio/mpeg"
            | "audio/ogg"
            | "audio/wav"
            | "audio/webm"
            | "text/plain"
            | "text/markdown"
            | "application/json"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ChunkCipher;

    #[test]
    fn path_normalization_blocks_traversal() {
        assert_eq!(
            normalize_drive_path("/docs/a/b.txt").unwrap(),
            "docs/a/b.txt"
        );
        assert!(normalize_drive_path("../etc/passwd").is_err());
        assert!(normalize_drive_path("a/../b").is_err());
        assert!(normalize_drive_path("").is_err());
        assert!(normalize_drive_path("a\0b").is_err());
    }

    #[test]
    fn encrypted_chunks_commit_move_across_spaces_and_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let cipher = ChunkCipher::load_or_create(&dir.path().join("chunk.key")).unwrap();
        let store = Store::open_with_cipher(dir.path(), 3600, 3600, cipher).unwrap();

        let data = b"hello drive sync and vault!";
        let (sha, chunks) = store.store_bytes_as_chunks(data).unwrap();
        assert!(store.find_missing_chunks(&chunks).unwrap().is_empty());
        assert_eq!(store.read_chunks_bytes(&chunks).unwrap(), data);

        // Verify raw chunk file on disk does NOT contain plaintext
        let disk_bytes =
            std::fs::read(store.chunks_dir().join(&chunks[0][..2]).join(&chunks[0])).unwrap();
        assert!(disk_bytes.starts_with(b"CHUTE1"));
        assert!(!disk_bytes.windows(5).any(|w| w == b"hello"));

        let CommitOutcome::Committed(n1) = store
            .commit_drive_node(
                Space::Sync,
                CommitInput {
                    path: "notes/todo.txt".into(),
                    kind: "file".into(),
                    mime: Some("text/plain".into()),
                    size: data.len() as u64,
                    sha256: sha.clone(),
                    chunk_hashes: chunks.clone(),
                    expected_rev: None,
                    device: "water".into(),
                },
            )
            .unwrap()
        else {
            panic!("expected commit");
        };

        // Optimistic conflict detection when stale expected_rev has different sha
        let (sha2, chunks2) = store.store_bytes_as_chunks(b"conflicting edit").unwrap();
        let outcome = store
            .commit_drive_node(
                Space::Sync,
                CommitInput {
                    path: "notes/todo.txt".into(),
                    kind: "file".into(),
                    mime: Some("text/plain".into()),
                    size: 16,
                    sha256: sha2,
                    chunk_hashes: chunks2,
                    expected_rev: Some(n1.rev - 1),
                    device: "earth".into(),
                },
            )
            .unwrap();
        assert!(matches!(outcome, CommitOutcome::Conflict(_)));

        // Instant metadata move from Sync -> Vault leaves tombstone in Sync
        let moved = store
            .move_drive_node(
                Space::Sync,
                "notes/todo.txt",
                Space::Vault,
                "archive/todo.txt",
                "water",
            )
            .unwrap();
        assert_eq!(moved.space, "vault");
        assert!(
            store
                .get_drive_node(Space::Sync, "notes/todo.txt", false)
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .get_drive_node(Space::Sync, "notes/todo.txt", true)
                .unwrap()
                .unwrap()
                .deleted_at
                .is_some()
        );
        assert_eq!(store.read_chunks_bytes(&moved.chunk_hashes).unwrap(), data);
    }

    #[test]
    fn share_burn_after_download_and_password_gate() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path(), 3600, 3600).unwrap();
        let (sha, chunks) = store.store_bytes_as_chunks(b"secret doc").unwrap();
        store
            .commit_drive_node(
                Space::Vault,
                CommitInput {
                    path: "secret.txt".into(),
                    kind: "file".into(),
                    mime: None,
                    size: 10,
                    sha256: sha,
                    chunk_hashes: chunks,
                    expected_rev: None,
                    device: "water".into(),
                },
            )
            .unwrap();

        let share = store
            .create_share(
                Space::Vault,
                "secret.txt",
                true,
                Some("hunter2"),
                Some(3600),
                Some(1),
                Some("for mom"),
            )
            .unwrap();
        assert!(share.has_password);
        assert!(!store.verify_share_password(&share, Some("wrong")));
        assert!(store.verify_share_password(&share, Some("hunter2")));
        assert!(store.consume_share_download(share.id).unwrap());
        // Second download rejected (burn-after-1)
        assert!(!store.consume_share_download(share.id).unwrap());
        assert!(store.get_active_share(&share.token).unwrap().is_none());
    }
}
