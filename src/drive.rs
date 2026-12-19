use crate::crypto::{hash_password, random_token, verify_password};
use crate::store::{ItemContentSource, Store, sha256_hex, unix_now};
use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

/// Fixed 4 MiB chunk size for content-addressed deduplication, resumable uploads,
/// and Cloudflare-safe multi-GB transfers (<100 MiB per HTTP request).
pub const CHUNK_SIZE: usize = 4 * 1024 * 1024;
pub const TRASH_RETENTION_SECS: i64 = 30 * 24 * 3600;
pub const VERSION_FULL_RETENTION_SECS: i64 = 30 * 24 * 3600;
pub const VERSION_DAILY_RETENTION_SECS: i64 = 180 * 24 * 3600;
pub const MAX_DIFF_BYTES: usize = 256 * 1024;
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
    #[serde(default)]
    pub mime: String,
    pub sha256: String,
    pub chunk_hashes: Vec<String>,
    pub updated_at: i64,
    pub updated_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveSnapshot {
    pub id: i64,
    pub space: String,
    pub prefix: String,
    pub rev: i64,
    pub name: String,
    pub note: String,
    pub created_at: i64,
    pub created_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelinePoint {
    pub rev: i64,
    pub updated_at: i64,
    pub updated_by: String,
    pub paths_changed: usize,
    pub sample_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveDiffResult {
    pub path: String,
    pub from_rev: i64,
    pub to_rev: i64,
    pub is_text: bool,
    pub from_size: u64,
    pub to_size: u64,
    pub from_sha256: String,
    pub to_sha256: String,
    pub added: usize,
    pub removed: usize,
    pub diff: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewindAction {
    pub path: String,
    /// `"restore"` (overwrite existing), `"recreate"` (bring back deleted), or `"delete"` (soft-delete newer file).
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from_rev: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to_rev: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RewindResult {
    pub space: String,
    pub prefix: String,
    pub target_rev: i64,
    pub dry_run: bool,
    pub applied_rev: i64,
    pub restored: usize,
    pub recreated: usize,
    pub deleted: usize,
    pub actions: Vec<RewindAction>,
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
            mime TEXT NOT NULL DEFAULT 'application/octet-stream',
            sha256 TEXT NOT NULL,
            chunk_hashes TEXT NOT NULL,
            updated_at INTEGER NOT NULL,
            updated_by TEXT NOT NULL,
            deleted_at INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_drive_versions_path ON drive_versions(space, path, rev DESC);
        CREATE INDEX IF NOT EXISTS idx_drive_versions_rev ON drive_versions(space, rev DESC);

        CREATE TABLE IF NOT EXISTS drive_snapshots (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            space TEXT NOT NULL,
            prefix TEXT NOT NULL DEFAULT '',
            rev INTEGER NOT NULL,
            name TEXT NOT NULL,
            note TEXT NOT NULL DEFAULT '',
            created_at INTEGER NOT NULL,
            created_by TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_drive_snapshots_space ON drive_snapshots(space, rev DESC);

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

    // Safe additive migrations for existing Chute databases.
    let mut has_deleted_at = false;
    let mut has_mime = false;
    {
        let mut stmt = conn.prepare("PRAGMA table_info(drive_versions)")?;
        let cols = stmt.query_map([], |r| r.get::<_, String>(1))?;
        for col in cols.flatten() {
            if col == "deleted_at" {
                has_deleted_at = true;
            } else if col == "mime" {
                has_mime = true;
            }
        }
    }
    if !has_deleted_at {
        conn.execute(
            "ALTER TABLE drive_versions ADD COLUMN deleted_at INTEGER",
            [],
        )?;
    }
    if !has_mime {
        conn.execute(
            "ALTER TABLE drive_versions ADD COLUMN mime TEXT NOT NULL DEFAULT 'application/octet-stream'",
            [],
        )?;
    }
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

fn row_to_drive_version(r: &rusqlite::Row<'_>) -> rusqlite::Result<DriveVersion> {
    let chunks_raw: String = r.get(7)?;
    Ok(DriveVersion {
        id: r.get(0)?,
        space: r.get(1)?,
        path: r.get(2)?,
        rev: r.get(3)?,
        size: r.get::<_, i64>(4)?.max(0) as u64,
        mime: r.get(5)?,
        sha256: r.get(6)?,
        chunk_hashes: serde_json::from_str(&chunks_raw).unwrap_or_default(),
        updated_at: r.get(8)?,
        updated_by: r.get(9)?,
        deleted_at: r.get(10)?,
    })
}

fn archive_node_to_versions(tx: &rusqlite::Transaction<'_>, node: &DriveNode) -> Result<()> {
    let exists: Option<i64> = tx
        .query_row(
            "SELECT 1 FROM drive_versions WHERE space = ?1 AND path = ?2 AND rev = ?3",
            params![node.space, node.path, node.rev],
            |r| r.get(0),
        )
        .optional()?;
    if exists.is_some() {
        return Ok(());
    }
    let chunks_json = serde_json::to_string(&node.chunk_hashes)?;
    tx.execute(
        "INSERT INTO drive_versions(space, path, rev, size, mime, sha256, chunk_hashes, updated_at, updated_by, deleted_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            node.space,
            node.path,
            node.rev,
            node.size as i64,
            node.mime,
            node.sha256,
            chunks_json,
            node.updated_at,
            node.updated_by,
            node.deleted_at
        ],
    )?;
    Ok(())
}

fn ensure_parent_dirs_tx(
    tx: &rusqlite::Transaction<'_>,
    space: &Space,
    norm_path: &str,
    now: i64,
    device: &str,
) -> Result<()> {
    let mut prefix = String::new();
    let segments: Vec<&str> = norm_path.split('/').collect();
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
            let dir_rev = next_rev(tx)?;
            tx.execute(
                "INSERT INTO drive_nodes(space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at)
                 VALUES (?1, ?2, 'dir', 0, 'inode/directory', '', '[]', ?3, ?4, ?5, NULL)
                 ON CONFLICT(space, path) DO UPDATE SET
                    kind='dir', size=0, mime='inode/directory', sha256='', chunk_hashes='[]',
                    rev=excluded.rev, updated_at=excluded.updated_at, updated_by=excluded.updated_by, deleted_at=NULL",
                params![space.as_str(), prefix, dir_rev, now, device],
            )?;
        }
    }
    Ok(())
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() {
        return true;
    }
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Computes a unified line diff with `ctx` lines of surrounding context.
/// Returns `(added_lines, removed_lines, unified_diff_text)`.
pub fn unified_text_diff(old_text: &str, new_text: &str, ctx: usize) -> (usize, usize, String) {
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();
    let n = old_lines.len();
    let m = new_lines.len();

    // Guard memory on huge line counts: fall back to direct old/new hunk if >4000x4000 cells.
    if n.saturating_mul(m) > 16_000_000 {
        let mut out = format!("@@ -1,{n} +1,{m} @@\n");
        for l in &old_lines {
            out.push('-');
            out.push_str(l);
            out.push('\n');
        }
        for l in &new_lines {
            out.push('+');
            out.push_str(l);
            out.push('\n');
        }
        return (m, n, out);
    }

    // Standard LCS dynamic programming table (exact minimal edit script).
    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if old_lines[i] == new_lines[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Op {
        Eq,
        Del,
        Add,
    }
    let mut ops: Vec<(Op, usize, usize, &str)> = Vec::with_capacity(n + m);
    let (mut i, mut j) = (0usize, 0usize);
    let (mut added, mut removed) = (0usize, 0usize);
    while i < n && j < m {
        if old_lines[i] == new_lines[j] {
            ops.push((Op::Eq, i + 1, j + 1, old_lines[i]));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            ops.push((Op::Del, i + 1, j + 1, old_lines[i]));
            removed += 1;
            i += 1;
        } else {
            ops.push((Op::Add, i + 1, j + 1, new_lines[j]));
            added += 1;
            j += 1;
        }
    }
    while i < n {
        ops.push((Op::Del, i + 1, j + 1, old_lines[i]));
        removed += 1;
        i += 1;
    }
    while j < m {
        ops.push((Op::Add, i + 1, j + 1, new_lines[j]));
        added += 1;
        j += 1;
    }

    if added == 0 && removed == 0 {
        return (0, 0, String::new());
    }

    // Group changes into hunks with `ctx` lines of context.
    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for (idx, (op, _, _, _)) in ops.iter().enumerate() {
        if *op != Op::Eq {
            let start = idx.saturating_sub(ctx);
            let end = (idx + ctx + 1).min(ops.len());
            if let Some(last) = ranges.last_mut()
                && start <= last.1
            {
                last.1 = last.1.max(end);
                continue;
            }
            ranges.push((start, end));
        }
    }

    let mut out = String::new();
    for (start, end) in ranges {
        let slice = &ops[start..end];
        let old_start = slice.first().map(|x| x.1).unwrap_or(1);
        let new_start = slice.first().map(|x| x.2).unwrap_or(1);
        let old_count = slice.iter().filter(|x| x.0 != Op::Add).count();
        let new_count = slice.iter().filter(|x| x.0 != Op::Del).count();
        out.push_str(&format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@\n"
        ));
        for (op, _, _, line) in slice {
            match op {
                Op::Eq => out.push(' '),
                Op::Del => out.push('-'),
                Op::Add => out.push('+'),
            }
            out.push_str(line);
            out.push('\n');
        }
    }
    (added, removed, out)
}

/// Smart tiered version retention (Dropbox / Proton Drive style):
/// - Never prunes versions pinned by any named `drive_snapshots` checkpoint.
/// - Keeps every version from the last 30 days.
/// - Keeps 1/day for versions 30-180 days old.
/// - Keeps 1/month (up to 12) for versions older than 180 days.
fn prune_drive_versions_tx(tx: &rusqlite::Transaction<'_>, now: i64) -> Result<usize> {
    let mut snapshots: Vec<(String, String, i64)> = Vec::new();
    {
        let mut stmt = tx.prepare("SELECT space, prefix, rev FROM drive_snapshots")?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
            ))
        })?;
        for r in rows {
            snapshots.push(r?);
        }
    }

    // Load all archived versions grouped by (space, path).
    type VersionEntry = (i64, i64, i64);
    let mut by_file: HashMap<(String, String), Vec<VersionEntry>> = HashMap::new();
    {
        let mut stmt = tx.prepare(
            "SELECT id, space, path, rev, updated_at FROM drive_versions ORDER BY rev DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, i64>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;
        for r in rows {
            let (id, space, path, rev, ts) = r?;
            by_file
                .entry((space, path))
                .or_default()
                .push((id, rev, ts));
        }
    }

    let full_cutoff = now - VERSION_FULL_RETENTION_SECS;
    let daily_cutoff = now - VERSION_DAILY_RETENTION_SECS;
    let mut to_delete: Vec<i64> = Vec::new();

    for ((space, path), versions) in &by_file {
        // Determine version IDs pinned by any snapshot covering (space, path).
        let mut pinned: HashSet<i64> = HashSet::new();
        for (s_space, s_prefix, s_rev) in &snapshots {
            if s_space == space
                && path_matches_prefix(path, s_prefix)
                && let Some((id, _, _)) = versions.iter().find(|(_, rev, _)| rev <= s_rev)
            {
                pinned.insert(*id);
            }
        }

        let mut kept_days: HashSet<i64> = HashSet::new();
        let mut kept_months: HashSet<i64> = HashSet::new();
        for (id, _rev, ts) in versions {
            if pinned.contains(id) || *ts >= full_cutoff {
                continue;
            }
            if *ts >= daily_cutoff {
                let day = ts.div_euclid(86_400);
                if !kept_days.insert(day) {
                    to_delete.push(*id);
                }
            } else {
                let month = ts.div_euclid(30 * 86_400);
                if kept_months.len() >= 12 || !kept_months.insert(month) {
                    to_delete.push(*id);
                }
            }
        }
    }

    for id in &to_delete {
        tx.execute("DELETE FROM drive_versions WHERE id = ?1", [id])?;
    }
    Ok(to_delete.len())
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

        // Archive previous file state (live overwrite OR prior deleted tombstone) for history & rewind.
        if let Some(cur) = &existing
            && cur.kind == "file"
            && (cur.deleted_at.is_some() || cur.sha256 != resolved_sha256 || cur.size != input.size)
        {
            archive_node_to_versions(&tx, cur)?;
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

            // Archive old location before soft-deleting so Rewind can recover pre-move state.
            if node.kind == "file" {
                archive_node_to_versions(&tx, &node)?;
            }
            // Mark old location as soft-deleted tombstone so synced clients remove old local path!
            let del_rev = next_rev(&tx)?;
            tx.execute(
                "UPDATE drive_nodes SET deleted_at = ?1, rev = ?2, updated_at = ?1, updated_by = ?3
                 WHERE space = ?4 AND path = ?5",
                params![now, del_rev, device, from_space.as_str(), node.path],
            )?;

            // If destination already exists as a file, archive it before overwriting.
            let dest_existing: Option<DriveNode> = tx
                .query_row(
                    "SELECT space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at
                     FROM drive_nodes WHERE space = ?1 AND path = ?2",
                    params![to_space.as_str(), new_path],
                    row_to_drive_node,
                )
                .optional()?;
            if let Some(prev_dest) = &dest_existing
                && prev_dest.kind == "file"
            {
                archive_node_to_versions(&tx, prev_dest)?;
            }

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
                let live_node: Option<DriveNode> = tx
                    .query_row(
                        "SELECT space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at
                         FROM drive_nodes WHERE space = ?1 AND path = ?2 AND deleted_at IS NULL",
                        params![space.as_str(), p],
                        row_to_drive_node,
                    )
                    .optional()?;
                if let Some(node) = &live_node {
                    if node.kind == "file" {
                        archive_node_to_versions(&tx, node)?;
                    }
                    let rev = next_rev(&tx)?;
                    tx.execute(
                        "UPDATE drive_nodes SET deleted_at = ?1, rev = ?2, updated_at = ?1, updated_by = ?3
                         WHERE space = ?4 AND path = ?5 AND deleted_at IS NULL",
                        params![now, rev, device, space.as_str(), p],
                    )?;
                }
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
        let existing: Option<DriveNode> = tx
            .query_row(
                "SELECT space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at
                 FROM drive_nodes WHERE space = ?1 AND path = ?2 AND deleted_at IS NOT NULL",
                params![space.as_str(), norm],
                row_to_drive_node,
            )
            .optional()?;
        let Some(prev) = existing else {
            tx.commit()?;
            return Ok(false);
        };
        if prev.kind == "file" {
            archive_node_to_versions(&tx, &prev)?;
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
            "SELECT id, space, path, rev, size, mime, sha256, chunk_hashes, updated_at, updated_by, deleted_at
             FROM drive_versions
             WHERE space = ?1 AND path = ?2 AND deleted_at IS NULL
             ORDER BY rev DESC LIMIT 100",
        )?;
        let rows = stmt.query_map(params![space.as_str(), norm], row_to_drive_version)?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        Ok(out)
    }

    /// Looks up a specific revision of `path` (checking both current `drive_nodes` and archived `drive_versions`).
    pub fn get_drive_version(
        &self,
        space: Space,
        path: &str,
        rev: i64,
    ) -> Result<Option<DriveVersion>> {
        let norm = normalize_drive_path(path)?;
        let conn = self.conn().lock().expect("store mutex poisoned");
        let live: Option<DriveNode> = conn
            .query_row(
                "SELECT space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at
                 FROM drive_nodes WHERE space = ?1 AND path = ?2 AND rev = ?3 AND kind = 'file'",
                params![space.as_str(), norm, rev],
                row_to_drive_node,
            )
            .optional()?;
        if let Some(n) = live
            && n.deleted_at.is_none()
        {
            return Ok(Some(DriveVersion {
                id: 0,
                space: n.space,
                path: n.path,
                rev: n.rev,
                size: n.size,
                mime: n.mime,
                sha256: n.sha256,
                chunk_hashes: n.chunk_hashes,
                updated_at: n.updated_at,
                updated_by: n.updated_by,
                deleted_at: None,
            }));
        }
        conn.query_row(
            "SELECT id, space, path, rev, size, mime, sha256, chunk_hashes, updated_at, updated_by, deleted_at
             FROM drive_versions
             WHERE space = ?1 AND path = ?2 AND rev = ?3 AND deleted_at IS NULL
             ORDER BY id DESC LIMIT 1",
            params![space.as_str(), norm, rev],
            row_to_drive_version,
        )
        .optional()
        .map_err(Into::into)
    }

    /// Restores a file to a specific historical revision `target_rev`.
    /// Non-destructive: archives the current live file first so the restore itself is undoable.
    pub fn restore_drive_version(
        &self,
        space: Space,
        path: &str,
        target_rev: i64,
        device: &str,
    ) -> Result<DriveNode> {
        let norm = normalize_drive_path(path)?;
        let Some(ver) = self.get_drive_version(space.clone(), &norm, target_rev)? else {
            bail!("revision {target_rev} not found for '{norm}'");
        };
        let now = unix_now();
        let mut conn = self.conn().lock().expect("store mutex poisoned");
        let tx = conn.transaction()?;

        for h in &ver.chunk_hashes {
            let exists: Option<i64> = tx
                .query_row("SELECT 1 FROM chunks WHERE sha256 = ?1", [h], |r| r.get(0))
                .optional()?;
            if exists.is_none() {
                bail!("missing chunk {h} for revision {target_rev}");
            }
        }

        let existing: Option<DriveNode> = tx
            .query_row(
                "SELECT space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at
                 FROM drive_nodes WHERE space = ?1 AND path = ?2",
                params![space.as_str(), norm],
                row_to_drive_node,
            )
            .optional()?;
        if let Some(cur) = &existing
            && cur.kind == "file"
        {
            archive_node_to_versions(&tx, cur)?;
        }

        ensure_parent_dirs_tx(&tx, &space, &norm, now, device)?;
        let new_rev = next_rev(&tx)?;
        let mime = if ver.mime.is_empty() {
            mime_guess::from_path(&norm)
                .first_or_octet_stream()
                .essence_str()
                .to_owned()
        } else {
            ver.mime.clone()
        };
        let chunks_json = serde_json::to_string(&ver.chunk_hashes)?;
        tx.execute(
            "INSERT INTO drive_nodes(space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at)
             VALUES (?1, ?2, 'file', ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)
             ON CONFLICT(space, path) DO UPDATE SET
                kind='file', size=excluded.size, mime=excluded.mime,
                sha256=excluded.sha256, chunk_hashes=excluded.chunk_hashes,
                rev=excluded.rev, updated_at=excluded.updated_at,
                updated_by=excluded.updated_by, deleted_at=NULL",
            params![
                space.as_str(),
                norm,
                ver.size as i64,
                mime,
                ver.sha256,
                chunks_json,
                new_rev,
                now,
                device
            ],
        )?;
        tx.commit()?;

        Ok(DriveNode {
            space: space.as_str().to_owned(),
            path: norm,
            kind: "file".to_owned(),
            size: ver.size,
            mime,
            sha256: ver.sha256,
            chunk_hashes: ver.chunk_hashes,
            rev: new_rev,
            updated_at: now,
            updated_by: device.to_owned(),
            deleted_at: None,
        })
    }

    /// Reads and decrypts a version's bytes up to `max_bytes` (returns `None` if version missing
    /// or `Ok(Some((ver, None)))` if larger than `max_bytes`).
    pub fn read_drive_version_bytes(
        &self,
        space: Space,
        path: &str,
        rev: i64,
        max_bytes: usize,
    ) -> Result<Option<(DriveVersion, Option<Vec<u8>>)>> {
        let Some(ver) = self.get_drive_version(space, path, rev)? else {
            return Ok(None);
        };
        if ver.size as usize > max_bytes {
            return Ok(Some((ver, None)));
        }
        let mut buf = Vec::with_capacity(ver.size as usize);
        for h in &ver.chunk_hashes {
            let Some(chunk) = self.get_chunk(h)? else {
                bail!("missing chunk {h}");
            };
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Ok(Some((ver, None)));
            }
            buf.extend_from_slice(&chunk);
        }
        Ok(Some((ver, Some(buf))))
    }

    /// Computes a unified line diff between `from_rev` and `to_rev` (or the current live file when `to_rev` is `None`).
    pub fn diff_drive_versions(
        &self,
        space: Space,
        path: &str,
        from_rev: i64,
        to_rev: Option<i64>,
    ) -> Result<DriveDiffResult> {
        let norm = normalize_drive_path(path)?;
        let resolved_to = match to_rev {
            Some(r) => r,
            None => self
                .get_drive_node(space.clone(), &norm, false)?
                .map(|n| n.rev)
                .ok_or_else(|| anyhow::anyhow!("file '{norm}' not found"))?,
        };
        let (from_ver, from_bytes) = self
            .read_drive_version_bytes(space.clone(), &norm, from_rev, MAX_DIFF_BYTES)?
            .ok_or_else(|| anyhow::anyhow!("revision {from_rev} not found for '{norm}'"))?;
        let (to_ver, to_bytes) = self
            .read_drive_version_bytes(space, &norm, resolved_to, MAX_DIFF_BYTES)?
            .ok_or_else(|| anyhow::anyhow!("revision {resolved_to} not found for '{norm}'"))?;

        let (is_text, added, removed, diff) = match (from_bytes, to_bytes) {
            (Some(fb), Some(tb)) => {
                if !fb.contains(&0)
                    && !tb.contains(&0)
                    && let (Ok(old_s), Ok(new_s)) =
                        (std::str::from_utf8(&fb), std::str::from_utf8(&tb))
                {
                    let (a, r, d) = unified_text_diff(old_s, new_s, 3);
                    (true, a, r, d)
                } else {
                    (false, 0, 0, String::new())
                }
            }
            _ => (false, 0, 0, String::new()),
        };

        Ok(DriveDiffResult {
            path: norm,
            from_rev,
            to_rev: resolved_to,
            is_text,
            from_size: from_ver.size,
            to_size: to_ver.size,
            from_sha256: from_ver.sha256,
            to_sha256: to_ver.sha256,
            added,
            removed,
            diff,
        })
    }

    /// Creates an instant O(1) named checkpoint pinning the current revision of `space`/`prefix`.
    pub fn create_drive_snapshot(
        &self,
        space: Space,
        prefix: &str,
        name: &str,
        note: &str,
        device: &str,
    ) -> Result<DriveSnapshot> {
        let clean_name = name.trim();
        if clean_name.is_empty() {
            bail!("snapshot name cannot be empty");
        }
        let clean_prefix = if prefix.trim().is_empty() {
            String::new()
        } else {
            normalize_drive_path(prefix)?
        };
        let now = unix_now();
        let mut conn = self.conn().lock().expect("store mutex poisoned");
        let tx = conn.transaction()?;
        let rev: i64 = tx.query_row(
            "SELECT value FROM drive_meta WHERE key = 'latest_rev'",
            [],
            |r| r.get(0),
        )?;
        tx.execute(
            "INSERT INTO drive_snapshots(space, prefix, rev, name, note, created_at, created_by)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                space.as_str(),
                clean_prefix,
                rev,
                clean_name,
                note.trim(),
                now,
                device
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(DriveSnapshot {
            id,
            space: space.as_str().to_owned(),
            prefix: clean_prefix,
            rev,
            name: clean_name.to_owned(),
            note: note.trim().to_owned(),
            created_at: now,
            created_by: device.to_owned(),
        })
    }

    pub fn list_drive_snapshots(
        &self,
        space: Space,
        prefix: Option<&str>,
    ) -> Result<Vec<DriveSnapshot>> {
        let norm_prefix = match prefix.map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => Some(normalize_drive_path(p)?),
            None => None,
        };
        let conn = self.conn().lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, space, prefix, rev, name, note, created_at, created_by
             FROM drive_snapshots WHERE space = ?1 ORDER BY rev DESC, id DESC LIMIT 100",
        )?;
        let rows = stmt.query_map([space.as_str()], |r| {
            Ok(DriveSnapshot {
                id: r.get(0)?,
                space: r.get(1)?,
                prefix: r.get(2)?,
                rev: r.get(3)?,
                name: r.get(4)?,
                note: r.get(5)?,
                created_at: r.get(6)?,
                created_by: r.get(7)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            let s = r?;
            if let Some(ref pfx) = norm_prefix
                && !s.prefix.is_empty()
                && s.prefix != *pfx
                && !pfx.starts_with(&format!("{}/", s.prefix))
            {
                continue;
            }
            out.push(s);
        }
        Ok(out)
    }

    pub fn delete_drive_snapshot(&self, space: Space, id: i64) -> Result<bool> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let changed = conn.execute(
            "DELETE FROM drive_snapshots WHERE space = ?1 AND id = ?2",
            params![space.as_str(), id],
        )?;
        Ok(changed > 0)
    }

    /// Lists recent timeline activity points (grouped by timestamp) for clickable folder rewind.
    pub fn list_drive_timeline(
        &self,
        space: Space,
        prefix: Option<&str>,
        limit: usize,
    ) -> Result<Vec<TimelinePoint>> {
        let norm_prefix = match prefix.map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => normalize_drive_path(p)?,
            None => String::new(),
        };
        let conn = self.conn().lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT rev, path, updated_at, updated_by FROM drive_nodes WHERE space = ?1 AND kind = 'file'
             UNION ALL
             SELECT rev, path, updated_at, updated_by FROM drive_versions WHERE space = ?1
             ORDER BY rev DESC LIMIT 500",
        )?;
        let rows = stmt.query_map([space.as_str()], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, String>(3)?,
            ))
        })?;
        let mut grouped: BTreeMap<i64, TimelinePoint> = BTreeMap::new();
        for row in rows {
            let (rev, path, ts, by) = row?;
            if !path_matches_prefix(&path, &norm_prefix) {
                continue;
            }
            // Group bursts within 5-second windows so batch saves appear as one clean restore point.
            let bucket = ts / 5;
            grouped
                .entry(bucket)
                .and_modify(|pt| {
                    if rev > pt.rev {
                        pt.rev = rev;
                        pt.updated_at = ts;
                        pt.updated_by = by.clone();
                    }
                    pt.paths_changed += 1;
                })
                .or_insert_with(|| TimelinePoint {
                    rev,
                    updated_at: ts,
                    updated_by: by,
                    paths_changed: 1,
                    sample_path: path,
                });
        }
        let mut points: Vec<TimelinePoint> = grouped.into_values().collect();
        points.sort_by_key(|a| std::cmp::Reverse(a.rev));
        points.truncate(limit.clamp(1, 100));
        Ok(points)
    }

    /// Reconstructs and optionally applies the exact tree state of `space`/`prefix` at `target_rev`
    /// (or `target_ts`). Non-destructive: archives current states before mutating so even a rewind
    /// can be undone.
    pub fn rewind_drive(
        &self,
        space: Space,
        prefix: Option<&str>,
        target_rev: Option<i64>,
        target_ts: Option<i64>,
        dry_run: bool,
        device: &str,
    ) -> Result<RewindResult> {
        let norm_prefix = match prefix.map(str::trim).filter(|s| !s.is_empty()) {
            Some(p) => normalize_drive_path(p)?,
            None => String::new(),
        };
        let now = unix_now();
        let mut conn = self.conn().lock().expect("store mutex poisoned");
        let tx = conn.transaction()?;

        let resolved_rev = match (target_rev, target_ts) {
            (Some(r), _) => r,
            (None, Some(ts)) => tx.query_row(
                "SELECT COALESCE(MAX(rev), 0) FROM (
                         SELECT rev FROM drive_nodes WHERE space = ?1 AND updated_at <= ?2
                         UNION ALL
                         SELECT rev FROM drive_versions WHERE space = ?1 AND updated_at <= ?2
                     )",
                params![space.as_str(), ts],
                |r| r.get::<_, i64>(0),
            )?,
            (None, None) => bail!("must provide either target_rev or target_ts"),
        };

        // Load all current file nodes under (space, prefix).
        let mut current_map: HashMap<String, DriveNode> = HashMap::new();
        {
            let mut stmt = tx.prepare(
                "SELECT space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at
                 FROM drive_nodes WHERE space = ?1 AND kind = 'file'",
            )?;
            let rows = stmt.query_map([space.as_str()], row_to_drive_node)?;
            for r in rows {
                let n = r?;
                if path_matches_prefix(&n.path, &norm_prefix) {
                    current_map.insert(n.path.clone(), n);
                }
            }
        }

        // Compute target state at `resolved_rev` for every file path under (space, prefix).
        #[derive(Clone)]
        struct HistState {
            rev: i64,
            size: u64,
            mime: String,
            sha256: String,
            chunk_hashes: Vec<String>,
            deleted_at: Option<i64>,
        }
        let mut target_map: HashMap<String, HistState> = HashMap::new();
        for (p, n) in &current_map {
            if n.rev <= resolved_rev {
                target_map.insert(
                    p.clone(),
                    HistState {
                        rev: n.rev,
                        size: n.size,
                        mime: n.mime.clone(),
                        sha256: n.sha256.clone(),
                        chunk_hashes: n.chunk_hashes.clone(),
                        deleted_at: n.deleted_at,
                    },
                );
            }
        }
        {
            let mut stmt = tx.prepare(
                "SELECT id, space, path, rev, size, mime, sha256, chunk_hashes, updated_at, updated_by, deleted_at
                 FROM drive_versions WHERE space = ?1 AND rev <= ?2 ORDER BY rev ASC",
            )?;
            let rows =
                stmt.query_map(params![space.as_str(), resolved_rev], row_to_drive_version)?;
            for r in rows {
                let v = r?;
                if !path_matches_prefix(&v.path, &norm_prefix) {
                    continue;
                }
                let replace = target_map.get(&v.path).is_none_or(|cur| v.rev >= cur.rev);
                if replace {
                    target_map.insert(
                        v.path,
                        HistState {
                            rev: v.rev,
                            size: v.size,
                            mime: v.mime,
                            sha256: v.sha256,
                            chunk_hashes: v.chunk_hashes,
                            deleted_at: v.deleted_at,
                        },
                    );
                }
            }
        }

        let mut all_paths: Vec<String> = current_map
            .keys()
            .chain(target_map.keys())
            .cloned()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        all_paths.sort();

        let mut actions = Vec::new();
        let mut restored = 0usize;
        let mut recreated = 0usize;
        let mut deleted = 0usize;

        for p in all_paths {
            let cur = current_map.get(&p);
            let cur_live = cur.filter(|n| n.deleted_at.is_none());
            let tgt = target_map.get(&p);
            let tgt_live = tgt.filter(|s| s.deleted_at.is_none());

            match (cur_live, tgt_live) {
                (None, None) => {}
                (Some(c), Some(t)) if c.sha256 == t.sha256 && c.size == t.size => {}
                (Some(c), Some(t)) => {
                    actions.push(RewindAction {
                        path: p.clone(),
                        action: "restore".to_owned(),
                        from_rev: Some(c.rev),
                        to_rev: Some(t.rev),
                    });
                    restored += 1;
                    if !dry_run {
                        for h in &t.chunk_hashes {
                            let ok: Option<i64> = tx
                                .query_row("SELECT 1 FROM chunks WHERE sha256 = ?1", [h], |r| {
                                    r.get(0)
                                })
                                .optional()?;
                            if ok.is_none() {
                                bail!("cannot rewind '{p}': chunk {h} was already pruned");
                            }
                        }
                        archive_node_to_versions(&tx, c)?;
                        let new_rev = next_rev(&tx)?;
                        let chunks_json = serde_json::to_string(&t.chunk_hashes)?;
                        tx.execute(
                            "UPDATE drive_nodes SET size=?1, mime=?2, sha256=?3, chunk_hashes=?4, rev=?5, updated_at=?6, updated_by=?7, deleted_at=NULL
                             WHERE space=?8 AND path=?9",
                            params![
                                t.size as i64,
                                t.mime,
                                t.sha256,
                                chunks_json,
                                new_rev,
                                now,
                                device,
                                space.as_str(),
                                p
                            ],
                        )?;
                    }
                }
                (None, Some(t)) => {
                    actions.push(RewindAction {
                        path: p.clone(),
                        action: "recreate".to_owned(),
                        from_rev: cur.map(|c| c.rev),
                        to_rev: Some(t.rev),
                    });
                    recreated += 1;
                    if !dry_run {
                        for h in &t.chunk_hashes {
                            let ok: Option<i64> = tx
                                .query_row("SELECT 1 FROM chunks WHERE sha256 = ?1", [h], |r| {
                                    r.get(0)
                                })
                                .optional()?;
                            if ok.is_none() {
                                bail!("cannot rewind '{p}': chunk {h} was already pruned");
                            }
                        }
                        if let Some(c) = cur {
                            archive_node_to_versions(&tx, c)?;
                        }
                        ensure_parent_dirs_tx(&tx, &space, &p, now, device)?;
                        let new_rev = next_rev(&tx)?;
                        let chunks_json = serde_json::to_string(&t.chunk_hashes)?;
                        tx.execute(
                            "INSERT INTO drive_nodes(space, path, kind, size, mime, sha256, chunk_hashes, rev, updated_at, updated_by, deleted_at)
                             VALUES (?1, ?2, 'file', ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)
                             ON CONFLICT(space, path) DO UPDATE SET
                                kind='file', size=excluded.size, mime=excluded.mime,
                                sha256=excluded.sha256, chunk_hashes=excluded.chunk_hashes,
                                rev=excluded.rev, updated_at=excluded.updated_at,
                                updated_by=excluded.updated_by, deleted_at=NULL",
                            params![
                                space.as_str(),
                                p,
                                t.size as i64,
                                t.mime,
                                t.sha256,
                                chunks_json,
                                new_rev,
                                now,
                                device
                            ],
                        )?;
                    }
                }
                (Some(c), None) => {
                    actions.push(RewindAction {
                        path: p.clone(),
                        action: "delete".to_owned(),
                        from_rev: Some(c.rev),
                        to_rev: None,
                    });
                    deleted += 1;
                    if !dry_run {
                        archive_node_to_versions(&tx, c)?;
                        let new_rev = next_rev(&tx)?;
                        tx.execute(
                            "UPDATE drive_nodes SET deleted_at=?1, rev=?2, updated_at=?1, updated_by=?3
                             WHERE space=?4 AND path=?5",
                            params![now, new_rev, device, space.as_str(), p],
                        )?;
                    }
                }
            }
        }

        let applied_rev: i64 = tx.query_row(
            "SELECT value FROM drive_meta WHERE key = 'latest_rev'",
            [],
            |r| r.get(0),
        )?;
        if !dry_run {
            tx.commit()?;
        }

        Ok(RewindResult {
            space: space.as_str().to_owned(),
            prefix: norm_prefix,
            target_rev: resolved_rev,
            dry_run,
            applied_rev,
            restored,
            recreated,
            deleted,
            actions,
        })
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
            let _ = prune_drive_versions_tx(&tx, now)?;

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
