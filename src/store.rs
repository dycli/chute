use crate::crypto::ChunkCipher;
use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::fs::File;
use tokio::io::AsyncWriteExt;

pub const INLINE_TEXT_MAX_BYTES: usize = 256 * 1024;
pub const LIST_INLINE_TEXT_MAX_BYTES: usize = 16 * 1024;
pub const MAX_PREVIEW_CHARS: usize = 200;
const MAX_FILENAME_CHARS: usize = 180;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ItemMeta {
    pub id: i64,
    pub kind: String,
    pub mime: String,
    pub filename: Option<String>,
    pub size: u64,
    pub sha256: String,
    pub preview: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    pub source_device: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_device: Option<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct InsertOutcome {
    pub item: ItemMeta,
    pub deduped: bool,
}

#[derive(Debug, Clone)]
pub enum ItemContentSource {
    Inline(Vec<u8>),
    BlobPath(PathBuf),
}

#[derive(Debug, Clone)]
pub struct ItemContent {
    pub meta: ItemMeta,
    pub source: ItemContentSource,
}

#[derive(Debug, Clone)]
pub struct NewItem {
    pub kind: String,
    pub mime: String,
    pub filename: Option<String>,
    pub size: u64,
    pub sha256: String,
    pub preview: String,
    pub text_body: Option<String>,
    pub blob_path: Option<String>,
    pub source_device: String,
    pub target_device: Option<String>,
    pub created_at: i64,
    pub expires_at: Option<i64>,
}

pub struct Store {
    conn: Mutex<Connection>,
    blobs_dir: PathBuf,
    chunks_dir: PathBuf,
    tmp_dir: PathBuf,
    ttl_secs: i64,
    blob_ttl_secs: i64,
    cipher: ChunkCipher,
}

pub struct BlobStage {
    tmp_path: PathBuf,
    file: Option<File>,
    hasher: Sha256,
    size: u64,
    max_bytes: u64,
    finalized: bool,
}

#[derive(Debug, Clone)]
pub struct StagedBlob {
    pub sha256: String,
    pub size: u64,
    pub rel_path: String,
}

#[derive(Debug, thiserror::Error)]
pub enum StageError {
    #[error("payload exceeds maximum size of {0} bytes")]
    TooLarge(u64),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

impl BlobStage {
    pub async fn write_chunk(&mut self, chunk: &[u8]) -> std::result::Result<(), StageError> {
        let next = self.size.saturating_add(chunk.len() as u64);
        if next > self.max_bytes {
            self.abort().await;
            return Err(StageError::TooLarge(self.max_bytes));
        }
        if let Some(file) = self.file.as_mut() {
            file.write_all(chunk).await?;
        }
        self.hasher.update(chunk);
        self.size = next;
        Ok(())
    }

    pub async fn abort(&mut self) {
        self.file = None;
        if !self.finalized {
            self.finalized = true;
            let _ = tokio::fs::remove_file(&self.tmp_path).await;
        }
    }

    pub async fn finish(mut self, blobs_dir: &Path) -> Result<StagedBlob> {
        if let Some(mut file) = self.file.take() {
            file.flush().await?;
            file.sync_all().await?;
        }
        let sha256 = hex::encode(self.hasher.clone().finalize());
        let prefix = &sha256[..2];
        let rel_path = format!("{prefix}/{sha256}");
        let shard_dir = blobs_dir.join(prefix);
        tokio::fs::create_dir_all(&shard_dir).await?;
        let final_path = shard_dir.join(&sha256);

        if tokio::fs::try_exists(&final_path).await.unwrap_or(false) {
            let _ = tokio::fs::remove_file(&self.tmp_path).await;
        } else {
            tokio::fs::rename(&self.tmp_path, &final_path)
                .await
                .with_context(|| {
                    format!(
                        "renaming staged blob {} to {}",
                        self.tmp_path.display(),
                        final_path.display()
                    )
                })?;
        }
        self.finalized = true;
        Ok(StagedBlob {
            sha256,
            size: self.size,
            rel_path,
        })
    }
}

impl Drop for BlobStage {
    fn drop(&mut self) {
        if !self.finalized {
            let _ = std::fs::remove_file(&self.tmp_path);
        }
    }
}

impl Store {
    pub fn open(data_dir: &Path, ttl_secs: i64, blob_ttl_secs: i64) -> Result<Self> {
        Self::open_with_cipher(data_dir, ttl_secs, blob_ttl_secs, ChunkCipher::disabled())
    }

    pub fn open_with_cipher(
        data_dir: &Path,
        ttl_secs: i64,
        blob_ttl_secs: i64,
        cipher: ChunkCipher,
    ) -> Result<Self> {
        let blobs_dir = data_dir.join("blobs");
        let chunks_dir = data_dir.join("chunks");
        let tmp_dir = blobs_dir.join(".tmp");
        std::fs::create_dir_all(&tmp_dir)
            .with_context(|| format!("creating data directory {}", tmp_dir.display()))?;
        std::fs::create_dir_all(&chunks_dir)
            .with_context(|| format!("creating chunks directory {}", chunks_dir.display()))?;

        let db_path = data_dir.join("chute.db");
        let conn = Connection::open(&db_path)
            .with_context(|| format!("opening SQLite database {}", db_path.display()))?;

        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA busy_timeout = 5000;
            CREATE TABLE IF NOT EXISTS items (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                kind TEXT NOT NULL,
                mime TEXT NOT NULL,
                filename TEXT,
                size INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                preview TEXT NOT NULL,
                text_body TEXT,
                blob_path TEXT,
                source_device TEXT NOT NULL,
                target_device TEXT,
                created_at INTEGER NOT NULL,
                expires_at INTEGER
            );
            CREATE INDEX IF NOT EXISTS idx_items_sha256 ON items(sha256);
            CREATE INDEX IF NOT EXISTS idx_items_expires_at ON items(expires_at);
            ",
        )
        .context("initializing SQLite schema")?;

        let has_target_col: bool = conn
            .prepare("PRAGMA table_info(items)")?
            .query_map([], |r| r.get::<_, String>(1))?
            .filter_map(|r| r.ok())
            .any(|name| name == "target_device");
        if !has_target_col {
            conn.execute("ALTER TABLE items ADD COLUMN target_device TEXT", [])
                .context("migrating items table to add target_device")?;
        }

        crate::drive::init_drive_schema(&conn)?;
        crate::accounts::init_accounts_schema(&conn)?;
        crate::vault::init_vault_schema(&conn)?;

        Ok(Self {
            conn: Mutex::new(conn),
            blobs_dir,
            chunks_dir,
            tmp_dir,
            ttl_secs,
            blob_ttl_secs,
            cipher,
        })
    }

    pub(crate) fn conn(&self) -> &Mutex<Connection> {
        &self.conn
    }

    pub fn blobs_dir(&self) -> &Path {
        &self.blobs_dir
    }

    pub fn chunks_dir(&self) -> &Path {
        &self.chunks_dir
    }

    pub fn cipher(&self) -> &ChunkCipher {
        &self.cipher
    }

    pub fn ttl_secs(&self) -> i64 {
        self.ttl_secs
    }

    pub fn blob_ttl_secs(&self) -> i64 {
        self.blob_ttl_secs
    }

    pub async fn begin_blob(&self, max_bytes: u64) -> Result<BlobStage> {
        tokio::fs::create_dir_all(&self.tmp_dir).await?;
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp_path = self
            .tmp_dir
            .join(format!("upload-{}-{n}.tmp", std::process::id()));
        let file = File::create(&tmp_path)
            .await
            .with_context(|| format!("creating staging file {}", tmp_path.display()))?;
        Ok(BlobStage {
            tmp_path,
            file: Some(file),
            hasher: Sha256::new(),
            size: 0,
            max_bytes,
            finalized: false,
        })
    }

    pub async fn store_text(
        &self,
        text: String,
        requested_kind: Option<&str>,
        mime: Option<&str>,
        filename: Option<&str>,
        source_device: String,
    ) -> Result<InsertOutcome> {
        self.store_text_targeted(text, requested_kind, mime, filename, source_device, None)
            .await
    }

    pub async fn store_text_targeted(
        &self,
        text: String,
        requested_kind: Option<&str>,
        mime: Option<&str>,
        filename: Option<&str>,
        source_device: String,
        target_device: Option<String>,
    ) -> Result<InsertOutcome> {
        self.store_text_for_user(
            1,
            text,
            requested_kind,
            mime,
            filename,
            source_device,
            target_device,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn store_text_for_user(
        &self,
        owner_id: i64,
        text: String,
        requested_kind: Option<&str>,
        mime: Option<&str>,
        filename: Option<&str>,
        source_device: String,
        target_device: Option<String>,
    ) -> Result<InsertOutcome> {
        let now = unix_now();
        let kind = classify_text_kind(&text, requested_kind)?;
        let mime = mime
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("text/plain; charset=utf-8")
            .to_owned();
        let filename = filename.map(|f| sanitize_filename(Some(f), "clipboard.txt"));
        let bytes = text.as_bytes();
        let size = bytes.len() as u64;
        let preview = make_text_preview(&text);

        if bytes.len() <= INLINE_TEXT_MAX_BYTES {
            let sha256 = sha256_hex(bytes);
            let expires_at = compute_expiry(now, self.ttl_secs);
            return self.insert_item_for_user(
                owner_id,
                NewItem {
                    kind,
                    mime,
                    filename,
                    size,
                    sha256,
                    preview,
                    text_body: Some(text),
                    blob_path: None,
                    source_device,
                    target_device,
                    created_at: now,
                    expires_at,
                },
            );
        }

        let mut stage = self.begin_blob(u64::MAX).await?;
        stage
            .write_chunk(bytes)
            .await
            .map_err(|e| anyhow::anyhow!(e))?;
        let staged = stage.finish(&self.blobs_dir).await?;
        let expires_at = compute_expiry(now, self.blob_ttl_secs);
        self.insert_item_for_user(
            owner_id,
            NewItem {
                kind,
                mime,
                filename,
                size: staged.size,
                sha256: staged.sha256,
                preview,
                text_body: None,
                blob_path: Some(staged.rel_path),
                source_device,
                target_device,
                created_at: now,
                expires_at,
            },
        )
    }

    pub fn store_staged_blob(
        &self,
        staged: StagedBlob,
        kind: &str,
        mime: String,
        filename: Option<String>,
        source_device: String,
    ) -> Result<InsertOutcome> {
        self.store_staged_blob_for_user(1, staged, kind, mime, filename, source_device, None)
    }

    pub fn store_staged_blob_targeted(
        &self,
        staged: StagedBlob,
        kind: &str,
        mime: String,
        filename: Option<String>,
        source_device: String,
        target_device: Option<String>,
    ) -> Result<InsertOutcome> {
        self.store_staged_blob_for_user(
            1,
            staged,
            kind,
            mime,
            filename,
            source_device,
            target_device,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn store_staged_blob_for_user(
        &self,
        owner_id: i64,
        staged: StagedBlob,
        kind: &str,
        mime: String,
        filename: Option<String>,
        source_device: String,
        target_device: Option<String>,
    ) -> Result<InsertOutcome> {
        let now = unix_now();
        let kind = validate_kind(kind)?;
        let fallback = default_filename_for_mime(&kind, &mime);
        let safe_name = sanitize_filename(filename.as_deref(), fallback);
        let preview = make_binary_preview(&safe_name, staged.size);
        let expires_at = compute_expiry(now, self.blob_ttl_secs);

        self.insert_item_for_user(
            owner_id,
            NewItem {
                kind,
                mime,
                filename: Some(safe_name),
                size: staged.size,
                sha256: staged.sha256,
                preview,
                text_body: None,
                blob_path: Some(staged.rel_path),
                source_device,
                target_device,
                created_at: now,
                expires_at,
            },
        )
    }

    pub fn insert_item(&self, item: NewItem) -> Result<InsertOutcome> {
        self.insert_item_for_user(1, item)
    }

    pub fn insert_item_for_user(&self, owner_id: i64, item: NewItem) -> Result<InsertOutcome> {
        let mut conn = self.conn.lock().expect("store mutex poisoned");
        let tx = conn.transaction()?;

        let latest: Option<ItemMeta> = tx
            .query_row(
                "SELECT id, kind, mime, filename, size, sha256, preview, text_body, source_device, target_device, created_at, expires_at
                 FROM items WHERE owner_id = ?1 ORDER BY id DESC LIMIT 1",
                [owner_id],
                row_to_meta_with_text,
            )
            .optional()?;

        if let Some(existing) = latest
            && existing.sha256 == item.sha256
            && existing.kind == item.kind
            && existing.filename == item.filename
            && existing.target_device == item.target_device
        {
            tx.commit()?;
            return Ok(InsertOutcome {
                item: existing,
                deduped: true,
            });
        }

        tx.execute(
            "DELETE FROM items WHERE owner_id = ?1 AND sha256 = ?2 AND kind = ?3 AND filename IS ?4 AND target_device IS ?5",
            params![owner_id, item.sha256, item.kind, item.filename, item.target_device],
        )?;

        tx.execute(
            "INSERT INTO items(owner_id, kind, mime, filename, size, sha256, preview, text_body, blob_path, source_device, target_device, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
            params![
                owner_id,
                item.kind,
                item.mime,
                item.filename,
                item.size as i64,
                item.sha256,
                item.preview,
                item.text_body,
                item.blob_path,
                item.source_device,
                item.target_device,
                item.created_at,
                item.expires_at,
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;

        let text = item.text_body.filter(|t| {
            (item.kind == "text" || item.kind == "url") && t.len() <= INLINE_TEXT_MAX_BYTES
        });

        Ok(InsertOutcome {
            item: ItemMeta {
                id,
                kind: item.kind,
                mime: item.mime,
                filename: item.filename,
                size: item.size,
                sha256: item.sha256,
                preview: item.preview,
                text,
                source_device: item.source_device,
                target_device: item.target_device,
                created_at: item.created_at,
                expires_at: item.expires_at,
            },
            deduped: false,
        })
    }

    pub fn list_items(
        &self,
        limit: usize,
        before: Option<i64>,
        query: Option<&str>,
    ) -> Result<Vec<ItemMeta>> {
        self.list_items_for_user(1, limit, before, query)
    }

    pub fn list_items_for_user(
        &self,
        owner_id: i64,
        limit: usize,
        before: Option<i64>,
        query: Option<&str>,
    ) -> Result<Vec<ItemMeta>> {
        let limit = limit.clamp(1, 200) as i64;
        let conn = self.conn.lock().expect("store mutex poisoned");

        let q = query
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| format!("%{}%", escape_like(&s.to_lowercase())));

        let max_inline = LIST_INLINE_TEXT_MAX_BYTES as i64;
        let mut items = Vec::new();
        match (before, q) {
            (Some(before_id), Some(pattern)) => {
                let mut stmt = conn.prepare(
                    "SELECT id, kind, mime, filename, size, sha256, preview,
                            CASE WHEN kind IN ('text', 'url') AND text_body IS NOT NULL AND LENGTH(CAST(text_body AS BLOB)) <= ?5 THEN text_body ELSE NULL END,
                            source_device, target_device, created_at, expires_at
                     FROM items
                     WHERE owner_id = ?1
                       AND id < ?2
                       AND (LOWER(preview) LIKE ?3 ESCAPE '\\'
                            OR LOWER(COALESCE(filename, '')) LIKE ?3 ESCAPE '\\'
                            OR LOWER(COALESCE(text_body, '')) LIKE ?3 ESCAPE '\\'
                            OR LOWER(source_device) LIKE ?3 ESCAPE '\\')
                     ORDER BY id DESC
                     LIMIT ?4",
                )?;
                let rows = stmt.query_map(
                    params![owner_id, before_id, pattern, limit, max_inline],
                    row_to_meta_list,
                )?;
                for row in rows {
                    items.push(row?);
                }
            }
            (Some(before_id), None) => {
                let mut stmt = conn.prepare(
                    "SELECT id, kind, mime, filename, size, sha256, preview,
                            CASE WHEN kind IN ('text', 'url') AND text_body IS NOT NULL AND LENGTH(CAST(text_body AS BLOB)) <= ?4 THEN text_body ELSE NULL END,
                            source_device, target_device, created_at, expires_at
                     FROM items
                     WHERE owner_id = ?1 AND id < ?2
                     ORDER BY id DESC
                     LIMIT ?3",
                )?;
                let rows = stmt.query_map(
                    params![owner_id, before_id, limit, max_inline],
                    row_to_meta_list,
                )?;
                for row in rows {
                    items.push(row?);
                }
            }
            (None, Some(pattern)) => {
                let mut stmt = conn.prepare(
                    "SELECT id, kind, mime, filename, size, sha256, preview,
                            CASE WHEN kind IN ('text', 'url') AND text_body IS NOT NULL AND LENGTH(CAST(text_body AS BLOB)) <= ?4 THEN text_body ELSE NULL END,
                            source_device, target_device, created_at, expires_at
                     FROM items
                     WHERE owner_id = ?1
                       AND (LOWER(preview) LIKE ?2 ESCAPE '\\'
                            OR LOWER(COALESCE(filename, '')) LIKE ?2 ESCAPE '\\'
                            OR LOWER(COALESCE(text_body, '')) LIKE ?2 ESCAPE '\\'
                            OR LOWER(source_device) LIKE ?2 ESCAPE '\\')
                     ORDER BY id DESC
                     LIMIT ?3",
                )?;
                let rows = stmt.query_map(
                    params![owner_id, pattern, limit, max_inline],
                    row_to_meta_list,
                )?;
                for row in rows {
                    items.push(row?);
                }
            }
            (None, None) => {
                let mut stmt = conn.prepare(
                    "SELECT id, kind, mime, filename, size, sha256, preview,
                            CASE WHEN kind IN ('text', 'url') AND text_body IS NOT NULL AND LENGTH(CAST(text_body AS BLOB)) <= ?3 THEN text_body ELSE NULL END,
                            source_device, target_device, created_at, expires_at
                     FROM items
                     WHERE owner_id = ?1
                     ORDER BY id DESC
                     LIMIT ?2",
                )?;
                let rows =
                    stmt.query_map(params![owner_id, limit, max_inline], row_to_meta_list)?;
                for row in rows {
                    items.push(row?);
                }
            }
        }
        Ok(items)
    }

    pub fn get_item(&self, id: i64) -> Result<Option<ItemMeta>> {
        self.get_item_for_user(1, id)
    }

    pub fn get_item_for_user(&self, owner_id: i64, id: i64) -> Result<Option<ItemMeta>> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        let row: Option<(ItemMeta, Option<String>)> = conn
            .query_row(
                "SELECT id, kind, mime, filename, size, sha256, preview, text_body, blob_path, source_device, target_device, created_at, expires_at
                 FROM items WHERE id = ?1 AND owner_id = ?2",
                params![id, owner_id],
                |r| {
                    let kind: String = r.get(1)?;
                    let size = r.get::<_, i64>(4)?.max(0) as u64;
                    let text_body: Option<String> = r.get(7)?;
                    let blob_path: Option<String> = r.get(8)?;
                    let text = text_body.filter(|t| {
                        (kind == "text" || kind == "url") && t.len() <= INLINE_TEXT_MAX_BYTES
                    });
                    Ok((
                        ItemMeta {
                            id: r.get(0)?,
                            kind,
                            mime: r.get(2)?,
                            filename: r.get(3)?,
                            size,
                            sha256: r.get(5)?,
                            preview: r.get(6)?,
                            text,
                            source_device: r.get(9)?,
                            target_device: r.get(10)?,
                            created_at: r.get(11)?,
                            expires_at: r.get(12)?,
                        },
                        blob_path,
                    ))
                },
            )
            .optional()?;
        drop(conn);

        let Some((mut meta, blob_path)) = row else {
            return Ok(None);
        };
        if meta.text.is_none()
            && (meta.kind == "text" || meta.kind == "url")
            && meta.size <= INLINE_TEXT_MAX_BYTES as u64
            && let Some(rel) = blob_path
        {
            let full = self.blobs_dir.join(rel);
            if let Ok(bytes) = std::fs::read(full)
                && let Ok(s) = String::from_utf8(bytes)
            {
                meta.text = Some(s);
            }
        }
        Ok(Some(meta))
    }

    pub fn get_item_content(&self, id: i64) -> Result<Option<ItemContent>> {
        self.get_item_content_for_user(1, id)
    }

    pub fn get_item_content_for_user(&self, owner_id: i64, id: i64) -> Result<Option<ItemContent>> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        let row: Option<(ItemMeta, Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT id, kind, mime, filename, size, sha256, preview, text_body, blob_path, source_device, target_device, created_at, expires_at
                 FROM items WHERE id = ?1 AND owner_id = ?2",
                params![id, owner_id],
                |r| {
                    let kind: String = r.get(1)?;
                    let size = r.get::<_, i64>(4)?.max(0) as u64;
                    let text_body: Option<String> = r.get(7)?;
                    let blob_path: Option<String> = r.get(8)?;
                    Ok((
                        ItemMeta {
                            id: r.get(0)?,
                            kind,
                            mime: r.get(2)?,
                            filename: r.get(3)?,
                            size,
                            sha256: r.get(5)?,
                            preview: r.get(6)?,
                            text: None,
                            source_device: r.get(9)?,
                            target_device: r.get(10)?,
                            created_at: r.get(11)?,
                            expires_at: r.get(12)?,
                        },
                        text_body,
                        blob_path,
                    ))
                },
            )
            .optional()?;
        drop(conn);

        let Some((meta, text_body, blob_path)) = row else {
            return Ok(None);
        };
        let source = if let Some(text) = text_body {
            ItemContentSource::Inline(text.into_bytes())
        } else if let Some(rel) = blob_path {
            ItemContentSource::BlobPath(self.blobs_dir.join(rel))
        } else {
            ItemContentSource::Inline(Vec::new())
        };
        Ok(Some(ItemContent { meta, source }))
    }

    pub fn delete_item(&self, id: i64) -> Result<bool> {
        self.delete_item_for_user(1, id)
    }

    pub fn delete_item_for_user(&self, owner_id: i64, id: i64) -> Result<bool> {
        let orphan_blob = {
            let mut conn = self.conn.lock().expect("store mutex poisoned");
            let tx = conn.transaction()?;
            let blob_path: Option<Option<String>> = tx
                .query_row(
                    "SELECT blob_path FROM items WHERE id = ?1 AND owner_id = ?2",
                    params![id, owner_id],
                    |r| r.get(0),
                )
                .optional()?;

            let Some(blob_path) = blob_path else {
                tx.commit()?;
                return Ok(false);
            };

            tx.execute(
                "DELETE FROM items WHERE id = ?1 AND owner_id = ?2",
                params![id, owner_id],
            )?;

            let orphan = if let Some(rel) = blob_path {
                let refs: i64 = tx.query_row(
                    "SELECT COUNT(*) FROM items WHERE blob_path = ?1",
                    [&rel],
                    |r| r.get(0),
                )?;
                (refs == 0).then_some(rel)
            } else {
                None
            };
            tx.commit()?;
            orphan
        };

        if let Some(rel) = orphan_blob {
            self.remove_blob_rel(&rel);
        }
        Ok(true)
    }

    pub fn clear_all(&self) -> Result<()> {
        self.clear_all_for_user(1)
    }

    pub fn clear_all_for_user(&self, owner_id: i64) -> Result<()> {
        let referenced = {
            let conn = self.conn.lock().expect("store mutex poisoned");
            conn.execute("DELETE FROM items WHERE owner_id = ?1", [owner_id])?;
            let mut stmt =
                conn.prepare("SELECT DISTINCT blob_path FROM items WHERE blob_path IS NOT NULL")?;
            stmt.query_map([], |r| r.get::<_, String>(0))?
                .collect::<std::result::Result<HashSet<_>, _>>()?
        };
        self.gc_blobs(&referenced)?;
        Ok(())
    }

    pub fn prune_expired(&self, now: i64) -> Result<usize> {
        let (deleted, referenced) = {
            let mut conn = self.conn.lock().expect("store mutex poisoned");
            let tx = conn.transaction()?;
            let deleted = tx.execute(
                "DELETE FROM items WHERE expires_at IS NOT NULL AND expires_at <= ?1",
                [now],
            )?;
            let mut stmt =
                tx.prepare("SELECT DISTINCT blob_path FROM items WHERE blob_path IS NOT NULL")?;
            let refs = stmt
                .query_map([], |r| r.get::<_, String>(0))?
                .collect::<std::result::Result<HashSet<_>, _>>()?;
            drop(stmt);
            tx.commit()?;
            (deleted, refs)
        };
        self.gc_blobs(&referenced)?;
        Ok(deleted)
    }

    pub fn set_item_expires_at(&self, id: i64, expires_at: Option<i64>) -> Result<()> {
        let conn = self.conn.lock().expect("store mutex poisoned");
        conn.execute(
            "UPDATE items SET expires_at = ?1 WHERE id = ?2",
            params![expires_at, id],
        )?;
        Ok(())
    }

    fn remove_blob_rel(&self, rel: &str) {
        let path = self.blobs_dir.join(rel);
        let _ = std::fs::remove_file(&path);
        if let Some(parent) = path.parent()
            && parent != self.blobs_dir
        {
            let _ = std::fs::remove_dir(parent);
        }
    }

    fn gc_blobs(&self, referenced: &HashSet<String>) -> Result<()> {
        let Ok(entries) = std::fs::read_dir(&self.blobs_dir) else {
            return Ok(());
        };
        for shard_entry in entries.flatten() {
            let shard_name = shard_entry.file_name();
            if shard_name == ".tmp" {
                continue;
            }
            let shard_path = shard_entry.path();
            if !shard_path.is_dir() {
                continue;
            }
            let shard_str = shard_name.to_string_lossy();
            let Ok(files) = std::fs::read_dir(&shard_path) else {
                continue;
            };
            for file_entry in files.flatten() {
                let file_path = file_entry.path();
                if !file_path.is_file() {
                    continue;
                }
                let rel = format!("{shard_str}/{}", file_entry.file_name().to_string_lossy());
                if !referenced.contains(&rel) {
                    let _ = std::fs::remove_file(&file_path);
                }
            }
            let _ = std::fs::remove_dir(&shard_path);
        }
        Ok(())
    }
}

pub fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn is_url(text: &str) -> bool {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_whitespace) {
        return false;
    }
    if let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    {
        !rest.is_empty()
    } else {
        false
    }
}

pub fn classify_text_kind(text: &str, requested_kind: Option<&str>) -> Result<String> {
    match requested_kind.map(str::trim).filter(|s| !s.is_empty()) {
        None | Some("text") => {
            if is_url(text) {
                Ok("url".to_owned())
            } else {
                Ok("text".to_owned())
            }
        }
        Some(other) => validate_kind(other),
    }
}

pub fn validate_kind(kind: &str) -> Result<String> {
    match kind {
        "text" | "url" | "image" | "file" => Ok(kind.to_owned()),
        other => bail!("unsupported item kind '{other}' (expected text, url, image, or file)"),
    }
}

pub fn default_filename_for_mime(kind: &str, mime: &str) -> &'static str {
    let base = mime.split(';').next().unwrap_or("").trim().to_lowercase();
    match base.as_str() {
        "image/png" => "image.png",
        "image/jpeg" | "image/jpg" => "image.jpg",
        "image/webp" => "image.webp",
        "image/gif" => "image.gif",
        "image/svg+xml" => "image.svg",
        "image/avif" => "image.avif",
        "application/pdf" => "document.pdf",
        "text/plain" => "clipboard.txt",
        _ if kind == "image" => "image.png",
        _ => "clipboard.bin",
    }
}

pub fn sanitize_filename(raw: Option<&str>, fallback: &str) -> String {
    let Some(raw) = raw else {
        return fallback.to_owned();
    };
    let normalized = raw.replace('\\', "/");
    let segment = normalized.rsplit('/').find(|s| !s.is_empty()).unwrap_or("");

    let mut cleaned: String = segment
        .chars()
        .filter(|&c| c != '\0' && !c.is_control() && c != '/' && c != '\\')
        .collect();

    while cleaned.contains("..") {
        cleaned = cleaned.replace("..", ".");
    }
    let cleaned = cleaned.trim().trim_start_matches('.').trim();
    if cleaned.is_empty() || cleaned == "." || cleaned == ".." {
        return fallback.to_owned();
    }

    if cleaned.chars().count() <= MAX_FILENAME_CHARS {
        return cleaned.to_owned();
    }

    // Preserve a reasonable extension when truncating long filenames.
    let (stem, ext) = split_stem_ext(cleaned);
    if let Some(ext) = ext
        && ext.chars().count() <= 16
        && !stem.is_empty()
    {
        let keep = MAX_FILENAME_CHARS.saturating_sub(ext.chars().count() + 1);
        let trunc_stem: String = stem.chars().take(keep).collect();
        let trunc_stem = trunc_stem.trim_end_matches([' ', '.']);
        if !trunc_stem.is_empty() {
            return format!("{trunc_stem}.{ext}");
        }
    }
    cleaned.chars().take(MAX_FILENAME_CHARS).collect()
}

pub fn unique_download_path(dir: &Path, filename: &str) -> PathBuf {
    let safe = sanitize_filename(Some(filename), "clipboard.bin");
    let candidate = dir.join(&safe);
    if !candidate.exists() {
        return candidate;
    }
    let (stem, ext) = split_stem_ext(&safe);
    for idx in 1u64.. {
        let name = match ext {
            Some(e) if !e.is_empty() => format!("{stem} ({idx}).{e}"),
            _ => format!("{stem} ({idx})"),
        };
        let path = dir.join(name);
        if !path.exists() {
            return path;
        }
    }
    unreachable!("u64 index space exhausted")
}

pub fn make_text_preview(text: &str) -> String {
    let mut out = String::new();
    let mut prev_space = false;
    let mut count = 0usize;
    for c in text.trim().chars() {
        if count >= MAX_PREVIEW_CHARS {
            out.push('…');
            break;
        }
        if c.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
                count += 1;
            }
        } else if !c.is_control() {
            out.push(c);
            prev_space = false;
            count += 1;
        }
    }
    out
}

pub fn make_binary_preview(filename: &str, size: u64) -> String {
    format!("{filename} ({})", format_bytes(size))
}

pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.1} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

pub fn format_list_line(item: &ItemMeta) -> String {
    let single_line: String = item
        .preview
        .chars()
        .map(|c| {
            if matches!(c, '\t' | '\r' | '\n') {
                ' '
            } else {
                c
            }
        })
        .collect();
    format!("{}\t{single_line}", item.id)
}

fn split_stem_ext(name: &str) -> (&str, Option<&str>) {
    match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => (stem, Some(ext)),
        _ => (name, None),
    }
}

fn compute_expiry(now: i64, ttl_secs: i64) -> Option<i64> {
    (ttl_secs > 0).then(|| now.saturating_add(ttl_secs))
}

fn escape_like(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(c);
            }
            _ => out.push(c),
        }
    }
    out
}

fn row_to_meta_list(r: &rusqlite::Row<'_>) -> rusqlite::Result<ItemMeta> {
    let kind: String = r.get(1)?;
    let text_body: Option<String> = r.get(7)?;
    let text = text_body
        .filter(|t| (kind == "text" || kind == "url") && t.len() <= LIST_INLINE_TEXT_MAX_BYTES);
    Ok(ItemMeta {
        id: r.get(0)?,
        kind,
        mime: r.get(2)?,
        filename: r.get(3)?,
        size: r.get::<_, i64>(4)?.max(0) as u64,
        sha256: r.get(5)?,
        preview: r.get(6)?,
        text,
        source_device: r.get(8)?,
        target_device: r.get(9)?,
        created_at: r.get(10)?,
        expires_at: r.get(11)?,
    })
}

fn row_to_meta_with_text(r: &rusqlite::Row<'_>) -> rusqlite::Result<ItemMeta> {
    let kind: String = r.get(1)?;
    let text_body: Option<String> = r.get(7)?;
    let text =
        text_body.filter(|t| (kind == "text" || kind == "url") && t.len() <= INLINE_TEXT_MAX_BYTES);
    Ok(ItemMeta {
        id: r.get(0)?,
        kind,
        mime: r.get(2)?,
        filename: r.get(3)?,
        size: r.get::<_, i64>(4)?.max(0) as u64,
        sha256: r.get(5)?,
        preview: r.get(6)?,
        text,
        source_device: r.get(8)?,
        target_device: r.get(9)?,
        created_at: r.get(10)?,
        expires_at: r.get(11)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn url_detection_works() {
        assert!(is_url("https://example.com/a?b=1"));
        assert!(is_url("  http://localhost:8080/test  "));
        assert!(!is_url("https://example.com with spaces"));
        assert!(!is_url("https://example.com\nsecond line"));
        assert!(!is_url("https://"));
        assert!(!is_url("ftp://example.com"));
        assert!(!is_url("hello world"));
    }

    #[test]
    fn sanitize_filename_strips_traversal_controls_and_preserves_extension() {
        assert_eq!(
            sanitize_filename(Some("../../etc/passwd"), "clipboard.bin"),
            "passwd"
        );
        assert_eq!(
            sanitize_filename(Some("C:\\Users\\alice\\shot.png"), "image.png"),
            "shot.png"
        );
        assert_eq!(
            sanitize_filename(Some("..\0\n\r"), "clipboard.bin"),
            "clipboard.bin"
        );
        assert_eq!(
            sanitize_filename(Some(".hidden"), "clipboard.bin"),
            "hidden"
        );
        assert_eq!(sanitize_filename(Some("..."), "image.png"), "image.png");
        let long = format!("{}.png", "a".repeat(250));
        let cleaned = sanitize_filename(Some(&long), "image.png");
        assert!(cleaned.ends_with(".png"));
        assert!(cleaned.chars().count() <= MAX_FILENAME_CHARS);
    }

    #[test]
    fn unique_download_path_avoids_clobbering() {
        let tmp = TempDir::new().unwrap();
        let p0 = unique_download_path(tmp.path(), "photo.png");
        assert_eq!(p0, tmp.path().join("photo.png"));
        std::fs::write(&p0, b"1").unwrap();

        let p1 = unique_download_path(tmp.path(), "photo.png");
        assert_eq!(p1, tmp.path().join("photo (1).png"));
        std::fs::write(&p1, b"2").unwrap();

        let p2 = unique_download_path(tmp.path(), "photo.png");
        assert_eq!(p2, tmp.path().join("photo (2).png"));

        // Also handles files without extension and path traversal attempts.
        let r0 = unique_download_path(tmp.path(), "../README");
        assert_eq!(r0, tmp.path().join("README"));
        std::fs::write(&r0, b"x").unwrap();
        let r1 = unique_download_path(tmp.path(), "../README");
        assert_eq!(r1, tmp.path().join("README (1)"));
    }

    #[test]
    fn format_list_line_outputs_id_tab_preview() {
        let item = ItemMeta {
            id: 42,
            kind: "text".into(),
            mime: "text/plain".into(),
            filename: None,
            size: 11,
            sha256: "abc".into(),
            preview: "hello\tworld\nnext".into(),
            text: None,
            source_device: "water".into(),
            target_device: None,
            created_at: 1,
            expires_at: None,
        };
        assert_eq!(format_list_line(&item), "42\thello world next");
    }

    #[tokio::test]
    async fn dedup_blob_gc_and_ttl_pruning() {
        let tmp = TempDir::new().unwrap();
        let store = Store::open(tmp.path(), 3600, 3600).unwrap();

        // Store blob A.
        let mut s1 = store.begin_blob(1024).await.unwrap();
        s1.write_chunk(b"png-bytes-1").await.unwrap();
        let b1 = s1.finish(store.blobs_dir()).await.unwrap();
        let blob_disk_path = store.blobs_dir().join(&b1.rel_path);
        assert!(blob_disk_path.exists());

        let o1 = store
            .store_staged_blob(
                b1.clone(),
                "image",
                "image/png".into(),
                Some("a.png".into()),
                "dev1".into(),
            )
            .unwrap();
        assert!(!o1.deduped);

        // Exact same latest item -> deduped = true, same id.
        let mut s1_dup = store.begin_blob(1024).await.unwrap();
        s1_dup.write_chunk(b"png-bytes-1").await.unwrap();
        let b1_dup = s1_dup.finish(store.blobs_dir()).await.unwrap();
        let o1_dup = store
            .store_staged_blob(
                b1_dup,
                "image",
                "image/png".into(),
                Some("a.png".into()),
                "dev2".into(),
            )
            .unwrap();
        assert!(o1_dup.deduped);
        assert_eq!(o1_dup.item.id, o1.item.id);

        // Insert another item in between.
        let o2 = store
            .store_text(
                "https://example.com".into(),
                None,
                None,
                None,
                "dev1".into(),
            )
            .await
            .unwrap();
        assert_eq!(o2.item.kind, "url");
        assert!(!o2.deduped);

        // Re-insert older blob A -> deletes old row, inserts fresh id, keeps blob on disk.
        let o3 = store
            .store_staged_blob(
                b1.clone(),
                "image",
                "image/png".into(),
                Some("a.png".into()),
                "dev2".into(),
            )
            .unwrap();
        assert!(!o3.deduped);
        assert!(o3.item.id > o2.item.id);
        assert!(blob_disk_path.exists());
        let list = store.list_items(50, None, None).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].id, o3.item.id);
        assert_eq!(list[1].id, o2.item.id);

        // Expire o3 and prune -> row removed AND blob file GC'd.
        store.set_item_expires_at(o3.item.id, Some(100)).unwrap();
        let pruned = store.prune_expired(200).unwrap();
        assert_eq!(pruned, 1);
        assert!(!blob_disk_path.exists());
        assert_eq!(store.list_items(50, None, None).unwrap().len(), 1);
    }

    #[tokio::test]
    async fn list_items_returns_full_inline_text_without_preview_truncation() {
        let tmp = TempDir::new().unwrap();
        let store = Store::open(tmp.path(), 86400, 86400).unwrap();

        let multiline = format!("line 1\n{}\nline 3", "x".repeat(350));
        let o1 = store
            .store_text(multiline.clone(), None, None, None, "dev1".into())
            .await
            .unwrap();
        assert!(o1.item.preview.ends_with('…'));

        let large = "y".repeat(LIST_INLINE_TEXT_MAX_BYTES + 1024);
        let o2 = store
            .store_text(large.clone(), None, None, None, "dev1".into())
            .await
            .unwrap();

        let list = store.list_items(50, None, None).unwrap();
        let m_large = list.iter().find(|i| i.id == o2.item.id).unwrap();
        let m_med = list.iter().find(|i| i.id == o1.item.id).unwrap();
        assert_eq!(m_med.text.as_deref(), Some(multiline.as_str()));
        assert!(m_large.text.is_none());
    }
}
