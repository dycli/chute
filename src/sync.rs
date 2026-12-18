//! Battery-friendly, event-driven, self-correcting 3-way hub-and-spoke sync daemon
//! for Chute's `sync` basket (`~/Chute/Sync`).
//!
//! Design invariants:
//! - Zero tight polling: kernel `notify` (inotify/FSEvents) wakes on local edits; SSE wakes on remote edits.
//! - Offline-first: local folder remains 100% readable/writable when Water is unreachable.
//! - Self-correcting: full 3-way reconciliation runs on startup, SSE reconnect, and every 30 min.
//! - Zero silent data loss: divergent edits create a deterministic conflict copy
//!   (`name (device conflict YYYY-MM-DD).ext`), and remote deletes never overwrite local edits.
//! - Crash-safe writes: downloads stream to `.chute-tmp-*`, `sync_all()`, then atomic `rename()`.

use crate::client::{ChuteClient, DriveCommitResult};
use crate::config::Config;
use crate::drive::{CommitInput, DriveNode, Space};
use crate::store::unix_now;
use anyhow::{Context, Result};
use futures_util::StreamExt;
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};
use tokio::sync::Notify;
use tracing::{debug, info, warn};

const PERIODIC_SWEEP_INTERVAL: Duration = Duration::from_secs(30 * 60);
const LOCAL_DEBOUNCE: Duration = Duration::from_millis(300);

#[derive(Debug, Clone)]
struct BaselineRow {
    path: String,
    kind: String,
    rev: i64,
    sha256: String,
    size: u64,
    mtime_ns: i64,
}

#[derive(Debug, Clone)]
struct LocalEntry {
    kind: String,
    size: u64,
    mtime_ns: i64,
    abs_path: PathBuf,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SyncStats {
    pub pushed: usize,
    pub pulled: usize,
    pub deleted_local: usize,
    pub deleted_remote: usize,
    pub conflicts: usize,
}

pub struct SyncStateDb {
    conn: Mutex<Connection>,
}

impl SyncStateDb {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)
            .with_context(|| format!("opening sync state db {}", path.display()))?;
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO meta(key, value) VALUES ('last_rev', 0);
            CREATE TABLE IF NOT EXISTS baseline (
                path TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                rev INTEGER NOT NULL,
                sha256 TEXT NOT NULL,
                size INTEGER NOT NULL,
                mtime_ns INTEGER NOT NULL
            );
            ",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    fn last_rev(&self) -> Result<i64> {
        let conn = self.conn.lock().expect("sync db mutex poisoned");
        let v: i64 = conn.query_row("SELECT value FROM meta WHERE key = 'last_rev'", [], |r| {
            r.get(0)
        })?;
        Ok(v)
    }

    fn set_last_rev(&self, rev: i64) -> Result<()> {
        let conn = self.conn.lock().expect("sync db mutex poisoned");
        conn.execute(
            "UPDATE meta SET value = MAX(value, ?1) WHERE key = 'last_rev'",
            [rev],
        )?;
        Ok(())
    }

    fn load_baseline(&self) -> Result<HashMap<String, BaselineRow>> {
        let conn = self.conn.lock().expect("sync db mutex poisoned");
        let mut stmt =
            conn.prepare("SELECT path, kind, rev, sha256, size, mtime_ns FROM baseline")?;
        let rows = stmt.query_map([], |r| {
            Ok(BaselineRow {
                path: r.get(0)?,
                kind: r.get(1)?,
                rev: r.get(2)?,
                sha256: r.get(3)?,
                size: r.get::<_, i64>(4)?.max(0) as u64,
                mtime_ns: r.get(5)?,
            })
        })?;
        let mut map = HashMap::new();
        for r in rows {
            let row = r?;
            map.insert(row.path.clone(), row);
        }
        Ok(map)
    }

    fn upsert_baseline(&self, row: &BaselineRow) -> Result<()> {
        let conn = self.conn.lock().expect("sync db mutex poisoned");
        conn.execute(
            "INSERT INTO baseline(path, kind, rev, sha256, size, mtime_ns)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(path) DO UPDATE SET
                kind=excluded.kind, rev=excluded.rev, sha256=excluded.sha256,
                size=excluded.size, mtime_ns=excluded.mtime_ns",
            params![
                row.path,
                row.kind,
                row.rev,
                row.sha256,
                row.size as i64,
                row.mtime_ns
            ],
        )?;
        Ok(())
    }

    fn remove_baseline(&self, path: &str) -> Result<()> {
        let conn = self.conn.lock().expect("sync db mutex poisoned");
        conn.execute("DELETE FROM baseline WHERE path = ?1", [path])?;
        Ok(())
    }

    #[allow(dead_code)]
    fn get_baseline(&self, path: &str) -> Result<Option<BaselineRow>> {
        let conn = self.conn.lock().expect("sync db mutex poisoned");
        conn.query_row(
            "SELECT path, kind, rev, sha256, size, mtime_ns FROM baseline WHERE path = ?1",
            [path],
            |r| {
                Ok(BaselineRow {
                    path: r.get(0)?,
                    kind: r.get(1)?,
                    rev: r.get(2)?,
                    sha256: r.get(3)?,
                    size: r.get::<_, i64>(4)?.max(0) as u64,
                    mtime_ns: r.get(5)?,
                })
            },
        )
        .optional()
        .map_err(Into::into)
    }
}

/// Executes a complete, self-correcting 3-way reconciliation pass between `sync_dir`,
/// local `state_db`, and Water's `sync` space.
pub async fn reconcile_once(
    client: &ChuteClient,
    sync_dir: &Path,
    state_db: &SyncStateDb,
) -> Result<SyncStats> {
    tokio::fs::create_dir_all(sync_dir).await?;
    let mut stats = SyncStats::default();

    // 1. Fetch remote changes since our last cursor.
    let since_rev = state_db.last_rev()?;
    let feed = client.drive_changes(Space::Sync, since_rev).await?;
    let mut remote_changes: HashMap<String, DriveNode> = HashMap::new();
    for node in feed.changes {
        remote_changes.insert(node.path.clone(), node);
    }

    // 2. Scan local directory tree (fast stat only; never hashes unchanged files).
    let local_entries = scan_local_tree(sync_dir)?;
    let baseline = state_db.load_baseline()?;

    let mut all_paths: HashSet<String> = HashSet::new();
    all_paths.extend(baseline.keys().cloned());
    all_paths.extend(local_entries.keys().cloned());
    all_paths.extend(remote_changes.keys().cloned());

    // Process directories first (shallowest first), then files so parents exist cleanly.
    let mut sorted_paths: Vec<String> = all_paths.into_iter().collect();
    sorted_paths.sort_by(|a, b| {
        let a_is_dir = is_path_dir(a, &local_entries, &remote_changes, &baseline);
        let b_is_dir = is_path_dir(b, &local_entries, &remote_changes, &baseline);
        b_is_dir.cmp(&a_is_dir).then_with(|| a.cmp(b))
    });

    for path in sorted_paths {
        let base = baseline.get(&path);
        let local = local_entries.get(&path);
        let remote = remote_changes.get(&path);

        // Determine if local file actually changed compared to baseline (fast mtime+size check first).
        let local_changed = match (base, local) {
            (None, Some(_)) => true,
            (Some(_), None) => true,
            (None, None) => false,
            (Some(b), Some(l)) => {
                if b.kind != l.kind {
                    true
                } else if l.kind == "dir" {
                    false
                } else {
                    b.size != l.size || b.mtime_ns != l.mtime_ns
                }
            }
        };

        let remote_changed = match (base, remote) {
            (_, None) => false,
            (None, Some(r)) => r.deleted_at.is_none(),
            (Some(b), Some(r)) => r.rev > b.rev,
        };

        if !local_changed && !remote_changed {
            continue;
        }

        // Case A: Remote changed, local untouched -> apply remote change cleanly.
        if remote_changed && !local_changed {
            let r = remote.unwrap();
            if r.deleted_at.is_some() {
                if let Some(l) = local {
                    remove_local_entry(&l.abs_path, &l.kind).await;
                    stats.deleted_local += 1;
                }
                state_db.remove_baseline(&path)?;
            } else {
                pull_node(client, sync_dir, state_db, r).await?;
                stats.pulled += 1;
            }
            continue;
        }

        // Case B: Local changed, remote untouched -> push local change (or remote delete).
        if local_changed && !remote_changed {
            match local {
                None => {
                    // Deleted locally -> soft-delete tombstone on Water (30-day Trash).
                    client.drive_delete(Space::Sync, &path, false).await?;
                    state_db.remove_baseline(&path)?;
                    stats.deleted_remote += 1;
                }
                Some(l) => {
                    if l.kind == "dir" {
                        if base.is_none()
                            && let DriveCommitResult::Committed(node) = client
                                .drive_commit(
                                    Space::Sync,
                                    CommitInput {
                                        path: path.clone(),
                                        kind: "dir".to_owned(),
                                        mime: None,
                                        size: 0,
                                        sha256: String::new(),
                                        chunk_hashes: Vec::new(),
                                        expected_rev: base.map(|b| b.rev),
                                        device: client.device().to_owned(),
                                    },
                                )
                                .await?
                        {
                            state_db.upsert_baseline(&BaselineRow {
                                path: node.path,
                                kind: "dir".to_owned(),
                                rev: node.rev,
                                sha256: String::new(),
                                size: 0,
                                mtime_ns: l.mtime_ns,
                            })?;
                            stats.pushed += 1;
                        }
                        continue;
                    }

                    // Check real SHA-256 before uploading (mtime touch with identical bytes = no-op!).
                    let local_sha = hash_file_sha256(&l.abs_path).await?;
                    if let Some(b) = base
                        && b.sha256 == local_sha
                        && b.size == l.size
                    {
                        state_db.upsert_baseline(&BaselineRow {
                            path: b.path.clone(),
                            kind: b.kind.clone(),
                            rev: b.rev,
                            sha256: b.sha256.clone(),
                            size: l.size,
                            mtime_ns: l.mtime_ns,
                        })?;
                        continue;
                    }

                    match client
                        .drive_put_file(Space::Sync, &l.abs_path, &path, base.map(|b| b.rev))
                        .await?
                    {
                        DriveCommitResult::Committed(node) => {
                            state_db.upsert_baseline(&BaselineRow {
                                path: node.path,
                                kind: "file".to_owned(),
                                rev: node.rev,
                                sha256: node.sha256,
                                size: node.size,
                                mtime_ns: l.mtime_ns,
                            })?;
                            stats.pushed += 1;
                        }
                        DriveCommitResult::Conflict(server_node) => {
                            resolve_conflict(client, sync_dir, state_db, l, &server_node).await?;
                            stats.conflicts += 1;
                        }
                    }
                }
            }
            continue;
        }

        // Case C: BOTH local and remote changed!
        let r = remote.unwrap();
        match (local, r.deleted_at.is_some()) {
            // Both deleted -> clean baseline.
            (None, true) => {
                state_db.remove_baseline(&path)?;
            }
            // Deleted locally, edited remotely -> keep remote edit (never lose edits to a delete!).
            (None, false) => {
                pull_node(client, sync_dir, state_db, r).await?;
                stats.pulled += 1;
            }
            // Edited locally, deleted remotely -> keep local edit and re-push!
            (Some(l), true) => {
                if l.kind == "file"
                    && let DriveCommitResult::Committed(node) = client
                        .drive_put_file(Space::Sync, &l.abs_path, &path, None)
                        .await?
                {
                    state_db.upsert_baseline(&BaselineRow {
                        path: node.path,
                        kind: "file".to_owned(),
                        rev: node.rev,
                        sha256: node.sha256,
                        size: node.size,
                        mtime_ns: l.mtime_ns,
                    })?;
                    stats.pushed += 1;
                }
            }
            // Both exist & modified -> compare hashes; conflict copy only if truly divergent!
            (Some(l), false) => {
                if l.kind == "dir" && r.kind == "dir" {
                    state_db.upsert_baseline(&BaselineRow {
                        path: r.path.clone(),
                        kind: "dir".to_owned(),
                        rev: r.rev,
                        sha256: String::new(),
                        size: 0,
                        mtime_ns: l.mtime_ns,
                    })?;
                    continue;
                }
                if l.kind == "file" && r.kind == "file" {
                    let local_sha = hash_file_sha256(&l.abs_path).await?;
                    if local_sha == r.sha256 && l.size == r.size {
                        state_db.upsert_baseline(&BaselineRow {
                            path: r.path.clone(),
                            kind: "file".to_owned(),
                            rev: r.rev,
                            sha256: r.sha256.clone(),
                            size: r.size,
                            mtime_ns: l.mtime_ns,
                        })?;
                    } else {
                        resolve_conflict(client, sync_dir, state_db, l, r).await?;
                        stats.conflicts += 1;
                    }
                }
            }
        }
    }

    state_db.set_last_rev(feed.latest_rev)?;
    Ok(stats)
}

async fn pull_node(
    client: &ChuteClient,
    sync_dir: &Path,
    state_db: &SyncStateDb,
    node: &DriveNode,
) -> Result<()> {
    let dest = sync_dir.join(&node.path);
    if node.kind == "dir" {
        tokio::fs::create_dir_all(&dest).await?;
        let mtime_ns = file_mtime_ns(&dest).unwrap_or(0);
        state_db.upsert_baseline(&BaselineRow {
            path: node.path.clone(),
            kind: "dir".to_owned(),
            rev: node.rev,
            sha256: String::new(),
            size: 0,
            mtime_ns,
        })?;
        return Ok(());
    }
    client
        .drive_download_to_file(Space::Sync, &node.path, &dest)
        .await?;
    let mtime_ns = file_mtime_ns(&dest).unwrap_or(0);
    state_db.upsert_baseline(&BaselineRow {
        path: node.path.clone(),
        kind: "file".to_owned(),
        rev: node.rev,
        sha256: node.sha256.clone(),
        size: node.size,
        mtime_ns,
    })?;
    Ok(())
}

/// Zero-data-loss conflict resolution: preserves the local divergent copy under a
/// deterministic conflict filename (`name (device conflict YYYY-MM-DD).ext`), pushes it
/// so other devices see it too, and pulls the canonical server revision to the original path.
async fn resolve_conflict(
    client: &ChuteClient,
    sync_dir: &Path,
    state_db: &SyncStateDb,
    local: &LocalEntry,
    server_node: &DriveNode,
) -> Result<()> {
    let conflict_rel = conflict_path(&server_node.path, client.device());
    let conflict_abs = sync_dir.join(&conflict_rel);
    if let Some(parent) = conflict_abs.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    tokio::fs::rename(&local.abs_path, &conflict_abs).await?;
    warn!(
        "sync conflict on '{}': preserved local copy as '{}'",
        server_node.path, conflict_rel
    );

    // Pull canonical server version into original path.
    pull_node(client, sync_dir, state_db, server_node).await?;

    // Push preserved local conflict copy so it's safely backed up on Water too.
    if let DriveCommitResult::Committed(cnode) = client
        .drive_put_file(Space::Sync, &conflict_abs, &conflict_rel, None)
        .await?
    {
        let mtime_ns = file_mtime_ns(&conflict_abs).unwrap_or(0);
        state_db.upsert_baseline(&BaselineRow {
            path: cnode.path,
            kind: "file".to_owned(),
            rev: cnode.rev,
            sha256: cnode.sha256,
            size: cnode.size,
            mtime_ns,
        })?;
    }
    Ok(())
}

fn conflict_path(rel_path: &str, device: &str) -> String {
    let ts = unix_now();
    let (dir, name) = match rel_path.rsplit_once('/') {
        Some((d, n)) => (Some(d), n),
        None => (None, rel_path),
    };
    let clean_dev: String = device
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(24)
        .collect();
    let dev = if clean_dev.is_empty() {
        "device"
    } else {
        &clean_dev
    };
    let new_name = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() && !ext.is_empty() => {
            format!("{stem} ({dev} conflict {ts}).{ext}")
        }
        _ => format!("{name} ({dev} conflict {ts})"),
    };
    match dir {
        Some(d) => format!("{d}/{new_name}"),
        None => new_name,
    }
}

fn is_path_dir(
    path: &str,
    local: &HashMap<String, LocalEntry>,
    remote: &HashMap<String, DriveNode>,
    base: &HashMap<String, BaselineRow>,
) -> bool {
    local.get(path).is_some_and(|e| e.kind == "dir")
        || remote.get(path).is_some_and(|e| e.kind == "dir")
        || base.get(path).is_some_and(|e| e.kind == "dir")
}

async fn remove_local_entry(path: &Path, kind: &str) {
    if kind == "dir" {
        let _ = tokio::fs::remove_dir_all(path).await;
    } else {
        let _ = tokio::fs::remove_file(path).await;
    }
}

fn should_ignore_name(name: &str) -> bool {
    name.starts_with(".chute-tmp-")
        || name == ".DS_Store"
        || name == "Thumbs.db"
        || name.ends_with(".swp")
        || name.ends_with(".swx")
        || name.ends_with('~')
}

fn scan_local_tree(root: &Path) -> Result<HashMap<String, LocalEntry>> {
    let mut map = HashMap::new();
    let mut stack = vec![(root.to_path_buf(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let file_name = entry.file_name();
            let name = file_name.to_string_lossy();
            if should_ignore_name(&name) {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            // Security: never follow symlinks that could escape sync_dir.
            if ft.is_symlink() {
                continue;
            }
            let rel = if prefix.is_empty() {
                name.into_owned()
            } else {
                format!("{prefix}/{name}")
            };
            let abs = entry.path();
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let mtime_ns = meta_mtime_ns(&meta);
            if ft.is_dir() {
                map.insert(
                    rel.clone(),
                    LocalEntry {
                        kind: "dir".to_owned(),
                        size: 0,
                        mtime_ns,
                        abs_path: abs.clone(),
                    },
                );
                stack.push((abs, rel));
            } else if ft.is_file() {
                map.insert(
                    rel,
                    LocalEntry {
                        kind: "file".to_owned(),
                        size: meta.len(),
                        mtime_ns,
                        abs_path: abs,
                    },
                );
            }
        }
    }
    Ok(map)
}

fn meta_mtime_ns(meta: &std::fs::Metadata) -> i64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

fn file_mtime_ns(path: &Path) -> Option<i64> {
    std::fs::metadata(path).ok().map(|m| meta_mtime_ns(&m))
}

async fn hash_file_sha256(path: &Path) -> Result<String> {
    let p = path.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<String> {
        let mut f = std::fs::File::open(&p)?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = std::io::Read::read(&mut f, &mut buf)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(hex::encode(hasher.finalize()))
    })
    .await?
}

/// Runs the continuous, zero-idle-CPU, event-driven 3-way sync daemon until Ctrl-C.
/// Uses kernel `notify` + SSE `drive` events + 30-min periodic self-healing sweep.
pub async fn run_sync_daemon(config: &Config, sync_dir: PathBuf) -> Result<()> {
    run_sync_daemon_until(config, sync_dir, async {
        let _ = tokio::signal::ctrl_c().await;
    })
    .await
}

/// Embeddable variant of [`run_sync_daemon`] that stops cleanly when `shutdown` resolves.
pub async fn run_sync_daemon_until<F>(config: &Config, sync_dir: PathBuf, shutdown: F) -> Result<()>
where
    F: std::future::Future<Output = ()>,
{
    let token = config.require_token()?.to_owned();
    let client = ChuteClient::new(config.url.clone(), token, config.device.clone())?;
    let state_path = config.data_dir.join("sync-state.db");
    let state_db = std::sync::Arc::new(SyncStateDb::open(&state_path)?);
    tokio::fs::create_dir_all(&sync_dir).await?;

    info!(
        "chute sync active: {} <-> {} (device={})",
        sync_dir.display(),
        config.url,
        config.device
    );

    let trigger = std::sync::Arc::new(Notify::new());

    // 1. OS kernel filesystem watcher (0% idle CPU!)
    let fs_trigger = trigger.clone();
    let mut watcher: RecommendedWatcher =
        notify::recommended_watcher(move |res: notify::Result<Event>| {
            if let Ok(ev) = res {
                let relevant = ev.paths.iter().any(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|name| !should_ignore_name(name))
                });
                if relevant {
                    fs_trigger.notify_one();
                }
            }
        })
        .context("initializing filesystem watcher")?;
    watcher
        .watch(&sync_dir, RecursiveMode::Recursive)
        .with_context(|| format!("watching sync dir {}", sync_dir.display()))?;

    // 2. Remote SSE subscriber (wakes immediately on remote `drive` events or reconnect after outage)
    let sse_client = client.clone();
    let sse_trigger = trigger.clone();
    let sse_task = tokio::spawn(async move {
        let mut backoff = Duration::from_secs(2);
        loop {
            match sse_client.open_event_stream().await {
                Ok(resp) => {
                    backoff = Duration::from_secs(2);
                    // Trigger a self-healing sweep immediately upon (re)connect!
                    sse_trigger.notify_one();
                    let mut stream = resp.bytes_stream();
                    let mut buf = String::new();
                    while let Some(chunk) = stream.next().await {
                        match chunk {
                            Ok(bytes) => {
                                buf.push_str(&String::from_utf8_lossy(&bytes));
                                while let Some(idx) = buf.find("\n\n") {
                                    let block = buf[..idx].to_owned();
                                    buf.drain(..idx + 2);
                                    if block.lines().any(|l| l.trim() == "event: drive") {
                                        sse_trigger.notify_one();
                                    }
                                }
                            }
                            Err(e) => {
                                debug!("sync SSE interrupted: {e}");
                                break;
                            }
                        }
                    }
                }
                Err(e) => {
                    debug!("sync server unreachable (offline mode): {e}");
                }
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(Duration::from_secs(30));
        }
    });

    // 3. Reconciler loop: initial pass + debounced wakes + 30-min self-correcting sweep
    let mut sweep = tokio::time::interval(PERIODIC_SWEEP_INTERVAL);
    sweep.tick().await;
    trigger.notify_one();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = trigger.notified() => {
                // Coalesce rapid editor multi-event writes into one clean pass.
                tokio::time::sleep(LOCAL_DEBOUNCE).await;
            }
            _ = sweep.tick() => {}
            _ = &mut shutdown => {
                info!("chute sync shutting down");
                break;
            }
        }
        match reconcile_once(&client, &sync_dir, &state_db).await {
            Ok(s) if s != SyncStats::default() => {
                info!(
                    "sync pass complete: pushed={} pulled={} del_local={} del_remote={} conflicts={}",
                    s.pushed, s.pulled, s.deleted_local, s.deleted_remote, s.conflicts
                );
            }
            Ok(_) => {}
            Err(e) => {
                debug!("sync pass deferred (server offline or transient error): {e:#}");
            }
        }
    }

    sse_task.abort();
    drop(watcher);
    Ok(())
}
