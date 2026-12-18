//! Multi-user accounts, Tailscale `WhoIs` zero-password SSO, per-user API tokens,
//! and Shared Folders (`spaces` + `space_members` with per-member `sync` vs `crate` mode).

use crate::crypto::random_token;
use crate::drive::Space;
use crate::store::{Store, sha256_hex, unix_now};
use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

pub const OWNER_USER_ID: i64 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserRecord {
    pub id: i64,
    pub handle: String,
    pub display_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tailscale_login: Option<String>,
    pub role: String, // "admin" | "member"
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserTokenRecord {
    pub id: i64,
    pub user_id: i64,
    pub label: String,
    pub scopes: String,
    pub created_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpaceMemberInfo {
    pub user_id: i64,
    pub handle: String,
    pub display_name: String,
    pub role: String,      // "owner" | "editor" | "viewer"
    pub sync_mode: String, // "sync" | "crate"
    pub added_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedSpaceInfo {
    pub id: String,
    pub name: String,
    pub kind: String, // "shared"
    pub owner_id: i64,
    pub my_role: String,
    pub my_sync_mode: String,
    pub created_at: i64,
    pub members: Vec<SpaceMemberInfo>,
}

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user_id: i64,
    pub handle: String,
    pub display_name: String,
    pub role: String,
    pub device_hint: Option<String>,
    pub auth_method: String, // "token" | "tailscale" | "admin_token"
}

impl AuthUser {
    pub fn is_admin(&self) -> bool {
        self.role == "admin"
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSpace {
    /// Raw storage key used in `drive_nodes.space` (e.g. `"sync"`, `"vault"`, `"u2:sync"`, `"shared-family"`).
    pub storage_key: String,
    /// Caller's permission: `"owner" | "editor" | "viewer"`.
    pub role: String,
}

impl ResolvedSpace {
    pub fn can_write(&self) -> bool {
        matches!(self.role.as_str(), "owner" | "editor")
    }
}

/// Initializes multi-user accounts, tokens, and shared spaces schema idempotently.
pub fn init_accounts_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS users (
            id              INTEGER PRIMARY KEY AUTOINCREMENT,
            handle          TEXT NOT NULL UNIQUE,
            display_name    TEXT NOT NULL,
            tailscale_login TEXT UNIQUE,
            role            TEXT NOT NULL DEFAULT 'member',
            public_key      TEXT,
            created_at      INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS user_tokens (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            label        TEXT NOT NULL,
            token_hash   TEXT NOT NULL UNIQUE,
            scopes       TEXT NOT NULL DEFAULT 'full',
            created_at   INTEGER NOT NULL,
            last_used_at INTEGER,
            revoked_at   INTEGER
        );
        CREATE INDEX IF NOT EXISTS idx_user_tokens_user ON user_tokens(user_id);

        CREATE TABLE IF NOT EXISTS spaces (
            id         TEXT PRIMARY KEY,
            name       TEXT NOT NULL,
            kind       TEXT NOT NULL DEFAULT 'shared',
            owner_id   INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created_at INTEGER NOT NULL
        );

        CREATE TABLE IF NOT EXISTS space_members (
            space_id   TEXT NOT NULL REFERENCES spaces(id) ON DELETE CASCADE,
            user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            role       TEXT NOT NULL DEFAULT 'editor',
            sync_mode  TEXT NOT NULL DEFAULT 'crate',
            added_at   INTEGER NOT NULL,
            PRIMARY KEY (space_id, user_id)
        );
        CREATE INDEX IF NOT EXISTS idx_space_members_user ON space_members(user_id);
        ",
    )?;

    // Idempotent per-user scoping on Drop items.
    let _ = conn.execute(
        "ALTER TABLE items ADD COLUMN owner_id INTEGER NOT NULL DEFAULT 1",
        [],
    );
    let _ = conn.execute("ALTER TABLE items ADD COLUMN target_user_id INTEGER", []);

    // Ensure primary owner account (id=1) exists so all pre-existing data stays owned cleanly.
    conn.execute(
        "INSERT OR IGNORE INTO users(id, handle, display_name, role, created_at)
         VALUES (1, 'owner', 'Owner', 'admin', ?1)",
        [unix_now()],
    )?;

    Ok(())
}

pub fn normalize_handle(raw: &str) -> Result<String> {
    let h = raw.trim().to_ascii_lowercase();
    if h.is_empty() || h.len() > 32 {
        bail!("handle must be 1..=32 characters");
    }
    if !h
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
    {
        bail!("handle must contain only lowercase letters, digits, '-' or '_'");
    }
    Ok(h)
}

pub fn normalize_space_slug(name: &str) -> Result<String> {
    let mut slug = String::new();
    let mut prev_dash = false;
    for ch in name.trim().chars() {
        if ch.is_ascii_alphanumeric() {
            slug.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !slug.is_empty() {
            slug.push('-');
            prev_dash = true;
        }
    }
    let slug = slug.trim_matches('-').to_owned();
    if slug.is_empty() {
        bail!("space name must contain at least one letter or digit");
    }
    Ok(format!("shared-{slug}"))
}

fn row_to_user(r: &rusqlite::Row<'_>) -> rusqlite::Result<UserRecord> {
    Ok(UserRecord {
        id: r.get(0)?,
        handle: r.get(1)?,
        display_name: r.get(2)?,
        tailscale_login: r.get(3)?,
        role: r.get(4)?,
        public_key: r.get(5)?,
        created_at: r.get(6)?,
    })
}

impl Store {
    /// Binds the configured admin Tailscale login (e.g. `CHUTE_ADMIN_TAILSCALE`) to owner user #1.
    pub fn bind_admin_tailscale(&self, login: &str) -> Result<()> {
        let norm = login.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return Ok(());
        }
        let conn = self.conn().lock().expect("store mutex poisoned");
        let existing_other: Option<i64> = conn
            .query_row(
                "SELECT id FROM users WHERE lower(tailscale_login) = ?1 AND id != 1",
                [&norm],
                |r| r.get(0),
            )
            .optional()?;
        if existing_other.is_none() {
            conn.execute(
                "UPDATE users SET tailscale_login = ?1 WHERE id = 1",
                [&norm],
            )?;
        }
        Ok(())
    }

    pub fn list_users(&self) -> Result<Vec<UserRecord>> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, handle, display_name, tailscale_login, role, public_key, created_at
             FROM users ORDER BY id ASC",
        )?;
        let rows = stmt
            .query_map([], row_to_user)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get_user(&self, id: i64) -> Result<Option<UserRecord>> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        conn.query_row(
            "SELECT id, handle, display_name, tailscale_login, role, public_key, created_at
             FROM users WHERE id = ?1",
            [id],
            row_to_user,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn get_user_by_handle(&self, handle: &str) -> Result<Option<UserRecord>> {
        let h = handle.trim().to_ascii_lowercase();
        let conn = self.conn().lock().expect("store mutex poisoned");
        conn.query_row(
            "SELECT id, handle, display_name, tailscale_login, role, public_key, created_at
             FROM users WHERE lower(handle) = ?1",
            [h],
            row_to_user,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn get_user_by_tailscale(&self, login: &str) -> Result<Option<UserRecord>> {
        let norm = login.trim().to_ascii_lowercase();
        if norm.is_empty() {
            return Ok(None);
        }
        let conn = self.conn().lock().expect("store mutex poisoned");
        conn.query_row(
            "SELECT id, handle, display_name, tailscale_login, role, public_key, created_at
             FROM users WHERE lower(tailscale_login) = ?1",
            [norm],
            row_to_user,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn create_user(
        &self,
        handle: &str,
        display_name: Option<&str>,
        tailscale_login: Option<&str>,
        role: Option<&str>,
    ) -> Result<UserRecord> {
        let handle = normalize_handle(handle)?;
        let display = display_name
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&handle)
            .to_owned();
        let ts = tailscale_login
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());
        let role = match role.unwrap_or("member") {
            "admin" => "admin",
            "member" => "member",
            other => bail!("invalid role '{other}' (expected 'admin' or 'member')"),
        };
        let now = unix_now();
        let conn = self.conn().lock().expect("store mutex poisoned");
        conn.execute(
            "INSERT INTO users(handle, display_name, tailscale_login, role, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![handle, display, ts, role, now],
        )
        .context("creating user")?;
        let id = conn.last_insert_rowid();
        conn.query_row(
            "SELECT id, handle, display_name, tailscale_login, role, public_key, created_at
             FROM users WHERE id = ?1",
            [id],
            row_to_user,
        )
        .map_err(Into::into)
    }

    pub fn update_user(
        &self,
        user_id: i64,
        display_name: Option<&str>,
        tailscale_login: Option<Option<&str>>,
        public_key: Option<&str>,
    ) -> Result<Option<UserRecord>> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        if let Some(dn) = display_name.map(str::trim).filter(|s| !s.is_empty()) {
            conn.execute(
                "UPDATE users SET display_name = ?1 WHERE id = ?2",
                params![dn, user_id],
            )?;
        }
        if let Some(ts_opt) = tailscale_login {
            let norm = ts_opt
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty());
            conn.execute(
                "UPDATE users SET tailscale_login = ?1 WHERE id = ?2",
                params![norm, user_id],
            )?;
        }
        if let Some(pk) = public_key.map(str::trim).filter(|s| !s.is_empty()) {
            conn.execute(
                "UPDATE users SET public_key = ?1 WHERE id = ?2",
                params![pk, user_id],
            )?;
        }
        conn.query_row(
            "SELECT id, handle, display_name, tailscale_login, role, public_key, created_at
             FROM users WHERE id = ?1",
            [user_id],
            row_to_user,
        )
        .optional()
        .map_err(Into::into)
    }

    pub fn delete_user(&self, user_id: i64) -> Result<bool> {
        if user_id == OWNER_USER_ID {
            bail!("cannot delete primary owner account");
        }
        let conn = self.conn().lock().expect("store mutex poisoned");
        let n = conn.execute("DELETE FROM users WHERE id = ?1", [user_id])?;
        Ok(n > 0)
    }

    /// Mints a new personal API token (`cht_<random>`) for `user_id`. Returns `(record, plaintext_token)`.
    pub fn create_user_token(
        &self,
        user_id: i64,
        label: &str,
        scopes: Option<&str>,
    ) -> Result<(UserTokenRecord, String)> {
        let label = label.trim();
        let label = if label.is_empty() { "device" } else { label };
        let scopes = scopes.unwrap_or("full");
        let plaintext = format!("cht_{}", random_token(32));
        let hash = sha256_hex(plaintext.as_bytes());
        let now = unix_now();
        let conn = self.conn().lock().expect("store mutex poisoned");
        conn.execute(
            "INSERT INTO user_tokens(user_id, label, token_hash, scopes, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![user_id, label, hash, scopes, now],
        )?;
        let id = conn.last_insert_rowid();
        Ok((
            UserTokenRecord {
                id,
                user_id,
                label: label.to_owned(),
                scopes: scopes.to_owned(),
                created_at: now,
                last_used_at: None,
                revoked_at: None,
            },
            plaintext,
        ))
    }

    pub fn list_user_tokens(&self, user_id: i64) -> Result<Vec<UserTokenRecord>> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT id, user_id, label, scopes, created_at, last_used_at, revoked_at
             FROM user_tokens
             WHERE user_id = ?1 AND revoked_at IS NULL
             ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map([user_id], |r| {
                Ok(UserTokenRecord {
                    id: r.get(0)?,
                    user_id: r.get(1)?,
                    label: r.get(2)?,
                    scopes: r.get(3)?,
                    created_at: r.get(4)?,
                    last_used_at: r.get(5)?,
                    revoked_at: r.get(6)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn revoke_user_token(&self, user_id: i64, token_id: i64) -> Result<bool> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let n = conn.execute(
            "UPDATE user_tokens SET revoked_at = ?1 WHERE id = ?2 AND user_id = ?3 AND revoked_at IS NULL",
            params![unix_now(), token_id, user_id],
        )?;
        Ok(n > 0)
    }

    pub fn verify_user_token(&self, plaintext: &str) -> Result<Option<UserRecord>> {
        let hash = sha256_hex(plaintext.as_bytes());
        let conn = self.conn().lock().expect("store mutex poisoned");
        let found: Option<(i64, UserRecord)> = conn
            .query_row(
                "SELECT t.id, u.id, u.handle, u.display_name, u.tailscale_login, u.role, u.public_key, u.created_at
                 FROM user_tokens t
                 JOIN users u ON u.id = t.user_id
                 WHERE t.token_hash = ?1 AND t.revoked_at IS NULL",
                [hash],
                |r| {
                    Ok((
                        r.get(0)?,
                        UserRecord {
                            id: r.get(1)?,
                            handle: r.get(2)?,
                            display_name: r.get(3)?,
                            tailscale_login: r.get(4)?,
                            role: r.get(5)?,
                            public_key: r.get(6)?,
                            created_at: r.get(7)?,
                        },
                    ))
                },
            )
            .optional()?;
        if let Some((tok_id, user)) = found {
            let _ = conn.execute(
                "UPDATE user_tokens SET last_used_at = ?1 WHERE id = ?2",
                params![unix_now(), tok_id],
            );
            return Ok(Some(user));
        }
        Ok(None)
    }

    // =========================================================================
    // SHARED SPACES (SHARED FOLDERS WITH PER-MEMBER SYNC / CRATE MODE)
    // =========================================================================

    /// Resolves a user-supplied space identifier (`"sync"`, `"crate"`, `"vault"`, or `"shared-<slug>"`)
    /// into its isolated storage key and caller permission role.
    pub fn resolve_space_for_user(&self, user_id: i64, raw: &str) -> Result<ResolvedSpace> {
        let norm = raw.trim().to_ascii_lowercase();
        match norm.as_str() {
            "sync" => Ok(ResolvedSpace {
                storage_key: if user_id == OWNER_USER_ID {
                    Space::Sync.as_str().to_owned()
                } else {
                    format!("u{user_id}:sync")
                },
                role: "owner".to_owned(),
            }),
            "vault" | "crate" => Ok(ResolvedSpace {
                storage_key: if user_id == OWNER_USER_ID {
                    Space::Vault.as_str().to_owned()
                } else {
                    format!("u{user_id}:vault")
                },
                role: "owner".to_owned(),
            }),
            other if other.starts_with("shared-") => {
                let conn = self.conn().lock().expect("store mutex poisoned");
                let role: Option<String> = conn
                    .query_row(
                        "SELECT role FROM space_members WHERE space_id = ?1 AND user_id = ?2",
                        params![other, user_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                match role {
                    Some(r) => Ok(ResolvedSpace {
                        storage_key: other.to_owned(),
                        role: r,
                    }),
                    None => bail!("access denied or unknown shared space '{raw}'"),
                }
            }
            other => bail!("unsupported space '{other}' (expected 'sync', 'crate', or 'shared-*')"),
        }
    }

    pub fn create_shared_space(
        &self,
        owner_id: i64,
        name: &str,
        initial_sync_mode: Option<&str>,
    ) -> Result<SharedSpaceInfo> {
        let display_name = name.trim();
        if display_name.is_empty() || display_name.len() > 64 {
            bail!("space name must be 1..=64 characters");
        }
        let base_id = normalize_space_slug(display_name)?;
        let mode = match initial_sync_mode.unwrap_or("crate") {
            "sync" => "sync",
            "crate" => "crate",
            other => bail!("invalid sync_mode '{other}' (expected 'sync' or 'crate')"),
        };
        let now = unix_now();
        let id = {
            let conn = self.conn().lock().expect("store mutex poisoned");
            let mut candidate = base_id.clone();
            let mut suffix = 2usize;
            while conn
                .query_row("SELECT 1 FROM spaces WHERE id = ?1", [&candidate], |_| {
                    Ok(())
                })
                .optional()?
                .is_some()
            {
                candidate = format!("{base_id}-{suffix}");
                suffix += 1;
            }
            conn.execute(
                "INSERT INTO spaces(id, name, kind, owner_id, created_at) VALUES (?1, ?2, 'shared', ?3, ?4)",
                params![candidate, display_name, owner_id, now],
            )?;
            conn.execute(
                "INSERT INTO space_members(space_id, user_id, role, sync_mode, added_at)
                 VALUES (?1, ?2, 'owner', ?3, ?4)",
                params![candidate, owner_id, mode, now],
            )?;
            candidate
        };
        self.get_shared_space(owner_id, &id)?
            .context("created space missing")
    }

    pub fn get_shared_space(
        &self,
        user_id: i64,
        space_id: &str,
    ) -> Result<Option<SharedSpaceInfo>> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let row: Option<(String, String, String, i64, String, String, i64)> = conn
            .query_row(
                "SELECT s.id, s.name, s.kind, s.owner_id, m.role, m.sync_mode, s.created_at
                 FROM spaces s
                 JOIN space_members m ON m.space_id = s.id
                 WHERE s.id = ?1 AND m.user_id = ?2",
                params![space_id, user_id],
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
        let Some((id, name, kind, owner_id, my_role, my_sync_mode, created_at)) = row else {
            return Ok(None);
        };
        let members = load_space_members(&conn, &id)?;
        Ok(Some(SharedSpaceInfo {
            id,
            name,
            kind,
            owner_id,
            my_role,
            my_sync_mode,
            created_at,
            members,
        }))
    }

    pub fn list_user_shared_spaces(&self, user_id: i64) -> Result<Vec<SharedSpaceInfo>> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare(
            "SELECT s.id, s.name, s.kind, s.owner_id, m.role, m.sync_mode, s.created_at
             FROM spaces s
             JOIN space_members m ON m.space_id = s.id
             WHERE m.user_id = ?1
             ORDER BY s.name COLLATE NOCASE ASC",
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
        for (id, name, kind, owner_id, my_role, my_sync_mode, created_at) in rows {
            let members = load_space_members(&conn, &id)?;
            out.push(SharedSpaceInfo {
                id,
                name,
                kind,
                owner_id,
                my_role,
                my_sync_mode,
                created_at,
                members,
            });
        }
        Ok(out)
    }

    pub fn add_space_member(
        &self,
        actor_id: i64,
        space_id: &str,
        target_user_id: i64,
        role: &str,
    ) -> Result<SharedSpaceInfo> {
        if !matches!(role, "owner" | "editor" | "viewer") {
            bail!("invalid space role '{role}' (expected owner, editor, or viewer)");
        }
        {
            let conn = self.conn().lock().expect("store mutex poisoned");
            let actor_role: Option<String> = conn
                .query_row(
                    "SELECT role FROM space_members WHERE space_id = ?1 AND user_id = ?2",
                    params![space_id, actor_id],
                    |r| r.get(0),
                )
                .optional()?;
            if actor_role.as_deref() != Some("owner") {
                bail!("only space owners can manage members");
            }
            conn.execute(
                "INSERT INTO space_members(space_id, user_id, role, sync_mode, added_at)
                 VALUES (?1, ?2, ?3, 'crate', ?4)
                 ON CONFLICT(space_id, user_id) DO UPDATE SET role = excluded.role",
                params![space_id, target_user_id, role, unix_now()],
            )?;
        }
        self.get_shared_space(actor_id, space_id)?
            .context("space not found")
    }

    pub fn remove_space_member(
        &self,
        actor_id: i64,
        space_id: &str,
        target_user_id: i64,
    ) -> Result<bool> {
        let conn = self.conn().lock().expect("store mutex poisoned");
        let actor_role: Option<String> = conn
            .query_row(
                "SELECT role FROM space_members WHERE space_id = ?1 AND user_id = ?2",
                params![space_id, actor_id],
                |r| r.get(0),
            )
            .optional()?;
        if actor_role.as_deref() != Some("owner") && actor_id != target_user_id {
            bail!("only space owners can remove other members");
        }
        let n = conn.execute(
            "DELETE FROM space_members WHERE space_id = ?1 AND user_id = ?2",
            params![space_id, target_user_id],
        )?;
        Ok(n > 0)
    }

    pub fn set_space_sync_mode(
        &self,
        user_id: i64,
        space_id: &str,
        sync_mode: &str,
    ) -> Result<bool> {
        if !matches!(sync_mode, "sync" | "crate") {
            bail!("invalid sync_mode '{sync_mode}' (expected 'sync' or 'crate')");
        }
        let conn = self.conn().lock().expect("store mutex poisoned");
        let n = conn.execute(
            "UPDATE space_members SET sync_mode = ?1 WHERE space_id = ?2 AND user_id = ?3",
            params![sync_mode, space_id, user_id],
        )?;
        Ok(n > 0)
    }

    pub fn space_member_user_ids(&self, storage_key: &str) -> Result<Vec<i64>> {
        if storage_key == "sync" || storage_key == "vault" {
            return Ok(vec![OWNER_USER_ID]);
        }
        if let Some(rest) = storage_key.strip_prefix('u')
            && let Some((uid_str, _)) = rest.split_once(':')
            && let Ok(uid) = uid_str.parse::<i64>()
        {
            return Ok(vec![uid]);
        }
        let conn = self.conn().lock().expect("store mutex poisoned");
        let mut stmt = conn.prepare("SELECT user_id FROM space_members WHERE space_id = ?1")?;
        let ids = stmt
            .query_map([storage_key], |r| r.get(0))?
            .collect::<std::result::Result<Vec<i64>, _>>()?;
        Ok(ids)
    }
}

fn load_space_members(conn: &Connection, space_id: &str) -> Result<Vec<SpaceMemberInfo>> {
    let mut stmt = conn.prepare(
        "SELECT m.user_id, u.handle, u.display_name, m.role, m.sync_mode, m.added_at
         FROM space_members m
         JOIN users u ON u.id = m.user_id
         WHERE m.space_id = ?1
         ORDER BY m.added_at ASC",
    )?;
    let members = stmt
        .query_map([space_id], |r| {
            Ok(SpaceMemberInfo {
                user_id: r.get(0)?,
                handle: r.get(1)?,
                display_name: r.get(2)?,
                role: r.get(3)?,
                sync_mode: r.get(4)?,
                added_at: r.get(5)?,
            })
        })?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(members)
}

// ============================================================================
// TAILSCALE LOCALAPI WHOIS CLIENT (ZERO-PASSWORD TAILNET SSO)
// ============================================================================

#[derive(Debug, Clone)]
pub struct TailscalePeer {
    pub login_name: String,
    pub display_name: String,
    pub node_name: String,
}

pub struct TailscaleWhoIs {
    socket_path: Option<PathBuf>,
    cache: Mutex<HashMap<String, (Instant, Option<TailscalePeer>)>>,
}

const WHOIS_TTL: Duration = Duration::from_secs(60);

impl TailscaleWhoIs {
    pub fn new(socket_path: Option<PathBuf>) -> Self {
        Self {
            socket_path,
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.socket_path.is_some()
    }

    /// Resolves a Tailscale client IP (`100.x.y.z` or `fd7a:...`) via local `tailscaled` WhoIs API.
    pub async fn lookup_ip(&self, ip: &str) -> Option<TailscalePeer> {
        let sock = self.socket_path.as_ref()?;
        let clean_ip = ip.trim();
        if clean_ip.is_empty() || clean_ip == "127.0.0.1" || clean_ip == "::1" {
            return None;
        }
        {
            let cache = self.cache.lock().expect("whois cache poisoned");
            if let Some((ts, res)) = cache.get(clean_ip)
                && ts.elapsed() < WHOIS_TTL
            {
                return res.clone();
            }
        }
        let fetched = query_tailscaled_whois(sock, clean_ip).await.ok().flatten();
        {
            let mut cache = self.cache.lock().expect("whois cache poisoned");
            if cache.len() > 256 {
                cache.retain(|_, (ts, _)| ts.elapsed() < WHOIS_TTL);
            }
            cache.insert(clean_ip.to_owned(), (Instant::now(), fetched.clone()));
        }
        fetched
    }
}

async fn query_tailscaled_whois(sock: &Path, ip: &str) -> Result<Option<TailscalePeer>> {
    let addr_param = if ip.contains(':') {
        format!("[{ip}]:1")
    } else {
        format!("{ip}:1")
    };
    let mut stream = tokio::time::timeout(Duration::from_millis(500), UnixStream::connect(sock))
        .await
        .context("tailscaled connect timeout")??;
    let req = format!(
        "GET /localapi/v0/whois?addr={addr_param} HTTP/1.1\r\nHost: local-tailscaled.sock\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    let mut raw = Vec::with_capacity(4096);
    tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut raw))
        .await
        .context("tailscaled read timeout")??;

    let text = String::from_utf8_lossy(&raw);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return Ok(None);
    };
    if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
        return Ok(None);
    }
    let json_body = if head
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        decode_chunked_body(body)
    } else {
        body.to_owned()
    };
    let parsed: serde_json::Value = serde_json::from_str(&json_body)?;
    let login = parsed["UserProfile"]["LoginName"]
        .as_str()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let Some(login_name) = login else {
        return Ok(None);
    };
    let display_name = parsed["UserProfile"]["DisplayName"]
        .as_str()
        .unwrap_or(&login_name)
        .to_owned();
    let node_name = parsed["Node"]["ComputedName"]
        .as_str()
        .or_else(|| parsed["Node"]["Name"].as_str())
        .unwrap_or("tailscale")
        .trim_end_matches('.')
        .to_owned();
    Ok(Some(TailscalePeer {
        login_name,
        display_name,
        node_name,
    }))
}

fn decode_chunked_body(raw: &str) -> String {
    let mut out = String::new();
    let mut rest = raw;
    while let Some((len_hex, after)) = rest.split_once("\r\n") {
        let Ok(len) = usize::from_str_radix(len_hex.trim(), 16) else {
            break;
        };
        if len == 0 || after.len() < len {
            break;
        }
        out.push_str(&after[..len]);
        rest = after[len..].strip_prefix("\r\n").unwrap_or("");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn user_tokens_and_shared_space_access() {
        let tmp = TempDir::new().unwrap();
        let store = Store::open(tmp.path(), 3600, 3600).unwrap();
        store.bind_admin_tailscale("dylan@example.com").unwrap();
        let owner = store
            .get_user_by_tailscale("DYLAN@EXAMPLE.COM")
            .unwrap()
            .unwrap();
        assert_eq!(owner.id, OWNER_USER_ID);
        assert_eq!(owner.role, "admin");

        let gab = store
            .create_user("gab", Some("Gab"), Some("gab@example.com"), None)
            .unwrap();
        assert_eq!(gab.role, "member");

        let (tok_rec, secret) = store.create_user_token(gab.id, "iphone", None).unwrap();
        assert!(secret.starts_with("cht_"));
        let verified = store.verify_user_token(&secret).unwrap().unwrap();
        assert_eq!(verified.id, gab.id);

        // Personal space keys are cleanly isolated!
        assert_eq!(
            store.resolve_space_for_user(1, "sync").unwrap().storage_key,
            "sync"
        );
        assert_eq!(
            store
                .resolve_space_for_user(gab.id, "sync")
                .unwrap()
                .storage_key,
            format!("u{}:sync", gab.id)
        );

        // Shared space with per-member sync mode!
        let fam = store
            .create_shared_space(1, "Family", Some("sync"))
            .unwrap();
        assert_eq!(fam.id, "shared-family");
        assert!(store.resolve_space_for_user(gab.id, &fam.id).is_err());

        store
            .add_space_member(1, &fam.id, gab.id, "editor")
            .unwrap();
        let gab_access = store.resolve_space_for_user(gab.id, &fam.id).unwrap();
        assert!(gab_access.can_write());
        let gab_spaces = store.list_user_shared_spaces(gab.id).unwrap();
        assert_eq!(gab_spaces[0].my_sync_mode, "crate");

        store.set_space_sync_mode(gab.id, &fam.id, "sync").unwrap();
        assert_eq!(
            store.list_user_shared_spaces(gab.id).unwrap()[0].my_sync_mode,
            "sync"
        );

        assert!(store.revoke_user_token(gab.id, tok_rec.id).unwrap());
        assert!(store.verify_user_token(&secret).unwrap().is_none());
    }
}
