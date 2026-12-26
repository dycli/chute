//! Async worker, Chute client calls, Zero-Knowledge Vault crypto, clipboard/Auto-Type,
//! and local IPC publication for linked browser unlock.

use crate::native_msg::{self, LinkedVaultSession};
use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chute::vault::{
    EcdhWrappedEnvelope, VaultApprovalRecord, VaultItemEnvelope, VaultProfile, VaultSummary,
    aes_gcm_decrypt, compute_totp, ecdh_open_with_private_key, ecdh_seal_to_public_key,
};
use chute::{ChuteClient, Config, DriveNode, ItemMeta, SharedSpaceInfo, Space};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, RwLock, mpsc};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

#[derive(Clone, Debug)]
pub struct DecryptedVaultItem {
    pub vault_id: String,
    pub vault_name: String,
    pub env: VaultItemEnvelope,
    pub data: serde_json::Value,
}

impl DecryptedVaultItem {
    pub fn title(&self) -> &str {
        self.data["title"]
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or("(untitled)")
    }
    pub fn str_field(&self, k: &str) -> &str {
        self.data[k].as_str().unwrap_or("")
    }
    pub fn kind(&self) -> &str {
        &self.env.kind
    }
    pub fn subtitle(&self) -> String {
        match self.kind() {
            "login" => {
                let u = self.str_field("username");
                let url = short_host(self.str_field("url"));
                match (u.is_empty(), url.is_empty()) {
                    (false, false) => format!("{u} · {url}"),
                    (false, true) => u.to_owned(),
                    (true, false) => url,
                    (true, true) => self.vault_name.clone(),
                }
            }
            "card" => {
                let digits: String = self
                    .str_field("number")
                    .chars()
                    .filter(|c| c.is_ascii_digit())
                    .collect();
                let last4 = if digits.len() >= 4 {
                    &digits[digits.len() - 4..]
                } else {
                    "????"
                };
                let brand = self.str_field("brand").to_uppercase();
                let brand = if brand.is_empty() { "CARD" } else { &brand };
                format!(
                    "{brand} · •••• {last4} · {}/{}",
                    self.str_field("exp_month"),
                    self.str_field("exp_year")
                )
            }
            "api_key" => {
                let p = self.str_field("provider");
                let ep = self.str_field("endpoint");
                if !p.is_empty() && !ep.is_empty() {
                    format!("{p} · {ep}")
                } else if !p.is_empty() {
                    p.to_owned()
                } else {
                    "API Key".to_owned()
                }
            }
            "passkey" => format!(
                "{} · {}",
                self.str_field("rp_id"),
                self.str_field("user_name")
            ),
            _ => self.str_field("notes").chars().take(72).collect(),
        }
    }

    pub fn live_totp(&self) -> Option<(String, String, u64)> {
        let raw = self.str_field("totp").trim();
        if raw.is_empty() {
            return None;
        }
        let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
        let (code, rem) = compute_totp(raw, now, 6, 30).ok()?;
        let fmt = if code.len() == 6 {
            format!("{} {}", &code[..3], &code[3..])
        } else {
            code.clone()
        };
        Some((code, fmt, rem))
    }
}

pub fn short_host(url: &str) -> String {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let no_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let host = no_scheme.split(['/', '?', '#']).next().unwrap_or(no_scheme);
    host.strip_prefix("www.").unwrap_or(host).to_owned()
}

pub struct UnlockedVault {
    pub master_key: [u8; 32],
    pub priv_pkcs8: Vec<u8>,
    pub profile: VaultProfile,
    pub vaults: Vec<VaultSummary>,
    pub vault_keys: HashMap<String, [u8; 32]>,
    pub items: Vec<DecryptedVaultItem>,
}

impl Drop for UnlockedVault {
    fn drop(&mut self) {
        self.master_key.zeroize();
        self.priv_pkcs8.zeroize();
        for k in self.vault_keys.values_mut() {
            k.zeroize();
        }
    }
}

impl UnlockedVault {
    pub fn to_linked_session(&self, server_url: &str) -> LinkedVaultSession {
        let vault_keys_b64 = self
            .vault_keys
            .iter()
            .map(|(k, v)| (k.clone(), B64.encode(v)))
            .collect();
        LinkedVaultSession {
            unlocked: true,
            server_url: server_url.to_owned(),
            master_key_b64: B64.encode(self.master_key),
            priv_pkcs8_b64: B64.encode(&self.priv_pkcs8),
            profile: serde_json::to_value(&self.profile).unwrap_or_default(),
            vaults: self
                .vaults
                .iter()
                .filter_map(|v| serde_json::to_value(v).ok())
                .collect(),
            vault_keys_b64,
        }
    }
}

pub enum Update {
    DropLoaded(Result<Vec<ItemMeta>, String>),
    DriveLoaded {
        space: String,
        prefix: String,
        res: Result<Vec<DriveNode>, String>,
    },
    SpacesLoaded(Vec<SharedSpaceInfo>),
    ApprovalsLoaded(Vec<VaultApprovalRecord>),
    VaultUnlocked(Result<Box<UnlockedVault>, String>),
    VaultItemsRefreshed(Result<Vec<DecryptedVaultItem>, String>),
    ChuteRootUpdated(PathBuf),
    SyncFoldersUpdated {
        folders: Vec<chute::config::SyncFolderConfig>,
        message: String,
    },
    VersionsLoaded {
        space: String,
        path: String,
        res: Result<(Option<DriveNode>, Vec<chute::DriveVersion>), String>,
    },
    DiffLoaded(Result<chute::DriveDiffResult, String>),
    SnapshotsLoaded {
        space: String,
        res: Result<(Vec<chute::DriveSnapshot>, Vec<chute::TimelinePoint>), String>,
    },
    RewindPreview(Result<chute::RewindResult, String>),
    ImageLoaded {
        key: String,
        mime: String,
        bytes: Vec<u8>,
    },
    Toast(String),
    Error(String),
}

pub struct Backend {
    pub rt: tokio::runtime::Runtime,
    pub client: ChuteClient,
    pub server_url: String,
    pub chute_dir: RwLock<PathBuf>,
    pub sync_dir: RwLock<PathBuf>,
    pub downloads_dir: RwLock<PathBuf>,
    pub crate_dir: RwLock<PathBuf>,
    pub initial_sync_folders: Vec<chute::config::SyncFolderConfig>,
    pub linked_session: Arc<RwLock<Option<LinkedVaultSession>>>,
    tx: mpsc::Sender<Update>,
    waker: RwLock<Option<rune::Waker>>,
}

impl Backend {
    pub fn new(tx: mpsc::Sender<Update>) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("tokio runtime");

        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        let default_root = home.join("chute");
        let (url, token, device, chute_dir, sync_dir, downloads_dir, crate_dir, sync_folders) =
            match Config::load() {
                Ok(cfg) => {
                    let sync_dir = cfg.sync_dir.unwrap_or_else(|| cfg.chute_dir.join("sync"));
                    (
                        cfg.url,
                        cfg.token.unwrap_or_default(),
                        cfg.device,
                        cfg.chute_dir,
                        sync_dir,
                        cfg.downloads_dir,
                        cfg.crate_dir,
                        cfg.sync_folders,
                    )
                }
                Err(_) => {
                    let host = std::fs::read_to_string("/etc/hostname")
                        .map(|s| s.trim().to_owned())
                        .ok()
                        .filter(|s| !s.is_empty())
                        .unwrap_or_else(|| "desktop".to_owned());
                    (
                        std::env::var("CHUTE_URL")
                            .unwrap_or_else(|_| "https://chute.su.is".to_owned()),
                        std::env::var("CHUTE_TOKEN").unwrap_or_default(),
                        host,
                        default_root.clone(),
                        default_root.join("sync"),
                        default_root.join("drop"),
                        default_root.join("crate"),
                        Vec::new(),
                    )
                }
            };

        let client = ChuteClient::new(url.clone(), token, device).unwrap_or_else(|_| {
            ChuteClient::new(
                "https://chute.su.is".into(),
                String::new(),
                "desktop".into(),
            )
            .unwrap()
        });

        let linked_session = Arc::new(RwLock::new(None));
        native_msg::spawn_ipc_server(rt.handle(), linked_session.clone());

        Self {
            rt,
            client,
            server_url: url,
            chute_dir: RwLock::new(chute_dir),
            sync_dir: RwLock::new(sync_dir),
            downloads_dir: RwLock::new(downloads_dir),
            crate_dir: RwLock::new(crate_dir),
            initial_sync_folders: sync_folders,
            linked_session,
            tx,
            waker: RwLock::new(None),
        }
    }

    pub fn update_root_dirs(&self, root: &Path) {
        if let Ok(mut g) = self.chute_dir.write() {
            *g = root.to_path_buf();
        }
        if let Ok(mut g) = self.sync_dir.write() {
            *g = root.join("sync");
        }
        if let Ok(mut g) = self.downloads_dir.write() {
            *g = root.join("drop");
        }
        if let Ok(mut g) = self.crate_dir.write() {
            *g = root.join("crate");
        }
    }

    pub fn set_waker(&self, waker: rune::Waker) {
        if let Ok(mut g) = self.waker.write() {
            *g = Some(waker);
        }
    }

    pub fn send(&self, upd: Update) {
        let _ = self.tx.send(upd);
        if let Ok(g) = self.waker.read()
            && let Some(w) = g.as_ref()
        {
            w();
        }
    }

    pub fn publish_linked(&self, sess: Option<LinkedVaultSession>) {
        if let Ok(mut g) = self.linked_session.write() {
            *g = sess;
        }
    }

    pub fn fetch_drop(&self, query: Option<String>) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            let q = query.as_deref().map(str::trim).filter(|s| !s.is_empty());
            let res = client
                .list_items(Some(50), None, q)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(Update::DropLoaded(res));
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn push_drop_text(&self, text: String) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            match client.push_text(&text, None).await {
                Ok(_) => {
                    let _ = tx.send(Update::Toast("Dropped to Chute".into()));
                    let res = client
                        .list_items(Some(50), None, None)
                        .await
                        .map_err(|e| e.to_string());
                    let _ = tx.send(Update::DropLoaded(res));
                }
                Err(e) => {
                    let _ = tx.send(Update::Error(format!("Drop failed: {e}")));
                }
            }
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn upload_drop_file(&self, path: PathBuf) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("file")
                .to_owned();
            match client.upload_file(&path, None).await {
                Ok(_) => {
                    let _ = tx.send(Update::Toast(format!("Dropped {name}")));
                    let res = client
                        .list_items(Some(50), None, None)
                        .await
                        .map_err(|e| e.to_string());
                    let _ = tx.send(Update::DropLoaded(res));
                }
                Err(e) => {
                    let _ = tx.send(Update::Error(format!("Upload failed: {e}")));
                }
            }
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn delete_drop(&self, id: i64) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            match client.delete_item(id).await {
                Ok(()) => {
                    let res = client
                        .list_items(Some(50), None, None)
                        .await
                        .map_err(|e| e.to_string());
                    let _ = tx.send(Update::DropLoaded(res));
                }
                Err(e) => {
                    let _ = tx.send(Update::Error(format!("Delete failed: {e}")));
                }
            }
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn promote_drop(&self, id: i64, space: Space) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        let label = if space == Space::Sync {
            "Sync"
        } else {
            "Crate"
        };
        self.rt.spawn(async move {
            match client.promote_item(id, space).await {
                Ok(_) => {
                    let _ = tx.send(Update::Toast(format!("Saved to {label}")));
                }
                Err(e) => {
                    let _ = tx.send(Update::Error(format!("Promote failed: {e}")));
                }
            }
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn copy_drop_text(&self, id: i64, cached: Option<String>) {
        if let Some(val) = cached {
            match copy_text(&val, 0) {
                Ok(()) => {
                    let _ = self.tx.send(Update::Toast("Copied Drop item".into()));
                }
                Err(e) => {
                    let _ = self.tx.send(Update::Error(format!("Copy failed: {e}")));
                }
            }
            if let Some(w) = self.waker.read().ok().and_then(|g| g.clone()) {
                w();
            }
            return;
        }
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            match client.download_bytes(id).await {
                Ok(bytes) => {
                    let val = String::from_utf8_lossy(&bytes).into_owned();
                    match copy_text(&val, 0) {
                        Ok(()) => {
                            let _ = tx.send(Update::Toast("Copied Drop item".into()));
                        }
                        Err(e) => {
                            let _ = tx.send(Update::Error(format!("Copy failed: {e}")));
                        }
                    }
                }
                Err(e) => {
                    let _ = tx.send(Update::Error(format!("Copy failed: {e}")));
                }
            }
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn open_drop_url(&self, id: i64, cached: Option<String>) {
        if let Some(val) = cached {
            open_external(&val);
            return;
        }
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            match client.download_bytes(id).await {
                Ok(bytes) => {
                    let val = String::from_utf8_lossy(&bytes).into_owned();
                    open_external(val.trim());
                }
                Err(e) => {
                    let _ = tx.send(Update::Error(format!("Open failed: {e}")));
                    if let Some(w) = waker {
                        w();
                    }
                }
            }
        });
    }

    pub fn download_drop_file(&self, id: i64, filename: String) {
        let client = self.client.clone();
        let target_dir = self
            .downloads_dir
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| PathBuf::from("chute/drop"));
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            let _ = std::fs::create_dir_all(&target_dir);
            let safe = filename
                .rsplit(['/', '\\'])
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("chute-item");
            let dest = target_dir.join(safe);
            match client.download_to_file(id, &dest).await {
                Ok(_) => {
                    let _ = tx.send(Update::Toast(format!("Saved to {}", dest.display())));
                }
                Err(e) => {
                    let _ = tx.send(Update::Error(format!("Save failed: {e}")));
                }
            }
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn fetch_drop_image(&self, id: i64, mime: String, key: String) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            if let Ok(bytes) = client.download_bytes(id).await
                && !bytes.is_empty()
                && bytes.len() <= 16 * 1024 * 1024
            {
                let _ = tx.send(Update::ImageLoaded { key, mime, bytes });
                if let Some(w) = waker {
                    w();
                }
            }
        });
    }

    pub fn fetch_drive_image(
        &self,
        space_key: String,
        remote_path: String,
        key: String,
        local_hint: Option<PathBuf>,
    ) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        let mime = mime_for_path(&remote_path).to_owned();
        self.rt.spawn(async move {
            let max_bytes = 16 * 1024 * 1024;
            if let Some(local_path) = local_hint
                && let Ok(meta) = std::fs::metadata(&local_path)
                && meta.len() > 0
                && meta.len() <= max_bytes as u64
                && let Ok(bytes) = std::fs::read(&local_path)
            {
                let _ = tx.send(Update::ImageLoaded { key, mime, bytes });
                if let Some(w) = waker {
                    w();
                }
                return;
            }
            let space = Space::parse(&space_key).unwrap_or(Space::Sync);
            if let Ok(bytes) = client.drive_download_bytes(space, &remote_path).await
                && !bytes.is_empty()
                && bytes.len() <= max_bytes
            {
                let _ = tx.send(Update::ImageLoaded { key, mime, bytes });
                if let Some(w) = waker {
                    w();
                }
            }
        });
    }

    pub fn fetch_spaces(&self) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            if let Ok(spaces) = client.list_spaces().await {
                let _ = tx.send(Update::SpacesLoaded(spaces));
                if let Some(w) = waker {
                    w();
                }
            }
        });
    }

    pub fn fetch_drive(&self, space_key: String, prefix: String, query: Option<String>) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            let space = Space::parse(&space_key).unwrap_or(Space::Sync);
            let q = query.as_deref().map(str::trim).filter(|s| !s.is_empty());
            let pfx = if prefix.is_empty() {
                None
            } else {
                Some(prefix.as_str())
            };
            let res = client
                .drive_list(space, pfx, q.is_some(), q)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(Update::DriveLoaded {
                space: space_key,
                prefix,
                res,
            });
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn upload_drive_file(&self, space_key: String, prefix: String, path: PathBuf) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            let space = Space::parse(&space_key).unwrap_or(Space::Sync);
            let name = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("file")
                .to_owned();
            let remote = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            match client
                .drive_put_file(space.clone(), &path, &remote, None)
                .await
            {
                Ok(_) => {
                    let _ = tx.send(Update::Toast(format!("Uploaded {name}")));
                    let pfx = if prefix.is_empty() {
                        None
                    } else {
                        Some(prefix.as_str())
                    };
                    let res = client
                        .drive_list(space, pfx, false, None)
                        .await
                        .map_err(|e| e.to_string());
                    let _ = tx.send(Update::DriveLoaded {
                        space: space_key,
                        prefix,
                        res,
                    });
                }
                Err(e) => {
                    let _ = tx.send(Update::Error(format!("Upload failed: {e}")));
                }
            }
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn download_drive_file(&self, space_key: String, remote_path: String) {
        let client = self.client.clone();
        let space = Space::parse(&space_key).unwrap_or(Space::Sync);
        let target_dir = if space == Space::Vault {
            self.crate_dir
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| PathBuf::from("chute/crate"))
        } else {
            self.downloads_dir
                .read()
                .map(|g| g.clone())
                .unwrap_or_else(|_| PathBuf::from("chute/drop"))
        };
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            let leaf = remote_path
                .rsplit('/')
                .next()
                .filter(|s| !s.is_empty())
                .unwrap_or("chute-file");
            let _ = std::fs::create_dir_all(&target_dir);
            let dest = target_dir.join(leaf);
            match client
                .drive_download_to_file(space, &remote_path, &dest)
                .await
            {
                Ok(_) => {
                    let _ = tx.send(Update::Toast(format!("Saved to {}", dest.display())));
                }
                Err(e) => {
                    let _ = tx.send(Update::Error(format!("Download failed: {e}")));
                }
            }
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn move_drive_file(
        &self,
        from_space: String,
        path: String,
        to_space: String,
        prefix: String,
    ) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            let f_sp = Space::parse(&from_space).unwrap_or(Space::Sync);
            let t_sp = Space::parse(&to_space).unwrap_or(Space::Vault);
            let lbl = if t_sp == Space::Sync { "Sync" } else { "Crate" };
            match client.drive_move(f_sp.clone(), &path, t_sp, &path).await {
                Ok(_) => {
                    let _ = tx.send(Update::Toast(format!("Moved to {lbl}")));
                    let pfx = if prefix.is_empty() {
                        None
                    } else {
                        Some(prefix.as_str())
                    };
                    let res = client
                        .drive_list(f_sp, pfx, false, None)
                        .await
                        .map_err(|e| e.to_string());
                    let _ = tx.send(Update::DriveLoaded {
                        space: from_space,
                        prefix,
                        res,
                    });
                }
                Err(e) => {
                    let _ = tx.send(Update::Error(format!("Move failed: {e}")));
                }
            }
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn fetch_versions(&self, space_key: String, remote_path: String) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            let space = Space::parse(&space_key).unwrap_or(Space::Sync);
            let res = client
                .drive_versions(space, &remote_path)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(Update::VersionsLoaded {
                space: space_key,
                path: remote_path,
                res,
            });
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn fetch_version_diff(&self, space_key: String, remote_path: String, from_rev: i64) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            let space = Space::parse(&space_key).unwrap_or(Space::Sync);
            let res = client
                .drive_version_diff(space, &remote_path, from_rev, None)
                .await
                .map_err(|e| e.to_string());
            let _ = tx.send(Update::DiffLoaded(res));
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn restore_version(
        &self,
        space_key: String,
        remote_path: String,
        rev: i64,
        prefix: String,
    ) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            let space = Space::parse(&space_key).unwrap_or(Space::Sync);
            match client
                .drive_version_restore(space.clone(), &remote_path, rev)
                .await
            {
                Ok(node) => {
                    let _ = tx.send(Update::Toast(format!(
                        "Restored {} to rev {rev} (live rev {})",
                        node.path, node.rev
                    )));
                    let pfx = (!prefix.is_empty()).then_some(prefix.as_str());
                    let res = client
                        .drive_list(space.clone(), pfx, false, None)
                        .await
                        .map_err(|e| e.to_string());
                    let _ = tx.send(Update::DriveLoaded {
                        space: space_key.clone(),
                        prefix,
                        res,
                    });
                    let vres = client
                        .drive_versions(space, &remote_path)
                        .await
                        .map_err(|e| e.to_string());
                    let _ = tx.send(Update::VersionsLoaded {
                        space: space_key,
                        path: remote_path,
                        res: vres,
                    });
                }
                Err(e) => {
                    let _ = tx.send(Update::Error(format!("Restore failed: {e}")));
                }
            }
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn fetch_snapshots(&self, space_key: String, prefix: String) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            let space = Space::parse(&space_key).unwrap_or(Space::Sync);
            let pfx = (!prefix.is_empty()).then_some(prefix.as_str());
            let res = client
                .drive_list_snapshots(space, pfx)
                .await
                .map(|(_, snaps, tl)| (snaps, tl))
                .map_err(|e| e.to_string());
            let _ = tx.send(Update::SnapshotsLoaded {
                space: space_key,
                res,
            });
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn create_snapshot(&self, space_key: String, prefix: String, name: String) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            let space = Space::parse(&space_key).unwrap_or(Space::Sync);
            match client
                .drive_create_snapshot(space.clone(), &prefix, &name, "")
                .await
            {
                Ok(snap) => {
                    let _ = tx.send(Update::Toast(format!(
                        "Saved snapshot '{}' at rev {}",
                        snap.name, snap.rev
                    )));
                    let pfx = (!prefix.is_empty()).then_some(prefix.as_str());
                    let res = client
                        .drive_list_snapshots(space, pfx)
                        .await
                        .map(|(_, snaps, tl)| (snaps, tl))
                        .map_err(|e| e.to_string());
                    let _ = tx.send(Update::SnapshotsLoaded {
                        space: space_key,
                        res,
                    });
                }
                Err(e) => {
                    let _ = tx.send(Update::Error(format!("Snapshot failed: {e}")));
                }
            }
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn delete_snapshot(&self, space_key: String, prefix: String, id: i64) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            let space = Space::parse(&space_key).unwrap_or(Space::Sync);
            match client.drive_delete_snapshot(space.clone(), id).await {
                Ok(_) => {
                    let _ = tx.send(Update::Toast("Snapshot deleted".into()));
                    let pfx = (!prefix.is_empty()).then_some(prefix.as_str());
                    let res = client
                        .drive_list_snapshots(space, pfx)
                        .await
                        .map(|(_, snaps, tl)| (snaps, tl))
                        .map_err(|e| e.to_string());
                    let _ = tx.send(Update::SnapshotsLoaded {
                        space: space_key,
                        res,
                    });
                }
                Err(e) => {
                    let _ = tx.send(Update::Error(format!("Delete failed: {e}")));
                }
            }
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn run_rewind(&self, space_key: String, prefix: String, target_rev: i64, dry_run: bool) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            let space = Space::parse(&space_key).unwrap_or(Space::Sync);
            let pfx = (!prefix.is_empty()).then_some(prefix.as_str());
            match client
                .drive_rewind(space.clone(), pfx, Some(target_rev), None, dry_run)
                .await
            {
                Ok(r) => {
                    if dry_run {
                        let _ = tx.send(Update::RewindPreview(Ok(r)));
                    } else {
                        let _ = tx.send(Update::Toast(format!(
                            "Rewound to rev {}: {} restored, {} recreated, {} deleted",
                            r.target_rev, r.restored, r.recreated, r.deleted
                        )));
                        let _ = tx.send(Update::RewindPreview(Err(String::new())));
                        let res = client
                            .drive_list(space, pfx, false, None)
                            .await
                            .map_err(|e| e.to_string());
                        let _ = tx.send(Update::DriveLoaded {
                            space: space_key,
                            prefix,
                            res,
                        });
                    }
                }
                Err(e) => {
                    let _ = tx.send(Update::Error(format!("Rewind failed: {e}")));
                }
            }
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn share_drive_file(&self, space_key: String, remote_path: String) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            let space = Space::parse(&space_key).unwrap_or(Space::Sync);
            match client
                .create_share(
                    space,
                    &remote_path,
                    false,
                    None,
                    Some(7 * 86400),
                    None,
                    None,
                )
                .await
            {
                Ok(created) => {
                    let _ = copy_text(&created.url, 0);
                    let _ = tx.send(Update::Toast(format!("Copied share link: {}", created.url)));
                }
                Err(e) => {
                    let _ = tx.send(Update::Error(format!("Share failed: {e}")));
                }
            }
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn delete_drive_file(&self, space_key: String, remote_path: String, prefix: String) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            let space = Space::parse(&space_key).unwrap_or(Space::Sync);
            match client
                .drive_delete(space.clone(), &remote_path, false)
                .await
            {
                Ok(_) => {
                    let _ = tx.send(Update::Toast("Moved to Trash".into()));
                    let pfx = if prefix.is_empty() {
                        None
                    } else {
                        Some(prefix.as_str())
                    };
                    let res = client
                        .drive_list(space, pfx, false, None)
                        .await
                        .map_err(|e| e.to_string());
                    let _ = tx.send(Update::DriveLoaded {
                        space: space_key,
                        prefix,
                        res,
                    });
                }
                Err(e) => {
                    let _ = tx.send(Update::Error(format!("Delete failed: {e}")));
                }
            }
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn fetch_approvals(&self) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            if let Ok(list) = client.vault_list_pending_approvals().await {
                let _ = tx.send(Update::ApprovalsLoaded(list));
                if let Some(w) = waker {
                    w();
                }
            }
        });
    }

    pub fn unlock_vault(&self, mut password: String) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            let res = unlock_vault_inner(&client, &password)
                .await
                .map(Box::new)
                .map_err(|e| e.to_string());
            password.zeroize();
            let _ = tx.send(Update::VaultUnlocked(res));
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn refresh_vault_items(&self, mut priv_pkcs8: Vec<u8>) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            let res = load_all_items(&client, &priv_pkcs8)
                .await
                .map(|(_, _, items)| items)
                .map_err(|e| e.to_string());
            priv_pkcs8.zeroize();
            let _ = tx.send(Update::VaultItemsRefreshed(res));
            if let Some(w) = waker {
                w();
            }
        });
    }

    pub fn resolve_approval(
        &self,
        approval: VaultApprovalRecord,
        approve: bool,
        item_data: Option<serde_json::Value>,
    ) {
        let client = self.client.clone();
        let tx = self.tx.clone();
        let waker = self.waker.read().ok().and_then(|g| g.clone());
        self.rt.spawn(async move {
            let res: Result<()> = async {
                if !approve {
                    client
                        .vault_resolve_approval(&approval.id, false, None)
                        .await?;
                    return Ok(());
                }
                let d = item_data.context("Unlock Vault first to approve")?;
                let mut out_map = serde_json::Map::new();
                match d["kind"].as_str().unwrap_or("") {
                    "api_key" => {
                        if let Some(obj) = d["env_map"].as_object().filter(|m| !m.is_empty()) {
                            for (k, v) in obj {
                                out_map.insert(k.clone(), v.clone());
                            }
                        } else if let Some(sec) = d["secret"].as_str().filter(|s| !s.is_empty()) {
                            let title = d["title"].as_str().unwrap_or("SECRET");
                            let env_name: String = title
                                .to_uppercase()
                                .chars()
                                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                                .collect();
                            out_map.insert(format!("{env_name}_API_KEY"), serde_json::json!(sec));
                        }
                    }
                    "login" => {
                        if let Some(u) = d["username"].as_str().filter(|s| !s.is_empty()) {
                            out_map.insert("USERNAME".into(), serde_json::json!(u));
                        }
                        if let Some(p) = d["password"].as_str().filter(|s| !s.is_empty()) {
                            out_map.insert("PASSWORD".into(), serde_json::json!(p));
                        }
                    }
                    "card" => {
                        out_map.insert("CARD_NUMBER".into(), d["number"].clone());
                        out_map.insert(
                            "CARD_EXP".into(),
                            serde_json::json!(format!(
                                "{}/{}",
                                d["exp_month"].as_str().unwrap_or(""),
                                d["exp_year"].as_str().unwrap_or("")
                            )),
                        );
                        out_map.insert("CARD_CVV".into(), d["cvv"].clone());
                    }
                    _ => {}
                }
                if !approval.fields.is_empty() {
                    let mut filtered = serde_json::Map::new();
                    for f in &approval.fields {
                        if let Some(v) = out_map.get(f) {
                            filtered.insert(f.clone(), v.clone());
                        } else if let Some(v) = d.get(f) {
                            filtered.insert(f.clone(), v.clone());
                        }
                    }
                    if !filtered.is_empty() {
                        out_map = filtered;
                    }
                }
                let plain = serde_json::to_vec(&serde_json::Value::Object(out_map))?;
                let sealed = ecdh_seal_to_public_key(&approval.ephemeral_pubkey_spki, &plain)?;
                client
                    .vault_resolve_approval(&approval.id, true, Some(&sealed))
                    .await?;
                Ok(())
            }
            .await;

            match res {
                Ok(()) => {
                    let _ = tx.send(Update::Toast(if approve {
                        "Approved & sealed E2EE".into()
                    } else {
                        "Denied".into()
                    }));
                    if let Ok(list) = client.vault_list_pending_approvals().await {
                        let _ = tx.send(Update::ApprovalsLoaded(list));
                    }
                }
                Err(e) => {
                    let _ = tx.send(Update::Error(format!("Approval failed: {e}")));
                }
            }
            if let Some(w) = waker {
                w();
            }
        });
    }
}

async fn unlock_vault_inner(client: &ChuteClient, password: &str) -> Result<UnlockedVault> {
    let profile = client
        .vault_get_profile()
        .await?
        .context("No Vault profile found yet. Create one at chute.su.is first.")?;
    let salt = B64
        .decode(profile.salt_b64.trim())
        .context("invalid vault salt")?;
    let iters = profile.kdf_iters;
    let pw = password.to_owned();
    let mk =
        tokio::task::spawn_blocking(move || chute::vault::derive_master_key(&pw, &salt, iters))
            .await?;

    let check_nonce = B64.decode(profile.key_check_nonce.trim())?;
    let check_ct = B64.decode(profile.key_check_ct.trim())?;
    let check_bytes = aes_gcm_decrypt(&mk, &check_nonce, b"chute-vault-check", &check_ct)
        .map_err(|_| anyhow::anyhow!("Wrong master password."))?;
    if check_bytes != b"chute-ok-v1" {
        bail!("Wrong master password.");
    }

    let priv_nonce = B64.decode(profile.enc_private_nonce.trim())?;
    let priv_ct = B64.decode(profile.enc_private_key.trim())?;
    let priv_pkcs8 = aes_gcm_decrypt(&mk, &priv_nonce, b"chute-vault-privkey", &priv_ct)
        .context("decrypting vault private key")?;

    let (vaults, vault_keys, items) = load_all_items(client, &priv_pkcs8).await?;
    Ok(UnlockedVault {
        master_key: mk,
        priv_pkcs8,
        profile,
        vaults,
        vault_keys,
        items,
    })
}

async fn load_all_items(
    client: &ChuteClient,
    priv_pkcs8: &[u8],
) -> Result<(
    Vec<VaultSummary>,
    HashMap<String, [u8; 32]>,
    Vec<DecryptedVaultItem>,
)> {
    let vaults = client.vault_list_vaults().await?;
    let mut vault_keys = HashMap::new();
    let mut items = Vec::new();
    for v in &vaults {
        let Ok(env): Result<EcdhWrappedEnvelope, _> = serde_json::from_str(&v.my_wrapped_key)
        else {
            continue;
        };
        let Ok(raw_key) = ecdh_open_with_private_key(priv_pkcs8, &env) else {
            continue;
        };
        let Ok(vkey): Result<[u8; 32], _> = raw_key.try_into() else {
            continue;
        };
        vault_keys.insert(v.id.clone(), vkey);
        let Ok(envs) = client.vault_list_items(&v.id).await else {
            continue;
        };
        for item_env in envs {
            if item_env.deleted_at.is_some() {
                continue;
            }
            let Ok(nonce) = B64.decode(item_env.nonce.trim()) else {
                continue;
            };
            let Ok(ct) = B64.decode(item_env.ciphertext.trim()) else {
                continue;
            };
            let aad = format!("{}:{}", v.id, item_env.id);
            let Ok(plain) = aes_gcm_decrypt(&vkey, &nonce, aad.as_bytes(), &ct) else {
                continue;
            };
            let Ok(data): Result<serde_json::Value, _> = serde_json::from_slice(&plain) else {
                continue;
            };
            items.push(DecryptedVaultItem {
                vault_id: v.id.clone(),
                vault_name: v.name.clone(),
                env: item_env,
                data,
            });
        }
    }
    Ok((vaults, vault_keys, items))
}

/// Copies text to the OS clipboard (Wayland `wl-copy`, macOS `pbcopy`, X11 `xclip`).
/// When `auto_clear_secs > 0`, clears the clipboard after that delay if unchanged.
pub fn copy_text(val: &str, auto_clear_secs: u64) -> Result<()> {
    write_clipboard(val)?;
    if auto_clear_secs > 0 {
        let expected = val.to_owned();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(auto_clear_secs));
            if read_clipboard().as_deref() == Some(expected.as_str()) {
                let _ = write_clipboard("");
            }
        });
    }
    Ok(())
}

fn write_clipboard(val: &str) -> Result<()> {
    use std::io::Write;
    #[cfg(target_os = "macos")]
    let candidates: &[(&str, &[&str])] = &[("pbcopy", &[])];
    #[cfg(not(target_os = "macos"))]
    let candidates: &[(&str, &[&str])] = &[
        ("wl-copy", &[]),
        ("xclip", &["-selection", "clipboard"]),
        ("xsel", &["--clipboard", "--input"]),
    ];

    for (bin, args) in candidates {
        if let Ok(mut child) = Command::new(bin)
            .args(*args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(val.as_bytes());
            }
            let _ = child.wait();
            return Ok(());
        }
    }
    bail!("no clipboard utility found (wl-copy / xclip / pbcopy)")
}

fn read_clipboard() -> Option<String> {
    #[cfg(target_os = "macos")]
    let candidates: &[(&str, &[&str])] = &[("pbpaste", &[])];
    #[cfg(not(target_os = "macos"))]
    let candidates: &[(&str, &[&str])] = &[
        ("wl-paste", &["--no-newline"]),
        ("xclip", &["-selection", "clipboard", "-o"]),
    ];

    for (bin, args) in candidates {
        if let Ok(out) = Command::new(bin).args(*args).output()
            && out.status.success()
        {
            return String::from_utf8(out.stdout).ok();
        }
    }
    None
}

/// Auto-types `username<Tab>password` into the active native application after a short delay
/// (for use outside browsers: terminals, Discord, Steam, IDE prompts).
pub fn auto_type_login(username: String, password: String) {
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(350));
        #[cfg(target_os = "macos")]
        {
            let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
            let mut script = String::from("tell application \"System Events\"\n");
            if !username.is_empty() {
                script.push_str(&format!("keystroke \"{}\"\nkey code 48\n", esc(&username)));
            }
            if !password.is_empty() {
                script.push_str(&format!("keystroke \"{}\"\n", esc(&password)));
            }
            script.push_str("end tell");
            let _ = Command::new("osascript").arg("-e").arg(script).status();
        }
        #[cfg(not(target_os = "macos"))]
        {
            let mut args: Vec<String> = Vec::new();
            if !username.is_empty() {
                args.push(username);
                args.push("-k".into());
                args.push("Tab".into());
            }
            if !password.is_empty() {
                args.push(password);
            }
            if !args.is_empty() {
                let _ = Command::new("wtype").args(&args).status();
            }
        }
    });
}

pub fn open_external(target: &str) {
    #[cfg(target_os = "macos")]
    let bin = "open";
    #[cfg(not(target_os = "macos"))]
    let bin = "xdg-open";
    let _ = Command::new(bin)
        .arg(target)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

pub fn format_size(bytes: u64) -> String {
    let b = bytes as f64;
    if b < 1024.0 {
        format!("{bytes} B")
    } else if b < 1024.0 * 1024.0 {
        format!("{:.1} KB", b / 1024.0)
    } else if b < 1024.0 * 1024.0 * 1024.0 {
        format!("{:.1} MB", b / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GB", b / (1024.0 * 1024.0 * 1024.0))
    }
}

fn restart_chute_watch_service() {
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("systemctl")
            .args(["--user", "try-restart", "chute-watch.service"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
}

pub fn save_chute_root_config(dir: &Path) -> Result<()> {
    chute::config::save_chute_dir(dir)?;
    restart_chute_watch_service();
    Ok(())
}

pub fn add_extra_sync_folder(
    dir: &Path,
) -> Result<(
    chute::config::SyncFolderConfig,
    Vec<chute::config::SyncFolderConfig>,
)> {
    let added = chute::config::add_sync_folder(dir, None, None)?;
    restart_chute_watch_service();
    let folders = Config::load().map(|c| c.sync_folders).unwrap_or_default();
    Ok((added, folders))
}

pub fn remove_extra_sync_folder(dir: &Path) -> Result<Vec<chute::config::SyncFolderConfig>> {
    chute::config::remove_sync_folder(dir)?;
    restart_chute_watch_service();
    Ok(Config::load().map(|c| c.sync_folders).unwrap_or_default())
}

pub fn count_local_sync_files(dir: &Path) -> usize {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    rd.flatten()
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .count()
}

pub fn is_image_path(path: &str) -> bool {
    let ext = path
        .rsplit('.')
        .next()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "png" | "jpg" | "jpeg" | "webp" | "gif" | "bmp" | "ico" | "svg" | "avif"
    )
}

pub fn is_image_item(item: &ItemMeta) -> bool {
    item.kind == "image"
        || item.mime.to_ascii_lowercase().starts_with("image/")
        || item.filename.as_deref().is_some_and(is_image_path)
}

pub fn mime_for_path(path: &str) -> &'static str {
    let ext = path
        .rsplit('.')
        .next()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "gif" => "image/gif",
        "bmp" => "image/bmp",
        "ico" => "image/x-icon",
        "svg" => "image/svg+xml",
        "avif" => "image/avif",
        _ => "application/octet-stream",
    }
}

pub fn copy_image_bytes(bytes: &[u8], mime: &str) -> Result<()> {
    use std::io::Write;
    #[cfg(not(target_os = "macos"))]
    {
        let mime_type = if mime.starts_with("image/") {
            mime
        } else {
            "image/png"
        };
        if let Ok(mut child) = Command::new("wl-copy")
            .args(["--type", mime_type])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(bytes);
            }
            let _ = child.wait();
            return Ok(());
        }
        if let Ok(mut child) = Command::new("xclip")
            .args(["-selection", "clipboard", "-t", mime_type])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(bytes);
            }
            let _ = child.wait();
            return Ok(());
        }
        bail!("no image clipboard utility found (wl-copy / xclip)")
    }
    #[cfg(target_os = "macos")]
    {
        let tmp = std::env::temp_dir().join("chute-clipboard-img");
        std::fs::write(&tmp, bytes)?;
        let script = format!(
            "set the clipboard to (read (POSIX file \"{}\") as «class PNGf»)",
            tmp.display()
        );
        let _ = Command::new("osascript").args(["-e", &script]).status();
        let _ = std::fs::remove_file(&tmp);
        Ok(())
    }
}
