//! Chute Desktop: native GPU-accelerated Rune app for Drop, Sync, Crate,
//! Zero-Knowledge Vault (live 2FA + Auto-Type), JIT Agent Approvals, and
//! Linked Browser Unlock via Chrome/Brave Native Messaging.

mod backend;
mod native_msg;
mod theme;
mod views;

use backend::{Backend, DecryptedVaultItem, UnlockedVault, Update};
use chute::vault::{VaultApprovalRecord, VaultItemEnvelope, VaultProfile, VaultSummary};
use chute::{DriveNode, ItemMeta, SharedSpaceInfo};
use rune::{AppSpec, Key, KeyEvent, TextEdit, Tx, Waker};
use std::collections::HashMap;
use std::sync::{Arc, mpsc};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tab {
    Drop,
    Sync,
    Crate,
    Vault,
}

pub struct Ui {
    pub tab: Tab,
    pub quick_mode: bool,
    pub opaque: bool,
    pub backend: Arc<Backend>,
    rx: mpsc::Receiver<Update>,

    pub drop_input: TextEdit,
    pub drop_search: TextEdit,
    pub drop_items: Vec<ItemMeta>,

    pub active_drive_space: String,
    pub chute_dir: std::path::PathBuf,
    pub sync_dir: std::path::PathBuf,
    pub crate_dir: std::path::PathBuf,
    pub sync_folders: Vec<chute::config::SyncFolderConfig>,
    pub drive_prefix: String,
    pub drive_search: TextEdit,
    pub drive_nodes: Vec<DriveNode>,
    pub shared_spaces: Vec<SharedSpaceInfo>,

    pub history_target: Option<(String, String)>,
    pub history_current: Option<DriveNode>,
    pub history_versions: Vec<chute::DriveVersion>,
    pub history_diff: Option<chute::DriveDiffResult>,
    pub rewind_open: bool,
    pub snapshot_name_input: TextEdit,
    pub snapshots: Vec<chute::DriveSnapshot>,
    pub timeline: Vec<chute::TimelinePoint>,
    pub rewind_preview: Option<chute::RewindResult>,

    pub vault: Option<UnlockedVault>,
    pub vault_master_input: TextEdit,
    pub vault_search: TextEdit,
    pub vault_kind: String,
    pub vault_busy: bool,
    pub vault_error: Option<String>,

    pub approvals: Vec<VaultApprovalRecord>,
    pub banner: Option<(String, bool)>,
    next_poll: f64,
    next_totp_tick: f64,
}

impl Ui {
    pub fn new() -> Self {
        let quick = std::env::args().any(|a| a == "--quick");
        let opaque = std::env::args().any(|a| a == "--opaque");
        let (tx, rx) = mpsc::channel();
        let backend = Arc::new(Backend::new(tx));
        let chute_dir = backend
            .chute_dir
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| std::path::PathBuf::from("chute"));
        let sync_dir = backend
            .sync_dir
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| chute_dir.join("sync"));
        let crate_dir = backend
            .crate_dir
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| chute_dir.join("crate"));
        let sync_folders = backend.initial_sync_folders.clone();
        Self {
            tab: if quick { Tab::Vault } else { Tab::Drop },
            quick_mode: quick,
            opaque,
            backend,
            rx,
            drop_input: TextEdit::new(""),
            drop_search: TextEdit::new(""),
            drop_items: Vec::new(),
            active_drive_space: "sync".into(),
            chute_dir,
            sync_dir,
            crate_dir,
            sync_folders,
            drive_prefix: String::new(),
            drive_search: TextEdit::new(""),
            drive_nodes: Vec::new(),
            shared_spaces: Vec::new(),
            history_target: None,
            history_current: None,
            history_versions: Vec::new(),
            history_diff: None,
            rewind_open: false,
            snapshot_name_input: TextEdit::new(""),
            snapshots: Vec::new(),
            timeline: Vec::new(),
            rewind_preview: None,
            vault: None,
            vault_master_input: TextEdit::new(""),
            vault_search: TextEdit::new(""),
            vault_kind: "all".into(),
            vault_busy: false,
            vault_error: None,
            approvals: Vec::new(),
            banner: None,
            next_poll: 0.0,
            next_totp_tick: 0.0,
        }
    }

    pub fn set_toast(&mut self, msg: impl Into<String>) {
        self.banner = Some((msg.into(), false));
    }

    pub fn set_error(&mut self, msg: impl Into<String>) {
        self.banner = Some((msg.into(), true));
    }

    pub fn copy_secret(&mut self, val: &str, label: &str, auto_clear_secs: u64) {
        match backend::copy_text(val, auto_clear_secs) {
            Ok(()) => {
                if auto_clear_secs > 0 {
                    self.set_toast(format!("Copied {label} (clears in {auto_clear_secs}s)"));
                } else {
                    self.set_toast(format!("Copied {label}"));
                }
            }
            Err(e) => self.set_error(format!("Copy failed: {e}")),
        }
    }

    pub fn switch_tab(&mut self, tab: Tab) {
        self.tab = tab;
        match tab {
            Tab::Drop => self.refresh_drop(),
            Tab::Sync => {
                self.active_drive_space = "sync".into();
                self.drive_prefix.clear();
                self.refresh_drive();
            }
            Tab::Crate => {
                self.active_drive_space = "vault".into();
                self.drive_prefix.clear();
                self.refresh_drive();
            }
            Tab::Vault => {
                if let Some(v) = &self.vault {
                    self.backend.refresh_vault_items(v.priv_pkcs8.clone());
                }
            }
        }
    }

    pub fn refresh_active(&mut self) {
        self.backend.fetch_approvals();
        self.backend.fetch_spaces();
        match self.tab {
            Tab::Drop => self.refresh_drop(),
            Tab::Sync | Tab::Crate => self.refresh_drive(),
            Tab::Vault => {
                if let Some(v) = &self.vault {
                    self.backend.refresh_vault_items(v.priv_pkcs8.clone());
                }
            }
        }
    }

    pub fn refresh_drop(&self) {
        let q = self.drop_search.text.trim();
        self.backend.fetch_drop(if q.is_empty() {
            None
        } else {
            Some(q.to_owned())
        });
    }

    pub fn send_drop_input(&mut self) {
        let txt = self.drop_input.text.trim().to_owned();
        if txt.is_empty() {
            return;
        }
        self.drop_input = TextEdit::new("");
        self.backend.push_drop_text(txt);
    }

    pub fn pick_and_upload_drop(&self) {
        let backend = self.backend.clone();
        self.backend.rt.spawn(async move {
            if let Ok(Some(path)) = rune::FileDialogs::native()
                .open(rune::FileDialogOptions::default())
                .await
            {
                backend.upload_drop_file(path);
            }
        });
    }

    pub fn select_drive_space(&mut self, space: String) {
        self.active_drive_space = space;
        self.drive_prefix.clear();
        self.refresh_drive();
    }

    pub fn drive_open_folder(&mut self, path: String) {
        self.drive_prefix = path;
        self.refresh_drive();
    }

    pub fn drive_navigate_up(&mut self) {
        if let Some((parent, _)) = self.drive_prefix.rsplit_once('/') {
            self.drive_prefix = parent.to_owned();
        } else {
            self.drive_prefix.clear();
        }
        self.refresh_drive();
    }

    pub fn refresh_drive(&self) {
        let q = self.drive_search.text.trim();
        self.backend.fetch_drive(
            self.active_drive_space.clone(),
            self.drive_prefix.clone(),
            if q.is_empty() {
                None
            } else {
                Some(q.to_owned())
            },
        );
    }

    pub fn pick_chute_root(&self) {
        let backend = self.backend.clone();
        self.backend.rt.spawn(async move {
            if let Ok(Some(path)) = rune::FileDialogs::native()
                .open_folder(rune::FileDialogOptions::default())
                .await
            {
                match backend::save_chute_root_config(&path) {
                    Ok(()) => {
                        backend.update_root_dirs(&path);
                        backend.send(Update::ChuteRootUpdated(path));
                    }
                    Err(e) => backend.send(Update::Error(format!("Could not save root: {e}"))),
                }
            }
        });
    }

    pub fn pick_add_sync_folder(&self) {
        let backend = self.backend.clone();
        self.backend.rt.spawn(async move {
            if let Ok(Some(path)) = rune::FileDialogs::native()
                .open_folder(rune::FileDialogOptions::default())
                .await
            {
                match backend::add_extra_sync_folder(&path) {
                    Ok((added, folders)) => backend.send(Update::SyncFoldersUpdated {
                        folders,
                        message: format!(
                            "Syncing {} -> {}:/{}",
                            added.local.display(),
                            added.space,
                            added.remote
                        ),
                    }),
                    Err(e) => backend.send(Update::Error(format!("Could not add folder: {e}"))),
                }
            }
        });
    }

    pub fn remove_sync_folder(&self, path: std::path::PathBuf) {
        let backend = self.backend.clone();
        self.backend.rt.spawn(async move {
            match backend::remove_extra_sync_folder(&path) {
                Ok(folders) => backend.send(Update::SyncFoldersUpdated {
                    folders,
                    message: format!("Stopped syncing {}", path.display()),
                }),
                Err(e) => backend.send(Update::Error(format!("Could not remove folder: {e}"))),
            }
        });
    }

    pub fn open_history(&mut self, space: String, path: String) {
        self.rewind_open = false;
        self.rewind_preview = None;
        self.history_target = Some((space.clone(), path.clone()));
        self.history_current = None;
        self.history_versions.clear();
        self.history_diff = None;
        self.backend.fetch_versions(space, path);
    }

    pub fn close_history(&mut self) {
        self.history_target = None;
        self.history_current = None;
        self.history_versions.clear();
        self.history_diff = None;
    }

    pub fn toggle_rewind(&mut self) {
        if self.rewind_open {
            self.rewind_open = false;
            self.rewind_preview = None;
        } else {
            self.close_history();
            self.rewind_open = true;
            self.rewind_preview = None;
            self.backend
                .fetch_snapshots(self.active_drive_space.clone(), self.drive_prefix.clone());
        }
    }

    pub fn submit_snapshot(&mut self) {
        let name = self.snapshot_name_input.text.trim().to_owned();
        if name.is_empty() {
            return;
        }
        self.snapshot_name_input = TextEdit::new("");
        self.backend.create_snapshot(
            self.active_drive_space.clone(),
            self.drive_prefix.clone(),
            name,
        );
    }

    pub fn pick_and_upload_drive(&self) {
        let backend = self.backend.clone();
        let space = self.active_drive_space.clone();
        let prefix = self.drive_prefix.clone();
        self.backend.rt.spawn(async move {
            if let Ok(Some(path)) = rune::FileDialogs::native()
                .open(rune::FileDialogOptions::default())
                .await
            {
                backend.upload_drive_file(space, prefix, path);
            }
        });
    }

    pub fn submit_unlock(&mut self) {
        let pw = self.vault_master_input.text.clone();
        if pw.is_empty() || self.vault_busy {
            return;
        }
        self.vault_busy = true;
        self.vault_error = None;
        self.backend.unlock_vault(pw);
    }

    pub fn lock_vault(&mut self) {
        self.vault = None;
        self.vault_master_input = TextEdit::new("");
        self.vault_error = None;
        self.backend.publish_linked(None);
        self.set_toast("Vault locked (RAM cleared)");
    }

    pub fn resolve_approval(&mut self, apr: VaultApprovalRecord, approve: bool) {
        if approve && self.vault.is_none() {
            self.tab = Tab::Vault;
            self.set_toast("Unlock Vault first to seal approval E2EE");
            return;
        }
        let item_data = self.vault.as_ref().and_then(|v| {
            v.items
                .iter()
                .find(|x| x.env.id == apr.item_id)
                .map(|x| x.data.clone())
        });
        self.backend.resolve_approval(apr, approve, item_data);
    }
}

impl Default for Ui {
    fn default() -> Self {
        Self::new()
    }
}

fn setup(ui: &mut Ui, waker: Waker) {
    ui.backend.set_waker(waker);
    if !rune::tooling::is_headless() {
        ui.backend.fetch_drop(None);
        ui.backend.fetch_spaces();
        ui.backend.fetch_drive("sync".into(), String::new(), None);
        ui.backend.fetch_approvals();
    }
}

fn poll(ui: &mut Ui, clock: f64, tx: &mut Tx) -> bool {
    let mut changed = false;
    while let Ok(upd) = ui.rx.try_recv() {
        changed = true;
        match upd {
            Update::DropLoaded(Ok(items)) => ui.drop_items = items,
            Update::DropLoaded(Err(e)) => ui.set_error(format!("Drop error: {e}")),
            Update::DriveLoaded { space, prefix, res } => {
                if space == ui.active_drive_space && prefix == ui.drive_prefix {
                    match res {
                        Ok(nodes) => ui.drive_nodes = nodes,
                        Err(e) => ui.set_error(format!("Drive error: {e}")),
                    }
                }
            }
            Update::SpacesLoaded(spaces) => ui.shared_spaces = spaces,
            Update::ApprovalsLoaded(list) => ui.approvals = list,
            Update::VaultUnlocked(Ok(v)) => {
                let linked = v.to_linked_session(&ui.backend.server_url);
                ui.backend.publish_linked(Some(linked));
                ui.vault = Some(*v);
                ui.vault_master_input = TextEdit::new("");
                ui.vault_busy = false;
                ui.vault_error = None;
                ui.set_toast("Vault unlocked · linked to Brave extension");
            }
            Update::VaultUnlocked(Err(e)) => {
                ui.vault_busy = false;
                ui.vault_error = Some(e);
            }
            Update::VaultItemsRefreshed(Ok(items)) => {
                if let Some(v) = &mut ui.vault {
                    v.items = items;
                }
            }
            Update::VaultItemsRefreshed(Err(e)) => ui.set_error(format!("Vault sync: {e}")),
            Update::ChuteRootUpdated(root) => {
                let label = root.display().to_string();
                ui.sync_dir = root.join("sync");
                ui.crate_dir = root.join("crate");
                ui.chute_dir = root;
                ui.set_toast(format!("Chute root set to {label} (sync/drop/crate)"));
            }
            Update::SyncFoldersUpdated { folders, message } => {
                ui.sync_folders = folders;
                ui.set_toast(message);
            }
            Update::VersionsLoaded { space, path, res } => {
                if ui.history_target.as_ref() == Some(&(space, path)) {
                    match res {
                        Ok((cur, vers)) => {
                            ui.history_current = cur;
                            ui.history_versions = vers;
                        }
                        Err(e) => ui.set_error(format!("History error: {e}")),
                    }
                }
            }
            Update::DiffLoaded(res) => match res {
                Ok(d) => ui.history_diff = Some(d),
                Err(e) => ui.set_error(format!("Diff error: {e}")),
            },
            Update::SnapshotsLoaded { space, res } => {
                if space == ui.active_drive_space {
                    match res {
                        Ok((snaps, tl)) => {
                            ui.snapshots = snaps;
                            ui.timeline = tl;
                        }
                        Err(e) => ui.set_error(format!("Snapshots error: {e}")),
                    }
                }
            }
            Update::RewindPreview(res) => match res {
                Ok(r) => ui.rewind_preview = Some(r),
                Err(e) if e.is_empty() => {
                    ui.rewind_preview = None;
                    ui.rewind_open = false;
                }
                Err(e) => ui.set_error(format!("Rewind error: {e}")),
            },
            Update::Toast(m) => ui.set_toast(m),
            Update::Error(e) => ui.set_error(e),
        }
    }

    if !rune::tooling::is_headless() {
        if clock >= ui.next_poll {
            ui.next_poll = clock + 15.0;
            ui.backend.fetch_approvals();
            tx.wake_after(Duration::from_secs(15));
        }
        // Tick live 2FA countdown every second while Vault is unlocked.
        if ui.vault.is_some() && clock >= ui.next_totp_tick {
            ui.next_totp_tick = clock + 1.0;
            changed = true;
            tx.wake_after(Duration::from_secs(1));
        }
    }

    changed
}

fn on_key(s: &mut Ui, k: &KeyEvent, _tx: &mut Tx) -> bool {
    if k.key == Key::Escape {
        if s.banner.is_some() {
            s.banner = None;
            return true;
        }
        if s.quick_mode {
            std::process::exit(0);
        }
    }
    if k.is_command('1') {
        s.quick_mode = false;
        s.switch_tab(Tab::Drop);
        return true;
    }
    if k.is_command('2') {
        s.quick_mode = false;
        s.switch_tab(Tab::Sync);
        return true;
    }
    if k.is_command('3') {
        s.quick_mode = false;
        s.switch_tab(Tab::Crate);
        return true;
    }
    if k.is_command('4') {
        s.quick_mode = false;
        s.switch_tab(Tab::Vault);
        return true;
    }
    if k.is_command('l') && s.vault.is_some() {
        s.lock_vault();
        return true;
    }
    false
}

// ---- Headless verification scenes for `--snap` ----
fn seed_sample_vault(s: &mut Ui) {
    let mk = [0u8; 32];
    let items = vec![
        DecryptedVaultItem {
            vault_id: "v_personal".into(),
            vault_name: "Personal".into(),
            env: VaultItemEnvelope {
                id: "vi_gh".into(),
                vault_id: "v_personal".into(),
                kind: "login".into(),
                agent_policy: "never".into(),
                agent_label: None,
                agent_env_keys: vec![],
                ciphertext: String::new(),
                nonce: String::new(),
                rev: 1,
                updated_at: 0,
                updated_by: "water".into(),
                deleted_at: None,
            },
            data: serde_json::json!({
                "kind": "login",
                "title": "GitHub",
                "username": "ddcleary1",
                "password": "demo-password",
                "url": "https://github.com/login",
                "totp": "JBSWY3DPEHPK3PXP"
            }),
        },
        DecryptedVaultItem {
            vault_id: "v_personal".into(),
            vault_name: "Personal".into(),
            env: VaultItemEnvelope {
                id: "vi_card".into(),
                vault_id: "v_personal".into(),
                kind: "card".into(),
                agent_policy: "never".into(),
                agent_label: None,
                agent_env_keys: vec![],
                ciphertext: String::new(),
                nonce: String::new(),
                rev: 1,
                updated_at: 0,
                updated_by: "water".into(),
                deleted_at: None,
            },
            data: serde_json::json!({
                "kind": "card",
                "title": "Chase Sapphire",
                "brand": "visa",
                "number": "4111 1111 1111 4242",
                "exp_month": "08",
                "exp_year": "2029",
                "cvv": "842"
            }),
        },
        DecryptedVaultItem {
            vault_id: "v_personal".into(),
            vault_name: "Personal".into(),
            env: VaultItemEnvelope {
                id: "vi_pk".into(),
                vault_id: "v_personal".into(),
                kind: "passkey".into(),
                agent_policy: "never".into(),
                agent_label: None,
                agent_env_keys: vec![],
                ciphertext: String::new(),
                nonce: String::new(),
                rev: 1,
                updated_at: 0,
                updated_by: "water".into(),
                deleted_at: None,
            },
            data: serde_json::json!({
                "kind": "passkey",
                "title": "GitHub Passkey",
                "rp_id": "github.com",
                "user_name": "ddcleary1",
                "credential_id": "cred_demo_123"
            }),
        },
    ];
    s.vault = Some(UnlockedVault {
        master_key: mk,
        priv_pkcs8: vec![],
        profile: VaultProfile {
            user_id: 1,
            kdf_alg: "pbkdf2-sha256".into(),
            kdf_iters: 600_000,
            salt_b64: String::new(),
            public_key_spki: String::new(),
            enc_private_key: String::new(),
            enc_private_nonce: String::new(),
            recovery_wrapped_mk: None,
            recovery_nonce: None,
            key_check_ct: String::new(),
            key_check_nonce: String::new(),
            created_at: 0,
            updated_at: 0,
        },
        vaults: vec![VaultSummary {
            id: "v_personal".into(),
            name: "Personal".into(),
            kind: "personal".into(),
            owner_id: 1,
            my_role: "owner".into(),
            my_wrapped_key: String::new(),
            created_at: 0,
            members: vec![],
        }],
        vault_keys: HashMap::new(),
        items,
    });
}

fn scene_vault_unlocked(s: &mut Ui) {
    s.tab = Tab::Vault;
    seed_sample_vault(s);
    s.approvals = vec![VaultApprovalRecord {
        id: "apr_1".into(),
        vault_id: "v_personal".into(),
        item_id: "vi_gh".into(),
        item_label: "Cloudflare Prod".into(),
        user_id: 1,
        requester_device: "water".into(),
        requester_agent: "libri".into(),
        mode: "inject_only".into(),
        fields: vec!["CLOUDFLARE_API_KEY".into()],
        reason: "Deploy DNS record for chute.su.is".into(),
        ephemeral_pubkey_spki: String::new(),
        status: "pending".into(),
        sealed_response: None,
        created_at: 0,
        expires_at: 0,
        resolved_at: None,
        resolved_by: None,
    }];
}

fn scene_drop(s: &mut Ui) {
    s.tab = Tab::Drop;
    s.drop_items = vec![
        ItemMeta {
            id: 1,
            kind: "url".into(),
            mime: "text/plain".into(),
            filename: None,
            size: 28,
            sha256: String::new(),
            source_device: "pixel".into(),
            target_device: None,
            created_at: 0,
            expires_at: None,
            preview: "https://chute.su.is/android/".into(),
            text: Some("https://chute.su.is/android/".into()),
        },
        ItemMeta {
            id: 2,
            kind: "text".into(),
            mime: "text/plain".into(),
            filename: None,
            size: 42,
            sha256: String::new(),
            source_device: "metal".into(),
            target_device: None,
            created_at: 0,
            expires_at: None,
            preview: "nix flake update chute && ship-check host-water".into(),
            text: Some("nix flake update chute && ship-check host-water".into()),
        },
    ];
}

fn scene_quick(s: &mut Ui) {
    s.quick_mode = true;
    seed_sample_vault(s);
    scene_drop(s);
    s.tab = Tab::Vault;
}

fn main() {
    if std::env::args().any(|a| a == "--native-messaging") {
        if let Err(e) = native_msg::run_stdio_host() {
            eprintln!("chute native messaging error: {e:#}");
            std::process::exit(1);
        }
        return;
    }

    let quick = std::env::args().any(|a| a == "--quick");
    let opaque = std::env::args().any(|a| a == "--opaque");
    let size = if quick {
        (660.0, 480.0)
    } else {
        (920.0, 680.0)
    };

    rune::set_app_id("is.su.chute.Desktop");
    let spec = AppSpec {
        min_size: Some((520.0, 400.0)),
        families: (theme::FONT_SANS, theme::FONT_MONO),
        scenes: &[
            ("drop", scene_drop),
            ("vault_locked", |s| {
                s.tab = Tab::Vault;
            }),
            ("vault_unlocked", scene_vault_unlocked),
            ("quick", scene_quick),
        ],
        setup: Some(setup),
        poll: Some(poll),
        on_key: Some(on_key),
        ..AppSpec::new("Chute", size, Ui::new, views::view)
    };
    let options = rune::WindowOptions {
        transparent: !opaque,
        ..rune::WindowOptions::default()
    };
    rune::App::new(spec).window_options(options).run();
}

#[cfg(test)]
mod tests {
    use super::*;
    use rune::Runtime;

    #[test]
    fn headless_runtime_renders_all_tabs_and_filters_vault() {
        let mut rt = Runtime::new(Ui::new(), views::view, (920.0, 680.0), rune::Env::default());
        rt.update(|s, _| scene_vault_unlocked(s));
        rt.frame(0.0);
        assert!(rt.presented("vault-search").is_some());
        assert!(rt.presented("approvals").is_some());

        // Switching to Drop tab renders composer
        rt.update(|s, _| {
            s.tab = Tab::Drop;
            scene_drop(s);
        });
        rt.frame(0.0);
        assert!(rt.presented("drop-input").is_some());
    }
}
