use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub const DEFAULT_URL: &str = "http://127.0.0.1:8986";
pub const DEFAULT_LISTEN: &str = "127.0.0.1:8986";
pub const DEFAULT_MAX_BYTES: u64 = 268_435_456; // 256 MiB (single-shot stream items; chunked Drive is unbounded)
pub const DEFAULT_TTL_SECS: i64 = 2_592_000; // 30 days
pub const DEFAULT_BLOB_TTL_SECS: i64 = 1_209_600; // 14 days

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncFolderConfig {
    pub local: PathBuf,
    pub remote: String,
    #[serde(default = "default_sync_space")]
    pub space: String,
}

fn default_sync_space() -> String {
    "sync".to_owned()
}

#[derive(Debug, Clone)]
pub struct Config {
    pub url: String,
    pub token: Option<String>,
    pub device: String,
    pub chute_dir: PathBuf,
    pub downloads_dir: PathBuf,
    pub crate_dir: PathBuf,
    pub sync_dir: Option<PathBuf>,
    pub sync_folders: Vec<SyncFolderConfig>,
    pub data_dir: PathBuf,
    pub listen: String,
    pub public_listen: Option<String>,
    pub public_url: Option<String>,
    pub encryption_key_file: Option<PathBuf>,
    pub tailscale_socket: Option<PathBuf>,
    pub admin_tailscale: Option<String>,
    pub max_bytes: u64,
    pub ttl_secs: i64,
    pub blob_ttl_secs: i64,
    pub apk_path: Option<PathBuf>,
}

#[derive(Debug, Default, Deserialize)]
struct FileSyncFolder {
    local: String,
    remote: Option<String>,
    space: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
struct FileConfig {
    url: Option<String>,
    token: Option<String>,
    token_file: Option<String>,
    device: Option<String>,
    chute_dir: Option<String>,
    downloads_dir: Option<String>,
    crate_dir: Option<String>,
    sync_dir: Option<String>,
    #[serde(default)]
    sync_folders: Vec<FileSyncFolder>,
    data_dir: Option<String>,
    listen: Option<String>,
    public_listen: Option<String>,
    public_url: Option<String>,
    encryption_key_file: Option<String>,
    tailscale_socket: Option<String>,
    admin_tailscale: Option<String>,
    max_bytes: Option<u64>,
    ttl_secs: Option<i64>,
    blob_ttl_secs: Option<i64>,
    apk_path: Option<String>,
}

impl Config {
    pub fn load() -> Result<Self> {
        let env: HashMap<String, String> = std::env::vars().collect();
        let config_path = default_config_path(&env);
        Self::load_from(&env, config_path.as_deref())
    }

    pub fn load_from(env: &HashMap<String, String>, config_path: Option<&Path>) -> Result<Self> {
        let file_cfg: FileConfig = match config_path {
            Some(path) if path.is_file() => {
                let raw = std::fs::read_to_string(path)
                    .with_context(|| format!("reading config file {}", path.display()))?;
                toml::from_str(&raw)
                    .with_context(|| format!("parsing config file {}", path.display()))?
            }
            _ => FileConfig::default(),
        };

        let home = env.get("HOME").map(PathBuf::from);

        let url = non_empty(env.get("CHUTE_URL"))
            .or_else(|| non_empty(file_cfg.url.as_ref()))
            .unwrap_or_else(|| DEFAULT_URL.to_owned())
            .trim_end_matches('/')
            .to_owned();

        let token = resolve_token(env, &file_cfg, home.as_deref())?;

        let device = non_empty(env.get("CHUTE_DEVICE"))
            .or_else(|| non_empty(file_cfg.device.as_ref()))
            .unwrap_or_else(|| default_hostname(env));

        let chute_dir = non_empty(env.get("CHUTE_DIR"))
            .or_else(|| non_empty(file_cfg.chute_dir.as_ref()))
            .or_else(|| non_empty(env.get("CHUTE_DEFAULT_DIR")))
            .map(|p| expand_tilde(&p, home.as_deref()))
            .unwrap_or_else(|| {
                home.as_ref()
                    .map(|h| h.join("chute"))
                    .unwrap_or_else(|| PathBuf::from("chute"))
            });

        let downloads_dir = non_empty(env.get("CHUTE_DOWNLOADS_DIR"))
            .or_else(|| non_empty(file_cfg.downloads_dir.as_ref()))
            .map(|p| expand_tilde(&p, home.as_deref()))
            .unwrap_or_else(|| chute_dir.join("drop"));

        let crate_dir = non_empty(env.get("CHUTE_CRATE_DIR"))
            .or_else(|| non_empty(file_cfg.crate_dir.as_ref()))
            .map(|p| expand_tilde(&p, home.as_deref()))
            .unwrap_or_else(|| chute_dir.join("crate"));

        let sync_dir = non_empty(env.get("CHUTE_SYNC_DIR"))
            .or_else(|| non_empty(file_cfg.sync_dir.as_ref()))
            .or_else(|| non_empty(env.get("CHUTE_DEFAULT_SYNC_DIR")))
            .map(|p| expand_tilde(&p, home.as_deref()))
            .or_else(|| {
                let root_configured = non_empty(env.get("CHUTE_DIR")).is_some()
                    || non_empty(file_cfg.chute_dir.as_ref()).is_some()
                    || non_empty(env.get("CHUTE_DEFAULT_DIR")).is_some();
                root_configured.then(|| chute_dir.join("sync"))
            });

        let mut sync_folders = Vec::new();
        for entry in file_cfg.sync_folders {
            let trimmed_local = entry.local.trim();
            if trimmed_local.is_empty() {
                continue;
            }
            let local = expand_tilde(trimmed_local, home.as_deref());
            let space = entry
                .space
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or("sync")
                .to_owned();
            let remote = entry
                .remote
                .as_deref()
                .map(normalize_remote_prefix)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| default_remote_prefix_for_dir(&local, &sync_folders));
            sync_folders.push(SyncFolderConfig {
                local,
                remote,
                space,
            });
        }

        let data_dir = non_empty(env.get("CHUTE_DATA_DIR"))
            .or_else(|| non_empty(file_cfg.data_dir.as_ref()))
            .map(|p| expand_tilde(&p, home.as_deref()))
            .unwrap_or_else(|| default_data_dir(env, home.as_deref()));

        let listen = non_empty(env.get("CHUTE_LISTEN"))
            .or_else(|| non_empty(file_cfg.listen.as_ref()))
            .unwrap_or_else(|| DEFAULT_LISTEN.to_owned());

        let public_listen = non_empty(env.get("CHUTE_PUBLIC_LISTEN"))
            .or_else(|| non_empty(file_cfg.public_listen.as_ref()));

        let public_url = non_empty(env.get("CHUTE_PUBLIC_URL"))
            .or_else(|| non_empty(file_cfg.public_url.as_ref()))
            .map(|s| s.trim_end_matches('/').to_owned());

        let encryption_key_file = non_empty(env.get("CHUTE_ENCRYPTION_KEY_FILE"))
            .or_else(|| non_empty(file_cfg.encryption_key_file.as_ref()))
            .map(|p| expand_tilde(&p, home.as_deref()));

        let tailscale_socket = non_empty(env.get("CHUTE_TAILSCALE_SOCKET"))
            .or_else(|| non_empty(file_cfg.tailscale_socket.as_ref()))
            .map(|p| expand_tilde(&p, home.as_deref()))
            .or_else(|| {
                let default = PathBuf::from("/run/tailscale/tailscaled.sock");
                default.exists().then_some(default)
            });

        let admin_tailscale = non_empty(env.get("CHUTE_ADMIN_TAILSCALE"))
            .or_else(|| non_empty(file_cfg.admin_tailscale.as_ref()))
            .map(|s| s.to_ascii_lowercase());

        let max_bytes = parse_env_u64(env, "CHUTE_MAX_BYTES")?
            .or(file_cfg.max_bytes)
            .unwrap_or(DEFAULT_MAX_BYTES);

        let ttl_secs = parse_env_i64(env, "CHUTE_TTL_SECS")?
            .or(file_cfg.ttl_secs)
            .unwrap_or(DEFAULT_TTL_SECS);

        let blob_ttl_secs = parse_env_i64(env, "CHUTE_BLOB_TTL_SECS")?
            .or(file_cfg.blob_ttl_secs)
            .unwrap_or(DEFAULT_BLOB_TTL_SECS);

        let apk_path = non_empty(env.get("CHUTE_APK_PATH"))
            .or_else(|| non_empty(file_cfg.apk_path.as_ref()))
            .map(|p| expand_tilde(&p, home.as_deref()));

        Ok(Self {
            url,
            token,
            device,
            chute_dir,
            downloads_dir,
            crate_dir,
            sync_dir,
            sync_folders,
            data_dir,
            listen,
            public_listen,
            public_url,
            encryption_key_file,
            tailscale_socket,
            admin_tailscale,
            max_bytes,
            ttl_secs,
            blob_ttl_secs,
            apk_path,
        })
    }

    pub fn require_token(&self) -> Result<&str> {
        match self.token.as_deref().map(str::trim) {
            Some(t) if !t.is_empty() => Ok(t),
            _ => bail!(
                "missing authentication token: set CHUTE_TOKEN, CHUTE_TOKEN_FILE, or token in ~/.config/chute/config.toml"
            ),
        }
    }
}

fn non_empty(val: Option<&String>) -> Option<String> {
    val.map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

fn resolve_token(
    env: &HashMap<String, String>,
    file_cfg: &FileConfig,
    home: Option<&Path>,
) -> Result<Option<String>> {
    if let Some(tok) = non_empty(env.get("CHUTE_TOKEN")) {
        return Ok(Some(tok));
    }
    if let Some(path_str) = non_empty(env.get("CHUTE_TOKEN_FILE")) {
        let path = expand_tilde(&path_str, home);
        let tok = std::fs::read_to_string(&path)
            .with_context(|| format!("reading CHUTE_TOKEN_FILE {}", path.display()))?;
        let trimmed = tok.trim();
        if trimmed.is_empty() {
            bail!("CHUTE_TOKEN_FILE {} is empty", path.display());
        }
        return Ok(Some(trimmed.to_owned()));
    }
    if let Some(tok) = non_empty(file_cfg.token.as_ref()) {
        return Ok(Some(tok));
    }
    if let Some(path_str) = non_empty(file_cfg.token_file.as_ref()) {
        let path = expand_tilde(&path_str, home);
        let tok = std::fs::read_to_string(&path)
            .with_context(|| format!("reading token_file {}", path.display()))?;
        let trimmed = tok.trim();
        if trimmed.is_empty() {
            bail!("token_file {} is empty", path.display());
        }
        return Ok(Some(trimmed.to_owned()));
    }
    Ok(None)
}

fn default_config_path(env: &HashMap<String, String>) -> Option<PathBuf> {
    if let Some(xdg) = non_empty(env.get("XDG_CONFIG_HOME")) {
        return Some(PathBuf::from(xdg).join("chute").join("config.toml"));
    }
    env.get("HOME").filter(|h| !h.is_empty()).map(|h| {
        PathBuf::from(h)
            .join(".config")
            .join("chute")
            .join("config.toml")
    })
}

fn default_data_dir(env: &HashMap<String, String>, home: Option<&Path>) -> PathBuf {
    if let Some(xdg) = non_empty(env.get("XDG_DATA_HOME")) {
        return PathBuf::from(xdg).join("chute");
    }
    home.map(|h| h.join(".local").join("share").join("chute"))
        .unwrap_or_else(|| PathBuf::from(".chute"))
}

fn expand_tilde(path: &str, home: Option<&Path>) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/")
        && let Some(h) = home
    {
        return h.join(rest);
    }
    if path == "~"
        && let Some(h) = home
    {
        return h.to_path_buf();
    }
    PathBuf::from(path)
}

fn default_hostname(env: &HashMap<String, String>) -> String {
    if let Ok(name) = std::fs::read_to_string("/etc/hostname") {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    if let Ok(name) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    if let Some(host) = non_empty(env.get("HOSTNAME")) {
        return host;
    }
    "unknown".to_owned()
}

fn parse_env_u64(env: &HashMap<String, String>, key: &str) -> Result<Option<u64>> {
    match non_empty(env.get(key)) {
        Some(v) => v
            .parse::<u64>()
            .map(Some)
            .with_context(|| format!("invalid integer for {key}: {v}")),
        None => Ok(None),
    }
}

fn parse_env_i64(env: &HashMap<String, String>, key: &str) -> Result<Option<i64>> {
    match non_empty(env.get(key)) {
        Some(v) => v
            .parse::<i64>()
            .map(Some)
            .with_context(|| format!("invalid integer for {key}: {v}")),
        None => Ok(None),
    }
}

pub fn user_config_path() -> PathBuf {
    let env: HashMap<String, String> = std::env::vars().collect();
    default_config_path(&env).unwrap_or_else(|| PathBuf::from(".config/chute/config.toml"))
}

pub fn normalize_remote_prefix(raw: &str) -> String {
    raw.split('/')
        .map(str::trim)
        .filter(|seg| !seg.is_empty() && *seg != "." && *seg != "..")
        .collect::<Vec<_>>()
        .join("/")
}

pub fn default_remote_prefix_for_dir(dir: &Path, existing: &[SyncFolderConfig]) -> String {
    let raw_name = dir
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("folder")
        .trim()
        .to_ascii_lowercase();
    let mut base: String = raw_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '-'
            }
        })
        .collect();
    base = base.trim_matches(|c| c == '-' || c == '.').to_owned();
    if base.is_empty() {
        base = "folder".to_owned();
    }
    if !existing.iter().any(|f| f.remote == base) {
        return base;
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{base}-{n}");
        if !existing.iter().any(|f| f.remote == candidate) {
            return candidate;
        }
        n += 1;
    }
}

fn read_toml_table(path: &Path) -> Result<toml::Table> {
    if !path.is_file() {
        return Ok(toml::Table::new());
    }
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("reading config file {}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(toml::Table::new());
    }
    toml::from_str::<toml::Table>(&raw)
        .with_context(|| format!("parsing config file {}", path.display()))
}

fn write_toml_table(path: &Path, table: &toml::Table) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut content = toml::to_string_pretty(table).context("serializing config.toml")?;
    if !content.ends_with('\n') {
        content.push('\n');
    }
    std::fs::write(path, content).with_context(|| format!("writing config file {}", path.display()))
}

/// Persists `chute_dir` to `config.toml`, clearing any legacy `sync_dir` / `downloads_dir` /
/// `crate_dir` overrides so `<chute_dir>/{sync,drop,crate}` move together cleanly.
pub fn save_chute_dir(dir: &Path) -> Result<()> {
    save_chute_dir_to(&user_config_path(), dir)
}

pub fn save_chute_dir_to(cfg_path: &Path, dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    std::fs::create_dir_all(dir.join("sync"))?;
    let mut table = read_toml_table(cfg_path)?;
    table.insert(
        "chute_dir".to_owned(),
        toml::Value::String(dir.to_string_lossy().into_owned()),
    );
    table.remove("sync_dir");
    write_toml_table(cfg_path, &table)
}

pub fn add_sync_folder(
    local: &Path,
    remote: Option<&str>,
    space: Option<&str>,
) -> Result<SyncFolderConfig> {
    add_sync_folder_to(&user_config_path(), local, remote, space)
}

pub fn add_sync_folder_to(
    cfg_path: &Path,
    local: &Path,
    remote: Option<&str>,
    space: Option<&str>,
) -> Result<SyncFolderConfig> {
    std::fs::create_dir_all(local)?;
    let mut table = read_toml_table(cfg_path)?;
    let mut existing_items: Vec<SyncFolderConfig> = table
        .get("sync_folders")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| {
                    let t = v.as_table()?;
                    let loc = PathBuf::from(t.get("local")?.as_str()?);
                    let rem = t
                        .get("remote")
                        .and_then(|r| r.as_str())
                        .map(normalize_remote_prefix)
                        .unwrap_or_default();
                    let sp = t
                        .get("space")
                        .and_then(|s| s.as_str())
                        .unwrap_or("sync")
                        .to_owned();
                    Some(SyncFolderConfig {
                        local: loc,
                        remote: rem,
                        space: sp,
                    })
                })
                .collect()
        })
        .unwrap_or_default();

    if let Some(dup) = existing_items.iter().find(|f| f.local == local) {
        return Ok(dup.clone());
    }

    let resolved_space = space
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("sync")
        .to_owned();
    let resolved_remote = remote
        .map(normalize_remote_prefix)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| default_remote_prefix_for_dir(local, &existing_items));

    let entry = SyncFolderConfig {
        local: local.to_path_buf(),
        remote: resolved_remote,
        space: resolved_space,
    };
    existing_items.push(entry.clone());

    let toml_arr = existing_items
        .iter()
        .map(|item| {
            let mut m = toml::Table::new();
            m.insert(
                "local".to_owned(),
                toml::Value::String(item.local.to_string_lossy().into_owned()),
            );
            m.insert(
                "remote".to_owned(),
                toml::Value::String(item.remote.clone()),
            );
            if item.space != "sync" {
                m.insert("space".to_owned(), toml::Value::String(item.space.clone()));
            }
            toml::Value::Table(m)
        })
        .collect();
    table.insert("sync_folders".to_owned(), toml::Value::Array(toml_arr));
    write_toml_table(cfg_path, &table)?;
    Ok(entry)
}

pub fn remove_sync_folder(local: &Path) -> Result<bool> {
    remove_sync_folder_from(&user_config_path(), local)
}

pub fn remove_sync_folder_from(cfg_path: &Path, local: &Path) -> Result<bool> {
    let mut table = read_toml_table(cfg_path)?;
    let Some(arr) = table.get_mut("sync_folders").and_then(|v| v.as_array_mut()) else {
        return Ok(false);
    };
    let before = arr.len();
    let target = local.to_string_lossy();
    arr.retain(|v| {
        v.as_table()
            .and_then(|t| t.get("local"))
            .and_then(|l| l.as_str())
            != Some(target.as_ref())
    });
    let removed = arr.len() != before;
    if arr.is_empty() {
        table.remove("sync_folders");
    }
    if removed {
        write_toml_table(cfg_path, &table)?;
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn env_overrides_config_toml_and_reads_token_file() {
        let tmp = TempDir::new().unwrap();
        let tok_path = tmp.path().join("tok");
        std::fs::write(&tok_path, "  secret-from-file\n").unwrap();
        let cfg_path = tmp.path().join("config.toml");
        std::fs::write(
            &cfg_path,
            format!(
                r#"
url = "https://chute.example.com/"
token_file = "{}"
device = "laptop"
max_bytes = 1024
"#,
                tok_path.display()
            ),
        )
        .unwrap();

        let mut env = HashMap::new();
        env.insert("HOME".into(), tmp.path().to_string_lossy().into_owned());
        let cfg = Config::load_from(&env, Some(&cfg_path)).unwrap();
        assert_eq!(cfg.url, "https://chute.example.com");
        assert_eq!(cfg.require_token().unwrap(), "secret-from-file");
        assert_eq!(cfg.device, "laptop");
        assert_eq!(cfg.max_bytes, 1024);
        assert_eq!(cfg.chute_dir, tmp.path().join("chute"));
        assert_eq!(cfg.downloads_dir, tmp.path().join("chute").join("drop"));
        assert_eq!(cfg.crate_dir, tmp.path().join("chute").join("crate"));

        env.insert("CHUTE_TOKEN".into(), "env-override".into());
        env.insert("CHUTE_DEVICE".into(), "water".into());
        env.insert("CHUTE_MAX_BYTES".into(), "4096".into());
        env.insert(
            "CHUTE_DEFAULT_DIR".into(),
            tmp.path().join("chute").to_string_lossy().into_owned(),
        );
        let cfg2 = Config::load_from(&env, Some(&cfg_path)).unwrap();
        assert_eq!(cfg2.require_token().unwrap(), "env-override");
        assert_eq!(cfg2.device, "water");
        assert_eq!(cfg2.max_bytes, 4096);
        assert_eq!(cfg2.sync_dir, Some(tmp.path().join("chute").join("sync")));
    }

    #[test]
    fn chute_dir_and_extra_sync_folders_persist_lowercase() {
        let tmp = TempDir::new().unwrap();
        let cfg_path = tmp.path().join("config.toml");
        let custom_root = tmp.path().join("mychute");
        save_chute_dir_to(&cfg_path, &custom_root).unwrap();

        let wallpapers = tmp.path().join("My Wallpapers");
        let added = add_sync_folder_to(&cfg_path, &wallpapers, None, None).unwrap();
        assert_eq!(added.remote, "my-wallpapers");

        let wallpapers2 = tmp.path().join("other").join("My Wallpapers");
        let added2 = add_sync_folder_to(&cfg_path, &wallpapers2, None, None).unwrap();
        assert_eq!(added2.remote, "my-wallpapers-2");

        let mut env = HashMap::new();
        env.insert("HOME".into(), tmp.path().to_string_lossy().into_owned());
        env.insert(
            "CHUTE_DEFAULT_DIR".into(),
            tmp.path().join("chute").to_string_lossy().into_owned(),
        );
        let cfg = Config::load_from(&env, Some(&cfg_path)).unwrap();
        assert_eq!(cfg.chute_dir, custom_root);
        assert_eq!(cfg.sync_dir, Some(custom_root.join("sync")));
        assert_eq!(cfg.downloads_dir, custom_root.join("drop"));
        assert_eq!(cfg.crate_dir, custom_root.join("crate"));
        assert_eq!(cfg.sync_folders.len(), 2);
        assert_eq!(cfg.sync_folders[0].remote, "my-wallpapers");

        assert!(remove_sync_folder_from(&cfg_path, &wallpapers).unwrap());
        let cfg2 = Config::load_from(&env, Some(&cfg_path)).unwrap();
        assert_eq!(cfg2.sync_folders.len(), 1);
        assert_eq!(cfg2.sync_folders[0].local, wallpapers2);
    }
}
