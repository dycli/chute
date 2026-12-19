use crate::client::ChuteClient;
use crate::clipboard::wayland::WaylandClipboard;
use crate::clipboard::{Clipboard, is_sensitive_mime_list};
use crate::config::Config;
use crate::store::{ItemMeta, default_filename_for_mime, sha256_hex, unique_download_path};
use anyhow::{Context, Result};
use futures_util::StreamExt;
use percent_encoding::percent_decode_str;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::process::Command;
use tracing::{debug, info, warn};

const ECHO_TTL: Duration = Duration::from_secs(15);

#[derive(Debug, Default)]
pub struct EchoGuard {
    ttl: Duration,
    seen: Mutex<HashMap<String, Instant>>,
}

impl EchoGuard {
    pub fn new(ttl: Duration) -> Self {
        Self {
            ttl,
            seen: Mutex::new(HashMap::new()),
        }
    }

    pub fn record(&self, sha256: &str) {
        let now = Instant::now();
        let mut map = self.seen.lock().expect("echo guard mutex poisoned");
        map.retain(|_, ts| now.saturating_duration_since(*ts) <= self.ttl);
        map.insert(sha256.to_owned(), now);
    }

    pub fn is_suppressed(&self, sha256: &str) -> bool {
        let now = Instant::now();
        let mut map = self.seen.lock().expect("echo guard mutex poisoned");
        map.retain(|_, ts| now.saturating_duration_since(*ts) <= self.ttl);
        map.contains_key(sha256)
    }
}

pub struct Watcher<C: Clipboard> {
    clipboard: C,
    client: ChuteClient,
    device: String,
    downloads_dir: PathBuf,
    max_bytes: u64,
    echo: EchoGuard,
}

impl<C: Clipboard> Watcher<C> {
    pub fn new(
        clipboard: C,
        client: ChuteClient,
        device: String,
        downloads_dir: PathBuf,
        max_bytes: u64,
    ) -> Self {
        Self {
            clipboard,
            client,
            device,
            downloads_dir,
            max_bytes,
            echo: EchoGuard::new(ECHO_TTL),
        }
    }

    pub fn clipboard(&self) -> &C {
        &self.clipboard
    }

    /// Inspects the current local clipboard and uploads it to Chute if it is
    /// not sensitive and not suppressed by the echo-loop guard.
    pub async fn handle_local_change(&self) -> Result<()> {
        let mimes = self.clipboard.list_mime_types().await?;
        if mimes.is_empty() {
            return Ok(());
        }
        if is_sensitive_mime_list(&mimes) {
            debug!("skipping sensitive clipboard content");
            return Ok(());
        }

        // 1. File drops via text/uri-list.
        if let Some(uri_mime) = find_mime(&mimes, &["text/uri-list"]) {
            let raw = self.clipboard.read_mime(uri_mime).await?;
            let paths = parse_uri_list(&raw);
            let mut uploaded_any = false;
            for path in paths {
                let Ok(meta) = tokio::fs::metadata(&path).await else {
                    continue;
                };
                if !meta.is_file() {
                    continue;
                }
                if meta.len() > self.max_bytes {
                    warn!(
                        "skipping clipboard file {} ({} bytes exceeds max {})",
                        path.display(),
                        meta.len(),
                        self.max_bytes
                    );
                    continue;
                }
                let sha = hash_file(&path).await?;
                if self.echo.is_suppressed(&sha) {
                    debug!("echo-suppressed clipboard file {}", path.display());
                    uploaded_any = true;
                    continue;
                }
                self.echo.record(&sha);
                let item = self.client.upload_file(&path, None).await?;
                info!(
                    "uploaded file #{} ({}, {} bytes)",
                    item.id,
                    item.filename.as_deref().unwrap_or("file"),
                    item.size
                );
                uploaded_any = true;
            }
            if uploaded_any {
                return Ok(());
            }
        }

        // 2. Images (image/*).
        if let Some(img_mime) = select_image_mime(&mimes) {
            let bytes = self.clipboard.read_mime(img_mime).await?;
            if bytes.is_empty() || bytes.len() as u64 > self.max_bytes {
                return Ok(());
            }
            let sha = sha256_hex(&bytes);
            if self.echo.is_suppressed(&sha) {
                debug!("echo-suppressed clipboard image {sha}");
                return Ok(());
            }
            self.echo.record(&sha);
            let filename = default_filename_for_mime("image", img_mime);
            let item = self
                .client
                .upload_bytes(bytes, img_mime, Some(filename), Some("image"))
                .await?;
            info!(
                "uploaded image #{} ({}, {} bytes)",
                item.id, img_mime, item.size
            );
            return Ok(());
        }

        // 3. Plain text / URLs.
        if let Some(text_mime) = select_text_mime(&mimes) {
            let bytes = self.clipboard.read_mime(text_mime).await?;
            if bytes.is_empty() || bytes.len() as u64 > self.max_bytes {
                return Ok(());
            }
            let text = String::from_utf8_lossy(&bytes).into_owned();
            if text.is_empty() {
                return Ok(());
            }
            let sha = sha256_hex(text.as_bytes());
            if self.echo.is_suppressed(&sha) {
                debug!("echo-suppressed clipboard text {sha}");
                return Ok(());
            }
            self.echo.record(&sha);
            let item = self.client.push_text(&text, None).await?;
            info!("uploaded {} #{} ({} bytes)", item.kind, item.id, item.size);
        }

        Ok(())
    }

    /// Handles an incoming SSE `item` event from another device.
    pub async fn handle_remote_item(&self, item: &ItemMeta) -> Result<()> {
        if item.source_device == self.device {
            return Ok(());
        }
        if let Some(target) = item.target_device.as_deref()
            && !target.eq_ignore_ascii_case(&self.device)
        {
            debug!(
                "skipping targeted item #{} meant for '{target}' (this device is '{}')",
                item.id, self.device
            );
            return Ok(());
        }

        // Record sha256 BEFORE writing to clipboard or disk so local watcher
        // callbacks triggered by our write are cleanly suppressed.
        self.echo.record(&item.sha256);

        match item.kind.as_str() {
            "text" | "url" => {
                let text = match item.text.as_deref() {
                    Some(t) => t.to_owned(),
                    None => {
                        let bytes = self.client.download_bytes(item.id).await?;
                        String::from_utf8_lossy(&bytes).into_owned()
                    }
                };
                self.clipboard.write_text(&text).await?;
                info!(
                    "applied remote {} #{} from {}",
                    item.kind, item.id, item.source_device
                );
            }
            "image" => {
                let bytes = self.client.download_bytes(item.id).await?;
                tokio::fs::create_dir_all(&self.downloads_dir).await?;
                let fallback = default_filename_for_mime("image", &item.mime);
                let name = item.filename.as_deref().unwrap_or(fallback);
                let dest = unique_download_path(&self.downloads_dir, name);
                tokio::fs::write(&dest, &bytes)
                    .await
                    .with_context(|| format!("writing image to {}", dest.display()))?;
                self.clipboard.write_bytes(&item.mime, &bytes).await?;
                info!(
                    "saved remote image #{} to {} and copied to clipboard",
                    item.id,
                    dest.display()
                );
            }
            "file" => {
                tokio::fs::create_dir_all(&self.downloads_dir).await?;
                let fallback = default_filename_for_mime("file", &item.mime);
                let name = item.filename.as_deref().unwrap_or(fallback);
                let dest = unique_download_path(&self.downloads_dir, name);
                let n = self.client.download_to_file(item.id, &dest).await?;
                info!(
                    "saved remote file #{} ({} bytes) to {}",
                    item.id,
                    n,
                    dest.display()
                );
            }
            other => {
                debug!("ignoring unknown item kind '{other}' for #{}", item.id);
            }
        }
        Ok(())
    }
}

pub fn parse_uri_list(bytes: &[u8]) -> Vec<PathBuf> {
    let text = String::from_utf8_lossy(bytes);
    let mut out = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let path_part = if let Some(rest) = line.strip_prefix("file://localhost/") {
            format!("/{rest}")
        } else if let Some(rest) = line.strip_prefix("file:///") {
            format!("/{rest}")
        } else {
            continue;
        };
        let decoded = percent_decode_str(&path_part)
            .decode_utf8_lossy()
            .into_owned();
        if !decoded.is_empty() {
            out.push(PathBuf::from(decoded));
        }
    }
    out
}

fn find_mime<'a>(mimes: &'a [String], preferred: &[&str]) -> Option<&'a str> {
    for want in preferred {
        if let Some(found) = mimes.iter().find(|m| m.eq_ignore_ascii_case(want)) {
            return Some(found.as_str());
        }
    }
    None
}

fn select_image_mime(mimes: &[String]) -> Option<&str> {
    if let Some(found) = find_mime(
        mimes,
        &["image/png", "image/webp", "image/jpeg", "image/gif"],
    ) {
        return Some(found);
    }
    mimes
        .iter()
        .find(|m| m.trim().to_ascii_lowercase().starts_with("image/"))
        .map(String::as_str)
}

fn select_text_mime(mimes: &[String]) -> Option<&str> {
    find_mime(
        mimes,
        &[
            "text/plain;charset=utf-8",
            "text/plain; charset=utf-8",
            "text/plain",
            "UTF8_STRING",
            "STRING",
        ],
    )
}

async fn hash_file(path: &Path) -> Result<String> {
    let mut file = tokio::fs::File::open(path)
        .await
        .with_context(|| format!("opening {} for hashing", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub async fn run(config: &Config) -> Result<()> {
    let token = config.require_token()?.to_owned();
    let client = ChuteClient::new(config.url.clone(), token, config.device.clone())?;
    let watcher = Arc::new(Watcher::new(
        WaylandClipboard,
        client,
        config.device.clone(),
        config.downloads_dir.clone(),
        config.max_bytes,
    ));

    let local_watcher = watcher.clone();
    let local_task = tokio::spawn(async move {
        run_wayland_loop(local_watcher).await;
    });

    let remote_watcher = watcher.clone();
    let remote_task = tokio::spawn(async move {
        run_sse_loop(remote_watcher).await;
    });

    let targets = crate::sync::build_sync_targets(config);
    let sync_task = (!targets.is_empty()).then(|| {
        let cfg_clone = config.clone();
        tokio::spawn(async move {
            if let Err(e) = crate::sync::run_multi_sync_daemon(&cfg_clone, targets).await {
                warn!("chute sync daemon exited with error: {e:#}");
            }
        })
    });

    let _ = tokio::signal::ctrl_c().await;
    info!("chute watch shutting down");
    local_task.abort();
    remote_task.abort();
    if let Some(t) = sync_task {
        t.abort();
    }
    Ok(())
}

async fn run_wayland_loop(watcher: Arc<Watcher<WaylandClipboard>>) {
    let mut backoff = Duration::from_secs(1);
    loop {
        match Command::new("wl-paste")
            .args(["--watch", "echo", "tick"])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(mut child) => {
                info!("Wayland clipboard watcher started");
                backoff = Duration::from_secs(1);
                if let Some(stdout) = child.stdout.take() {
                    let mut lines = BufReader::new(stdout).lines();
                    while let Ok(Some(_)) = lines.next_line().await {
                        if let Err(e) = watcher.handle_local_change().await {
                            warn!("local clipboard sync error: {e:#}");
                        }
                    }
                }
                let _ = child.wait().await;
                warn!(
                    "wl-paste --watch exited; restarting in {}s",
                    backoff.as_secs()
                );
            }
            Err(e) => {
                warn!(
                    "failed to spawn wl-paste --watch: {e}; retrying in {}s",
                    backoff.as_secs()
                );
            }
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

async fn run_sse_loop<C: Clipboard>(watcher: Arc<Watcher<C>>) {
    let mut backoff = Duration::from_secs(1);
    loop {
        match watcher.client.subscribe_events().await {
            Ok(resp) => {
                info!("connected to Chute SSE stream");
                backoff = Duration::from_secs(1);
                let mut stream = resp.bytes_stream();
                let mut buf = String::new();
                let mut event_name = String::from("message");
                let mut data_lines: Vec<String> = Vec::new();

                while let Some(chunk) = stream.next().await {
                    let bytes = match chunk {
                        Ok(b) => b,
                        Err(e) => {
                            warn!("SSE stream error: {e}");
                            break;
                        }
                    };
                    buf.push_str(&String::from_utf8_lossy(&bytes));
                    while let Some(nl) = buf.find('\n') {
                        let line = buf[..nl].trim_end_matches('\r').to_owned();
                        buf.drain(..=nl);
                        if line.is_empty() {
                            if !data_lines.is_empty() {
                                let ev = std::mem::replace(&mut event_name, "message".to_owned());
                                let payload = data_lines.join("\n");
                                data_lines.clear();
                                if ev == "item" {
                                    match serde_json::from_str::<ItemMeta>(&payload) {
                                        Ok(item) => {
                                            if let Err(e) = watcher.handle_remote_item(&item).await
                                            {
                                                warn!(
                                                    "failed to apply remote item #{}: {e:#}",
                                                    item.id
                                                );
                                            }
                                        }
                                        Err(e) => warn!("invalid SSE item JSON: {e}"),
                                    }
                                }
                            }
                        } else if let Some(rest) = line.strip_prefix("event:") {
                            event_name = rest.trim().to_owned();
                        } else if let Some(rest) = line.strip_prefix("data:") {
                            let d = rest.strip_prefix(' ').unwrap_or(rest);
                            data_lines.push(d.to_owned());
                        }
                    }
                }
                warn!(
                    "SSE stream disconnected; reconnecting in {}s",
                    backoff.as_secs()
                );
            }
            Err(e) => {
                warn!(
                    "SSE connect failed: {e:#}; retrying in {}s",
                    backoff.as_secs()
                );
            }
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rfc2483_uri_list() {
        let raw = b"# comment line\r\n\r\nfile:///home/alice/My%20Photo.png\r\nfile://localhost/tmp/doc.pdf\nhttp://example.com/ignored\n";
        let paths = parse_uri_list(raw);
        assert_eq!(
            paths,
            vec![
                PathBuf::from("/home/alice/My Photo.png"),
                PathBuf::from("/tmp/doc.pdf"),
            ]
        );
    }
}
