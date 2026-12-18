use crate::drive::{
    CHUNK_SIZE, ChangesFeed, CommitInput, DriveNode, ShareRecord, Space, UploadRequestRecord,
};
use crate::store::{ItemMeta, sha256_hex};
use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::path::Path;
use std::time::Duration;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::io::ReaderStream;

#[derive(Debug, Clone)]
pub struct ChuteClient {
    http: reqwest::Client,
    base_url: String,
    token: String,
    device: String,
}

#[derive(Debug, Deserialize)]
struct ListResponse {
    items: Vec<ItemMeta>,
}

#[derive(Debug, Deserialize)]
struct DriveListResp {
    nodes: Vec<DriveNode>,
}

#[derive(Debug, Deserialize)]
struct MissingChunksResp {
    missing: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OnlineDeviceInfo {
    pub device: String,
    pub connections: usize,
    pub last_seen: i64,
}

#[derive(Debug, Deserialize)]
struct DevicesResp {
    devices: Vec<OnlineDeviceInfo>,
}

#[derive(Debug, Deserialize)]
pub struct ShareCreated {
    pub share: ShareRecord,
    pub url: String,
}

#[derive(Debug, Deserialize)]
pub struct RequestCreated {
    pub request: UploadRequestRecord,
    pub url: String,
}

#[derive(Debug, Clone)]
pub enum DriveCommitResult {
    Committed(DriveNode),
    Conflict(DriveNode),
}

impl ChuteClient {
    pub fn new(base_url: String, token: String, device: String) -> Result<Self> {
        let http = reqwest::Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .build()
            .context("building HTTP client")?;
        Ok(Self {
            http,
            base_url: base_url.trim_end_matches('/').to_owned(),
            token,
            device,
        })
    }

    pub fn with_device(&self, device: impl Into<String>) -> Self {
        Self {
            http: self.http.clone(),
            base_url: self.base_url.clone(),
            token: self.token.clone(),
            device: device.into(),
        }
    }

    pub fn device(&self) -> &str {
        &self.device
    }

    fn bearer(&self) -> String {
        format!("Bearer {}", self.token)
    }

    pub async fn list_devices(&self) -> Result<Vec<OnlineDeviceInfo>> {
        let resp = self
            .http
            .get(format!("{}/api/devices", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .send()
            .await
            .context("GET /api/devices")?;
        let resp = check_status(resp).await?;
        let body: DevicesResp = resp.json().await?;
        Ok(body.devices)
    }

    // =========================================================================
    // STREAM (CLIPBOARD + TARGETED AIRDROP)
    // =========================================================================

    pub async fn list_items(
        &self,
        limit: Option<usize>,
        before: Option<i64>,
        q: Option<&str>,
    ) -> Result<Vec<ItemMeta>> {
        let mut req = self
            .http
            .get(format!("{}/api/items", self.base_url))
            .header(AUTHORIZATION, self.bearer());
        let mut params: Vec<(&str, String)> = Vec::new();
        if let Some(limit) = limit {
            params.push(("limit", limit.to_string()));
        }
        if let Some(before) = before {
            params.push(("before", before.to_string()));
        }
        if let Some(q) = q.map(str::trim).filter(|s| !s.is_empty()) {
            params.push(("q", q.to_owned()));
        }
        if !params.is_empty() {
            req = req.query(&params);
        }
        let resp = req.send().await.context("GET /api/items")?;
        let resp = check_status(resp).await?;
        let body: ListResponse = resp.json().await.context("parsing list response")?;
        Ok(body.items)
    }

    pub async fn get_item(&self, id: i64) -> Result<ItemMeta> {
        let resp = self
            .http
            .get(format!("{}/api/items/{id}", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .send()
            .await
            .with_context(|| format!("GET /api/items/{id}"))?;
        let resp = check_status(resp).await?;
        resp.json().await.context("parsing item metadata")
    }

    pub async fn push_text(&self, text: &str, kind: Option<&str>) -> Result<ItemMeta> {
        self.push_text_targeted(text, kind, None).await
    }

    pub async fn push_text_targeted(
        &self,
        text: &str,
        kind: Option<&str>,
        target_device: Option<&str>,
    ) -> Result<ItemMeta> {
        let mut body = json!({
            "text": text,
            "source_device": self.device,
        });
        if let Some(k) = kind {
            body["kind"] = json!(k);
        }
        if let Some(t) = target_device {
            body["target_device"] = json!(t);
        }
        let resp = self
            .http
            .post(format!("{}/api/items", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .json(&body)
            .send()
            .await
            .context("POST /api/items (json)")?;
        let resp = check_status(resp).await?;
        resp.json().await.context("parsing created item")
    }

    pub async fn upload_bytes(
        &self,
        bytes: Vec<u8>,
        mime: &str,
        filename: Option<&str>,
        kind: Option<&str>,
    ) -> Result<ItemMeta> {
        let len = bytes.len();
        let mut req = self
            .http
            .post(format!("{}/api/items", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .header(CONTENT_TYPE, mime)
            .header(CONTENT_LENGTH, len.to_string())
            .header("X-Chute-Device", &self.device);
        if let Some(name) = filename {
            req = req.header("X-Chute-Filename", encode_header_filename(name));
        }
        if let Some(k) = kind {
            req = req.header("X-Chute-Kind", k);
        }
        let resp = req
            .body(bytes)
            .send()
            .await
            .context("POST /api/items (bytes)")?;
        let resp = check_status(resp).await?;
        resp.json().await.context("parsing uploaded item")
    }

    pub async fn upload_file(
        &self,
        path: &Path,
        filename_override: Option<&str>,
    ) -> Result<ItemMeta> {
        self.upload_file_targeted(path, filename_override, None)
            .await
    }

    pub async fn upload_file_targeted(
        &self,
        path: &Path,
        filename_override: Option<&str>,
        target_device: Option<&str>,
    ) -> Result<ItemMeta> {
        let meta = tokio::fs::metadata(path)
            .await
            .with_context(|| format!("stat {}", path.display()))?;
        if !meta.is_file() {
            bail!("not a regular file: {}", path.display());
        }
        let filename = filename_override
            .map(str::to_owned)
            .or_else(|| path.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "clipboard.bin".to_owned());
        let mime = mime_guess::from_path(&filename)
            .first_or_octet_stream()
            .essence_str()
            .to_owned();
        let kind = if mime.starts_with("image/") {
            "image"
        } else {
            "file"
        };

        let file = File::open(path)
            .await
            .with_context(|| format!("opening {}", path.display()))?;
        let stream = ReaderStream::new(file);
        let body = reqwest::Body::wrap_stream(stream);

        let mut req = self
            .http
            .post(format!("{}/api/items", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .header(CONTENT_TYPE, mime)
            .header(CONTENT_LENGTH, meta.len().to_string())
            .header("X-Chute-Filename", encode_header_filename(&filename))
            .header("X-Chute-Device", &self.device)
            .header("X-Chute-Kind", kind);
        if let Some(t) = target_device {
            req = req.header("X-Chute-Target", t);
        }
        let resp = req
            .body(body)
            .send()
            .await
            .with_context(|| format!("POST /api/items (file {})", path.display()))?;
        let resp = check_status(resp).await?;
        resp.json().await.context("parsing uploaded file item")
    }

    pub async fn download_bytes(&self, id: i64) -> Result<Vec<u8>> {
        let resp = self
            .http
            .get(format!("{}/api/items/{id}/content", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .send()
            .await
            .with_context(|| format!("GET /api/items/{id}/content"))?;
        let resp = check_status(resp).await?;
        let bytes = resp.bytes().await.context("reading item bytes")?;
        Ok(bytes.to_vec())
    }

    pub async fn download_to_file(&self, id: i64, dest: &Path) -> Result<u64> {
        if let Some(parent) = dest.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let resp = self
            .http
            .get(format!("{}/api/items/{id}/content", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .send()
            .await
            .with_context(|| format!("GET /api/items/{id}/content"))?;
        let resp = check_status(resp).await?;

        let mut file = File::create(dest)
            .await
            .with_context(|| format!("creating {}", dest.display()))?;
        let mut stream = resp.bytes_stream();
        let mut total = 0u64;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.context("streaming download chunk")?;
            file.write_all(&chunk).await?;
            total += chunk.len() as u64;
        }
        file.flush().await?;
        Ok(total)
    }

    pub async fn delete_item(&self, id: i64) -> Result<()> {
        let resp = self
            .http
            .delete(format!("{}/api/items/{id}", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .send()
            .await
            .with_context(|| format!("DELETE /api/items/{id}"))?;
        let _ = check_status(resp).await?;
        Ok(())
    }

    pub async fn clear_items(&self) -> Result<()> {
        let resp = self
            .http
            .delete(format!("{}/api/items", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .send()
            .await
            .context("DELETE /api/items")?;
        let _ = check_status(resp).await?;
        Ok(())
    }

    pub async fn subscribe_events(&self) -> Result<reqwest::Response> {
        self.open_event_stream().await
    }

    pub async fn open_event_stream(&self) -> Result<reqwest::Response> {
        let resp = self
            .http
            .get(format!(
                "{}/api/events?device={}",
                self.base_url,
                utf8_percent_encode(&self.device, NON_ALPHANUMERIC)
            ))
            .header(AUTHORIZATION, self.bearer())
            .header(ACCEPT, "text/event-stream")
            .header("X-Chute-Device", &self.device)
            .send()
            .await
            .context("GET /api/events")?;
        check_status(resp).await
    }

    // =========================================================================
    // CHUNKS + DRIVE (SYNC & CRATE/VAULT) + SHARES
    // =========================================================================

    pub async fn find_missing_chunks(&self, hashes: &[String]) -> Result<Vec<String>> {
        if hashes.is_empty() {
            return Ok(Vec::new());
        }
        let resp = self
            .http
            .post(format!("{}/api/chunks/missing", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .json(&json!({ "hashes": hashes }))
            .send()
            .await
            .context("POST /api/chunks/missing")?;
        let resp = check_status(resp).await?;
        let body: MissingChunksResp = resp.json().await?;
        Ok(body.missing)
    }

    pub async fn put_chunk(&self, sha256: &str, bytes: Vec<u8>) -> Result<()> {
        let resp = self
            .http
            .put(format!("{}/api/chunks/{sha256}", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .header(CONTENT_TYPE, "application/octet-stream")
            .body(bytes)
            .send()
            .await
            .with_context(|| format!("PUT /api/chunks/{sha256}"))?;
        let _ = check_status(resp).await?;
        Ok(())
    }

    pub async fn get_chunk(&self, sha256: &str) -> Result<Vec<u8>> {
        let resp = self
            .http
            .get(format!("{}/api/chunks/{sha256}", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .send()
            .await
            .with_context(|| format!("GET /api/chunks/{sha256}"))?;
        let resp = check_status(resp).await?;
        Ok(resp.bytes().await?.to_vec())
    }

    pub async fn drive_list(
        &self,
        space: Space,
        prefix: Option<&str>,
        recursive: bool,
        query: Option<&str>,
    ) -> Result<Vec<DriveNode>> {
        let mut params: Vec<(&str, String)> = Vec::new();
        if let Some(p) = prefix.filter(|s| !s.is_empty()) {
            params.push(("prefix", p.to_owned()));
        }
        if recursive {
            params.push(("recursive", "true".to_owned()));
        }
        if let Some(q) = query.filter(|s| !s.is_empty()) {
            params.push(("q", q.to_owned()));
        }
        let resp = self
            .http
            .get(format!(
                "{}/api/drive/{}/list",
                self.base_url,
                space.as_str()
            ))
            .header(AUTHORIZATION, self.bearer())
            .query(&params)
            .send()
            .await?;
        let resp = check_status(resp).await?;
        let body: DriveListResp = resp.json().await?;
        Ok(body.nodes)
    }

    pub async fn drive_changes(&self, space: Space, since_rev: i64) -> Result<ChangesFeed> {
        let resp = self
            .http
            .get(format!(
                "{}/api/drive/{}/changes",
                self.base_url,
                space.as_str()
            ))
            .header(AUTHORIZATION, self.bearer())
            .query(&[("since_rev", since_rev.to_string())])
            .send()
            .await?;
        let resp = check_status(resp).await?;
        Ok(resp.json().await?)
    }

    pub async fn drive_commit(
        &self,
        space: Space,
        input: CommitInput,
    ) -> Result<DriveCommitResult> {
        let resp = self
            .http
            .post(format!(
                "{}/api/drive/{}/commit",
                self.base_url,
                space.as_str()
            ))
            .header(AUTHORIZATION, self.bearer())
            .json(&input)
            .send()
            .await?;
        if resp.status() == reqwest::StatusCode::CONFLICT {
            let v: serde_json::Value = resp.json().await?;
            let node: DriveNode = serde_json::from_value(v["server_node"].clone())?;
            return Ok(DriveCommitResult::Conflict(node));
        }
        let resp = check_status(resp).await?;
        Ok(DriveCommitResult::Committed(resp.json().await?))
    }

    /// Uploads a local file into `space` at `remote_path` using resumable 4 MiB content-addressed
    /// chunk deduplication (only missing chunks cross the wire!).
    pub async fn drive_put_file(
        &self,
        space: Space,
        local_path: &Path,
        remote_path: &str,
        expected_rev: Option<i64>,
    ) -> Result<DriveCommitResult> {
        let mut f = File::open(local_path)
            .await
            .with_context(|| format!("opening {}", local_path.display()))?;
        let mut full_hasher = Sha256::new();
        let mut chunk_hashes = Vec::new();
        let mut chunk_offsets: Vec<(u64, usize, String)> = Vec::new();
        let mut total_size: u64 = 0;

        let mut buf = vec![0u8; CHUNK_SIZE];
        loop {
            let mut filled = 0usize;
            while filled < CHUNK_SIZE {
                let n = f.read(&mut buf[filled..]).await?;
                if n == 0 {
                    break;
                }
                filled += n;
            }
            if filled == 0 {
                break;
            }
            let slice = &buf[..filled];
            full_hasher.update(slice);
            let h = sha256_hex(slice);
            chunk_offsets.push((total_size, filled, h.clone()));
            chunk_hashes.push(h);
            total_size += filled as u64;
        }
        let file_sha = hex::encode(full_hasher.finalize());

        // Ask server which chunks are actually missing (delta upload!).
        let missing: HashSet<String> = self
            .find_missing_chunks(&chunk_hashes)
            .await?
            .into_iter()
            .collect();

        if !missing.is_empty() {
            use tokio::io::AsyncSeekExt;
            let mut uploaded = HashSet::new();
            for (offset, len, h) in &chunk_offsets {
                if !missing.contains(h) || !uploaded.insert(h.clone()) {
                    continue;
                }
                f.seek(std::io::SeekFrom::Start(*offset)).await?;
                let mut cbuf = vec![0u8; *len];
                f.read_exact(&mut cbuf).await?;
                self.put_chunk(h, cbuf).await?;
            }
        }

        let mime = mime_guess::from_path(remote_path)
            .first_or_octet_stream()
            .essence_str()
            .to_owned();

        self.drive_commit(
            space,
            CommitInput {
                path: remote_path.to_owned(),
                kind: "file".to_owned(),
                mime: Some(mime),
                size: total_size,
                sha256: file_sha,
                chunk_hashes,
                expected_rev,
                device: self.device.clone(),
            },
        )
        .await
    }

    /// Uploads raw bytes into `space` at `remote_path` (used by MCP & CLI text writes).
    pub async fn drive_put_bytes(
        &self,
        space: Space,
        remote_path: &str,
        bytes: &[u8],
    ) -> Result<DriveNode> {
        let file_sha = sha256_hex(bytes);
        let mut chunk_hashes = Vec::new();
        for slice in bytes.chunks(CHUNK_SIZE) {
            chunk_hashes.push(sha256_hex(slice));
        }
        let missing: HashSet<String> = self
            .find_missing_chunks(&chunk_hashes)
            .await?
            .into_iter()
            .collect();
        let mut uploaded = HashSet::new();
        for (slice, h) in bytes.chunks(CHUNK_SIZE).zip(chunk_hashes.iter()) {
            if missing.contains(h) && uploaded.insert(h.clone()) {
                self.put_chunk(h, slice.to_vec()).await?;
            }
        }
        let mime = mime_guess::from_path(remote_path)
            .first_or_octet_stream()
            .essence_str()
            .to_owned();
        match self
            .drive_commit(
                space,
                CommitInput {
                    path: remote_path.to_owned(),
                    kind: "file".to_owned(),
                    mime: Some(mime),
                    size: bytes.len() as u64,
                    sha256: file_sha,
                    chunk_hashes,
                    expected_rev: None,
                    device: self.device.clone(),
                },
            )
            .await?
        {
            DriveCommitResult::Committed(n) | DriveCommitResult::Conflict(n) => Ok(n),
        }
    }

    pub async fn drive_download_bytes(&self, space: Space, remote_path: &str) -> Result<Vec<u8>> {
        let resp = self
            .http
            .get(format!(
                "{}/api/drive/{}/content",
                self.base_url,
                space.as_str()
            ))
            .header(AUTHORIZATION, self.bearer())
            .query(&[("path", remote_path)])
            .send()
            .await?;
        let resp = check_status(resp).await?;
        Ok(resp.bytes().await?.to_vec())
    }

    /// Downloads a Drive file atomically via temp-file + `sync_all` + `rename()`.
    pub async fn drive_download_to_file(
        &self,
        space: Space,
        remote_path: &str,
        dest: &Path,
    ) -> Result<u64> {
        if let Some(parent) = dest.parent() {
            tokio::fs::create_dir_all(parent).await?;
        }
        let resp = self
            .http
            .get(format!(
                "{}/api/drive/{}/content",
                self.base_url,
                space.as_str()
            ))
            .header(AUTHORIZATION, self.bearer())
            .query(&[("path", remote_path)])
            .send()
            .await?;
        let resp = check_status(resp).await?;

        let tmp_name = format!(
            ".chute-tmp-{}-{}",
            std::process::id(),
            crate::crypto::random_token(6)
        );
        let tmp_path = dest
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(tmp_name);

        let mut file = File::create(&tmp_path).await?;
        let mut stream = resp.bytes_stream();
        let mut total = 0u64;
        let write_res: Result<()> = async {
            while let Some(chunk) = stream.next().await {
                let c = chunk?;
                file.write_all(&c).await?;
                total += c.len() as u64;
            }
            file.flush().await?;
            file.sync_all().await?;
            Ok(())
        }
        .await;

        if let Err(e) = write_res {
            let _ = tokio::fs::remove_file(&tmp_path).await;
            return Err(e);
        }
        drop(file);
        tokio::fs::rename(&tmp_path, dest).await?;
        Ok(total)
    }

    pub async fn drive_delete(
        &self,
        space: Space,
        remote_path: &str,
        permanent: bool,
    ) -> Result<()> {
        let resp = self
            .http
            .delete(format!(
                "{}/api/drive/{}/node",
                self.base_url,
                space.as_str()
            ))
            .header(AUTHORIZATION, self.bearer())
            .query(&[
                ("path", remote_path),
                ("permanent", if permanent { "true" } else { "false" }),
                ("device", &self.device),
            ])
            .send()
            .await?;
        let _ = check_status(resp).await?;
        Ok(())
    }

    pub async fn drive_move(
        &self,
        from_space: Space,
        from_path: &str,
        to_space: Space,
        to_path: &str,
    ) -> Result<DriveNode> {
        let resp = self
            .http
            .post(format!("{}/api/drive/move", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .json(&json!({
                "from_space": from_space.as_str(),
                "from_path": from_path,
                "to_space": to_space.as_str(),
                "to_path": to_path,
                "device": self.device,
            }))
            .send()
            .await?;
        let resp = check_status(resp).await?;
        Ok(resp.json().await?)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_share(
        &self,
        space: Space,
        path: &str,
        snapshot: bool,
        password: Option<&str>,
        expires_in_secs: Option<i64>,
        max_downloads: Option<i64>,
        label: Option<&str>,
    ) -> Result<ShareCreated> {
        let resp = self
            .http
            .post(format!("{}/api/shares", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .json(&json!({
                "space": space.as_str(),
                "path": path,
                "snapshot": snapshot,
                "password": password,
                "expires_in_secs": expires_in_secs,
                "max_downloads": max_downloads,
                "label": label,
            }))
            .send()
            .await?;
        let resp = check_status(resp).await?;
        Ok(resp.json().await?)
    }

    pub async fn create_upload_request(
        &self,
        space: Space,
        target_dir: &str,
        password: Option<&str>,
        expires_in_secs: Option<i64>,
        max_bytes: Option<u64>,
        label: Option<&str>,
    ) -> Result<RequestCreated> {
        let resp = self
            .http
            .post(format!("{}/api/requests", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .json(&json!({
                "space": space.as_str(),
                "target_dir": target_dir,
                "password": password,
                "expires_in_secs": expires_in_secs,
                "max_bytes": max_bytes,
                "label": label,
            }))
            .send()
            .await?;
        let resp = check_status(resp).await?;
        Ok(resp.json().await?)
    }
}

fn encode_header_filename(name: &str) -> String {
    utf8_percent_encode(name, NON_ALPHANUMERIC).to_string()
}

async fn check_status(resp: reqwest::Response) -> Result<reqwest::Response> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let body = resp.text().await.unwrap_or_default();
    if body.is_empty() {
        bail!("HTTP {status}");
    }
    bail!("HTTP {status}: {body}");
}
