use crate::accounts::{SharedSpaceInfo, UserRecord, UserTokenRecord};
use crate::drive::{
    CHUNK_SIZE, ChangesFeed, CommitInput, DriveNode, ShareRecord, Space, UploadRequestRecord,
};
use crate::store::{ItemMeta, sha256_hex};
use crate::vault::{
    AgentSecretRef, EcdhWrappedEnvelope, VaultApprovalRecord, VaultItemEnvelope, VaultProfile,
    VaultSummary, ecdh_open_with_private_key, generate_p256_keypair,
};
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

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    fn bearer(&self) -> String {
        format!("Bearer {}", self.token)
    }

    fn auth(&self, req: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        if self.token.trim().is_empty() {
            req
        } else {
            req.header(AUTHORIZATION, self.bearer())
        }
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

    pub async fn drive_versions(
        &self,
        space: Space,
        path: &str,
    ) -> Result<(Option<DriveNode>, Vec<crate::drive::DriveVersion>)> {
        #[derive(Deserialize)]
        struct Resp {
            current: Option<DriveNode>,
            versions: Vec<crate::drive::DriveVersion>,
        }
        let resp = self
            .http
            .get(format!(
                "{}/api/drive/{}/versions",
                self.base_url,
                space.as_str()
            ))
            .header(AUTHORIZATION, self.bearer())
            .query(&[("path", path)])
            .send()
            .await?;
        let resp = check_status(resp).await?;
        let body: Resp = resp.json().await?;
        Ok((body.current, body.versions))
    }

    pub async fn drive_version_diff(
        &self,
        space: Space,
        path: &str,
        from_rev: i64,
        to_rev: Option<i64>,
    ) -> Result<crate::drive::DriveDiffResult> {
        let mut params = vec![
            ("path", path.to_owned()),
            ("from_rev", from_rev.to_string()),
        ];
        if let Some(tr) = to_rev {
            params.push(("to_rev", tr.to_string()));
        }
        let resp = self
            .http
            .get(format!(
                "{}/api/drive/{}/versions/diff",
                self.base_url,
                space.as_str()
            ))
            .header(AUTHORIZATION, self.bearer())
            .query(&params)
            .send()
            .await?;
        let resp = check_status(resp).await?;
        Ok(resp.json().await?)
    }

    pub async fn drive_version_restore(
        &self,
        space: Space,
        path: &str,
        rev: i64,
    ) -> Result<DriveNode> {
        #[derive(Deserialize)]
        struct Resp {
            node: DriveNode,
        }
        let resp = self
            .http
            .post(format!(
                "{}/api/drive/{}/versions/restore",
                self.base_url,
                space.as_str()
            ))
            .header(AUTHORIZATION, self.bearer())
            .json(&json!({
                "path": path,
                "rev": rev,
                "device": self.device,
            }))
            .send()
            .await?;
        let resp = check_status(resp).await?;
        let body: Resp = resp.json().await?;
        Ok(body.node)
    }

    pub async fn drive_restore_trash(&self, space: Space, path: &str) -> Result<bool> {
        #[derive(Deserialize)]
        struct Resp {
            restored: bool,
        }
        let resp = self
            .http
            .post(format!(
                "{}/api/drive/{}/restore",
                self.base_url,
                space.as_str()
            ))
            .header(AUTHORIZATION, self.bearer())
            .json(&json!({
                "path": path,
                "device": self.device,
            }))
            .send()
            .await?;
        let resp = check_status(resp).await?;
        let body: Resp = resp.json().await?;
        Ok(body.restored)
    }

    pub async fn drive_list_snapshots(
        &self,
        space: Space,
        prefix: Option<&str>,
    ) -> Result<(
        i64,
        Vec<crate::drive::DriveSnapshot>,
        Vec<crate::drive::TimelinePoint>,
    )> {
        #[derive(Deserialize)]
        struct Resp {
            latest_rev: i64,
            snapshots: Vec<crate::drive::DriveSnapshot>,
            timeline: Vec<crate::drive::TimelinePoint>,
        }
        let mut req = self
            .http
            .get(format!(
                "{}/api/drive/{}/snapshots",
                self.base_url,
                space.as_str()
            ))
            .header(AUTHORIZATION, self.bearer());
        if let Some(p) = prefix.filter(|s| !s.is_empty()) {
            req = req.query(&[("prefix", p)]);
        }
        let resp = check_status(req.send().await?).await?;
        let body: Resp = resp.json().await?;
        Ok((body.latest_rev, body.snapshots, body.timeline))
    }

    pub async fn drive_create_snapshot(
        &self,
        space: Space,
        prefix: &str,
        name: &str,
        note: &str,
    ) -> Result<crate::drive::DriveSnapshot> {
        #[derive(Deserialize)]
        struct Resp {
            snapshot: crate::drive::DriveSnapshot,
        }
        let resp = self
            .http
            .post(format!(
                "{}/api/drive/{}/snapshots",
                self.base_url,
                space.as_str()
            ))
            .header(AUTHORIZATION, self.bearer())
            .json(&json!({
                "name": name,
                "prefix": prefix,
                "note": note,
                "device": self.device,
            }))
            .send()
            .await?;
        let resp = check_status(resp).await?;
        let body: Resp = resp.json().await?;
        Ok(body.snapshot)
    }

    pub async fn drive_delete_snapshot(&self, space: Space, id: i64) -> Result<bool> {
        #[derive(Deserialize)]
        struct Resp {
            deleted: bool,
        }
        let resp = self
            .http
            .delete(format!(
                "{}/api/drive/{}/snapshots/{}",
                self.base_url,
                space.as_str(),
                id
            ))
            .header(AUTHORIZATION, self.bearer())
            .send()
            .await?;
        let resp = check_status(resp).await?;
        let body: Resp = resp.json().await?;
        Ok(body.deleted)
    }

    pub async fn drive_rewind(
        &self,
        space: Space,
        prefix: Option<&str>,
        target_rev: Option<i64>,
        target_ts: Option<i64>,
        dry_run: bool,
    ) -> Result<crate::drive::RewindResult> {
        let resp = self
            .http
            .post(format!(
                "{}/api/drive/{}/rewind",
                self.base_url,
                space.as_str()
            ))
            .header(AUTHORIZATION, self.bearer())
            .json(&json!({
                "prefix": prefix,
                "target_rev": target_rev,
                "target_ts": target_ts,
                "dry_run": dry_run,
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

    // =========================================================================
    // ACCOUNTS, TOKENS, SHARED SPACES, AND ZERO-KNOWLEDGE VAULT APPROVALS
    // =========================================================================

    pub async fn list_users(&self) -> Result<Vec<UserRecord>> {
        let resp = self
            .http
            .get(format!("{}/api/users", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .send()
            .await?;
        let resp = check_status(resp).await?;
        let v: serde_json::Value = resp.json().await?;
        Ok(serde_json::from_value(v["users"].clone())?)
    }

    pub async fn create_user(
        &self,
        handle: &str,
        display_name: Option<&str>,
        tailscale_login: Option<&str>,
        role: Option<&str>,
    ) -> Result<UserRecord> {
        let resp = self
            .http
            .post(format!("{}/api/users", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .json(&json!({
                "handle": handle,
                "display_name": display_name,
                "tailscale_login": tailscale_login,
                "role": role,
            }))
            .send()
            .await?;
        let resp = check_status(resp).await?;
        Ok(resp.json().await?)
    }

    pub async fn delete_user(&self, user_id: i64) -> Result<()> {
        let resp = self
            .http
            .delete(format!("{}/api/users/{user_id}", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .send()
            .await?;
        let _ = check_status(resp).await?;
        Ok(())
    }

    pub async fn list_tokens(&self) -> Result<Vec<UserTokenRecord>> {
        let resp = self
            .http
            .get(format!("{}/api/tokens", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .send()
            .await?;
        let resp = check_status(resp).await?;
        let v: serde_json::Value = resp.json().await?;
        Ok(serde_json::from_value(v["tokens"].clone())?)
    }

    pub async fn create_token(&self, label: &str) -> Result<(UserTokenRecord, String)> {
        let resp = self
            .http
            .post(format!("{}/api/tokens", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .json(&json!({ "label": label }))
            .send()
            .await?;
        let resp = check_status(resp).await?;
        let v: serde_json::Value = resp.json().await?;
        let rec: UserTokenRecord = serde_json::from_value(v["record"].clone())?;
        let tok = v["token"]
            .as_str()
            .context("missing token in response")?
            .to_owned();
        Ok((rec, tok))
    }

    pub async fn revoke_token(&self, token_id: i64) -> Result<()> {
        let resp = self
            .http
            .delete(format!("{}/api/tokens/{token_id}", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .send()
            .await?;
        let _ = check_status(resp).await?;
        Ok(())
    }

    pub async fn list_spaces(&self) -> Result<Vec<SharedSpaceInfo>> {
        let resp = self
            .http
            .get(format!("{}/api/spaces", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .send()
            .await?;
        let resp = check_status(resp).await?;
        let v: serde_json::Value = resp.json().await?;
        Ok(serde_json::from_value(v["spaces"].clone())?)
    }

    pub async fn create_space(
        &self,
        name: &str,
        sync_mode: Option<&str>,
    ) -> Result<SharedSpaceInfo> {
        let resp = self
            .http
            .post(format!("{}/api/spaces", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .json(&json!({ "name": name, "sync_mode": sync_mode }))
            .send()
            .await?;
        let resp = check_status(resp).await?;
        Ok(resp.json().await?)
    }

    pub async fn add_space_member(
        &self,
        space_id: &str,
        handle: &str,
        role: &str,
    ) -> Result<SharedSpaceInfo> {
        let resp = self
            .http
            .post(format!("{}/api/spaces/{space_id}/members", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .json(&json!({ "handle": handle, "role": role }))
            .send()
            .await?;
        let resp = check_status(resp).await?;
        Ok(resp.json().await?)
    }

    pub async fn set_space_mode(&self, space_id: &str, sync_mode: &str) -> Result<()> {
        let resp = self
            .http
            .patch(format!("{}/api/spaces/{space_id}/mode", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .json(&json!({ "sync_mode": sync_mode }))
            .send()
            .await?;
        let _ = check_status(resp).await?;
        Ok(())
    }

    pub async fn vault_agent_refs(&self) -> Result<Vec<AgentSecretRef>> {
        let resp = self
            .auth(
                self.http
                    .get(format!("{}/api/vault/agent-refs", self.base_url)),
            )
            .send()
            .await?;
        let resp = check_status(resp).await?;
        let v: serde_json::Value = resp.json().await?;
        Ok(serde_json::from_value(v["refs"].clone())?)
    }

    pub async fn promote_item(&self, id: i64, space: Space) -> Result<DriveNode> {
        let resp = self
            .auth(
                self.http
                    .post(format!("{}/api/items/{id}/promote", self.base_url))
                    .json(&json!({ "space": space.as_str(), "device": self.device })),
            )
            .send()
            .await?;
        let resp = check_status(resp).await?;
        Ok(resp.json().await?)
    }

    pub async fn vault_get_profile(&self) -> Result<Option<VaultProfile>> {
        let resp = self
            .auth(
                self.http
                    .get(format!("{}/api/vault/profile", self.base_url)),
            )
            .send()
            .await?;
        let resp = check_status(resp).await?;
        let v: serde_json::Value = resp.json().await?;
        if v["profile"].is_null() {
            return Ok(None);
        }
        Ok(Some(serde_json::from_value(v["profile"].clone())?))
    }

    pub async fn vault_list_vaults(&self) -> Result<Vec<VaultSummary>> {
        let resp = self
            .auth(self.http.get(format!("{}/api/vault/vaults", self.base_url)))
            .send()
            .await?;
        let resp = check_status(resp).await?;
        let v: serde_json::Value = resp.json().await?;
        Ok(serde_json::from_value(v["vaults"].clone())?)
    }

    pub async fn vault_list_items(&self, vault_id: &str) -> Result<Vec<VaultItemEnvelope>> {
        let resp = self
            .auth(self.http.get(format!(
                "{}/api/vault/vaults/{}/items",
                self.base_url,
                utf8_percent_encode(vault_id, NON_ALPHANUMERIC)
            )))
            .send()
            .await?;
        let resp = check_status(resp).await?;
        let v: serde_json::Value = resp.json().await?;
        Ok(serde_json::from_value(v["items"].clone())?)
    }

    pub async fn vault_list_pending_approvals(&self) -> Result<Vec<VaultApprovalRecord>> {
        let resp = self
            .auth(
                self.http
                    .get(format!("{}/api/vault/approvals/pending", self.base_url)),
            )
            .send()
            .await?;
        let resp = check_status(resp).await?;
        let v: serde_json::Value = resp.json().await?;
        Ok(serde_json::from_value(v["approvals"].clone())?)
    }

    pub async fn vault_resolve_approval(
        &self,
        approval_id: &str,
        approve: bool,
        sealed_response: Option<&EcdhWrappedEnvelope>,
    ) -> Result<()> {
        let mut body = json!({
            "approve": approve,
            "resolved_by": self.device,
        });
        if let Some(s) = sealed_response {
            body["sealed_response"] = serde_json::to_value(s)?;
        }
        let resp = self
            .auth(
                self.http
                    .post(format!(
                        "{}/api/vault/approvals/{}/resolve",
                        self.base_url,
                        utf8_percent_encode(approval_id, NON_ALPHANUMERIC)
                    ))
                    .json(&body),
            )
            .send()
            .await?;
        let _ = check_status(resp).await?;
        Ok(())
    }

    /// Requests JIT multi-device approval for a vault item using an ephemeral P-256 ECDH keypair.
    /// Waits up to `timeout_secs` for the user to tap Approve on any unlocked device, then opens
    /// the client-sealed response locally (the Chute server never sees plaintext).
    pub async fn vault_request_approval_and_wait(
        &self,
        item_id: &str,
        fields: &[String],
        reason: &str,
        mode: &str,
        requester_agent: &str,
        timeout_secs: u64,
    ) -> Result<std::collections::HashMap<String, String>> {
        let (eph_pub, eph_priv) = generate_p256_keypair()?;
        let create_resp = self
            .http
            .post(format!("{}/api/vault/approvals", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .json(&json!({
                "item_id": item_id,
                "requester_device": self.device,
                "requester_agent": requester_agent,
                "mode": mode,
                "fields": fields,
                "reason": reason,
                "ephemeral_pubkey_spki": eph_pub,
                "ttl_secs": timeout_secs as i64,
            }))
            .send()
            .await?;
        let create_resp = check_status(create_resp).await?;
        let created: VaultApprovalRecord = create_resp.json().await?;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
        loop {
            let poll = self
                .http
                .get(format!(
                    "{}/api/vault/approvals/{}",
                    self.base_url, created.id
                ))
                .header(AUTHORIZATION, self.bearer())
                .send()
                .await?;
            let poll = check_status(poll).await?;
            let rec: VaultApprovalRecord = poll.json().await?;
            match rec.status.as_str() {
                "approved" => {
                    let sealed = rec
                        .sealed_response
                        .context("approved response missing sealed payload")?;
                    let plain = ecdh_open_with_private_key(&eph_priv, &sealed)?;
                    let map: std::collections::HashMap<String, String> =
                        serde_json::from_slice(&plain)
                            .context("parsing approved secret key-value map")?;
                    return Ok(map);
                }
                "denied" => bail!("secret approval request {} was denied by user", created.id),
                "expired" => bail!("secret approval request {} expired", created.id),
                _ => {}
            }
            if tokio::time::Instant::now() >= deadline {
                bail!(
                    "timed out waiting for user approval on request {} (open Chute to approve)",
                    created.id
                );
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
}

/// Runs a subprocess with `secrets` injected directly into environment variables and
/// redacts every secret value from stdout and stderr so callers / LLMs never see raw plaintext.
pub async fn run_with_injected_secrets(
    program: &str,
    args: &[String],
    secrets: &std::collections::HashMap<String, String>,
) -> Result<(i32, String, String)> {
    let mut cmd = tokio::process::Command::new(program);
    cmd.args(args);
    for (k, v) in secrets {
        cmd.env(k, v);
    }
    let output = cmd
        .output()
        .await
        .with_context(|| format!("spawning '{program}' with injected secrets"))?;
    let mut stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let mut stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    for v in secrets.values() {
        if v.len() >= 4 {
            stdout = stdout.replace(v, "[REDACTED]");
            stderr = stderr.replace(v, "[REDACTED]");
        }
    }
    let code = output.status.code().unwrap_or(-1);
    Ok((code, stdout, stderr))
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
