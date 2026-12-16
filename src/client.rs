use crate::store::ItemMeta;
use anyhow::{Context, Result, bail};
use futures_util::StreamExt;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::header::{ACCEPT, AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE};
use serde::Deserialize;
use serde_json::json;
use std::path::Path;
use std::time::Duration;
use tokio::fs::File;
use tokio::io::AsyncWriteExt;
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
        let mut body = json!({
            "text": text,
            "source_device": self.device,
        });
        if let Some(k) = kind {
            body["kind"] = json!(k);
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

        let resp = self
            .http
            .post(format!("{}/api/items", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .header(CONTENT_TYPE, mime)
            .header(CONTENT_LENGTH, meta.len().to_string())
            .header("X-Chute-Filename", encode_header_filename(&filename))
            .header("X-Chute-Device", &self.device)
            .header("X-Chute-Kind", kind)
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
        let resp = self
            .http
            .get(format!("{}/api/events", self.base_url))
            .header(AUTHORIZATION, self.bearer())
            .header(ACCEPT, "text/event-stream")
            .send()
            .await
            .context("GET /api/events")?;
        check_status(resp).await
    }
}

async fn check_status(resp: reqwest::Response) -> Result<reqwest::Response> {
    if resp.status().is_success() {
        return Ok(resp);
    }
    let status = resp.status();
    let body = resp.text().await.unwrap_or_default();
    let detail = body.trim();
    if detail.is_empty() {
        bail!("HTTP {status}");
    }
    bail!("HTTP {status}: {detail}")
}

fn encode_header_filename(name: &str) -> String {
    if name.is_ascii() && !name.bytes().any(|b| b < 0x20 || b == 0x7f || b == b'%') {
        return name.to_owned();
    }
    utf8_percent_encode(name, NON_ALPHANUMERIC).to_string()
}
