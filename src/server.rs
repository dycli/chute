use crate::config::Config;
use crate::store::{
    InsertOutcome, ItemContentSource, ItemMeta, StageError, Store, default_filename_for_mime,
    sanitize_filename, unix_now,
};
use anyhow::{Context, Result};
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, FromRequest, Multipart, Path, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures_util::StreamExt;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;
use tokio_util::io::ReaderStream;
use tracing::{info, warn};

const WEB_HTML: &str = include_str!("web.html");

#[derive(Debug, Clone)]
pub enum SseMessage {
    Item(ItemMeta),
    Deleted { id: i64 },
    Cleared,
}

pub struct AppState {
    pub store: Arc<Store>,
    pub token: String,
    pub max_bytes: u64,
    pub apk_path: Option<PathBuf>,
    pub events_tx: broadcast::Sender<SseMessage>,
}

impl AppState {
    pub fn new(
        store: Arc<Store>,
        token: String,
        max_bytes: u64,
        apk_path: Option<PathBuf>,
    ) -> Arc<Self> {
        let (events_tx, _) = broadcast::channel(256);
        Arc::new(Self {
            store,
            token,
            max_bytes,
            apk_path,
            events_tx,
        })
    }
}

#[derive(Debug, Deserialize)]
struct ListQuery {
    limit: Option<usize>,
    before: Option<i64>,
    q: Option<String>,
}

#[derive(Debug, Serialize)]
struct ListResponse {
    items: Vec<ItemMeta>,
}

#[derive(Debug, Deserialize)]
struct JsonItemInput {
    text: String,
    kind: Option<String>,
    source_device: Option<String>,
    filename: Option<String>,
    mime: Option<String>,
}

struct ApiError {
    status: StatusCode,
    message: String,
}

impl ApiError {
    fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, msg)
    }

    fn payload_too_large(max_bytes: u64) -> Self {
        Self::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("payload exceeds maximum allowed size of {max_bytes} bytes"),
        )
    }

    fn not_found(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, msg)
    }

    fn internal(err: impl std::fmt::Display) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, err.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": self.message }))).into_response()
    }
}

pub fn build_router(state: Arc<AppState>) -> Router {
    let api = Router::new()
        .route("/items", get(list_items).delete(clear_items))
        .route(
            "/items",
            post(create_item).layer(DefaultBodyLimit::disable()),
        )
        .route("/items/{id}", get(get_item).delete(delete_item))
        .route("/items/{id}/content", get(get_item_content))
        .route("/events", get(sse_events))
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    Router::new()
        .route("/health", get(health))
        .route("/", get(index_html))
        .route("/chute.apk", get(serve_apk))
        .nest("/api", api)
        .with_state(state)
}

pub async fn serve(config: &Config) -> Result<()> {
    let token = config.require_token()?.to_owned();
    let store = Arc::new(Store::open(
        &config.data_dir,
        config.ttl_secs,
        config.blob_ttl_secs,
    )?);

    match store.prune_expired(unix_now()) {
        Ok(n) if n > 0 => info!("pruned {n} expired items on startup"),
        Ok(_) => {}
        Err(e) => warn!("startup TTL prune failed: {e:#}"),
    }

    let state = AppState::new(
        store.clone(),
        token,
        config.max_bytes,
        config.apk_path.clone(),
    );

    let prune_store = store.clone();
    let prune_handle = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(600));
        tick.tick().await; // skip immediate tick (already ran on startup)
        loop {
            tick.tick().await;
            let s = prune_store.clone();
            match tokio::task::spawn_blocking(move || s.prune_expired(unix_now())).await {
                Ok(Ok(n)) if n > 0 => info!("pruned {n} expired items"),
                Ok(Ok(_)) => {}
                Ok(Err(e)) => warn!("periodic TTL prune failed: {e:#}"),
                Err(e) => warn!("periodic TTL prune task panicked: {e}"),
            }
        }
    });

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(&config.listen)
        .await
        .with_context(|| format!("binding HTTP listener on {}", config.listen))?;
    info!("chute server listening on {}", config.listen);

    let result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("HTTP server error");
    prune_handle.abort();
    result
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}

pub fn token_matches(expected: &str, provided: &str) -> bool {
    bool::from(expected.as_bytes().ct_eq(provided.as_bytes()))
}

async fn require_auth(State(state): State<Arc<AppState>>, req: Request, next: Next) -> Response {
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (scheme, rest) = v.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then_some(rest.trim())
        });

    match provided {
        Some(tok) if !tok.is_empty() && token_matches(&state.token, tok) => next.run(req).await,
        _ => (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response(),
    }
}

async fn health() -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn index_html() -> Html<&'static str> {
    Html(WEB_HTML)
}

async fn serve_apk(State(state): State<Arc<AppState>>) -> std::result::Result<Response, ApiError> {
    let Some(path) = state.apk_path.as_ref() else {
        return Err(ApiError::not_found("chute.apk is not configured"));
    };
    let meta = tokio::fs::metadata(path)
        .await
        .map_err(|_| ApiError::not_found("chute.apk not found"))?;
    if !meta.is_file() {
        return Err(ApiError::not_found("chute.apk not found"));
    }
    let file = tokio::fs::File::open(path)
        .await
        .map_err(|_| ApiError::not_found("chute.apk not found"))?;
    let stream = ReaderStream::new(file);
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/vnd.android.package-archive"),
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_static("attachment; filename=\"chute.apk\""),
    );
    if let Ok(len) = HeaderValue::from_str(&meta.len().to_string()) {
        headers.insert(header::CONTENT_LENGTH, len);
    }
    Ok((StatusCode::OK, headers, Body::from_stream(stream)).into_response())
}

async fn list_items(
    State(state): State<Arc<AppState>>,
    Query(query): Query<ListQuery>,
) -> std::result::Result<Json<ListResponse>, ApiError> {
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let store = state.store.clone();
    let before = query.before;
    let q = query.q;
    let items = tokio::task::spawn_blocking(move || store.list_items(limit, before, q.as_deref()))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?;
    Ok(Json(ListResponse { items }))
}

async fn get_item(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> std::result::Result<Json<ItemMeta>, ApiError> {
    let store = state.store.clone();
    let item = tokio::task::spawn_blocking(move || store.get_item(id))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?;
    match item {
        Some(meta) => Ok(Json(meta)),
        None => Err(ApiError::not_found("item not found")),
    }
}

async fn get_item_content(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> std::result::Result<Response, ApiError> {
    let store = state.store.clone();
    let content = tokio::task::spawn_blocking(move || store.get_item_content(id))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?;
    let Some(content) = content else {
        return Err(ApiError::not_found("item not found"));
    };

    let mut headers = HeaderMap::new();
    let ct = HeaderValue::from_str(&content.meta.mime)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    headers.insert(header::CONTENT_TYPE, ct);
    if let Ok(etag) = HeaderValue::from_str(&format!("\"{}\"", content.meta.sha256)) {
        headers.insert(header::ETAG, etag);
    }
    let disp = build_content_disposition(&content.meta);
    if let Ok(val) = HeaderValue::from_str(&disp) {
        headers.insert(header::CONTENT_DISPOSITION, val);
    }

    match content.source {
        ItemContentSource::Inline(bytes) => {
            if let Ok(len) = HeaderValue::from_str(&bytes.len().to_string()) {
                headers.insert(header::CONTENT_LENGTH, len);
            }
            Ok((StatusCode::OK, headers, Body::from(bytes)).into_response())
        }
        ItemContentSource::BlobPath(path) => {
            let meta = tokio::fs::metadata(&path)
                .await
                .map_err(|_| ApiError::not_found("item blob missing"))?;
            let file = tokio::fs::File::open(&path)
                .await
                .map_err(|_| ApiError::not_found("item blob missing"))?;
            if let Ok(len) = HeaderValue::from_str(&meta.len().to_string()) {
                headers.insert(header::CONTENT_LENGTH, len);
            }
            let stream = ReaderStream::new(file);
            Ok((StatusCode::OK, headers, Body::from_stream(stream)).into_response())
        }
    }
}

async fn create_item(
    State(state): State<Arc<AppState>>,
    req: Request,
) -> std::result::Result<Response, ApiError> {
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_owned();
    let ct_lower = content_type.to_lowercase();

    let outcome = if ct_lower.starts_with("application/json") {
        handle_json_upload(&state, req).await?
    } else if ct_lower.starts_with("multipart/form-data") {
        handle_multipart_upload(&state, req).await?
    } else {
        handle_raw_upload(&state, req, content_type).await?
    };

    Ok(finish_create(&state, outcome))
}

fn finish_create(state: &AppState, outcome: InsertOutcome) -> Response {
    let status = if outcome.deduped {
        StatusCode::OK
    } else {
        let _ = state.events_tx.send(SseMessage::Item(outcome.item.clone()));
        StatusCode::CREATED
    };
    (status, Json(outcome.item)).into_response()
}

async fn handle_json_upload(
    state: &AppState,
    req: Request,
) -> std::result::Result<InsertOutcome, ApiError> {
    let bytes = read_body_limited(req.into_body(), state.max_bytes).await?;
    let input: JsonItemInput = serde_json::from_slice(&bytes)
        .map_err(|e| ApiError::bad_request(format!("invalid JSON body: {e}")))?;
    let device = input
        .source_device
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_owned();
    state
        .store
        .store_text(
            input.text,
            input.kind.as_deref(),
            input.mime.as_deref(),
            input.filename.as_deref(),
            device,
        )
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))
}

async fn handle_multipart_upload(
    state: &Arc<AppState>,
    req: Request,
) -> std::result::Result<InsertOutcome, ApiError> {
    let mut multipart = Multipart::from_request(req, state)
        .await
        .map_err(|e| ApiError::bad_request(format!("invalid multipart request: {e}")))?;

    let mut source_device: Option<String> = None;
    let mut explicit_kind: Option<String> = None;
    let mut explicit_filename: Option<String> = None;
    let mut text_field: Option<String> = None;
    let mut staged_file: Option<(crate::store::StagedBlob, Option<String>, Option<String>)> = None;

    while let Some(mut field) = multipart
        .next_field()
        .await
        .map_err(|e| ApiError::bad_request(format!("multipart read error: {e}")))?
    {
        let name = field.name().unwrap_or("").to_owned();
        match name.as_str() {
            "source_device" => {
                let v = field
                    .text()
                    .await
                    .map_err(|e| ApiError::bad_request(format!("invalid source_device: {e}")))?;
                if !v.trim().is_empty() {
                    source_device = Some(v.trim().to_owned());
                }
            }
            "kind" => {
                let v = field
                    .text()
                    .await
                    .map_err(|e| ApiError::bad_request(format!("invalid kind: {e}")))?;
                if !v.trim().is_empty() {
                    explicit_kind = Some(v.trim().to_owned());
                }
            }
            "filename" => {
                let v = field
                    .text()
                    .await
                    .map_err(|e| ApiError::bad_request(format!("invalid filename: {e}")))?;
                if !v.trim().is_empty() {
                    explicit_filename = Some(v.trim().to_owned());
                }
            }
            "text" => {
                let mut buf = Vec::new();
                while let Some(chunk) = field
                    .chunk()
                    .await
                    .map_err(|e| ApiError::bad_request(format!("multipart chunk error: {e}")))?
                {
                    if (buf.len() as u64).saturating_add(chunk.len() as u64) > state.max_bytes {
                        return Err(ApiError::payload_too_large(state.max_bytes));
                    }
                    buf.extend_from_slice(&chunk);
                }
                let s = String::from_utf8(buf)
                    .map_err(|_| ApiError::bad_request("text field is not valid UTF-8"))?;
                text_field = Some(s);
            }
            "file" => {
                let part_filename = field.file_name().map(str::to_owned);
                let part_mime = field.content_type().map(str::to_owned);
                let mut stage = state
                    .store
                    .begin_blob(state.max_bytes)
                    .await
                    .map_err(ApiError::internal)?;
                while let Some(chunk) = field
                    .chunk()
                    .await
                    .map_err(|e| ApiError::bad_request(format!("multipart chunk error: {e}")))?
                {
                    match stage.write_chunk(&chunk).await {
                        Ok(()) => {}
                        Err(StageError::TooLarge(max)) => {
                            return Err(ApiError::payload_too_large(max));
                        }
                        Err(StageError::Io(e)) => return Err(ApiError::internal(e)),
                    }
                }
                let staged = stage
                    .finish(state.store.blobs_dir())
                    .await
                    .map_err(ApiError::internal)?;
                staged_file = Some((staged, part_filename, part_mime));
            }
            _ => {
                // Drain unknown fields safely.
                while field
                    .chunk()
                    .await
                    .map_err(|e| ApiError::bad_request(format!("multipart error: {e}")))?
                    .is_some()
                {}
            }
        }
    }

    let device = source_device.unwrap_or_else(|| "unknown".to_owned());

    if let Some((staged, part_filename, part_mime)) = staged_file {
        let raw_filename = explicit_filename.or(part_filename);
        let mime = resolve_mime(part_mime.as_deref(), raw_filename.as_deref());
        let kind = explicit_kind.unwrap_or_else(|| {
            if mime.to_lowercase().starts_with("image/") {
                "image".to_owned()
            } else {
                "file".to_owned()
            }
        });
        let store = state.store.clone();
        return tokio::task::spawn_blocking(move || {
            store.store_staged_blob(staged, &kind, mime, raw_filename, device)
        })
        .await
        .map_err(ApiError::internal)?
        .map_err(|e| ApiError::bad_request(e.to_string()));
    }

    if let Some(text) = text_field {
        return state
            .store
            .store_text(
                text,
                explicit_kind.as_deref(),
                None,
                explicit_filename.as_deref(),
                device,
            )
            .await
            .map_err(|e| ApiError::bad_request(e.to_string()));
    }

    Err(ApiError::bad_request(
        "multipart form must include a 'file' or 'text' field",
    ))
}

async fn handle_raw_upload(
    state: &Arc<AppState>,
    req: Request,
    content_type: String,
) -> std::result::Result<InsertOutcome, ApiError> {
    let headers = req.headers();
    let raw_filename = headers
        .get("x-chute-filename")
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            percent_decode_str(s.trim())
                .decode_utf8_lossy()
                .into_owned()
        })
        .filter(|s| !s.is_empty());
    let device = headers
        .get("x-chute-device")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_owned();
    let explicit_kind = headers
        .get("x-chute-kind")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let ct_base = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let treat_as_text = matches!(explicit_kind.as_deref(), Some("text" | "url"))
        || (explicit_kind.is_none() && raw_filename.is_none() && ct_base == "text/plain");

    if treat_as_text {
        let bytes = read_body_limited(req.into_body(), state.max_bytes).await?;
        let text = String::from_utf8(bytes)
            .map_err(|_| ApiError::bad_request("text payload is not valid UTF-8"))?;
        return state
            .store
            .store_text(
                text,
                explicit_kind.as_deref(),
                Some(&content_type),
                raw_filename.as_deref(),
                device,
            )
            .await
            .map_err(|e| ApiError::bad_request(e.to_string()));
    }

    let mut stage = state
        .store
        .begin_blob(state.max_bytes)
        .await
        .map_err(ApiError::internal)?;
    let mut stream = req.into_body().into_data_stream();
    while let Some(next) = stream.next().await {
        let chunk = next.map_err(|e| ApiError::bad_request(format!("body read error: {e}")))?;
        match stage.write_chunk(&chunk).await {
            Ok(()) => {}
            Err(StageError::TooLarge(max)) => return Err(ApiError::payload_too_large(max)),
            Err(StageError::Io(e)) => return Err(ApiError::internal(e)),
        }
    }
    let staged = stage
        .finish(state.store.blobs_dir())
        .await
        .map_err(ApiError::internal)?;

    let mime = resolve_mime(Some(&content_type), raw_filename.as_deref());
    let kind = explicit_kind.unwrap_or_else(|| {
        if mime.to_lowercase().starts_with("image/") {
            "image".to_owned()
        } else {
            "file".to_owned()
        }
    });
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || {
        store.store_staged_blob(staged, &kind, mime, raw_filename, device)
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|e| ApiError::bad_request(e.to_string()))
}

async fn read_body_limited(body: Body, max_bytes: u64) -> std::result::Result<Vec<u8>, ApiError> {
    let mut out = Vec::new();
    let mut stream = body.into_data_stream();
    while let Some(next) = stream.next().await {
        let chunk = next.map_err(|e| ApiError::bad_request(format!("body read error: {e}")))?;
        if (out.len() as u64).saturating_add(chunk.len() as u64) > max_bytes {
            return Err(ApiError::payload_too_large(max_bytes));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn resolve_mime(header_mime: Option<&str>, filename: Option<&str>) -> String {
    let header_clean = header_mime.map(str::trim).filter(|s| !s.is_empty());
    if let Some(m) = header_clean {
        let base = m.split(';').next().unwrap_or("").trim().to_lowercase();
        if base != "application/octet-stream" {
            return m.to_owned();
        }
    }
    if let Some(name) = filename
        && let Some(guess) = mime_guess::from_path(name).first()
    {
        return guess.essence_str().to_owned();
    }
    header_clean
        .unwrap_or("application/octet-stream")
        .to_owned()
}

fn build_content_disposition(meta: &ItemMeta) -> String {
    let fallback = default_filename_for_mime(&meta.kind, &meta.mime);
    let safe = sanitize_filename(meta.filename.as_deref(), fallback);
    let escaped = safe.replace(['"', '\\'], "_");
    if meta.kind == "text" || meta.kind == "url" || meta.kind == "image" {
        format!("inline; filename=\"{escaped}\"")
    } else {
        format!("attachment; filename=\"{escaped}\"")
    }
}

async fn delete_item(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> std::result::Result<StatusCode, ApiError> {
    let store = state.store.clone();
    let deleted = tokio::task::spawn_blocking(move || store.delete_item(id))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?;
    if deleted {
        let _ = state.events_tx.send(SseMessage::Deleted { id });
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found("item not found"))
    }
}

async fn clear_items(
    State(state): State<Arc<AppState>>,
) -> std::result::Result<StatusCode, ApiError> {
    let store = state.store.clone();
    tokio::task::spawn_blocking(move || store.clear_all())
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?;
    let _ = state.events_tx.send(SseMessage::Cleared);
    Ok(StatusCode::NO_CONTENT)
}

async fn sse_events(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let rx = state.events_tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| async move {
        match msg {
            Ok(SseMessage::Item(item)) => {
                let data = serde_json::to_string(&item).ok()?;
                Some(Ok::<Event, Infallible>(
                    Event::default().event("item").data(data),
                ))
            }
            Ok(SseMessage::Deleted { id }) => Some(Ok(Event::default()
                .event("deleted")
                .data(json!({ "id": id }).to_string()))),
            Ok(SseMessage::Cleared) => Some(Ok(Event::default().event("cleared").data("{}"))),
            Err(_) => None,
        }
    });

    let sse = Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(25))
            .text("keepalive"),
    );

    (
        [
            (header::CACHE_CONTROL, "no-cache"),
            (header::HeaderName::from_static("x-accel-buffering"), "no"),
        ],
        sse,
    )
}
