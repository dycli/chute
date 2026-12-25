use crate::accounts::{AuthUser, OWNER_USER_ID, TailscaleWhoIs};
use crate::api_v3::v3_api_routes;
use crate::config::Config;
use crate::crypto::ChunkCipher;
use crate::drive::{CHUNK_SIZE, CommitInput, CommitOutcome, Space, normalize_drive_path};
use crate::public_share::{build_public_router, public_routes, stream_drive_node};
use crate::store::{
    InsertOutcome, ItemContentSource, ItemMeta, StageError, Store, default_filename_for_mime,
    sanitize_filename, unix_now,
};
use anyhow::{Context, Result};
use axum::body::Body;
use axum::extract::{
    DefaultBodyLimit, Extension, FromRequest, Multipart, Path, Query, Request, State,
};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use futures_util::StreamExt;
use percent_encoding::percent_decode_str;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::{broadcast, watch};
use tokio_stream::wrappers::BroadcastStream;
use tokio_util::io::ReaderStream;
use tracing::{info, warn};

const WEB_HTML: &str = include_str!("web.html");
const ICON_64_PNG: &[u8] = include_bytes!("../assets/icon-64.png");
const ICON_192_PNG: &[u8] = include_bytes!("../assets/icon-192.png");

#[derive(Debug, Clone)]
pub enum SseMessage {
    Item {
        owner_id: i64,
        item: ItemMeta,
    },
    Deleted {
        owner_id: i64,
        id: i64,
    },
    Cleared {
        owner_id: i64,
    },
    DriveChanged {
        space: String,
        rev: i64,
        path: String,
    },
    VaultChanged {
        vault_id: String,
        item_id: String,
        rev: i64,
    },
    ApprovalUpdated {
        user_id: i64,
        approval_id: String,
        status: String,
    },
    PresenceChanged {
        user_id: i64,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct OnlineDevice {
    pub device: String,
    pub connections: usize,
    pub last_seen: i64,
}

#[derive(Default)]
pub struct PresenceMap {
    inner: Mutex<HashMap<(i64, String), (usize, i64)>>,
}

impl PresenceMap {
    pub fn connect(&self, user_id: i64, device: &str) {
        let name = device.trim();
        if name.is_empty() || name == "unknown" {
            return;
        }
        let mut map = self.inner.lock().expect("presence mutex poisoned");
        let entry = map
            .entry((user_id, name.to_owned()))
            .or_insert((0, unix_now()));
        entry.0 += 1;
        entry.1 = unix_now();
    }

    pub fn disconnect(&self, user_id: i64, device: &str) {
        let name = device.trim();
        if name.is_empty() {
            return;
        }
        let mut map = self.inner.lock().expect("presence mutex poisoned");
        let key = (user_id, name.to_owned());
        if let Some(entry) = map.get_mut(&key) {
            entry.0 = entry.0.saturating_sub(1);
            entry.1 = unix_now();
            if entry.0 == 0 {
                map.remove(&key);
            }
        }
    }

    pub fn list_for_user(&self, user_id: i64) -> Vec<OnlineDevice> {
        let map = self.inner.lock().expect("presence mutex poisoned");
        let mut out: Vec<OnlineDevice> = map
            .iter()
            .filter(|((uid, _), (cnt, _))| *uid == user_id && *cnt > 0)
            .map(|((_, device), (cnt, ts))| OnlineDevice {
                device: device.clone(),
                connections: *cnt,
                last_seen: *ts,
            })
            .collect();
        out.sort_by(|a, b| a.device.cmp(&b.device));
        out
    }
}

struct PresenceGuard {
    presence: Arc<PresenceMap>,
    events_tx: broadcast::Sender<SseMessage>,
    user_id: i64,
    device: Option<String>,
}

impl Drop for PresenceGuard {
    fn drop(&mut self) {
        if let Some(dev) = &self.device {
            self.presence.disconnect(self.user_id, dev);
            let _ = self.events_tx.send(SseMessage::PresenceChanged {
                user_id: self.user_id,
            });
        }
    }
}

/// Sliding-window failed-authentication / password-guess rate limiter.
/// Bounded map prevents memory exhaustion under distributed probes.
#[derive(Default)]
pub struct AuthRateLimiter {
    buckets: Mutex<HashMap<String, Vec<std::time::Instant>>>,
}

impl AuthRateLimiter {
    const MAX_BUCKETS: usize = 4096;

    /// Returns `Some(retry_after_secs)` if `key` has reached `max_failures` within `window`.
    pub fn check_blocked(&self, key: &str, max_failures: usize, window: Duration) -> Option<u64> {
        let now = std::time::Instant::now();
        let mut map = self.buckets.lock().expect("rate limiter mutex poisoned");
        let entries = map.get_mut(key)?;
        entries.retain(|t| now.saturating_duration_since(*t) < window);
        if entries.is_empty() {
            map.remove(key);
            return None;
        }
        if entries.len() >= max_failures {
            let oldest = entries[0];
            let elapsed = now.saturating_duration_since(oldest);
            let remaining = window.saturating_sub(elapsed).as_secs().max(1);
            return Some(remaining);
        }
        None
    }

    pub fn record_failure(&self, key: &str, window: Duration) {
        let now = std::time::Instant::now();
        let mut map = self.buckets.lock().expect("rate limiter mutex poisoned");
        if !map.contains_key(key) && map.len() >= Self::MAX_BUCKETS {
            map.retain(|_, v| {
                v.retain(|t| now.saturating_duration_since(*t) < window);
                !v.is_empty()
            });
            if map.len() >= Self::MAX_BUCKETS {
                map.clear();
            }
        }
        let entries = map.entry(key.to_owned()).or_default();
        entries.retain(|t| now.saturating_duration_since(*t) < window);
        entries.push(now);
    }

    pub fn clear(&self, key: &str) {
        let mut map = self.buckets.lock().expect("rate limiter mutex poisoned");
        map.remove(key);
    }
}

pub fn client_ip_key(headers: &HeaderMap) -> String {
    if let Some(ip) = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return ip.to_owned();
    }
    if let Some(xff) = headers
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return xff.to_owned();
    }
    "local".to_owned()
}

pub struct AppState {
    pub store: Arc<Store>,
    pub token: String,
    pub max_bytes: u64,
    pub apk_path: Option<PathBuf>,
    pub public_url: Option<String>,
    pub events_tx: broadcast::Sender<SseMessage>,
    pub shutdown_tx: watch::Sender<bool>,
    pub presence: Arc<PresenceMap>,
    pub whois: Arc<TailscaleWhoIs>,
    pub rate_limiter: Arc<AuthRateLimiter>,
}

impl AppState {
    pub fn new(
        store: Arc<Store>,
        token: String,
        max_bytes: u64,
        apk_path: Option<PathBuf>,
    ) -> Arc<Self> {
        Self::new_with_public_url(store, token, max_bytes, apk_path, None)
    }

    pub fn new_with_public_url(
        store: Arc<Store>,
        token: String,
        max_bytes: u64,
        apk_path: Option<PathBuf>,
        public_url: Option<String>,
    ) -> Arc<Self> {
        Self::new_full(store, token, max_bytes, apk_path, public_url, None)
    }

    pub fn new_full(
        store: Arc<Store>,
        token: String,
        max_bytes: u64,
        apk_path: Option<PathBuf>,
        public_url: Option<String>,
        tailscale_socket: Option<PathBuf>,
    ) -> Arc<Self> {
        let (events_tx, _) = broadcast::channel(512);
        let (shutdown_tx, _) = watch::channel(false);
        Arc::new(Self {
            store,
            token,
            max_bytes,
            apk_path,
            public_url,
            events_tx,
            shutdown_tx,
            presence: Arc::new(PresenceMap::default()),
            whois: Arc::new(TailscaleWhoIs::new(tailscale_socket)),
            rate_limiter: Arc::new(AuthRateLimiter::default()),
        })
    }

    /// Subscribe to real-time in-process Drop, Sync, Crate, Vault, Approval, and Presence events.
    pub fn subscribe_events(&self) -> broadcast::Receiver<SseMessage> {
        self.events_tx.subscribe()
    }

    /// Signal all long-lived server streams (SSE) and listeners to shut down cleanly.
    pub fn trigger_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    /// Resolves once [`Self::trigger_shutdown`] has been called.
    pub async fn wait_for_shutdown(&self) {
        let mut rx = self.shutdown_tx.subscribe();
        let _ = rx.wait_for(|&stopped| stopped).await;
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
    target_device: Option<String>,
    target_user: Option<String>,
    filename: Option<String>,
    mime: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SseQuery {
    device: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MissingChunksReq {
    hashes: Vec<String>,
}

#[derive(Debug, Deserialize)]
struct DriveListQuery {
    prefix: Option<String>,
    recursive: Option<bool>,
    include_deleted: Option<bool>,
    q: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ChangesQuery {
    since_rev: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct DrivePathQuery {
    path: String,
    permanent: Option<bool>,
    inline: Option<bool>,
    device: Option<String>,
}

#[derive(Debug, Deserialize)]
struct DriveVersionContentQuery {
    path: String,
    rev: i64,
    inline: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct DriveVersionDiffQuery {
    path: String,
    from_rev: i64,
    to_rev: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct RestoreVersionReq {
    path: String,
    rev: i64,
    device: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SnapshotsQuery {
    prefix: Option<String>,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct CreateSnapshotReq {
    name: String,
    prefix: Option<String>,
    note: Option<String>,
    device: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RewindReq {
    prefix: Option<String>,
    target_rev: Option<i64>,
    target_ts: Option<i64>,
    dry_run: Option<bool>,
    device: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MkdirReq {
    path: String,
    device: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MoveReq {
    from_space: String,
    from_path: String,
    to_space: String,
    to_path: String,
    device: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RestoreReq {
    path: String,
    device: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PromoteReq {
    space: String,
    path: Option<String>,
    device: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreateShareReq {
    space: String,
    path: String,
    snapshot: Option<bool>,
    password: Option<String>,
    expires_in_secs: Option<i64>,
    max_downloads: Option<i64>,
    label: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreateUploadReq {
    space: String,
    target_dir: Option<String>,
    password: Option<String>,
    expires_in_secs: Option<i64>,
    max_bytes: Option<u64>,
    label: Option<String>,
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

    fn forbidden(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, msg)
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
        .route("/info", get(server_info))
        .route("/devices", get(list_devices))
        // Stream (Clipboard + AirDrop)
        .route("/items", get(list_items).delete(clear_items))
        .route(
            "/items",
            post(create_item).layer(DefaultBodyLimit::disable()),
        )
        .route("/items/{id}", get(get_item).delete(delete_item))
        .route("/items/{id}/content", get(get_item_content))
        .route("/items/{id}/promote", post(promote_item))
        // Content-addressed 4 MiB chunk store
        .route("/chunks/missing", post(chunks_missing))
        .route(
            "/chunks/{sha256}",
            get(get_chunk)
                .put(put_chunk)
                .layer(DefaultBodyLimit::max(5 * 1024 * 1024)),
        )
        // Unified Sync & Vault Drive API
        .route("/drive/{space}/list", get(drive_list))
        .route("/drive/{space}/changes", get(drive_changes))
        .route("/drive/{space}/commit", post(drive_commit))
        .route(
            "/drive/{space}/file",
            put(drive_upload_file).layer(DefaultBodyLimit::disable()),
        )
        .route("/drive/{space}/mkdir", post(drive_mkdir))
        .route("/drive/{space}/node", delete(drive_delete))
        .route("/drive/{space}/restore", post(drive_restore))
        .route("/drive/{space}/content", get(drive_content))
        .route("/drive/{space}/versions", get(drive_versions))
        .route(
            "/drive/{space}/versions/content",
            get(drive_version_content),
        )
        .route("/drive/{space}/versions/diff", get(drive_version_diff))
        .route(
            "/drive/{space}/versions/restore",
            post(drive_version_restore),
        )
        .route(
            "/drive/{space}/snapshots",
            get(drive_list_snapshots).post(drive_create_snapshot),
        )
        .route(
            "/drive/{space}/snapshots/{id}",
            delete(drive_delete_snapshot),
        )
        .route("/drive/{space}/rewind", post(drive_rewind))
        .route("/drive/move", post(drive_move))
        // Outbound share links & inbound file requests
        .route("/shares", get(list_shares).post(create_share))
        .route("/shares/{id}", delete(revoke_share))
        .route("/requests", get(list_requests).post(create_request))
        .route("/requests/{id}", delete(revoke_request))
        // Real-time SSE events + presence
        .route("/events", get(sse_events))
        // Accounts, tokens, shared spaces, zero-knowledge vault & JIT agent approvals
        .merge(v3_api_routes())
        .route_layer(middleware::from_fn_with_state(state.clone(), require_auth));

    Router::new()
        .route("/health", get(health))
        .route("/", get(index_html))
        .route("/favicon.png", get(favicon_png))
        .route("/icon.png", get(icon_png))
        .route("/chute.apk", get(serve_apk))
        .nest("/api", api)
        .merge(public_routes())
        .layer(middleware::from_fn(security_headers_middleware))
        .with_state(state)
}

async fn security_headers_middleware(req: Request, next: Next) -> Response {
    let path = req.uri().path().to_owned();
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers
        .entry(header::X_CONTENT_TYPE_OPTIONS)
        .or_insert(HeaderValue::from_static("nosniff"));
    headers
        .entry(header::X_FRAME_OPTIONS)
        .or_insert(HeaderValue::from_static("DENY"));
    headers
        .entry(header::REFERRER_POLICY)
        .or_insert(HeaderValue::from_static("no-referrer"));
    headers
        .entry(header::HeaderName::from_static("permissions-policy"))
        .or_insert(HeaderValue::from_static(
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
        ));
    if path == "/" {
        headers
            .entry(header::CONTENT_SECURITY_POLICY)
            .or_insert(HeaderValue::from_static(
                "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            ));
        headers
            .entry(header::CACHE_CONTROL)
            .or_insert(HeaderValue::from_static("no-cache"));
    } else if path.starts_with("/api/") {
        headers
            .entry(header::CACHE_CONTROL)
            .or_insert(HeaderValue::from_static("no-store"));
    }
    resp
}

pub async fn serve(config: &Config) -> Result<()> {
    let token = config.require_token()?.to_owned();
    let cipher = match config.encryption_key_file.as_deref() {
        Some(path) => {
            let c = ChunkCipher::load_or_create(path)?;
            info!(
                "chunk AES-256-GCM encryption at rest enabled ({})",
                path.display()
            );
            c
        }
        None => ChunkCipher::disabled(),
    };
    let store = Arc::new(Store::open_with_cipher(
        &config.data_dir,
        config.ttl_secs,
        config.blob_ttl_secs,
        cipher,
    )?);

    match store.prune_expired(unix_now()) {
        Ok(n) if n > 0 => info!("pruned {n} expired items on startup"),
        Ok(_) => {}
        Err(e) => warn!("startup TTL prune failed: {e:#}"),
    }
    if let Ok(n) = store.gc_drive_and_chunks(unix_now())
        && n > 0
    {
        info!("reclaimed {n} unreferenced chunks on startup");
    }

    if let Some(admin_ts) = config.admin_tailscale.as_deref() {
        store.bind_admin_tailscale(admin_ts)?;
        info!("bound admin Tailscale SSO login ({admin_ts}) to owner account");
    }

    let state = AppState::new_full(
        store.clone(),
        token,
        config.max_bytes,
        config.apk_path.clone(),
        config.public_url.clone(),
        config.tailscale_socket.clone(),
    );

    let prune_store = store.clone();
    let prune_handle = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(600));
        tick.tick().await;
        loop {
            tick.tick().await;
            let s = prune_store.clone();
            match tokio::task::spawn_blocking(move || {
                let now = unix_now();
                let a = s.prune_expired(now)?;
                let b = s.gc_drive_and_chunks(now)?;
                Ok::<(usize, usize), anyhow::Error>((a, b))
            })
            .await
            {
                Ok(Ok((a, b))) if a > 0 || b > 0 => {
                    info!("pruned {a} expired items and reclaimed {b} chunks")
                }
                Ok(Ok(_)) => {}
                Ok(Err(e)) => warn!("periodic prune failed: {e:#}"),
                Err(e) => warn!("periodic prune task panicked: {e}"),
            }
        }
    });

    let signal_state = state.clone();
    let signal_handle = tokio::spawn(async move {
        shutdown_signal().await;
        info!("shutdown signal received, draining connections");
        signal_state.trigger_shutdown();
    });

    // Optional strictly isolated public-share HTTP listener (serves ONLY /s/* and /u/*)
    let mut public_handle = if let Some(pub_addr) = config.public_listen.as_deref() {
        let pub_listener = tokio::net::TcpListener::bind(pub_addr)
            .await
            .with_context(|| format!("binding public share listener on {pub_addr}"))?;
        info!("chute public share door listening on {pub_addr} (/s/* and /u/* only)");
        let pub_app = build_public_router(state.clone());
        let pub_shutdown = state.clone();
        Some(tokio::spawn(async move {
            let _ = axum::serve(pub_listener, pub_app)
                .with_graceful_shutdown(async move {
                    pub_shutdown.wait_for_shutdown().await;
                })
                .await;
        }))
    } else {
        None
    };

    let app = build_router(state.clone());
    let listener = tokio::net::TcpListener::bind(&config.listen)
        .await
        .with_context(|| format!("binding HTTP listener on {}", config.listen))?;
    info!("chute server listening on {}", config.listen);

    let main_shutdown = state.clone();
    let mut main_handle = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                main_shutdown.wait_for_shutdown().await;
            })
            .await
            .context("HTTP server error")
    });

    const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
    let result = tokio::select! {
        res = &mut main_handle => match res {
            Ok(inner) => inner,
            Err(e) => Err(anyhow::anyhow!("HTTP server task panicked: {e}")),
        },
        _ = state.wait_for_shutdown() => {
            let main_res = match tokio::time::timeout(DRAIN_TIMEOUT, &mut main_handle).await {
                Ok(Ok(inner)) => inner,
                Ok(Err(e)) => Err(anyhow::anyhow!("HTTP server task panicked: {e}")),
                Err(_) => {
                    warn!("graceful drain exceeded {}s, forcing exit", DRAIN_TIMEOUT.as_secs());
                    main_handle.abort();
                    Ok(())
                }
            };
            if let Some(mut pub_h) = public_handle.take()
                && tokio::time::timeout(Duration::from_secs(1), &mut pub_h)
                    .await
                    .is_err()
            {
                pub_h.abort();
            }
            main_res
        }
    };

    signal_handle.abort();
    prune_handle.abort();
    if let Some(h) = public_handle {
        h.abort();
    }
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

async fn require_auth(
    State(state): State<Arc<AppState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let provided = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            let (scheme, rest) = v.split_once(' ')?;
            scheme.eq_ignore_ascii_case("bearer").then_some(rest.trim())
        })
        .map(str::to_owned);

    const API_AUTH_WINDOW: Duration = Duration::from_secs(300);
    const API_AUTH_MAX_FAILS: usize = 30;
    let auth_bucket = format!("api_auth:{}", client_ip_key(req.headers()));

    // 1. Bearer token (legacy admin CHUTE_TOKEN or per-user cht_* token).
    if let Some(tok) = provided.as_deref().filter(|s| !s.is_empty()) {
        if let Some(retry_after) =
            state
                .rate_limiter
                .check_blocked(&auth_bucket, API_AUTH_MAX_FAILS, API_AUTH_WINDOW)
        {
            return (
                StatusCode::TOO_MANY_REQUESTS,
                [(
                    header::RETRY_AFTER,
                    HeaderValue::from_str(&retry_after.to_string())
                        .unwrap_or_else(|_| HeaderValue::from_static("60")),
                )],
                Json(json!({ "error": "too many failed authentication attempts" })),
            )
                .into_response();
        }
        if token_matches(&state.token, tok) {
            state.rate_limiter.clear(&auth_bucket);
            let user = state.store.get_user(OWNER_USER_ID).ok().flatten();
            let auth = AuthUser {
                user_id: OWNER_USER_ID,
                handle: user
                    .as_ref()
                    .map(|u| u.handle.clone())
                    .unwrap_or_else(|| "owner".to_owned()),
                display_name: user
                    .as_ref()
                    .map(|u| u.display_name.clone())
                    .unwrap_or_else(|| "Owner".to_owned()),
                role: "admin".to_owned(),
                device_hint: None,
                auth_method: "admin_token".to_owned(),
            };
            req.extensions_mut().insert(auth);
            return next.run(req).await;
        }
        let store = state.store.clone();
        let tok_owned = tok.to_owned();
        if let Ok(Ok(Some(u))) =
            tokio::task::spawn_blocking(move || store.verify_user_token(&tok_owned)).await
        {
            state.rate_limiter.clear(&auth_bucket);
            let auth = AuthUser {
                user_id: u.id,
                handle: u.handle,
                display_name: u.display_name,
                role: u.role,
                device_hint: None,
                auth_method: "token".to_owned(),
            };
            req.extensions_mut().insert(auth);
            return next.run(req).await;
        }
        state
            .rate_limiter
            .record_failure(&auth_bucket, API_AUTH_WINDOW);
        return (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
            Json(json!({ "error": "unauthorized" })),
        )
            .into_response();
    }

    // 2. Zero-password Tailscale SSO via local tailscaled WhoIs on X-Real-IP (behind nginx).
    if state.whois.is_enabled()
        && let Some(client_ip) = req
            .headers()
            .get("x-real-ip")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        && let Some(peer) = state.whois.lookup_ip(client_ip).await
    {
        let store = state.store.clone();
        let login = peer.login_name.clone();
        if let Ok(Ok(Some(u))) =
            tokio::task::spawn_blocking(move || store.get_user_by_tailscale(&login)).await
        {
            let auth = AuthUser {
                user_id: u.id,
                handle: u.handle,
                display_name: u.display_name,
                role: u.role,
                device_hint: Some(peer.node_name),
                auth_method: "tailscale".to_owned(),
            };
            req.extensions_mut().insert(auth);
            return next.run(req).await;
        }
    }

    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Bearer")],
        Json(json!({ "error": "unauthorized" })),
    )
        .into_response()
}

fn resolve_user_space(
    state: &AppState,
    user_id: i64,
    raw: &str,
    require_write: bool,
) -> std::result::Result<Space, ApiError> {
    let resolved = state
        .store
        .resolve_space_for_user(user_id, raw)
        .map_err(|e| ApiError::forbidden(e.to_string()))?;
    if require_write && !resolved.can_write() {
        return Err(ApiError::forbidden(format!(
            "read-only access to space '{raw}'"
        )));
    }
    Space::parse(&resolved.storage_key).map_err(|e| ApiError::bad_request(e.to_string()))
}

async fn health() -> impl IntoResponse {
    Json(json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

async fn server_info(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    let latest_rev = state.store.latest_drive_rev().unwrap_or(0);
    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "chunk_size": CHUNK_SIZE,
        "encryption_at_rest": state.store.cipher().is_enabled(),
        "public_url": state.public_url,
        "latest_rev": latest_rev,
    }))
}

async fn list_devices(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
) -> impl IntoResponse {
    Json(json!({ "devices": state.presence.list_for_user(auth.user_id) }))
}

async fn index_html() -> Html<&'static str> {
    Html(WEB_HTML)
}

async fn favicon_png() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        ICON_64_PNG,
    )
}

async fn icon_png() -> impl IntoResponse {
    (
        [
            (header::CONTENT_TYPE, "image/png"),
            (header::CACHE_CONTROL, "public, max-age=86400"),
        ],
        ICON_192_PNG,
    )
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

// ============================================================================
// STREAM (CLIPBOARD + TARGETED AIRDROP)
// ============================================================================

async fn list_items(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Query(query): Query<ListQuery>,
) -> std::result::Result<Json<ListResponse>, ApiError> {
    let limit = query.limit.unwrap_or(50).clamp(1, 200);
    let store = state.store.clone();
    let uid = auth.user_id;
    let before = query.before;
    let q = query.q;
    let items = tokio::task::spawn_blocking(move || {
        store.list_items_for_user(uid, limit, before, q.as_deref())
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(ApiError::internal)?;
    Ok(Json(ListResponse { items }))
}

async fn get_item(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> std::result::Result<Json<ItemMeta>, ApiError> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let item = tokio::task::spawn_blocking(move || store.get_item_for_user(uid, id))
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
    Extension(auth): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> std::result::Result<Response, ApiError> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let content = tokio::task::spawn_blocking(move || store.get_item_content_for_user(uid, id))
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

async fn promote_item(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(req): Json<PromoteReq>,
) -> std::result::Result<Response, ApiError> {
    let space = resolve_user_space(&state, auth.user_id, &req.space, true)?;
    let store = state.store.clone();
    let uid = auth.user_id;
    let device = req.device.unwrap_or_else(|| "web".to_owned());
    let path = req.path;
    let node = tokio::task::spawn_blocking(move || {
        store.promote_stream_item_for_user(uid, id, space, path.as_deref(), &device)
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let _ = state.events_tx.send(SseMessage::DriveChanged {
        space: node.space.clone(),
        rev: node.rev,
        path: node.path.clone(),
    });
    Ok((StatusCode::CREATED, Json(node)).into_response())
}

async fn create_item(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    req: Request,
) -> std::result::Result<Response, ApiError> {
    let content_type = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream")
        .to_owned();
    let ct_lower = content_type.to_lowercase();

    let (owner_id, outcome) = if ct_lower.starts_with("application/json") {
        handle_json_upload(&state, &auth, req).await?
    } else if ct_lower.starts_with("multipart/form-data") {
        handle_multipart_upload(&state, &auth, req).await?
    } else {
        handle_raw_upload(&state, &auth, req, content_type).await?
    };

    Ok(finish_create(&state, owner_id, outcome))
}

fn finish_create(state: &AppState, owner_id: i64, outcome: InsertOutcome) -> Response {
    let status = if outcome.deduped {
        StatusCode::OK
    } else {
        let _ = state.events_tx.send(SseMessage::Item {
            owner_id,
            item: outcome.item.clone(),
        });
        StatusCode::CREATED
    };
    (status, Json(outcome.item)).into_response()
}

fn clean_opt_device(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty() && !s.eq_ignore_ascii_case("all"))
        .map(str::to_owned)
}

async fn handle_json_upload(
    state: &AppState,
    auth: &AuthUser,
    req: Request,
) -> std::result::Result<(i64, InsertOutcome), ApiError> {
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
    let (owner_id, target) = if let Some(handle) = input
        .target_user
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let u = state
            .store
            .get_user_by_handle(handle)
            .map_err(ApiError::internal)?
            .ok_or_else(|| ApiError::not_found(format!("target user '{handle}' not found")))?;
        // Cross-user drop lands in recipient's Drop inbox without hijacking their clipboard!
        let tag = Some(format!("from:{}", auth.handle));
        (u.id, tag)
    } else {
        (
            auth.user_id,
            clean_opt_device(input.target_device.as_deref()),
        )
    };
    let outcome = state
        .store
        .store_text_for_user(
            owner_id,
            input.text,
            input.kind.as_deref(),
            input.mime.as_deref(),
            input.filename.as_deref(),
            device,
            target,
        )
        .await
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok((owner_id, outcome))
}

async fn handle_multipart_upload(
    state: &Arc<AppState>,
    auth: &AuthUser,
    req: Request,
) -> std::result::Result<(i64, InsertOutcome), ApiError> {
    let mut multipart = Multipart::from_request(req, state)
        .await
        .map_err(|e| ApiError::bad_request(format!("invalid multipart request: {e}")))?;

    let mut source_device: Option<String> = None;
    let mut target_device: Option<String> = None;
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
            "target_device" => {
                let v = field
                    .text()
                    .await
                    .map_err(|e| ApiError::bad_request(format!("invalid target_device: {e}")))?;
                target_device = clean_opt_device(Some(&v));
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
    let owner_id = auth.user_id;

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
        let out = tokio::task::spawn_blocking(move || {
            store.store_staged_blob_for_user(
                owner_id,
                staged,
                &kind,
                mime,
                raw_filename,
                device,
                target_device,
            )
        })
        .await
        .map_err(ApiError::internal)?
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
        return Ok((owner_id, out));
    }

    if let Some(text) = text_field {
        let out = state
            .store
            .store_text_for_user(
                owner_id,
                text,
                explicit_kind.as_deref(),
                None,
                explicit_filename.as_deref(),
                device,
                target_device,
            )
            .await
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
        return Ok((owner_id, out));
    }

    Err(ApiError::bad_request(
        "multipart form must include a 'file' or 'text' field",
    ))
}

async fn handle_raw_upload(
    state: &Arc<AppState>,
    auth: &AuthUser,
    req: Request,
    content_type: String,
) -> std::result::Result<(i64, InsertOutcome), ApiError> {
    let owner_id = auth.user_id;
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
    let target_device =
        clean_opt_device(headers.get("x-chute-target").and_then(|v| v.to_str().ok()));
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
        let out = state
            .store
            .store_text_for_user(
                owner_id,
                text,
                explicit_kind.as_deref(),
                Some(&content_type),
                raw_filename.as_deref(),
                device,
                target_device,
            )
            .await
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
        return Ok((owner_id, out));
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
    let out = tokio::task::spawn_blocking(move || {
        store.store_staged_blob_for_user(
            owner_id,
            staged,
            &kind,
            mime,
            raw_filename,
            device,
            target_device,
        )
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok((owner_id, out))
}

// ============================================================================
// CONTENT-ADDRESSED 4 MiB CHUNK API
// ============================================================================

async fn chunks_missing(
    State(state): State<Arc<AppState>>,
    Json(req): Json<MissingChunksReq>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let store = state.store.clone();
    let hashes = req.hashes;
    let missing = tokio::task::spawn_blocking(move || store.find_missing_chunks(&hashes))
        .await
        .map_err(ApiError::internal)?
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(Json(json!({ "missing": missing })))
}

async fn put_chunk(
    State(state): State<Arc<AppState>>,
    Path(sha256): Path<String>,
    body: bytes::Bytes,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let store = state.store.clone();
    let bytes = body.to_vec();
    let stored = tokio::task::spawn_blocking(move || store.put_chunk(&sha256, &bytes))
        .await
        .map_err(ApiError::internal)?
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(Json(json!({ "sha256": stored })))
}

async fn get_chunk(
    State(state): State<Arc<AppState>>,
    Path(sha256): Path<String>,
) -> std::result::Result<Response, ApiError> {
    let store = state.store.clone();
    let chunk = tokio::task::spawn_blocking(move || store.get_chunk(&sha256))
        .await
        .map_err(ApiError::internal)?
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    match chunk {
        Some(bytes) => {
            let mut hdrs = HeaderMap::new();
            hdrs.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            if let Ok(len) = HeaderValue::from_str(&bytes.len().to_string()) {
                hdrs.insert(header::CONTENT_LENGTH, len);
            }
            Ok((StatusCode::OK, hdrs, Body::from(bytes)).into_response())
        }
        None => Err(ApiError::not_found("chunk not found")),
    }
}

// ============================================================================
// UNIFIED SYNC & VAULT DRIVE API
// ============================================================================

async fn drive_list(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(space_raw): Path<String>,
    Query(q): Query<DriveListQuery>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let space = resolve_user_space(&state, auth.user_id, &space_raw, false)?;
    let space_out = space.as_str().to_owned();
    let store = state.store.clone();
    let prefix = q.prefix.unwrap_or_default();
    let recursive = q.recursive.unwrap_or(false);
    let include_deleted = q.include_deleted.unwrap_or(false);
    let query_str = q.q;
    let (nodes, latest_rev) = tokio::task::spawn_blocking(move || {
        let nodes = store.list_drive_nodes(
            space,
            &prefix,
            recursive,
            include_deleted,
            query_str.as_deref(),
        )?;
        let rev = store.latest_drive_rev()?;
        Ok::<_, anyhow::Error>((nodes, rev))
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(Json(json!({
        "space": space_out,
        "latest_rev": latest_rev,
        "nodes": nodes,
    })))
}

async fn drive_changes(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(space_raw): Path<String>,
    Query(q): Query<ChangesQuery>,
) -> std::result::Result<Json<crate::drive::ChangesFeed>, ApiError> {
    let space = resolve_user_space(&state, auth.user_id, &space_raw, false)?;
    let store = state.store.clone();
    let since = q.since_rev.unwrap_or(0);
    let feed = tokio::task::spawn_blocking(move || store.list_drive_changes(space, since))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?;
    Ok(Json(feed))
}

async fn drive_commit(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(space_raw): Path<String>,
    Json(input): Json<CommitInput>,
) -> std::result::Result<Response, ApiError> {
    let space = resolve_user_space(&state, auth.user_id, &space_raw, true)?;
    let store = state.store.clone();
    let outcome = tokio::task::spawn_blocking(move || store.commit_drive_node(space, input))
        .await
        .map_err(ApiError::internal)?
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    match outcome {
        CommitOutcome::Committed(node) => {
            let _ = state.events_tx.send(SseMessage::DriveChanged {
                space: node.space.clone(),
                rev: node.rev,
                path: node.path.clone(),
            });
            Ok((StatusCode::OK, Json(node)).into_response())
        }
        CommitOutcome::Conflict(server_node) => Ok((
            StatusCode::CONFLICT,
            Json(json!({ "error": "conflict", "server_node": server_node })),
        )
            .into_response()),
    }
}

/// Streaming direct file upload into Sync, Vault, or Shared space: reads incoming stream in 4 MiB chunks,
/// encrypts and deduplicates each chunk, and commits atomically (zero full-file RAM buffering!).
async fn drive_upload_file(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(space_raw): Path<String>,
    Query(q): Query<DrivePathQuery>,
    headers: HeaderMap,
    body: Body,
) -> std::result::Result<Response, ApiError> {
    let space = resolve_user_space(&state, auth.user_id, &space_raw, true)?;
    let norm_path =
        normalize_drive_path(&q.path).map_err(|e| ApiError::bad_request(e.to_string()))?;
    let device = q
        .device
        .or_else(|| {
            headers
                .get("x-chute-device")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "unknown".to_owned());
    let mime = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|m| resolve_mime(Some(m), Some(&norm_path)));

    use sha2::{Digest, Sha256};
    let mut full_hasher = Sha256::new();
    let mut chunk_buf: Vec<u8> = Vec::with_capacity(CHUNK_SIZE);
    let mut chunk_hashes: Vec<String> = Vec::new();
    let mut total_size: u64 = 0;

    let mut stream = body.into_data_stream();
    while let Some(next) = stream.next().await {
        let data = next.map_err(|e| ApiError::bad_request(format!("upload stream error: {e}")))?;
        full_hasher.update(&data);
        total_size += data.len() as u64;

        let mut slice = &data[..];
        while !slice.is_empty() {
            let take = (CHUNK_SIZE - chunk_buf.len()).min(slice.len());
            chunk_buf.extend_from_slice(&slice[..take]);
            slice = &slice[take..];
            if chunk_buf.len() == CHUNK_SIZE {
                let flushed = std::mem::replace(&mut chunk_buf, Vec::with_capacity(CHUNK_SIZE));
                let h = crate::store::sha256_hex(&flushed);
                let store = state.store.clone();
                let h_cl = h.clone();
                tokio::task::spawn_blocking(move || store.put_chunk(&h_cl, &flushed))
                    .await
                    .map_err(ApiError::internal)?
                    .map_err(ApiError::internal)?;
                chunk_hashes.push(h);
            }
        }
    }
    if !chunk_buf.is_empty() {
        let h = crate::store::sha256_hex(&chunk_buf);
        let store = state.store.clone();
        let h_cl = h.clone();
        tokio::task::spawn_blocking(move || store.put_chunk(&h_cl, &chunk_buf))
            .await
            .map_err(ApiError::internal)?
            .map_err(ApiError::internal)?;
        chunk_hashes.push(h);
    }

    let file_sha = hex::encode(full_hasher.finalize());
    let store = state.store.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        store.commit_drive_node(
            space,
            CommitInput {
                path: norm_path,
                kind: "file".to_owned(),
                mime,
                size: total_size,
                sha256: file_sha,
                chunk_hashes,
                expected_rev: None,
                device,
            },
        )
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let (CommitOutcome::Committed(node) | CommitOutcome::Conflict(node)) = outcome;
    let _ = state.events_tx.send(SseMessage::DriveChanged {
        space: node.space.clone(),
        rev: node.rev,
        path: node.path.clone(),
    });
    Ok((StatusCode::CREATED, Json(node)).into_response())
}

async fn drive_mkdir(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(space_raw): Path<String>,
    Json(req): Json<MkdirReq>,
) -> std::result::Result<Response, ApiError> {
    let space = resolve_user_space(&state, auth.user_id, &space_raw, true)?;
    let store = state.store.clone();
    let device = req.device.unwrap_or_else(|| "web".to_owned());
    let outcome = tokio::task::spawn_blocking(move || {
        store.commit_drive_node(
            space,
            CommitInput {
                path: req.path,
                kind: "dir".to_owned(),
                mime: None,
                size: 0,
                sha256: String::new(),
                chunk_hashes: Vec::new(),
                expected_rev: None,
                device,
            },
        )
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let (CommitOutcome::Committed(node) | CommitOutcome::Conflict(node)) = outcome;
    let _ = state.events_tx.send(SseMessage::DriveChanged {
        space: node.space.clone(),
        rev: node.rev,
        path: node.path.clone(),
    });
    Ok((StatusCode::CREATED, Json(node)).into_response())
}

async fn drive_move(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<MoveReq>,
) -> std::result::Result<Json<crate::drive::DriveNode>, ApiError> {
    let from_space = resolve_user_space(&state, auth.user_id, &req.from_space, true)?;
    let to_space = resolve_user_space(&state, auth.user_id, &req.to_space, true)?;
    let from_space_str = from_space.as_str().to_owned();
    let store = state.store.clone();
    let device = req.device.unwrap_or_else(|| "web".to_owned());
    let from_path = req.from_path;
    let from_path_ev = from_path.clone();
    let to_path = req.to_path;
    let node = tokio::task::spawn_blocking(move || {
        store.move_drive_node(from_space, &from_path, to_space, &to_path, &device)
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let _ = state.events_tx.send(SseMessage::DriveChanged {
        space: from_space_str,
        rev: node.rev,
        path: from_path_ev,
    });
    let _ = state.events_tx.send(SseMessage::DriveChanged {
        space: node.space.clone(),
        rev: node.rev,
        path: node.path.clone(),
    });
    Ok(Json(node))
}

async fn drive_delete(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(space_raw): Path<String>,
    Query(q): Query<DrivePathQuery>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let space = resolve_user_space(&state, auth.user_id, &space_raw, true)?;
    let space_str = space.as_str().to_owned();
    let store = state.store.clone();
    let path = q.path.clone();
    let device = q.device.unwrap_or_else(|| "web".to_owned());
    let permanent = q.permanent.unwrap_or(false);
    let (count, rev) = tokio::task::spawn_blocking(move || {
        let count = store.delete_drive_node(space, &path, &device, permanent)?;
        let rev = store.latest_drive_rev()?;
        Ok::<_, anyhow::Error>((count, rev))
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;

    if count > 0 {
        let _ = state.events_tx.send(SseMessage::DriveChanged {
            space: space_str,
            rev,
            path: q.path,
        });
    }
    Ok(Json(json!({ "deleted": count, "rev": rev })))
}

async fn drive_restore(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(space_raw): Path<String>,
    Json(req): Json<RestoreReq>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let space = resolve_user_space(&state, auth.user_id, &space_raw, true)?;
    let space_str = space.as_str().to_owned();
    let store = state.store.clone();
    let path = req.path.clone();
    let device = req.device.unwrap_or_else(|| "web".to_owned());
    let (restored, rev) = tokio::task::spawn_blocking(move || {
        let ok = store.restore_drive_node(space, &path, &device)?;
        let rev = store.latest_drive_rev()?;
        Ok::<_, anyhow::Error>((ok, rev))
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    if restored {
        let _ = state.events_tx.send(SseMessage::DriveChanged {
            space: space_str,
            rev,
            path: req.path,
        });
    }
    Ok(Json(json!({ "restored": restored, "rev": rev })))
}

async fn drive_content(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(space_raw): Path<String>,
    Query(q): Query<DrivePathQuery>,
    headers: HeaderMap,
) -> std::result::Result<Response, ApiError> {
    let space = resolve_user_space(&state, auth.user_id, &space_raw, false)?;
    let store = state.store.clone();
    let path = q.path;
    let node = tokio::task::spawn_blocking(move || store.get_drive_node(space, &path, false))
        .await
        .map_err(ApiError::internal)?
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let Some(node) = node else {
        return Err(ApiError::not_found("file not found"));
    };
    if node.kind != "file" {
        return Err(ApiError::bad_request(
            "cannot download a directory directly",
        ));
    }
    Ok(stream_drive_node(state, node, q.inline.unwrap_or(false), &headers).await)
}

async fn drive_versions(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(space_raw): Path<String>,
    Query(q): Query<DrivePathQuery>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let space = resolve_user_space(&state, auth.user_id, &space_raw, false)?;
    let store = state.store.clone();
    let path = q.path.clone();
    let (current, versions) = tokio::task::spawn_blocking(move || {
        let current = store.get_drive_node(space.clone(), &path, true)?;
        let versions = store.list_drive_versions(space, &path)?;
        Ok::<_, anyhow::Error>((current, versions))
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(Json(json!({ "current": current, "versions": versions })))
}

async fn drive_version_content(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(space_raw): Path<String>,
    Query(q): Query<DriveVersionContentQuery>,
    headers: HeaderMap,
) -> std::result::Result<Response, ApiError> {
    let space = resolve_user_space(&state, auth.user_id, &space_raw, false)?;
    let store = state.store.clone();
    let path = q.path.clone();
    let rev = q.rev;
    let ver = tokio::task::spawn_blocking(move || store.get_drive_version(space, &path, rev))
        .await
        .map_err(ApiError::internal)?
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let Some(v) = ver else {
        return Err(ApiError::not_found("version not found"));
    };
    let node = crate::drive::DriveNode {
        space: v.space,
        path: v.path,
        kind: "file".to_owned(),
        size: v.size,
        mime: if v.mime.is_empty() {
            "application/octet-stream".to_owned()
        } else {
            v.mime
        },
        sha256: v.sha256,
        chunk_hashes: v.chunk_hashes,
        rev: v.rev,
        updated_at: v.updated_at,
        updated_by: v.updated_by,
        deleted_at: None,
    };
    Ok(stream_drive_node(state, node, q.inline.unwrap_or(false), &headers).await)
}

async fn drive_version_diff(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(space_raw): Path<String>,
    Query(q): Query<DriveVersionDiffQuery>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let space = resolve_user_space(&state, auth.user_id, &space_raw, false)?;
    let store = state.store.clone();
    let diff = tokio::task::spawn_blocking(move || {
        store.diff_drive_versions(space, &q.path, q.from_rev, q.to_rev)
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(Json(json!(diff)))
}

async fn drive_version_restore(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(space_raw): Path<String>,
    Json(req): Json<RestoreVersionReq>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let space = resolve_user_space(&state, auth.user_id, &space_raw, true)?;
    let space_str = space.as_str().to_owned();
    let store = state.store.clone();
    let path = req.path.clone();
    let rev = req.rev;
    let device = req.device.unwrap_or_else(|| "web".to_owned());
    let node = tokio::task::spawn_blocking(move || {
        store.restore_drive_version(space, &path, rev, &device)
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    let _ = state.events_tx.send(SseMessage::DriveChanged {
        space: space_str,
        rev: node.rev,
        path: node.path.clone(),
    });
    Ok(Json(json!({ "status": "restored", "node": node })))
}

async fn drive_list_snapshots(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(space_raw): Path<String>,
    Query(q): Query<SnapshotsQuery>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let space = resolve_user_space(&state, auth.user_id, &space_raw, false)?;
    let store = state.store.clone();
    let prefix = q.prefix.clone();
    let limit = q.limit.unwrap_or(25);
    let (snapshots, timeline, latest_rev) = tokio::task::spawn_blocking(move || {
        let snapshots = store.list_drive_snapshots(space.clone(), prefix.as_deref())?;
        let timeline = store.list_drive_timeline(space, prefix.as_deref(), limit)?;
        let latest_rev = store.latest_drive_rev()?;
        Ok::<_, anyhow::Error>((snapshots, timeline, latest_rev))
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(Json(json!({
        "latest_rev": latest_rev,
        "snapshots": snapshots,
        "timeline": timeline
    })))
}

async fn drive_create_snapshot(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(space_raw): Path<String>,
    Json(req): Json<CreateSnapshotReq>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let space = resolve_user_space(&state, auth.user_id, &space_raw, true)?;
    let store = state.store.clone();
    let prefix = req.prefix.unwrap_or_default();
    let note = req.note.unwrap_or_default();
    let device = req.device.unwrap_or_else(|| "web".to_owned());
    let snap = tokio::task::spawn_blocking(move || {
        store.create_drive_snapshot(space, &prefix, &req.name, &note, &device)
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(Json(json!({ "snapshot": snap })))
}

async fn drive_delete_snapshot(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path((space_raw, id)): Path<(String, i64)>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let space = resolve_user_space(&state, auth.user_id, &space_raw, true)?;
    let store = state.store.clone();
    let deleted = tokio::task::spawn_blocking(move || store.delete_drive_snapshot(space, id))
        .await
        .map_err(ApiError::internal)?
        .map_err(|e| ApiError::bad_request(e.to_string()))?;
    Ok(Json(json!({ "deleted": deleted })))
}

async fn drive_rewind(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(space_raw): Path<String>,
    Json(req): Json<RewindReq>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let dry_run = req.dry_run.unwrap_or(true);
    let space = resolve_user_space(&state, auth.user_id, &space_raw, !dry_run)?;
    let space_str = space.as_str().to_owned();
    let store = state.store.clone();
    let prefix = req.prefix.clone();
    let device = req.device.unwrap_or_else(|| "web".to_owned());
    let res = tokio::task::spawn_blocking(move || {
        store.rewind_drive(
            space,
            prefix.as_deref(),
            req.target_rev,
            req.target_ts,
            dry_run,
            &device,
        )
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;

    if !res.dry_run && (!res.actions.is_empty()) {
        let _ = state.events_tx.send(SseMessage::DriveChanged {
            space: space_str,
            rev: res.applied_rev,
            path: res.prefix.clone(),
        });
    }
    Ok(Json(json!(res)))
}

// ============================================================================
// SHARES & FILE REQUEST MANAGEMENT API
// ============================================================================

async fn list_shares(
    State(state): State<Arc<AppState>>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let store = state.store.clone();
    let shares = tokio::task::spawn_blocking(move || store.list_shares())
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?;
    Ok(Json(
        json!({ "shares": shares, "public_url": state.public_url }),
    ))
}

async fn create_share(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<CreateShareReq>,
) -> std::result::Result<Response, ApiError> {
    let space = resolve_user_space(&state, auth.user_id, &req.space, false)?;
    let store = state.store.clone();
    let share = tokio::task::spawn_blocking(move || {
        store.create_share(
            space,
            &req.path,
            req.snapshot.unwrap_or(false),
            req.password.as_deref(),
            req.expires_in_secs,
            req.max_downloads,
            req.label.as_deref(),
        )
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let url = state
        .public_url
        .as_deref()
        .map(|b| format!("{b}/s/{}", share.token))
        .unwrap_or_else(|| format!("/s/{}", share.token));
    Ok((
        StatusCode::CREATED,
        Json(json!({ "share": share, "url": url })),
    )
        .into_response())
}

async fn revoke_share(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> std::result::Result<StatusCode, ApiError> {
    let store = state.store.clone();
    let ok = tokio::task::spawn_blocking(move || store.revoke_share(id))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?;
    if ok {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found("share not found"))
    }
}

async fn list_requests(
    State(state): State<Arc<AppState>>,
) -> std::result::Result<Json<serde_json::Value>, ApiError> {
    let store = state.store.clone();
    let requests = tokio::task::spawn_blocking(move || store.list_upload_requests())
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?;
    Ok(Json(
        json!({ "requests": requests, "public_url": state.public_url }),
    ))
}

async fn create_request(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<CreateUploadReq>,
) -> std::result::Result<Response, ApiError> {
    let space = resolve_user_space(&state, auth.user_id, &req.space, true)?;
    let store = state.store.clone();
    let target_dir = req.target_dir.unwrap_or_default();
    let record = tokio::task::spawn_blocking(move || {
        store.create_upload_request(
            space,
            &target_dir,
            req.password.as_deref(),
            req.expires_in_secs,
            req.max_bytes,
            req.label.as_deref(),
        )
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let url = state
        .public_url
        .as_deref()
        .map(|b| format!("{b}/u/{}", record.token))
        .unwrap_or_else(|| format!("/u/{}", record.token));
    Ok((
        StatusCode::CREATED,
        Json(json!({ "request": record, "url": url })),
    )
        .into_response())
}

async fn revoke_request(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> std::result::Result<StatusCode, ApiError> {
    let store = state.store.clone();
    let ok = tokio::task::spawn_blocking(move || store.revoke_upload_request(id))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?;
    if ok {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found("upload request not found"))
    }
}

// ============================================================================
// HELPERS & SSE STREAM
// ============================================================================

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
    Extension(auth): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> std::result::Result<StatusCode, ApiError> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let deleted = tokio::task::spawn_blocking(move || store.delete_item_for_user(uid, id))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?;
    if deleted {
        let _ = state
            .events_tx
            .send(SseMessage::Deleted { owner_id: uid, id });
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(ApiError::not_found("item not found"))
    }
}

async fn clear_items(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
) -> std::result::Result<StatusCode, ApiError> {
    let store = state.store.clone();
    let uid = auth.user_id;
    tokio::task::spawn_blocking(move || store.clear_all_for_user(uid))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)?;
    let _ = state.events_tx.send(SseMessage::Cleared { owner_id: uid });
    Ok(StatusCode::NO_CONTENT)
}

async fn sse_events(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Query(q): Query<SseQuery>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let uid = auth.user_id;
    let dev = q
        .device
        .or_else(|| {
            headers
                .get("x-chute-device")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
        })
        .or(auth.device_hint)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    if let Some(d) = &dev {
        state.presence.connect(uid, d);
        let _ = state
            .events_tx
            .send(SseMessage::PresenceChanged { user_id: uid });
    }

    let guard = Arc::new(PresenceGuard {
        presence: state.presence.clone(),
        events_tx: state.events_tx.clone(),
        user_id: uid,
        device: dev,
    });

    let rx = state.events_tx.subscribe();
    let shutdown_state = state.clone();
    let stream = BroadcastStream::new(rx)
        .filter_map(move |msg| {
            let _keep_alive_guard = guard.clone();
            async move {
                match msg {
                    Ok(SseMessage::Item { owner_id, item }) if owner_id == uid => {
                        let data = serde_json::to_string(&item).ok()?;
                        Some(Ok::<Event, Infallible>(
                            Event::default().event("item").data(data),
                        ))
                    }
                    Ok(SseMessage::Deleted { owner_id, id }) if owner_id == uid => {
                        Some(Ok(Event::default()
                            .event("deleted")
                            .data(json!({ "id": id }).to_string())))
                    }
                    Ok(SseMessage::Cleared { owner_id }) if owner_id == uid => {
                        Some(Ok(Event::default().event("cleared").data("{}")))
                    }
                    Ok(SseMessage::DriveChanged { space, rev, path }) => Some(Ok(Event::default()
                        .event("drive")
                        .data(json!({ "space": space, "rev": rev, "path": path }).to_string()))),
                    Ok(SseMessage::VaultChanged {
                        vault_id,
                        item_id,
                        rev,
                    }) => Some(Ok(Event::default().event("vault").data(
                        json!({ "vault_id": vault_id, "item_id": item_id, "rev": rev }).to_string(),
                    ))),
                    Ok(SseMessage::ApprovalUpdated {
                        user_id,
                        approval_id,
                        status,
                    }) if user_id == uid => Some(Ok(Event::default()
                        .event("approval")
                        .data(json!({ "id": approval_id, "status": status }).to_string()))),
                    Ok(SseMessage::PresenceChanged { user_id }) if user_id == uid => {
                        Some(Ok(Event::default().event("presence").data("{}")))
                    }
                    _ => None,
                }
            }
        })
        .take_until(Box::pin(async move {
            shutdown_state.wait_for_shutdown().await;
        }));

    let sse = Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(45))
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
