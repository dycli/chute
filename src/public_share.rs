use crate::drive::{
    CommitInput, CommitOutcome, DriveNode, ShareRecord, Space, is_safe_inline_mime,
    normalize_drive_path,
};
use crate::server::{AppState, SseMessage, client_ip_key};
use crate::store::{format_bytes, sanitize_filename, sha256_hex};
use axum::Form;
use axum::Json;
use axum::Router;
use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde::Deserialize;
use serde_json::json;
use std::io::{Cursor, Write};
use std::sync::Arc;
use std::time::Duration;
use zip::write::SimpleFileOptions;

const SHARE_PW_WINDOW: Duration = Duration::from_secs(300);
const SHARE_PW_MAX_FAILS: usize = 10;
const SHARE_COOKIE_NAME: &str = "chute_sp";
const UPLOAD_COOKIE_NAME: &str = "chute_up";

#[derive(Debug, Deserialize)]
struct PasswordForm {
    p: String,
}

/// Unbound routes for `/s/*` (outbound share links) and `/u/*` (inbound blind file requests),
/// suitable for merging into a host Axum router.
pub fn public_routes() -> Router<Arc<AppState>> {
    Router::new()
        .route("/s/{token}", get(share_page).post(share_unlock_post))
        .route("/s/{token}/download", get(share_download))
        .route("/s/{token}/zip", get(share_zip))
        .route(
            "/u/{token}",
            get(upload_request_page).post(upload_unlock_post),
        )
        .route(
            "/u/{token}/chunk/{sha256}",
            post(upload_request_chunk).layer(DefaultBodyLimit::max(5 * 1024 * 1024)),
        )
        .route("/u/{token}/commit", post(upload_request_commit))
}

/// Builds the strictly isolated public router serving ONLY `/s/*` (outbound share links)
/// and `/u/*` (inbound blind file requests). Every other route returns 404.
pub fn build_public_router(state: Arc<AppState>) -> Router {
    public_routes()
        .fallback(|| async { (StatusCode::NOT_FOUND, "not found") })
        .with_state(state)
}

#[derive(Debug, Deserialize)]
struct ShareQuery {
    p: Option<String>,
    file: Option<String>,
    inline: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct UploadCommitBody {
    filename: String,
    mime: Option<String>,
    size: u64,
    sha256: String,
    chunk_hashes: Vec<String>,
    password: Option<String>,
}

fn security_headers() -> HeaderMap {
    let mut h = HeaderMap::new();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'",
        ),
    );
    h
}

fn html_response(status: StatusCode, body: String) -> Response {
    (status, security_headers(), Html(body)).into_response()
}

fn esc_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn extract_cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let (k, v) = part.trim().split_once('=')?;
        if k.trim() == name {
            let decoded = percent_decode_str(v.trim()).decode_utf8().ok()?;
            if !decoded.is_empty() {
                return Some(decoded.into_owned());
            }
        }
    }
    None
}

/// Extracts password from `X-Chute-Password` header, HttpOnly unlock cookie, or legacy `?p=` query.
/// Returns `(password, came_from_query)` so browser links avoid repeating `?p=` when cookie-authenticated.
fn extract_password_with_source(
    headers: &HeaderMap,
    cookie_name: &str,
    query_p: Option<&str>,
) -> (Option<String>, bool) {
    if let Some(h) = headers
        .get("x-chute-password")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return (Some(h.to_owned()), false);
    }
    if let Some(c) = extract_cookie(headers, cookie_name) {
        return (Some(c), false);
    }
    if let Some(p) = query_p.filter(|s| !s.is_empty()) {
        return (Some(p.to_owned()), true);
    }
    (None, false)
}

fn rate_limited_response(retry_after: u64) -> Response {
    let mut hdrs = security_headers();
    if let Ok(v) = HeaderValue::from_str(&retry_after.to_string()) {
        hdrs.insert(header::RETRY_AFTER, v);
    }
    (
        StatusCode::TOO_MANY_REQUESTS,
        hdrs,
        "too many password attempts — please try again shortly",
    )
        .into_response()
}

fn build_unlock_cookie(
    cookie_name: &str,
    path_prefix: &str,
    token: &str,
    pw: &str,
) -> Option<HeaderValue> {
    let enc_pw = utf8_percent_encode(pw, NON_ALPHANUMERIC);
    let enc_tok = utf8_percent_encode(token, NON_ALPHANUMERIC);
    HeaderValue::from_str(&format!(
        "{cookie_name}={enc_pw}; Path={path_prefix}/{enc_tok}; HttpOnly; SameSite=Strict; Max-Age=43200"
    ))
    .ok()
}

fn resolve_share_node(
    state: &AppState,
    share: &ShareRecord,
) -> Result<Option<DriveNode>, StatusCode> {
    let space = Space::parse(&share.space).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if let (Some(snap_sha), Some(snap_chunks), Some(snap_size)) = (
        share.snapshot_sha256.as_ref(),
        share.snapshot_chunks.as_ref(),
        share.snapshot_size,
    ) {
        let mime = mime_guess::from_path(&share.path)
            .first_or_octet_stream()
            .essence_str()
            .to_owned();
        return Ok(Some(DriveNode {
            space: share.space.clone(),
            path: share.path.clone(),
            kind: "file".to_owned(),
            size: snap_size,
            mime,
            sha256: snap_sha.clone(),
            chunk_hashes: snap_chunks.clone(),
            rev: 0,
            updated_at: share.created_at,
            updated_by: String::new(),
            deleted_at: None,
        }));
    }
    state
        .store
        .get_drive_node(space, &share.path, false)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

fn password_gate_html(title: &str, wrong: bool) -> String {
    let err = if wrong {
        r#"<div class="err">Incorrect password.</div>"#
    } else {
        ""
    };
    format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>
body{{margin:0;background:#0d1117;color:#e6edf3;font:15px/1.45 system-ui,-apple-system,sans-serif;display:grid;place-items:center;min-height:100vh;padding:20px}}
.card{{width:100%;max-width:380px;background:#161b22;border:1px solid #30363d;border-radius:12px;padding:22px}}
h1{{margin:0 0 8px;font-size:1.1rem}}p{{margin:0 0 14px;color:#8b949e;font-size:.9rem}}
input{{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:8px;border:1px solid #30363d;background:#0d1117;color:#e6edf3;font:inherit;margin-bottom:10px}}
button{{width:100%;padding:10px;border-radius:8px;border:0;background:#4493f8;color:#0d1117;font-weight:600;font:inherit;cursor:pointer}}
.err{{background:rgba(248,81,73,.14);color:#f85149;padding:8px 10px;border-radius:8px;margin-bottom:10px;font-size:.88rem}}
</style></head><body><div class="card"><h1>{title}</h1><p>Enter the password to continue.</p>{err}
<form method="POST"><input type="password" name="p" placeholder="Password" required autofocus><button type="submit">Unlock</button></form>
</div></body></html>"#,
        title = esc_html(title)
    )
}

async fn share_page(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
    Query(q): Query<ShareQuery>,
    headers: HeaderMap,
) -> Response {
    let store = state.store.clone();
    let tok = token.clone();
    let Ok(Ok(Some(share))) =
        tokio::task::spawn_blocking(move || store.get_active_share(&tok)).await
    else {
        return html_response(
            StatusCode::NOT_FOUND,
            "<!doctype html><body style='background:#0d1117;color:#8b949e;font:15px system-ui;display:grid;place-items:center;height:100vh;margin:0'>Link expired or not found.</body>".to_owned(),
        );
    };

    let bucket = format!("share_pw:{}:{}", client_ip_key(&headers), token);
    let (pw, from_query) =
        extract_password_with_source(&headers, SHARE_COOKIE_NAME, q.p.as_deref());
    if pw.is_some()
        && let Some(retry) =
            state
                .rate_limiter
                .check_blocked(&bucket, SHARE_PW_MAX_FAILS, SHARE_PW_WINDOW)
    {
        return rate_limited_response(retry);
    }
    if !state.store.verify_share_password(&share, pw.as_deref()) {
        if pw.is_some() {
            state.rate_limiter.record_failure(&bucket, SHARE_PW_WINDOW);
        }
        return html_response(
            StatusCode::UNAUTHORIZED,
            password_gate_html(
                share.label.as_deref().unwrap_or("Shared via Chute"),
                pw.is_some(),
            ),
        );
    }
    if pw.is_some() {
        state.rate_limiter.clear(&bucket);
    }

    let st = state.clone();
    let sh = share.clone();
    let Ok(Ok(Some(node))) =
        tokio::task::spawn_blocking(move || resolve_share_node(&st, &sh)).await
    else {
        return html_response(
            StatusCode::NOT_FOUND,
            "<!doctype html><body style='background:#0d1117;color:#8b949e;font:15px system-ui;display:grid;place-items:center;height:100vh;margin:0'>Shared file no longer exists.</body>".to_owned(),
        );
    };

    let pw_qs = if from_query {
        pw.as_deref()
            .map(|p| format!("&p={}", utf8_percent_encode(p, NON_ALPHANUMERIC)))
            .unwrap_or_default()
    } else {
        String::new()
    };
    let name = node.path.rsplit('/').next().unwrap_or(&node.path);
    let title = share.label.as_deref().unwrap_or(name);

    if node.kind == "dir" {
        let store = state.store.clone();
        let space = Space::parse(&share.space).unwrap_or(Space::Vault);
        let prefix = node.path.clone();
        let files = tokio::task::spawn_blocking(move || {
            store.list_drive_nodes(space, &prefix, true, false, None)
        })
        .await
        .ok()
        .and_then(|r| r.ok())
        .unwrap_or_default();

        let pfx_slash = format!("{}/", node.path);
        let mut rows_html = String::new();
        for f in files.iter().filter(|n| n.kind == "file") {
            let rel = f.path.strip_prefix(&pfx_slash).unwrap_or(&f.path);
            let enc_rel = utf8_percent_encode(rel, NON_ALPHANUMERIC);
            rows_html.push_str(&format!(
                r#"<tr><td>{rel}</td><td class="sz">{sz}</td><td><a class="btn" href="/s/{tok}/download?file={enc_rel}{pw_qs}">Download</a></td></tr>"#,
                rel = esc_html(rel),
                sz = format_bytes(f.size),
                tok = esc_html(&token),
            ));
        }
        let zip_qs = if from_query {
            pw.as_deref()
                .map(|p| format!("?p={}", utf8_percent_encode(p, NON_ALPHANUMERIC)))
                .unwrap_or_default()
        } else {
            String::new()
        };

        let page = format!(
            r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>
body{{margin:0;background:#0d1117;color:#e6edf3;font:15px/1.45 system-ui,-apple-system,sans-serif;padding:24px}}
.wrap{{max-width:760px;margin:0 auto}}
.card{{background:#161b22;border:1px solid #30363d;border-radius:12px;padding:20px}}
.top{{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:14px}}
h1{{margin:0;font-size:1.15rem}}.muted{{color:#8b949e;font-size:.88rem}}
table{{width:100%;border-collapse:collapse}}td{{padding:9px 6px;border-top:1px solid #21262d}}
.sz{{color:#8b949e;font-family:ui-monospace,monospace;font-size:.85rem;white-space:nowrap}}
.btn{{display:inline-block;padding:6px 12px;border-radius:8px;background:#21262d;color:#e6edf3;text-decoration:none;font-size:.86rem}}
.btn.pri{{background:#4493f8;color:#0d1117;font-weight:600}}
</style></head><body><div class="wrap"><div class="card">
<div class="top"><div><h1>{title}</h1><div class="muted">Shared folder</div></div>
<a class="btn pri" href="/s/{tok}/zip{zip_qs}">Download all (.zip)</a></div>
<table>{rows_html}</table></div></div></body></html>"#,
            title = esc_html(title),
            tok = esc_html(&token),
        );
        return html_response(StatusCode::OK, page);
    }

    let dl_url = format!("/s/{}/download?inline=false{}", esc_html(&token), pw_qs);
    let inline_url = format!("/s/{}/download?inline=true{}", esc_html(&token), pw_qs);
    let preview = if node.mime.starts_with("image/") && is_safe_inline_mime(&node.mime) {
        format!(
            r#"<img src="{inline_url}" style="max-width:100%;max-height:65vh;border-radius:8px;display:block;margin:14px auto">"#
        )
    } else if node.mime.starts_with("video/") && is_safe_inline_mime(&node.mime) {
        format!(
            r#"<video controls src="{inline_url}" style="max-width:100%;max-height:65vh;border-radius:8px;display:block;margin:14px auto"></video>"#
        )
    } else if node.mime == "application/pdf" {
        format!(
            r#"<iframe src="{inline_url}" style="width:100%;height:65vh;border:1px solid #30363d;border-radius:8px;margin:14px 0"></iframe>"#
        )
    } else {
        String::new()
    };

    let page = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>
body{{margin:0;background:#0d1117;color:#e6edf3;font:15px/1.45 system-ui,-apple-system,sans-serif;display:grid;place-items:center;min-height:100vh;padding:20px}}
.card{{width:100%;max-width:720px;background:#161b22;border:1px solid #30363d;border-radius:12px;padding:24px;text-align:center}}
h1{{margin:0 0 6px;font-size:1.2rem;word-break:break-word}}.meta{{color:#8b949e;font-size:.9rem;margin-bottom:16px}}
.btn{{display:inline-block;padding:10px 20px;border-radius:8px;background:#4493f8;color:#0d1117;font-weight:600;text-decoration:none}}
</style></head><body><div class="card"><h1>{title}</h1>
<div class="meta">{sz} · {mime}</div>{preview}
<div><a class="btn" href="{dl_url}">Download</a></div></div></body></html>"#,
        title = esc_html(title),
        sz = format_bytes(node.size),
        mime = esc_html(&node.mime),
    );
    html_response(StatusCode::OK, page)
}

async fn share_unlock_post(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
    headers: HeaderMap,
    Form(form): Form<PasswordForm>,
) -> Response {
    let bucket = format!("share_pw:{}:{}", client_ip_key(&headers), token);
    if let Some(retry) =
        state
            .rate_limiter
            .check_blocked(&bucket, SHARE_PW_MAX_FAILS, SHARE_PW_WINDOW)
    {
        return rate_limited_response(retry);
    }
    let store = state.store.clone();
    let tok = token.clone();
    let Ok(Ok(Some(share))) =
        tokio::task::spawn_blocking(move || store.get_active_share(&tok)).await
    else {
        return html_response(
            StatusCode::NOT_FOUND,
            "<!doctype html><body style='background:#0d1117;color:#8b949e;font:15px system-ui;display:grid;place-items:center;height:100vh;margin:0'>Link expired or not found.</body>".to_owned(),
        );
    };
    if !state
        .store
        .verify_share_password(&share, Some(form.p.as_str()))
    {
        state.rate_limiter.record_failure(&bucket, SHARE_PW_WINDOW);
        return html_response(
            StatusCode::UNAUTHORIZED,
            password_gate_html(share.label.as_deref().unwrap_or("Shared via Chute"), true),
        );
    }
    state.rate_limiter.clear(&bucket);
    let mut hdrs = security_headers();
    if let Some(cookie) = build_unlock_cookie(SHARE_COOKIE_NAME, "/s", &token, &form.p) {
        hdrs.insert(header::SET_COOKIE, cookie);
    }
    let enc_tok = utf8_percent_encode(&token, NON_ALPHANUMERIC);
    if let Ok(loc) = HeaderValue::from_str(&format!("/s/{enc_tok}")) {
        hdrs.insert(header::LOCATION, loc);
    }
    (StatusCode::SEE_OTHER, hdrs).into_response()
}

async fn share_download(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
    Query(q): Query<ShareQuery>,
    headers: HeaderMap,
) -> Response {
    let store = state.store.clone();
    let tok = token.clone();
    let Ok(Ok(Some(share))) =
        tokio::task::spawn_blocking(move || store.get_active_share(&tok)).await
    else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let bucket = format!("share_pw:{}:{}", client_ip_key(&headers), token);
    let (pw, _) = extract_password_with_source(&headers, SHARE_COOKIE_NAME, q.p.as_deref());
    if pw.is_some()
        && let Some(retry) =
            state
                .rate_limiter
                .check_blocked(&bucket, SHARE_PW_MAX_FAILS, SHARE_PW_WINDOW)
    {
        return rate_limited_response(retry);
    }
    if !state.store.verify_share_password(&share, pw.as_deref()) {
        if pw.is_some() {
            state.rate_limiter.record_failure(&bucket, SHARE_PW_WINDOW);
        }
        return (StatusCode::UNAUTHORIZED, "password required").into_response();
    }
    if pw.is_some() {
        state.rate_limiter.clear(&bucket);
    }

    let st = state.clone();
    let sh = share.clone();
    let file_rel = q.file.clone();
    let node_res = tokio::task::spawn_blocking(move || {
        let Some(root) = resolve_share_node(&st, &sh)? else {
            return Ok(None);
        };
        if root.kind == "dir" {
            let Some(rel) = file_rel.as_deref() else {
                return Ok(None);
            };
            let clean_rel = normalize_drive_path(rel).map_err(|_| StatusCode::BAD_REQUEST)?;
            let full = format!("{}/{}", root.path, clean_rel);
            let space = Space::parse(&sh.space).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            return st
                .store
                .get_drive_node(space, &full, false)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR);
        }
        Ok(Some(root))
    })
    .await;

    let Ok(Ok(Some(node))) = node_res else {
        return (StatusCode::NOT_FOUND, "file not found").into_response();
    };

    // Only consume download quota on non-inline downloads (or always if max_downloads == 1)
    let is_inline = q.inline.unwrap_or(false);
    if !is_inline || share.max_downloads == Some(1) {
        let store = state.store.clone();
        let sid = share.id;
        let Ok(Ok(true)) =
            tokio::task::spawn_blocking(move || store.consume_share_download(sid)).await
        else {
            return (StatusCode::GONE, "download limit reached").into_response();
        };
    }

    stream_drive_node(state, node, is_inline, &headers).await
}

async fn share_zip(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
    Query(q): Query<ShareQuery>,
    headers: HeaderMap,
) -> Response {
    let store = state.store.clone();
    let tok = token.clone();
    let Ok(Ok(Some(share))) =
        tokio::task::spawn_blocking(move || store.get_active_share(&tok)).await
    else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let bucket = format!("share_pw:{}:{}", client_ip_key(&headers), token);
    let (pw, _) = extract_password_with_source(&headers, SHARE_COOKIE_NAME, q.p.as_deref());
    if pw.is_some()
        && let Some(retry) =
            state
                .rate_limiter
                .check_blocked(&bucket, SHARE_PW_MAX_FAILS, SHARE_PW_WINDOW)
    {
        return rate_limited_response(retry);
    }
    if !state.store.verify_share_password(&share, pw.as_deref()) {
        if pw.is_some() {
            state.rate_limiter.record_failure(&bucket, SHARE_PW_WINDOW);
        }
        return (StatusCode::UNAUTHORIZED, "password required").into_response();
    }
    if pw.is_some() {
        state.rate_limiter.clear(&bucket);
    }
    let store = state.store.clone();
    let sid = share.id;
    let Ok(Ok(true)) = tokio::task::spawn_blocking(move || store.consume_share_download(sid)).await
    else {
        return (StatusCode::GONE, "download limit reached").into_response();
    };

    let store = state.store.clone();
    let space = Space::parse(&share.space).unwrap_or(Space::Vault);
    let root_path = share.path.clone();
    let zip_res = tokio::task::spawn_blocking(move || -> anyhow::Result<Vec<u8>> {
        let nodes = store.list_drive_nodes(space, &root_path, true, false, None)?;
        let prefix = format!("{root_path}/");
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut cursor);
            let opts =
                SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
            for n in nodes.into_iter().filter(|n| n.kind == "file") {
                let rel = n.path.strip_prefix(&prefix).unwrap_or(&n.path);
                zw.start_file(rel, opts)?;
                for h in &n.chunk_hashes {
                    if let Some(chunk) = store.get_chunk(h)? {
                        zw.write_all(&chunk)?;
                    }
                }
            }
            zw.finish()?;
        }
        Ok(cursor.into_inner())
    })
    .await;

    match zip_res {
        Ok(Ok(bytes)) => {
            let folder_name = sanitize_filename(share.path.rsplit('/').next(), "archive");
            let mut hdrs = security_headers();
            hdrs.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/zip"),
            );
            if let Ok(len) = HeaderValue::from_str(&bytes.len().to_string()) {
                hdrs.insert(header::CONTENT_LENGTH, len);
            }
            if let Ok(disp) =
                HeaderValue::from_str(&format!("attachment; filename=\"{folder_name}.zip\""))
            {
                hdrs.insert(header::CONTENT_DISPOSITION, disp);
            }
            (StatusCode::OK, hdrs, Body::from(bytes)).into_response()
        }
        _ => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to create archive",
        )
            .into_response(),
    }
}

/// Streams a `DriveNode` across chunks with optional HTTP Range support (video/audio scrubbing)
/// and strict XSS-safe `Content-Disposition` (HTML/SVG/JS are NEVER served inline).
pub async fn stream_drive_node(
    state: Arc<AppState>,
    node: DriveNode,
    prefer_inline: bool,
    req_headers: &HeaderMap,
) -> Response {
    let fname = sanitize_filename(node.path.rsplit('/').next(), "file");
    let inline = prefer_inline && is_safe_inline_mime(&node.mime);
    let disp_kind = if inline { "inline" } else { "attachment" };
    let encoded_name = utf8_percent_encode(&fname, NON_ALPHANUMERIC);
    let disp = format!("{disp_kind}; filename=\"{fname}\"; filename*=UTF-8''{encoded_name}");

    let mut hdrs = security_headers();
    let ct = HeaderValue::from_str(&node.mime)
        .unwrap_or_else(|_| HeaderValue::from_static("application/octet-stream"));
    hdrs.insert(header::CONTENT_TYPE, ct);
    hdrs.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    if let Ok(val) = HeaderValue::from_str(&disp) {
        hdrs.insert(header::CONTENT_DISPOSITION, val);
    }
    if !node.sha256.is_empty()
        && let Ok(etag) = HeaderValue::from_str(&format!("\"{}\"", node.sha256))
    {
        hdrs.insert(header::ETAG, etag);
    }

    // Handle single byte-range requests (e.g., video/audio seeking, resumable downloads)
    if let Some(range_val) = req_headers.get(header::RANGE).and_then(|v| v.to_str().ok())
        && let Some((start, end)) = parse_byte_range(range_val, node.size)
    {
        let store = state.store.clone();
        let chunks = node.chunk_hashes.clone();
        let total = node.size;
        let Ok(Ok(slice)) = tokio::task::spawn_blocking(move || {
            store.read_chunks_range(&chunks, total, start, end)
        })
        .await
        else {
            return (StatusCode::INTERNAL_SERVER_ERROR, "chunk read error").into_response();
        };
        if let Ok(len) = HeaderValue::from_str(&slice.len().to_string()) {
            hdrs.insert(header::CONTENT_LENGTH, len);
        }
        if let Ok(cr) = HeaderValue::from_str(&format!("bytes {start}-{end}/{}", node.size)) {
            hdrs.insert(header::CONTENT_RANGE, cr);
        }
        return (StatusCode::PARTIAL_CONTENT, hdrs, Body::from(slice)).into_response();
    }

    if let Ok(len) = HeaderValue::from_str(&node.size.to_string()) {
        hdrs.insert(header::CONTENT_LENGTH, len);
    }

    // Stream chunk-by-chunk over a bounded channel (constant 4 MiB RAM even for 20 GiB files!)
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<bytes::Bytes, std::io::Error>>(2);
    let store = state.store.clone();
    let chunks = node.chunk_hashes;
    tokio::task::spawn_blocking(move || {
        for h in chunks {
            match store.get_chunk(&h) {
                Ok(Some(data)) => {
                    if tx.blocking_send(Ok(bytes::Bytes::from(data))).is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = tx.blocking_send(Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!("missing chunk {h}"),
                    )));
                    break;
                }
                Err(e) => {
                    let _ = tx.blocking_send(Err(std::io::Error::other(e.to_string())));
                    break;
                }
            }
        }
    });

    let stream = tokio_stream::wrappers::ReceiverStream::new(rx);
    (StatusCode::OK, hdrs, Body::from_stream(stream)).into_response()
}

fn parse_byte_range(header_val: &str, total: u64) -> Option<(u64, u64)> {
    if total == 0 {
        return None;
    }
    let rest = header_val.trim().strip_prefix("bytes=")?;
    if rest.contains(',') {
        return None;
    }
    let (s, e) = rest.split_once('-')?;
    if s.is_empty() {
        let suffix: u64 = e.trim().parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total.saturating_sub(suffix);
        return Some((start, total - 1));
    }
    let start: u64 = s.trim().parse().ok()?;
    if start >= total {
        return None;
    }
    let end = if e.trim().is_empty() {
        total - 1
    } else {
        e.trim().parse::<u64>().ok()?.min(total - 1)
    };
    (start <= end).then_some((start, end))
}

// ============================================================================
// INBOUND BLIND FILE REQUESTS (/u/<token>)
// ============================================================================

async fn upload_request_page(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
    Query(q): Query<ShareQuery>,
    headers: HeaderMap,
) -> Response {
    let store = state.store.clone();
    let tok = token.clone();
    let Ok(Ok(Some(req))) =
        tokio::task::spawn_blocking(move || store.get_active_upload_request(&tok)).await
    else {
        return html_response(
            StatusCode::NOT_FOUND,
            "<!doctype html><body style='background:#0d1117;color:#8b949e;font:15px system-ui;display:grid;place-items:center;height:100vh;margin:0'>Upload link expired or not found.</body>".to_owned(),
        );
    };

    let bucket = format!("upload_pw:{}:{}", client_ip_key(&headers), token);
    let (pw, from_query) =
        extract_password_with_source(&headers, UPLOAD_COOKIE_NAME, q.p.as_deref());
    if pw.is_some()
        && let Some(retry) =
            state
                .rate_limiter
                .check_blocked(&bucket, SHARE_PW_MAX_FAILS, SHARE_PW_WINDOW)
    {
        return rate_limited_response(retry);
    }
    if !state.store.verify_request_password(&req, pw.as_deref()) {
        if pw.is_some() {
            state.rate_limiter.record_failure(&bucket, SHARE_PW_WINDOW);
        }
        return html_response(
            StatusCode::UNAUTHORIZED,
            password_gate_html(
                req.label.as_deref().unwrap_or("Send files via Chute"),
                pw.is_some(),
            ),
        );
    }
    if pw.is_some() {
        state.rate_limiter.clear(&bucket);
    }

    let title = req.label.as_deref().unwrap_or("Send files");
    // Only inject PASS into JS if authenticated via legacy ?p=; HttpOnly cookie is sent automatically.
    let js_pw = if from_query { pw.as_deref() } else { None };
    let pw_json = serde_json::to_string(&js_pw).unwrap_or_else(|_| "null".into());
    let tok_json = serde_json::to_string(&token).unwrap_or_else(|_| "\"\"".into());

    let page = format!(
        r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title>
<style>
body{{margin:0;background:#0d1117;color:#e6edf3;font:15px/1.45 system-ui,-apple-system,sans-serif;display:grid;place-items:center;min-height:100vh;padding:20px}}
.card{{width:100%;max-width:480px;background:#161b22;border:1px solid #30363d;border-radius:12px;padding:24px}}
h1{{margin:0 0 6px;font-size:1.15rem}}p{{margin:0 0 16px;color:#8b949e;font-size:.9rem}}
.drop{{border:2px dashed #30363d;border-radius:10px;padding:34px 16px;text-align:center;cursor:pointer;background:#0d1117}}
.drop.over{{border-color:#4493f8;background:rgba(68,147,248,.08)}}
.log{{margin-top:14px;display:flex;flex-direction:column;gap:8px;font-size:.88rem}}
.row{{background:#0d1117;border:1px solid #21262d;border-radius:8px;padding:8px 10px;display:flex;justify-content:space-between;gap:8px}}
.ok{{color:#3fb950}}.err{{color:#f85149}}
</style></head><body><div class="card">
<h1>{title}</h1><p>Drop files below to upload securely. Existing files are private and not shown.</p>
<div id="drop" class="drop">Click or drag files here<input id="pick" type="file" multiple hidden></div>
<div id="log" class="log"></div>
</div>
<script>
const TOKEN={tok_json}, PASS={pw_json}, CHUNK=4*1024*1024;
const drop=document.getElementById('drop'), pick=document.getElementById('pick'), log=document.getElementById('log');
drop.onclick=()=>pick.click();
drop.ondragover=e=>{{e.preventDefault();drop.classList.add('over')}};
drop.ondragleave=()=>drop.classList.remove('over');
drop.ondrop=e=>{{e.preventDefault();drop.classList.remove('over');uploadFiles(e.dataTransfer.files)}};
pick.onchange=()=>uploadFiles(pick.files);
async function sha256Hex(buf){{
  const d=await crypto.subtle.digest('SHA-256',buf);
  return Array.from(new Uint8Array(d),b=>b.toString(16).padStart(2,'0')).join('');
}}
async function uploadFiles(files){{
  for(const f of files){{
    const row=document.createElement('div');row.className='row';
    const nameEl=document.createElement('span');nameEl.textContent=f.name;
    const st=document.createElement('span');st.className='st';st.textContent='0%';
    row.appendChild(nameEl);row.appendChild(st);
    log.prepend(row);
    try{{
      const hashes=[];
      const hdrs=PASS?{{'X-Chute-Password':PASS}}:{{}};
      const totalChunks=Math.max(1,Math.ceil(f.size/CHUNK));
      for(let off=0,idx=0;off<f.size||idx===0&&f.size===0;off+=CHUNK,idx++){{
        if(f.size===0) break;
        const slice=await f.slice(off,Math.min(f.size,off+CHUNK)).arrayBuffer();
        const h=await sha256Hex(slice);
        const r=await fetch(`/u/${{TOKEN}}/chunk/${{h}}`,{{method:'POST',headers:hdrs,body:slice}});
        if(!r.ok) throw new Error(await r.text()||r.status);
        hashes.push(h);
        st.textContent=Math.round(((idx+1)/totalChunks)*100)+'%';
      }}
      const finalSha=hashes.length===1?hashes[0]:'';
      const cr=await fetch(`/u/${{TOKEN}}/commit`,{{
        method:'POST',
        headers:{{'Content-Type':'application/json',...hdrs}},
        body:JSON.stringify({{filename:f.name,mime:f.type||null,size:f.size,sha256:finalSha,chunk_hashes:hashes,password:PASS}})
      }});
      if(!cr.ok) throw new Error(await cr.text()||cr.status);
      st.textContent='Sent';st.classList.add('ok');
    }}catch(err){{st.textContent='Failed';st.classList.add('err');st.title=err.message;}}
  }}
}}
</script></body></html>"#,
        title = esc_html(title),
    );
    html_response(StatusCode::OK, page)
}

async fn upload_unlock_post(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
    headers: HeaderMap,
    Form(form): Form<PasswordForm>,
) -> Response {
    let bucket = format!("upload_pw:{}:{}", client_ip_key(&headers), token);
    if let Some(retry) =
        state
            .rate_limiter
            .check_blocked(&bucket, SHARE_PW_MAX_FAILS, SHARE_PW_WINDOW)
    {
        return rate_limited_response(retry);
    }
    let store = state.store.clone();
    let tok = token.clone();
    let Ok(Ok(Some(req))) =
        tokio::task::spawn_blocking(move || store.get_active_upload_request(&tok)).await
    else {
        return html_response(
            StatusCode::NOT_FOUND,
            "<!doctype html><body style='background:#0d1117;color:#8b949e;font:15px system-ui;display:grid;place-items:center;height:100vh;margin:0'>Upload link expired or not found.</body>".to_owned(),
        );
    };
    if !state
        .store
        .verify_request_password(&req, Some(form.p.as_str()))
    {
        state.rate_limiter.record_failure(&bucket, SHARE_PW_WINDOW);
        return html_response(
            StatusCode::UNAUTHORIZED,
            password_gate_html(req.label.as_deref().unwrap_or("Send files via Chute"), true),
        );
    }
    state.rate_limiter.clear(&bucket);
    let mut hdrs = security_headers();
    if let Some(cookie) = build_unlock_cookie(UPLOAD_COOKIE_NAME, "/u", &token, &form.p) {
        hdrs.insert(header::SET_COOKIE, cookie);
    }
    let enc_tok = utf8_percent_encode(&token, NON_ALPHANUMERIC);
    if let Ok(loc) = HeaderValue::from_str(&format!("/u/{enc_tok}")) {
        hdrs.insert(header::LOCATION, loc);
    }
    (StatusCode::SEE_OTHER, hdrs).into_response()
}

async fn upload_request_chunk(
    State(state): State<Arc<AppState>>,
    Path((token, sha)): Path<(String, String)>,
    headers: HeaderMap,
    body: bytes::Bytes,
) -> Response {
    let store = state.store.clone();
    let tok = token.clone();
    let Ok(Ok(Some(req))) =
        tokio::task::spawn_blocking(move || store.get_active_upload_request(&tok)).await
    else {
        return (StatusCode::NOT_FOUND, "upload link not found").into_response();
    };
    let bucket = format!("upload_pw:{}:{}", client_ip_key(&headers), token);
    let (pw, _) = extract_password_with_source(&headers, UPLOAD_COOKIE_NAME, None);
    if pw.is_some()
        && let Some(retry) =
            state
                .rate_limiter
                .check_blocked(&bucket, SHARE_PW_MAX_FAILS, SHARE_PW_WINDOW)
    {
        return rate_limited_response(retry);
    }
    if !state.store.verify_request_password(&req, pw.as_deref()) {
        if pw.is_some() {
            state.rate_limiter.record_failure(&bucket, SHARE_PW_WINDOW);
        }
        return (StatusCode::UNAUTHORIZED, "password required").into_response();
    }
    if req
        .max_bytes
        .is_some_and(|max| req.used_bytes.saturating_add(body.len() as u64) > max)
    {
        return (StatusCode::PAYLOAD_TOO_LARGE, "upload quota exceeded").into_response();
    }
    let store = state.store.clone();
    let bytes = body.to_vec();
    match tokio::task::spawn_blocking(move || store.put_chunk(&sha, &bytes)).await {
        Ok(Ok(stored)) => (StatusCode::OK, Json(json!({ "sha256": stored }))).into_response(),
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "chunk store error").into_response(),
    }
}

async fn upload_request_commit(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
    headers: HeaderMap,
    Json(input): Json<UploadCommitBody>,
) -> Response {
    let store = state.store.clone();
    let tok = token.clone();
    let Ok(Ok(Some(req))) =
        tokio::task::spawn_blocking(move || store.get_active_upload_request(&tok)).await
    else {
        return (StatusCode::NOT_FOUND, "upload link not found").into_response();
    };
    let bucket = format!("upload_pw:{}:{}", client_ip_key(&headers), token);
    let (pw, _) =
        extract_password_with_source(&headers, UPLOAD_COOKIE_NAME, input.password.as_deref());
    if pw.is_some()
        && let Some(retry) =
            state
                .rate_limiter
                .check_blocked(&bucket, SHARE_PW_MAX_FAILS, SHARE_PW_WINDOW)
    {
        return rate_limited_response(retry);
    }
    if !state.store.verify_request_password(&req, pw.as_deref()) {
        if pw.is_some() {
            state.rate_limiter.record_failure(&bucket, SHARE_PW_WINDOW);
        }
        return (StatusCode::UNAUTHORIZED, "password required").into_response();
    }

    let safe_name = sanitize_filename(Some(&input.filename), "upload.bin");
    let full_path = if req.target_dir.is_empty() {
        safe_name
    } else {
        format!("{}/{}", req.target_dir, safe_name)
    };
    let Ok(space) = Space::parse(&req.space) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "invalid space").into_response();
    };

    let store = state.store.clone();
    let req_id = req.id;
    let size = input.size;
    let commit_res = tokio::task::spawn_blocking(move || -> anyhow::Result<Option<DriveNode>> {
        if !store.record_request_upload(req_id, size)? {
            return Ok(None);
        }
        // Compute exact file sha256 if client only sent chunk-list hash
        let sha = if input.sha256.len() == 64 {
            input.sha256
        } else {
            sha256_hex(input.chunk_hashes.join(":").as_bytes())
        };
        let out = store.commit_drive_node(
            space,
            CommitInput {
                path: full_path,
                kind: "file".to_owned(),
                mime: input.mime,
                size,
                sha256: sha,
                chunk_hashes: input.chunk_hashes,
                expected_rev: None,
                device: "public-upload".to_owned(),
            },
        )?;
        match out {
            CommitOutcome::Committed(n) | CommitOutcome::Conflict(n) => Ok(Some(n)),
        }
    })
    .await;

    match commit_res {
        Ok(Ok(Some(node))) => {
            let _ = state.events_tx.send(SseMessage::DriveChanged {
                space: node.space.clone(),
                rev: node.rev,
                path: node.path.clone(),
            });
            (
                StatusCode::CREATED,
                Json(json!({ "ok": true, "path": node.path })),
            )
                .into_response()
        }
        Ok(Ok(None)) => (StatusCode::PAYLOAD_TOO_LARGE, "upload quota exceeded").into_response(),
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, e.to_string()).into_response(),
        Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "commit failed").into_response(),
    }
}
