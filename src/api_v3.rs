//! HTTP routes for Chute v3: Multi-user Accounts, Tailscale SSO `/api/me`,
//! Personal API Tokens, Shared Folders (`spaces`), and Zero-Knowledge Vault +
//! 1Password/Anomaly-style JIT Multi-Device Agent Secret Approvals.

use crate::accounts::AuthUser;
use crate::server::{AppState, SseMessage};
use crate::vault::{EcdhWrappedEnvelope, UpsertVaultItemInput, VaultProfile, VaultUpsertOutcome};
use axum::extract::{Extension, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;

struct V3Error(StatusCode, String);

impl V3Error {
    fn bad(msg: impl Into<String>) -> Self {
        Self(StatusCode::BAD_REQUEST, msg.into())
    }
    fn forbidden(msg: impl Into<String>) -> Self {
        Self(StatusCode::FORBIDDEN, msg.into())
    }
    fn not_found(msg: impl Into<String>) -> Self {
        Self(StatusCode::NOT_FOUND, msg.into())
    }
    fn internal(e: impl std::fmt::Display) -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
    }
}

impl IntoResponse for V3Error {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

pub fn v3_api_routes() -> Router<Arc<AppState>> {
    Router::new()
        // Accounts & personal tokens
        .route("/me", get(get_me))
        .route("/users", get(list_users).post(create_user))
        .route("/users/{id}", patch(update_user).delete(delete_user))
        .route("/tokens", get(list_tokens).post(create_token))
        .route("/tokens/{id}", delete(revoke_token))
        // Shared spaces (shared folders with per-member sync vs crate mode)
        .route("/spaces", get(list_spaces).post(create_space))
        .route("/spaces/{id}/members", post(add_space_member))
        .route("/spaces/{id}/members/{uid}", delete(remove_space_member))
        .route("/spaces/{id}/mode", patch(set_space_mode))
        // Zero-Knowledge Vault (passwords, cards, API keys, passkeys, SSH, notes)
        .route(
            "/vault/profile",
            get(get_vault_profile).put(put_vault_profile),
        )
        .route("/vault/vaults", get(list_vaults).post(create_vault))
        .route("/vault/vaults/{id}/members", post(add_vault_member))
        .route(
            "/vault/vaults/{id}/items",
            get(list_vault_items).post(upsert_vault_item),
        )
        .route(
            "/vault/vaults/{id}/items/{item_id}",
            delete(delete_vault_item),
        )
        // 1Password / Anomaly agentic secret discovery & JIT multi-device approvals
        .route("/vault/agent-refs", get(list_agent_refs))
        .route("/vault/approvals", post(create_approval))
        .route("/vault/approvals/pending", get(list_pending_approvals))
        .route("/vault/approvals/{id}", get(get_approval))
        .route("/vault/approvals/{id}/resolve", post(resolve_approval))
        .route("/vault/audit", get(list_vault_audit))
}

// ============================================================================
// ACCOUNTS & TOKENS
// ============================================================================

async fn get_me(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
) -> std::result::Result<Json<serde_json::Value>, V3Error> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let (user, has_vault) = tokio::task::spawn_blocking(move || {
        let u = store.get_user(uid)?;
        let vp = store.get_vault_profile(uid)?;
        Ok::<_, anyhow::Error>((u, vp.is_some()))
    })
    .await
    .map_err(V3Error::internal)?
    .map_err(V3Error::internal)?;

    Ok(Json(json!({
        "user": user,
        "auth_method": auth.auth_method,
        "device_hint": auth.device_hint,
        "tailscale_sso": state.whois.is_enabled(),
        "has_vault": has_vault,
    })))
}

async fn list_users(
    State(state): State<Arc<AppState>>,
    Extension(_auth): Extension<AuthUser>,
) -> std::result::Result<Json<serde_json::Value>, V3Error> {
    let store = state.store.clone();
    let users = tokio::task::spawn_blocking(move || store.list_users())
        .await
        .map_err(V3Error::internal)?
        .map_err(V3Error::internal)?;
    Ok(Json(json!({ "users": users })))
}

#[derive(Debug, Deserialize)]
struct CreateUserReq {
    handle: String,
    display_name: Option<String>,
    tailscale_login: Option<String>,
    role: Option<String>,
}

async fn create_user(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<CreateUserReq>,
) -> std::result::Result<Response, V3Error> {
    if !auth.is_admin() {
        return Err(V3Error::forbidden("admin role required to add users"));
    }
    let store = state.store.clone();
    let user = tokio::task::spawn_blocking(move || {
        store.create_user(
            &req.handle,
            req.display_name.as_deref(),
            req.tailscale_login.as_deref(),
            req.role.as_deref(),
        )
    })
    .await
    .map_err(V3Error::internal)?
    .map_err(|e| V3Error::bad(e.to_string()))?;
    Ok((StatusCode::CREATED, Json(user)).into_response())
}

#[derive(Debug, Deserialize)]
struct UpdateUserReq {
    display_name: Option<String>,
    tailscale_login: Option<Option<String>>,
    public_key: Option<String>,
}

async fn update_user(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(id): Path<i64>,
    Json(req): Json<UpdateUserReq>,
) -> std::result::Result<Json<serde_json::Value>, V3Error> {
    if !auth.is_admin() && auth.user_id != id {
        return Err(V3Error::forbidden("cannot update another user"));
    }
    let ts_change = if auth.is_admin() {
        req.tailscale_login
    } else {
        None
    };
    let store = state.store.clone();
    let updated = tokio::task::spawn_blocking(move || {
        let ts_ref = ts_change.as_ref().map(|o| o.as_deref());
        store.update_user(
            id,
            req.display_name.as_deref(),
            ts_ref,
            req.public_key.as_deref(),
        )
    })
    .await
    .map_err(V3Error::internal)?
    .map_err(|e| V3Error::bad(e.to_string()))?;
    match updated {
        Some(u) => Ok(Json(json!(u))),
        None => Err(V3Error::not_found("user not found")),
    }
}

async fn delete_user(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> std::result::Result<StatusCode, V3Error> {
    if !auth.is_admin() {
        return Err(V3Error::forbidden("admin role required to delete users"));
    }
    let store = state.store.clone();
    let ok = tokio::task::spawn_blocking(move || store.delete_user(id))
        .await
        .map_err(V3Error::internal)?
        .map_err(|e| V3Error::bad(e.to_string()))?;
    if ok {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(V3Error::not_found("user not found"))
    }
}

async fn list_tokens(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
) -> std::result::Result<Json<serde_json::Value>, V3Error> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let tokens = tokio::task::spawn_blocking(move || store.list_user_tokens(uid))
        .await
        .map_err(V3Error::internal)?
        .map_err(V3Error::internal)?;
    Ok(Json(json!({ "tokens": tokens })))
}

#[derive(Debug, Deserialize)]
struct CreateTokenReq {
    label: Option<String>,
    scopes: Option<String>,
}

async fn create_token(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<CreateTokenReq>,
) -> std::result::Result<Response, V3Error> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let label = req.label.unwrap_or_else(|| "device".to_owned());
    let (record, token) = tokio::task::spawn_blocking(move || {
        store.create_user_token(uid, &label, req.scopes.as_deref())
    })
    .await
    .map_err(V3Error::internal)?
    .map_err(|e| V3Error::bad(e.to_string()))?;
    Ok((
        StatusCode::CREATED,
        Json(json!({ "record": record, "token": token })),
    )
        .into_response())
}

async fn revoke_token(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(id): Path<i64>,
) -> std::result::Result<StatusCode, V3Error> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let ok = tokio::task::spawn_blocking(move || store.revoke_user_token(uid, id))
        .await
        .map_err(V3Error::internal)?
        .map_err(V3Error::internal)?;
    if ok {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(V3Error::not_found("token not found"))
    }
}

// ============================================================================
// SHARED SPACES (SHARED FOLDERS)
// ============================================================================

async fn list_spaces(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
) -> std::result::Result<Json<serde_json::Value>, V3Error> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let spaces = tokio::task::spawn_blocking(move || store.list_user_shared_spaces(uid))
        .await
        .map_err(V3Error::internal)?
        .map_err(V3Error::internal)?;
    Ok(Json(json!({ "spaces": spaces })))
}

#[derive(Debug, Deserialize)]
struct CreateSpaceReq {
    name: String,
    sync_mode: Option<String>,
}

async fn create_space(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<CreateSpaceReq>,
) -> std::result::Result<Response, V3Error> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let space = tokio::task::spawn_blocking(move || {
        store.create_shared_space(uid, &req.name, req.sync_mode.as_deref())
    })
    .await
    .map_err(V3Error::internal)?
    .map_err(|e| V3Error::bad(e.to_string()))?;
    Ok((StatusCode::CREATED, Json(space)).into_response())
}

#[derive(Debug, Deserialize)]
struct AddSpaceMemberReq {
    user_id: Option<i64>,
    handle: Option<String>,
    role: Option<String>,
}

async fn add_space_member(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(space_id): Path<String>,
    Json(req): Json<AddSpaceMemberReq>,
) -> std::result::Result<Json<serde_json::Value>, V3Error> {
    let store = state.store.clone();
    let actor = auth.user_id;
    let role = req.role.unwrap_or_else(|| "editor".to_owned());
    let updated = tokio::task::spawn_blocking(move || {
        let target_id = match (req.user_id, req.handle.as_deref()) {
            (Some(uid), _) => uid,
            (None, Some(h)) => {
                store
                    .get_user_by_handle(h)?
                    .ok_or_else(|| anyhow::anyhow!("user '{h}' not found"))?
                    .id
            }
            (None, None) => anyhow::bail!("provide user_id or handle"),
        };
        store.add_space_member(actor, &space_id, target_id, &role)
    })
    .await
    .map_err(V3Error::internal)?
    .map_err(|e| V3Error::bad(e.to_string()))?;
    Ok(Json(json!(updated)))
}

async fn remove_space_member(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path((space_id, target_uid)): Path<(String, i64)>,
) -> std::result::Result<StatusCode, V3Error> {
    let store = state.store.clone();
    let actor = auth.user_id;
    let ok = tokio::task::spawn_blocking(move || {
        store.remove_space_member(actor, &space_id, target_uid)
    })
    .await
    .map_err(V3Error::internal)?
    .map_err(|e| V3Error::bad(e.to_string()))?;
    if ok {
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(V3Error::not_found("member not found"))
    }
}

#[derive(Debug, Deserialize)]
struct SetSpaceModeReq {
    sync_mode: String,
}

async fn set_space_mode(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(space_id): Path<String>,
    Json(req): Json<SetSpaceModeReq>,
) -> std::result::Result<Json<serde_json::Value>, V3Error> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let mode = req.sync_mode.clone();
    let ok = tokio::task::spawn_blocking(move || store.set_space_sync_mode(uid, &space_id, &mode))
        .await
        .map_err(V3Error::internal)?
        .map_err(|e| V3Error::bad(e.to_string()))?;
    if ok {
        Ok(Json(json!({ "ok": true, "sync_mode": req.sync_mode })))
    } else {
        Err(V3Error::not_found("space membership not found"))
    }
}

// ============================================================================
// ZERO-KNOWLEDGE VAULT & JIT MULTI-DEVICE AGENT APPROVALS
// ============================================================================

async fn get_vault_profile(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
) -> std::result::Result<Json<serde_json::Value>, V3Error> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let profile = tokio::task::spawn_blocking(move || store.get_vault_profile(uid))
        .await
        .map_err(V3Error::internal)?
        .map_err(V3Error::internal)?;
    Ok(Json(json!({ "profile": profile })))
}

#[derive(Debug, Deserialize)]
struct PutVaultProfileReq {
    kdf_alg: Option<String>,
    kdf_iters: Option<u32>,
    salt_b64: String,
    public_key_spki: String,
    enc_private_key: String,
    enc_private_nonce: String,
    recovery_wrapped_mk: Option<String>,
    recovery_nonce: Option<String>,
    key_check_ct: String,
    key_check_nonce: String,
}

async fn put_vault_profile(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<PutVaultProfileReq>,
) -> std::result::Result<Json<VaultProfile>, V3Error> {
    let profile = VaultProfile {
        user_id: auth.user_id,
        kdf_alg: req.kdf_alg.unwrap_or_else(|| "pbkdf2-sha256".to_owned()),
        kdf_iters: req.kdf_iters.unwrap_or(crate::vault::DEFAULT_PBKDF2_ITERS),
        salt_b64: req.salt_b64,
        public_key_spki: req.public_key_spki,
        enc_private_key: req.enc_private_key,
        enc_private_nonce: req.enc_private_nonce,
        recovery_wrapped_mk: req.recovery_wrapped_mk,
        recovery_nonce: req.recovery_nonce,
        key_check_ct: req.key_check_ct,
        key_check_nonce: req.key_check_nonce,
        created_at: 0,
        updated_at: 0,
    };
    let store = state.store.clone();
    let saved = tokio::task::spawn_blocking(move || store.upsert_vault_profile(&profile))
        .await
        .map_err(V3Error::internal)?
        .map_err(|e| V3Error::bad(e.to_string()))?;
    Ok(Json(saved))
}

async fn list_vaults(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
) -> std::result::Result<Json<serde_json::Value>, V3Error> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let vaults = tokio::task::spawn_blocking(move || store.list_user_vaults(uid))
        .await
        .map_err(V3Error::internal)?
        .map_err(V3Error::internal)?;
    Ok(Json(json!({ "vaults": vaults })))
}

#[derive(Debug, Deserialize)]
struct CreateVaultReq {
    name: String,
    kind: Option<String>,
    wrapped_key: String,
}

async fn create_vault(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<CreateVaultReq>,
) -> std::result::Result<Response, V3Error> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let kind = req.kind.unwrap_or_else(|| "personal".to_owned());
    let created = tokio::task::spawn_blocking(move || {
        store.create_vault(uid, &req.name, &kind, &req.wrapped_key)
    })
    .await
    .map_err(V3Error::internal)?
    .map_err(|e| V3Error::bad(e.to_string()))?;
    Ok((StatusCode::CREATED, Json(created)).into_response())
}

#[derive(Debug, Deserialize)]
struct AddVaultMemberReq {
    user_id: i64,
    role: Option<String>,
    wrapped_key: String,
}

async fn add_vault_member(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(vault_id): Path<String>,
    Json(req): Json<AddVaultMemberReq>,
) -> std::result::Result<Json<serde_json::Value>, V3Error> {
    let store = state.store.clone();
    let actor = auth.user_id;
    let role = req.role.unwrap_or_else(|| "editor".to_owned());
    let updated = tokio::task::spawn_blocking(move || {
        store.add_vault_member(actor, &vault_id, req.user_id, &role, &req.wrapped_key)
    })
    .await
    .map_err(V3Error::internal)?
    .map_err(|e| V3Error::bad(e.to_string()))?;
    Ok(Json(json!(updated)))
}

#[derive(Debug, Deserialize)]
struct VaultItemsQuery {
    since_rev: Option<i64>,
    include_deleted: Option<bool>,
}

async fn list_vault_items(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(vault_id): Path<String>,
    Query(q): Query<VaultItemsQuery>,
) -> std::result::Result<Json<serde_json::Value>, V3Error> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let items = tokio::task::spawn_blocking(move || {
        store.list_vault_items(
            uid,
            &vault_id,
            q.since_rev,
            q.include_deleted.unwrap_or(false),
        )
    })
    .await
    .map_err(V3Error::internal)?
    .map_err(|e| V3Error::bad(e.to_string()))?;
    Ok(Json(json!({ "items": items })))
}

async fn upsert_vault_item(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(vault_id): Path<String>,
    Json(input): Json<UpsertVaultItemInput>,
) -> std::result::Result<Response, V3Error> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let vid = vault_id.clone();
    let outcome = tokio::task::spawn_blocking(move || store.upsert_vault_item(uid, &vid, input))
        .await
        .map_err(V3Error::internal)?
        .map_err(|e| V3Error::bad(e.to_string()))?;
    match outcome {
        VaultUpsertOutcome::Committed(item) => {
            let _ = state.events_tx.send(SseMessage::VaultChanged {
                vault_id: item.vault_id.clone(),
                item_id: item.id.clone(),
                rev: item.rev,
            });
            Ok((StatusCode::OK, Json(item)).into_response())
        }
        VaultUpsertOutcome::Conflict(server_item) => Ok((
            StatusCode::CONFLICT,
            Json(json!({ "error": "conflict", "server_item": server_item })),
        )
            .into_response()),
    }
}

#[derive(Debug, Deserialize)]
struct DeleteVaultItemQuery {
    permanent: Option<bool>,
    device: Option<String>,
}

async fn delete_vault_item(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path((vault_id, item_id)): Path<(String, String)>,
    Query(q): Query<DeleteVaultItemQuery>,
) -> std::result::Result<StatusCode, V3Error> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let vid = vault_id.clone();
    let iid = item_id.clone();
    let dev = q.device.unwrap_or_else(|| "web".to_owned());
    let ok = tokio::task::spawn_blocking(move || {
        store.delete_vault_item(uid, &vid, &iid, &dev, q.permanent.unwrap_or(false))
    })
    .await
    .map_err(V3Error::internal)?
    .map_err(|e| V3Error::bad(e.to_string()))?;
    if ok {
        let _ = state.events_tx.send(SseMessage::VaultChanged {
            vault_id,
            item_id,
            rev: 0,
        });
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(V3Error::not_found("vault item not found"))
    }
}

async fn list_agent_refs(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
) -> std::result::Result<Json<serde_json::Value>, V3Error> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let refs = tokio::task::spawn_blocking(move || store.list_agent_secret_refs(uid))
        .await
        .map_err(V3Error::internal)?
        .map_err(V3Error::internal)?;
    Ok(Json(json!({ "refs": refs })))
}

#[derive(Debug, Deserialize)]
struct CreateApprovalReq {
    item_id: String,
    requester_device: Option<String>,
    requester_agent: Option<String>,
    mode: Option<String>,
    fields: Option<Vec<String>>,
    reason: String,
    ephemeral_pubkey_spki: String,
    ttl_secs: Option<i64>,
}

async fn create_approval(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Json(req): Json<CreateApprovalReq>,
) -> std::result::Result<Response, V3Error> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let dev = req
        .requester_device
        .or(auth.device_hint)
        .unwrap_or_else(|| "cli".to_owned());
    let agent = req.requester_agent.unwrap_or_else(|| "agent".to_owned());
    let mode = req.mode.unwrap_or_else(|| "inject_only".to_owned());
    let fields = req.fields.unwrap_or_default();
    let rec = tokio::task::spawn_blocking(move || {
        store.create_vault_approval(
            uid,
            &req.item_id,
            &dev,
            &agent,
            &mode,
            &fields,
            &req.reason,
            &req.ephemeral_pubkey_spki,
            req.ttl_secs,
        )
    })
    .await
    .map_err(V3Error::internal)?
    .map_err(|e| V3Error::bad(e.to_string()))?;

    let _ = state.events_tx.send(SseMessage::ApprovalUpdated {
        user_id: uid,
        approval_id: rec.id.clone(),
        status: rec.status.clone(),
    });
    Ok((StatusCode::CREATED, Json(rec)).into_response())
}

async fn list_pending_approvals(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
) -> std::result::Result<Json<serde_json::Value>, V3Error> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let approvals = tokio::task::spawn_blocking(move || store.list_pending_approvals(uid))
        .await
        .map_err(V3Error::internal)?
        .map_err(V3Error::internal)?;
    Ok(Json(json!({ "approvals": approvals })))
}

async fn get_approval(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(id): Path<String>,
) -> std::result::Result<Json<serde_json::Value>, V3Error> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let rec = tokio::task::spawn_blocking(move || store.get_vault_approval(uid, &id))
        .await
        .map_err(V3Error::internal)?
        .map_err(V3Error::internal)?;
    match rec {
        Some(r) => Ok(Json(json!(r))),
        None => Err(V3Error::not_found("approval request not found")),
    }
}

#[derive(Debug, Deserialize)]
struct ResolveApprovalReq {
    approve: bool,
    sealed_response: Option<EcdhWrappedEnvelope>,
    resolved_by: Option<String>,
}

async fn resolve_approval(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Path(id): Path<String>,
    Json(req): Json<ResolveApprovalReq>,
) -> std::result::Result<Json<serde_json::Value>, V3Error> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let actor = req
        .resolved_by
        .or(auth.device_hint)
        .unwrap_or_else(|| auth.handle.clone());
    let rec = tokio::task::spawn_blocking(move || {
        store.resolve_vault_approval(uid, &id, req.approve, req.sealed_response.as_ref(), &actor)
    })
    .await
    .map_err(V3Error::internal)?
    .map_err(|e| V3Error::bad(e.to_string()))?;

    let _ = state.events_tx.send(SseMessage::ApprovalUpdated {
        user_id: uid,
        approval_id: rec.id.clone(),
        status: rec.status.clone(),
    });
    Ok(Json(json!(rec)))
}

#[derive(Debug, Deserialize)]
struct AuditQuery {
    limit: Option<usize>,
}

async fn list_vault_audit(
    State(state): State<Arc<AppState>>,
    Extension(auth): Extension<AuthUser>,
    Query(q): Query<AuditQuery>,
) -> std::result::Result<Json<serde_json::Value>, V3Error> {
    let store = state.store.clone();
    let uid = auth.user_id;
    let limit = q.limit.unwrap_or(50);
    let entries = tokio::task::spawn_blocking(move || store.list_vault_audit(uid, limit))
        .await
        .map_err(V3Error::internal)?
        .map_err(V3Error::internal)?;
    Ok(Json(json!({ "audit": entries })))
}
