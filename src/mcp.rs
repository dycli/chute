//! `chute mcp`: a lightweight stdio MCP server (newline-delimited JSON-RPC 2.0)
//! exposing Chute's 3 baskets (Drop/Clipboard, Sync, Crate) and share links
//! over the Chute HTTP API.

use crate::client::{ChuteClient, DriveCommitResult, run_with_injected_secrets};
use crate::config::Config;
use crate::drive::Space;
use crate::store::{default_filename_for_mime, format_bytes, unique_download_path};
use anyhow::Result;
use base64::Engine;
use serde_json::{Value, json};
use std::path::PathBuf;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

const SMALL_BINARY_PREVIEW_MAX: u64 = 4096;
const DRIVE_INLINE_TEXT_MAX: usize = 65_536;

pub const RULES: &str = "\
Chute is the all-in-one cross-device clipboard, instant AirDrop, Sync folder, on-demand Crate, Shared Folders, Zero-Knowledge Vault, and file sharing service.
- Drop (Clipboard & AirDrop): clipboard_list, clipboard_read, clipboard_push (supports target_device), devices_list.
- Sync / Crate / Shared Folders: spaces_list, drive_list, drive_read, drive_put, drive_move, drive_share (space can be 'sync', 'crate', or 'shared-<slug>').
- Zero-Knowledge Vault (1Password Environments + Anomaly JIT approval model):
  - vault_list_refs lists ONLY agent-opted secret metadata & references (NEVER raw secret values).
  - vault_run_with_secrets requests live multi-device approval from the user, injects approved secrets into a command's environment variables, and redacts secret values from stdout/stderr so raw credentials never enter the LLM context.";

pub fn tools() -> Value {
    let schema = |props: Value, req: &[&str]| {
        json!({
            "type": "object",
            "properties": props,
            "required": req
        })
    };
    json!([
        {
            "name": "clipboard_list",
            "description": "List recent Drop/clipboard items newest first, optionally filtered by a case-insensitive substring query.",
            "inputSchema": schema(
                json!({
                    "limit": { "type": "integer", "description": "Maximum number of items to return (default 20, max 200)" },
                    "query": { "type": "string", "description": "Optional substring filter matching preview, filename, text, or device" }
                }),
                &[]
            ),
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "clipboard_read",
            "description": "Read a Drop/clipboard item by id. Returns full text for text/url items, or metadata for binary items (and writes raw bytes to save_to if provided).",
            "inputSchema": schema(
                json!({
                    "id": { "type": "integer", "description": "Item id from clipboard_list" },
                    "save_to": { "type": "string", "description": "Optional local file or directory path to save the raw item content" }
                }),
                &["id"]
            ),
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "clipboard_push",
            "description": "Drop text/URL or a local file into Chute so connected devices (or a single target_device) receive it immediately.",
            "inputSchema": schema(
                json!({
                    "text": { "type": "string", "description": "Text or URL to push (mutually exclusive with file_path)" },
                    "file_path": { "type": "string", "description": "Path to a local file to upload (mutually exclusive with text)" },
                    "filename": { "type": "string", "description": "Optional filename override when uploading file_path" },
                    "target_device": { "type": "string", "description": "Optional device name (from devices_list) for a targeted AirDrop-style delivery" }
                }),
                &[]
            ),
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "devices_list",
            "description": "List currently connected Chute devices online right now.",
            "inputSchema": schema(json!({}), &[]),
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "drive_list",
            "description": "List or search files and folders in Sync ('sync') or Crate ('crate'/'vault').",
            "inputSchema": schema(
                json!({
                    "space": { "type": "string", "enum": ["sync", "crate", "vault"], "description": "Basket to list: 'sync' or 'crate' (alias 'vault')" },
                    "prefix": { "type": "string", "description": "Optional folder path prefix (e.g. 'projects/notes')" },
                    "recursive": { "type": "boolean", "description": "If true, list all descendants recursively" },
                    "query": { "type": "string", "description": "Optional case-insensitive substring search across paths" }
                }),
                &["space"]
            ),
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "drive_read",
            "description": "Read a file from Sync or Crate. Returns UTF-8 text inline (up to 64 KiB) or downloads raw bytes to save_to.",
            "inputSchema": schema(
                json!({
                    "space": { "type": "string", "enum": ["sync", "crate", "vault"], "description": "Basket: 'sync' or 'crate'" },
                    "path": { "type": "string", "description": "Normalized relative file path (e.g. 'notes/todo.md')" },
                    "save_to": { "type": "string", "description": "Optional local path to save the file (recommended for binary or large files)" }
                }),
                &["space", "path"]
            ),
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "drive_put",
            "description": "Upload text or a local file into Sync or Crate using resumable 4 MiB content-addressed chunk deduplication.",
            "inputSchema": schema(
                json!({
                    "space": { "type": "string", "enum": ["sync", "crate", "vault"], "description": "Destination basket: 'sync' or 'crate'" },
                    "path": { "type": "string", "description": "Destination relative path (e.g. 'reports/q4.pdf')" },
                    "text": { "type": "string", "description": "UTF-8 text content to write (mutually exclusive with file_path)" },
                    "file_path": { "type": "string", "description": "Local file path to upload (mutually exclusive with text)" }
                }),
                &["space", "path"]
            ),
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "drive_move",
            "description": "Instant zero-reupload move or rename within a basket or between Sync and Crate.",
            "inputSchema": schema(
                json!({
                    "from_space": { "type": "string", "enum": ["sync", "crate", "vault"] },
                    "from_path": { "type": "string" },
                    "to_space": { "type": "string", "enum": ["sync", "crate", "vault"] },
                    "to_path": { "type": "string" }
                }),
                &["from_space", "from_path", "to_space", "to_path"]
            ),
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "drive_share",
            "description": "Create a public share URL (/s/<token>) for a file or folder in Sync or Crate.",
            "inputSchema": schema(
                json!({
                    "space": { "type": "string", "enum": ["sync", "crate", "vault"] },
                    "path": { "type": "string", "description": "Path to file or folder to share" },
                    "expires_in_secs": { "type": "integer", "description": "Optional lifetime in seconds (e.g. 86400 for 24h)" },
                    "max_downloads": { "type": "integer", "description": "Optional burn-after-N download limit (e.g. 1)" },
                    "password": { "type": "string", "description": "Optional password to protect the share link" },
                    "snapshot": { "type": "boolean", "description": "If true, freeze the share to the file's current revision" },
                    "label": { "type": "string", "description": "Optional human label for the share" }
                }),
                &["space", "path"]
            ),
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "openWorldHint": true
            }
        },
        {
            "name": "spaces_list",
            "description": "List shared folders (spaces) the current user belongs to, along with role and personal Sync/Crate mode.",
            "inputSchema": schema(json!({}), &[]),
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "vault_list_refs",
            "description": "List agent-eligible secret references in Chute Vault (metadata and env var names ONLY — never returns raw secret values).",
            "inputSchema": schema(json!({}), &[]),
            "annotations": {
                "readOnlyHint": true,
                "destructiveHint": false,
                "openWorldHint": false
            }
        },
        {
            "name": "vault_run_with_secrets",
            "description": "Request live multi-device approval from the user for a Chute Vault secret, inject the approved values directly into a command's environment variables, and return redacted stdout/stderr so raw secrets never enter context.",
            "inputSchema": schema(
                json!({
                    "item_id": { "type": "string", "description": "Vault item_id from vault_list_refs" },
                    "fields": { "type": "array", "items": { "type": "string" }, "description": "Optional field/env names to inject (defaults to item's mapped env vars)" },
                    "reason": { "type": "string", "description": "Clear human-readable reason shown in the multi-device approval prompt" },
                    "program": { "type": "string", "description": "Executable to run with injected environment variables" },
                    "args": { "type": "array", "items": { "type": "string" }, "description": "Arguments passed to program" },
                    "timeout_secs": { "type": "integer", "description": "Seconds to wait for user approval (default 90)" }
                }),
                &["item_id", "reason", "program"]
            ),
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "openWorldHint": true
            }
        }
    ])
}

pub async fn call_tool(
    client: &ChuteClient,
    name: &str,
    args: &Value,
) -> std::result::Result<String, String> {
    match name {
        "clipboard_list" => {
            let limit = args["limit"]
                .as_u64()
                .map(|n| n.clamp(1, 200) as usize)
                .or(Some(20));
            let query = args["query"].as_str();
            let items = client
                .list_items(limit, None, query)
                .await
                .map_err(|e| format!("clipboard_list failed: {e}"))?;
            if items.is_empty() {
                return Ok("No clipboard items found.".to_owned());
            }
            let mut out = String::new();
            for item in items {
                let target = item
                    .target_device
                    .as_deref()
                    .map(|t| format!(" -> {t}"))
                    .unwrap_or_default();
                out.push_str(&format!(
                    "#{} [{}] {} ({}) from {}{}: {}\n",
                    item.id,
                    item.kind,
                    item.mime,
                    format_bytes(item.size),
                    item.source_device,
                    target,
                    item.preview
                ));
            }
            Ok(out.trim_end().to_owned())
        }
        "clipboard_read" => {
            let Some(id) = args["id"].as_i64() else {
                return Err("clipboard_read requires integer 'id'".to_owned());
            };
            let save_to = args["save_to"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let meta = client
                .get_item(id)
                .await
                .map_err(|e| format!("clipboard_read failed: {e}"))?;

            if let Some(dest_str) = save_to {
                let dest_raw = PathBuf::from(dest_str);
                let dest = if dest_raw.is_dir() {
                    let fallback = default_filename_for_mime(&meta.kind, &meta.mime);
                    let fname = meta.filename.as_deref().unwrap_or(fallback);
                    unique_download_path(&dest_raw, fname)
                } else {
                    dest_raw
                };
                let n = client
                    .download_to_file(id, &dest)
                    .await
                    .map_err(|e| format!("saving item #{id} failed: {e}"))?;
                return Ok(format!(
                    "Saved item #{} ({}, {}, sha256={}) -> {} ({} bytes)",
                    meta.id,
                    meta.kind,
                    meta.mime,
                    meta.sha256,
                    dest.display(),
                    n
                ));
            }

            if meta.kind == "text" || meta.kind == "url" {
                let text = match meta.text {
                    Some(t) => t,
                    None => {
                        let bytes = client
                            .download_bytes(id)
                            .await
                            .map_err(|e| format!("reading item #{id} content failed: {e}"))?;
                        String::from_utf8_lossy(&bytes).into_owned()
                    }
                };
                return Ok(format!(
                    "id: {}\nkind: {}\nmime: {}\nsize: {}\nsource_device: {}\nsha256: {}\n\n{}",
                    meta.id, meta.kind, meta.mime, meta.size, meta.source_device, meta.sha256, text
                ));
            }

            let mut msg = format!(
                "id: {}\nkind: {}\nmime: {}\nfilename: {}\nsize: {} ({})\nsource_device: {}\nsha256: {}\ncreated_at: {}",
                meta.id,
                meta.kind,
                meta.mime,
                meta.filename.as_deref().unwrap_or("(none)"),
                meta.size,
                format_bytes(meta.size),
                meta.source_device,
                meta.sha256,
                meta.created_at
            );
            if meta.size <= SMALL_BINARY_PREVIEW_MAX {
                if let Ok(bytes) = client.download_bytes(id).await {
                    let b64 = base64::engine::general_purpose::STANDARD.encode(&bytes);
                    msg.push_str(&format!("\nbase64: {b64}"));
                }
            } else {
                msg.push_str(
                    "\nnote: binary payload omitted from context; call clipboard_read with save_to to write it to disk.",
                );
            }
            Ok(msg)
        }
        "clipboard_push" => {
            let text = args["text"].as_str();
            let file_path = args["file_path"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let filename = args["filename"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let target_device = args["target_device"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let mcp_client = client.with_device("bridge-mcp");
            match (text, file_path) {
                (Some(_), Some(_)) => {
                    Err("provide either 'text' or 'file_path', not both".to_owned())
                }
                (None, None) => Err("provide either 'text' or 'file_path'".to_owned()),
                (Some(t), None) => {
                    let item = mcp_client
                        .push_text_targeted(t, None, target_device)
                        .await
                        .map_err(|e| format!("clipboard_push failed: {e}"))?;
                    let dest = target_device
                        .map(|d| format!(" -> {d}"))
                        .unwrap_or_default();
                    Ok(format!(
                        "Pushed #{} [{}] ({}, sha256={}) from {}{}",
                        item.id,
                        item.kind,
                        format_bytes(item.size),
                        item.sha256,
                        item.source_device,
                        dest
                    ))
                }
                (None, Some(path)) => {
                    let item = mcp_client
                        .upload_file_targeted(std::path::Path::new(path), filename, target_device)
                        .await
                        .map_err(|e| format!("clipboard_push failed: {e}"))?;
                    let dest = target_device
                        .map(|d| format!(" -> {d}"))
                        .unwrap_or_default();
                    Ok(format!(
                        "Pushed #{} [{}] {} ({}, sha256={}) from {}{}",
                        item.id,
                        item.kind,
                        item.filename.as_deref().unwrap_or("file"),
                        format_bytes(item.size),
                        item.sha256,
                        item.source_device,
                        dest
                    ))
                }
            }
        }
        "devices_list" => {
            let devs = client
                .list_devices()
                .await
                .map_err(|e| format!("devices_list failed: {e}"))?;
            if devs.is_empty() {
                return Ok("No devices currently connected.".to_owned());
            }
            let lines: Vec<String> = devs
                .into_iter()
                .map(|d| format!("{} ({} active stream)", d.device, d.connections))
                .collect();
            Ok(lines.join("\n"))
        }
        "drive_list" => {
            let space_str = args["space"]
                .as_str()
                .ok_or_else(|| "drive_list requires 'space' ('sync' or 'crate')".to_owned())?;
            let space = Space::parse(space_str).map_err(|e| e.to_string())?;
            let prefix = args["prefix"].as_str();
            let recursive = args["recursive"].as_bool().unwrap_or(false);
            let query = args["query"].as_str();
            let nodes = client
                .drive_list(space.clone(), prefix, recursive, query)
                .await
                .map_err(|e| format!("drive_list failed: {e}"))?;
            if nodes.is_empty() {
                return Ok(format!("No items in {}.", space.as_str()));
            }
            let mut out = String::new();
            for n in nodes {
                if n.kind == "dir" {
                    out.push_str(&format!("[dir]  {}/ (rev {})\n", n.path, n.rev));
                } else {
                    out.push_str(&format!(
                        "[file] {} ({}, {}, rev {}, by {})\n",
                        n.path,
                        format_bytes(n.size),
                        n.mime,
                        n.rev,
                        n.updated_by
                    ));
                }
            }
            Ok(out.trim_end().to_owned())
        }
        "drive_read" => {
            let space_str = args["space"]
                .as_str()
                .ok_or_else(|| "drive_read requires 'space'".to_owned())?;
            let space = Space::parse(space_str).map_err(|e| e.to_string())?;
            let path = args["path"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "drive_read requires 'path'".to_owned())?;
            let save_to = args["save_to"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            if let Some(dest_str) = save_to {
                let dest = PathBuf::from(dest_str);
                let n = client
                    .drive_download_to_file(space.clone(), path, &dest)
                    .await
                    .map_err(|e| format!("drive_read save failed: {e}"))?;
                return Ok(format!(
                    "Saved {}:{} -> {} ({} bytes)",
                    space.as_str(),
                    path,
                    dest.display(),
                    n
                ));
            }

            let bytes = client
                .drive_download_bytes(space.clone(), path)
                .await
                .map_err(|e| format!("drive_read failed: {e}"))?;
            if bytes.len() > DRIVE_INLINE_TEXT_MAX {
                return Ok(format!(
                    "{}:{} is {} ({} bytes); omitted from context. Pass save_to to write it to disk.",
                    space.as_str(),
                    path,
                    format_bytes(bytes.len() as u64),
                    bytes.len()
                ));
            }
            match String::from_utf8(bytes) {
                Ok(text) => Ok(text),
                Err(err) => {
                    let raw = err.into_bytes();
                    Ok(format!(
                        "{}:{} is binary ({} bytes); pass save_to to write it to disk.",
                        space.as_str(),
                        path,
                        raw.len()
                    ))
                }
            }
        }
        "drive_put" => {
            let space_str = args["space"]
                .as_str()
                .ok_or_else(|| "drive_put requires 'space'".to_owned())?;
            let space = Space::parse(space_str).map_err(|e| e.to_string())?;
            let path = args["path"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| "drive_put requires 'path'".to_owned())?;
            let text = args["text"].as_str();
            let file_path = args["file_path"]
                .as_str()
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let mcp_client = client.with_device("bridge-mcp");
            let node = match (text, file_path) {
                (Some(_), Some(_)) => {
                    return Err("provide either 'text' or 'file_path', not both".to_owned());
                }
                (None, None) => return Err("provide either 'text' or 'file_path'".to_owned()),
                (Some(t), None) => mcp_client
                    .drive_put_bytes(space, path, t.as_bytes())
                    .await
                    .map_err(|e| format!("drive_put failed: {e}"))?,
                (None, Some(local)) => match mcp_client
                    .drive_put_file(space, std::path::Path::new(local), path, None)
                    .await
                    .map_err(|e| format!("drive_put failed: {e}"))?
                {
                    DriveCommitResult::Committed(n) | DriveCommitResult::Conflict(n) => n,
                },
            };
            Ok(format!(
                "Stored {}:{} ({}, rev {}, sha256={})",
                node.space,
                node.path,
                format_bytes(node.size),
                node.rev,
                node.sha256
            ))
        }
        "drive_move" => {
            let from_space = Space::parse(
                args["from_space"]
                    .as_str()
                    .ok_or_else(|| "drive_move requires 'from_space'".to_owned())?,
            )
            .map_err(|e| e.to_string())?;
            let to_space = Space::parse(
                args["to_space"]
                    .as_str()
                    .ok_or_else(|| "drive_move requires 'to_space'".to_owned())?,
            )
            .map_err(|e| e.to_string())?;
            let from_path = args["from_path"]
                .as_str()
                .ok_or_else(|| "drive_move requires 'from_path'".to_owned())?;
            let to_path = args["to_path"]
                .as_str()
                .ok_or_else(|| "drive_move requires 'to_path'".to_owned())?;
            let mcp_client = client.with_device("bridge-mcp");
            let node = mcp_client
                .drive_move(from_space.clone(), from_path, to_space, to_path)
                .await
                .map_err(|e| format!("drive_move failed: {e}"))?;
            Ok(format!(
                "Moved {}:{} -> {}:{} (rev {})",
                from_space.as_str(),
                from_path,
                node.space,
                node.path,
                node.rev
            ))
        }
        "drive_share" => {
            let space = Space::parse(
                args["space"]
                    .as_str()
                    .ok_or_else(|| "drive_share requires 'space'".to_owned())?,
            )
            .map_err(|e| e.to_string())?;
            let path = args["path"]
                .as_str()
                .ok_or_else(|| "drive_share requires 'path'".to_owned())?;
            let snapshot = args["snapshot"].as_bool().unwrap_or(false);
            let password = args["password"].as_str().filter(|s| !s.is_empty());
            let expires_in_secs = args["expires_in_secs"].as_i64();
            let max_downloads = args["max_downloads"].as_i64();
            let label = args["label"].as_str().filter(|s| !s.is_empty());

            let created = client
                .create_share(
                    space,
                    path,
                    snapshot,
                    password,
                    expires_in_secs,
                    max_downloads,
                    label,
                )
                .await
                .map_err(|e| format!("drive_share failed: {e}"))?;
            Ok(format!(
                "Share link created: {}\nspace: {}\npath: {}\nid: {}",
                created.url, created.share.space, created.share.path, created.share.id
            ))
        }
        "spaces_list" => {
            let spaces = client
                .list_spaces()
                .await
                .map_err(|e| format!("spaces_list failed: {e}"))?;
            if spaces.is_empty() {
                return Ok("No shared spaces found.".to_owned());
            }
            let lines: Vec<String> = spaces
                .into_iter()
                .map(|s| {
                    format!(
                        "{} ({}) role={} mode={} members={}",
                        s.id,
                        s.name,
                        s.my_role,
                        s.my_sync_mode,
                        s.members.len()
                    )
                })
                .collect();
            Ok(lines.join("\n"))
        }
        "vault_list_refs" => {
            let refs = client
                .vault_agent_refs()
                .await
                .map_err(|e| format!("vault_list_refs failed: {e}"))?;
            if refs.is_empty() {
                return Ok(
                    "No agent-eligible vault items found (items default to policy='never')."
                        .to_owned(),
                );
            }
            let lines: Vec<String> = refs
                .into_iter()
                .map(|r| {
                    format!(
                        "{} [{}] {} policy={} env={:?} ref={}",
                        r.item_id, r.kind, r.label, r.policy, r.env_keys, r.reference
                    )
                })
                .collect();
            Ok(lines.join("\n"))
        }
        "vault_run_with_secrets" => {
            let item_id = args["item_id"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "vault_run_with_secrets requires 'item_id'".to_owned())?;
            let reason = args["reason"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "vault_run_with_secrets requires 'reason'".to_owned())?;
            let program = args["program"]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| "vault_run_with_secrets requires 'program'".to_owned())?;
            let fields: Vec<String> = args["fields"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            let cmd_args: Vec<String> = args["args"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            let timeout = args["timeout_secs"].as_u64().unwrap_or(90).clamp(10, 300);

            let secrets = client
                .vault_request_approval_and_wait(
                    item_id,
                    &fields,
                    reason,
                    "inject_only",
                    "bridge-mcp",
                    timeout,
                )
                .await
                .map_err(|e| format!("vault approval failed: {e}"))?;
            let (code, stdout, stderr) = run_with_injected_secrets(program, &cmd_args, &secrets)
                .await
                .map_err(|e| format!("command execution failed: {e}"))?;
            Ok(format!(
                "exit_code: {code}\nstdout:\n{stdout}\nstderr:\n{stderr}"
            ))
        }
        other => Err(format!("no such tool: {other}")),
    }
}

pub async fn handle_line(client: &ChuteClient, line: &str) -> Option<Value> {
    let req: Value = serde_json::from_str(line).ok()?;
    let id = req.get("id")?.clone(); // notifications have no id
    let params = &req["params"];
    let mut reply = match req["method"].as_str().unwrap_or("") {
        "initialize" => json!({
            "result": {
                "protocolVersion": params["protocolVersion"].as_str().unwrap_or("2025-06-18"),
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "chute",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "instructions": RULES
            }
        }),
        "ping" => json!({ "result": {} }),
        "tools/list" => json!({ "result": { "tools": tools() } }),
        "tools/call" => {
            let name = params["name"].as_str().unwrap_or("");
            let args = &params["arguments"];
            let (text, is_error) = match call_tool(client, name, args).await {
                Ok(t) => (t, false),
                Err(t) => (t, true),
            };
            json!({
                "result": {
                    "content": [{ "type": "text", "text": text }],
                    "isError": is_error
                }
            })
        }
        method => json!({
            "error": {
                "code": -32601,
                "message": format!("method not found: {method}")
            }
        }),
    };
    reply["jsonrpc"] = json!("2.0");
    reply["id"] = id;
    Some(reply)
}

pub async fn serve_io<R, W>(client: &ChuteClient, reader: R, mut writer: W) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut lines = reader.lines();
    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(reply) = handle_line(client, trimmed).await {
            let mut encoded = serde_json::to_string(&reply)?;
            encoded.push('\n');
            writer.write_all(encoded.as_bytes()).await?;
            writer.flush().await?;
        }
    }
    Ok(())
}

pub async fn serve(config: &Config) -> Result<()> {
    let token = config.require_token()?.to_owned();
    let client = ChuteClient::new(config.url.clone(), token, "bridge-mcp".to_owned())?;
    let stdin = BufReader::new(tokio::io::stdin());
    let stdout = tokio::io::stdout();
    serve_io(&client, stdin, stdout).await
}
