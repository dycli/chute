//! `chute mcp`: a lightweight stdio MCP server (newline-delimited JSON-RPC 2.0)
//! exposing shared clipboard history and push tools over the Chute HTTP API.

use crate::client::ChuteClient;
use crate::config::Config;
use crate::store::{default_filename_for_mime, format_bytes, unique_download_path};
use anyhow::Result;
use base64::Engine;
use serde_json::{Value, json};
use std::path::PathBuf;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};

const SMALL_BINARY_PREVIEW_MAX: u64 = 4096;

pub const RULES: &str = "\
Chute is the shared cross-device clipboard and file drop service.
Use clipboard_list to browse or search recent items, clipboard_read to fetch full text or save a binary/image/file to disk with save_to, and clipboard_push to send text or a local file to other devices.";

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
            "description": "List recent shared clipboard items newest first, optionally filtered by a case-insensitive substring query.",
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
            "description": "Read a clipboard item by id. Returns full text for text/url items, or metadata for binary items (and writes raw bytes to save_to if provided).",
            "inputSchema": schema(
                json!({
                    "id": { "type": "integer", "description": "Clipboard item id from clipboard_list" },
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
            "description": "Push text/URL or a local file into Chute so connected devices receive it.",
            "inputSchema": schema(
                json!({
                    "text": { "type": "string", "description": "Text or URL to push (mutually exclusive with file_path)" },
                    "file_path": { "type": "string", "description": "Path to a local file to upload (mutually exclusive with text)" },
                    "filename": { "type": "string", "description": "Optional filename override when uploading file_path" }
                }),
                &[]
            ),
            "annotations": {
                "readOnlyHint": false,
                "destructiveHint": false,
                "openWorldHint": false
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
                out.push_str(&format!(
                    "#{} [{}] {} ({}) from {}: {}\n",
                    item.id,
                    item.kind,
                    item.mime,
                    format_bytes(item.size),
                    item.source_device,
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

            let mcp_client = client.with_device("bridge-mcp");
            match (text, file_path) {
                (Some(_), Some(_)) => {
                    Err("provide either 'text' or 'file_path', not both".to_owned())
                }
                (None, None) => Err("provide either 'text' or 'file_path'".to_owned()),
                (Some(t), None) => {
                    let item = mcp_client
                        .push_text(t, None)
                        .await
                        .map_err(|e| format!("clipboard_push failed: {e}"))?;
                    Ok(format!(
                        "Pushed #{} [{}] ({}, sha256={}) from {}",
                        item.id,
                        item.kind,
                        format_bytes(item.size),
                        item.sha256,
                        item.source_device
                    ))
                }
                (None, Some(path)) => {
                    let item = mcp_client
                        .upload_file(std::path::Path::new(path), filename)
                        .await
                        .map_err(|e| format!("clipboard_push failed: {e}"))?;
                    Ok(format!(
                        "Pushed #{} [{}] {} ({}, sha256={}) from {}",
                        item.id,
                        item.kind,
                        item.filename.as_deref().unwrap_or("file"),
                        format_bytes(item.size),
                        item.sha256,
                        item.source_device
                    ))
                }
            }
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
