# Chute

Zero-notification cross-device shared clipboard and file drop tool.

## Components

- `chute serve` — Axum HTTP + SSE server with SQLite (WAL) metadata, streaming content-addressed blob storage, automatic TTL pruning, and an embedded mobile/desktop Web UI.
- `chute watch` — Local Wayland clipboard watcher (`wl-paste` / `wl-copy`) + remote SSE subscriber with password-manager MIME filtering, echo-loop suppression, and non-clobbering downloads.
- `chute list | send | get | copy | delete | clear` — Scriptable CLI (`list` prints `<id>\t<preview>` per line).
- `chute mcp` — Newline-delimited JSON-RPC 2.0 stdio MCP server exposing `clipboard_list`, `clipboard_read`, and `clipboard_push`.

## Configuration

Environment variables override `~/.config/chute/config.toml` (or `$XDG_CONFIG_HOME/chute/config.toml`):

| Variable | Config key | Default |
|---|---|---|
| `CHUTE_URL` | `url` | `http://127.0.0.1:8986` |
| `CHUTE_TOKEN` | `token` | *(required)* |
| `CHUTE_TOKEN_FILE` | `token_file` | *(optional)* |
| `CHUTE_DEVICE` | `device` | host name |
| `CHUTE_DOWNLOADS_DIR` | `downloads_dir` | `~/Downloads` |
| `CHUTE_DATA_DIR` | `data_dir` | `~/.local/share/chute` |
| `CHUTE_LISTEN` | `listen` | `127.0.0.1:8986` |
| `CHUTE_MAX_BYTES` | `max_bytes` | `268435456` (256 MiB) |
| `CHUTE_TTL_SECS` | `ttl_secs` | `2592000` (30 days) |
| `CHUTE_BLOB_TTL_SECS` | `blob_ttl_secs` | `1209600` (14 days) |
| `CHUTE_APK_PATH` | `apk_path` | *(optional)* |

## HTTP API

All `/api/*` endpoints require `Authorization: Bearer <token>` (constant-time verified).

- `GET /health` — `200 {"ok":true,"version":"..."}`
- `GET /` — Embedded Web UI (connects to `/api/events` via `fetch` with Bearer auth)
- `GET /chute.apk` — Streams configured APK if `CHUTE_APK_PATH` exists
- `GET /api/items?limit=50&before=<id>&q=<search>` — List items newest first
- `POST /api/items` — JSON text, `multipart/form-data`, or raw binary streaming upload (`201 Created` or `200 OK` if latest deduped; `413` if above `CHUTE_MAX_BYTES`)
- `GET /api/items/{id}` — Item metadata (includes `text` up to 256 KiB for `text`/`url`)
- `GET /api/items/{id}/content` — Streams raw bytes with `Content-Type`, `Content-Length`, `Content-Disposition`, `ETag`
- `DELETE /api/items/{id}` — Delete one item and unreferenced blob (`204`)
- `DELETE /api/items` — Delete all items and blobs (`204`)
- `GET /api/events` — SSE stream (`event: item`, `event: deleted`, `event: cleared`, 25s keepalive)

## Development

```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
nix flake check
nix build
```
