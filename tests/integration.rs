use anyhow::Result;
use chute::client::ChuteClient;
use chute::clipboard::Clipboard;
use chute::mcp;
use chute::server::{AppState, build_router};
use chute::store::{ItemMeta, Store, format_list_line, sha256_hex};
use chute::watch::Watcher;
use futures_util::StreamExt;
use reqwest::StatusCode;
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, ETAG};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tempfile::TempDir;
use tokio::net::TcpListener;

struct TestServer {
    _tmp: TempDir,
    addr: SocketAddr,
    base_url: String,
    token: String,
    store: Arc<Store>,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

async fn spawn_server(max_bytes: u64, apk_path: Option<PathBuf>) -> TestServer {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(Store::open(tmp.path(), 3600, 3600).unwrap());
    let token = "test-secret-token-123".to_owned();
    let state = AppState::new(store.clone(), token.clone(), max_bytes, apk_path);
    let app = build_router(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    TestServer {
        _tmp: tmp,
        addr,
        base_url: format!("http://{addr}"),
        token,
        store,
        handle,
    }
}

#[derive(Default, Clone)]
struct MockClipboardState {
    mimes: Vec<String>,
    data: HashMap<String, Vec<u8>>,
    writes: Vec<(String, Vec<u8>)>,
}

#[derive(Default, Clone)]
struct MockClipboard {
    inner: Arc<Mutex<MockClipboardState>>,
}

impl MockClipboard {
    fn set(&self, mimes: Vec<(&str, Vec<u8>)>) {
        let mut st = self.inner.lock().unwrap();
        st.mimes = mimes.iter().map(|(m, _)| (*m).to_owned()).collect();
        st.data = mimes.into_iter().map(|(m, d)| (m.to_owned(), d)).collect();
    }

    fn writes(&self) -> Vec<(String, Vec<u8>)> {
        self.inner.lock().unwrap().writes.clone()
    }
}

impl Clipboard for MockClipboard {
    async fn list_mime_types(&self) -> Result<Vec<String>> {
        Ok(self.inner.lock().unwrap().mimes.clone())
    }

    async fn read_mime(&self, mime: &str) -> Result<Vec<u8>> {
        Ok(self
            .inner
            .lock()
            .unwrap()
            .data
            .get(mime)
            .cloned()
            .unwrap_or_default())
    }

    async fn write_text(&self, text: &str) -> Result<()> {
        let mut st = self.inner.lock().unwrap();
        let bytes = text.as_bytes().to_vec();
        st.mimes = vec!["text/plain;charset=utf-8".to_owned()];
        st.data.clear();
        st.data
            .insert("text/plain;charset=utf-8".to_owned(), bytes.clone());
        st.writes
            .push(("text/plain;charset=utf-8".to_owned(), bytes));
        Ok(())
    }

    async fn write_bytes(&self, mime: &str, bytes: &[u8]) -> Result<()> {
        let mut st = self.inner.lock().unwrap();
        st.mimes = vec![mime.to_owned()];
        st.data.clear();
        st.data.insert(mime.to_owned(), bytes.to_vec());
        st.writes.push((mime.to_owned(), bytes.to_vec()));
        Ok(())
    }
}

#[tokio::test]
async fn http_auth_health_web_ui_and_apk() {
    let apk_tmp = TempDir::new().unwrap();
    let apk_file = apk_tmp.path().join("chute.apk");
    std::fs::write(&apk_file, b"PK\x03\x04fake-apk").unwrap();

    let srv = spawn_server(1024 * 1024, Some(apk_file)).await;
    let http = reqwest::Client::new();

    // /health requires no auth.
    let h = http
        .get(format!("{}/health", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(h.status(), StatusCode::OK);
    let h_json: Value = h.json().await.unwrap();
    assert_eq!(h_json["ok"], json!(true));

    // / serves embedded Web UI without auth.
    let ui = http.get(format!("{}/", srv.base_url)).send().await.unwrap();
    assert_eq!(ui.status(), StatusCode::OK);
    let html = ui.text().await.unwrap();
    assert!(html.contains("chute://setup"));
    assert!(html.contains("/api/events"));

    // /chute.apk serves configured APK with Android MIME type.
    let apk = http
        .get(format!("{}/chute.apk", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(apk.status(), StatusCode::OK);
    assert_eq!(
        apk.headers().get(CONTENT_TYPE).unwrap(),
        "application/vnd.android.package-archive"
    );
    assert_eq!(apk.bytes().await.unwrap().as_ref(), b"PK\x03\x04fake-apk");

    // /api/items rejects missing or wrong token with 401.
    let no_auth = http
        .get(format!("{}/api/items", srv.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(no_auth.status(), StatusCode::UNAUTHORIZED);

    let wrong = http
        .get(format!("{}/api/items", srv.base_url))
        .header(AUTHORIZATION, "Bearer wrong-token")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    // Correct Bearer token succeeds with 200.
    let ok = http
        .get(format!("{}/api/items", srv.base_url))
        .header(AUTHORIZATION, format!("Bearer {}", srv.token))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    // Server without APK configured returns 404.
    let srv_no_apk = spawn_server(1024, None).await;
    let missing_apk = http
        .get(format!("{}/chute.apk", srv_no_apk.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(missing_apk.status(), StatusCode::NOT_FOUND);
    let _ = srv.addr;
}

#[tokio::test]
async fn uploads_json_multipart_raw_limits_dedup_and_gc() {
    let srv = spawn_server(256, None).await;
    let http = reqwest::Client::new();
    let auth = format!("Bearer {}", srv.token);

    // 1. JSON text & URL auto-detection.
    let r1 = http
        .post(format!("{}/api/items", srv.base_url))
        .header(AUTHORIZATION, &auth)
        .json(&json!({ "text": "https://nixos.org/manual", "source_device": "laptop" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::CREATED);
    let item1: ItemMeta = r1.json().await.unwrap();
    assert_eq!(item1.kind, "url");
    assert_eq!(item1.text.as_deref(), Some("https://nixos.org/manual"));
    assert_eq!(
        format_list_line(&item1),
        format!("{}\thttps://nixos.org/manual", item1.id)
    );

    // Exact duplicate of latest returns 200 OK with same id.
    let r1_dup = http
        .post(format!("{}/api/items", srv.base_url))
        .header(AUTHORIZATION, &auth)
        .json(&json!({ "text": "https://nixos.org/manual", "source_device": "phone" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1_dup.status(), StatusCode::OK);
    let item1_dup: ItemMeta = r1_dup.json().await.unwrap();
    assert_eq!(item1_dup.id, item1.id);

    // 2. Multipart upload with streaming file.
    let png_bytes = b"\x89PNG\r\n\x1a\nfake-image-payload".to_vec();
    let part = reqwest::multipart::Part::bytes(png_bytes.clone())
        .file_name("../../evil/shot.png")
        .mime_str("image/png")
        .unwrap();
    let form = reqwest::multipart::Form::new()
        .text("source_device", "phone")
        .part("file", part);
    let r2 = http
        .post(format!("{}/api/items", srv.base_url))
        .header(AUTHORIZATION, &auth)
        .multipart(form)
        .send()
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::CREATED);
    let item2: ItemMeta = r2.json().await.unwrap();
    assert_eq!(item2.kind, "image");
    assert_eq!(item2.filename.as_deref(), Some("shot.png"));
    assert_eq!(item2.sha256, sha256_hex(&png_bytes));

    // Verify /content returns raw bytes, Content-Type, Content-Disposition, and ETag.
    let content_resp = http
        .get(format!("{}/api/items/{}/content", srv.base_url, item2.id))
        .header(AUTHORIZATION, &auth)
        .send()
        .await
        .unwrap();
    assert_eq!(content_resp.status(), StatusCode::OK);
    assert_eq!(
        content_resp.headers().get(CONTENT_TYPE).unwrap(),
        "image/png"
    );
    assert_eq!(
        content_resp.headers().get(ETAG).unwrap(),
        &format!("\"{}\"", item2.sha256)
    );
    assert_eq!(content_resp.bytes().await.unwrap().as_ref(), &png_bytes);

    // 3. Raw binary upload with X-Chute-* headers.
    let raw_data = b"hello binary file!".to_vec();
    let r3 = http
        .post(format!("{}/api/items", srv.base_url))
        .header(AUTHORIZATION, &auth)
        .header(CONTENT_TYPE, "application/octet-stream")
        .header("X-Chute-Filename", "report.bin")
        .header("X-Chute-Device", "water")
        .header("X-Chute-Kind", "file")
        .body(raw_data.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::CREATED);
    let item3: ItemMeta = r3.json().await.unwrap();
    assert_eq!(item3.kind, "file");
    assert_eq!(item3.filename.as_deref(), Some("report.bin"));
    let item3_blob = srv
        .store
        .blobs_dir()
        .join(&item3.sha256[..2])
        .join(&item3.sha256);
    assert!(item3_blob.exists());

    // 4. Max bytes (256) enforcement -> 413 Payload Too Large across JSON, raw, multipart.
    let too_big = vec![b'x'; 300];
    let r_big_raw = http
        .post(format!("{}/api/items", srv.base_url))
        .header(AUTHORIZATION, &auth)
        .header(CONTENT_TYPE, "application/octet-stream")
        .body(too_big.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(r_big_raw.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let big_part = reqwest::multipart::Part::bytes(too_big.clone()).file_name("huge.bin");
    let big_form = reqwest::multipart::Form::new().part("file", big_part);
    let r_big_mp = http
        .post(format!("{}/api/items", srv.base_url))
        .header(AUTHORIZATION, &auth)
        .multipart(big_form)
        .send()
        .await
        .unwrap();
    assert_eq!(r_big_mp.status(), StatusCode::PAYLOAD_TOO_LARGE);

    let r_big_json = http
        .post(format!("{}/api/items", srv.base_url))
        .header(AUTHORIZATION, &auth)
        .json(&json!({ "text": "a".repeat(300) }))
        .send()
        .await
        .unwrap();
    assert_eq!(r_big_json.status(), StatusCode::PAYLOAD_TOO_LARGE);

    // 5. Re-pushing older item1 moves it to top with fresh id (201 Created).
    let r1_again = http
        .post(format!("{}/api/items", srv.base_url))
        .header(AUTHORIZATION, &auth)
        .json(&json!({ "text": "https://nixos.org/manual", "source_device": "desktop" }))
        .send()
        .await
        .unwrap();
    assert_eq!(r1_again.status(), StatusCode::CREATED);
    let item1_moved: ItemMeta = r1_again.json().await.unwrap();
    assert!(item1_moved.id > item3.id);

    // Search & pagination.
    let client = ChuteClient::new(srv.base_url.clone(), srv.token.clone(), "cli".into()).unwrap();
    let searched = client
        .list_items(Some(50), None, Some("REPORT"))
        .await
        .unwrap();
    assert_eq!(searched.len(), 1);
    assert_eq!(searched[0].id, item3.id);

    let page1 = client.list_items(Some(2), None, None).await.unwrap();
    assert_eq!(page1.len(), 2);
    let page2 = client
        .list_items(Some(2), Some(page1[1].id), None)
        .await
        .unwrap();
    assert_eq!(page2.len(), 1);

    // Delete item3 -> blob GC'd on disk.
    client.delete_item(item3.id).await.unwrap();
    assert!(!item3_blob.exists());

    // Clear all -> remaining blobs GC'd too.
    let item2_blob = srv
        .store
        .blobs_dir()
        .join(&item2.sha256[..2])
        .join(&item2.sha256);
    assert!(item2_blob.exists());
    client.clear_items().await.unwrap();
    assert!(!item2_blob.exists());
    assert!(
        client
            .list_items(None, None, None)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn sse_live_events_item_deleted_cleared_and_no_dup_broadcast() {
    let srv = spawn_server(1024 * 1024, None).await;
    let client = ChuteClient::new(srv.base_url.clone(), srv.token.clone(), "dev1".into()).unwrap();

    let sse_resp = client.subscribe_events().await.unwrap();
    assert_eq!(sse_resp.headers().get("cache-control").unwrap(), "no-cache");
    assert_eq!(sse_resp.headers().get("x-accel-buffering").unwrap(), "no");

    let mut stream = sse_resp.bytes_stream();
    let collect_events = tokio::spawn(async move {
        let mut received: Vec<(String, Value)> = Vec::new();
        let mut buf = String::new();
        let mut ev = String::new();
        let mut data = Vec::new();
        while received.len() < 3 {
            let chunk = tokio::time::timeout(Duration::from_secs(5), stream.next())
                .await
                .expect("SSE timeout")
                .expect("SSE closed")
                .expect("SSE error");
            buf.push_str(&String::from_utf8_lossy(&chunk));
            while let Some(nl) = buf.find('\n') {
                let line = buf[..nl].trim_end_matches('\r').to_owned();
                buf.drain(..=nl);
                if line.is_empty() {
                    if !data.is_empty() {
                        let payload: Value = serde_json::from_str(&data.join("\n")).unwrap();
                        received.push((std::mem::take(&mut ev), payload));
                        data.clear();
                    }
                } else if let Some(r) = line.strip_prefix("event:") {
                    ev = r.trim().to_owned();
                } else if let Some(r) = line.strip_prefix("data:") {
                    data.push(r.trim_start().to_owned());
                }
            }
        }
        received
    });

    // Push item, push duplicate of latest (should NOT broadcast), delete item, clear all.
    let created = client.push_text("hello sse", None).await.unwrap();
    let dup = client.push_text("hello sse", None).await.unwrap();
    assert_eq!(dup.id, created.id);
    client.delete_item(created.id).await.unwrap();
    client.clear_items().await.unwrap();

    let events = collect_events.await.unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0].0, "item");
    assert_eq!(events[0].1["id"], json!(created.id));
    assert_eq!(events[1].0, "deleted");
    assert_eq!(events[1].1["id"], json!(created.id));
    assert_eq!(events[2].0, "cleared");
    assert_eq!(events[2].1, json!({}));
}

#[tokio::test]
async fn watcher_mock_clipboard_password_skip_echo_suppression_image_file_and_uri_list() {
    let srv = spawn_server(1024 * 1024, None).await;
    let dl_dir = TempDir::new().unwrap();
    let src_dir = TempDir::new().unwrap();

    let local_client = ChuteClient::new(
        srv.base_url.clone(),
        srv.token.clone(),
        "workstation".into(),
    )
    .unwrap();
    let remote_client =
        ChuteClient::new(srv.base_url.clone(), srv.token.clone(), "pixel".into()).unwrap();

    let mock = MockClipboard::default();
    let watcher = Watcher::new(
        mock.clone(),
        local_client.clone(),
        "workstation".into(),
        dl_dir.path().to_path_buf(),
        1024 * 1024,
    );

    // 1. Password-manager MIME type must be skipped.
    mock.set(vec![
        ("text/plain", b"super-secret-password".to_vec()),
        ("x-kde-passwordManagerHint", b"secret".to_vec()),
    ]);
    watcher.handle_local_change().await.unwrap();
    assert!(
        local_client
            .list_items(None, None, None)
            .await
            .unwrap()
            .is_empty()
    );

    // 2. Remote text item -> written to clipboard, and local echo callback does NOT re-upload.
    let remote_text = remote_client.push_text("from phone", None).await.unwrap();
    watcher.handle_remote_item(&remote_text).await.unwrap();
    assert_eq!(mock.writes().len(), 1);
    assert_eq!(mock.writes()[0].1, b"from phone");

    // Simulate wl-paste --watch firing after our clipboard write.
    watcher.handle_local_change().await.unwrap();
    let items_after = local_client.list_items(None, None, None).await.unwrap();
    assert_eq!(items_after.len(), 1);
    assert_eq!(items_after[0].source_device, "pixel");

    // 3. Remote image -> saved to downloads_dir (non-clobbering) AND written to clipboard.
    let img_bytes = b"\x89PNG\r\n\x1a\nremote-screenshot".to_vec();
    let remote_img = remote_client
        .upload_bytes(
            img_bytes.clone(),
            "image/png",
            Some("shot.png"),
            Some("image"),
        )
        .await
        .unwrap();
    watcher.handle_remote_item(&remote_img).await.unwrap();
    assert_eq!(
        std::fs::read(dl_dir.path().join("shot.png")).unwrap(),
        img_bytes
    );
    assert_eq!(mock.writes().last().unwrap().0, "image/png");
    assert_eq!(mock.writes().last().unwrap().1, img_bytes);

    // Receiving another image with same filename does not clobber shot.png.
    let img_bytes2 = b"\x89PNG\r\n\x1a\nremote-screenshot-2".to_vec();
    let remote_img2 = remote_client
        .upload_bytes(
            img_bytes2.clone(),
            "image/png",
            Some("shot.png"),
            Some("image"),
        )
        .await
        .unwrap();
    watcher.handle_remote_item(&remote_img2).await.unwrap();
    assert_eq!(
        std::fs::read(dl_dir.path().join("shot.png")).unwrap(),
        img_bytes
    );
    assert_eq!(
        std::fs::read(dl_dir.path().join("shot (1).png")).unwrap(),
        img_bytes2
    );

    // 4. Remote file -> saved to downloads_dir without overwriting clipboard.
    let writes_before_file = mock.writes().len();
    let pdf_bytes = b"%PDF-1.4 sample".to_vec();
    let remote_file = remote_client
        .upload_bytes(
            pdf_bytes.clone(),
            "application/pdf",
            Some("invoice.pdf"),
            Some("file"),
        )
        .await
        .unwrap();
    watcher.handle_remote_item(&remote_file).await.unwrap();
    assert_eq!(
        std::fs::read(dl_dir.path().join("invoice.pdf")).unwrap(),
        pdf_bytes
    );
    assert_eq!(mock.writes().len(), writes_before_file);

    // 5. Local text/uri-list uploads referenced regular file.
    let drop_file = src_dir.path().join("my note.txt");
    std::fs::write(&drop_file, b"dropped file body").unwrap();
    let uri = format!(
        "# copied files\r\nfile://{}\r\n",
        drop_file.display().to_string().replace(' ', "%20")
    );
    mock.set(vec![("text/uri-list", uri.into_bytes())]);
    watcher.handle_local_change().await.unwrap();

    let all = local_client.list_items(Some(10), None, None).await.unwrap();
    assert_eq!(all[0].filename.as_deref(), Some("my note.txt"));
    assert_eq!(all[0].source_device, "workstation");
    assert_eq!(
        local_client.download_bytes(all[0].id).await.unwrap(),
        b"dropped file body"
    );
}

#[tokio::test]
async fn mcp_stdio_initialize_list_and_all_three_tools() {
    let srv = spawn_server(1024 * 1024, None).await;
    let client =
        ChuteClient::new(srv.base_url.clone(), srv.token.clone(), "bridge-mcp".into()).unwrap();

    let tmp = TempDir::new().unwrap();
    let upload_src = tmp.path().join("sample.bin");
    let big_bin = vec![0x42u8; 5000]; // > 4096 bytes so binary preview is omitted without save_to
    std::fs::write(&upload_src, &big_bin).unwrap();
    let saved_dest = tmp.path().join("downloaded.bin");

    let reqs = vec![
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}), // notification -> no reply
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"clipboard_push","arguments":{"text":"hello from mcp"}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"clipboard_push","arguments":{"file_path":upload_src.to_string_lossy(),"filename":"payload.bin"}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"clipboard_list","arguments":{"limit":10,"query":"payload"}}}),
    ];
    let mut input = String::new();
    for r in reqs {
        input.push_str(&r.to_string());
        input.push('\n');
    }

    let mut out_buf: Vec<u8> = Vec::new();
    mcp::serve_io(
        &client,
        std::io::Cursor::new(input.into_bytes()),
        &mut out_buf,
    )
    .await
    .unwrap();

    let replies: Vec<Value> = String::from_utf8(out_buf)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 5);

    // 1. initialize
    assert_eq!(replies[0]["id"], json!(1));
    assert_eq!(replies[0]["result"]["serverInfo"]["name"], json!("chute"));

    // 2. tools/list
    let tools = replies[1]["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec![
            "clipboard_list",
            "clipboard_read",
            "clipboard_push",
            "devices_list",
            "drive_list",
            "drive_read",
            "drive_put",
            "drive_move",
            "drive_share",
            "spaces_list",
            "vault_list_refs",
            "vault_run_with_secrets",
        ]
    );
    assert_eq!(tools[0]["annotations"]["readOnlyHint"], json!(true));
    assert_eq!(tools[1]["annotations"]["readOnlyHint"], json!(true));
    assert_eq!(tools[2]["annotations"]["readOnlyHint"], json!(false));

    // 3. clipboard_push text -> source_device == bridge-mcp
    assert_eq!(replies[2]["result"]["isError"], json!(false));
    assert!(
        replies[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("bridge-mcp")
    );

    // 4. clipboard_push file -> source_device == bridge-mcp
    assert_eq!(replies[3]["result"]["isError"], json!(false));
    assert!(
        replies[3]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("payload.bin")
    );

    // 5. clipboard_list query
    assert_eq!(replies[4]["result"]["isError"], json!(false));
    let list_text = replies[4]["result"]["content"][0]["text"].as_str().unwrap();
    assert!(list_text.contains("payload.bin"));

    // Now test clipboard_read for text, binary metadata-only, and save_to.
    let items = client.list_items(Some(10), None, None).await.unwrap();
    let bin_item = items.iter().find(|i| i.kind == "file").unwrap();
    let text_item = items.iter().find(|i| i.kind == "text").unwrap();
    assert_eq!(bin_item.source_device, "bridge-mcp");
    assert_eq!(text_item.source_device, "bridge-mcp");

    let read_reqs = format!(
        "{}\n{}\n{}\n",
        json!({"jsonrpc":"2.0","id":10,"method":"tools/call","params":{"name":"clipboard_read","arguments":{"id":text_item.id}}}),
        json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"clipboard_read","arguments":{"id":bin_item.id}}}),
        json!({"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"clipboard_read","arguments":{"id":bin_item.id,"save_to":saved_dest.to_string_lossy()}}}),
    );
    let mut out2: Vec<u8> = Vec::new();
    mcp::serve_io(
        &client,
        std::io::Cursor::new(read_reqs.into_bytes()),
        &mut out2,
    )
    .await
    .unwrap();
    let replies2: Vec<Value> = String::from_utf8(out2)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    assert!(
        replies2[0]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("hello from mcp")
    );
    let bin_meta_text = replies2[1]["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    assert!(bin_meta_text.contains("payload.bin"));
    assert!(bin_meta_text.contains("save_to"));
    assert!(!bin_meta_text.contains("base64:"));

    assert_eq!(replies2[2]["result"]["isError"], json!(false));
    assert_eq!(std::fs::read(&saved_dest).unwrap(), big_bin);
}

#[tokio::test]
async fn cli_binary_send_list_get_delete_and_mcp_process() {
    use tokio::io::AsyncWriteExt;
    use tokio::process::Command;

    let srv = spawn_server(1024 * 1024, None).await;
    let bin = env!("CARGO_BIN_EXE_chute");

    // chute send
    let send_out = Command::new(bin)
        .args(["send", "cli test line"])
        .env("CHUTE_URL", &srv.base_url)
        .env("CHUTE_TOKEN", &srv.token)
        .env("CHUTE_DEVICE", "cli-test")
        .output()
        .await
        .unwrap();
    assert!(send_out.status.success(), "{:?}", send_out);
    let send_line = String::from_utf8(send_out.stdout).unwrap();
    assert_eq!(send_line.trim(), "1\tcli test line");

    // chute list -> <id>\t<preview>
    let list_out = Command::new(bin)
        .args(["list"])
        .env("CHUTE_URL", &srv.base_url)
        .env("CHUTE_TOKEN", &srv.token)
        .output()
        .await
        .unwrap();
    assert!(list_out.status.success());
    assert_eq!(
        String::from_utf8(list_out.stdout).unwrap().trim(),
        "1\tcli test line"
    );

    // chute get 1
    let get_out = Command::new(bin)
        .args(["get", "1"])
        .env("CHUTE_URL", &srv.base_url)
        .env("CHUTE_TOKEN", &srv.token)
        .output()
        .await
        .unwrap();
    assert!(get_out.status.success());
    assert_eq!(get_out.stdout, b"cli test line");

    // chute mcp over real process stdio
    let mut mcp_child = Command::new(bin)
        .args(["mcp"])
        .env("CHUTE_URL", &srv.base_url)
        .env("CHUTE_TOKEN", &srv.token)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = mcp_child.stdin.take().unwrap();
        stdin
            .write_all(
                br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"clipboard_list","arguments":{"limit":5}}}
"#,
            )
            .await
            .unwrap();
        stdin.shutdown().await.unwrap();
    }
    let mcp_out = mcp_child.wait_with_output().await.unwrap();
    assert!(mcp_out.status.success());
    let mcp_lines: Vec<Value> = String::from_utf8(mcp_out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(mcp_lines.len(), 2);
    assert_eq!(mcp_lines[0]["result"]["serverInfo"]["name"], json!("chute"));
    assert!(
        mcp_lines[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("cli test line")
    );

    // chute delete 1
    let del_out = Command::new(bin)
        .args(["delete", "1"])
        .env("CHUTE_URL", &srv.base_url)
        .env("CHUTE_TOKEN", &srv.token)
        .output()
        .await
        .unwrap();
    assert!(del_out.status.success());

    let list_empty = Command::new(bin)
        .args(["list"])
        .env("CHUTE_URL", &srv.base_url)
        .env("CHUTE_TOKEN", &srv.token)
        .output()
        .await
        .unwrap();
    assert!(list_empty.status.success());
    assert!(list_empty.stdout.is_empty());
}

async fn spawn_encrypted_server_with_public()
-> (TestServer, SocketAddr, tokio::task::JoinHandle<()>) {
    let tmp = TempDir::new().unwrap();
    let key_path = tmp.path().join("chunk.key");
    let cipher = chute::crypto::ChunkCipher::load_or_create(&key_path).unwrap();
    assert!(cipher.is_enabled());
    let store = Arc::new(Store::open_with_cipher(tmp.path(), 3600, 3600, cipher).unwrap());
    let token = "test-secret-token-enc".to_owned();

    let pub_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let pub_addr = pub_listener.local_addr().unwrap();
    let pub_url = format!("http://{pub_addr}");

    let state = AppState::new_with_public_url(
        store.clone(),
        token.clone(),
        8 * 1024 * 1024,
        None,
        Some(pub_url),
    );
    let app = build_router(state.clone());
    let pub_app = chute::public_share::build_public_router(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    let pub_handle = tokio::spawn(async move {
        let _ = axum::serve(pub_listener, pub_app).await;
    });
    (
        TestServer {
            _tmp: tmp,
            addr,
            base_url: format!("http://{addr}"),
            token,
            store,
            handle,
        },
        pub_addr,
        pub_handle,
    )
}

#[tokio::test]
async fn encrypted_drive_chunks_delta_dedup_range_and_sync_crate_move() {
    use chute::drive::{CHUNK_SIZE, Space};

    let (srv, _pub_addr, pub_handle) = spawn_encrypted_server_with_public().await;
    let client = ChuteClient::new(srv.base_url.clone(), srv.token.clone(), "water".into()).unwrap();
    let http = reqwest::Client::new();

    // Verify /api/info reports encryption at rest enabled.
    let info: Value = http
        .get(format!("{}/api/info", srv.base_url))
        .header(AUTHORIZATION, format!("Bearer {}", srv.token))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["encryption_at_rest"], json!(true));

    // Upload a 4.5 MiB file spanning 2 chunks into Sync.
    let mut payload = vec![b'A'; CHUNK_SIZE];
    payload.extend_from_slice(b"SECOND-CHUNK-SECRET-MARKER-9999");
    let node = client
        .drive_put_bytes(Space::Sync, "docs/big.bin", &payload)
        .await
        .unwrap();
    assert_eq!(node.chunk_hashes.len(), 2);
    assert_eq!(node.size, payload.len() as u64);

    // Inspect raw chunk files on disk: must start with CHUTE1 ciphertext and NEVER leak plaintext!
    let c2_hash = &node.chunk_hashes[1];
    let c2_disk = std::fs::read(srv.store.chunks_dir().join(&c2_hash[..2]).join(c2_hash)).unwrap();
    assert!(c2_disk.starts_with(b"CHUTE2"));
    assert!(
        !c2_disk
            .windows(b"SECOND-CHUNK-SECRET-MARKER-9999".len())
            .any(|w| w == b"SECOND-CHUNK-SECRET-MARKER-9999"),
        "chunk file on disk must be encrypted ciphertext"
    );

    // Delta dedup: first chunk already exists, only modified second chunk is reported missing.
    let mut modified_c2 = b"NEW-SECOND-CHUNK".to_vec();
    let new_c2_hash = sha256_hex(&modified_c2);
    let missing = client
        .find_missing_chunks(&[node.chunk_hashes[0].clone(), new_c2_hash.clone()])
        .await
        .unwrap();
    assert_eq!(missing, vec![new_c2_hash]);
    modified_c2.clear();

    // HTTP Range (206 Partial Content) decrypts exact byte slice across chunks.
    let range_start = CHUNK_SIZE - 5;
    let range_end = CHUNK_SIZE + 11;
    let range_resp = http
        .get(format!(
            "{}/api/drive/sync/content?path=docs/big.bin",
            srv.base_url
        ))
        .header(AUTHORIZATION, format!("Bearer {}", srv.token))
        .header("Range", format!("bytes={range_start}-{range_end}"))
        .send()
        .await
        .unwrap();
    assert_eq!(range_resp.status(), StatusCode::PARTIAL_CONTENT);
    let slice = range_resp.bytes().await.unwrap();
    assert_eq!(slice.as_ref(), &payload[range_start..=range_end]);

    // Move Sync -> Crate (vault): instant metadata move leaves Sync tombstone + Vault live file.
    let moved = client
        .drive_move(Space::Sync, "docs/big.bin", Space::Vault, "archive/big.bin")
        .await
        .unwrap();
    assert_eq!(moved.space, "vault");
    assert_eq!(moved.path, "archive/big.bin");
    assert_eq!(moved.sha256, node.sha256);

    let sync_live = client
        .drive_list(Space::Sync, None, true, None)
        .await
        .unwrap();
    assert!(!sync_live.iter().any(|n| n.path == "docs/big.bin"));

    let downloaded = client
        .drive_download_bytes(Space::Vault, "archive/big.bin")
        .await
        .unwrap();
    assert_eq!(downloaded, payload);

    // Soft-delete -> Trash -> Restore brings exact bytes back.
    client
        .drive_delete(Space::Vault, "archive/big.bin", false)
        .await
        .unwrap();
    assert!(
        client
            .drive_list(Space::Vault, None, true, None)
            .await
            .unwrap()
            .iter()
            .all(|n| n.path != "archive/big.bin")
    );
    let restore_resp = http
        .post(format!("{}/api/drive/vault/restore", srv.base_url))
        .header(AUTHORIZATION, format!("Bearer {}", srv.token))
        .json(&json!({ "path": "archive/big.bin", "device": "water" }))
        .send()
        .await
        .unwrap();
    assert_eq!(restore_resp.status(), StatusCode::OK);
    assert_eq!(
        client
            .drive_download_bytes(Space::Vault, "archive/big.bin")
            .await
            .unwrap(),
        payload
    );

    pub_handle.abort();
}

#[tokio::test]
async fn three_way_sync_engine_push_pull_delete_and_conflict_recovery() {
    use chute::drive::Space;
    use chute::sync::{SyncStateDb, reconcile_once};

    let srv = spawn_server(4 * 1024 * 1024, None).await;
    let water_dir = TempDir::new().unwrap();
    let earth_dir = TempDir::new().unwrap();
    let state_tmp = TempDir::new().unwrap();

    let water_client =
        ChuteClient::new(srv.base_url.clone(), srv.token.clone(), "water".into()).unwrap();
    let earth_client =
        ChuteClient::new(srv.base_url.clone(), srv.token.clone(), "earth".into()).unwrap();
    let water_db = SyncStateDb::open(&state_tmp.path().join("water.db")).unwrap();
    let earth_db = SyncStateDb::open(&state_tmp.path().join("earth.db")).unwrap();

    // 1. Water creates notes/todo.md -> pushes -> Earth pulls byte-for-byte.
    std::fs::create_dir_all(water_dir.path().join("notes")).unwrap();
    std::fs::write(water_dir.path().join("notes/todo.md"), b"v1 initial").unwrap();

    let s1 = reconcile_once(&water_client, water_dir.path(), &water_db)
        .await
        .unwrap();
    assert!(s1.pushed >= 1);

    let s2 = reconcile_once(&earth_client, earth_dir.path(), &earth_db)
        .await
        .unwrap();
    assert!(s2.pulled >= 1);
    assert_eq!(
        std::fs::read(earth_dir.path().join("notes/todo.md")).unwrap(),
        b"v1 initial"
    );

    // 2. Offline divergent edits on both machines -> zero data loss conflict copy!
    std::fs::write(water_dir.path().join("notes/todo.md"), b"v2 from water").unwrap();
    std::fs::write(
        earth_dir.path().join("notes/todo.md"),
        b"v2 from earth offline",
    )
    .unwrap();

    let s3 = reconcile_once(&water_client, water_dir.path(), &water_db)
        .await
        .unwrap();
    assert_eq!(s3.pushed, 1);

    let s4 = reconcile_once(&earth_client, earth_dir.path(), &earth_db)
        .await
        .unwrap();
    assert_eq!(s4.conflicts, 1);
    // Earth now has water's canonical file AND its own conflict copy!
    assert_eq!(
        std::fs::read(earth_dir.path().join("notes/todo.md")).unwrap(),
        b"v2 from water"
    );
    let conflict_files: Vec<_> = std::fs::read_dir(earth_dir.path().join("notes"))
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains("earth conflict"))
        .collect();
    assert_eq!(conflict_files.len(), 1);
    assert_eq!(
        std::fs::read(earth_dir.path().join("notes").join(&conflict_files[0])).unwrap(),
        b"v2 from earth offline"
    );

    // Water reconciles and receives Earth's conflict copy too!
    let _ = reconcile_once(&water_client, water_dir.path(), &water_db)
        .await
        .unwrap();
    assert_eq!(
        std::fs::read(water_dir.path().join("notes").join(&conflict_files[0])).unwrap(),
        b"v2 from earth offline"
    );

    // 3. Moving file Sync -> Crate removes local Sync copy cleanly while keeping it in Crate!
    water_client
        .drive_move(Space::Sync, "notes/todo.md", Space::Vault, "notes/todo.md")
        .await
        .unwrap();
    let _ = reconcile_once(&water_client, water_dir.path(), &water_db)
        .await
        .unwrap();
    let _ = reconcile_once(&earth_client, earth_dir.path(), &earth_db)
        .await
        .unwrap();
    assert!(!water_dir.path().join("notes/todo.md").exists());
    assert!(!earth_dir.path().join("notes/todo.md").exists());
    assert_eq!(
        water_client
            .drive_download_bytes(Space::Vault, "notes/todo.md")
            .await
            .unwrap(),
        b"v2 from water"
    );
}

#[tokio::test]
async fn targeted_airdrop_presence_and_device_filtering() {
    let srv = spawn_server(1024 * 1024, None).await;
    let earth_client =
        ChuteClient::new(srv.base_url.clone(), srv.token.clone(), "earth".into()).unwrap();
    let water_client =
        ChuteClient::new(srv.base_url.clone(), srv.token.clone(), "water".into()).unwrap();
    let phone_client =
        ChuteClient::new(srv.base_url.clone(), srv.token.clone(), "pixel".into()).unwrap();

    // Open SSE stream from earth -> presence lists earth online.
    let _sse = earth_client.open_event_stream().await.unwrap();
    tokio::time::sleep(Duration::from_millis(60)).await;
    let devs = phone_client.list_devices().await.unwrap();
    assert!(devs.iter().any(|d| d.device == "earth"));

    // Phone drops text specifically targeted to "earth".
    let item = phone_client
        .push_text_targeted("only for earth", None, Some("earth"))
        .await
        .unwrap();
    assert_eq!(item.target_device.as_deref(), Some("earth"));

    let dl_water = TempDir::new().unwrap();
    let dl_earth = TempDir::new().unwrap();
    let water_clip = MockClipboard::default();
    let earth_clip = MockClipboard::default();
    let water_watcher = Watcher::new(
        water_clip.clone(),
        water_client,
        "water".into(),
        dl_water.path().to_path_buf(),
        1024 * 1024,
    );
    let earth_watcher = Watcher::new(
        earth_clip.clone(),
        earth_client,
        "earth".into(),
        dl_earth.path().to_path_buf(),
        1024 * 1024,
    );

    water_watcher.handle_remote_item(&item).await.unwrap();
    earth_watcher.handle_remote_item(&item).await.unwrap();
    assert!(
        water_clip.writes().is_empty(),
        "water must ignore drop targeted to earth"
    );
    assert_eq!(earth_clip.writes().len(), 1);
    assert_eq!(earth_clip.writes()[0].1, b"only for earth");
}

#[tokio::test]
async fn isolated_public_share_door_password_burn_zip_and_blind_upload() {
    use chute::drive::Space;

    let (srv, pub_addr, pub_handle) = spawn_encrypted_server_with_public().await;
    let pub_base = format!("http://{pub_addr}");
    let client = ChuteClient::new(srv.base_url.clone(), srv.token.clone(), "water".into()).unwrap();
    let http = reqwest::Client::new();

    // 1. Public share door MUST isolate private APIs & Web UI with 404 (even with valid bearer token!).
    for blocked in ["/", "/health", "/api/items", "/api/drive/sync/list"] {
        let resp = http
            .get(format!("{pub_base}{blocked}"))
            .header(AUTHORIZATION, format!("Bearer {}", srv.token))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::NOT_FOUND,
            "public door must block {blocked}"
        );
    }

    // 2. Password-protected burn-after-1 file share.
    client
        .drive_put_bytes(Space::Vault, "secret/plan.txt", b"top secret plan")
        .await
        .unwrap();
    let share = client
        .create_share(
            Space::Vault,
            "secret/plan.txt",
            true,
            Some("open-sesame"),
            Some(3600),
            Some(1),
            Some("one-time"),
        )
        .await
        .unwrap();
    let dl_url = format!("{pub_base}/s/{}/download", share.share.token);

    // Wrong password rejected.
    let wrong = http
        .get(&dl_url)
        .query(&[("p", "wrong")])
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    // Right password succeeds once and burns the link!
    let ok = http
        .get(&dl_url)
        .query(&[("p", "open-sesame")])
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(ok.bytes().await.unwrap().as_ref(), b"top secret plan");

    // Second download fails because burn-after-1 was consumed!
    let burned = http
        .get(&dl_url)
        .query(&[("p", "open-sesame")])
        .send()
        .await
        .unwrap();
    assert_eq!(burned.status(), StatusCode::NOT_FOUND);

    // 3. Folder share + streaming ZIP download.
    client
        .drive_put_bytes(Space::Vault, "album/a.txt", b"alpha")
        .await
        .unwrap();
    client
        .drive_put_bytes(Space::Vault, "album/sub/b.txt", b"beta")
        .await
        .unwrap();
    let dir_share = client
        .create_share(Space::Vault, "album", false, None, Some(3600), None, None)
        .await
        .unwrap();
    let zip_resp = http
        .get(format!("{pub_base}/s/{}/zip", dir_share.share.token))
        .send()
        .await
        .unwrap();
    assert_eq!(zip_resp.status(), StatusCode::OK);
    let zip_bytes = zip_resp.bytes().await.unwrap();
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes)).unwrap();
    assert_eq!(archive.len(), 2);
    let mut names = Vec::new();
    for i in 0..archive.len() {
        names.push(archive.by_index(i).unwrap().name().to_owned());
    }
    names.sort();
    assert_eq!(names, vec!["a.txt", "sub/b.txt"]);

    // 4. Blind inbound File Request (/u/<token>) with chunked upload + server whole-file SHA-256!
    let req_created = client
        .create_upload_request(
            Space::Vault,
            "inbox",
            None,
            Some(3600),
            Some(1024 * 1024),
            Some("guest drop"),
        )
        .await
        .unwrap();
    let tok = &req_created.request.token;
    let u_page = http
        .get(format!("{pub_base}/u/{tok}"))
        .send()
        .await
        .unwrap();
    assert_eq!(u_page.status(), StatusCode::OK);
    let page_html = u_page.text().await.unwrap();
    assert!(page_html.contains("Drop files below to upload securely"));
    assert!(
        !page_html.contains("plan.txt"),
        "blind upload page must not leak vault files"
    );

    let guest_bytes = b"hello from a friend outside tailnet".to_vec();
    let guest_sha = sha256_hex(&guest_bytes);
    let chunk_resp = http
        .post(format!("{pub_base}/u/{tok}/chunk/{guest_sha}"))
        .body(guest_bytes.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(chunk_resp.status(), StatusCode::OK);

    let commit_resp = http
        .post(format!("{pub_base}/u/{tok}/commit"))
        .json(&json!({
            "filename": "friend-note.txt",
            "mime": "text/plain",
            "size": guest_bytes.len(),
            "sha256": "",
            "chunk_hashes": [guest_sha],
            "password": null
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(commit_resp.status(), StatusCode::CREATED);

    let stored = client
        .drive_download_bytes(Space::Vault, "inbox/friend-note.txt")
        .await
        .unwrap();
    assert_eq!(stored, guest_bytes);

    pub_handle.abort();
}

#[tokio::test]
async fn mcp_drive_tools_and_embeddable_event_hooks() {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(Store::open(tmp.path(), 3600, 3600).unwrap());
    let token = "mcp-drive-token".to_owned();
    let state = AppState::new(store, token.clone(), 4 * 1024 * 1024, None);
    let mut rx = state.subscribe_events();
    let app = build_router(state);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    let client = ChuteClient::new(format!("http://{addr}"), token, "bridge-mcp".into()).unwrap();
    let reqs = format!(
        "{}\n{}\n{}\n{}\n{}\n",
        json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"drive_put","arguments":{"space":"sync","path":"ai/brief.md","text":"# Brief\nReady."}}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"drive_list","arguments":{"space":"sync","recursive":true}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"drive_read","arguments":{"space":"sync","path":"ai/brief.md"}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"drive_move","arguments":{"from_space":"sync","from_path":"ai/brief.md","to_space":"crate","to_path":"archive/brief.md"}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"drive_share","arguments":{"space":"crate","path":"archive/brief.md","max_downloads":1}}}),
    );

    let mut out = Vec::new();
    mcp::serve_io(&client, std::io::Cursor::new(reqs.into_bytes()), &mut out)
        .await
        .unwrap();
    let replies: Vec<Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(replies.len(), 5);
    for r in &replies {
        assert_eq!(r["result"]["isError"], json!(false), "MCP error: {r}");
    }
    assert!(
        replies[1]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("ai/brief.md")
    );
    assert_eq!(
        replies[2]["result"]["content"][0]["text"].as_str().unwrap(),
        "# Brief\nReady."
    );
    assert!(
        replies[3]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("vault:archive/brief.md")
    );
    assert!(
        replies[4]["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("/s/")
    );

    // Verify in-process embeddable event hook fired DriveChanged!
    let ev = tokio::time::timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(ev, chute::SseMessage::DriveChanged { .. }));
    handle.abort();
}

#[tokio::test]
async fn multi_user_isolation_shared_spaces_roles_and_sync_modes() {
    use chute::drive::Space;

    let srv = spawn_server(2 * 1024 * 1024, None).await;
    let admin = ChuteClient::new(srv.base_url.clone(), srv.token.clone(), "water".into()).unwrap();

    // Admin adds wife account ("gab") and mints her a personal token.
    let gab_user = admin
        .create_user("gab", Some("Gab"), Some("gab@example.com"), None)
        .await
        .unwrap();
    let (_tok_rec, gab_token) = srv
        .store
        .create_user_token(gab_user.id, "gabs-iphone", None)
        .unwrap();
    let gab = ChuteClient::new(srv.base_url.clone(), gab_token, "gabs-iphone".into()).unwrap();

    // 1. Drop isolation: Admin's clipboard NEVER shows up in Gab's Drop, and vice versa!
    admin
        .push_text("dylan private clipboard", None)
        .await
        .unwrap();
    gab.push_text("gab private clipboard", None).await.unwrap();
    let admin_items = admin.list_items(Some(10), None, None).await.unwrap();
    let gab_items = gab.list_items(Some(10), None, None).await.unwrap();
    assert_eq!(admin_items.len(), 1);
    assert_eq!(admin_items[0].preview, "dylan private clipboard");
    assert_eq!(gab_items.len(), 1);
    assert_eq!(gab_items[0].preview, "gab private clipboard");

    // 2. Personal Sync / Crate isolation.
    admin
        .drive_put_bytes(Space::Sync, "secret.txt", b"dylan only")
        .await
        .unwrap();
    assert!(
        gab.drive_list(Space::Sync, None, true, None)
            .await
            .unwrap()
            .is_empty()
    );

    // 3. Shared Space with viewer vs editor roles AND independent per-member sync_mode!
    let fam = admin.create_space("Family", Some("sync")).await.unwrap();
    assert_eq!(fam.id, "shared-family");
    // Before invite, Gab cannot read or write shared-family!
    assert!(
        gab.drive_list(Space::parse(&fam.id).unwrap(), None, true, None)
            .await
            .is_err()
    );

    // Invite Gab as viewer -> can read, CANNOT write!
    admin
        .add_space_member(&fam.id, "gab", "viewer")
        .await
        .unwrap();
    let fam_space = Space::parse(&fam.id).unwrap();
    admin
        .drive_put_bytes(fam_space.clone(), "trips/iceland.txt", b"june itinerary")
        .await
        .unwrap();
    assert_eq!(
        gab.drive_download_bytes(fam_space.clone(), "trips/iceland.txt")
            .await
            .unwrap(),
        b"june itinerary"
    );
    assert!(
        gab.drive_put_bytes(fam_space.clone(), "trips/edit.txt", b"blocked")
            .await
            .is_err(),
        "viewer must not be allowed to write to shared space"
    );

    // Upgrade Gab to editor -> can write, and can keep her own mode as 'crate' while Dylan has 'sync'!
    admin
        .add_space_member(&fam.id, "gab", "editor")
        .await
        .unwrap();
    gab.drive_put_bytes(fam_space.clone(), "trips/hotels.txt", b"booked")
        .await
        .unwrap();
    assert_eq!(
        admin
            .drive_download_bytes(fam_space, "trips/hotels.txt")
            .await
            .unwrap(),
        b"booked"
    );
    let gab_spaces = gab.list_spaces().await.unwrap();
    assert_eq!(gab_spaces[0].my_sync_mode, "crate");
    gab.set_space_mode(&fam.id, "sync").await.unwrap();
    assert_eq!(gab.list_spaces().await.unwrap()[0].my_sync_mode, "sync");
}

#[tokio::test]
async fn vault_e2ee_jit_approval_and_zero_exposure_secret_injection() {
    use chute::client::run_with_injected_secrets;
    use chute::vault::{ecdh_seal_to_public_key, generate_p256_keypair};

    let srv = spawn_server(2 * 1024 * 1024, None).await;
    let client = ChuteClient::new(srv.base_url.clone(), srv.token.clone(), "water".into()).unwrap();
    let http = reqwest::Client::new();
    let auth = format!("Bearer {}", srv.token);

    // Set up a Vault & store an API key item opted into `inject_only` (zero plaintext stored on server!).
    let (pub_spki, _priv) = generate_p256_keypair().unwrap();
    let wrapped = ecdh_seal_to_public_key(&pub_spki, &[7u8; 32]).unwrap();
    let v_resp: Value = http
        .post(format!("{}/api/vault/vaults", srv.base_url))
        .header(AUTHORIZATION, &auth)
        .json(&json!({
            "name": "Engineering",
            "kind": "personal",
            "wrapped_key": serde_json::to_string(&wrapped).unwrap()
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let vault_id = v_resp["id"].as_str().unwrap().to_owned();

    let item_resp: Value = http
        .post(format!(
            "{}/api/vault/vaults/{vault_id}/items",
            srv.base_url
        ))
        .header(AUTHORIZATION, &auth)
        .json(&json!({
            "kind": "api_key",
            "agent_policy": "inject_only",
            "agent_label": "Stripe Prod",
            "agent_env_keys": ["STRIPE_API_KEY"],
            "ciphertext": "b3BhcXVlX2NpcGhlcnRleHQ=",
            "nonce": "MTIzNDU2Nzg5MDEy"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let item_id = item_resp["id"].as_str().unwrap().to_owned();

    // Agent discovers ONLY metadata ref (zero secret value).
    let refs = client.vault_agent_refs().await.unwrap();
    assert_eq!(refs.len(), 1);
    assert_eq!(refs[0].reference, "chute://Engineering/Stripe Prod");

    // Simulate an unlocked user device approving the pending JIT request with client-sealed ECDH!
    let base_url_bg = srv.base_url.clone();
    let auth_bg = auth.clone();
    let approver = tokio::spawn(async move {
        let h = reqwest::Client::new();
        for _ in 0..30 {
            tokio::time::sleep(Duration::from_millis(80)).await;
            let pend: Value = h
                .get(format!("{base_url_bg}/api/vault/approvals/pending"))
                .header(AUTHORIZATION, &auth_bg)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            if let Some(arr) = pend["approvals"].as_array()
                && let Some(first) = arr.first()
            {
                let apr_id = first["id"].as_str().unwrap();
                let epk = first["ephemeral_pubkey_spki"].as_str().unwrap();
                let sealed = ecdh_seal_to_public_key(
                    epk,
                    br#"{"STRIPE_API_KEY":"sk_live_super_secret_987654"}"#,
                )
                .unwrap();
                let r = h
                    .post(format!(
                        "{base_url_bg}/api/vault/approvals/{apr_id}/resolve"
                    ))
                    .header(AUTHORIZATION, &auth_bg)
                    .json(&json!({ "approve": true, "sealed_response": sealed }))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(r.status(), StatusCode::OK);
                return;
            }
        }
        panic!("approver never saw pending approval");
    });

    // Agent requests JIT approval, waits, gets decrypted secret in-memory only, injects into subprocess,
    // and verifies output redaction so the secret NEVER leaks back into agent stdout!
    let secrets = client
        .vault_request_approval_and_wait(
            &item_id,
            &["STRIPE_API_KEY".into()],
            "Verify Stripe webhook",
            "inject_only",
            "bridge-mcp",
            10,
        )
        .await
        .unwrap();
    approver.await.unwrap();
    assert_eq!(
        secrets.get("STRIPE_API_KEY").map(String::as_str),
        Some("sk_live_super_secret_987654")
    );

    let (code, stdout, _stderr) = run_with_injected_secrets(
        "sh",
        &[
            "-c".into(),
            "printf 'len=%d val=%s' \"${#STRIPE_API_KEY}\" \"$STRIPE_API_KEY\"".into(),
        ],
        &secrets,
    )
    .await
    .unwrap();
    assert_eq!(code, 0);
    assert!(
        stdout.contains("len=27"),
        "secret must be injected into env: {stdout}"
    );
    assert!(
        stdout.contains("val=[REDACTED]") && !stdout.contains("sk_live_super_secret_987654"),
        "secret value MUST be redacted from stdout: {stdout}"
    );
}

#[tokio::test]
async fn multi_folder_sync_maps_prefixes_and_avoids_local_duplication() {
    use chute::drive::Space;
    use chute::sync::{SyncStateDb, SyncTarget, reconcile_target};

    let srv = spawn_server(2 * 1024 * 1024, None).await;
    let client = ChuteClient::new(srv.base_url.clone(), srv.token.clone(), "water".into()).unwrap();

    let tmp = TempDir::new().unwrap();
    let root_sync = tmp.path().join("chute").join("sync");
    let wallpapers = tmp.path().join("wallpapers");
    std::fs::create_dir_all(&root_sync).unwrap();
    std::fs::create_dir_all(&wallpapers).unwrap();

    // Local files in both folders.
    std::fs::write(root_sync.join("readme.md"), "root doc").unwrap();
    std::fs::write(wallpapers.join("bliss.png"), "png-bytes").unwrap();

    let root_target = SyncTarget {
        local_dir: root_sync.clone(),
        space: Space::Sync,
        remote_prefix: String::new(),
        exclude_prefixes: vec!["wallpapers".to_owned()],
    };
    let wall_target = SyncTarget {
        local_dir: wallpapers.clone(),
        space: Space::Sync,
        remote_prefix: "wallpapers".to_owned(),
        exclude_prefixes: Vec::new(),
    };

    let data_dir = tmp.path().join("state");
    let root_db = SyncStateDb::open(&root_target.state_db_path(&data_dir)).unwrap();
    let wall_db = SyncStateDb::open(&wall_target.state_db_path(&data_dir)).unwrap();

    // First pass: both local folders push cleanly to unified `sync` space.
    let s1 = reconcile_target(&client, &root_target, &root_db)
        .await
        .unwrap();
    let s2 = reconcile_target(&client, &wall_target, &wall_db)
        .await
        .unwrap();
    assert_eq!(s1.pushed, 1);
    assert_eq!(s2.pushed, 1);

    // Server sees both `readme.md` and `wallpapers/bliss.png`.
    let nodes = client
        .drive_list(Space::Sync, None, true, None)
        .await
        .unwrap();
    let paths: Vec<String> = nodes.into_iter().map(|n| n.path).collect();
    assert!(paths.contains(&"readme.md".to_owned()), "paths={paths:?}");
    assert!(
        paths.contains(&"wallpapers/bliss.png".to_owned()),
        "paths={paths:?}"
    );

    // Remote write into `wallpapers/sunset.png` and `top.txt`.
    client
        .drive_put_bytes(Space::Sync, "wallpapers/sunset.png", b"sunset")
        .await
        .unwrap();
    client
        .drive_put_bytes(Space::Sync, "top.txt", b"hello")
        .await
        .unwrap();

    // Second pass: root sync pulls `top.txt` and MUST NOT duplicate `wallpapers/` locally!
    let r1 = reconcile_target(&client, &root_target, &root_db)
        .await
        .unwrap();
    let r2 = reconcile_target(&client, &wall_target, &wall_db)
        .await
        .unwrap();
    assert_eq!(r1.pulled, 1);
    assert_eq!(r2.pulled, 1);
    assert_eq!(
        std::fs::read_to_string(root_sync.join("top.txt")).unwrap(),
        "hello"
    );
    assert!(
        !root_sync.join("wallpapers").exists(),
        "root sync must exclude mapped extra folder prefix"
    );
    assert_eq!(
        std::fs::read_to_string(wallpapers.join("sunset.png")).unwrap(),
        "sunset"
    );
}

#[tokio::test]
async fn version_history_diff_restore_snapshots_rewind_and_retention() {
    use chute::drive::Space;

    let srv = spawn_server(2 * 1024 * 1024, None).await;
    let client = ChuteClient::new(srv.base_url.clone(), srv.token.clone(), "water".into()).unwrap();

    // 1. Seed a folder with two files.
    let v1 = client
        .drive_put_bytes(Space::Sync, "docs/plan.md", b"line 1\nline 2\nline 3\n")
        .await
        .unwrap();
    let v1_rev = v1.rev;
    client
        .drive_put_bytes(Space::Sync, "docs/keep.txt", b"original keep")
        .await
        .unwrap();

    // 2. Save a named checkpoint before messy edits.
    let snap = client
        .drive_create_snapshot(Space::Sync, "docs", "clean-state", "before batch edits")
        .await
        .unwrap();
    assert_eq!(snap.name, "clean-state");

    // 3. Make messy edits: overwrite plan.md, delete keep.txt, add junk.txt.
    client
        .drive_put_bytes(
            Space::Sync,
            "docs/plan.md",
            b"line 1\nline 2 EDITED\nline 3\nline 4 added\n",
        )
        .await
        .unwrap();
    client
        .drive_delete(Space::Sync, "docs/keep.txt", false)
        .await
        .unwrap();
    client
        .drive_put_bytes(Space::Sync, "docs/junk.txt", b"accidental file")
        .await
        .unwrap();

    // 4. Verify per-file version history + unified text diff.
    let (cur, vers) = client
        .drive_versions(Space::Sync, "docs/plan.md")
        .await
        .unwrap();
    assert!(cur.is_some());
    assert_eq!(vers.len(), 1);
    assert_eq!(vers[0].rev, v1_rev);

    let diff = client
        .drive_version_diff(Space::Sync, "docs/plan.md", v1_rev, None)
        .await
        .unwrap();
    assert!(diff.is_text);
    assert_eq!(diff.added, 2);
    assert_eq!(diff.removed, 1);
    assert!(diff.diff.contains("-line 2"), "diff={}", diff.diff);
    assert!(diff.diff.contains("+line 2 EDITED"), "diff={}", diff.diff);
    assert!(diff.diff.contains("+line 4 added"), "diff={}", diff.diff);

    // 5. Dry-run rewind to snapshot: must preview restore=1, recreate=1, delete=1 without mutating.
    let preview = client
        .drive_rewind(Space::Sync, Some("docs"), Some(snap.rev), None, true)
        .await
        .unwrap();
    assert!(preview.dry_run);
    assert_eq!(preview.restored, 1);
    assert_eq!(preview.recreated, 1);
    assert_eq!(preview.deleted, 1);
    // Still messy because dry_run=true!
    let messy_bytes = client
        .drive_download_bytes(Space::Sync, "docs/plan.md")
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&messy_bytes).contains("EDITED"));

    // 6. Apply rewind to snapshot!
    let pre_rewind_rev = srv.store.latest_drive_rev().unwrap();
    let applied = client
        .drive_rewind(Space::Sync, Some("docs"), Some(snap.rev), None, false)
        .await
        .unwrap();
    assert!(!applied.dry_run);
    assert_eq!(applied.restored, 1);
    assert_eq!(applied.recreated, 1);
    assert_eq!(applied.deleted, 1);

    let restored_plan = client
        .drive_download_bytes(Space::Sync, "docs/plan.md")
        .await
        .unwrap();
    assert_eq!(restored_plan, b"line 1\nline 2\nline 3\n");
    let recreated_keep = client
        .drive_download_bytes(Space::Sync, "docs/keep.txt")
        .await
        .unwrap();
    assert_eq!(recreated_keep, b"original keep");
    assert!(
        client
            .drive_download_bytes(Space::Sync, "docs/junk.txt")
            .await
            .is_err(),
        "junk.txt should be soft-deleted after rewind"
    );

    // 7. Rewind itself is 100% undoable: rewind forward to `pre_rewind_rev`!
    let undone = client
        .drive_rewind(Space::Sync, Some("docs"), Some(pre_rewind_rev), None, false)
        .await
        .unwrap();
    assert_eq!(undone.restored, 1);
    assert_eq!(undone.recreated, 1);
    assert_eq!(undone.deleted, 1);
    let plan_again = client
        .drive_download_bytes(Space::Sync, "docs/plan.md")
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&plan_again).contains("EDITED"));

    // 8. Per-file 1-click version restore works too.
    let restored_node = client
        .drive_version_restore(Space::Sync, "docs/plan.md", v1_rev)
        .await
        .unwrap();
    assert!(restored_node.rev > pre_rewind_rev);
    let plan_final = client
        .drive_download_bytes(Space::Sync, "docs/plan.md")
        .await
        .unwrap();
    assert_eq!(plan_final, b"line 1\nline 2\nline 3\n");

    // 9. Smart retention pruning protects versions pinned by `clean-state` snapshot even far in the future.
    let far_future = chute::store::unix_now() + 400 * 86_400;
    let _ = srv.store.gc_drive_and_chunks(far_future).unwrap();
    assert!(
        srv.store
            .get_drive_version(Space::Sync, "docs/plan.md", v1_rev)
            .unwrap()
            .is_some(),
        "snapshot-pinned revision must survive retention pruning"
    );
}

#[tokio::test]
async fn graceful_shutdown_drains_open_sse_streams_immediately() {
    let tmp = TempDir::new().unwrap();
    let store = Arc::new(Store::open(tmp.path(), 3600, 3600).unwrap());
    let token = "test-shutdown-token".to_owned();
    let state = AppState::new(store, token.clone(), 1024 * 1024, None);
    let app = build_router(state.clone());

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let base_url = format!("http://{addr}");

    let shutdown_state = state.clone();
    let server_handle = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                shutdown_state.wait_for_shutdown().await;
            })
            .await
            .unwrap();
    });

    // Open a long-lived SSE stream and confirm presence is live.
    let http = reqwest::Client::new();
    let resp = http
        .get(format!("{base_url}/api/events?device=sse-drain-test"))
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert!(
        state
            .presence
            .list_for_user(1)
            .iter()
            .any(|d| d.device == "sse-drain-test"),
        "SSE client should be registered in presence map"
    );

    let mut body = resp.bytes_stream();

    // Trigger shutdown while the SSE connection is still open.
    state.trigger_shutdown();

    // SSE stream must reach EOF quickly rather than hanging until systemd SIGKILL.
    let eof = tokio::time::timeout(Duration::from_secs(2), async {
        while let Some(chunk) = body.next().await {
            chunk.unwrap();
        }
    })
    .await;
    assert!(eof.is_ok(), "SSE stream must close cleanly on shutdown");

    // Server future must also finish promptly.
    let drained = tokio::time::timeout(Duration::from_secs(2), server_handle).await;
    assert!(
        drained.is_ok(),
        "axum::serve graceful shutdown must finish quickly with open SSE clients"
    );
    drained.unwrap().unwrap();

    // PresenceGuard must have cleaned up the disconnected device.
    assert!(
        state.presence.list_for_user(1).is_empty(),
        "presence map should be empty after SSE shutdown drain"
    );
}

#[tokio::test]
async fn security_headers_rate_limiting_cookie_share_and_vault_validation() {
    let srv = spawn_server(10 * 1024 * 1024, None).await;
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();

    // 1. Global HTTP security headers on / (Web UI hosting decrypted Vault) and /api/*
    let root = http.get(format!("{}/", srv.base_url)).send().await.unwrap();
    assert_eq!(root.status(), StatusCode::OK);
    assert_eq!(
        root.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );
    assert_eq!(root.headers().get("x-frame-options").unwrap(), "DENY");
    assert_eq!(
        root.headers().get("referrer-policy").unwrap(),
        "no-referrer"
    );
    assert!(root.headers().get("permissions-policy").is_some());
    let csp = root
        .headers()
        .get("content-security-policy")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(csp.contains("default-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));

    let info = http
        .get(format!("{}/api/info", srv.base_url))
        .header(AUTHORIZATION, format!("Bearer {}", srv.token))
        .send()
        .await
        .unwrap();
    assert_eq!(info.status(), StatusCode::OK);
    assert_eq!(info.headers().get("cache-control").unwrap(), "no-store");
    assert_eq!(
        info.headers().get("x-content-type-options").unwrap(),
        "nosniff"
    );

    // 2. Password-protected public share: POST unlock sets HttpOnly SameSite=Strict cookie
    //    and serves file without leaking password in URL; brute-force attempts get 429.
    let up = http
        .put(format!(
            "{}/api/drive/vault/file?path=secret.txt",
            srv.base_url
        ))
        .header(AUTHORIZATION, format!("Bearer {}", srv.token))
        .body("classified-data")
        .send()
        .await
        .unwrap();
    assert_eq!(up.status(), StatusCode::CREATED);
    let share_res: Value = http
        .post(format!("{}/api/shares", srv.base_url))
        .header(AUTHORIZATION, format!("Bearer {}", srv.token))
        .json(&json!({
            "space": "vault",
            "path": "secret.txt",
            "password": "correct-share-password",
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let share_tok = share_res["share"]["token"].as_str().unwrap().to_owned();

    // POST unlock with valid password -> 303 + HttpOnly SameSite=Strict cookie
    let unlock = http
        .post(format!("{}/s/{share_tok}", srv.base_url))
        .header("x-real-ip", "198.51.100.10")
        .form(&[("p", "correct-share-password")])
        .send()
        .await
        .unwrap();
    assert_eq!(unlock.status(), StatusCode::SEE_OTHER);
    let set_cookie = unlock
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie_pair = set_cookie.split(';').next().unwrap();

    // Cookie grants download access with zero ?p= query string
    let dl = http
        .get(format!("{}/s/{share_tok}/download", srv.base_url))
        .header("x-real-ip", "198.51.100.10")
        .header("cookie", cookie_pair)
        .send()
        .await
        .unwrap();
    assert_eq!(dl.status(), StatusCode::OK);
    assert_eq!(dl.bytes().await.unwrap().as_ref(), b"classified-data");

    // 10 wrong share password guesses from another IP -> 11th returns 429 + Retry-After
    for _ in 0..10 {
        let bad = http
            .post(format!("{}/s/{share_tok}", srv.base_url))
            .header("x-real-ip", "198.51.100.99")
            .form(&[("p", "wrong-guess")])
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
    }
    let blocked = http
        .post(format!("{}/s/{share_tok}", srv.base_url))
        .header("x-real-ip", "198.51.100.99")
        .form(&[("p", "correct-share-password")])
        .send()
        .await
        .unwrap();
    assert_eq!(blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(blocked.headers().get("retry-after").is_some());

    // 3. Failed Bearer auth throttling on /api/*
    for _ in 0..30 {
        let bad = http
            .get(format!("{}/api/info", srv.base_url))
            .header("x-real-ip", "203.0.113.7")
            .header(AUTHORIZATION, "Bearer wrong-token")
            .send()
            .await
            .unwrap();
        assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
    }
    let api_blocked = http
        .get(format!("{}/api/info", srv.base_url))
        .header("x-real-ip", "203.0.113.7")
        .header(AUTHORIZATION, format!("Bearer {}", srv.token))
        .send()
        .await
        .unwrap();
    assert_eq!(api_blocked.status(), StatusCode::TOO_MANY_REQUESTS);
    assert!(api_blocked.headers().get("retry-after").is_some());

    // 4. Vault KDF downgrade & malformed nonce/ciphertext rejection
    let weak_profile = chute::vault::VaultProfile {
        user_id: 1,
        kdf_alg: "pbkdf2-sha256".into(),
        kdf_iters: 1_000, // below MIN_PBKDF2_ITERS
        salt_b64: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
        public_key_spki: "AAAA".into(),
        enc_private_key: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
        enc_private_nonce: "AAAAAAAAAAAAAAAA".into(),
        recovery_wrapped_mk: None,
        recovery_nonce: None,
        key_check_ct: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
        key_check_nonce: "AAAAAAAAAAAAAAAA".into(),
        created_at: 0,
        updated_at: 0,
    };
    assert!(srv.store.upsert_vault_profile(&weak_profile).is_err());

    let vault = srv
        .store
        .create_vault(1, "Personal", "personal", "{}")
        .unwrap();
    let bad_nonce = chute::vault::UpsertVaultItemInput {
        id: None,
        kind: "login".into(),
        agent_policy: None,
        agent_label: None,
        agent_env_keys: None,
        ciphertext: "AAAAAAAAAAAAAAAAAAAAAA==".into(),
        nonce: "AAAA".into(), // only 3 bytes, not 12
        expected_rev: None,
        device: None,
    };
    assert!(
        srv.store
            .upsert_vault_item(1, &vault.id, bad_nonce)
            .is_err()
    );
}
