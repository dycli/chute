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
        vec!["clipboard_list", "clipboard_read", "clipboard_push"]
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
