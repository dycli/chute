//! Local owner-only Unix socket + Chrome/Brave/Firefox Native Messaging host
//! for linked Desktop <-> Browser Vault unlock.
//!
//! When `chute-desktop` is unlocked, it serves session keys in RAM over
//! `$XDG_RUNTIME_DIR/chute-vault.sock` (`0600` permissions, zero disk persistence).
//! When Brave launches `chute-desktop --native-messaging`, this module bridges
//! Chromium's 4-byte-LE length-prefixed stdio JSON protocol to that local socket.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use zeroize::Zeroize;

/// Maximum IPC JSON request line accepted over `chute-vault.sock` (64 KiB).
const MAX_IPC_LINE_BYTES: u64 = 64 * 1024;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LinkedVaultSession {
    pub unlocked: bool,
    pub server_url: String,
    pub master_key_b64: String,
    pub priv_pkcs8_b64: String,
    pub profile: serde_json::Value,
    pub vaults: Vec<serde_json::Value>,
    pub vault_keys_b64: HashMap<String, String>,
}

impl Drop for LinkedVaultSession {
    fn drop(&mut self) {
        self.master_key_b64.zeroize();
        self.priv_pkcs8_b64.zeroize();
        for v in self.vault_keys_b64.values_mut() {
            v.zeroize();
        }
    }
}

pub fn socket_path() -> PathBuf {
    if let Some(rt) = std::env::var_os("XDG_RUNTIME_DIR").filter(|s| !s.is_empty()) {
        return PathBuf::from(rt).join("chute-vault.sock");
    }
    #[cfg(unix)]
    let uid = unsafe { libc::geteuid() };
    #[cfg(not(unix))]
    let uid = std::process::id();
    let dir = std::env::temp_dir().join(format!("chute-vault-{uid}"));
    let _ = std::fs::create_dir_all(&dir);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    }
    dir.join("chute-vault.sock")
}

#[cfg(unix)]
fn peer_is_same_uid(stream: &tokio::net::UnixStream) -> bool {
    let my_uid = unsafe { libc::geteuid() };
    match stream.peer_cred() {
        Ok(cred) => cred.uid() == my_uid,
        Err(_) => false,
    }
}

#[cfg(unix)]
pub fn spawn_ipc_server(
    rt: &tokio::runtime::Handle,
    shared: Arc<RwLock<Option<LinkedVaultSession>>>,
) {
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;

    let path = socket_path();
    rt.spawn(async move {
        let _ = std::fs::remove_file(&path);
        // Bind under restrictive umask so the socket is never world-accessible even briefly.
        let prev_umask = unsafe { libc::umask(0o077) };
        let bind_res = UnixListener::bind(&path);
        unsafe { libc::umask(prev_umask) };
        let Ok(listener) = bind_res else {
            return;
        };
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));

        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            // Defense-in-depth: verify SO_PEERCRED UID matches this process owner.
            if !peer_is_same_uid(&stream) {
                continue;
            }
            let shared = shared.clone();
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r.take(MAX_IPC_LINE_BYTES));
                let mut line = String::new();
                if reader.read_line(&mut line).await.is_ok() {
                    let req: serde_json::Value =
                        serde_json::from_str(line.trim()).unwrap_or_default();
                    let ty = req["type"].as_str().unwrap_or("");
                    let resp = match ty {
                        "PING" => serde_json::json!({
                            "ok": true,
                            "app": "chute-desktop",
                            "unlocked": shared.read().ok().is_some_and(|g| g.is_some()),
                        }),
                        "GET_SESSION" => match shared.read().ok().and_then(|g| g.clone()) {
                            Some(sess) => serde_json::json!({
                                "ok": true,
                                "unlocked": true,
                                "session": sess,
                            }),
                            None => serde_json::json!({
                                "ok": true,
                                "unlocked": false,
                            }),
                        },
                        _ => serde_json::json!({
                            "ok": false,
                            "error": "unknown request type",
                        }),
                    };
                    if let Ok(mut out) = serde_json::to_string(&resp) {
                        out.push('\n');
                        let _ = w.write_all(out.as_bytes()).await;
                        out.zeroize();
                    }
                }
            });
        }
    });
}

#[cfg(not(unix))]
pub fn spawn_ipc_server(
    _rt: &tokio::runtime::Handle,
    _shared: Arc<RwLock<Option<LinkedVaultSession>>>,
) {
}

#[cfg(unix)]
pub fn query_local_ipc(req: &serde_json::Value) -> serde_json::Value {
    use std::io::{BufRead, BufReader};
    use std::os::unix::net::UnixStream;
    use std::time::Duration;

    let path = socket_path();
    let Ok(mut stream) = UnixStream::connect(&path) else {
        return serde_json::json!({ "ok": true, "unlocked": false, "desktopRunning": false });
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut msg = match serde_json::to_string(req) {
        Ok(s) => s,
        Err(e) => return serde_json::json!({ "ok": false, "error": e.to_string() }),
    };
    msg.push('\n');
    if stream.write_all(msg.as_bytes()).is_err() {
        return serde_json::json!({ "ok": true, "unlocked": false, "desktopRunning": false });
    }
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    if reader.read_line(&mut line).is_err() {
        return serde_json::json!({ "ok": true, "unlocked": false, "desktopRunning": false });
    }
    serde_json::from_str(line.trim())
        .unwrap_or_else(|_| serde_json::json!({ "ok": true, "unlocked": false }))
}

#[cfg(not(unix))]
pub fn query_local_ipc(_req: &serde_json::Value) -> serde_json::Value {
    serde_json::json!({ "ok": true, "unlocked": false, "desktopRunning": false })
}

/// Reads a single Chrome/Firefox Native Messaging frame (`u32 LE` length + UTF-8 JSON).
pub fn read_native_frame<R: Read>(reader: &mut R) -> Result<Option<serde_json::Value>> {
    let mut len_buf = [0u8; 4];
    match reader.read_exact(&mut len_buf) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e).context("reading native messaging length prefix"),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > 1024 * 1024 {
        anyhow::bail!("invalid native messaging frame length {len}");
    }
    let mut buf = vec![0u8; len];
    reader
        .read_exact(&mut buf)
        .context("reading native messaging payload")?;
    let val: serde_json::Value =
        serde_json::from_slice(&buf).context("parsing native messaging JSON")?;
    Ok(Some(val))
}

/// Writes a single Chrome/Firefox Native Messaging frame (`u32 LE` length + UTF-8 JSON).
pub fn write_native_frame<W: Write>(writer: &mut W, val: &serde_json::Value) -> Result<()> {
    let bytes = serde_json::to_vec(val)?;
    let len = (bytes.len() as u32).to_le_bytes();
    writer.write_all(&len)?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

/// Entry point for `chute-desktop --native-messaging`.
pub fn run_stdio_host() -> Result<()> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut r = stdin.lock();
    let mut w = stdout.lock();
    while let Some(req) = read_native_frame(&mut r)? {
        let resp = query_local_ipc(&req);
        write_native_frame(&mut w, &resp)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn native_messaging_frame_roundtrip() {
        let msg = serde_json::json!({ "type": "GET_SESSION", "v": 1 });
        let mut wire = Vec::new();
        write_native_frame(&mut wire, &msg).unwrap();
        assert_eq!(
            u32::from_le_bytes(wire[0..4].try_into().unwrap()) as usize,
            wire.len() - 4
        );
        let mut cur = Cursor::new(wire);
        let decoded = read_native_frame(&mut cur).unwrap().unwrap();
        assert_eq!(decoded, msg);
        assert!(read_native_frame(&mut cur).unwrap().is_none());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn peer_cred_accepts_same_uid_pair() {
        let (a, _b) = tokio::net::UnixStream::pair().unwrap();
        assert!(peer_is_same_uid(&a));
    }
}
