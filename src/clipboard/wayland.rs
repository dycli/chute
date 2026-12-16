use crate::clipboard::Clipboard;
use anyhow::{Context, Result, bail};
use std::process::Stdio;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

#[derive(Debug, Default, Clone, Copy)]
pub struct WaylandClipboard;

impl Clipboard for WaylandClipboard {
    async fn list_mime_types(&self) -> Result<Vec<String>> {
        let out = Command::new("wl-paste")
            .arg("--list-types")
            .stdin(Stdio::null())
            .output()
            .await
            .context("running wl-paste --list-types")?;
        if !out.status.success() {
            // Empty clipboard causes wl-paste to exit non-zero ("Nothing is copied").
            return Ok(Vec::new());
        }
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(text
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect())
    }

    async fn read_mime(&self, mime: &str) -> Result<Vec<u8>> {
        let out = Command::new("wl-paste")
            .args(["--no-newline", "--type", mime])
            .stdin(Stdio::null())
            .output()
            .await
            .with_context(|| format!("running wl-paste --type {mime}"))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            bail!("wl-paste --type {mime} failed: {}", err.trim());
        }
        Ok(out.stdout)
    }

    async fn write_text(&self, text: &str) -> Result<()> {
        self.write_bytes("text/plain;charset=utf-8", text.as_bytes())
            .await
    }

    async fn write_bytes(&self, mime: &str, bytes: &[u8]) -> Result<()> {
        // Redirect stdout/stderr to null because wl-copy forks a background
        // helper to serve Wayland selections; piped stdio would keep waiting.
        let mut child = Command::new("wl-copy")
            .args(["--type", mime])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("spawning wl-copy --type {mime}"))?;

        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(bytes).await?;
            stdin.shutdown().await?;
        }
        let status = child.wait().await?;
        if !status.success() {
            bail!("wl-copy --type {mime} exited with status {status}");
        }
        Ok(())
    }
}
