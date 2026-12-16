pub mod wayland;

use anyhow::Result;
use std::future::Future;

/// Platform-agnostic clipboard interface so macOS/Windows backends can be
/// added alongside Wayland without changing the sync engine.
pub trait Clipboard: Send + Sync {
    fn list_mime_types(&self) -> impl Future<Output = Result<Vec<String>>> + Send;
    fn read_mime(&self, mime: &str) -> impl Future<Output = Result<Vec<u8>>> + Send;
    fn write_text(&self, text: &str) -> impl Future<Output = Result<()>> + Send;
    fn write_bytes(&self, mime: &str, bytes: &[u8]) -> impl Future<Output = Result<()>> + Send;
}

/// Returns true if the clipboard advertises any password-manager or concealed/secret
/// MIME type hint, so Chute skips syncing sensitive secrets.
pub fn is_sensitive_mime_list(mimes: &[String]) -> bool {
    mimes.iter().any(|raw| {
        let m = raw.trim().to_ascii_lowercase();
        if m.is_empty() {
            return false;
        }
        m == "secret"
            || m.contains("x-kde-passwordmanagerhint")
            || m.contains("passwordmanagerhint")
            || m.contains("application/x-password")
            || m.contains("x-password")
            || m.contains("application/x-keepass")
            || m.contains("keepass")
            || m.contains("org.nspasteboard.concealedtype")
            || m.contains("org.nspasteboard.transienttype")
            || m.contains("com.agilebits.onepassword")
            || m.contains("bitwarden")
            || m.contains("x-secret")
            || m.ends_with("/secret")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_password_manager_and_secret_mime_hints() {
        assert!(is_sensitive_mime_list(&[
            "text/plain".into(),
            "x-kde-passwordManagerHint".into(),
        ]));
        assert!(is_sensitive_mime_list(&["SECRET".into()]));
        assert!(is_sensitive_mime_list(&["application/x-password".into()]));
        assert!(is_sensitive_mime_list(&["application/x-keepass".into()]));
        assert!(is_sensitive_mime_list(&[
            "org.nspasteboard.ConcealedType".into()
        ]));

        assert!(!is_sensitive_mime_list(&[
            "text/plain;charset=utf-8".into(),
            "text/html".into(),
            "image/png".into(),
            "text/uri-list".into(),
        ]));
        assert!(!is_sensitive_mime_list(&[]));
    }
}
