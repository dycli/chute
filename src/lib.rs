//! Embeddable library-first core for Chute: cross-device Drop/clipboard,
//! 3-way Sync folder, on-demand Crate, AES-256-GCM chunked storage,
//! isolated public share links + blind file requests, and AI-native MCP tools.
//!
//! The `chute` CLI binary (`src/main.rs`) is a thin wrapper around this crate.
//! Host applications (such as Libri or a desktop shell) can embed Chute directly:
//! - Storage & Drive engine in-process via [`Store`], [`ChunkCipher`], and [`Space`].
//! - HTTP + SSE + Web UI via [`build_router`] (or ONLY `/s/*` + `/u/*` via [`build_public_router`]).
//! - Real-time in-process event hooks via [`AppState::subscribe_events`].
//! - Programmatic client & 3-way sync via [`ChuteClient`] and [`sync::run_sync_daemon_until`].
//! - In-process AI tool execution via [`mcp::tools`] and [`mcp::call_tool`].

pub mod accounts;
pub mod api_v3;
pub mod client;
pub mod clipboard;
pub mod config;
pub mod crypto;
pub mod drive;
pub mod mcp;
pub mod public_share;
pub mod server;
pub mod store;
pub mod sync;
pub mod vault;
pub mod watch;

pub use accounts::{AuthUser, SharedSpaceInfo, TailscaleWhoIs, UserRecord};
pub use client::ChuteClient;
pub use config::Config;
pub use crypto::ChunkCipher;
pub use drive::{
    DriveDiffResult, DriveNode, DriveSnapshot, DriveVersion, RewindAction, RewindResult,
    ShareRecord, Space, TimelinePoint, UploadRequestRecord,
};
pub use public_share::{build_public_router, public_routes};
pub use server::{AppState, SseMessage, build_router};
pub use store::{ItemMeta, Store};
pub use vault::{
    AgentSecretRef, VaultApprovalRecord, VaultItemEnvelope, VaultProfile, VaultSummary,
};
