use anyhow::{Context, Result, bail};
use chute::client::{ChuteClient, DriveCommitResult, run_with_injected_secrets};
use chute::clipboard::Clipboard;
use chute::clipboard::wayland::WaylandClipboard;
use chute::config::{Config, add_sync_folder, remove_sync_folder, save_chute_dir};
use chute::drive::Space;
use chute::store::{
    default_filename_for_mime, format_bytes, format_list_line, unique_download_path, unix_now,
};
use chute::sync::{
    SyncStateDb, build_sync_targets, reconcile_once, reconcile_target, run_multi_sync_daemon,
    run_sync_daemon,
};
use chute::vault::{compute_totp, generate_password};
use clap::{Parser, Subcommand};
use std::io::{Read, Write};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "chute",
    version,
    about = "Cross-device Drop, Sync folder, on-demand Crate, and file sharing"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the HTTP + SSE server (plus optional isolated public share listener)
    Serve,
    /// Watch local Wayland clipboard, subscribe to SSE, and run Sync if sync_dir is set
    Watch,
    /// Run the event-driven 3-way Sync folder daemon (or a single pass with --once)
    Sync {
        /// Local folder to sync (overrides config; defaults to ~/chute/sync + configured folders)
        #[arg(short, long)]
        dir: Option<PathBuf>,
        /// Run a single 3-way reconciliation pass and exit
        #[arg(long)]
        once: bool,
    },
    /// Manage Chute's local root folder (~/chute) and additional synced folders
    Folder {
        #[command(subcommand)]
        action: FolderCmd,
    },
    /// List currently online devices
    Devices {
        /// Print raw JSON
        #[arg(long)]
        json: bool,
    },
    /// List recent Drop/clipboard items (<id>\t<preview> per line)
    List {
        /// Maximum number of items (default 50, max 200)
        #[arg(short, long)]
        limit: Option<usize>,
        /// Return items with id strictly less than this id
        #[arg(long)]
        before: Option<i64>,
        /// Case-insensitive substring filter
        #[arg(short = 'q', long)]
        query: Option<String>,
        /// Print raw JSON instead of <id>\t<preview>
        #[arg(long)]
        json: bool,
    },
    /// Send text (arg or stdin) or a file to Drop (broadcast or targeted --to <device>)
    Send {
        /// Text to send (reads stdin when omitted or '-')
        text: Option<String>,
        /// Upload a local file instead of text
        #[arg(short, long)]
        file: Option<PathBuf>,
        /// Override filename when uploading a file
        #[arg(long)]
        filename: Option<String>,
        /// Target a specific online device (AirDrop-style)
        #[arg(long)]
        to: Option<String>,
        /// Print created item as JSON
        #[arg(long)]
        json: bool,
    },
    /// Fetch a Drop item's content to stdout or a file
    Get {
        /// Item id
        id: i64,
        /// Write content to this file or directory instead of stdout
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Fetch a Drop item and copy it to the local Wayland clipboard
    Copy {
        /// Item id
        id: i64,
    },
    /// Delete a single Drop item by id
    Delete {
        /// Item id
        id: i64,
    },
    /// Clear all Drop items and blobs
    Clear,
    /// List files in Sync or Crate (e.g. `chute ls sync` or `chute ls crate:photos`)
    Ls {
        /// Target spec: `sync`, `crate`, `sync:dir`, or `crate:dir` (defaults to `sync`)
        #[arg(default_value = "sync")]
        spec: String,
        /// List recursively
        #[arg(short, long)]
        recursive: bool,
        /// Case-insensitive substring search
        #[arg(short = 'q', long)]
        query: Option<String>,
        /// Print raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Upload a local file into Sync or Crate using 4 MiB chunked deduplication
    Put {
        /// Local file path
        file: PathBuf,
        /// Destination spec: `sync:path`, `crate:path`, or `crate:` (uses local filename)
        dest: String,
    },
    /// Download a file from Sync or Crate to stdout or a local path
    Pull {
        /// Source spec: `sync:path` or `crate:path`
        src: String,
        /// Local output file or directory (defaults to current directory filename)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Instant zero-reupload move or rename within or across Sync <-> Crate
    Mv {
        /// Source spec: `sync:path` or `crate:path`
        from: String,
        /// Destination spec: `sync:path` or `crate:path`
        to: String,
    },
    /// Move a Sync or Crate file/folder to 30-day Trash (or purge with --permanent)
    Rm {
        /// Target spec: `sync:path` or `crate:path`
        target: String,
        /// Permanently delete instead of moving to 30-day Trash
        #[arg(long)]
        permanent: bool,
    },
    /// Show saved version history for a file (`chute history sync:notes.md`)
    History {
        /// File spec: `sync:path` or `crate:path`
        target: String,
        /// Print raw JSON
        #[arg(long)]
        json: bool,
    },
    /// Show unified text diff between a past revision and current (or two revisions)
    Diff {
        /// File spec: `sync:path` or `crate:path`
        target: String,
        /// Starting revision number from `chute history`
        from_rev: i64,
        /// Optional ending revision number (defaults to current live file)
        to_rev: Option<i64>,
    },
    /// Restore a file from 30-day Trash or to a specific past revision (`--rev`)
    Restore {
        /// File spec: `sync:path` or `crate:path`
        target: String,
        /// Historical revision number to restore (omit to restore from Trash)
        #[arg(long)]
        rev: Option<i64>,
    },
    /// Manage instant named checkpoints (snapshots) protected from retention pruning
    Snapshot {
        #[command(subcommand)]
        action: SnapshotCmd,
    },
    /// Point-in-time folder rewind (dry-run preview by default; pass --apply to execute)
    Rewind {
        /// Scope spec: `sync`, `sync:subfolder`, `crate`, or `crate:subfolder`
        target: String,
        /// Target revision number
        #[arg(long)]
        rev: Option<i64>,
        /// Rewind to a named snapshot
        #[arg(long)]
        snapshot: Option<String>,
        /// Rewind to this long ago (e.g. `30m`, `2h`, `7d`)
        #[arg(long)]
        before: Option<String>,
        /// Apply the rewind (without --apply, only previews changes)
        #[arg(long)]
        apply: bool,
    },
    /// Create a public share link (/s/<token>) for a file or folder
    Share {
        /// Target spec: `sync:path` or `crate:path`
        target: String,
        /// Optional lifetime (e.g. `1h`, `24h`, `7d`, or raw seconds)
        #[arg(short, long)]
        expires: Option<String>,
        /// Burn link after N downloads (e.g. `1`)
        #[arg(short = 'n', long)]
        max_downloads: Option<i64>,
        /// Optional password protection
        #[arg(short, long)]
        password: Option<String>,
        /// Freeze share to current file revision
        #[arg(long)]
        snapshot: bool,
        /// Optional human label
        #[arg(long)]
        label: Option<String>,
    },
    /// Create a blind inbound File Request link (/u/<token>) targeting a folder
    Request {
        /// Destination folder spec: `crate:inbox` or `sync:incoming`
        target: String,
        /// Optional lifetime (e.g. `24h`, `7d`, or raw seconds)
        #[arg(short, long)]
        expires: Option<String>,
        /// Optional total upload quota in bytes
        #[arg(long)]
        max_bytes: Option<u64>,
        /// Optional password protection
        #[arg(short, long)]
        password: Option<String>,
        /// Optional human label
        #[arg(long)]
        label: Option<String>,
    },
    /// Manage household user accounts & Tailscale SSO logins
    User {
        #[command(subcommand)]
        action: UserCmd,
    },
    /// Manage personal API tokens for CLI / Android / mobile devices
    Token {
        #[command(subcommand)]
        action: TokenCmd,
    },
    /// Manage shared folders (spaces) and per-member Sync/Crate mode
    Space {
        #[command(subcommand)]
        action: SpaceCmd,
    },
    /// Zero-knowledge Vault utilities, JIT agent secret injection, TOTP, and generator
    Vault {
        #[command(subcommand)]
        action: VaultCmd,
    },
    /// Run the stdio MCP server (newline-delimited JSON-RPC 2.0)
    Mcp,
}

#[derive(Subcommand, Debug)]
enum SnapshotCmd {
    /// List named snapshots and recent timeline restore points
    List {
        /// Scope spec: `sync`, `sync:prefix`, or `crate` (defaults to `sync`)
        #[arg(default_value = "sync")]
        target: String,
    },
    /// Create an instant named checkpoint at the current revision
    Create {
        /// Snapshot name (e.g. `before-tax-edits`)
        name: String,
        /// Scope spec: `sync`, `sync:prefix`, or `crate` (defaults to `sync`)
        #[arg(default_value = "sync")]
        target: String,
        /// Optional note describing this checkpoint
        #[arg(long, default_value = "")]
        note: String,
    },
    /// Delete a named snapshot by id
    Rm {
        /// Snapshot id
        id: i64,
        /// Space (defaults to `sync`)
        #[arg(long, default_value = "sync")]
        space: String,
    },
}

#[derive(Subcommand, Debug)]
enum FolderCmd {
    /// Show Chute root folder (sync/drop/crate) and all extra synced folders
    List,
    /// Change Chute's root folder (moves default sync/drop/crate together)
    Root { path: PathBuf },
    /// Add an arbitrary local folder to two-way sync
    Add {
        path: PathBuf,
        /// Optional remote subfolder name inside `sync` (defaults to lowercase folder name)
        #[arg(long)]
        remote: Option<String>,
        /// Optional remote space (defaults to `sync`, or e.g. `shared-household`)
        #[arg(long)]
        space: Option<String>,
    },
    /// Stop syncing an extra local folder (leaves local and remote files intact)
    Rm { path: PathBuf },
}

#[derive(Subcommand, Debug)]
enum UserCmd {
    /// List accounts
    List,
    /// Add an account (binds Tailscale login for zero-password browser SSO)
    Add {
        handle: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        tailscale: Option<String>,
        #[arg(long)]
        role: Option<String>,
    },
    /// Remove a member account by id
    Rm { id: i64 },
}

#[derive(Subcommand, Debug)]
enum TokenCmd {
    /// List active tokens for your account
    List,
    /// Create a new personal API token
    Create {
        #[arg(default_value = "device")]
        label: String,
    },
    /// Revoke a token by id
    Revoke { id: i64 },
}

#[derive(Subcommand, Debug)]
enum SpaceCmd {
    /// List shared folders you belong to
    List,
    /// Create a new shared folder
    Create {
        name: String,
        /// Your personal mode: `crate` (on-demand) or `sync` (auto-sync)
        #[arg(long, default_value = "crate")]
        mode: String,
    },
    /// Invite a user to a shared folder
    Share {
        space_id: String,
        handle: String,
        #[arg(long, default_value = "editor")]
        role: String,
    },
    /// Switch your personal mode on a shared folder (`sync` or `crate`)
    Mode { space_id: String, mode: String },
}

#[derive(Subcommand, Debug)]
enum VaultCmd {
    /// List agent-eligible secret references (metadata only, never plaintext)
    Refs,
    /// Request JIT multi-device approval and run a command with injected env secrets (redacted output)
    Run {
        /// Vault item_id from `chute vault refs`
        #[arg(long)]
        item: String,
        /// Reason shown in your multi-device approval banner
        #[arg(long)]
        reason: String,
        /// Optional fields to request
        #[arg(long)]
        field: Vec<String>,
        /// Timeout in seconds waiting for approval
        #[arg(long, default_value_t = 90)]
        timeout: u64,
        /// Command and arguments to run (after `--`)
        #[arg(required = true, trailing_var_arg = true)]
        cmd: Vec<String>,
    },
    /// Generate a strong random password
    Gen {
        #[arg(short, long, default_value_t = 24)]
        length: usize,
        #[arg(long)]
        no_symbols: bool,
    },
    /// Compute the current 6-digit RFC 6238 TOTP code for a Base32 secret
    Totp { secret: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let default_filter = match cli.command {
        Command::Serve | Command::Watch | Command::Sync { .. } => "chute=info",
        _ => "chute=warn",
    };
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_filter)),
        )
        .with_writer(std::io::stderr)
        .init();

    let config = Config::load()?;

    match cli.command {
        Command::Serve => chute::server::serve(&config).await,
        Command::Watch => chute::watch::run(&config).await,
        Command::Sync { dir, once } => {
            if let Some(explicit_dir) = dir {
                if once {
                    let client = build_client(&config)?;
                    let state_db = SyncStateDb::open(&config.data_dir.join("sync-state.db"))?;
                    let stats = reconcile_once(&client, &explicit_dir, &state_db).await?;
                    println!(
                        "synced {}: pushed={} pulled={} del_local={} del_remote={} conflicts={}",
                        explicit_dir.display(),
                        stats.pushed,
                        stats.pulled,
                        stats.deleted_local,
                        stats.deleted_remote,
                        stats.conflicts
                    );
                    Ok(())
                } else {
                    run_sync_daemon(&config, explicit_dir).await
                }
            } else {
                let mut effective_cfg = config.clone();
                if effective_cfg.sync_dir.is_none() {
                    effective_cfg.sync_dir = Some(effective_cfg.chute_dir.join("sync"));
                }
                let targets = build_sync_targets(&effective_cfg);
                if once {
                    let client = build_client(&effective_cfg)?;
                    for target in &targets {
                        let state_db =
                            SyncStateDb::open(&target.state_db_path(&effective_cfg.data_dir))?;
                        let stats = reconcile_target(&client, target, &state_db).await?;
                        println!(
                            "synced {}: pushed={} pulled={} del_local={} del_remote={} conflicts={}",
                            target.local_dir.display(),
                            stats.pushed,
                            stats.pulled,
                            stats.deleted_local,
                            stats.deleted_remote,
                            stats.conflicts
                        );
                    }
                    Ok(())
                } else {
                    run_multi_sync_daemon(&effective_cfg, targets).await
                }
            }
        }
        Command::Folder { action } => match action {
            FolderCmd::List => {
                let sync_path = config
                    .sync_dir
                    .clone()
                    .unwrap_or_else(|| config.chute_dir.join("sync"));
                println!("root:  {}", config.chute_dir.display());
                println!("sync:  {}  -> sync:/", sync_path.display());
                println!("drop:  {}", config.downloads_dir.display());
                println!("crate: {}", config.crate_dir.display());
                if config.sync_folders.is_empty() {
                    println!("extra: (none)");
                } else {
                    for f in &config.sync_folders {
                        println!("extra: {}  -> {}:/{}", f.local.display(), f.space, f.remote);
                    }
                }
                Ok(())
            }
            FolderCmd::Root { path } => {
                let abs = resolve_cli_path(&path)?;
                save_chute_dir(&abs)?;
                restart_chute_watch();
                println!("chute root set to {}", abs.display());
                Ok(())
            }
            FolderCmd::Add {
                path,
                remote,
                space,
            } => {
                let abs = resolve_cli_path(&path)?;
                let entry = add_sync_folder(&abs, remote.as_deref(), space.as_deref())?;
                restart_chute_watch();
                println!(
                    "added synced folder {} -> {}:/{}",
                    entry.local.display(),
                    entry.space,
                    entry.remote
                );
                Ok(())
            }
            FolderCmd::Rm { path } => {
                let abs = resolve_cli_path(&path)?;
                if remove_sync_folder(&abs)? {
                    restart_chute_watch();
                    println!("removed synced folder {}", abs.display());
                } else {
                    println!("not configured: {}", abs.display());
                }
                Ok(())
            }
        },
        Command::Devices { json } => {
            let client = build_client(&config)?;
            let devices = client.list_devices().await?;
            if json {
                let vals: Vec<_> = devices
                    .iter()
                    .map(|d| {
                        serde_json::json!({
                            "device": d.device,
                            "connections": d.connections,
                            "last_seen": d.last_seen,
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&vals)?);
            } else if devices.is_empty() {
                println!("no devices online");
            } else {
                for d in devices {
                    println!("{}\t{} active", d.device, d.connections);
                }
            }
            Ok(())
        }
        Command::Mcp => chute::mcp::serve(&config).await,
        Command::List {
            limit,
            before,
            query,
            json,
        } => {
            let client = build_client(&config)?;
            let items = client.list_items(limit, before, query.as_deref()).await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else {
                let mut stdout = std::io::stdout().lock();
                for item in &items {
                    writeln!(stdout, "{}", format_list_line(item))?;
                }
            }
            Ok(())
        }
        Command::Send {
            text,
            file,
            filename,
            to,
            json,
        } => {
            let client = build_client(&config)?;
            let item = if let Some(path) = file {
                client
                    .upload_file_targeted(&path, filename.as_deref(), to.as_deref())
                    .await?
            } else {
                let payload = match text.as_deref() {
                    Some("-") | None => {
                        let mut buf = String::new();
                        std::io::stdin()
                            .read_to_string(&mut buf)
                            .context("reading stdin")?;
                        if buf.is_empty() {
                            bail!("nothing to send (provide TEXT, --file PATH, or pipe stdin)");
                        }
                        buf
                    }
                    Some(t) => t.to_owned(),
                };
                client
                    .push_text_targeted(&payload, None, to.as_deref())
                    .await?
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&item)?);
            } else {
                println!("{}", format_list_line(&item));
            }
            Ok(())
        }
        Command::Get { id, output } => {
            let client = build_client(&config)?;
            if let Some(dest_raw) = output {
                let dest = if dest_raw.is_dir() {
                    let meta = client.get_item(id).await?;
                    let fallback = default_filename_for_mime(&meta.kind, &meta.mime);
                    let fname = meta.filename.as_deref().unwrap_or(fallback);
                    unique_download_path(&dest_raw, fname)
                } else {
                    dest_raw
                };
                let n = client.download_to_file(id, &dest).await?;
                eprintln!("saved {n} bytes to {}", dest.display());
            } else {
                let bytes = client.download_bytes(id).await?;
                let mut stdout = std::io::stdout().lock();
                stdout.write_all(&bytes)?;
                stdout.flush()?;
            }
            Ok(())
        }
        Command::Copy { id } => {
            let client = build_client(&config)?;
            let meta = client.get_item(id).await?;
            let clipboard = WaylandClipboard;
            match meta.kind.as_str() {
                "text" | "url" => {
                    let text = match meta.text {
                        Some(t) => t,
                        None => {
                            String::from_utf8_lossy(&client.download_bytes(id).await?).into_owned()
                        }
                    };
                    clipboard.write_text(&text).await?;
                }
                "image" => {
                    let bytes = client.download_bytes(id).await?;
                    clipboard.write_bytes(&meta.mime, &bytes).await?;
                }
                _ => {
                    tokio::fs::create_dir_all(&config.downloads_dir).await?;
                    let fallback = default_filename_for_mime(&meta.kind, &meta.mime);
                    let fname = meta.filename.as_deref().unwrap_or(fallback);
                    let dest = unique_download_path(&config.downloads_dir, fname);
                    client.download_to_file(id, &dest).await?;
                    let uri = format!("file://{}\r\n", dest.display());
                    clipboard
                        .write_bytes("text/uri-list", uri.as_bytes())
                        .await?;
                    eprintln!("saved to {} and copied URI to clipboard", dest.display());
                }
            }
            Ok(())
        }
        Command::Delete { id } => {
            let client = build_client(&config)?;
            client.delete_item(id).await
        }
        Command::Clear => {
            let client = build_client(&config)?;
            client.clear_items().await
        }
        Command::Ls {
            spec,
            recursive,
            query,
            json,
        } => {
            let (space, prefix) = parse_spec(&spec)?;
            let client = build_client(&config)?;
            let nodes = client
                .drive_list(
                    space,
                    if prefix.is_empty() {
                        None
                    } else {
                        Some(&prefix)
                    },
                    recursive,
                    query.as_deref(),
                )
                .await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&nodes)?);
            } else {
                for n in nodes {
                    if n.kind == "dir" {
                        println!("dir\t-\t{}/", n.path);
                    } else {
                        println!("file\t{}\t{}", format_bytes(n.size), n.path);
                    }
                }
            }
            Ok(())
        }
        Command::Put { file, dest } => {
            let (space, raw_path) = parse_spec(&dest)?;
            let remote_path = if raw_path.is_empty() || raw_path.ends_with('/') {
                let fname = file
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .context("input file has no filename")?;
                if raw_path.is_empty() {
                    fname
                } else {
                    format!("{}{fname}", raw_path)
                }
            } else {
                raw_path
            };
            let client = build_client(&config)?;
            match client
                .drive_put_file(space, &file, &remote_path, None)
                .await?
            {
                DriveCommitResult::Committed(n) | DriveCommitResult::Conflict(n) => {
                    println!(
                        "stored {}:{} ({}, rev {})",
                        n.space,
                        n.path,
                        format_bytes(n.size),
                        n.rev
                    );
                }
            }
            Ok(())
        }
        Command::Pull { src, output } => {
            let (space, remote_path) = parse_spec(&src)?;
            if remote_path.is_empty() {
                bail!("pull requires a file path (e.g. crate:docs/file.pdf)");
            }
            let client = build_client(&config)?;
            let fname = remote_path.rsplit('/').next().unwrap_or("download.bin");
            let dest = match output {
                Some(p) if p.is_dir() => p.join(fname),
                Some(p) => p,
                None => PathBuf::from(fname),
            };
            let n = client
                .drive_download_to_file(space, &remote_path, &dest)
                .await?;
            eprintln!("saved {n} bytes to {}", dest.display());
            Ok(())
        }
        Command::Mv { from, to } => {
            let (from_space, from_path) = parse_spec(&from)?;
            let (to_space, to_raw) = parse_spec(&to)?;
            if from_path.is_empty() {
                bail!("mv source requires a path");
            }
            let to_path = if to_raw.is_empty() || to_raw.ends_with('/') {
                let leaf = from_path.rsplit('/').next().unwrap_or(&from_path);
                if to_raw.is_empty() {
                    leaf.to_owned()
                } else {
                    format!("{to_raw}{leaf}")
                }
            } else {
                to_raw
            };
            let client = build_client(&config)?;
            let node = client
                .drive_move(from_space.clone(), &from_path, to_space, &to_path)
                .await?;
            println!(
                "moved {}:{} -> {}:{} (rev {})",
                from_space.as_str(),
                from_path,
                node.space,
                node.path,
                node.rev
            );
            Ok(())
        }
        Command::Rm { target, permanent } => {
            let (space, path) = parse_spec(&target)?;
            if path.is_empty() {
                bail!("rm requires a path");
            }
            let client = build_client(&config)?;
            client.drive_delete(space.clone(), &path, permanent).await?;
            if permanent {
                println!("permanently deleted {}:{}", space.as_str(), path);
            } else {
                println!("moved {}:{} to Trash", space.as_str(), path);
            }
            Ok(())
        }
        Command::History { target, json } => {
            let (space, path) = parse_spec(&target)?;
            if path.is_empty() {
                bail!("history requires a file path (e.g. sync:notes.md)");
            }
            let client = build_client(&config)?;
            let (current, versions) = client.drive_versions(space, &path).await?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "current": current,
                        "versions": versions
                    }))?
                );
            } else {
                if let Some(cur) = current {
                    let status = if cur.deleted_at.is_some() {
                        "deleted"
                    } else {
                        "current"
                    };
                    println!(
                        "rev {:<6} {:>9}  {:<12}  {}  [{}]",
                        cur.rev,
                        format_bytes(cur.size),
                        cur.updated_by,
                        &cur.sha256[..cur.sha256.len().min(10)],
                        status
                    );
                }
                if versions.is_empty() {
                    println!("(no prior versions)");
                } else {
                    for v in versions {
                        println!(
                            "rev {:<6} {:>9}  {:<12}  {}  ts={}",
                            v.rev,
                            format_bytes(v.size),
                            v.updated_by,
                            &v.sha256[..v.sha256.len().min(10)],
                            v.updated_at
                        );
                    }
                }
            }
            Ok(())
        }
        Command::Diff {
            target,
            from_rev,
            to_rev,
        } => {
            let (space, path) = parse_spec(&target)?;
            if path.is_empty() {
                bail!("diff requires a file path");
            }
            let client = build_client(&config)?;
            let d = client
                .drive_version_diff(space, &path, from_rev, to_rev)
                .await?;
            if d.is_text {
                if d.diff.is_empty() {
                    println!(
                        "no text differences between rev {} and rev {}",
                        d.from_rev, d.to_rev
                    );
                } else {
                    println!(
                        "--- {} (rev {})\n+++ {} (rev {})  (+{} -{})",
                        d.path, d.from_rev, d.path, d.to_rev, d.added, d.removed
                    );
                    print!("{}", d.diff);
                }
            } else {
                println!(
                    "binary or large file: rev {} ({}, {}) -> rev {} ({}, {})",
                    d.from_rev,
                    format_bytes(d.from_size),
                    &d.from_sha256[..d.from_sha256.len().min(12)],
                    d.to_rev,
                    format_bytes(d.to_size),
                    &d.to_sha256[..d.to_sha256.len().min(12)]
                );
            }
            Ok(())
        }
        Command::Restore { target, rev } => {
            let (space, path) = parse_spec(&target)?;
            if path.is_empty() {
                bail!("restore requires a file path");
            }
            let client = build_client(&config)?;
            if let Some(r) = rev {
                let node = client.drive_version_restore(space, &path, r).await?;
                println!(
                    "restored {} from rev {} -> live rev {}",
                    node.path, r, node.rev
                );
            } else {
                let ok = client.drive_restore_trash(space, &path).await?;
                if ok {
                    println!("restored {} from Trash", path);
                } else {
                    println!("not in Trash: {}", path);
                }
            }
            Ok(())
        }
        Command::Snapshot { action } => {
            let client = build_client(&config)?;
            match action {
                SnapshotCmd::List { target } => {
                    let (space, prefix) = parse_spec(&target)?;
                    let (latest_rev, snaps, timeline) = client
                        .drive_list_snapshots(
                            space,
                            (!prefix.is_empty()).then_some(prefix.as_str()),
                        )
                        .await?;
                    println!("latest rev: {latest_rev}");
                    if snaps.is_empty() {
                        println!("snapshots: (none)");
                    } else {
                        println!("snapshots:");
                        for s in snaps {
                            let scope = if s.prefix.is_empty() { "/" } else { &s.prefix };
                            println!(
                                "  #{:<4} rev {:<6} {:<24} scope={:<16} by={} {}",
                                s.id, s.rev, s.name, scope, s.created_by, s.note
                            );
                        }
                    }
                    if !timeline.is_empty() {
                        println!("recent timeline:");
                        for pt in timeline.iter().take(10) {
                            println!(
                                "  rev {:<6} ts={}  {} file(s)  by={}  ({})",
                                pt.rev,
                                pt.updated_at,
                                pt.paths_changed,
                                pt.updated_by,
                                pt.sample_path
                            );
                        }
                    }
                    Ok(())
                }
                SnapshotCmd::Create { name, target, note } => {
                    let (space, prefix) = parse_spec(&target)?;
                    let snap = client
                        .drive_create_snapshot(space, &prefix, &name, &note)
                        .await?;
                    println!(
                        "created snapshot #{} '{}' at rev {} (scope: /{})",
                        snap.id, snap.name, snap.rev, snap.prefix
                    );
                    Ok(())
                }
                SnapshotCmd::Rm { id, space } => {
                    let sp = Space::parse(&space)?;
                    let ok = client.drive_delete_snapshot(sp, id).await?;
                    println!("{}", if ok { "deleted" } else { "not found" });
                    Ok(())
                }
            }
        }
        Command::Rewind {
            target,
            rev,
            snapshot,
            before,
            apply,
        } => {
            let (space, prefix) = parse_spec(&target)?;
            let client = build_client(&config)?;
            let pfx_opt = (!prefix.is_empty()).then_some(prefix.as_str());
            let (target_rev, target_ts) = if let Some(snap_name) = snapshot {
                let (_, snaps, _) = client.drive_list_snapshots(space.clone(), pfx_opt).await?;
                let found = snaps
                    .into_iter()
                    .find(|s| s.name == snap_name)
                    .ok_or_else(|| anyhow::anyhow!("snapshot '{snap_name}' not found"))?;
                (Some(found.rev), None)
            } else if let Some(dur) = before {
                let secs = parse_duration_secs(&dur)?;
                (None, Some(unix_now().saturating_sub(secs)))
            } else if let Some(r) = rev {
                (Some(r), None)
            } else {
                bail!("rewind requires one of --rev, --snapshot, or --before");
            };

            let res = client
                .drive_rewind(space, pfx_opt, target_rev, target_ts, !apply)
                .await?;
            let mode = if res.dry_run { "PREVIEW" } else { "APPLIED" };
            println!(
                "[{mode}] rewind {}:{} to rev {} -> restore={} recreate={} delete={}",
                res.space,
                if res.prefix.is_empty() {
                    "/"
                } else {
                    &res.prefix
                },
                res.target_rev,
                res.restored,
                res.recreated,
                res.deleted
            );
            for a in &res.actions {
                println!("  {:>8}  {}", a.action, a.path);
            }
            if res.dry_run && !res.actions.is_empty() {
                println!("pass --apply to execute this rewind (undoable via history)");
            }
            Ok(())
        }
        Command::Share {
            target,
            expires,
            max_downloads,
            password,
            snapshot,
            label,
        } => {
            let (space, path) = parse_spec(&target)?;
            if path.is_empty() {
                bail!("share requires a file or folder path");
            }
            let expires_in_secs = match expires.as_deref() {
                Some(s) => Some(parse_duration_secs(s)?),
                None => None,
            };
            let client = build_client(&config)?;
            let created = client
                .create_share(
                    space,
                    &path,
                    snapshot,
                    password.as_deref(),
                    expires_in_secs,
                    max_downloads,
                    label.as_deref(),
                )
                .await?;
            println!("{}", created.url);
            Ok(())
        }
        Command::Request {
            target,
            expires,
            max_bytes,
            password,
            label,
        } => {
            let (space, dir) = parse_spec(&target)?;
            let expires_in_secs = match expires.as_deref() {
                Some(s) => Some(parse_duration_secs(s)?),
                None => None,
            };
            let client = build_client(&config)?;
            let created = client
                .create_upload_request(
                    space,
                    &dir,
                    password.as_deref(),
                    expires_in_secs,
                    max_bytes,
                    label.as_deref(),
                )
                .await?;
            println!("{}", created.url);
            Ok(())
        }
        Command::User { action } => {
            let client = build_client(&config)?;
            match action {
                UserCmd::List => {
                    for u in client.list_users().await? {
                        println!(
                            "{}\t{}\t{}\t{}\t{}",
                            u.id,
                            u.handle,
                            u.display_name,
                            u.role,
                            u.tailscale_login.as_deref().unwrap_or("-")
                        );
                    }
                }
                UserCmd::Add {
                    handle,
                    name,
                    tailscale,
                    role,
                } => {
                    let u = client
                        .create_user(
                            &handle,
                            name.as_deref(),
                            tailscale.as_deref(),
                            role.as_deref(),
                        )
                        .await?;
                    println!(
                        "created user #{} {} (tailscale: {})",
                        u.id,
                        u.handle,
                        u.tailscale_login.as_deref().unwrap_or("-")
                    );
                }
                UserCmd::Rm { id } => {
                    client.delete_user(id).await?;
                    println!("deleted user #{id}");
                }
            }
            Ok(())
        }
        Command::Token { action } => {
            let client = build_client(&config)?;
            match action {
                TokenCmd::List => {
                    for t in client.list_tokens().await? {
                        println!("{}\t{}\t{}", t.id, t.label, t.scopes);
                    }
                }
                TokenCmd::Create { label } => {
                    let (rec, secret) = client.create_token(&label).await?;
                    println!("id: {}\nlabel: {}\ntoken: {}", rec.id, rec.label, secret);
                }
                TokenCmd::Revoke { id } => {
                    client.revoke_token(id).await?;
                    println!("revoked token #{id}");
                }
            }
            Ok(())
        }
        Command::Space { action } => {
            let client = build_client(&config)?;
            match action {
                SpaceCmd::List => {
                    for s in client.list_spaces().await? {
                        println!(
                            "{}\t{}\trole={}\tmode={}\tmembers={}",
                            s.id,
                            s.name,
                            s.my_role,
                            s.my_sync_mode,
                            s.members.len()
                        );
                    }
                }
                SpaceCmd::Create { name, mode } => {
                    let s = client.create_space(&name, Some(&mode)).await?;
                    println!("created shared space {} ({})", s.id, s.name);
                }
                SpaceCmd::Share {
                    space_id,
                    handle,
                    role,
                } => {
                    let s = client.add_space_member(&space_id, &handle, &role).await?;
                    println!(
                        "shared {} with {} as {} ({} members)",
                        s.id,
                        handle,
                        role,
                        s.members.len()
                    );
                }
                SpaceCmd::Mode { space_id, mode } => {
                    client.set_space_mode(&space_id, &mode).await?;
                    println!("set {space_id} mode to {mode}");
                }
            }
            Ok(())
        }
        Command::Vault { action } => match action {
            VaultCmd::Refs => {
                let client = build_client(&config)?;
                for r in client.vault_agent_refs().await? {
                    println!(
                        "{}\t{}\t{}\tpolicy={}\tenv={:?}\t{}",
                        r.item_id, r.kind, r.label, r.policy, r.env_keys, r.reference
                    );
                }
                Ok(())
            }
            VaultCmd::Run {
                item,
                reason,
                field,
                timeout,
                cmd,
            } => {
                let client = build_client(&config)?;
                eprintln!("waiting for approval on your unlocked Chute device...");
                let secrets = client
                    .vault_request_approval_and_wait(
                        &item,
                        &field,
                        &reason,
                        "inject_only",
                        "chute-cli",
                        timeout,
                    )
                    .await?;
                let (program, args) = cmd.split_first().context("missing command after `--`")?;
                let (code, stdout, stderr) =
                    run_with_injected_secrets(program, args, &secrets).await?;
                if !stdout.is_empty() {
                    print!("{stdout}");
                }
                if !stderr.is_empty() {
                    eprint!("{stderr}");
                }
                if code != 0 {
                    std::process::exit(code);
                }
                Ok(())
            }
            VaultCmd::Gen { length, no_symbols } => {
                println!("{}", generate_password(length, !no_symbols));
                Ok(())
            }
            VaultCmd::Totp { secret } => {
                let (code, rem) = compute_totp(&secret, unix_now(), 6, 30)?;
                println!("{code} ({rem}s remaining)");
                Ok(())
            }
        },
    }
}

fn build_client(config: &Config) -> Result<ChuteClient> {
    let token = config.require_token()?.to_owned();
    ChuteClient::new(config.url.clone(), token, config.device.clone())
}

fn resolve_cli_path(path: &std::path::Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

fn restart_chute_watch() {
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("systemctl")
            .args(["--user", "try-restart", "chute-watch.service"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn();
    }
}

fn parse_spec(spec: &str) -> Result<(Space, String)> {
    let trimmed = spec.trim();
    if let Some((left, right)) = trimmed.split_once(':') {
        let space = Space::parse(left)?;
        Ok((space, right.trim_start_matches('/').to_owned()))
    } else {
        let space = Space::parse(trimmed)?;
        Ok((space, String::new()))
    }
}

fn parse_duration_secs(raw: &str) -> Result<i64> {
    let s = raw.trim().to_ascii_lowercase();
    if let Some(n) = s.strip_suffix('d') {
        return Ok(n.parse::<i64>().context("invalid day duration")? * 86_400);
    }
    if let Some(n) = s.strip_suffix('h') {
        return Ok(n.parse::<i64>().context("invalid hour duration")? * 3_600);
    }
    if let Some(n) = s.strip_suffix('m') {
        return Ok(n.parse::<i64>().context("invalid minute duration")? * 60);
    }
    if let Some(n) = s.strip_suffix('s') {
        return n.parse::<i64>().context("invalid second duration");
    }
    s.parse::<i64>()
        .with_context(|| format!("invalid duration '{raw}' (use e.g. 30m, 24h, 7d, or seconds)"))
}
