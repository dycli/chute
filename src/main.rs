use anyhow::{Context, Result, bail};
use chute::client::ChuteClient;
use chute::clipboard::Clipboard;
use chute::clipboard::wayland::WaylandClipboard;
use chute::config::Config;
use chute::store::{default_filename_for_mime, format_list_line, unique_download_path};
use clap::{Parser, Subcommand};
use std::io::{Read, Write};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

#[derive(Parser, Debug)]
#[command(
    name = "chute",
    version,
    about = "Cross-device shared clipboard and file drop"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run the HTTP + SSE server and periodic TTL cleanup
    Serve,
    /// Watch local Wayland clipboard and subscribe to remote SSE events
    Watch,
    /// List recent clipboard items (<id>\t<preview> per line)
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
    /// Send text (arg or stdin) or a file to Chute
    Send {
        /// Text to send (reads stdin when omitted or '-')
        text: Option<String>,
        /// Upload a local file instead of text
        #[arg(short, long)]
        file: Option<PathBuf>,
        /// Override filename when uploading a file
        #[arg(long)]
        filename: Option<String>,
        /// Print created item as JSON
        #[arg(long)]
        json: bool,
    },
    /// Fetch an item's content to stdout or a file
    Get {
        /// Item id
        id: i64,
        /// Write content to this file or directory instead of stdout
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Fetch an item and copy it to the local Wayland clipboard
    Copy {
        /// Item id
        id: i64,
    },
    /// Delete a single item by id
    Delete {
        /// Item id
        id: i64,
    },
    /// Clear all items and blobs
    Clear,
    /// Run the stdio MCP server (newline-delimited JSON-RPC 2.0)
    Mcp,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let default_filter = match cli.command {
        Command::Serve | Command::Watch => "chute=info",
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
            json,
        } => {
            let client = build_client(&config)?;
            let item = if let Some(path) = file {
                client.upload_file(&path, filename.as_deref()).await?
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
                client.push_text(&payload, None).await?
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
    }
}

fn build_client(config: &Config) -> Result<ChuteClient> {
    let token = config.require_token()?.to_owned();
    ChuteClient::new(config.url.clone(), token, config.device.clone())
}
