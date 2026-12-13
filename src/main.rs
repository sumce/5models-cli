use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand, ValueEnum};
use gta5mods_cli::client::Gta5ModsClient;
use gta5mods_cli::session::default_session_path;
use std::io::{self, IsTerminal};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "gta5mods",
    version,
    about = "CLI client for www.gta5-mods.com (derived from burp.xml traffic analysis)"
)]
struct Cli {
    /// Language locale prefix (e.g. zh, en, de, fr)
    #[arg(long, env = "GTA5MODS_LOCALE", default_value = "zh", global = true)]
    locale: String,

    /// Base URL (override for testing or mirrors)
    #[arg(
        long,
        env = "GTA5MODS_BASE_URL",
        default_value = "https://www.gta5-mods.com",
        global = true
    )]
    base_url: String,

    /// Path to session JSON file
    #[arg(long, env = "GTA5MODS_SESSION", global = true)]
    session: Option<PathBuf>,

    /// Output JSON instead of formatted text
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum SortOrder {
    Latest,
    MostDownloaded,
    MostLiked,
    HighestRated,
    LatestUploads,
}

impl SortOrder {
    fn as_slug(self) -> &'static str {
        match self {
            SortOrder::Latest => "latest",
            SortOrder::MostDownloaded => "most-downloaded",
            SortOrder::MostLiked => "most-liked",
            SortOrder::HighestRated => "highest-rated",
            SortOrder::LatestUploads => "latest-uploads",
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Sign in to www.gta5-mods.com and persist session cookies
    Login {
        #[arg(short, long)]
        username: String,
        #[arg(short, long, env = "GTA5MODS_PASSWORD", hide_env_values = true)]
        password: Option<String>,
        #[arg(long)]
        no_remember: bool,
    },
    /// Remove local saved session
    Logout,
    /// Show current session and user status
    Whoami {
        /// Fetch home page to verify active session on server
        #[arg(long)]
        verify: bool,
    },
    /// Toggle adult filter cookie (/adult_filter)
    AdultFilter,
    /// List categories and tags from /misc/all_tags
    Tags {
        /// Filter tags by category slug (e.g. vehicles, weapons, scripts)
        #[arg(short, long)]
        category: Option<String>,
    },
    /// Browse mods by category, tag, sort order, and page
    Browse {
        /// Category: all, tools, vehicles, paintjobs, weapons, scripts, player, maps, misc
        #[arg(default_value = "all")]
        category: String,
        /// Optional tag slug (e.g. bmw, add-on, car)
        #[arg(short, long)]
        tag: Option<String>,
        /// Sort order
        #[arg(short, long, value_enum)]
        sort: Option<SortOrder>,
        /// Page number (1-based)
        #[arg(short, long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
        page: u32,
    },
    /// Search mods by keyword (/search/{query})
    Search {
        query: String,
        #[arg(short, long, value_enum)]
        sort: Option<SortOrder>,
        #[arg(short, long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
        page: u32,
    },
    /// Inspect mod details, versions, stats, and comments
    Info {
        /// Mod path (e.g. vehicles/bmw-m3-m-performance-2021-add-on-extras) or full URL
        target: String,
        /// Maximum number of comments to print in text mode
        #[arg(long, default_value_t = 10)]
        comments: usize,
    },
    /// Resolve download page and download mod archive
    Download {
        /// Mod path, full URL, or /download/{version_id} path
        target: String,
        /// Specific version ID (defaults to current version)
        #[arg(long)]
        version: Option<u64>,
        /// Output file path or directory
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Only resolve and print the trusted direct download URL
        #[arg(long)]
        url_only: bool,
        /// Number of download threads (capped at 16, requires a strong ETag for parallel mode)
        #[arg(short = 'j', long, default_value_t = 8)]
        threads: usize,
        /// Hide download progress output
        #[arg(long)]
        no_progress: bool,
    },
    /// Like or unlike a mod (/file/like)
    Like {
        /// Numeric file ID or mod path/URL
        target: String,
        /// Remove like instead of adding (DELETE /file/like)
        #[arg(long)]
        unlike: bool,
    },
    /// Follow a mod for updates (/file/follow)
    Follow {
        /// Numeric file ID or mod path/URL
        target: String,
    },
    /// Bookmark a mod (/file/bookmark)
    Bookmark {
        /// Numeric file ID or mod path/URL
        target: String,
    },
    /// Post or delete comments (/api/comments)
    Comment {
        #[command(subcommand)]
        action: CommentCommands,
    },
}

#[derive(Subcommand)]
enum CommentCommands {
    /// Post a comment (and optional 1-5 star rating) on a mod
    Add {
        /// Numeric file ID or mod path/URL
        target: String,
        /// Comment body text
        text: String,
        /// Optional rating from 1 to 5
        #[arg(short, long)]
        rating: Option<u8>,
    },
    /// Delete a comment by comment ID
    Delete {
        comment_id: u64,
    },
}

fn read_password_prompt() -> Result<String> {
    if io::stdin().is_terminal() {
        return Err(anyhow!("provide the password via a trusted password manager piped to stdin; interactive echoing is disabled"));
    }
    let mut pw = String::new();
    io::stdin().read_line(&mut pw)?;
    let pw = pw.trim_end_matches(['\r', '\n']).to_string();
    if pw.is_empty() {
        return Err(anyhow!("password cannot be empty"));
    }
    Ok(pw)
}

fn print_json<T: serde::Serialize>(val: &T) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(val)?);
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if cli.base_url.trim_end_matches('/') != "https://www.gta5-mods.com" && cli.session.is_none() {
        return Err(anyhow!("custom base URLs require an explicit --session path"));
    }
    let session_path = cli.session.unwrap_or_else(default_session_path);
    let mut client = Gta5ModsClient::new(&cli.base_url, &cli.locale, session_path)?;

    match cli.command {
        Commands::Login {
            username,
            password,
            no_remember,
        } => {
            let pw = match password {
                Some(p) => p,
                None => read_password_prompt()?,
            };
            let res = client.login(&username, &pw, !no_remember)?;
            if cli.json {
                print_json(&res)?;
            } else if res.success {
                if let Some(u) = res.user {
                    println!(
                        "Logged in as {} (id: {}, role: {})",
                        u.username,
                        u.id,
                        u.role.as_deref().unwrap_or("MEMBER")
                    );
                } else {
                    println!("Login succeeded.");
                }
                println!("Session saved to: {}", client.session_path().display());
            } else {
                eprintln!("Login failed");
            }
            if !res.success { std::process::exit(10); }
        }
        Commands::Logout => {
            let removed = client.logout()?;
            if cli.json {
                print_json(&serde_json::json!({ "logged_out": true, "removed_file": removed }))?;
            } else if removed {
                println!("Logged out and removed session file.");
            } else {
                println!("No session file found.");
            }
        }
        Commands::Whoami { verify } => {
            let res = client.whoami(verify)?;
            if cli.json {
                print_json(&res)?;
            } else {
                println!("Authenticated: {}", res.authenticated);
                println!("Session file : {}", res.session_file);
                if let Some(u) = res.user {
                    println!(
                        "Stored user  : {} (id: {}, role: {})",
                        u.username,
                        u.id,
                        u.role.as_deref().unwrap_or("-")
                    );
                }
                if let Some(vu) = res.verified_username {
                    println!("Verified user: {vu}");
                }
                println!("Cookies      : {}", res.cookie_names.join(", "));
            }
        }
        Commands::AdultFilter => {
            let val = client.toggle_adult_filter()?;
            if cli.json {
                print_json(&serde_json::json!({ "adult_filter": val }))?;
            } else {
                println!(
                    "Adult filter cookie: {}",
                    val.as_deref().unwrap_or("(not set)")
                );
            }
        }
        Commands::Tags { category } => {
            let res = client.all_tags()?;
            if cli.json {
                print_json(&res)?;
            } else {
                println!("Categories:");
                for (slug, label) in &res.categories {
                    println!("  {slug:<12} {label}");
                }
                if let Some(cat) = category {
                    if let Some(main_tags) = res.main.get(&cat) {
                        println!("\nMain tags for '{cat}':");
                        for (slug, label) in main_tags {
                            println!("  {slug:<20} {label}");
                        }
                    }
                    if let Some(sub_tags) = res.sub.get(&cat) {
                        println!("\nSub-tags for '{cat}':");
                        for (parent, children) in sub_tags {
                            let list: Vec<String> = children
                                .iter()
                                .map(|(k, v)| format!("{k} ({v})"))
                                .collect();
                            println!("  {parent}: {}", list.join(", "));
                        }
                    }
                } else {
                    println!("\nMain tags by category (pass --category <slug> for sub-tags):");
                    for (cat_slug, tags) in &res.main {
                        let keys: Vec<&str> = tags.keys().map(String::as_str).collect();
                        println!("  {cat_slug:<12}: {}", keys.join(", "));
                    }
                }
            }
        }
        Commands::Browse {
            category,
            tag,
            sort,
            page,
        } => {
            let res = client.browse(
                &category,
                tag.as_deref(),
                sort.map(SortOrder::as_slug),
                page,
            )?;
            if cli.json {
                print_json(&res)?;
            } else {
                print_browse_result(&res);
            }
        }
        Commands::Search { query, sort, page } => {
            let res = client.search(&query, sort.map(SortOrder::as_slug), page)?;
            if cli.json {
                print_json(&res)?;
            } else {
                print_browse_result(&res);
            }
        }
        Commands::Info { target, comments } => {
            let detail = client.mod_info(&target)?;
            if cli.json {
                print_json(&detail)?;
            } else {
                println!(
                    "{} [{}]",
                    detail.title,
                    format_version(detail.version.as_deref())
                );
                println!("File ID   : {}", detail.file_id);
                println!("URL       : {}", detail.url);
                println!("Author    : {}", detail.author.as_deref().unwrap_or("-"));
                println!(
                    "Stats     : {} downloads | {} likes | rating {}/5 ({} reviews)",
                    detail.downloads.map(|d| d.to_string()).unwrap_or_else(|| "-".into()),
                    detail.likes.map(|l| l.to_string()).unwrap_or_else(|| "-".into()),
                    detail.rating.map(|r| format!("{r:.2}")).unwrap_or_else(|| "-".into()),
                    detail.rating_count.map(|c| c.to_string()).unwrap_or_else(|| "0".into()),
                );
                if !detail.tags.is_empty() {
                    println!("Tags      : {}", detail.tags.join(", "));
                }
                if let Some(ref up) = detail.uploaded_at {
                    println!("Uploaded  : {up}");
                }
                if let Some(ref upd) = detail.updated_at {
                    println!("Updated   : {upd}");
                }
                println!("\nVersions ({}):", detail.versions.len());
                for v in &detail.versions {
                    println!(
                        "  - {} [id={}] {} {} ({})",
                        v.version,
                        v.version_id.map(|id| id.to_string()).unwrap_or_else(|| "-".into()),
                        if v.is_current { "(current)" } else { "" },
                        v.size.as_deref().unwrap_or("-"),
                        v.date.as_deref().unwrap_or("-"),
                    );
                }
                if !detail.description.is_empty() {
                    println!("\nDescription:\n{}", truncate_chars(&detail.description, 600));
                }
                if !detail.comments.is_empty() && comments > 0 {
                    println!(
                        "\nComments (showing {} of {}):",
                        detail.comments.len().min(comments),
                        detail.comments_count.unwrap_or(detail.comments.len() as u64)
                    );
                    for c in detail.comments.iter().take(comments) {
                        let mut flags = Vec::new();
                        if c.is_author {
                            flags.push("author");
                        }
                        if c.is_pinned {
                            flags.push("pinned");
                        }
                        if let Some(r) = c.rating {
                            flags.push("rated");
                            let _ = r;
                        }
                        let rate_str = c
                            .rating
                            .map(|r| format!(" [{r:.1}★]"))
                            .unwrap_or_default();
                        let tag_str = if flags.is_empty() {
                            String::new()
                        } else {
                            format!(" ({})", flags.join(","))
                        };
                        println!(
                            "  #{} {}{}{}: {}",
                            c.id,
                            c.username,
                            tag_str,
                            rate_str,
                            truncate_chars(&c.text, 200)
                        );
                    }
                }
            }
        }
        Commands::Download {
            target,
            version,
            out,
            url_only,
            threads,
            no_progress,
        } => {
            let show_progress = !cli.json && !url_only && !no_progress;
            let res = client.download(
                &target,
                version,
                out.as_deref(),
                url_only,
                threads,
                show_progress,
            )?;
            if cli.json {
                print_json(&res)?;
            } else if url_only {
                println!("{}", res.download_url);
            } else {
                println!(
                    "Downloaded {} bytes ({} thread{}) from {}\nSaved to: {}",
                    res.bytes.unwrap_or(0),
                    res.threads_used.unwrap_or(1),
                    if res.threads_used.unwrap_or(1) == 1 { "" } else { "s" },
                    res.download_url,
                    res.saved_path.as_deref().unwrap_or("-")
                );
            }
        }
        Commands::Like { target, unlike } => {
            let file_id = client.resolve_file_id(&target)?;
            let res = client.like(file_id, unlike)?;
            if cli.json {
                print_json(&res)?;
            } else {
                println!(
                    "{} file {} -> success={}",
                    if unlike { "Unliked" } else { "Liked" },
                    file_id,
                    res.success
                );
            }
            if !res.success { std::process::exit(1); }
        }
        Commands::Follow { target } => {
            let file_id = client.resolve_file_id(&target)?;
            let res = client.follow(file_id)?;
            if cli.json {
                print_json(&res)?;
            } else {
                println!("Followed file {} -> success={}", file_id, res.success);
            }
            if !res.success { std::process::exit(1); }
        }
        Commands::Bookmark { target } => {
            let file_id = client.resolve_file_id(&target)?;
            let res = client.bookmark(file_id)?;
            if cli.json {
                print_json(&res)?;
            } else {
                println!("Bookmarked file {} -> success={}", file_id, res.success);
            }
            if !res.success { std::process::exit(1); }
        }
        Commands::Comment { action } => match action {
            CommentCommands::Add {
                target,
                text,
                rating,
            } => {
                let file_id = client.resolve_file_id(&target)?;
                let res = client.add_comment(file_id, &text, rating)?;
                if cli.json {
                    print_json(&res)?;
                } else if res.success {
                    println!(
                        "Comment posted on file {} (comment_id={})",
                        file_id,
                        res.comment_id
                            .map(|id| id.to_string())
                            .unwrap_or_else(|| "unknown".into())
                    );
                } else {
                    eprintln!(
                        "Failed to post comment: {}",
                        res.error.as_deref().unwrap_or("unknown error")
                    );
                }
                if !res.success { std::process::exit(1); }
            }
            CommentCommands::Delete { comment_id } => {
                let res = client.delete_comment(comment_id)?;
                if cli.json {
                    print_json(&res)?;
                } else {
                    println!(
                        "Deleted comment {} -> success={}",
                        res.comment_id, res.success
                    );
                }
                if !res.success { std::process::exit(1); }
            }
        },
    }

    Ok(())
}

fn print_browse_result(res: &gta5mods_cli::models::BrowseResult) {
    println!(
        "URL: {} (page {}/{})",
        res.url,
        res.page,
        res.total_pages
            .map(|t| t.to_string())
            .unwrap_or_else(|| "?".into())
    );
    println!("Found {} items:\n", res.items.len());
    for (idx, item) in res.items.iter().enumerate() {
        println!(
            "{:2}. {} [{}]",
            idx + 1,
            item.title,
            format_version(item.version.as_deref())
        );
        println!(
            "    by {} | ★ {} | ↓ {} | 👍 {} | {}",
            item.author.as_deref().unwrap_or("-"),
            item.rating.map(|r| format!("{r:.2}")).unwrap_or_else(|| "-".into()),
            item.downloads.map(|d| d.to_string()).unwrap_or_else(|| "-".into()),
            item.likes.map(|l| l.to_string()).unwrap_or_else(|| "-".into()),
            item.path
        );
    }
}

fn format_version(ver: Option<&str>) -> String {
    match ver.map(str::trim).filter(|s| !s.is_empty()) {
        None => "-".to_string(),
        Some(v) if v.starts_with('v') || v.starts_with('V') => v.to_string(),
        Some(v) => format!("v{v}"),
    }
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut out: String = s.chars().take(max_chars).collect();
    if s.chars().count() > max_chars {
        out.push_str("...");
    }
    out
}
