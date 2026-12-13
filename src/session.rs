use crate::models::{SessionData, StoredCookie};
use anyhow::{Context, Result};
use reqwest::header::HeaderMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use url::Url;

pub fn default_session_path() -> PathBuf {
    if let Some(cfg) = dirs::config_dir() {
        return cfg.join("gta5mods").join("session.json");
    }
    PathBuf::from(".gta5mods-session.json")
}

pub fn load_session(path: &Path) -> Result<SessionData> {
    if !path.exists() {
        return Ok(SessionData::default());
    }
    let content = fs::read_to_string(path)
        .with_context(|| format!("failed to read session file {}", path.display()))?;
    let data = serde_json::from_str(&content)
        .with_context(|| format!("failed to parse session file {}", path.display()))?;
    Ok(data)
}

pub fn save_session(path: &Path, session: &SessionData) -> Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create directory {}", parent.display()))?;
    }
    let json = serde_json::to_vec_pretty(session)?;
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos();
    let mut temp = path.as_os_str().to_os_string();
    temp.push(format!(".{}.{}.tmp", std::process::id(), nonce));
    let temp = PathBuf::from(temp);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    let result = file.write_all(&json).and_then(|_| file.sync_all());
    drop(file);
    let result = result.and_then(|_| fs::rename(&temp, path));
    if let Err(err) = result {
        let _ = fs::remove_file(&temp);
        return Err(err).context("failed to save session atomically");
    }
    Ok(())
}

pub fn clear_session(path: &Path) -> Result<bool> {
    if path.exists() {
        fs::remove_file(path)
            .with_context(|| format!("failed to remove session file {}", path.display()))?;
        return Ok(true);
    }
    Ok(false)
}

pub fn update_cookies_from_headers(session: &mut SessionData, headers: &HeaderMap, request_url: &Url) {
    let default_host = request_url.host_str().unwrap_or("www.gta5-mods.com");
    for value in headers.get_all(reqwest::header::SET_COOKIE) {
        let Ok(raw) = value.to_str() else {
            continue;
        };
        let mut parts = raw.split(';').map(str::trim);
        let Some(name_val) = parts.next() else {
            continue;
        };
        let Some((name, val)) = name_val.split_once('=') else {
            continue;
        };
        let name = name.trim().to_string();
        let val = val.trim().to_string();
        if name.is_empty() {
            continue;
        }

        let mut domain = default_host.to_string();
        let mut path = "/".to_string();
        let mut secure = false;
        let mut host_only = true;
        let mut expired = false;

        for attr in parts {
            if let Some((k, v)) = attr.split_once('=') {
                let k_low = k.trim().to_ascii_lowercase();
                let v = v.trim();
                match k_low.as_str() {
                    "domain" if !v.is_empty() => { domain = v.trim_start_matches('.').to_ascii_lowercase(); host_only = false; },
                    "path" if !v.is_empty() => path = v.to_string(),
                    "max-age" => {
                        if v.parse::<i64>().is_ok_and(|n| n <= 0) {
                            expired = true;
                        }
                    }
                    _ => {}
                }
            } else if attr.eq_ignore_ascii_case("secure") {
                secure = true;
            }
        }

        if !default_host.eq_ignore_ascii_case(&domain) && !default_host.to_ascii_lowercase().ends_with(&format!(".{domain}")) {
            continue;
        }
        if !host_only && !domain.contains('.') { continue; }
        if expired || val.is_empty() {
            session.cookies.remove(&name);
        } else {
            session.cookies.insert(
                name.clone(),
                StoredCookie {
                    name,
                    value: val,
                    domain,
                    path,
                    secure,
                    host_only,
                },
            );
        }
    }
}

pub fn build_cookie_header(session: &SessionData, url: &Url) -> Option<String> {
    let host = url.host_str()?;
    let req_path = url.path();
    let is_https = url.scheme() == "https";

    let pairs: Vec<String> = session
        .cookies
        .values()
        .filter(|c| {
            if c.secure && !is_https {
                return false;
            }
            let c_domain = c.domain.trim_start_matches('.').to_ascii_lowercase();
            let h_low = host.to_ascii_lowercase();
            let domain_ok = h_low == c_domain || (!c.host_only && h_low.ends_with(&format!(".{c_domain}")));
            let path_ok = req_path == c.path || (req_path.starts_with(&c.path) && (c.path.ends_with('/') || req_path.as_bytes().get(c.path.len()) == Some(&b'/')));
            domain_ok && path_ok
        })
        .map(|c| format!("{}={}", c.name, c.value))
        .collect();

    if pairs.is_empty() {
        None
    } else {
        Some(pairs.join("; "))
    }
}
