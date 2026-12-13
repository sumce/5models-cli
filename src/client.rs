use crate::models::{
    AllTagsResponse, BrowseResult, CommentAddResponse, CommentDeleteResponse, DownloadResult,
    FileActionResponse, LoginResponse, ModDetail, SessionData, WhoamiResult,
};
use crate::parser::{
    extract_csrf_token, extract_logged_in_user, parse_comment_ujs_response, parse_download_page,
    parse_listing, parse_mod_detail,
};
use crate::session::{
    build_cookie_header, clear_session, load_session, save_session, update_cookies_from_headers,
};
use anyhow::{anyhow, bail, Context, Result};
use reqwest::blocking::Client;
use reqwest::header::{
    HeaderMap, HeaderValue, ACCEPT, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE,
    COOKIE, ORIGIN, RANGE, REFERER, ETAG, IF_RANGE, ACCEPT_ENCODING,
};
use reqwest::{Method, StatusCode};
use serde_json::json;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use url::Url;

const USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36";

pub struct Gta5ModsClient {
    base_url: Url,
    locale_prefix: String,
    http: Client,
    session_path: PathBuf,
    session: SessionData,
}

impl Gta5ModsClient {
    pub fn new(base_url: &str, locale: &str, session_path: PathBuf) -> Result<Self> {
        let base_url = Url::parse(base_url.trim_end_matches('/'))
            .with_context(|| format!("invalid base URL: {base_url}"))?;
        if !matches!(base_url.scheme(), "https" | "http")
            || !base_url.username().is_empty() || base_url.password().is_some()
            || base_url.query().is_some() || base_url.fragment().is_some()
            || base_url.path() != "/"
        {
            bail!("base URL must be an HTTP(S) origin without credentials");
        }
        if base_url.scheme() == "http" && !matches!(base_url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]")) {
            bail!("unencrypted HTTP is only allowed for local testing");
        }
        let locale_prefix = normalize_locale_prefix(locale);
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(USER_AGENT)
            .build()
            .context("failed to build HTTP client")?;
        let mut session = load_session(&session_path)?;
        let origin = base_url.origin().ascii_serialization();
        if session.origin.as_deref() != Some(origin.as_str()) {
            // Only the original production origin may migrate an unscoped legacy session.
            if session.origin.is_some() || origin != "https://www.gta5-mods.com" {
                session = SessionData::default();
            }
            session.origin = Some(origin);
        }

        Ok(Self {
            base_url,
            locale_prefix,
            http,
            session_path,
            session,
        })
    }

    pub fn base_url(&self) -> &Url {
        &self.base_url
    }

    pub fn session(&self) -> &SessionData {
        &self.session
    }

    pub fn session_path(&self) -> &Path {
        &self.session_path
    }

    fn url_with_prefix(&self, path: &str) -> Result<Url> {
        let p = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let full = if self.locale_prefix.is_empty() {
            format!("{}{}", self.base_url.as_str().trim_end_matches('/'), p)
        } else if p == "/" {
            format!("{}{}/", self.base_url.as_str().trim_end_matches('/'), self.locale_prefix)
        } else {
            format!("{}{}{}", self.base_url.as_str().trim_end_matches('/'), self.locale_prefix, p)
        };
        Url::parse(&full).with_context(|| format!("failed to build URL: {full}"))
    }

    fn url_root(&self, path: &str) -> Result<Url> {
        let p = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let full = format!("{}{}", self.base_url.as_str().trim_end_matches('/'), p);
        Url::parse(&full).with_context(|| format!("failed to build URL: {full}"))
    }

    fn resolve_target_url(&self, target: &str) -> Result<Url> {
        if target.starts_with("http://") || target.starts_with("https://") {
            return Url::parse(target).with_context(|| format!("invalid URL: {target}"));
        }
        let trimmed = target.trim_start_matches('/');
        if !self.locale_prefix.is_empty()
            && !trimmed.starts_with(self.locale_prefix.trim_start_matches('/'))
        {
            return self.url_with_prefix(trimmed);
        }
        self.url_root(trimmed)
    }

    fn send_with_redirects(
        &mut self,
        mut method: Method,
        mut url: Url,
        headers: HeaderMap,
        mut body: Option<Vec<u8>>,
    ) -> Result<(StatusCode, Url, HeaderMap, Vec<u8>)> {
        for _hop in 0..8 {
            if url.origin() != self.base_url.origin() || !url.username().is_empty() || url.password().is_some() {
                bail!("refusing cross-origin or credential-bearing API URL");
            }
            let mut req = self.http.request(method.clone(), url.clone());
            req = req.headers(headers.clone());
            if let Some(cookie) = build_cookie_header(&self.session, &url) {
                req = req.header(COOKIE, cookie);
            }
            if let Some(ref b) = body {
                req = req.body(b.clone());
            }

            let resp = req
                .send()
                .with_context(|| format!("HTTP request failed: {method}"))?;
            let status = resp.status();
            let resp_headers = resp.headers().clone();
            update_cookies_from_headers(&mut self.session, &resp_headers, &url);

            if status.is_redirection() {
                if let Some(loc) = resp_headers
                    .get(reqwest::header::LOCATION)
                    .and_then(|v| v.to_str().ok())
                {
                    let next_url = url
                        .join(loc)
                        .with_context(|| format!("invalid redirect location: {loc}"))?;
                    if status == StatusCode::SEE_OTHER
                        || ((status == StatusCode::MOVED_PERMANENTLY || status == StatusCode::FOUND)
                            && method == Method::POST)
                    {
                        method = Method::GET;
                        body = None;
                    }
                    url = next_url;
                    continue;
                }
            }

            let bytes = resp.bytes().context("failed to read HTTP response body")?.to_vec();
            let is_html = resp_headers
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| ct.contains("text/html"));
            if is_html {
                let text = String::from_utf8_lossy(&bytes);
                if let Some(token) = extract_csrf_token(&text) {
                    self.session.csrf_token = Some(token);
                }
            }
            save_session(&self.session_path, &self.session)?;
            return Ok((status, url, resp_headers, bytes));
        }
        bail!("too many HTTP redirects")
    }

    fn get_html(&mut self, url: Url) -> Result<(StatusCode, Url, String)> {
        self.get_html_with_referer(url, None)
    }

    fn get_html_with_referer(
        &mut self,
        url: Url,
        referer: Option<&str>,
    ) -> Result<(StatusCode, Url, String)> {
        let mut headers = HeaderMap::new();
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
        );
        if let Some(ref_url) = referer {
            if let Ok(hv) = HeaderValue::from_str(ref_url) {
                headers.insert(REFERER, hv);
            }
        }
        let (status, final_url, _, bytes) = self.send_with_redirects(Method::GET, url, headers, None)?;
        let html = String::from_utf8_lossy(&bytes).into_owned();
        if !status.is_success() {
            bail!("GET {final_url} returned HTTP {status}");
        }
        Ok((status, final_url, html))
    }

    fn ensure_csrf_token(&mut self) -> Result<String> {
        if let Some(ref token) = self.session.csrf_token {
            if !token.is_empty() {
                return Ok(token.clone());
            }
        }
        let home = self.url_with_prefix("/")?;
        let _ = self.get_html(home)?;
        self.session
            .csrf_token
            .clone()
            .ok_or_else(|| anyhow!("failed to obtain CSRF token from site"))
    }

    fn refresh_csrf_token(&mut self) -> Result<String> {
        self.session.csrf_token = None;
        let home = self.url_with_prefix("/")?;
        let _ = self.get_html(home)?;
        self.session
            .csrf_token
            .clone()
            .ok_or_else(|| anyhow!("failed to refresh CSRF token from site"))
    }

    pub fn login(
        &mut self,
        username: &str,
        password: &str,
        remember_me: bool,
    ) -> Result<LoginResponse> {
        let login_url = self.url_with_prefix("/login")?;
        let (_, _, html) = self.get_html(login_url.clone())?;
        let csrf = extract_csrf_token(&html)
            .or_else(|| self.session.csrf_token.clone())
            .ok_or_else(|| anyhow!("CSRF token missing on login page"))?;

        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("authenticity_token", &csrf);
        form.append_pair("user[username]", username);
        form.append_pair("user[password]", password);
        form.append_pair("user[remember_me]", "0");
        if remember_me {
            form.append_pair("user[remember_me]", "1");
        }
        form.append_pair("commit", "登入");
        let body = form.finish().into_bytes();

        let mut headers = HeaderMap::new();
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("*/*;q=0.5, application/json, text/javascript"),
        );
        headers.insert(
            CONTENT_TYPE,
            HeaderValue::from_static("application/x-www-form-urlencoded; charset=UTF-8"),
        );
        headers.insert("X-Csrf-Token", HeaderValue::from_str(&csrf)?);
        headers.insert("X-Requested-With", HeaderValue::from_static("XMLHttpRequest"));
        headers.insert(
            ORIGIN,
            HeaderValue::from_str(self.base_url.as_str().trim_end_matches('/'))?,
        );
        headers.insert(REFERER, HeaderValue::from_str(login_url.as_str())?);

        let (status, _, _, resp_bytes) =
            self.send_with_redirects(Method::POST, login_url, headers, Some(body))?;
        let resp_text = String::from_utf8_lossy(&resp_bytes);
        if !status.is_success() {
            bail!("login failed with HTTP {status}: {resp_text}");
        }
        let parsed: LoginResponse = serde_json::from_slice(&resp_bytes)
            .with_context(|| format!("unexpected login response: {resp_text}"))?;
        if parsed.success {
            self.session.user = parsed.user.clone();
            self.session.locale = Some(self.locale_prefix.clone());
            save_session(&self.session_path, &self.session)?;
        }
        Ok(parsed)
    }

    pub fn logout(&mut self) -> Result<bool> {
        self.session = SessionData::default();
        clear_session(&self.session_path)
    }

    pub fn whoami(&mut self, verify: bool) -> Result<WhoamiResult> {
        let mut verified_username = None;
        if verify {
            let home = self.url_with_prefix("/")?;
            let (_, _, html) = self.get_html(home)?;
            verified_username = extract_logged_in_user(&html);
        }
        let cookie_names: Vec<String> = self.session.cookies.keys().cloned().collect();
        let authenticated = if verify {
            verified_username.is_some()
        } else {
            self.session.user.is_some() && self.session.cookies.contains_key("_gta5-mods_session")
        };

        Ok(WhoamiResult {
            authenticated,
            session_file: self.session_path.display().to_string(),
            user: self.session.user.clone(),
            verified_username,
            cookie_names,
        })
    }

    pub fn toggle_adult_filter(&mut self) -> Result<Option<String>> {
        let url = self.url_root("/adult_filter")?;
        let _ = self.get_html(url)?;
        Ok(self
            .session
            .cookies
            .get("adult_filter")
            .map(|c| c.value.clone()))
    }

    pub fn all_tags(&mut self) -> Result<AllTagsResponse> {
        let url = self.url_with_prefix("/misc/all_tags")?;
        let mut headers = HeaderMap::new();
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/javascript, */*; q=0.01"),
        );
        headers.insert("X-Requested-With", HeaderValue::from_static("XMLHttpRequest"));
        if let Some(ref csrf) = self.session.csrf_token {
            if let Ok(hv) = HeaderValue::from_str(csrf) {
                headers.insert("X-Csrf-Token", hv);
            }
        }
        let (status, final_url, _, bytes) =
            self.send_with_redirects(Method::GET, url, headers, None)?;
        if !status.is_success() {
            bail!("GET {final_url} failed with HTTP {status}");
        }
        serde_json::from_slice(&bytes).context("failed to parse all_tags JSON")
    }

    pub fn browse(
        &mut self,
        category: &str,
        tag: Option<&str>,
        sort: Option<&str>,
        page: u32,
    ) -> Result<BrowseResult> {
        let mut segments = vec![category.trim_matches('/').to_string()];
        if let Some(t) = tag.map(str::trim).filter(|s| !s.is_empty()) {
            segments.push("tags".to_string());
            segments.push(t.to_string());
        }
        if let Some(s) = sort.map(str::trim).filter(|s| !s.is_empty() && *s != "latest") {
            segments.push(s.to_string());
        }
        if page > 1 {
            segments.push(page.to_string());
        }
        let path = format!("/{}", segments.join("/"));
        let url = self.url_with_prefix(&path)?;
        let (_, final_url, html) = self.get_html(url)?;
        parse_listing(&html, final_url.as_str())
    }

    pub fn search(
        &mut self,
        query: &str,
        sort: Option<&str>,
        page: u32,
    ) -> Result<BrowseResult> {
        let mut url = self.url_with_prefix("/search")?;
        {
            let mut segs = url
                .path_segments_mut()
                .map_err(|_| anyhow!("base URL cannot be a base"))?;
            segs.push(query);
            if let Some(s) = sort.map(str::trim).filter(|s| !s.is_empty() && *s != "latest") {
                segs.push(s);
            }
            if page > 1 {
                segs.push(&page.to_string());
            }
        }
        let (_, final_url, html) = self.get_html(url)?;
        parse_listing(&html, final_url.as_str())
    }

    pub fn mod_info(&mut self, target: &str) -> Result<ModDetail> {
        let url = self.resolve_target_url(target)?;
        let (_, final_url, html) = self.get_html(url)?;
        parse_mod_detail(&html, final_url.as_str())
    }

    pub fn resolve_file_id(&mut self, target: &str) -> Result<u64> {
        if let Ok(id) = target.trim().parse::<u64>() {
            return Ok(id);
        }
        let detail = self.mod_info(target)?;
        Ok(detail.file_id)
    }

    pub fn download(
        &mut self,
        target: &str,
        version_id: Option<u64>,
        out: Option<&Path>,
        url_only: bool,
        threads: usize,
        show_progress: bool,
    ) -> Result<DownloadResult> {
        let (file_id, resolved_version_id, dl_page_url, referer_url) = if target.contains("/download/") {
            let u = self.resolve_target_url(target)?;
            let vid = target
                .rsplit('/')
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .or(version_id)
                .unwrap_or(0);
            let parent = u
                .as_str()
                .rsplit_once("/download/")
                .map(|(prefix, _)| prefix.to_string())
                .unwrap_or_else(|| u.to_string());
            (None, vid, u, parent)
        } else {
            let detail = self.mod_info(target)?;
            let chosen = if let Some(vid) = version_id {
                detail
                    .versions
                    .iter()
                    .find(|v| v.version_id == Some(vid))
                    .cloned()
                    .ok_or_else(|| anyhow!("version {vid} not found on mod {}", detail.file_id))?
            } else {
                detail
                    .versions
                    .iter()
                    .find(|v| v.is_current)
                    .or_else(|| detail.versions.first())
                    .cloned()
                    .ok_or_else(|| anyhow!("no downloadable versions found for {}", detail.url))?
            };
            let vid = chosen.version_id.unwrap_or(0);
            (
                Some(detail.file_id),
                vid,
                Url::parse(&chosen.download_page)?,
                detail.url,
            )
        };

        let (_, _, dl_html) =
            self.get_html_with_referer(dl_page_url.clone(), Some(&referer_url))?;
        let raw_file_url = parse_download_page(&dl_html)
            .ok_or_else(|| anyhow!("failed to extract direct download URL from {dl_page_url}"))?;
        let file_url = dl_page_url.join(&raw_file_url)?;
        let trusted_cdn = self.base_url.origin().ascii_serialization() == "https://www.gta5-mods.com"
            && file_url.origin().ascii_serialization() == "https://files.gta5-mods.com";
        if (file_url.origin() != self.base_url.origin() && !trusted_cdn)
            || !file_url.username().is_empty() || file_url.password().is_some()
        {
            bail!("refusing untrusted download URL");
        }

        if url_only {
            return Ok(DownloadResult {
                file_id,
                version_id: resolved_version_id,
                download_url: file_url.to_string(),
                saved_path: None,
                bytes: None,
                threads_used: None,
            });
        }

        let filename = extract_filename_from_url(&file_url)?;
        let dest_path = match out {
            Some(p) if p.is_dir() => p.join(&filename),
            Some(p) => p.to_path_buf(),
            None => PathBuf::from(&filename),
        };
        if let Some(parent) = dest_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }

        if dest_path.exists() {
            bail!("destination already exists: {}", dest_path.display());
        }

        let dl_client = Client::builder()
            .redirect(reqwest::redirect::Policy::custom(|attempt| {
                if attempt.previous().len() >= 8
                    || attempt.previous().first().map_or(true, |first| first.origin() != attempt.url().origin())
                    || !attempt.url().username().is_empty() || attempt.url().password().is_some()
                {
                    attempt.error("untrusted download redirect")
                } else {
                    attempt.follow()
                }
            }))
            .connect_timeout(Duration::from_secs(30))
            .user_agent(USER_AGENT)
            .build()
            .context("failed to build download HTTP client")?;
        let referer = format!("{}/", self.base_url.as_str().trim_end_matches('/'));
        let cookie = build_cookie_header(&self.session, &file_url);
        let requested_threads = threads.clamp(1, 16);

        let (bytes, threads_used) = if requested_threads > 1 {
            match probe_range_support(&dl_client, &file_url, &referer, cookie.as_deref())? {
                RangeProbe::Supported { total_size, etag } if total_size >= 512 * 1024 => {
                    let actual_threads = requested_threads
                        .min((total_size / (256 * 1024)).max(1) as usize);
                    if actual_threads > 1 {
                        let n = download_parallel(
                            &dl_client,
                            &file_url,
                            &referer,
                            cookie.as_deref(),
                            &dest_path,
                            total_size,
                            &etag,
                            actual_threads,
                            show_progress,
                        )?;
                        (n, actual_threads)
                    } else {
                        let n = download_single(
                            &dl_client,
                            &file_url,
                            &referer,
                            cookie.as_deref(),
                            &dest_path,
                            None,
                            show_progress,
                        )?;
                        (n, 1)
                    }
                }
                RangeProbe::FullResponse(resp) => {
                    let n = write_response_to_file(resp, &dest_path, show_progress)?;
                    (n, 1)
                }
                _ => {
                    let n = download_single(
                        &dl_client,
                        &file_url,
                        &referer,
                        cookie.as_deref(),
                        &dest_path,
                        None,
                        show_progress,
                    )?;
                    (n, 1)
                }
            }
        } else {
            let n = download_single(
                &dl_client,
                &file_url,
                &referer,
                cookie.as_deref(),
                &dest_path,
                None,
                show_progress,
            )?;
            (n, 1)
        };

        Ok(DownloadResult {
            file_id,
            version_id: resolved_version_id,
            download_url: file_url.to_string(),
            saved_path: Some(dest_path.display().to_string()),
            bytes: Some(bytes),
            threads_used: Some(threads_used),
        })
    }

    fn ajax_json_post<T: serde::de::DeserializeOwned>(
        &mut self,
        path: &str,
        payload: &serde_json::Value,
    ) -> Result<T> {
        let mut csrf = self.ensure_csrf_token()?;
        let url = self.url_root(path)?;
        let body_bytes = serde_json::to_vec(payload)?;

        for attempt in 0..2 {
            let mut headers = HeaderMap::new();
            headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            headers.insert("X-Csrf-Token", HeaderValue::from_str(&csrf)?);
            headers.insert("X-Requested-With", HeaderValue::from_static("XMLHttpRequest"));
            headers.insert(
                ORIGIN,
                HeaderValue::from_str(self.base_url.as_str().trim_end_matches('/'))?,
            );

            let (status, _, _, resp_bytes) = self.send_with_redirects(
                Method::POST,
                url.clone(),
                headers,
                Some(body_bytes.clone()),
            )?;
            if status == StatusCode::UNPROCESSABLE_ENTITY && attempt == 0 {
                csrf = self.refresh_csrf_token()?;
                continue;
            }
            let text = String::from_utf8_lossy(&resp_bytes);
            if !status.is_success() {
                bail!("POST {url} failed with HTTP {status}: {text}");
            }
            return serde_json::from_slice(&resp_bytes)
                .with_context(|| format!("failed to parse JSON from {url}: {text}"));
        }
        unreachable!()
    }

    pub fn like(&mut self, file_id: u64, unlike: bool) -> Result<FileActionResponse> {
        if !unlike {
            return self.ajax_json_post("/file/like", &json!({ "user_file": { "id": file_id } }));
        }
        let mut csrf = self.ensure_csrf_token()?;
        let url = self.url_root("/file/like")?;
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("user_file[id]", &file_id.to_string());
        let body_bytes = form.finish().into_bytes();

        for attempt in 0..2 {
            let mut headers = HeaderMap::new();
            headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded; charset=UTF-8"),
            );
            headers.insert("X-Csrf-Token", HeaderValue::from_str(&csrf)?);
            headers.insert("X-Requested-With", HeaderValue::from_static("XMLHttpRequest"));
            headers.insert(
                ORIGIN,
                HeaderValue::from_str(self.base_url.as_str().trim_end_matches('/'))?,
            );

            let (status, _, _, resp_bytes) = self.send_with_redirects(
                Method::DELETE,
                url.clone(),
                headers,
                Some(body_bytes.clone()),
            )?;
            if status == StatusCode::UNPROCESSABLE_ENTITY && attempt == 0 {
                csrf = self.refresh_csrf_token()?;
                continue;
            }
            let text = String::from_utf8_lossy(&resp_bytes);
            if !status.is_success() {
                bail!("DELETE {url} failed with HTTP {status}: {text}");
            }
            return serde_json::from_slice(&resp_bytes)
                .with_context(|| format!("failed to parse JSON from {url}: {text}"));
        }
        unreachable!()
    }

    pub fn follow(&mut self, file_id: u64) -> Result<FileActionResponse> {
        self.ajax_json_post("/file/follow", &json!({ "user_file": { "id": file_id } }))
    }

    pub fn bookmark(&mut self, file_id: u64) -> Result<FileActionResponse> {
        self.ajax_json_post("/file/bookmark", &json!({ "user_file": { "id": file_id } }))
    }

    pub fn add_comment(
        &mut self,
        file_id: u64,
        comment: &str,
        rating: Option<u8>,
    ) -> Result<CommentAddResponse> {
        if let Some(r) = rating {
            if !(1..=5).contains(&r) {
                bail!("rating must be between 1 and 5");
            }
        }
        let mut csrf = self.ensure_csrf_token()?;
        let url = self.url_with_prefix("/api/comments")?;

        for attempt in 0..2 {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("authenticity_token", &csrf);
            form.append_pair("user_file[id]", &file_id.to_string());
            form.append_pair("comment[comment]", comment);
            if let Some(r) = rating {
                form.append_pair("comment[change_rating]", "0");
                form.append_pair("comment[rating]", &r.to_string());
            }
            form.append_pair("commit", "发表评论");
            let body = form.finish().into_bytes();

            let mut headers = HeaderMap::new();
            headers.insert(
                ACCEPT,
                HeaderValue::from_static("*/*;q=0.5, text/javascript, application/javascript"),
            );
            headers.insert(
                CONTENT_TYPE,
                HeaderValue::from_static("application/x-www-form-urlencoded; charset=UTF-8"),
            );
            headers.insert("X-Csrf-Token", HeaderValue::from_str(&csrf)?);
            headers.insert("X-Requested-With", HeaderValue::from_static("XMLHttpRequest"));
            headers.insert(
                ORIGIN,
                HeaderValue::from_str(self.base_url.as_str().trim_end_matches('/'))?,
            );

            let (status, _, _, resp_bytes) =
                self.send_with_redirects(Method::POST, url.clone(), headers, Some(body))?;
            if status == StatusCode::UNPROCESSABLE_ENTITY && attempt == 0 {
                csrf = self.refresh_csrf_token()?;
                continue;
            }
            let body_text = String::from_utf8_lossy(&resp_bytes);
            return Ok(parse_comment_ujs_response(status.as_u16(), &body_text));
        }
        unreachable!()
    }

    pub fn delete_comment(&mut self, comment_id: u64) -> Result<CommentDeleteResponse> {
        let mut csrf = self.ensure_csrf_token()?;
        let url = self.url_root(&format!("/api/comments/{comment_id}"))?;

        for attempt in 0..2 {
            let mut headers = HeaderMap::new();
            headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
            headers.insert("X-Csrf-Token", HeaderValue::from_str(&csrf)?);
            headers.insert("X-Requested-With", HeaderValue::from_static("XMLHttpRequest"));
            headers.insert(
                ORIGIN,
                HeaderValue::from_str(self.base_url.as_str().trim_end_matches('/'))?,
            );

            let (status, _, _, resp_bytes) =
                self.send_with_redirects(Method::DELETE, url.clone(), headers, None)?;
            if status == StatusCode::UNPROCESSABLE_ENTITY && attempt == 0 {
                csrf = self.refresh_csrf_token()?;
                continue;
            }
            let text = String::from_utf8_lossy(&resp_bytes);
            if !status.is_success() {
                bail!("DELETE {url} failed with HTTP {status}: {text}");
            }
            return serde_json::from_slice(&resp_bytes)
                .with_context(|| format!("failed to parse JSON from {url}: {text}"));
        }
        unreachable!()
    }
}

fn normalize_locale_prefix(locale: &str) -> String {
    let trimmed = locale.trim().trim_matches('/');
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("en") {
        String::new()
    } else {
        format!("/{trimmed}")
    }
}

fn extract_filename_from_url(url: &Url) -> Result<String> {
    let raw = url
        .path_segments()
        .and_then(|mut s| s.next_back())
        .filter(|s| !s.is_empty())
        .unwrap_or("mod-download.bin");
    // Decode a path segment, not a form value (literal '+' must be preserved).
    let encoded = raw.replace('+', "%2B").replace('&', "%26");
    let name = url::form_urlencoded::parse(format!("f={encoded}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| raw.to_string());
    let stem = name.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    if name.is_empty() || name == "." || name == ".."
        || name.ends_with(['.', ' '])
        || name.chars().any(|c| c.is_control() || "/\\:*?\"<>|".contains(c))
        || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit())
        || ["COM¹", "COM²", "COM³", "LPT¹", "LPT²", "LPT³"].contains(&stem.as_str())
    {
        bail!("unsafe download filename");
    }
    Ok(name)
}

enum RangeProbe {
    Supported { total_size: u64, etag: String },
    FullResponse(reqwest::blocking::Response),
    Unsupported,
}

fn parse_content_range(value: &str) -> Option<(u64, u64, u64)> {
    let (range, total) = value.strip_prefix("bytes ")?.split_once('/')?;
    let (start, end) = range.split_once('-')?;
    let (start, end, total): (u64, u64, u64) = (start.parse().ok()?, end.parse().ok()?, total.parse().ok()?);
    (start <= end && end < total).then_some((start, end, total))
}

fn probe_range_support(
    client: &Client,
    url: &Url,
    referer: &str,
    cookie: Option<&str>,
) -> Result<RangeProbe> {
    let mut req = client.get(url.clone()).header(REFERER, referer)
        .header(ACCEPT_ENCODING, "identity").header(RANGE, "bytes=0-0");
    if let Some(c) = cookie {
        req = req.header(COOKIE, c);
    }
    let resp = req.send().context("failed to probe download URL")?;
    match resp.status() {
        StatusCode::OK => Ok(RangeProbe::FullResponse(resp)),
        StatusCode::PARTIAL_CONTENT => {
            let (_, _, total_size) = resp.headers().get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok()).and_then(parse_content_range)
                .filter(|(start, end, _)| *start == 0 && *end == 0)
                .ok_or_else(|| anyhow!("invalid Content-Range in download probe"))?;
            let etag = resp.headers().get(ETAG).and_then(|v| v.to_str().ok())
                .filter(|v| v.starts_with('"') && v.ends_with('"') && v.len() >= 2);
            // Without a strong validator, separate responses cannot safely be combined.
            match etag {
                Some(etag) => Ok(RangeProbe::Supported { total_size, etag: etag.to_owned() }),
                None => Ok(RangeProbe::Unsupported),
            }
        }
        StatusCode::RANGE_NOT_SATISFIABLE => Ok(RangeProbe::Unsupported),
        status => bail!("download probe failed with HTTP {status}"),
    }
}

struct WorkerGuard<'a> {
    active: &'a AtomicUsize,
}

impl Drop for WorkerGuard<'_> {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

fn create_part_file(dest_path: &Path) -> Result<(PathBuf, File)> {
    let nonce = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos();
    let mut os = dest_path.as_os_str().to_os_string();
    os.push(format!(".{}.{}.part", std::process::id(), nonce));
    let path = PathBuf::from(os);
    let file = OpenOptions::new().write(true).create_new(true).open(&path)?;
    Ok((path, file))
}

fn finalize_part_file(part_path: &Path, dest_path: &Path) -> Result<()> {
    // A hard link publishes the complete file without replacing an existing destination.
    // Both paths are on the same filesystem; unsupported filesystems fail safely.
    if let Err(err) = fs::hard_link(part_path, dest_path) {
        let _ = fs::remove_file(part_path);
        return Err(err).context("failed to publish download without overwriting destination");
    }
    let _ = fs::remove_file(part_path);
    Ok(())
}

fn download_parallel(
    client: &Client,
    url: &Url,
    referer: &str,
    cookie: Option<&str>,
    dest_path: &Path,
    total_size: u64,
    etag: &str,
    threads: usize,
    show_progress: bool,
) -> Result<u64> {
    let (part_path, f) = create_part_file(dest_path)?;
    let allocation = f.set_len(total_size);
    drop(f);
    if let Err(err) = allocation {
        let _ = fs::remove_file(&part_path);
        return Err(err).context("failed to pre-allocate download");
    }

    let chunk_size = total_size.div_ceil(threads as u64);
    let mut ranges = Vec::with_capacity(threads);
    let mut start = 0u64;
    while start < total_size {
        let end = (start + chunk_size - 1).min(total_size - 1);
        ranges.push((start, end));
        start = end + 1;
    }

    let downloaded = AtomicU64::new(0);
    let active_workers = AtomicUsize::new(ranges.len());
    let started = Instant::now();

    let res: Result<()> = std::thread::scope(|s| {
        let mut handles = Vec::with_capacity(ranges.len());
        for (c_start, c_end) in ranges {
            let downloaded_ref = &downloaded;
            let active_ref = &active_workers;
            let part_ref = &part_path;
            handles.push(s.spawn(move || -> Result<()> {
                let _guard = WorkerGuard { active: active_ref };
                download_chunk(
                    client,
                    url,
                    referer,
                    cookie,
                    part_ref,
                    c_start,
                    c_end,
                    total_size,
                    etag,
                    downloaded_ref,
                )
            }));
        }

        while active_workers.load(Ordering::Acquire) > 0 {
            if show_progress {
                print_progress(
                    downloaded.load(Ordering::Relaxed),
                    Some(total_size),
                    threads,
                    started.elapsed(),
                );
            }
            std::thread::sleep(Duration::from_millis(120));
        }

        for h in handles {
            match h.join() {
                Ok(inner) => inner?,
                Err(_) => bail!("download worker thread panicked"),
            }
        }
        Ok(())
    });

    if let Err(e) = res {
        let _ = fs::remove_file(&part_path);
        if show_progress {
            eprintln!();
        }
        return Err(e);
    }

    if show_progress {
        print_progress(total_size, Some(total_size), threads, started.elapsed());
        eprintln!();
    }

    let verification = OpenOptions::new().write(true).open(&part_path).and_then(|file| file.sync_all());
    if let Err(err) = verification {
        let _ = fs::remove_file(&part_path);
        return Err(err).context("failed to sync download");
    }
    finalize_part_file(&part_path, dest_path)?;
    Ok(total_size)
}

#[allow(clippy::too_many_arguments)]
fn download_chunk(
    client: &Client,
    url: &Url,
    referer: &str,
    cookie: Option<&str>,
    part_path: &Path,
    start: u64,
    end: u64,
    total_size: u64,
    etag: &str,
    downloaded: &AtomicU64,
) -> Result<()> {
    let expected_len = end - start + 1;
    let range_header = format!("bytes={start}-{end}");
    let mut last_err: Option<anyhow::Error> = None;

    for _attempt in 0..3 {
        let mut written_this_attempt = 0u64;
        let attempt_res: Result<()> = (|| {
            let mut req = client
                .get(url.clone())
                .header(REFERER, referer)
                .header(ACCEPT_ENCODING, "identity")
                .header(IF_RANGE, etag)
                .header(RANGE, &range_header);
            if let Some(c) = cookie {
                req = req.header(COOKIE, c);
            }
            let mut resp = req
                .send()
                .with_context(|| format!("range request failed ({range_header})"))?;
            if resp.status() != StatusCode::PARTIAL_CONTENT {
                bail!(
                    "expected HTTP 206 for {range_header}, got {}",
                    resp.status()
                );
            }

            let actual_range = resp.headers().get(CONTENT_RANGE)
                .and_then(|v| v.to_str().ok()).and_then(parse_content_range);
            if actual_range != Some((start, end, total_size))
                || resp.headers().get(ETAG).and_then(|v| v.to_str().ok()) != Some(etag)
            {
                bail!("range response does not match requested representation");
            }

            let mut file = OpenOptions::new()
                .write(true)
                .open(part_path)
                .with_context(|| format!("failed to open {}", part_path.display()))?;
            file.seek(SeekFrom::Start(start))?;

            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = resp.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                let remaining = expected_len.saturating_sub(written_this_attempt);
                if n as u64 > remaining {
                    bail!("range response exceeded requested length");
                }
                let to_write = n;
                file.write_all(&buf[..to_write])?;
                written_this_attempt += to_write as u64;
                downloaded.fetch_add(to_write as u64, Ordering::Relaxed);
            }

            if written_this_attempt != expected_len {
                bail!(
                    "incomplete chunk {range_header}: wrote {written_this_attempt} of {expected_len} bytes"
                );
            }
            file.flush()?;
            Ok(())
        })();

        match attempt_res {
            Ok(()) => return Ok(()),
            Err(e) => {
                if written_this_attempt > 0 {
                    downloaded.fetch_sub(written_this_attempt, Ordering::Relaxed);
                }
                last_err = Some(e);
                if _attempt < 2 {
                    std::thread::sleep(Duration::from_millis(250 * (1 << _attempt)));
                }
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow!("chunk {range_header} failed")))
}

fn download_single(
    client: &Client,
    url: &Url,
    referer: &str,
    cookie: Option<&str>,
    dest_path: &Path,
    _expected_size: Option<u64>,
    show_progress: bool,
) -> Result<u64> {
    let mut req = client.get(url.clone()).header(REFERER, referer).header(ACCEPT_ENCODING, "identity");
    if let Some(c) = cookie {
        req = req.header(COOKIE, c);
    }
    let resp = req
        .send()
        .with_context(|| format!("failed to download {url}"))?;
    if resp.status() != StatusCode::OK {
        bail!("download failed with HTTP {}", resp.status());
    }
    write_response_to_file(resp, dest_path, show_progress)
}

fn write_response_to_file(
    mut resp: reqwest::blocking::Response,
    dest_path: &Path,
    show_progress: bool,
) -> Result<u64> {
    let total_size = resp
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<u64>().ok());
    if resp.status() != StatusCode::OK {
        bail!("expected complete HTTP 200 download");
    }
    if resp.headers().get(CONTENT_TYPE).and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("text/html") || v.starts_with("application/json"))
    {
        bail!("server returned an HTML or JSON page instead of an archive");
    }
    let (part_path, mut file) = create_part_file(dest_path)?;

    let mut total_written = 0u64;
    let mut buf = [0u8; 64 * 1024];
    let started = Instant::now();
    let mut last_draw = Instant::now();

    let copy_res: Result<()> = (|| {
        loop {
            let n = resp.read(&mut buf)?;
            if n == 0 {
                break;
            }
            file.write_all(&buf[..n])?;
            total_written += n as u64;
            if show_progress && last_draw.elapsed() >= Duration::from_millis(120) {
                print_progress(total_written, total_size, 1, started.elapsed());
                last_draw = Instant::now();
            }
        }
        if total_size.is_some_and(|size| size != total_written) {
            bail!("incomplete download");
        }
        file.sync_all()?;
        Ok(())
    })();
    drop(file);

    if let Err(e) = copy_res {
        let _ = fs::remove_file(&part_path);
        if show_progress {
            eprintln!();
        }
        return Err(e);
    }

    if show_progress {
        print_progress(total_written, total_size, 1, started.elapsed());
        eprintln!();
    }

    finalize_part_file(&part_path, dest_path)?;
    Ok(total_written)
}

fn print_progress(done: u64, total: Option<u64>, threads: usize, elapsed: Duration) {
    let secs = elapsed.as_secs_f64().max(0.001);
    let speed_mb = (done as f64 / (1024.0 * 1024.0)) / secs;
    let done_mb = done as f64 / (1024.0 * 1024.0);
    if let Some(tot) = total.filter(|&t| t > 0) {
        let tot_mb = tot as f64 / (1024.0 * 1024.0);
        let pct = (done as f64 / tot as f64) * 100.0;
        eprint!(
            "\rDownloading [{threads}t]: {done_mb:.2} / {tot_mb:.2} MB ({pct:.1}%) | {speed_mb:.2} MB/s   "
        );
    } else {
        eprint!("\rDownloading [{threads}t]: {done_mb:.2} MB | {speed_mb:.2} MB/s   ");
    }
    let _ = io::stderr().flush();
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn filenames_and_ranges_are_validated() {
        let url = |path: &str| Url::parse(&format!("https://files.gta5-mods.com/{path}")).unwrap();
        assert_eq!(extract_filename_from_url(&url("a+b%20c.zip")).unwrap(), "a+b c.zip");
        for path in ["%2Fetc%2Fpasswd", "..%5Cfile.zip", "CON.zip", "file%3Astream", "name."] {
            assert!(extract_filename_from_url(&url(path)).is_err());
        }
        assert_eq!(parse_content_range("bytes 0-0/100"), Some((0, 0, 100)));
        assert_eq!(parse_content_range("bytes 1-0/100"), None);
        assert_eq!(parse_content_range("bytes 0-100/100"), None);
    }
}
