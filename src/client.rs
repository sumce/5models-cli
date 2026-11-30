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
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, CONTENT_TYPE, COOKIE, ORIGIN, REFERER};
use reqwest::{Method, StatusCode};
use serde_json::json;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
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
        let locale_prefix = normalize_locale_prefix(locale);
        let http = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(USER_AGENT)
            .build()
            .context("failed to build HTTP client")?;
        let session = load_session(&session_path)?;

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
                .with_context(|| format!("HTTP request failed: {method} {url}"))?;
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
        let authenticated = verified_username.is_some()
            || (self.session.user.is_some() && self.session.cookies.contains_key("_gta5-mods_session"));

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

        if url_only {
            return Ok(DownloadResult {
                file_id,
                version_id: resolved_version_id,
                download_url: file_url.to_string(),
                saved_path: None,
                bytes: None,
            });
        }

        let filename = extract_filename_from_url(&file_url);
        let dest_path = match out {
            Some(p) if p.is_dir() => p.join(&filename),
            Some(p) => p.to_path_buf(),
            None => PathBuf::from(&filename),
        };
        if let Some(parent) = dest_path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }

        let mut req = self.http.get(file_url.clone()).header(
            REFERER,
            format!("{}/", self.base_url.as_str().trim_end_matches('/')),
        );
        if let Some(cookie) = build_cookie_header(&self.session, &file_url) {
            req = req.header(COOKIE, cookie);
        }
        let mut resp = req
            .send()
            .with_context(|| format!("failed to download {file_url}"))?;
        if !resp.status().is_success() {
            bail!("download failed with HTTP {} from {file_url}", resp.status());
        }
        let mut file = File::create(&dest_path)
            .with_context(|| format!("failed to create file {}", dest_path.display()))?;
        let bytes = std::io::copy(&mut resp, &mut file)?;
        file.flush()?;

        Ok(DownloadResult {
            file_id,
            version_id: resolved_version_id,
            download_url: file_url.to_string(),
            saved_path: Some(dest_path.display().to_string()),
            bytes: Some(bytes),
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

fn extract_filename_from_url(url: &Url) -> String {
    let raw = url
        .path_segments()
        .and_then(|mut s| s.next_back())
        .filter(|s| !s.is_empty())
        .unwrap_or("mod-download.bin");
    // Simple percent-decode for spaces/common characters
    url::form_urlencoded::parse(format!("f={raw}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| raw.to_string())
}
