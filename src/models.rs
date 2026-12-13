use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoredCookie {
    pub name: String,
    pub value: String,
    pub domain: String,
    pub path: String,
    pub secure: bool,
    #[serde(default = "default_host_only")]
    pub host_only: bool,
}

fn default_host_only() -> bool { true }

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SessionData {
    #[serde(default)]
    pub origin: Option<String>,
    pub cookies: BTreeMap<String, StoredCookie>,
    pub csrf_token: Option<String>,
    pub user: Option<UserInfo>,
    pub locale: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserInfo {
    pub id: u64,
    pub username: String,
    pub email: Option<String>,
    pub role: Option<String>,
    pub avatar_url: Option<String>,
    pub created_at: Option<String>,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginResponse {
    pub success: bool,
    pub user: Option<UserInfo>,
    #[serde(default)]
    pub errors: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllTagsResponse {
    pub success: bool,
    pub language: Option<String>,
    pub categories: BTreeMap<String, String>,
    pub main: BTreeMap<String, BTreeMap<String, String>>,
    pub sub: BTreeMap<String, BTreeMap<String, BTreeMap<String, String>>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModSummary {
    pub title: String,
    pub path: String,
    pub url: String,
    pub version: Option<String>,
    pub author: Option<String>,
    pub author_url: Option<String>,
    pub thumbnail: Option<String>,
    pub categories: Vec<String>,
    pub rating: Option<f64>,
    pub downloads: Option<u64>,
    pub likes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrowseResult {
    pub url: String,
    pub page: u32,
    pub total_pages: Option<u32>,
    pub items: Vec<ModSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModVersion {
    pub version: String,
    pub version_id: Option<u64>,
    pub is_current: bool,
    pub downloads: Option<u64>,
    pub size: Option<String>,
    pub date: Option<String>,
    pub download_page: String,
    pub virustotal_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommentItem {
    pub id: u64,
    pub username: String,
    pub is_author: bool,
    pub is_pinned: bool,
    pub rating: Option<f64>,
    pub text: String,
    pub timestamp: Option<String>,
    pub relative_time: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModDetail {
    pub file_id: u64,
    pub title: String,
    pub version: Option<String>,
    pub url: String,
    pub author: Option<String>,
    pub author_url: Option<String>,
    pub downloads: Option<u64>,
    pub likes: Option<u64>,
    pub rating: Option<f64>,
    pub rating_count: Option<u64>,
    pub tags: Vec<String>,
    pub uploaded_at: Option<String>,
    pub updated_at: Option<String>,
    pub last_downloaded: Option<String>,
    pub description: String,
    pub versions: Vec<ModVersion>,
    pub images: Vec<String>,
    pub videos: Vec<String>,
    pub comments_count: Option<u64>,
    pub comments: Vec<CommentItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileActionRecord {
    pub id: u64,
    pub user_id: u64,
    pub user_file_id: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileActionResponse {
    pub success: bool,
    pub user_file: Option<FileActionRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommentAddResponse {
    pub success: bool,
    pub comment_id: Option<u64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommentDeleteResponse {
    pub comment_id: u64,
    pub success: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadResult {
    pub file_id: Option<u64>,
    pub version_id: u64,
    pub download_url: String,
    pub saved_path: Option<String>,
    pub bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threads_used: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WhoamiResult {
    pub authenticated: bool,
    pub session_file: String,
    pub user: Option<UserInfo>,
    pub verified_username: Option<String>,
    pub cookie_names: Vec<String>,
}
