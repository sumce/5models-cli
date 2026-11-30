# www.gta5-mods.com 接口分析文档

基于 `burp.xml`（共 624 条抓包记录，其中 `www.gta5-mods.com` 51 条、`files.gta5-mods.com` 1 条）通过 Python (`uv`) 流式解析得到。

## 1. 认证与 CSRF 机制

`www.gta5-mods.com` 基于 Ruby on Rails 构建，采用 **Cookie 会话 + CSRF Token** 认证模式：

- **关键 Cookie**：
  - `_gta5-mods_session`：Rails 会话 Cookie（HttpOnly, SameSite=Lax）
  - `token`：用户令牌 Cookie（Domain=`.gta5-mods.com`, Secure, HttpOnly）
  - `remember_user_token`：自动登录令牌（勾选记住我时下发）
  - `adult_filter`：成人内容过滤开关 Cookie
- **CSRF Token**：
  - 每个 HTML 页面 `<head>` 中包含：
    `<meta name="csrf-token" content="..." />`
  - 表单提交携带 `authenticity_token` 字段；AJAX 请求需携带请求头：
    - `X-Csrf-Token: <csrf-token>`
    - `X-Requested-With: XMLHttpRequest`
- **多语言路由前缀**：
  - 英文默认无前缀（如 `/vehicles`、`/login`）
  - 中文前缀为 `/zh`（如 `/zh/vehicles`、`/zh/login`、`/zh/api/comments`）

---

## 2. 接口清单

### 2.1 认证与偏好设置

| 功能 | 方法 | 路径 | 请求格式 | 响应 |
| --- | --- | --- | --- | --- |
| 获取登录页/CSRF | `GET` | `/{locale}/login` | - | `200 HTML`（含 `csrf-token`） |
| 登录 | `POST` | `/{locale}/login` | `application/x-www-form-urlencoded`<br>`authenticity_token`, `user[username]`, `user[password]`, `user[remember_me]` | `200 JSON`<br>`{"success":true,"user":{"id":...,"username":...,"email":...,"role":...}}` + `Set-Cookie` |
| 注册页 | `GET` | `/{locale}/register` | - | `200 HTML` |
| 切换成人过滤 | `GET` | `/adult_filter` | - | `302` 设置 `adult_filter` Cookie |

### 2.2 浏览、分类、标签与搜索（HTML 解析）

| 功能 | 方法 | 路径 | 说明 |
| --- | --- | --- | --- |
| 首页 | `GET` | `/` 或 `/{locale}/` | 热门/最新模组展示 |
| 分类列表 | `GET` | `/{locale}/{category}[/{sort}][/{page}]` | `category`: `all`, `tools`, `vehicles`, `paintjobs`, `weapons`, `scripts`, `player`, `maps`, `misc`<br>`sort`: 默认(最新), `most-downloaded`, `most-liked`, `highest-rated`, `latest-uploads`<br>分页通过后缀 `/{page}`（如 `/zh/weapons/2`） |
| 标签筛选 | `GET` | `/{locale}/{category}/tags/{tag}[/{sort}][/{page}]` | 如 `/zh/all/tags/bmw/most-downloaded/2` |
| 关键词搜索 | `GET` | `/{locale}/search/{query}[/{sort}][/{page}]` | 若命中已知标签会 `302` 重定向到 `/{locale}/all/tags/{tag}/most-downloaded`；否则返回 `200 HTML` 搜索列表 |

**列表卡片 DOM 选择器（`.file-list-obj`）**：
- 链接与标题：`a.preview[href]`、`a.preview[title]`、`.details .top .name span`
- 预览图：`a.preview img[src]`
- 标签：`ul.categories li`
- 评分 / 下载量 / 点赞数：`.stats` 下 `.fa-star`、`.fa-download`、`.stats-likes`
- 版本号 / 作者：`.details .version`、`.details .bottom a`
- 分页：`ul.pagination[data-page][data-total]`

### 2.3 元数据（JSON）

| 功能 | 方法 | 路径 | 响应 |
| --- | --- | --- | --- |
| 获取全部分类与标签 | `GET` | `/{locale}/misc/all_tags` | `200 JSON`：`{"categories": {...}, "language": "zh-CN", "main": {...}, "sub": {...}, "success": true}` |

### 2.4 模组详情与下载

| 功能 | 方法 | 路径 | 说明 |
| --- | --- | --- | --- |
| 模组详情页 | `GET` | `/{locale}/{category}/{slug}` | 包含 `#file[data-user-file-id]`、`application/ld+json` 元数据、`.file-stats`（下载量/赞/评分）、`#tag-list`、`#file-dates`、`.file-version-container`（多版本下载量/大小/日期/VirusTotal/下载链接）、`#file-media`、`.description-body`、`#comments` |
| 下载引导页 | `GET` | `/{locale}/{category}/{slug}/download/{version_id}` | 需携带 `Referer: https://www.gta5-mods.com/{locale}/{category}/{slug}`（无 `Referer` 会返回模组详情页）；`200 HTML` 内含 `https://files.gta5-mods.com/uploads/...` 直链（`a.btn-download` 或 `iframe.download-frame[data-src]`） |
| 文件直链下载 | `GET` | `https://files.gta5-mods.com/uploads/{slug}/{filename}` | `200` 二进制压缩包流（`.rar` / `.zip` / `.7z` / `.oiv`） |

### 2.5 模组互动（需登录 + `X-Csrf-Token`）

| 功能 | 方法 | 路径 | 请求体 | 响应 |
| --- | --- | --- | --- | --- |
| 点赞 | `POST` | `/file/like` | `application/json`: `{"user_file":{"id":251990}}` | `{"success":true}` |
| 取消点赞 | `DELETE` | `/file/like` | `application/x-www-form-urlencoded`: `user_file[id]=251990` | `{"success":true}` |
| 关注/订阅更新 | `POST` | `/file/follow` | `application/json`: `{"user_file":{"id":251990}}` | `{"user_file":{"id":...,"user_id":...,"user_file_id":...},"success":true}` |
| 收藏/书签 | `POST` | `/file/bookmark` | `application/json`: `{"user_file":{"id":251990}}` | `{"user_file":{"id":...,"user_id":...,"user_file_id":...},"success":true}` |

### 2.6 评论接口（需登录 + `X-Csrf-Token`）

| 功能 | 方法 | 路径 | 请求体 / 说明 | 响应 |
| --- | --- | --- | --- | --- |
| 发表评论 / 评分 | `POST` | `/{locale}/api/comments` | `application/x-www-form-urlencoded`:<br>`authenticity_token`, `user_file[id]`, `comment[comment]`, 可选 `comment[change_rating]=0` & `comment[rating]=1..5`, `commit` | `200 text/javascript`（Rails UJS，返回 `id="comment-{id}"` 片段）<br>频繁发表返回 `500 text/javascript`（提示冷却错误） |
| 删除评论 | `DELETE` | `/api/comments/{comment_id}` | `Accept: application/json` + `X-Csrf-Token` | `200 JSON`: `{"comment_id":2494876,"success":true}` |

### 2.7 上传页

- `GET /{locale}/upload`：`200 HTML`，包含 `#form_upload`（`name`, `author`, `category_id`, `tags`, `description`, `images`, `video_permission`）。
