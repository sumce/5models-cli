# gta5mods-cli

基于对 `burp.xml` 的流式分析逆向还原的 `www.gta5-mods.com` 接口分析脚本与 Rust CLI 工具。

## 项目结构

- `scripts/analyze_burp.py` — 使用 Python（UV 环境）流式解析 `burp.xml`，提取所有 `www.gta5-mods.com` / `files.gta5-mods.com` 请求与响应摘要。
- `docs/api-spec.md` — 完整的接口分析文档（认证/CSRF、浏览/搜索、标签 JSON、下载、点赞/关注/收藏、评论接口）。
- `src/` & `tests/` — Rust CLI 客户端 (`gta5mods`) 及端到端集成测试。

## Python (UV) 分析脚本用法

```powershell
uv run python scripts/analyze_burp.py --input burp.xml
```

## Rust CLI 构建与使用

```powershell
cargo build --release
```

常用子命令（支持 `--json` 输出结构化 JSON，支持 `--locale zh` / `--locale en`）：

```powershell
# 登录并持久化 Cookie / CSRF 会话
# Pipe a password from a trusted secret manager to stdin; avoid command-line passwords.
# Example (PowerShell; configure the environment variable securely before use):
cargo run -- login --username <USER>

# 查看当前会话状态（加 --verify 联网校验）
cargo run -- whoami --verify

# 切换成人内容过滤 Cookie (/adult_filter)
cargo run -- adult-filter

# 获取分类与标签树 (/zh/misc/all_tags)
cargo run -- tags --category vehicles

# 浏览分类/标签/排序/翻页
cargo run -- browse vehicles --sort most-downloaded --page 2
cargo run -- browse all --tag bmw --sort most-downloaded

# 关键词搜索
cargo run -- search R18

# 查看模组详情（含 file_id、版本、评分、评论）
cargo run -- info vehicles/bmw-m3-m-performance-2021-add-on-extras

# 解析下载直链或多线程下载压缩包（默认 8 线程，支持 -j/--threads 自定义，不支持 Range 时自动回退单线程）
cargo run -- download vehicles/rs-4-avant-competition-plus-add-on-legacy-enhanced --url-only
cargo run -- download vehicles/rs-4-avant-competition-plus-add-on-legacy-enhanced --out ./downloads -j 8

# 点赞 / 取消点赞 / 关注 / 收藏（支持传数字 file_id 或模组路径）
cargo run -- like 251990
cargo run -- like 251990 --unlike
cargo run -- follow 251990
cargo run -- bookmark 251990

# 发表评论（可选 1-5 星评分）与删除评论
cargo run -- comment add 251990 "Nice mod!" --rating 5
cargo run -- comment delete 2494877
```

## GitHub Actions 自动编译构建 (Windows & Linux 单文件版)

项目通过 [`.cargo/config.toml`](.cargo/config.toml) 与 `Cargo.toml` 的 `[profile.release]`（`opt-level = "z"`、`lto = true`、`strip = true`）启用全静态单文件构建：

- **Windows (`x86_64-pc-windows-msvc`)**：启用 `+crt-static` 静态链接 MSVC 运行时，生成的 `gta5mods-windows-x86_64.exe` 无需安装 VC++ Redistributable 即可独立运行。
- **Linux (`x86_64-unknown-linux-musl`)**：使用 `musl` 静态链接（配合 `rustls` 无 OpenSSL 依赖），生成的 `gta5mods-linux-x86_64` 为零外部依赖静态 ELF 可执行文件，可在任意发行版直接运行。

工作流说明：
- **CI 工作流** ([`.github/workflows/ci.yml`](.github/workflows/ci.yml))：每次推送到 `main` 分支或提交 PR 时，自动在 `ubuntu-latest` 和 `windows-latest` 上运行测试并产出单文件产物。
- **Release 工作流** ([`.github/workflows/release.yml`](.github/workflows/release.yml))：推送形如 `v0.1.0` 的标签（或手动触发 `workflow_dispatch`）时，自动构建并发布单文件版 Release 附件（`gta5mods-windows-x86_64.exe`、`gta5mods-linux-x86_64`）。



### Security and download behavior

Interactive password echo is disabled. Use a trusted password manager to pipe the password into stdin or set `GTA5MODS_PASSWORD` securely; the legacy `--password` option is discouraged. Session files contain sensitive credentials and remain plaintext; Unix files are created with mode 0600 and replaced atomically. Windows users should keep the session in a private user directory. Custom base URLs require a separate explicit session path. API redirects must stay on the same origin; direct downloads are restricted to the site and its known file host. Downloads never overwrite existing files, require a filesystem supporting hard links, and use at most 16 threads. Parallel downloads require a strong ETag and matching Content-Range; otherwise a full download is used when possible. Interrupted transfers are not resumable yet.
