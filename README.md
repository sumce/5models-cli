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
cargo run -- login --username <USER> --password <PASS>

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

# 解析下载直链或直接下载压缩包
cargo run -- download vehicles/rs-4-avant-competition-plus-add-on-legacy-enhanced --url-only
cargo run -- download vehicles/rs-4-avant-competition-plus-add-on-legacy-enhanced --out ./downloads

# 点赞 / 取消点赞 / 关注 / 收藏（支持传数字 file_id 或模组路径）
cargo run -- like 251990
cargo run -- like 251990 --unlike
cargo run -- follow 251990
cargo run -- bookmark 251990

# 发表评论（可选 1-5 星评分）与删除评论
cargo run -- comment add 251990 "Nice mod!" --rating 5
cargo run -- comment delete 2494877
```

## GitHub Actions 自动编译构建 (Windows & Linux)

- **CI 工作流** ([`.github/workflows/ci.yml`](.github/workflows/ci.yml))：每次推送到 `main` 分支或提交 PR 时，自动在 `ubuntu-latest` (`x86_64-unknown-linux-gnu`) 和 `windows-latest` (`x86_64-pc-windows-msvc`) 上执行 `cargo test --locked`、`cargo build --release --locked`，并打包上传对应平台二进制产物。
- **Release 工作流** ([`.github/workflows/release.yml`](.github/workflows/release.yml))：推送形如 `v0.1.0` 的标签（或手动触发 `workflow_dispatch`）时，自动编译 Windows (`.zip`) 与 Linux (`.tar.gz`) 压缩包并发布 GitHub Release。

