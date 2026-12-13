use gta5mods_cli::client::Gta5ModsClient;
use gta5mods_cli::parser::{parse_comment_ujs_response, parse_download_page, parse_listing, parse_mod_detail};
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Default, Clone)]
struct MockState {
    requests: Arc<Mutex<Vec<(String, String, String, String)>>>,
}

fn spawn_mock_server() -> (String, MockState) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
    let addr = listener.local_addr().unwrap();
    let state = MockState::default();
    let st = state.clone();

    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            handle_conn(stream, &st);
        }
    });

    (format!("http://{addr}"), state)
}

fn handle_conn(mut stream: std::net::TcpStream, state: &MockState) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let mut header_end = None;
    let mut content_length = 0usize;

    loop {
        let Ok(n) = stream.read(&mut tmp) else {
            return;
        };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if header_end.is_none() {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
                let head = String::from_utf8_lossy(&buf[..pos]);
                for line in head.lines() {
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_length = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
            }
        }
        if let Some(end) = header_end {
            if buf.len() >= end + content_length {
                break;
            }
        }
    }

    let Some(end) = header_end else {
        return;
    };
    let head_str = String::from_utf8_lossy(&buf[..end]).to_string();
    let body_str = String::from_utf8_lossy(&buf[end..end + content_length]).to_string();
    let first_line = head_str.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("GET").to_string();
    let path = parts.next().unwrap_or("/").to_string();

    state
        .requests
        .lock()
        .unwrap()
        .push((method.clone(), path.clone(), head_str.clone(), body_str.clone()));

    let big_payload: Vec<u8> = (0..(1536 * 1024)).map(|i| (i % 251) as u8).collect();
    let mut is_head_with_len: Option<usize> = None;

    let (status, extra_headers, content_type, resp_body): (&str, Vec<String>, &str, Vec<u8>) =
        match (method.as_str(), path.as_str()) {
            ("GET", "/zh/login") => (
                "200 OK",
                vec!["Set-Cookie: _gta5-mods_session=sess123; Path=/; HttpOnly".to_string()],
                "text/html; charset=utf-8",
                br#"<!DOCTYPE html><html><head><meta name="csrf-token" content="csrf_login_tok" /></head><body><form action="/zh/login" method="post"></form></body></html>"#.to_vec(),
            ),
            ("POST", "/zh/login") => {
                if body_str.contains("user%5Busername%5D=testuser") && head_str.contains("csrf_login_tok") {
                    (
                        "200 OK",
                        vec![
                            "Set-Cookie: remember_user_token=rem123; Path=/; HttpOnly".to_string(),
                            "Set-Cookie: token=tok123; Path=/; HttpOnly".to_string(),
                            "Set-Cookie: _gta5-mods_session=sess456; Path=/; HttpOnly".to_string(),
                        ],
                        "application/json; charset=utf-8",
                        br#"{"success":true,"user":{"id":10001,"username":"testuser","email":"test@example.com","role":"MEMBER"}}"#.to_vec(),
                    )
                } else {
                    ("401 Unauthorized", vec![], "application/json", br#"{"success":false}"#.to_vec())
                }
            }
            ("GET", "/zh/") => (
                "200 OK",
                vec![],
                "text/html; charset=utf-8",
                br#"<!DOCTYPE html><html><head><meta name="csrf-token" content="csrf_home_tok" /></head><body><li id="user-dropdown"><a href="/zh/users/testuser"><span class="username">testuser</span></a></li></body></html>"#.to_vec(),
            ),
            ("GET", "/adult_filter") => (
                "302 Found",
                vec![
                    "Location: /".to_string(),
                    "Set-Cookie: adult_filter=1; Path=/".to_string(),
                ],
                "text/html; charset=utf-8",
                Vec::new(),
            ),
            ("GET", "/") => (
                "200 OK",
                vec![],
                "text/html; charset=utf-8",
                br#"<!DOCTYPE html><html><head><meta name="csrf-token" content="csrf_root_tok" /></head><body>ok</body></html>"#.to_vec(),
            ),
            ("GET", "/zh/misc/all_tags") => (
                "200 OK",
                vec![],
                "application/json; charset=utf-8",
                r#"{"categories":{"all":"All","vehicles":"载具"},"language":"zh-CN","main":{"vehicles":{"car":"汽车","bmw":"Bmw"}},"sub":{"vehicles":{"car":{"bmw":"Bmw"}}},"success":true}"#.as_bytes().to_vec(),
            ),
            ("GET", "/zh/search/BMW") => (
                "302 Found",
                vec!["Location: /zh/all/tags/bmw/most-downloaded".to_string()],
                "text/html; charset=utf-8",
                Vec::new(),
            ),
            ("GET", "/zh/all/tags/bmw/most-downloaded") | ("GET", "/zh/vehicles/most-downloaded/2") => (
                "200 OK",
                vec![],
                "text/html; charset=utf-8",
                r#"<!DOCTYPE html><html><head><meta name="csrf-token" content="csrf_list" /></head><body>
                <div class="file-list"><div class="file-list-obj">
                  <a href="/zh/vehicles/bmw-m3-m-performance-2021-add-on-extras" title="BMW M3" class="preview empty">
                    <img src="https://img.gta5-mods.com/test.jpg" />
                    <ul class="categories"><li>Add-On</li><li>Bmw</li></ul>
                    <div class="stats">
                      <div><span><span class="fa fa-star"></span> 4.8</span></div>
                      <div><span><span class="fa fa-download"></span> 114,233</span>
                      <span class="stats-likes"><span class="fa fa-thumbs-up"></span> 331</span></div>
                    </div>
                  </a>
                  <div class="details">
                    <div class="top"><div class="name"><a href="/zh/vehicles/bmw-m3-m-performance-2021-add-on-extras"><span>BMW M3</span></a></div><div class="version">2.0</div></div>
                    <div class="bottom"><span class="bottom-by">By</span> <a href="/zh/users/OYC-AM">OYC-AM</a></div>
                  </div>
                </div></div>
                <ul class="pagination" data-page="2" data-total="10"></ul>
                </body></html>"#.as_bytes().to_vec(),
            ),
            ("GET", "/zh/vehicles/bmw-m3-m-performance-2021-add-on-extras") => (
                "200 OK",
                vec![],
                "text/html; charset=utf-8",
                r##"<!DOCTYPE html><html><head><meta name="csrf-token" content="csrf_detail_tok" /></head><body>
                <div id="file" data-user-file-id="251990">
                  <h1>BMW M3&amp;M Performance 2021 <span class="version">2.0</span><span class="file-options"><a href="#report">举报</a></span></h1>
                  <div class="user-panel"><a class="username" href="/zh/users/OYC-AM">OYC-AM</a></div>
                  <div class="file-version-container">
                    <div class="pull-left">2.0 <span>(current)</span><p><span class="num-downloads">82,631次下载 <span class="file-size">, 57.7 MB</span></span><br/><span class="num-downloads">2023年12月24日</span></p></div>
                    <div class="pull-right"><a href="/zh/vehicles/bmw-m3-m-performance-2021-add-on-extras/download/163837">dl</a></div>
                  </div>
                  <div id="file-media"><a class="mfp-image" href="https://img.gta5-mods.com/1.jpg"></a><a class="mfp-iframe" href="https://www.youtube.com/watch?v=abc"></a></div>
                  <div class="file-stats"><div class="file-downloads"><span class="num-downloads">114,233</span></div><div class="file-likes"><span class="num-likes">331</span></div></div>
                  <span class="comment-average-container"><span class="comment-average-rating" data-rating="4.8"></span><label>4.8 / 5 (23 评级)</label></span>
                  <div class="file-description"><span class="description-body">Line 1<br>Line 2<div class="read-more-button-container">Show Full</div></span></div>
                  <div id="tag-list"><a><span class="label">Add-On</span></a><a><span class="label">Bmw</span></a></div>
                  <div id="file-dates"><small title="2023-11-15 UTC">2023-11-15</small><small title="2023-12-24 UTC">2023-12-24</small></div>
                  <span class="num-comments" data-count="70">70个评论</span>
                  <div id="comments"><ul class="comments-list">
                    <li id="comment-2207581" class="comment media pinned" data-comment-id="2207581" data-username="OYC-AM">
                      <div class="media-heading"><a href="/zh/users/OYC-AM">OYC-AM</a><label class="label label-primary">作者</label></div>
                      <div class="comment-text"><p>Pinned note</p></div>
                      <div class="media-details"><div class="text-right" title="2023-11-15 UTC">2023-11-15</div></div>
                    </li>
                  </ul></div>
                </div></body></html>"##.as_bytes().to_vec(),
            ),
            ("GET", "/zh/vehicles/bmw-m3-m-performance-2021-add-on-extras/download/163837") => {
                if head_str.to_ascii_lowercase().contains("referer:") {
                    (
                        "200 OK",
                        vec![],
                        "text/html; charset=utf-8",
                        r#"<!DOCTYPE html><html><body><div class="panel-body"><p><strong><a href="/uploads/bmw-m3/m3_2.0.rar">点击此处</a></strong><iframe class="download-frame" data-src="/uploads/bmw-m3/m3_2.0.rar"></iframe></p></div></body></html>"#.as_bytes().to_vec(),
                    )
                } else {
                    (
                        "200 OK",
                        vec![],
                        "text/html; charset=utf-8",
                        b"<html><body>missing referer</body></html>".to_vec(),
                    )
                }
            }
            ("GET", "/uploads/bmw-m3/m3_2.0.rar") => (
                "200 OK",
                vec![],
                "application/x-rar-compressed",
                b"Rar!FAKE_ARCHIVE_BYTES".to_vec(),
            ),
            ("GET", "/zh/vehicles/big-mod/download/999") => (
                "200 OK",
                vec![],
                "text/html; charset=utf-8",
                r#"<!DOCTYPE html><html><body><div class="panel-body"><a class="btn btn-download" href="/uploads/big/big_mod.rar">dl</a><iframe class="download-frame" data-src="/uploads/big/big_mod.rar"></iframe></div></body></html>"#.as_bytes().to_vec(),
            ),
            ("HEAD", "/uploads/big/big_mod.rar") => {
                is_head_with_len = Some(big_payload.len());
                (
                    "200 OK",
                    vec!["Accept-Ranges: bytes".to_string()],
                    "application/x-rar-compressed",
                    Vec::new(),
                )
            }
            ("GET", "/uploads/big/big_mod.rar") => {
                let range_line = head_str
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                    .and_then(|l| l.split_once(':').map(|(_, v)| v.trim().to_string()));
                if let Some(rng) = range_line.and_then(|r| r.strip_prefix("bytes=").map(str::to_string)) {
                    let (s, e) = rng.split_once('-').unwrap();
                    let start: usize = s.parse().unwrap();
                    let end: usize = e.parse().unwrap();
                    let slice = big_payload[start..=end].to_vec();
                    (
                        "206 Partial Content",
                        vec![
                            "Accept-Ranges: bytes".to_string(),
                            format!("Content-Range: bytes {start}-{end}/{}", big_payload.len()),
                            "ETag: \"mock-v1\"".to_string(),
                        ],
                        "application/x-rar-compressed",
                        slice,
                    )
                } else {
                    (
                        "200 OK",
                        vec!["Accept-Ranges: bytes".to_string()],
                        "application/x-rar-compressed",
                        big_payload,
                    )
                }
            }
            ("POST", "/file/like") | ("DELETE", "/file/like") => (
                "200 OK",
                vec![],
                "application/json; charset=utf-8",
                br#"{"success":true}"#.to_vec(),
            ),
            ("POST", "/file/follow") => (
                "200 OK",
                vec![],
                "application/json; charset=utf-8",
                br#"{"user_file":{"id":3232020,"user_id":10001,"user_file_id":251990},"success":true}"#.to_vec(),
            ),
            ("POST", "/file/bookmark") => (
                "200 OK",
                vec![],
                "application/json; charset=utf-8",
                br#"{"user_file":{"id":6472790,"user_id":10001,"user_file_id":251990},"success":true}"#.to_vec(),
            ),
            ("POST", "/zh/api/comments") => {
                if body_str.contains("rate_limit") {
                    (
                        "500 Internal Server Error",
                        vec![],
                        "text/javascript; charset=utf-8",
                        "var $alert = $('<div/>').addClass('alert alert-danger').html('抱歉，您两次发表太快了，请稍后再试。');".as_bytes().to_vec(),
                    )
                } else {
                    (
                        "200 OK",
                        vec![],
                        "text/javascript; charset=utf-8",
                        br#"var $comments_list = $('.comments-list').append($('<li id=\"comment-2494877\" class=\"comment media\" data-comment-id=\"2494877\"></li>'));"#.to_vec(),
                    )
                }
            }
            ("DELETE", "/api/comments/2494877") => (
                "200 OK",
                vec![],
                "application/json; charset=utf-8",
                br#"{"comment_id":2494877,"success":true}"#.to_vec(),
            ),
            _ => ("404 Not Found", vec![], "text/plain", b"not found".to_vec()),
        };

    let clen = is_head_with_len.unwrap_or(resp_body.len());
    let mut resp = format!("HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {clen}\r\nConnection: close\r\n");
    for h in extra_headers {
        resp.push_str(&h);
        resp.push_str("\r\n");
    }
    resp.push_str("\r\n");
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.write_all(&resp_body);
}

#[test]
fn end_to_end_mock_api_flow() {
    let (base_url, state) = spawn_mock_server();
    let temp_dir = std::env::temp_dir().join(format!("gta5mods_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&temp_dir);
    std::fs::create_dir_all(&temp_dir).unwrap();
    let session_path = temp_dir.join("session.json");

    let mut client = Gta5ModsClient::new(&base_url, "zh", session_path.clone()).unwrap();

    // Reject foreign origins before sending any API request.
    assert!(client.mod_info("https://example.invalid/vehicles/test").is_err());
    assert!(state.requests.lock().unwrap().is_empty());

    // 1. Login
    let login = client.login("testuser", "secret", true).unwrap();
    assert!(login.success);
    assert_eq!(login.user.as_ref().unwrap().id, 10001);
    assert!(session_path.exists());

    // 2. Whoami verify
    let who = client.whoami(true).unwrap();
    assert!(who.authenticated);
    assert_eq!(who.verified_username.as_deref(), Some("testuser"));

    // 3. Adult filter 302
    let af = client.toggle_adult_filter().unwrap();
    assert_eq!(af.as_deref(), Some("1"));

    // 4. Tags JSON
    let tags = client.all_tags().unwrap();
    assert!(tags.success);
    assert_eq!(tags.categories.get("vehicles").map(String::as_str), Some("载具"));

    // 5. Browse + Search 302 redirect
    let browsed = client.browse("vehicles", None, Some("most-downloaded"), 2).unwrap();
    assert_eq!(browsed.page, 2);
    assert_eq!(browsed.total_pages, Some(10));
    assert_eq!(browsed.items.len(), 1);
    assert_eq!(browsed.items[0].downloads, Some(114233));

    let searched = client.search("BMW", None, 1).unwrap();
    assert!(searched.url.ends_with("/zh/all/tags/bmw/most-downloaded"));
    assert_eq!(searched.items.len(), 1);

    // 6. Mod detail + Download
    let info = client
        .mod_info("vehicles/bmw-m3-m-performance-2021-add-on-extras")
        .unwrap();
    assert_eq!(info.file_id, 251990);
    assert_eq!(info.likes, Some(331));
    assert_eq!(info.versions[0].version_id, Some(163837));
    assert_eq!(info.comments.len(), 1);
    assert!(info.comments[0].is_pinned);

    let dl_path = temp_dir.join("downloads");
    std::fs::create_dir_all(&dl_path).unwrap();
    let dl = client
        .download(
            "vehicles/bmw-m3-m-performance-2021-add-on-extras",
            None,
            Some(&dl_path),
            false,
            8,
            false,
        )
        .unwrap();
    assert_eq!(dl.bytes, Some(22));
    assert_eq!(dl.threads_used, Some(1));
    let saved = std::fs::read(dl.saved_path.unwrap()).unwrap();
    assert_eq!(saved, b"Rar!FAKE_ARCHIVE_BYTES");

    // 6b. Multi-threaded Range download (1.5 MB across 4 threads)
    let big_dl = client
        .download(
            "/zh/vehicles/big-mod/download/999",
            None,
            Some(&dl_path),
            false,
            4,
            false,
        )
        .unwrap();
    assert_eq!(big_dl.bytes, Some(1536 * 1024));
    assert_eq!(big_dl.threads_used, Some(4));
    let big_saved = std::fs::read(big_dl.saved_path.unwrap()).unwrap();
    let expected_big: Vec<u8> = (0..(1536 * 1024)).map(|i| (i % 251) as u8).collect();
    assert_eq!(big_saved, expected_big);
    let range_reqs = state
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|(m, p, h, _)| {
            m == "GET"
                && p == "/uploads/big/big_mod.rar"
                && h.to_ascii_lowercase().contains("range:")
        })
        .count();
    assert_eq!(range_reqs, 5);

    // Existing files must not be overwritten.
    assert!(client.download("/zh/vehicles/big-mod/download/999", None, Some(&dl_path), false, 4, false).is_err());
    assert_eq!(std::fs::read(dl_path.join("big_mod.rar")).unwrap(), expected_big);

    // 7. Like / Unlike / Follow / Bookmark
    assert!(client.like(251990, false).unwrap().success);
    assert!(client.like(251990, true).unwrap().success);
    let f = client.follow(251990).unwrap();
    assert!(f.success);
    assert_eq!(f.user_file.unwrap().id, 3232020);
    let b = client.bookmark(251990).unwrap();
    assert!(b.success);
    assert_eq!(b.user_file.unwrap().id, 6472790);

    // 8. Comment add (ok + rate limit) & delete
    let c_ok = client.add_comment(251990, "good mod", Some(5)).unwrap();
    assert!(c_ok.success);
    assert_eq!(c_ok.comment_id, Some(2494877));

    let c_err = client.add_comment(251990, "rate_limit", None).unwrap();
    assert!(!c_err.success);
    assert!(c_err.error.unwrap().contains("太快"));

    let c_del = client.delete_comment(2494877).unwrap();
    assert!(c_del.success);
    assert_eq!(c_del.comment_id, 2494877);

    // Verify CSRF header was sent on mutating calls
    let reqs = state.requests.lock().unwrap();
    let delete_req = reqs
        .iter()
        .find(|(m, p, _, _)| m == "DELETE" && p == "/api/comments/2494877")
        .unwrap();
    assert!(delete_req
        .2
        .to_ascii_lowercase()
        .contains("x-csrf-token:"));

    // 9. Logout
    assert!(client.logout().unwrap());
    assert!(!session_path.exists());
    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn parser_unit_edge_cases() {
    let ujs_ok = r#"$('#comments .comments-list').append($('<li id=\"comment-999\" class=\"comment\"></li>'));"#;
    let parsed_ok = parse_comment_ujs_response(200, ujs_ok);
    assert!(parsed_ok.success);
    assert_eq!(parsed_ok.comment_id, Some(999));

    let dl_html = r#"<a href="https://files.gta5-mods.com/uploads/test/file%201.rar">click</a>"#;
    assert_eq!(
        parse_download_page(dl_html).as_deref(),
        Some("https://files.gta5-mods.com/uploads/test/file%201.rar")
    );

    let empty_list = parse_listing("<html><body></body></html>", "https://www.gta5-mods.com/zh/vehicles").unwrap();
    assert!(empty_list.items.is_empty());
    assert_eq!(empty_list.page, 1);

    assert!(parse_mod_detail("<html><body>No file</body></html>", "https://www.gta5-mods.com/x").is_err());
}
