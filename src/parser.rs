use crate::models::{
    BrowseResult, CommentAddResponse, CommentItem, ModDetail, ModSummary, ModVersion,
};
use anyhow::{anyhow, Context, Result};
use regex::Regex;
use scraper::{ElementRef, Html, Selector};
use std::collections::HashSet;
use url::Url;

fn sel(pattern: &str) -> Selector {
    Selector::parse(pattern).expect("valid static CSS selector")
}

fn clean_text(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn parse_u64_digits(raw: &str) -> Option<u64> {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse().ok()
    }
}

fn parse_first_f64(raw: &str) -> Option<f64> {
    let re = Regex::new(r"\d+(?:\.\d+)?").ok()?;
    re.find(raw)?.as_str().parse().ok()
}

fn resolve_url(base: &Url, href: &str) -> String {
    base.join(href)
        .map(|u| u.to_string())
        .unwrap_or_else(|_| href.to_string())
}

pub fn extract_csrf_token(html: &str) -> Option<String> {
    let doc = Html::parse_document(html);
    if let Some(meta) = doc.select(&sel(r#"meta[name="csrf-token"]"#)).next() {
        if let Some(content) = meta.value().attr("content") {
            let trimmed = content.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    if let Some(input) = doc.select(&sel(r#"input[name="authenticity_token"]"#)).next() {
        if let Some(val) = input.value().attr("value") {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

pub fn extract_logged_in_user(html: &str) -> Option<String> {
    let doc = Html::parse_document(html);
    doc.select(&sel("#user-dropdown .username"))
        .next()
        .map(|el| clean_text(&el.text().collect::<String>()))
        .filter(|s| !s.is_empty())
}

pub fn parse_listing(html: &str, final_url: &str) -> Result<BrowseResult> {
    let doc = Html::parse_document(html);
    let base = Url::parse(final_url).context("invalid listing URL")?;

    let card_sel = sel("div.file-list-obj");
    let preview_sel = sel("a.preview");
    let img_sel = sel("a.preview img");
    let cat_sel = sel("ul.categories li");
    let star_sel = sel(".stats .fa-star");
    let dl_sel = sel(".stats .fa-download");
    let likes_sel = sel(".stats .stats-likes");
    let name_sel = sel(".details .top .name a span");
    let version_sel = sel(".details .top .version");
    let author_sel = sel(".details .bottom a");

    let mut items = Vec::new();
    for card in doc.select(&card_sel) {
        let preview = card.select(&preview_sel).next();
        let path = preview
            .and_then(|a| a.value().attr("href"))
            .unwrap_or("")
            .to_string();
        if path.is_empty() {
            continue;
        }
        let title_from_span = card
            .select(&name_sel)
            .next()
            .map(|el| clean_text(&el.text().collect::<String>()))
            .filter(|s| !s.is_empty());
        let title_from_attr = preview
            .and_then(|a| a.value().attr("title"))
            .map(clean_text)
            .filter(|s| !s.is_empty());
        let Some(title) = title_from_span.or(title_from_attr) else { continue; };

        let thumbnail = card
            .select(&img_sel)
            .next()
            .and_then(|img| img.value().attr("src"))
            .map(|s| resolve_url(&base, s));

        let categories: Vec<String> = card
            .select(&cat_sel)
            .map(|li| clean_text(&li.text().collect::<String>()))
            .filter(|s| !s.is_empty())
            .collect();

        let rating = card
            .select(&star_sel)
            .next()
            .and_then(|icon| icon.parent().and_then(ElementRef::wrap))
            .and_then(|span| parse_first_f64(&span.text().collect::<String>()));

        let downloads = card
            .select(&dl_sel)
            .next()
            .and_then(|icon| icon.parent().and_then(ElementRef::wrap))
            .and_then(|span| parse_u64_digits(&span.text().collect::<String>()));

        let likes = card
            .select(&likes_sel)
            .next()
            .and_then(|span| parse_u64_digits(&span.text().collect::<String>()));

        let version = card
            .select(&version_sel)
            .next()
            .map(|el| clean_text(&el.text().collect::<String>()))
            .filter(|s| !s.is_empty());

        let author_el = card.select(&author_sel).next();
        let author = author_el
            .map(|a| clean_text(&a.text().collect::<String>()))
            .filter(|s| !s.is_empty());
        let author_url = author_el
            .and_then(|a| a.value().attr("href"))
            .map(|h| resolve_url(&base, h));

        items.push(ModSummary {
            title,
            url: resolve_url(&base, &path),
            path,
            version,
            author,
            author_url,
            thumbnail,
            categories,
            rating,
            downloads,
            likes,
        });
    }

    let pagination = doc.select(&sel("ul.pagination")).next();
    let page = pagination
        .and_then(|p| p.value().attr("data-page"))
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(1);
    let total_pages = pagination
        .and_then(|p| p.value().attr("data-total"))
        .and_then(|v| v.parse::<u32>().ok());

    Ok(BrowseResult {
        url: final_url.to_string(),
        page,
        total_pages,
        items,
    })
}

pub fn parse_mod_detail(html: &str, page_url: &str) -> Result<ModDetail> {
    let doc = Html::parse_document(html);
    let base = Url::parse(page_url).context("invalid mod URL")?;

    let file_el = doc
        .select(&sel("#file[data-user-file-id]"))
        .next()
        .ok_or_else(|| anyhow!("could not find #file[data-user-file-id] on page {page_url}"))?;
    let file_id: u64 = file_el
        .value()
        .attr("data-user-file-id")
        .and_then(|s| s.trim().parse().ok())
        .ok_or_else(|| anyhow!("invalid data-user-file-id on page {page_url}"))?;

    let version = doc
        .select(&sel("#file h1 span.version"))
        .next()
        .map(|el| clean_text(&el.text().collect::<String>()))
        .filter(|s| !s.is_empty());

    // Extract title text directly inside <h1> excluding child <span> elements
    let title = doc
        .select(&sel("#file h1"))
        .next()
        .map(|h1| {
            let direct: String = h1
                .children()
                .filter_map(|n| n.value().as_text().map(|t| t.text.as_ref()))
                .collect();
            clean_text(&direct)
        })
        .filter(|s| !s.is_empty())
        .or_else(|| {
            doc.select(&sel("title"))
                .next()
                .map(|t| clean_text(&t.text().collect::<String>()))
        })
        .unwrap_or_default();

    let author_el = doc.select(&sel(".user-panel a.username")).next();
    let author = author_el
        .map(|a| clean_text(&a.text().collect::<String>()))
        .filter(|s| !s.is_empty());
    let author_url = author_el
        .and_then(|a| a.value().attr("href"))
        .map(|h| resolve_url(&base, h));

    let downloads = doc
        .select(&sel(".file-stats .file-downloads .num-downloads"))
        .next()
        .and_then(|el| parse_u64_digits(&el.text().collect::<String>()));
    let likes = doc
        .select(&sel(".file-stats .file-likes .num-likes"))
        .next()
        .and_then(|el| parse_u64_digits(&el.text().collect::<String>()));

    let rating = doc
        .select(&sel(".comment-average-rating"))
        .next()
        .and_then(|el| el.value().attr("data-rating"))
        .and_then(|s| s.parse::<f64>().ok());
    let rating_count = doc
        .select(&sel(".comment-average-container label"))
        .next()
        .and_then(|el| {
            let txt = el.text().collect::<String>();
            let re = Regex::new(r"\((\d+)").ok()?;
            re.captures(&txt)?.get(1)?.as_str().parse::<u64>().ok()
        });

    let mut seen_tags = HashSet::new();
    let tags: Vec<String> = doc
        .select(&sel("#tag-list a span.label"))
        .map(|el| clean_text(&el.text().collect::<String>()))
        .filter(|s| !s.is_empty() && seen_tags.insert(s.clone()))
        .collect();

    let mut uploaded_at = None;
    let mut updated_at = None;
    let mut last_downloaded = None;
    for (idx, small) in doc.select(&sel("#file-dates small")).enumerate() {
        let title_attr = small
            .value()
            .attr("title")
            .map(clean_text)
            .filter(|s| !s.is_empty());
        let txt = clean_text(&small.text().collect::<String>());
        let val = title_attr.or(if txt.is_empty() { None } else { Some(txt) });
        match idx {
            0 => uploaded_at = val,
            1 => updated_at = val,
            2 => last_downloaded = val,
            _ => {}
        }
    }

    let description = doc
        .select(&sel(".file-description .description-body"))
        .next()
        .map(|el| {
            let text: String = el
                .children()
                .filter_map(|node| {
                    if let Some(t) = node.value().as_text() {
                        Some(t.text.to_string())
                    } else if let Some(elem) = node.value().as_element() {
                        if elem.name() == "br" {
                            Some("\n".to_string())
                        } else if let Some(er) = ElementRef::wrap(node) {
                            let cls = er.value().attr("class").unwrap_or("");
                            if cls.contains("read-more-button-container") {
                                None
                            } else {
                                Some(er.text().collect::<String>())
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                })
                .collect();
            text.trim().to_string()
        })
        .unwrap_or_default();

    let version_id_re = Regex::new(r"/download/(\d+)").expect("valid regex");
    let mut seen_download_pages = HashSet::new();
    let mut versions = Vec::new();
    for v_el in doc.select(&sel(".file-version-container")) {
        let dl_a = v_el.select(&sel(r#"a[href*="/download/"]"#)).next();
        let Some(dl_href) = dl_a.and_then(|a| a.value().attr("href")) else {
            continue;
        };
        let dl_full = resolve_url(&base, dl_href);
        if !seen_download_pages.insert(dl_full.clone()) {
            continue;
        }
        let version_id = version_id_re
            .captures(dl_href)
            .and_then(|c| c.get(1))
            .and_then(|m| m.as_str().parse::<u64>().ok());

        let left_div = v_el.select(&sel(".pull-left")).next();
        let mut ver_name = String::new();
        let mut is_current = false;
        let mut ver_downloads = None;
        let mut size = None;
        let mut date = None;
        if let Some(left) = left_div {
            let direct_txt: String = left
                .children()
                .filter_map(|n| n.value().as_text().map(|t| t.text.as_ref()))
                .collect();
            ver_name = clean_text(&direct_txt);
            is_current = left
                .select(&sel("span"))
                .any(|s| { let text = s.text().collect::<String>(); let text = text.trim().to_lowercase(); matches!(text.as_str(), "current" | "(current)" | "当前" | "（当前）" | "当前版本") });

            let p_items: Vec<String> = left
                .select(&sel("p span.num-downloads"))
                .map(|s| clean_text(&s.text().collect::<String>()))
                .collect();
            if let Some(first) = p_items.first() {
                if let Some((dl_part, size_part)) = first.split_once(',') {
                    ver_downloads = parse_u64_digits(dl_part);
                    size = Some(clean_text(size_part));
                } else {
                    ver_downloads = parse_u64_digits(first);
                }
            }
            if let Some(s_el) = left.select(&sel("span.file-size")).next() {
                let s_txt = clean_text(&s_el.text().collect::<String>());
                let s_clean = s_txt.trim_start_matches(',').trim().to_string();
                if !s_clean.is_empty() {
                    size = Some(s_clean);
                }
            }
            if p_items.len() >= 2 {
                date = Some(p_items[1].clone());
            }
        }

        let virustotal_url = v_el
            .select(&sel(r#"a[href*="virustotal.com"]"#))
            .next()
            .and_then(|a| a.value().attr("href"))
            .map(|s| s.to_string());

        versions.push(ModVersion {
            version: ver_name,
            version_id,
            is_current,
            downloads: ver_downloads,
            size,
            date,
            download_page: dl_full,
            virustotal_url,
        });
    }

    // Fallback: if no .file-version-container was found, inspect main .btn-download
    if versions.is_empty() {
        if let Some(btn) = doc.select(&sel("a.btn-download")).next() {
            if let Some(href) = btn.value().attr("href") {
                let version_id = version_id_re
                    .captures(href)
                    .and_then(|c| c.get(1))
                    .and_then(|m| m.as_str().parse::<u64>().ok());
                versions.push(ModVersion {
                    version: version.clone().unwrap_or_else(|| "current".to_string()),
                    version_id,
                    is_current: true,
                    downloads: None,
                    size: None,
                    date: None,
                    download_page: resolve_url(&base, href),
                    virustotal_url: None,
                });
            }
        }
    }

    let images: Vec<String> = doc
        .select(&sel("#file-media a.mfp-image"))
        .filter_map(|a| a.value().attr("href").map(|h| resolve_url(&base, h)))
        .collect();
    let videos: Vec<String> = doc
        .select(&sel("#file-media a.mfp-iframe"))
        .filter_map(|a| a.value().attr("href").map(|h| resolve_url(&base, h)))
        .collect();

    let comments_count = doc
        .select(&sel(".num-comments"))
        .next()
        .and_then(|el| el.value().attr("data-count"))
        .and_then(|v| v.parse::<u64>().ok());

    let mut seen_comments = HashSet::new();
    let mut comments = Vec::new();
    for li in doc.select(&sel("#featured-comment li.comment, #comments li.comment")) {
        let Some(cid) = li
            .value()
            .attr("data-comment-id")
            .and_then(|v| v.parse::<u64>().ok())
        else {
            continue;
        };
        if !seen_comments.insert(cid) {
            continue;
        }
        let username = li
            .value()
            .attr("data-username")
            .map(|s| s.to_string())
            .or_else(|| {
                li.select(&sel(".media-heading a"))
                    .next()
                    .map(|a| clean_text(&a.text().collect::<String>()))
            })
            .unwrap_or_default();
        let is_author = li.select(&sel(".media-heading label.label-primary")).next().is_some();
        let is_pinned = li.value().attr("class").is_some_and(|c| c.contains("pinned"));
        let c_rating = li
            .select(&sel(".comment-rating"))
            .next()
            .and_then(|el| el.value().attr("data-rating"))
            .and_then(|s| s.parse::<f64>().ok());
        let text = li
            .select(&sel(".comment-text"))
            .next()
            .map(|el| clean_text(&el.text().collect::<String>()))
            .unwrap_or_default();
        let time_el = li.select(&sel(".media-details .text-right")).next();
        let timestamp = time_el
            .and_then(|el| el.value().attr("title"))
            .map(clean_text);
        let relative_time = time_el.map(|el| clean_text(&el.text().collect::<String>()));

        comments.push(CommentItem {
            id: cid,
            username,
            is_author,
            is_pinned,
            rating: c_rating,
            text,
            timestamp,
            relative_time,
        });
    }

    Ok(ModDetail {
        file_id,
        title,
        version,
        url: page_url.to_string(),
        author,
        author_url,
        downloads,
        likes,
        rating,
        rating_count,
        tags,
        uploaded_at,
        updated_at,
        last_downloaded,
        description,
        versions,
        images,
        videos,
        comments_count,
        comments,
    })
}

pub fn parse_download_page(html: &str) -> Option<String> {
    let doc = Html::parse_document(html);
    if let Some(iframe) = doc.select(&sel("iframe.download-frame[data-src]")).next() {
        if let Some(src) = iframe.value().attr("data-src") {
            if !src.trim().is_empty() {
                return Some(src.trim().to_string());
            }
        }
    }
    if let Some(a) = doc
        .select(&sel(r#"a[href^="https://files.gta5-mods.com/"], a[href^="http://files.gta5-mods.com/"]"#))
        .next()
    {
        if let Some(href) = a.value().attr("href") {
            return Some(href.trim().to_string());
        }
    }
    // Fallback for custom test/mirror hosts: link pointing to /uploads/
    if let Some(a) = doc.select(&sel(r#".panel-body p strong a[href], a[href*="/uploads/"]"#)).next() {
        if let Some(href) = a.value().attr("href") {
            if href.contains("/uploads/") {
                return Some(href.trim().to_string());
            }
        }
    }
    None
}

pub fn parse_comment_ujs_response(status: u16, body: &str) -> CommentAddResponse {
    let id_re = Regex::new(r#"id=\\"comment-(\d+)\\"|id="comment-(\d+)""#).expect("valid regex");
    let comment_id = id_re.captures(body).and_then(|c| {
        c.get(1)
            .or_else(|| c.get(2))
            .and_then(|m| m.as_str().parse::<u64>().ok())
    });

    if status < 400 && comment_id.is_some() {
        return CommentAddResponse {
            success: true,
            comment_id,
            error: None,
        };
    }

    let err_re = Regex::new(r#"alert-danger'\)\.html\('([^']*)'\)|alert-danger"\)\.html\("([^"]*)"\)"#)
        .expect("valid regex");
    let error = err_re
        .captures(body)
        .and_then(|c| c.get(1).or_else(|| c.get(2)))
        .map(|m| m.as_str().to_string())
        .or_else(|| {
            if status >= 400 {
                Some(format!("HTTP {status}: {}", clean_text(body)))
            } else if comment_id.is_none() {
                Some("Comment submitted, but comment ID not found in UJS response".to_string())
            } else {
                None
            }
        });

    CommentAddResponse {
        success: status < 400 && error.is_none(),
        comment_id,
        error,
    }
}
