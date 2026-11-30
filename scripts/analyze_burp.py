#!/usr/bin/env python3
"""Streaming analyzer for burp.xml targeting www.gta5-mods.com and files.gta5-mods.com."""

import argparse
import base64
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlparse


def decode_field(elem) -> bytes:
    if elem is None or elem.text is None:
        return b""
    if elem.attrib.get("base64") == "true":
        return base64.b64decode(elem.text)
    return elem.text.encode("utf-8", errors="replace")


def split_http(raw: bytes) -> tuple[str, bytes]:
    idx = raw.find(b"\r\n\r\n")
    sep_len = 4
    if idx == -1:
        idx = raw.find(b"\n\n")
        sep_len = 2
    if idx == -1:
        return raw.decode("utf-8", errors="replace"), b""
    return raw[:idx].decode("utf-8", errors="replace"), raw[idx + sep_len :]


def analyze(xml_path: Path) -> dict:
    host_counts: Counter[str] = Counter()
    endpoints = defaultdict(list)
    total_items = 0
    first_party_items = 0

    for _, elem in ET.iterparse(str(xml_path), events=("end",)):
        if elem.tag != "item":
            continue
        total_items += 1
        host = (elem.findtext("host") or "").strip()
        host_counts[host] += 1

        if host in ("www.gta5-mods.com", "files.gta5-mods.com"):
            first_party_items += 1
            url = (elem.findtext("url") or "").strip()
            method = (elem.findtext("method") or "").strip()
            status = (elem.findtext("status") or "").strip()
            mimetype = (elem.findtext("mimetype") or "").strip()
            req_head, req_body = split_http(decode_field(elem.find("request")))
            resp_head, resp_body = split_http(decode_field(elem.find("response")))

            parsed = urlparse(url)
            # Normalize dynamic paths for grouping
            norm_path = re.sub(r"/api/comments/\d+", "/api/comments/{comment_id}", parsed.path)
            norm_path = re.sub(r"/download/\d+", "/download/{version_id}", norm_path)

            req_headers = {}
            for line in req_head.splitlines()[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    if k.lower() == "cookie":
                        names = [c.strip().split("=", 1)[0] for c in v.split(";") if "=" in c]
                        req_headers[k] = f"<cookies: {', '.join(names)}>"
                    else:
                        req_headers[k] = v.strip()

            resp_headers = {}
            set_cookies = []
            for line in resp_head.splitlines()[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    if k.lower() == "set-cookie":
                        set_cookies.append(v.strip().split("=", 1)[0])
                    elif k.lower() in ("content-type", "location", "cache-control"):
                        resp_headers[k] = v.strip()
            if set_cookies:
                resp_headers["Set-Cookie"] = sorted(set(set_cookies))

            # Mask password in login request preview
            req_body_text = ""
            if req_body:
                req_body_text = req_body.decode("utf-8", errors="replace")
                req_body_text = re.sub(r"(user%5Bpassword%5D=)[^&]+", r"\1<REDACTED>", req_body_text)

            resp_preview = ""
            if mimetype in ("JSON", "script", "") and host == "www.gta5-mods.com" and len(resp_body) < 16384:
                resp_preview = resp_body.decode("utf-8", errors="replace")[:500]

            endpoints[(host, method, norm_path, status, mimetype)].append(
                {
                    "url": url,
                    "query": parsed.query,
                    "content_type": req_headers.get("Content-Type"),
                    "csrf_header": "X-Csrf-Token" in req_headers,
                    "ajax": req_headers.get("X-Requested-With") == "XMLHttpRequest",
                    "req_body": req_body_text[:400],
                    "resp_headers": resp_headers,
                    "resp_preview": resp_preview,
                    "resp_len": len(resp_body),
                }
            )
        elem.clear()

    summary = {
        "total_items": total_items,
        "first_party_items": first_party_items,
        "top_hosts": host_counts.most_common(20),
        "endpoints": [
            {
                "host": host,
                "method": method,
                "path": path,
                "status": status,
                "mimetype": mimetype,
                "count": len(samples),
                "sample": samples[0],
            }
            for (host, method, path, status, mimetype), samples in sorted(endpoints.items())
        ],
    }
    return summary


def main():
    parser = argparse.ArgumentParser(description="Analyze burp.xml for gta5-mods.com API endpoints")
    parser.add_argument("--input", default="burp.xml", help="Path to burp.xml")
    parser.add_argument("--json-out", help="Optional path to write JSON summary")
    args = parser.parse_args()

    result = analyze(Path(args.input))
    print(f"Total items: {result['total_items']}, gta5-mods items: {result['first_party_items']}")
    print("\nDiscovered endpoints:")
    for ep in result["endpoints"]:
        print(f"  [{ep['count']:2d}] {ep['host']} {ep['method']:6s} {ep['path']} -> {ep['status']} ({ep['mimetype']})")

    if args.json_out:
        Path(args.json_out).write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\nWrote JSON summary to {args.json_out}")


if __name__ == "__main__":
    main()
