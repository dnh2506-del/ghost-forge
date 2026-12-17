"""HAR loader ("Try in 10 seconds without installing Extension").

Reads one or more .har files, filters out static assets and analytics/telemetry
noise, strips Cookie/Authorization and secret headers, runs sniffer_core
2-level path templating and schema accumulation, and saves to SQLite (forge.db).
"""

from __future__ import annotations

import base64
import json
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from forge_store import (
    DEFAULT_DB_PATH,
    ForgeStore,
    is_sensitive_host,
    mask_sample_path,
    scrub_sensitive_payload,
    strip_sensitive_headers,
    strip_sensitive_query,
)
from sniffer_core import (
    N,
    S,
    collapse,
    insert,
    name_params,
    normalize_endpoint,
    skeleton,
    template,
    tname,
)

STATIC_EXTENSIONS = frozenset({
    ".js", ".mjs", ".cjs", ".css", ".map",
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".avif", ".bmp",
    ".woff", ".woff2", ".ttf", ".eot", ".otf",
    ".mp4", ".webm", ".mp3", ".wav", ".ogg",
    ".pdf", ".zip", ".gz", ".wasm", ".html", ".htm",
})

ANALYTICS_DOMAINS = (
    "google-analytics.com",
    "analytics.google.com",
    "googletagmanager.com",
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "segment.io",
    "segment.com",
    "mixpanel.com",
    "amplitude.com",
    "sentry.io",
    "datadoghq.com",
    "browser-intake-datadoghq.com",
    "hotjar.com",
    "hotjar.io",
    "connect.facebook.net",
    "facebook.com",
    "clarity.ms",
    "intercom.io",
    "newrelic.com",
    "nr-data.net",
    "fullstory.com",
    "posthog.com",
    "plausible.io",
    "heapanalytics.com",
    "bugsnag.com",
    "rollbar.com",
    "launchdarkly.com",
    "optimizely.com",
)

ANALYTICS_HOST_PREFIXES = (
    "track.",
    "tracker.",
    "tracking.",
    "trackity.",
    "telemetry.",
    "metrics.",
    "analytics.",
    "pixel.",
    "beacon.",
    "events.",
    "stats.",
)

ANALYTICS_PATH_HINTS = (
    "/collect",
    "/g/collect",
    "/telemetry",
    "/beacon",
    "/rum",
    "/pixel",
    "/track",
    "/tracking",
    "/analytics",
    "/csp-report",
)

_XSSI_PREFIXES = (")]}',\n", ")]}'\n", "for (;;);", "while(1);")


@dataclass
class ParsedEntry:
    host: str
    method: str
    path: str
    segs: list[str]
    status: int
    req_headers: dict[str, str]
    query: dict[str, Any]
    req_body: Any
    res_body: Any
    shape: set[str]
    gql_op: str | None = None


def is_static_or_analytics(url: str) -> bool:
    """Return True if URL points to a static resource or analytics/telemetry host."""
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return True

    host = (parsed.hostname or "").lower()
    if any(host.startswith(pref) for pref in ANALYTICS_HOST_PREFIXES):
        return True
    for bad in ANALYTICS_DOMAINS:
        if host == bad or host.endswith("." + bad):
            return True

    path_lower = parsed.path.lower()
    for ext in STATIC_EXTENSIONS:
        if path_lower.endswith(ext):
            return True

    for hint in ANALYTICS_PATH_HINTS:
        if path_lower == hint or path_lower.endswith(hint):
            return True

    return False


def _decode_json_body(content: dict[str, Any]) -> Any | None:
    """Decode HAR response/request text into Python JSON object if valid."""
    text = content.get("text")
    if not isinstance(text, str) or not text.strip():
        return None
    if content.get("encoding") == "base64":
        try:
            text = base64.b64decode(text).decode("utf-8", errors="replace")
        except Exception:
            return None

    stripped = text.lstrip()
    for prefix in _XSSI_PREFIXES:
        if stripped.startswith(prefix):
            stripped = stripped[len(prefix):].lstrip()
            break

    if not stripped or stripped[0] not in ("{", "["):
        return None
    try:
        return json.loads(stripped)
    except Exception:
        return None


def response_shape(res_body: Any) -> set[str]:
    """Extract structural response shape tokens for sniffer_core.insert/similar."""
    t = tname(res_body)
    if t == "obj":
        keys = {str(k) for k in res_body.keys()}
        return keys if keys else {"<empty_obj>"}
    if t == "arr":
        if res_body and isinstance(res_body[0], dict):
            return {f"[].{k}" for k in res_body[0].keys()} or {"[<empty_obj>]"}
        return {f"arr:{tname(res_body[0])}" if res_body else "arr:empty"}
    return {t}


def _coerce_query_value(v: str) -> Any:
    if v.lower() in ("true", "false"):
        return v.lower() == "true"
    if v.isdigit() and (len(v) == 1 or not v.startswith("0")):
        return int(v)
    return v


def parse_har_entry(entry: dict[str, Any]) -> ParsedEntry | None:
    """Validate, filter, and sanitize a single HAR log entry."""
    req = entry.get("request") or {}
    res = entry.get("response") or {}
    url = str(req.get("url") or "")
    method = str(req.get("method") or "GET").upper()

    if method in ("OPTIONS", "HEAD") or is_static_or_analytics(url):
        return None

    try:
        status = int(res.get("status") or 0)
    except (TypeError, ValueError):
        return None
    if status < 200 or status >= 300:
        return None

    content = res.get("content") or {}
    mime = str(content.get("mimeType") or "").lower()
    if mime and "json" not in mime and "javascript" not in mime and "text/plain" not in mime:
        return None

    res_body = _decode_json_body(content)
    if res_body is None:
        return None

    req_body = None
    post_data = req.get("postData") or {}
    if isinstance(post_data, dict) and post_data.get("text"):
        req_body = _decode_json_body({"text": post_data.get("text")})

    origin, clean_path, query_param_names, gql_op = normalize_endpoint(
        method, url, req_body=req_body
    )
    parsed = urlparse(origin or url)
    host = (parsed.hostname or "").lower()
    if not host or is_sensitive_host(host):
        return None
    if parsed.port and parsed.port not in (80, 443):
        host = f"{host}:{parsed.port}"
    clean_path = clean_path or "/"
    segs = [s for s in clean_path.split("/") if s]

    raw_qs = parse_qs(urlparse(url).query, keep_blank_values=False)
    allowed_q = set(query_param_names or [])
    query_map: dict[str, Any] = {}
    for k, vals in raw_qs.items():
        if vals and k in allowed_q:
            query_map[k] = _coerce_query_value(vals[0])
    safe_query = strip_sensitive_query(query_map)
    safe_headers = strip_sensitive_headers(req.get("headers"))

    return ParsedEntry(
        host=host,
        method=method,
        path=clean_path,
        segs=segs,
        status=status,
        req_headers=safe_headers,
        query=safe_query,
        req_body=req_body,
        res_body=res_body,
        shape=response_shape(res_body),
        gql_op=gql_op,
    )


def load_har_files(
    har_paths: list[str | Path],
    *,
    db_path: str | Path = DEFAULT_DB_PATH,
    min_fanout: int = 3,
) -> dict[str, Any]:
    """Compile one or more HAR files via sniffer_core and persist into SQLite."""
    total_raw = 0
    parsed_entries: list[ParsedEntry] = []

    for p in har_paths:
        path = Path(p)
        data = json.loads(path.read_text(encoding="utf-8-sig"))
        entries = data.get("log", {}).get("entries", [])
        total_raw += len(entries)
        for raw_entry in entries:
            pe = parse_har_entry(raw_entry)
            if pe is not None:
                parsed_entries.append(pe)

    # Pass 1: Build sniffer_core path trie per (host, method) and collapse
    grouped: dict[tuple[str, str], list[ParsedEntry]] = defaultdict(list)
    for pe in parsed_entries:
        grouped[(pe.host, pe.method)].append(pe)

    store = ForgeStore(db_path)
    compiled_ids: list[str] = []

    for (host, method), items in grouped.items():
        root = N()
        for pe in items:
            insert(root, pe.segs, pe.shape)
        collapse(root, min_fanout=min_fanout)

        # Pass 2: Group entries by compiled path template and accumulate schemas
        by_tpl: dict[str, list[ParsedEntry]] = defaultdict(list)
        for pe in items:
            tpl = f"{pe.path}#{pe.gql_op}" if pe.gql_op else name_params(template(root, pe.segs))
            by_tpl[tpl].append(pe)

        for tpl, group_items in by_tpl.items():
            res_acc = S()
            q_acc = S()
            req_acc = S()
            merged_headers: dict[str, str] = {}
            statuses: set[int] = set()
            samples: list[str] = []
            last_skel: Any = None

            for pe in group_items:
                safe_res = scrub_sensitive_payload(pe.res_body)
                res_acc.add(safe_res)
                last_skel = skeleton(safe_res)
                if pe.query:
                    q_acc.add(pe.query)
                if pe.req_body is not None:
                    req_acc.add(scrub_sensitive_payload(pe.req_body))
                merged_headers.update(pe.req_headers)
                statuses.add(pe.status)
                masked = mask_sample_path(pe.path, tpl)
                if masked not in samples and len(samples) < 5:
                    samples.append(masked)

            rec = store.upsert_endpoint(
                host=host,
                method=method,
                path_template=tpl,
                sample_paths=samples,
                req_headers=merged_headers,
                query_schema=q_acc if q_acc.n > 0 else None,
                req_body_schema=req_acc if req_acc.n > 0 else None,
                res_schema=res_acc,
                res_skeleton=last_skel,
                status_codes=sorted(statuses),
                hits=len(group_items),
                merge_existing=True,
            )
            compiled_ids.append(rec.id)

    return {
        "files_processed": len(har_paths),
        "raw_entries": total_raw,
        "kept_json_entries": len(parsed_entries),
        "filtered_out": total_raw - len(parsed_entries),
        "endpoints_compiled": len(compiled_ids),
        "endpoint_ids": compiled_ids,
        "db_path": str(Path(db_path).resolve()),
    }