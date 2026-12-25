"""Local Auto-Mock Server (100% Python stdlib).

Doc JSON Schema Draft-7 da bien dich tu `forge.db` o che do chi doc (`mode=ro`)
va phuc vu mock API offline 100% tren loopback (`127.0.0.1`).

Quy tac chon response schema va HTTP status code tu `forge.db`:
- Response schema: giai ma `res_schema_json` bang `forge_store.deserialize_S`,
  sau do bien dich sang JSON Schema Draft-7 bang `sniffer_core.to_json_schema`.
  Neu `res_schema_json` rong hoac `s.n == 0`, fallback `{"type": "object", "properties": {}}`.
- HTTP status code: doc `status_codes_json` (mang so nguyen). Neu co `200` thi
  chon `200`; nguoc lai chon ma `2xx` nho nhat (`200 <= code < 300`); neu khong co
  ma `2xx` hop le thi mac dinh `200`.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
import hashlib
import html
import http
import http.server
import json
from pathlib import Path
import random
import re
import sqlite3
import sys
import threading
import time
from typing import Any
from urllib.parse import parse_qs, quote, unquote, urlsplit

from forge_store import deserialize_S
from sniffer_core import to_json_schema

VERSION = "0.3.0"
DEFAULT_MOCK_HOST = "127.0.0.1"
DEFAULT_MOCK_PORT = 8766
DEFAULT_MOCK_SEED = 42
DEFAULT_WS_REPLAY_PORT = 8767
DEFAULT_SSE_MAX_DELAY = 5.0
ZERO_DELAY_SSE_LOOP_GUARD_SEC = 0.05

_HOST_LOOPBACK_RX = re.compile(
    r"^(?:127\.0\.0\.1|localhost|\[::1\])(?::(\d{1,5}))?$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class MockRoute:
    domain: str
    method: str
    path_template: str
    base_path: str
    status_code: int
    schema: dict[str, Any]
    hit_count: int
    regex: re.Pattern[str]
    param_count: int
    segment_mask: tuple[int, ...]
    normalized_path: str


@dataclass(frozen=True)
class MockWSSession:
    id: str
    host: str
    protocol: str
    path: str
    url_redacted: str
    frame_count: int
    total_bytes: int
    truncated: bool
    started_at: float


def validate_bind_host(host: str) -> str:
    """Only allow binding strictly on 127.0.0.1."""
    h = (host or "").strip()
    if h != "127.0.0.1":
        raise ValueError(
            f"Tu choi bind host ngoai loopback: '{h}'. Chi cho phep '127.0.0.1'."
        )
    return h


def is_valid_loopback_host_header(host_header: str | None) -> bool:
    """Validate Host header against DNS rebinding (loopback only)."""
    if not host_header or not isinstance(host_header, str):
        return False
    m = _HOST_LOOPBACK_RX.fullmatch(host_header.strip())
    if not m:
        return False
    port_str = m.group(1)
    if port_str is not None:
        port = int(port_str)
        if port < 1 or port > 65535:
            return False
    return True


def is_allowed_loopback_origin(origin: str | None) -> bool:
    """Allow CORS strictly for http://localhost:* and http://127.0.0.1:*."""
    if not origin or not isinstance(origin, str):
        return False
    try:
        u = urlsplit(origin.strip())
        if u.scheme != "http":
            return False
        if u.hostname not in ("localhost", "127.0.0.1"):
            return False
        if u.path not in ("", "/") or u.query or u.fragment:
            return False
        if u.port is not None and not (1 <= u.port <= 65535):
            return False
        return True
    except ValueError:
        return False


def _compile_route_pattern(
    path_template: str,
) -> tuple[str, re.Pattern[str], int, tuple[int, ...], str]:
    base_path = path_template.split("#", 1)[0].strip() or "/"
    if not base_path.startswith("/"):
        base_path = "/" + base_path
    parts = [p for p in base_path.split("/") if p]
    if not parts:
        return "/", re.compile(r"^/$"), 0, (), "/"

    rx_parts: list[str] = []
    mask: list[int] = []
    norm_parts: list[str] = []
    param_count = 0
    for seg in parts:
        if seg.startswith("{") and seg.endswith("}") and len(seg) > 2:
            rx_parts.append(r"[^/]+")
            mask.append(1)
            norm_parts.append("{}")
            param_count += 1
        else:
            rx_parts.append(re.escape(seg))
            mask.append(0)
            norm_parts.append(seg)
    rx = re.compile(r"^/" + "/".join(rx_parts) + r"/?$")
    norm_path = "/" + "/".join(norm_parts)
    return base_path, rx, param_count, tuple(mask), norm_path


def _pick_status_code(status_codes_json: str | None) -> int:
    if not status_codes_json:
        return 200
    try:
        raw = json.loads(status_codes_json)
    except (json.JSONDecodeError, TypeError):
        return 200
    if not isinstance(raw, list):
        return 200
    codes: list[int] = []
    for item in raw:
        try:
            codes.append(int(item))
        except (TypeError, ValueError):
            continue
    if 200 in codes:
        return 200
    two_xx = sorted(c for c in codes if 200 <= c < 300)
    return two_xx[0] if two_xx else 200


def _compile_response_schema(res_schema_json: str | None) -> dict[str, Any]:
    fallback: dict[str, Any] = {"type": "object", "properties": {}}
    if not res_schema_json:
        return fallback
    try:
        raw = json.loads(res_schema_json)
    except (json.JSONDecodeError, TypeError):
        return fallback
    s = deserialize_S(raw)
    if s is None or s.n == 0:
        return fallback
    return to_json_schema(s)


def _file_sig(path: Path) -> tuple[int, int]:
    """Return (mtime_ns, size) for a file, or (0, 0) if missing/inaccessible."""
    try:
        st = path.stat()
        return (st.st_mtime_ns, st.st_size)
    except OSError:
        return (0, 0)


def _db_signature(db_path: str | Path) -> tuple[tuple[int, int], tuple[int, int]]:
    """Return ((mtime_ns, size), (mtime_ns, size)) for db_path and db_path-wal."""
    path = Path(db_path)
    wal_path = Path(f"{path}-wal")
    return (_file_sig(path), _file_sig(wal_path))


def load_mock_routes(
    db_path: str | Path,
    *,
    domain: str | None = None,
) -> tuple[list[MockRoute], list[str]]:
    """Open forge.db strictly read-only and load compiled routes + duplicate warnings."""
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError(
            f"Khong tim thay file DB '{path}'. Hay chay 'compile' hoac ket noi Extension truoc."
        )

    uri = f"{path.resolve().as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        tbl = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'endpoints'"
        ).fetchone()
        if not tbl:
            raise ValueError(
                f"File DB '{path}' chua co bang 'endpoints'. Hay bien dich traffic truoc khi chay mock."
            )

        rows = conn.execute(
            """
            SELECT host, method, path_template, res_schema_json, status_codes_json, hit_count
            FROM endpoints
            """
        ).fetchall()
        if domain:
            domain_filter = domain.strip()
            rows = [
                r for r in rows
                if _host_matches_domain(str(r["host"]), domain_filter)
            ]
    finally:
        conn.close()

    routes: list[MockRoute] = []
    for row in rows:
        base_path, rx, param_count, seg_mask, norm_path = _compile_route_pattern(
            str(row["path_template"])
        )
        routes.append(
            MockRoute(
                domain=str(row["host"]).lower(),
                method=str(row["method"]).upper(),
                path_template=str(row["path_template"]),
                base_path=base_path,
                status_code=_pick_status_code(row["status_codes_json"]),
                schema=_compile_response_schema(row["res_schema_json"]),
                hit_count=int(row["hit_count"] or 0),
                regex=rx,
                param_count=param_count,
                segment_mask=seg_mask,
                normalized_path=norm_path,
            )
        )

    if not routes:
        if domain:
            raise ValueError(
                f"Khong co endpoint nao cho domain '{domain}' trong DB '{path}'."
            )
        raise ValueError(
            f"Chua co endpoint nao trong DB '{path}'. Hay chay 'compile' hoac sniff API truoc."
        )

    # Static routes first, then fewer params, then higher hit_count, then domain A-Z.
    routes.sort(
        key=lambda r: (
            r.param_count,
            r.segment_mask,
            -r.hit_count,
            r.domain,
            r.path_template,
        )
    )

    warnings: list[str] = []
    grouped: dict[tuple[str, str], list[MockRoute]] = defaultdict(list)
    for r in routes:
        grouped[(r.method, r.normalized_path)].append(r)
    for (method, norm_path), group in sorted(grouped.items()):
        distinct_domains = sorted({r.domain for r in group})
        if len(distinct_domains) > 1:
            chosen = group[0]
            warnings.append(
                f'Canh bao trung route "{method} {norm_path}" giua cac domain '
                f"{', '.join(distinct_domains)} - tu dong chon \"{chosen.domain}\" "
                f"(hit_count cao nhat, sau do thu tu A-Z). Dung --domain <host> de co dinh."
            )

    return routes, warnings


def load_ws_sessions_readonly(
    db_path: str | Path,
    *,
    domain: str | None = None,
) -> list[MockWSSession]:
    """Open forge.db strictly read-only and load WS/SSE sessions (returns [] on v0.2.1 DBs)."""
    path = Path(db_path)
    if not path.is_file():
        return []
    uri = f"{path.resolve().as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        tbl = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ws_sessions'"
        ).fetchone()
        if not tbl:
            return []
        rows = conn.execute(
            """
            SELECT id, host, protocol, path, url_redacted, frame_count,
                   total_bytes, truncated, started_at
            FROM ws_sessions
            ORDER BY started_at DESC, rowid DESC
            """
        ).fetchall()
    finally:
        conn.close()

    sessions: list[MockWSSession] = []
    dom_filter = domain.strip() if domain else None
    for row in rows:
        host = str(row["host"]).lower()
        if dom_filter and not _host_matches_domain(host, dom_filter):
            continue
        sessions.append(
            MockWSSession(
                id=str(row["id"]),
                host=host,
                protocol=str(row["protocol"]),
                path=str(row["path"]),
                url_redacted=str(row["url_redacted"]),
                frame_count=int(row["frame_count"] or 0),
                total_bytes=int(row["total_bytes"] or 0),
                truncated=bool(row["truncated"]),
                started_at=float(row["started_at"]),
            )
        )
    return sessions


def load_sse_session_frames_readonly(
    db_path: str | Path,
    session_id: str,
    *,
    domain: str | None = None,
) -> tuple[MockWSSession | None, list[dict[str, Any]]]:
    """Load a session and its inbound frames into RAM, closing `?mode=ro` immediately."""
    path = Path(db_path)
    if not path.is_file():
        return None, []
    uri = f"{path.resolve().as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        tbl_s = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ws_sessions'"
        ).fetchone()
        tbl_f = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'ws_frames'"
        ).fetchone()
        if not tbl_s or not tbl_f:
            return None, []
        row = conn.execute(
            """
            SELECT id, host, protocol, path, url_redacted, frame_count,
                   total_bytes, truncated, started_at
            FROM ws_sessions
            WHERE id = ?
            """,
            (session_id.strip(),),
        ).fetchone()
        if row is None:
            return None, []
        host = str(row["host"]).lower()
        if domain and not _host_matches_domain(host, domain.strip()):
            return None, []
        sess = MockWSSession(
            id=str(row["id"]),
            host=host,
            protocol=str(row["protocol"]),
            path=str(row["path"]),
            url_redacted=str(row["url_redacted"]),
            frame_count=int(row["frame_count"] or 0),
            total_bytes=int(row["total_bytes"] or 0),
            truncated=bool(row["truncated"]),
            started_at=float(row["started_at"]),
        )
        frame_rows = conn.execute(
            """
            SELECT seq, delta_ms, event_name, payload_text
            FROM ws_frames
            WHERE session_id = ? AND direction = 'in'
            ORDER BY seq ASC
            """,
            (sess.id,),
        ).fetchall()
        frames = [
            {
                "seq": int(fr["seq"]),
                "delta_ms": max(0, int(fr["delta_ms"] or 0)),
                "event_name": str(fr["event_name"] or ""),
                "payload_text": str(fr["payload_text"]),
            }
            for fr in frame_rows
        ]
        return sess, frames
    finally:
        conn.close()


def _format_bytes(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024:.1f} KiB"
    return f"{n / (1024 * 1024):.2f} MiB"


def make_request_rng(seed: int | str, method: str, path_template: str) -> random.Random:
    """Create an order-independent RNG seeded via SHA-256 (never built-in hash())."""
    key = f"{seed}|{method.upper()}|{path_template}".encode("utf-8")
    digest = hashlib.sha256(key).digest()
    return random.Random(int.from_bytes(digest[:8], "big"))


def _deterministic_uuid(rng: random.Random) -> str:
    raw = bytearray(rng.getrandbits(128).to_bytes(16, "big"))
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    hx = raw.hex()
    return f"{hx[0:8]}-{hx[8:12]}-{hx[12:16]}-{hx[16:20]}-{hx[20:32]}"


def _leaf_fallback(schema_type: str | None) -> Any:
    if schema_type == "object":
        return {}
    if schema_type == "array":
        return []
    if schema_type == "string":
        return ""
    if schema_type == "integer":
        return 0
    if schema_type == "number":
        return 0.0
    if schema_type == "boolean":
        return False
    return None


def _pick_primary_type(schema: dict[str, Any]) -> str | None:
    raw_type = schema.get("type")
    if isinstance(raw_type, str):
        return raw_type
    if isinstance(raw_type, list):
        non_null = [t for t in raw_type if isinstance(t, str) and t != "null"]
        if non_null:
            return non_null[0]
        if "null" in raw_type:
            return "null"
    if "properties" in schema or isinstance(schema.get("additionalProperties"), dict):
        return "object"
    if "items" in schema:
        return "array"
    return None


def generate_mock_value(
    schema: dict[str, Any] | None,
    rng: random.Random,
    *,
    max_depth: int = 8,
    _depth: int = 0,
) -> Any:
    """Deterministically generate mock JSON value from a JSON Schema Draft-7 dict."""
    if not isinstance(schema, dict) or not schema:
        return {}

    primary_type = _pick_primary_type(schema)
    if _depth >= max_depth:
        return _leaf_fallback(primary_type)

    if "const" in schema:
        return json.loads(json.dumps(schema["const"]))

    enum_vals = schema.get("enum")
    if isinstance(enum_vals, list) and enum_vals:
        non_null_enum = [v for v in enum_vals if v is not None]
        chosen = rng.choice(non_null_enum if non_null_enum else enum_vals)
        return json.loads(json.dumps(chosen))

    for combiner in ("anyOf", "oneOf"):
        variants = schema.get(combiner)
        if isinstance(variants, list) and variants:
            valid = [v for v in variants if isinstance(v, dict)]
            non_null = [v for v in valid if _pick_primary_type(v) != "null"]
            pool = non_null if non_null else valid
            if pool:
                return generate_mock_value(
                    rng.choice(pool), rng, max_depth=max_depth, _depth=_depth + 1
                )

    if primary_type == "null":
        return None

    if primary_type == "boolean":
        return rng.choice([True, False])

    if primary_type == "integer":
        lo = schema.get("minimum")
        hi = schema.get("maximum")
        lo_i = int(lo) if isinstance(lo, (int, float)) else 1
        hi_i = int(hi) if isinstance(hi, (int, float)) else max(lo_i, 10000)
        if hi_i < lo_i:
            hi_i = lo_i
        return rng.randint(lo_i, hi_i)

    if primary_type == "number":
        lo = schema.get("minimum")
        hi = schema.get("maximum")
        lo_f = float(lo) if isinstance(lo, (int, float)) else 1.0
        hi_f = float(hi) if isinstance(hi, (int, float)) else max(lo_f, 1000.0)
        if hi_f < lo_f:
            hi_f = lo_f
        return round(rng.uniform(lo_f, hi_f), 2)

    if primary_type == "string":
        fmt = str(schema.get("format") or "").lower()
        if fmt == "date-time":
            year = rng.randint(2024, 2026)
            month = rng.randint(1, 12)
            day = rng.randint(1, 28)
            hour = rng.randint(0, 23)
            minute = rng.randint(0, 59)
            second = rng.randint(0, 59)
            return f"{year:04d}-{month:02d}-{day:02d}T{hour:02d}:{minute:02d}:{second:02d}Z"
        if fmt == "date":
            year = rng.randint(2024, 2026)
            month = rng.randint(1, 12)
            day = rng.randint(1, 28)
            return f"{year:04d}-{month:02d}-{day:02d}"
        if fmt == "email":
            return f"user{rng.randint(100, 9999)}@example.com"
        if fmt == "uuid":
            return _deterministic_uuid(rng)
        if fmt in ("uri", "url"):
            return f"https://example.com/item/{rng.randint(100, 9999)}"
        return f"mock_{rng.randint(100, 9999)}"

    if primary_type == "array":
        items_schema = schema.get("items")
        min_items = schema.get("minItems")
        max_items = schema.get("maxItems")
        lo = int(min_items) if isinstance(min_items, int) and min_items >= 0 else 1
        hi = int(max_items) if isinstance(max_items, int) and max_items >= lo else 3
        if hi < lo:
            hi = lo
        if not isinstance(min_items, int) and not isinstance(max_items, int):
            lo, hi = 1, 3
        count = rng.randint(lo, hi)
        if not isinstance(items_schema, dict):
            return [f"item_{i + 1}" for i in range(count)]
        return [
            generate_mock_value(
                items_schema, rng, max_depth=max_depth, _depth=_depth + 1
            )
            for _ in range(count)
        ]

    if primary_type == "object":
        props = schema.get("properties")
        if isinstance(props, dict) and props:
            out: dict[str, Any] = {}
            for key in sorted(props.keys()):
                prop_schema = props[key]
                out[key] = generate_mock_value(
                    prop_schema if isinstance(prop_schema, dict) else {},
                    rng,
                    max_depth=max_depth,
                    _depth=_depth + 1,
                )
            return out

        add_props = schema.get("additionalProperties")
        if isinstance(add_props, dict):
            prop_names = schema.get("propertyNames")
            out_map: dict[str, Any] = {}
            for idx in range(2):
                if isinstance(prop_names, dict) and prop_names.get("pattern") == "^[0-9]+$":
                    mk = str(rng.randint(100, 9999))
                elif isinstance(prop_names, dict) and prop_names.get("format") == "uuid":
                    mk = _deterministic_uuid(rng)
                else:
                    mk = f"key_{idx + 1}"
                out_map[mk] = generate_mock_value(
                    add_props, rng, max_depth=max_depth, _depth=_depth + 1
                )
            return out_map
        return {}

    return None


_MULTI_PART_PUBLIC_SUFFIXES = frozenset({
    "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn",
    "co.uk", "org.uk", "ac.uk",
    "com.au", "net.au", "org.au",
    "co.jp", "ne.jp", "or.jp",
    "com.sg", "com.tw", "com.hk", "co.kr", "co.in",
    "com.br", "com.mx", "co.nz", "com.id", "com.my", "com.ph", "com.th",
})
_IPV4_RX = re.compile(r"^\d+(?:\.\d+){3}$")


def _site_key(host: str) -> str:
    """Extract registrable-like site key so subdomains group together."""
    h = (host or "").strip().lower().rstrip(".")
    if not h or ":" in h or _IPV4_RX.fullmatch(h):
        return h
    labels = [p for p in h.split(".") if p]
    if len(labels) < 2:
        return h
    last_two = ".".join(labels[-2:])
    if last_two in _MULTI_PART_PUBLIC_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return last_two


def _host_matches_domain(host: str, domain_filter: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    d = (domain_filter or "").strip().lower().rstrip(".")
    return bool(d) and (h == d or h.endswith("." + d))


def _render_index_html(
    routes: list[MockRoute],
    *,
    seed: int,
    active_domain: str | None = None,
    ws_sessions: list[MockWSSession] | None = None,
) -> str:
    """Render a minimal dark-themed HTML catalog of loaded mock routes & WS/SSE sessions (XSS-safe, 0 JS)."""
    all_ws = list(ws_sessions or [])
    site_counts: dict[str, int] = defaultdict(int)
    for route in routes:
        site_counts[_site_key(route.domain)] += 1
    for sess in all_ws:
        site_counts[_site_key(sess.host)] += 1

    active = (active_domain or "").strip().lower().rstrip(".") or None
    if active:
        visible_routes = [r for r in routes if _host_matches_domain(r.domain, active)]
        visible_ws = [s for s in all_ws if _host_matches_domain(s.host, active)]
    else:
        visible_routes = list(routes)
        visible_ws = list(all_ws)

    grouped: dict[str, list[MockRoute]] = defaultdict(list)
    for route in visible_routes:
        grouped[route.domain].append(route)

    sorted_domains = sorted(grouped.keys(), key=lambda d: (_site_key(d), d))
    sections: list[str] = []
    for domain in sorted_domains:
        items: list[str] = []
        sorted_routes = sorted(
            grouped[domain],
            key=lambda r: (r.path_template, r.method),
        )
        for route in sorted_routes:
            method_esc = html.escape(route.method, quote=True)
            tpl_esc = html.escape(route.path_template, quote=True)
            status_esc = html.escape(str(route.status_code), quote=True)
            method_cls = "m-get" if route.method == "GET" else "m-other"
            if route.method == "GET":
                sample_path = re.sub(r"\{[^/}]+\}", "12345", route.base_path)
                href_esc = html.escape(sample_path, quote=True)
                path_html = f'<a href="{href_esc}">{tpl_esc}</a>'
            else:
                path_html = f"<span>{tpl_esc}</span>"
            items.append(
                f'<li><span class="badge {method_cls}">{method_esc}</span> '
                f'{path_html} <span class="code">{status_esc}</span></li>'
            )
        domain_esc = html.escape(domain, quote=True)
        sections.append(
            f'<section class="card"><h2>{domain_esc}</h2><ul>{"".join(items)}</ul></section>'
        )

    pills: list[str] = []
    all_cls = "pill active" if not active else "pill"
    total_count_esc = html.escape(str(len(routes)), quote=True)
    pills.append(f'<a class="{all_cls}" href="/">All ({total_count_esc})</a>')
    for site in sorted(site_counts.keys()):
        site_esc = html.escape(site, quote=True)
        href_esc = html.escape(f"/?domain={quote(site, safe='')}", quote=True)
        scount_esc = html.escape(str(site_counts[site]), quote=True)
        pill_cls = "pill active" if active == site else "pill"
        pills.append(f'<a class="{pill_cls}" href="{href_esc}">{site_esc} ({scount_esc})</a>')
    filter_bar = f'<nav class="filters" aria-label="Domain filter">{"".join(pills)}</nav>\n'

    if sections:
        body_sections = "".join(sections)
    elif active:
        active_esc = html.escape(active, quote=True)
        body_sections = (
            f'<p class="empty">Khong co route nao khop domain &quot;{active_esc}&quot;.</p>'
        )
    else:
        body_sections = '<p class="empty">Chua co route nao.</p>'

    # Use <h3> (not <h2>) so REST domain card heading hierarchy stays intact.
    ws_section_html = ""
    if visible_ws:
        ws_items: list[str] = []
        for sess in visible_ws:
            proto_esc = html.escape(sess.protocol.upper(), quote=True)
            proto_cls = "m-sse" if sess.protocol == "sse" else "m-ws"
            host_esc = html.escape(sess.host, quote=True)
            path_esc = html.escape(sess.path, quote=True)
            sid_esc = html.escape(sess.id, quote=True)
            sid_q = quote(sess.id, safe="")
            frames_esc = html.escape(str(sess.frame_count), quote=True)
            size_esc = html.escape(_format_bytes(sess.total_bytes), quote=True)
            trunc_html = ' <span class="code trunc">truncated</span>' if sess.truncated else ""
            if sess.protocol == "sse":
                replay_href = html.escape(f"/__mock/sse/{sid_q}", quote=True)
                replay_html = f'<a href="{replay_href}">/__mock/sse/{sid_esc}</a>'
            else:
                ws_url_esc = html.escape(f"ws://127.0.0.1:{DEFAULT_WS_REPLAY_PORT}/session/{sid_q}", quote=True)
                replay_html = f'<span class="code">{ws_url_esc}</span>'
            cli_hint_esc = html.escape(f"python cli.py replay-ws --session {sess.id}", quote=True)
            ws_items.append(
                f'<li><span class="badge {proto_cls}">{proto_esc}</span> '
                f'<span>{host_esc}{path_esc}</span> '
                f'<span class="code">{frames_esc} frames, {size_esc}</span>{trunc_html} '
                f'<div class="ws-meta">{replay_html} | <span class="code">{cli_hint_esc}</span></div></li>'
            )
        ws_count_esc = html.escape(str(len(visible_ws)), quote=True)
        ws_section_html = (
            '<section class="card ws-card">'
            f"<h3>WebSocket &amp; SSE Sessions ({ws_count_esc})</h3>"
            f'<ul>{"".join(ws_items)}</ul></section>\n'
        )

    seed_esc = html.escape(str(seed), quote=True)
    visible_count_esc = html.escape(str(len(visible_routes)), quote=True)
    ws_meta_part = f" | {html.escape(str(len(visible_ws)), quote=True)} ws/sse sessions" if visible_ws else ""
    return (
        "<!doctype html>\n"
        '<html lang="vi">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        f"<title>ghost-forge Auto-Mock Server (v{VERSION})</title>\n"
        "<style>\n"
        "body{margin:0;padding:24px;background:#0d1117;color:#e6edf3;"
        "font:14px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace}\n"
        "main{max-width:920px;margin:0 auto}\n"
        "h1{margin:0 0 8px;font-size:20px;color:#f0f6fc}\n"
        "h2{margin:0 0 10px;font-size:15px;color:#58a6ff}\n"
        "h3{margin:0 0 10px;font-size:15px;color:#d2a8ff}\n"
        ".meta{margin:0 0 14px;color:#8b949e}\n"
        ".meta a{color:#79c0ff;text-decoration:none;margin-right:12px}\n"
        ".meta a:hover{text-decoration:underline}\n"
        ".filters{display:flex;flex-wrap:wrap;gap:8px;margin:0 0 18px}\n"
        ".pill{display:inline-block;padding:4px 10px;border-radius:999px;"
        "background:#161b22;border:1px solid #30363d;color:#c9d1d9;"
        "font-size:12px;text-decoration:none}\n"
        ".pill:hover{border-color:#58a6ff;color:#f0f6fc;text-decoration:none}\n"
        ".pill.active{background:#1f6feb;border-color:#388bfd;color:#ffffff}\n"
        ".empty{padding:16px;background:#161b22;border:1px solid #30363d;"
        "border-radius:8px;color:#8b949e}\n"
        ".card{background:#161b22;border:1px solid #30363d;border-radius:8px;"
        "padding:14px 16px;margin-bottom:14px}\n"
        "ul{list-style:none;margin:0;padding:0}\n"
        "li{padding:4px 0;border-top:1px solid #21262d;word-break:break-all}\n"
        "li:first-child{border-top:none}\n"
        "a{color:#7ee787;text-decoration:none}\n"
        "a:hover{text-decoration:underline}\n"
        ".badge{display:inline-block;min-width:54px;text-align:center;padding:1px 6px;"
        "border-radius:4px;font-size:12px;font-weight:600;margin-right:8px}\n"
        ".m-get{background:#1f6feb33;color:#79c0ff;border:1px solid #1f6feb66}\n"
        ".m-other{background:#d2992233;color:#e3b341;border:1px solid #d2992266}\n"
        ".m-ws{background:#8957e533;color:#d2a8ff;border:1px solid #8957e566}\n"
        ".m-sse{background:#23863633;color:#7ee787;border:1px solid #23863666}\n"
        ".code{color:#8b949e;font-size:12px;margin-left:6px}\n"
        ".ws-meta{margin:2px 0 2px 66px}\n"
        ".trunc{color:#f85149}\n"
        "</style>\n</head>\n<body>\n<main>\n"
        f"<h1>ghost-forge Auto-Mock Server (v{VERSION})</h1>\n"
        f'<p class="meta">{visible_count_esc} routes{ws_meta_part} | seed={seed_esc} | '
        '<a href="/__mock/routes">/__mock/routes</a>'
        '<a href="/__mock/ws-sessions">/__mock/ws-sessions</a>'
        '<a href="/__mock/health">/__mock/health</a></p>\n'
        f"{filter_bar}"
        f"{ws_section_html}"
        f"{body_sections}\n"
        "</main>\n</body>\n</html>\n"
    )


class MockHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        routes: list[MockRoute],
        warnings: list[str],
        *,
        seed: int = DEFAULT_MOCK_SEED,
        db_path: str | Path | None = None,
        domain: str | None = None,
    ) -> None:
        self.routes = list(routes)
        self.warnings = list(warnings)
        self.seed = seed
        self.db_path = Path(db_path) if db_path is not None else None
        self.domain = domain
        self.ws_sessions: list[MockWSSession] = (
            load_ws_sessions_readonly(self.db_path, domain=self.domain)
            if self.db_path is not None
            else []
        )
        self._reload_lock = threading.Lock()
        self._db_sig = _db_signature(self.db_path) if self.db_path is not None else None
        self.bind_host = server_address[0]
        super().__init__(server_address, _MockRequestHandler)
        self.actual_port = int(self.server_address[1])

    def _maybe_reload(self) -> bool:
        """Reload routes and WS/SSE sessions from SQLite (read-only) if db or db-wal signature changed."""
        if self.db_path is None:
            return False
        sig = _db_signature(self.db_path)
        with self._reload_lock:
            if sig == self._db_sig:
                return False
            try:
                new_routes, new_warnings = load_mock_routes(
                    self.db_path,
                    domain=self.domain,
                )
                new_ws_sessions = load_ws_sessions_readonly(
                    self.db_path,
                    domain=self.domain,
                )
            except (sqlite3.Error, OSError, ValueError) as exc:
                if sys.stderr is not None:
                    print(
                        f"[MockServer] Canh bao: hot-reload that bai ({type(exc).__name__}: {exc}), giu nguyen route cu.",
                        file=sys.stderr,
                        flush=True,
                    )
                return False
            self.routes = new_routes
            self.warnings = new_warnings
            self.ws_sessions = new_ws_sessions
            self._db_sig = sig
            return True

    def get_routes(self) -> list[MockRoute]:
        with self._reload_lock:
            return list(self.routes)

    def get_ws_sessions(self) -> list[MockWSSession]:
        with self._reload_lock:
            return list(self.ws_sessions)

    def match_route(
        self,
        method: str,
        path: str,
        routes: list[MockRoute] | None = None,
    ) -> MockRoute | None:
        m = method.upper()
        active_routes = routes if routes is not None else self.get_routes()
        for route in active_routes:
            if route.method == m and route.regex.match(path):
                return route
        return None


class _MockRequestHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: MockHTTPServer

    def log_message(self, format: str, *args: Any) -> None:
        # Suppress default noisy stderr logging; keep mock server output clean.
        return

    def _send_json(
        self,
        status: int,
        payload: dict[str, Any] | list[Any] | Any,
        *,
        cors_headers: dict[str, str] | None = None,
        head_only: bool = False,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if cors_headers:
            for k, v in cors_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _send_html(
        self,
        status: int,
        html_text: str,
        *,
        cors_headers: dict[str, str] | None = None,
        head_only: bool = False,
    ) -> None:
        body = html_text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if cors_headers:
            for k, v in cors_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def _cors_headers_for_origin(self, origin: str | None) -> dict[str, str]:
        if not origin or not is_allowed_loopback_origin(origin):
            return {}
        return {
            "Access-Control-Allow-Origin": origin.strip(),
            "Vary": "Origin",
            "Access-Control-Allow-Methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS, HEAD",
            "Access-Control-Allow-Headers": "Content-Type, Accept, X-Requested-With",
        }

    def _check_host(self) -> bool:
        if not is_valid_loopback_host_header(self.headers.get("Host")):
            self._send_json(
                http.HTTPStatus.FORBIDDEN,
                {
                    "error": "Forbidden",
                    "message": 'Host header khong hop le (chi chap nhan loopback "127.0.0.1", "localhost", "[::1]").',
                },
            )
            return False
        return True

    def _drain_body(self) -> None:
        raw_len = self.headers.get("Content-Length")
        if not raw_len:
            return
        try:
            length = int(raw_len)
        except ValueError:
            return
        if 0 < length <= 1024 * 1024:
            self.rfile.read(length)

    def _handle_request(self, method: str) -> None:
        if not self._check_host():
            return

        origin = self.headers.get("Origin")
        cors = self._cors_headers_for_origin(origin)

        if method == "OPTIONS":
            if origin and not cors:
                self._send_json(
                    http.HTTPStatus.FORBIDDEN,
                    {
                        "error": "Forbidden",
                        "message": 'Origin khong duoc phep cho CORS (chi chap nhan "http://localhost:*" hoac "http://127.0.0.1:*").',
                    },
                )
                return
            self.send_response(http.HTTPStatus.NO_CONTENT)
            self.send_header("Content-Length", "0")
            for k, v in cors.items():
                self.send_header(k, v)
            self.end_headers()
            return

        self._drain_body()
        self.server._maybe_reload()
        routes = self.server.get_routes()
        parsed_url = urlsplit(self.path)
        req_path = parsed_url.path or "/"
        head_only = method == "HEAD"
        effective_method = "GET" if head_only else method

        ws_sessions = self.server.get_ws_sessions()

        if effective_method == "GET" and req_path == "/__mock/health":
            self._send_json(
                http.HTTPStatus.OK,
                {
                    "status": "ok",
                    "routes_loaded": len(routes),
                    "ws_sessions_loaded": len(ws_sessions),
                    "seed": self.server.seed,
                    "host": self.server.bind_host,
                    "port": self.server.actual_port,
                },
                cors_headers=cors,
                head_only=head_only,
            )
            return

        if effective_method == "GET" and req_path == "/__mock/ws-sessions":
            self._send_json(
                http.HTTPStatus.OK,
                {
                    "count": len(ws_sessions),
                    "sessions": [
                        {
                            "id": s.id,
                            "host": s.host,
                            "protocol": s.protocol,
                            "path": s.path,
                            "url_redacted": s.url_redacted,
                            "frame_count": s.frame_count,
                            "total_bytes": s.total_bytes,
                            "truncated": s.truncated,
                            "started_at": s.started_at,
                            "replay_url": (
                                f"/__mock/sse/{quote(s.id, safe='')}"
                                if s.protocol == "sse"
                                else f"ws://127.0.0.1:{DEFAULT_WS_REPLAY_PORT}/session/{quote(s.id, safe='')}"
                            ),
                        }
                        for s in ws_sessions
                    ],
                },
                cors_headers=cors,
                head_only=head_only,
            )
            return

        if effective_method == "GET" and req_path.startswith("/__mock/sse/"):
            session_id = unquote(req_path[len("/__mock/sse/"):].strip("/"))
            if not session_id or self.server.db_path is None:
                self._send_json(
                    http.HTTPStatus.NOT_FOUND,
                    {"error": "Not Found", "message": "SSE session khong ton tai."},
                    cors_headers=cors,
                    head_only=head_only,
                )
                return
            q = parse_qs(parsed_url.query)
            speed = 1.0
            if q.get("speed"):
                try:
                    sv = float(q["speed"][0])
                    if sv > 0 and sv != float("inf"):
                        speed = sv
                except ValueError:
                    pass
            loop_flag = False
            if q.get("loop"):
                loop_flag = q["loop"][0].strip().lower() in ("1", "true", "yes", "on")
            max_delay = DEFAULT_SSE_MAX_DELAY
            if q.get("max_delay"):
                try:
                    mv = float(q["max_delay"][0])
                    if mv == mv and mv != float("inf") and mv != float("-inf"):
                        max_delay = mv
                except ValueError:
                    pass
            sess, frames = load_sse_session_frames_readonly(
                self.server.db_path,
                session_id,
                domain=self.server.domain,
            )
            if sess is None:
                self._send_json(
                    http.HTTPStatus.NOT_FOUND,
                    {"error": "Not Found", "session_id": session_id},
                    cors_headers=cors,
                    head_only=head_only,
                )
                return
            self.send_response(http.HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Connection", "close")
            for k, v in cors.items():
                self.send_header(k, v)
            self.end_headers()
            self.close_connection = True
            if head_only:
                return
            all_zero = all(f["delta_ms"] <= 0 for f in frames)
            try:
                while True:
                    for fr in frames:
                        wait_sec = (fr["delta_ms"] / 1000.0) / speed
                        if max_delay > 0:
                            wait_sec = min(wait_sec, max_delay)
                        if wait_sec > 0:
                            time.sleep(wait_sec)
                        chunks: list[str] = []
                        ev_name = str(fr.get("event_name") or "").replace("\r", "").replace("\n", "")
                        if ev_name and ev_name != "message":
                            chunks.append(f"event: {ev_name}\n")
                        for line in str(fr["payload_text"]).splitlines() or [""]:
                            chunks.append(f"data: {line}\n")
                        chunks.append("\n")
                        self.wfile.write("".join(chunks).encode("utf-8"))
                        self.wfile.flush()
                    if not loop_flag or not frames:
                        break
                    if all_zero:
                        time.sleep(ZERO_DELAY_SSE_LOOP_GUARD_SEC)
            except (BrokenPipeError, ConnectionResetError, OSError):
                return
            return

        if effective_method == "GET" and req_path == "/__mock/routes":
            self._send_json(
                http.HTTPStatus.OK,
                {
                    "count": len(routes),
                    "routes": [
                        {
                            "method": r.method,
                            "domain": r.domain,
                            "path_template": r.path_template,
                            "status_code": r.status_code,
                        }
                        for r in routes
                    ],
                },
                cors_headers=cors,
                head_only=head_only,
            )
            return

        route = self.server.match_route(effective_method, req_path, routes=routes)
        if route is None:
            if effective_method == "GET" and req_path == "/":
                accept = (self.headers.get("Accept") or "").lower()
                if "text/html" in accept:
                    q = parse_qs(parsed_url.query)
                    active_domain = (q.get("domain") or [""])[0].strip() or None
                    page = _render_index_html(
                        routes,
                        seed=self.server.seed,
                        active_domain=active_domain,
                        ws_sessions=ws_sessions,
                    )
                    self._send_html(
                        http.HTTPStatus.OK,
                        page,
                        cors_headers=cors,
                        head_only=head_only,
                    )
                    return
                self._send_json(
                    http.HTTPStatus.OK,
                    {
                        "status": "ok",
                        "version": VERSION,
                        "routes_url": "/__mock/routes",
                        "health_url": "/__mock/health",
                        "count": len(routes),
                    },
                    cors_headers=cors,
                    head_only=head_only,
                )
                return
            self._send_json(
                http.HTTPStatus.NOT_FOUND,
                {
                    "error": "Not Found",
                    "method": effective_method,
                    "path": req_path,
                },
                cors_headers=cors,
                head_only=head_only,
            )
            return

        rng = make_request_rng(self.server.seed, route.method, route.path_template)
        mock_payload = generate_mock_value(route.schema, rng)
        self._send_json(
            route.status_code,
            mock_payload,
            cors_headers=cors,
            head_only=head_only,
        )

    def do_GET(self) -> None:
        self._handle_request("GET")

    def do_POST(self) -> None:
        self._handle_request("POST")

    def do_PUT(self) -> None:
        self._handle_request("PUT")

    def do_PATCH(self) -> None:
        self._handle_request("PATCH")

    def do_DELETE(self) -> None:
        self._handle_request("DELETE")

    def do_OPTIONS(self) -> None:
        self._handle_request("OPTIONS")

    def do_HEAD(self) -> None:
        self._handle_request("HEAD")


def create_mock_server(
    db_path: str | Path,
    *,
    host: str = DEFAULT_MOCK_HOST,
    port: int = DEFAULT_MOCK_PORT,
    seed: int = DEFAULT_MOCK_SEED,
    domain: str | None = None,
) -> MockHTTPServer:
    """Create a configured loopback-only MockHTTPServer."""
    bind_host = validate_bind_host(host)
    routes, warnings = load_mock_routes(db_path, domain=domain)
    return MockHTTPServer(
        (bind_host, int(port)),
        routes,
        warnings,
        seed=seed,
        db_path=db_path,
        domain=domain,
    )


def run_mock_server(
    db_path: str | Path,
    *,
    host: str = DEFAULT_MOCK_HOST,
    port: int = DEFAULT_MOCK_PORT,
    seed: int = DEFAULT_MOCK_SEED,
    domain: str | None = None,
) -> int:
    """Start the offline Auto-Mock HTTP server and block until Ctrl+C."""
    server = create_mock_server(
        db_path,
        host=host,
        port=port,
        seed=seed,
        domain=domain,
    )
    if sys.stderr is not None:
        for warn in server.warnings:
            print(f"[MockServer] {warn}", file=sys.stderr, flush=True)
        print(
            f"[MockServer] Dang lang nghe tai http://{server.bind_host}:{server.actual_port} "
            f"({len(server.routes)} route, seed={server.seed}, Ctrl+C de dung)",
            file=sys.stderr,
            flush=True,
        )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0
