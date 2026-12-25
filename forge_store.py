"""Shared SQLite persistence and lossless serialization for sniffer_core v3 state.

Imports sniffer_core directly without modifying or duplicating its algorithms.
Losslessly serializes S (including map_n, map_val, keykind), DriftMonitor,
PII-safe skeletons, unreplayable flags, and drift history in SQLite (forge.db).
"""

from __future__ import annotations

from contextlib import contextmanager
import base64
import binascii
import hashlib
import json
import os
import re
import secrets
import sqlite3
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from sniffer_core import DriftMonitor, S, kind, optional, to_json_schema

DEFAULT_DB_PATH = "forge.db"

MAX_WS_FRAME_BYTES = 64 * 1024          # 64 KiB per frame
MAX_WS_FRAMES_PER_SESSION = 500         # 500 frames per session
MAX_WS_SESSION_BYTES = 2 * 1024 * 1024  # 2 MiB per session
MAX_WS_SESSIONS_PER_HOST = 20           # ring-buffer cap per host

_SENSITIVE_HEADER_EXACT = frozenset({
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-token",
    "x-secret-key",
    "api-key",
    "apikey",
})

_SENSITIVE_KEY_RX = re.compile(
    r"(?<![a-z])(auth|authorization|token|access[-_]?token|refresh[-_]?token|id[-_]?token|cookie|secret|session|session[-_]?id|passwd|password|credential|api[-_]?key|csrf|xsrf|sig|signature|jwt|bearer|otp|pin|private[-_]?key)(?![a-z])",
    re.I,
)

_PII_KEY_RX = re.compile(
    r"(email|phone|mobile|full[-_]?name|first[-_]?name|last[-_]?name|user[-_]?name|address|ssn|passport|iban|card[-_]?number|cvv|dob|birth|national[-_]?id|tax[-_]?id)",
    re.I,
)

_SENSITIVE_HOST_SUFFIXES = (
    # AI platforms
    "claude.ai", "chatgpt.com", "openai.com", "gemini.google.com", "aistudio.google.com",
    "perplexity.ai", "grok.com",
    # Auth / Identity / Email / Cloud / Dev
    "accounts.google.com", "mail.google.com", "myaccount.google.com", "drive.google.com",
    "console.cloud.google.com", "login.live.com", "login.microsoftonline.com",
    "outlook.live.com", "outlook.office.com", "outlook.office365.com",
    "appleid.apple.com", "icloud.com", "github.com", "gitlab.com",
    "aws.amazon.com", "console.aws.amazon.com", "portal.azure.com",
    "okta.com", "auth0.com", "1password.com", "bitwarden.com",
    # Payments / Crypto / Banking
    "paypal.com", "stripe.com", "wise.com", "binance.com", "coinbase.com", "okx.com", "bybit.com",
    "momo.vn", "zalopay.vn", "vnpay.vn", "vietcombank.com.vn", "techcombank.com",
    "mbbank.com.vn", "acb.com.vn", "tpb.vn", "vpbank.com.vn", "bidv.com.vn", "vietinbank.vn",
)

_SENSITIVE_HOST_LABEL_RX = re.compile(
    r"(^|[.-])(bank|banking|ebank|ibanking|wallet|checkout|auth|sso|oauth|login|signin|pay)([.-]|$)",
    re.I,
)

_PRIVATE_IP_RX = re.compile(
    r"^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|169\.254\.|0\.0\.0\.0|::1$|fc[0-9a-f]{2}:|fd[0-9a-f]{2}:|fe80:)",
    re.I,
)

_MAX_DEPTH = 32

_WS_PLAIN_SECRET_PATTERNS = (
    # JSON-ish / dict-ish quoted pairs in non-JSON frames (e.g. Socket.IO "42[...]" or STOMP)
    re.compile(
        r"""(["']?(?:authorization|proxy-authorization|set-cookie|cookie|token|access[-_]?token|refresh[-_]?token|id[-_]?token|auth|api[-_]?key|apikey|secret|session[-_]?id|session|password|passwd|jwt|bearer|csrf|xsrf|sig|signature)["']?\s*[:=]\s*)(["'])(.*?)\2""",
        re.IGNORECASE,
    ),
    # Unquoted key=value or key: value pairs
    re.compile(
        r"""(\b(?:authorization|proxy-authorization|set-cookie|cookie|token|access[-_]?token|refresh[-_]?token|id[-_]?token|auth|api[-_]?key|apikey|secret|session[-_]?id|password|passwd|jwt|csrf|xsrf|sig|signature)\s*[:=]\s*)([^\s\r\n,&;"'}\]]+)""",
        re.IGNORECASE,
    ),
)


def is_loopback_or_private_host(host: str) -> bool:
    """Return True for empty, loopback, .local/.internal, or private LAN IP hosts."""
    h = (host or "").strip().lower()
    if h.startswith("["):
        h = h[1:].split("]", 1)[0]
    else:
        if h.count(":") == 1:
            h = h.split(":", 1)[0]
    if not h:
        return True
    if h == "localhost" or h.endswith((".localhost", ".local", ".internal")):
        return True
    if _PRIVATE_IP_RX.match(h):
        return True
    return False


def is_sensitive_host(host: str) -> bool:
    """Server-side defense-in-depth blocklist for AI, Auth, Cloud, Banking, loopback, and LAN hosts."""
    if is_loopback_or_private_host(host):
        return True
    h = (host or "").strip().lower()
    if h.startswith("["):
        h = h[1:].split("]", 1)[0]
    else:
        if h.count(":") == 1:
            h = h.split(":", 1)[0]
    for suffix in _SENSITIVE_HOST_SUFFIXES:
        if h == suffix or h.endswith("." + suffix):
            return True
    if _SENSITIVE_HOST_LABEL_RX.search(h):
        return True
    return False


def is_host_blocked(host: str, *, user_unlocked: bool = False) -> bool:
    """Check host safety honoring temporary per-session unlock ONLY for non-loopback/non-LAN domains."""
    if is_loopback_or_private_host(host):
        return True
    if user_unlocked is True:
        return False
    return is_sensitive_host(host)


def scrub_sensitive_payload(obj: Any, _depth: int = 0) -> Any:
    """Recursively redact values under secret/PII keys while preserving JSON structure/types."""
    if _depth >= _MAX_DEPTH:
        return None
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if _SENSITIVE_KEY_RX.search(ks) or _PII_KEY_RX.search(ks):
                if isinstance(v, str):
                    out[ks] = ""
                elif isinstance(v, bool):
                    out[ks] = False
                elif isinstance(v, (int, float)):
                    out[ks] = 0
                elif isinstance(v, list):
                    out[ks] = []
                elif isinstance(v, dict):
                    out[ks] = {}
                else:
                    out[ks] = None
            else:
                out[ks] = scrub_sensitive_payload(v, _depth + 1)
        return out
    if isinstance(obj, list):
        return [scrub_sensitive_payload(x, _depth + 1) for x in obj[:100]]
    return obj


def mask_sample_path(clean_path: str, path_template: str) -> str:
    """Mask dynamic path segments so raw user IDs or tokens are never stored in sample_paths."""
    base_tpl = path_template.split("#", 1)[0]
    tpl_segs = [s for s in base_tpl.split("/") if s]
    raw_segs = [s for s in (clean_path or "/").split("/") if s]
    if len(tpl_segs) != len(raw_segs):
        return base_tpl or "/"
    masked = [
        ts if (ts.startswith("{") and ts.endswith("}")) else rs
        for ts, rs in zip(tpl_segs, raw_segs)
    ]
    return "/" + "/".join(masked)

_SAFE_HEADER_ALLOW = frozenset({
    "accept",
    "accept-language",
    "content-type",
    "x-requested-with",
})


def strip_sensitive_headers(headers: dict[str, Any] | list[dict[str, Any]] | None) -> dict[str, str]:
    """Return a sanitized dict of non-sensitive request headers."""
    if not headers:
        return {}
    items: list[tuple[str, str]] = []
    if isinstance(headers, list):
        for entry in headers:
            if isinstance(entry, dict) and "name" in entry:
                items.append((str(entry["name"]), str(entry.get("value", ""))))
    elif isinstance(headers, dict):
        items = [(str(k), str(v)) for k, v in headers.items()]

    clean: dict[str, str] = {}
    for k, v in items:
        kl = k.strip().lower()
        if not kl or kl.startswith(":"):
            continue
        if kl in _SENSITIVE_HEADER_EXACT or _SENSITIVE_KEY_RX.search(kl):
            continue
        if kl in _SAFE_HEADER_ALLOW:
            clean[kl] = v[:256]
    return clean


def strip_sensitive_query(query: dict[str, Any] | None) -> dict[str, Any]:
    """Remove secret-looking query parameters before schema learning."""
    if not query:
        return {}
    return {
        str(k): v
        for k, v in query.items()
        if not _SENSITIVE_KEY_RX.search(str(k))
    }


def redact_ws_url(url: str) -> str:
    """Redact sensitive query parameters and strip fragment from a WS/SSE URL."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    try:
        parts = urlsplit(raw)
    except ValueError:
        return ""
    if not parts.query:
        return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", "", ""))
    pairs = parse_qsl(parts.query, keep_blank_values=True)
    redacted = [
        (k, "REDACTED" if _SENSITIVE_KEY_RX.search(k) else v)
        for k, v in pairs
    ]
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(redacted, doseq=True), ""))


def _redact_plain_ws_text(text: str) -> str:
    """Scrub inline secret key=value / key:value fragments inside non-JSON text frames."""
    out = _WS_PLAIN_SECRET_PATTERNS[0].sub(r"\1\2REDACTED\2", text)
    out = _WS_PLAIN_SECRET_PATTERNS[1].sub(r"\1REDACTED", out)
    return out


def scrub_ws_frame_payload(payload_text: str, is_json: bool = False) -> tuple[str, bool]:
    """Scrub sensitive keys from a WS/SSE text frame. Returns (scrubbed_text, is_json)."""
    stripped = payload_text.lstrip()
    if is_json or (stripped and stripped[0] in ("{", "[")):
        try:
            parsed = json.loads(payload_text)
        except (json.JSONDecodeError, TypeError, ValueError):
            pass
        else:
            scrubbed = scrub_sensitive_payload(parsed)
            return json.dumps(scrubbed, ensure_ascii=False, separators=(",", ":")), True
    return _redact_plain_ws_text(payload_text), False


def make_endpoint_id(host: str, method: str, path_template: str) -> str:
    """Deterministic short ID for an endpoint."""
    raw = f"{host.lower()}|{method.upper()}|{path_template}".encode("utf-8")
    return hashlib.sha1(raw).hexdigest()[:12]


# ================= LOSSLESS SERIALIZATION FOR sniffer_core v3 =================

def serialize_S(s: S | None, _depth: int = 0) -> dict[str, Any] | None:
    if s is None or _depth >= _MAX_DEPTH:
        return None
    out: dict[str, Any] = {
        "n": s.n,
        "types": dict(s.types),
        "fields": {
            k: child
            for k, v in s.fields.items()
            if (child := serialize_S(v, _depth + 1)) is not None
        },
        "elem": serialize_S(s.elem, _depth + 1),
        "empty": s.empty,
        "fmt": dict(s.fmt),
        "vals": sorted(s.vals),
        "map_n": int(getattr(s, "map_n", 0)),
        "map_val": serialize_S(getattr(s, "map_val", None), _depth + 1),
        "keykind": dict(getattr(s, "keykind", {})),
    }
    return out


def deserialize_S(data: dict[str, Any] | None, _depth: int = 0) -> S | None:
    if not data or _depth >= _MAX_DEPTH:
        return None
    s = S()
    s.n = int(data.get("n", 0))
    s.types = Counter({str(k): int(v) for k, v in data.get("types", {}).items()})
    s.fields = {
        str(k): child
        for k, v in data.get("fields", {}).items()
        if v is not None and (child := deserialize_S(v, _depth + 1)) is not None
    }
    s.elem = deserialize_S(data.get("elem"), _depth + 1)
    s.empty = int(data.get("empty", 0))
    s.fmt = Counter({str(k): int(v) for k, v in data.get("fmt", {}).items()})
    s.vals = set(data.get("vals", []))
    if hasattr(s, "map_n"):
        s.map_n = int(data.get("map_n", 0))
    if hasattr(s, "map_val"):
        s.map_val = deserialize_S(data.get("map_val"), _depth + 1)
    if hasattr(s, "keykind"):
        s.keykind = Counter({str(k): int(v) for k, v in data.get("keykind", {}).items()})
    return s


def merge_S(dst: S, src: S) -> S:
    """Merge accumulator src into dst in-place while preserving sniffer_core v3 invariants."""
    dst.n += src.n
    dst.types.update(src.types)
    dst.empty += src.empty
    dst.fmt.update(src.fmt)
    if len(dst.vals) <= 12:
        for v in src.vals:
            if len(dst.vals) <= 12:
                dst.vals.add(v)
            else:
                break
    for k, child in src.fields.items():
        if k in dst.fields:
            merge_S(dst.fields[k], child)
        else:
            dst.fields[k] = deserialize_S(serialize_S(child))
    if src.elem is not None:
        if dst.elem is None:
            dst.elem = deserialize_S(serialize_S(src.elem))
        else:
            merge_S(dst.elem, src.elem)
    if hasattr(dst, "map_n") and hasattr(src, "map_n"):
        dst.map_n += src.map_n
    if hasattr(dst, "keykind") and hasattr(src, "keykind"):
        dst.keykind.update(src.keykind)
    src_mv = getattr(src, "map_val", None)
    if src_mv is not None and hasattr(dst, "map_val"):
        if dst.map_val is None:
            dst.map_val = deserialize_S(serialize_S(src_mv))
        else:
            merge_S(dst.map_val, src_mv)
    return dst


def serialize_drift(m: DriftMonitor | None) -> dict[str, Any]:
    if m is None:
        m = DriftMonitor()
    return {
        "a": m.a,
        "ewma": m.ewma,
        "recent": [bool(x) for x in m.recent],
    }


def deserialize_drift(data: dict[str, Any] | None) -> DriftMonitor:
    if not data:
        return DriftMonitor()
    m = DriftMonitor(alpha=float(data.get("a", 0.3)))
    m.ewma = float(data.get("ewma", 0.0))
    m.recent = [bool(x) for x in data.get("recent", [])][-5:]
    return m


def export_json_schema(s: S | None) -> dict[str, Any] | None:
    """Delegate directly to sniffer_core.to_json_schema(s)."""
    if s is None or s.n == 0:
        return None
    return to_json_schema(s)


def summarize_S(s: S | None, max_depth: int = 4) -> Any:
    """Human- and LLM-readable compact summary of an S accumulator (zero PII)."""
    if s is None or s.n == 0:
        return "unknown"
    ts, nullable = kind(s)
    if max_depth <= 0:
        t_label = "|".join(sorted(ts)) or "null"
        return f"{t_label}?" if nullable else t_label

    if ts == {"obj"}:
        map_n = int(getattr(s, "map_n", 0))
        mv = getattr(s, "map_val", None)
        if mv is not None and map_n * 2 > s.types["obj"]:
            return {"<key>": summarize_S(mv, max_depth - 1)}
        out: dict[str, Any] = {}
        for k, child in sorted(s.fields.items()):
            opt_flag = "?" if optional(s, k) else ""
            out[f"{k}{opt_flag}"] = summarize_S(child, max_depth - 1)
        return {"_nullable": True, "fields": out} if nullable else out

    if ts == {"arr"}:
        elem_desc = summarize_S(s.elem, max_depth - 1) if s.elem else "unknown"
        return [elem_desc]

    if ts == {"str"}:
        fmt_label = "str"
        if s.fmt:
            top, c = s.fmt.most_common(1)[0]
            tot = sum(s.fmt.values())
            if top != "plain" and tot > 0 and c / tot >= 0.95:
                fmt_label = f"str:{top}"
        if len(s.vals) <= 8 and s.types["str"] >= 10:
            fmt_label += f" enum({len(s.vals)})"
        return f"{fmt_label}|null" if nullable else fmt_label

    t_label = "|".join(sorted(ts)) or "null"
    return f"{t_label}|null" if nullable else t_label


# ================= DATA MODEL & SQLITE STORE =================

@dataclass
class EndpointRecord:
    id: str
    host: str
    method: str
    path_template: str
    sample_paths: list[str]
    req_headers: dict[str, str]
    query_schema: S | None
    req_body_schema: S | None
    res_schema: S | None
    res_skeleton: Any
    status_codes: list[int]
    hit_count: int
    unreplayable: bool
    drift_monitor: DriftMonitor
    drift_status: str
    last_drift_score: float
    first_seen: float
    last_seen: float

    def path_params(self) -> list[str]:
        base_path = self.path_template.split("#", 1)[0]
        return re.findall(r"\{([a-zA-Z0-9_]+)\}", base_path)


@dataclass
class WSSessionRecord:
    id: str
    host: str
    protocol: str
    url_redacted: str
    path: str
    subprotocol: str
    frame_count: int
    total_bytes: int
    truncated: bool
    close_code: int | None
    started_at: float
    ended_at: float | None


@dataclass
class WSFrameRecord:
    id: int
    session_id: str
    seq: int
    direction: str
    delta_ms: int
    event_name: str
    is_json: bool
    payload_text: str
    payload_bytes: int
    ts: float
    is_binary: bool = False


class ForgeStore:
    """Thread-safe / single-process SQLite storage for compiled API schemas."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _connect(self):
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS endpoints (
                    id TEXT PRIMARY KEY,
                    host TEXT NOT NULL,
                    method TEXT NOT NULL,
                    path_template TEXT NOT NULL,
                    sample_paths_json TEXT NOT NULL DEFAULT '[]',
                    req_headers_json TEXT NOT NULL DEFAULT '{}',
                    query_schema_json TEXT,
                    req_body_schema_json TEXT,
                    res_schema_json TEXT,
                    res_skeleton_json TEXT,
                    status_codes_json TEXT NOT NULL DEFAULT '[]',
                    hit_count INTEGER NOT NULL DEFAULT 0,
                    unreplayable INTEGER NOT NULL DEFAULT 0,
                    drift_state_json TEXT NOT NULL,
                    drift_status TEXT NOT NULL DEFAULT 'OK',
                    last_drift_score REAL NOT NULL DEFAULT 0.0,
                    first_seen REAL NOT NULL,
                    last_seen REAL NOT NULL,
                    UNIQUE(host, method, path_template)
                );

                CREATE INDEX IF NOT EXISTS idx_endpoints_host_method
                    ON endpoints(host, method);

                CREATE TABLE IF NOT EXISTS drift_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    endpoint_id TEXT NOT NULL,
                    ts REAL NOT NULL,
                    http_status INTEGER,
                    drift_score REAL NOT NULL,
                    drift_status TEXT NOT NULL,
                    violations_json TEXT NOT NULL DEFAULT '[]',
                    note TEXT NOT NULL DEFAULT '',
                    FOREIGN KEY(endpoint_id) REFERENCES endpoints(id)
                );

                CREATE INDEX IF NOT EXISTS idx_drift_events_ep
                    ON drift_events(endpoint_id, ts DESC);

                CREATE TABLE IF NOT EXISTS ws_sessions (
                    id TEXT PRIMARY KEY,
                    host TEXT NOT NULL,
                    protocol TEXT NOT NULL DEFAULT 'ws',
                    url_redacted TEXT NOT NULL,
                    path TEXT NOT NULL,
                    subprotocol TEXT NOT NULL DEFAULT '',
                    frame_count INTEGER NOT NULL DEFAULT 0,
                    total_bytes INTEGER NOT NULL DEFAULT 0,
                    truncated INTEGER NOT NULL DEFAULT 0,
                    close_code INTEGER,
                    started_at REAL NOT NULL,
                    ended_at REAL
                );

                CREATE INDEX IF NOT EXISTS idx_ws_sessions_host_started
                    ON ws_sessions(host, started_at DESC);

                CREATE TABLE IF NOT EXISTS ws_frames (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    direction TEXT NOT NULL,
                    delta_ms INTEGER NOT NULL DEFAULT 0,
                    event_name TEXT NOT NULL DEFAULT '',
                    is_json INTEGER NOT NULL DEFAULT 0,
                    is_binary INTEGER NOT NULL DEFAULT 0,
                    payload_text TEXT NOT NULL,
                    payload_bytes INTEGER NOT NULL DEFAULT 0,
                    ts REAL NOT NULL,
                    FOREIGN KEY(session_id) REFERENCES ws_sessions(id) ON DELETE CASCADE,
                    UNIQUE(session_id, seq)
                );

                CREATE INDEX IF NOT EXISTS idx_ws_frames_session_seq
                    ON ws_frames(session_id, seq ASC);
                """
            )
            cols = {
                r["name"]
                for r in conn.execute("PRAGMA table_info(endpoints)").fetchall()
            }
            if "unreplayable" not in cols:
                conn.execute(
                    "ALTER TABLE endpoints ADD COLUMN unreplayable INTEGER NOT NULL DEFAULT 0"
                )
            ws_frame_cols = {
                r["name"]
                for r in conn.execute("PRAGMA table_info(ws_frames)").fetchall()
            }
            if "is_binary" not in ws_frame_cols:
                conn.execute(
                    "ALTER TABLE ws_frames ADD COLUMN is_binary INTEGER NOT NULL DEFAULT 0"
                )

    def get_or_create_pairing_token(self, override: str | None = None) -> str:
        """Return pairing token from override/env or persistent SQLite meta."""
        if override:
            return override
        env_tok = os.environ.get("FORGE_PAIRING_TOKEN", "").strip()
        if env_tok:
            return env_tok
        with self._connect() as conn:
            tok = secrets.token_urlsafe(32)
            conn.execute(
                "INSERT OR IGNORE INTO meta(key, value) VALUES('pairing_token', ?)",
                (tok,),
            )
            row = conn.execute(
                "SELECT value FROM meta WHERE key = 'pairing_token'"
            ).fetchone()
            return str(row["value"]) if row else tok

    def _row_to_record(self, row: sqlite3.Row) -> EndpointRecord:
        return EndpointRecord(
            id=row["id"],
            host=row["host"],
            method=row["method"],
            path_template=row["path_template"],
            sample_paths=json.loads(row["sample_paths_json"] or "[]"),
            req_headers=json.loads(row["req_headers_json"] or "{}"),
            query_schema=deserialize_S(
                json.loads(row["query_schema_json"]) if row["query_schema_json"] else None
            ),
            req_body_schema=deserialize_S(
                json.loads(row["req_body_schema_json"]) if row["req_body_schema_json"] else None
            ),
            res_schema=deserialize_S(
                json.loads(row["res_schema_json"]) if row["res_schema_json"] else None
            ),
            res_skeleton=json.loads(row["res_skeleton_json"]) if row["res_skeleton_json"] else None,
            status_codes=json.loads(row["status_codes_json"] or "[]"),
            hit_count=int(row["hit_count"]),
            unreplayable=bool(row["unreplayable"]),
            drift_monitor=deserialize_drift(json.loads(row["drift_state_json"])),
            drift_status=row["drift_status"],
            last_drift_score=float(row["last_drift_score"]),
            first_seen=float(row["first_seen"]),
            last_seen=float(row["last_seen"]),
        )

    def upsert_endpoint(
        self,
        *,
        host: str,
        method: str,
        path_template: str,
        sample_paths: list[str] | None = None,
        req_headers: dict[str, str] | None = None,
        query_schema: S | None = None,
        req_body_schema: S | None = None,
        res_schema: S | None = None,
        res_skeleton: Any = None,
        status_codes: list[int] | None = None,
        hits: int = 1,
        unreplayable: bool = False,
        drift_monitor: DriftMonitor | None = None,
        drift_status: str | None = None,
        last_drift_score: float | None = None,
        merge_existing: bool = True,
    ) -> EndpointRecord:
        host = host.lower().strip()
        method = method.upper().strip()
        ep_id = make_endpoint_id(host, method, path_template)
        now = time.time()

        existing = self.get_endpoint(ep_id)
        if existing and merge_existing:
            merged_samples = list(dict.fromkeys((existing.sample_paths + (sample_paths or []))))[:5]
            merged_headers = dict(existing.req_headers)
            if req_headers:
                merged_headers.update(strip_sensitive_headers(req_headers))

            q_acc = existing.query_schema
            if query_schema is not None:
                q_acc = merge_S(q_acc, query_schema) if q_acc is not None else query_schema

            rb_acc = existing.req_body_schema
            if req_body_schema is not None:
                rb_acc = merge_S(rb_acc, req_body_schema) if rb_acc is not None else req_body_schema

            rs_acc = existing.res_schema
            if res_schema is not None:
                rs_acc = merge_S(rs_acc, res_schema) if rs_acc is not None else res_schema

            merged_codes = sorted(set(existing.status_codes) | set(status_codes or []))
            dm = drift_monitor if drift_monitor is not None else existing.drift_monitor
            d_status = drift_status if drift_status is not None else existing.drift_status
            d_score = last_drift_score if last_drift_score is not None else existing.last_drift_score
            skel = res_skeleton if res_skeleton is not None else existing.res_skeleton
            total_hits = existing.hit_count + hits
            is_unreplayable = existing.unreplayable or bool(unreplayable)
            first_seen = existing.first_seen
        else:
            merged_samples = list(dict.fromkeys(sample_paths or []))[:5]
            merged_headers = strip_sensitive_headers(req_headers or {})
            q_acc = query_schema
            rb_acc = req_body_schema
            rs_acc = res_schema
            merged_codes = sorted(set(status_codes or []))
            dm = drift_monitor if drift_monitor is not None else DriftMonitor()
            d_status = drift_status or "OK"
            d_score = float(last_drift_score or 0.0)
            skel = res_skeleton
            total_hits = hits
            is_unreplayable = bool(unreplayable)
            first_seen = now

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO endpoints (
                    id, host, method, path_template, sample_paths_json, req_headers_json,
                    query_schema_json, req_body_schema_json, res_schema_json, res_skeleton_json,
                    status_codes_json, hit_count, unreplayable, drift_state_json, drift_status,
                    last_drift_score, first_seen, last_seen
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    sample_paths_json=excluded.sample_paths_json,
                    req_headers_json=excluded.req_headers_json,
                    query_schema_json=excluded.query_schema_json,
                    req_body_schema_json=excluded.req_body_schema_json,
                    res_schema_json=excluded.res_schema_json,
                    res_skeleton_json=excluded.res_skeleton_json,
                    status_codes_json=excluded.status_codes_json,
                    hit_count=excluded.hit_count,
                    unreplayable=excluded.unreplayable,
                    drift_state_json=excluded.drift_state_json,
                    drift_status=excluded.drift_status,
                    last_drift_score=excluded.last_drift_score,
                    last_seen=excluded.last_seen
                """,
                (
                    ep_id,
                    host,
                    method,
                    path_template,
                    json.dumps(merged_samples),
                    json.dumps(merged_headers),
                    json.dumps(serialize_S(q_acc)) if q_acc else None,
                    json.dumps(serialize_S(rb_acc)) if rb_acc else None,
                    json.dumps(serialize_S(rs_acc)) if rs_acc else None,
                    json.dumps(skel) if skel is not None else None,
                    json.dumps(merged_codes),
                    total_hits,
                    1 if is_unreplayable else 0,
                    json.dumps(serialize_drift(dm)),
                    d_status,
                    d_score,
                    first_seen,
                    now,
                ),
            )
        rec = self.get_endpoint(ep_id)
        assert rec is not None
        return rec

    def get_endpoint(self, endpoint_id: str) -> EndpointRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM endpoints WHERE id = ?", (endpoint_id,)
            ).fetchone()
            return self._row_to_record(row) if row else None

    def list_endpoints(
        self,
        *,
        host: str | None = None,
        method: str | None = None,
        search: str | None = None,
        limit: int = 100,
    ) -> list[EndpointRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        def _esc_like(val: str) -> str:
            return val.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

        if host:
            clauses.append("host LIKE ? ESCAPE '\\'")
            params.append(f"%{_esc_like(host.lower())}%")
        if method:
            clauses.append("method = ?")
            params.append(method.upper())
        if search:
            esc = _esc_like(search)
            clauses.append("(path_template LIKE ? ESCAPE '\\' OR host LIKE ? ESCAPE '\\')")
            params.extend([f"%{esc}%", f"%{esc}%"])
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM endpoints {where} ORDER BY hit_count DESC, last_seen DESC LIMIT ?"
        params.append(int(limit))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_record(r) for r in rows]

    def list_hosts(self) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT DISTINCT host FROM endpoints ORDER BY host ASC"
            ).fetchall()
            return [str(r["host"]) for r in rows]

    def record_drift_event(
        self,
        *,
        endpoint_id: str,
        http_status: int | None,
        drift_score: float,
        drift_status: str,
        violations: list[Any],
        drift_monitor: DriftMonitor,
        note: str = "",
    ) -> None:
        now = time.time()
        with self._connect() as conn:
            if float(drift_score) > 0.0 or drift_status != "OK":
                conn.execute(
                    """
                    INSERT INTO drift_events (
                        endpoint_id, ts, http_status, drift_score, drift_status, violations_json, note
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        endpoint_id,
                        now,
                        http_status,
                        float(drift_score),
                        drift_status,
                        json.dumps(violations),
                        note,
                    ),
                )
            conn.execute(
                """
                UPDATE endpoints
                SET drift_state_json = ?, drift_status = ?, last_drift_score = ?, last_seen = ?
                WHERE id = ?
                """,
                (
                    json.dumps(serialize_drift(drift_monitor)),
                    drift_status,
                    float(drift_score),
                    now,
                    endpoint_id,
                ),
            )

    def get_drift_history(self, endpoint_id: str, limit: int = 10) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT ts, http_status, drift_score, drift_status, violations_json, note
                FROM drift_events
                WHERE endpoint_id = ?
                ORDER BY ts DESC
                LIMIT ?
                """,
                (endpoint_id, int(limit)),
            ).fetchall()
            return [
                {
                    "ts": float(r["ts"]),
                    "http_status": r["http_status"],
                    "drift_score": float(r["drift_score"]),
                    "drift_status": r["drift_status"],
                    "violations": json.loads(r["violations_json"] or "[]"),
                    "note": r["note"],
                }
                for r in rows
            ]

    def reset_endpoint_schema(self, endpoint_id: str) -> bool:
        """Reset compiled response schema and DriftMonitor so the endpoint can re-baseline cleanly."""
        now = time.time()
        fresh_dm = json.dumps(serialize_drift(DriftMonitor()))
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE endpoints
                SET res_schema_json = NULL,
                    res_skeleton_json = NULL,
                    drift_state_json = ?,
                    drift_status = 'OK',
                    last_drift_score = 0.0,
                    unreplayable = 0,
                    last_seen = ?
                WHERE id = ?
                """,
                (fresh_dm, now, endpoint_id),
            )
            return cur.rowcount > 0

    @staticmethod
    def _row_to_ws_session(row: sqlite3.Row) -> WSSessionRecord:
        return WSSessionRecord(
            id=str(row["id"]),
            host=str(row["host"]),
            protocol=str(row["protocol"]),
            url_redacted=str(row["url_redacted"]),
            path=str(row["path"]),
            subprotocol=str(row["subprotocol"] or ""),
            frame_count=int(row["frame_count"] or 0),
            total_bytes=int(row["total_bytes"] or 0),
            truncated=bool(row["truncated"]),
            close_code=int(row["close_code"]) if row["close_code"] is not None else None,
            started_at=float(row["started_at"]),
            ended_at=float(row["ended_at"]) if row["ended_at"] is not None else None,
        )

    @staticmethod
    def _row_to_ws_frame(row: sqlite3.Row) -> WSFrameRecord:
        keys = row.keys()
        return WSFrameRecord(
            id=int(row["id"]),
            session_id=str(row["session_id"]),
            seq=int(row["seq"]),
            direction=str(row["direction"]),
            delta_ms=int(row["delta_ms"] or 0),
            event_name=str(row["event_name"] or ""),
            is_json=bool(row["is_json"]),
            payload_text=str(row["payload_text"]),
            payload_bytes=int(row["payload_bytes"] or 0),
            ts=float(row["ts"]),
            is_binary=bool(row["is_binary"]) if "is_binary" in keys else False,
        )

    @staticmethod
    def _delete_ws_sessions_tx(conn: sqlite3.Connection, session_ids: list[str]) -> tuple[int, int]:
        """Explicitly delete ws_frames before ws_sessions in chunks of 500 (no FK pragma reliance)."""
        if not session_ids:
            return 0, 0
        frames_deleted = 0
        sessions_deleted = 0
        chunk_size = 500
        for i in range(0, len(session_ids), chunk_size):
            chunk = session_ids[i : i + chunk_size]
            placeholders = ",".join("?" for _ in chunk)
            cur_f = conn.execute(
                f"DELETE FROM ws_frames WHERE session_id IN ({placeholders})",
                chunk,
            )
            frames_deleted += max(0, int(cur_f.rowcount))
            cur_s = conn.execute(
                f"DELETE FROM ws_sessions WHERE id IN ({placeholders})",
                chunk,
            )
            sessions_deleted += max(0, int(cur_s.rowcount))
        return sessions_deleted, frames_deleted

    def _open_ws_session_tx(
        self,
        conn: sqlite3.Connection,
        *,
        session_id: str,
        host: str,
        protocol: str,
        url: str,
        path: str,
        subprotocol: str = "",
        started_at: float | None = None,
        user_unlocked: bool = False,
    ) -> None:
        sid = str(session_id or "").strip()
        if not sid:
            raise ValueError("session_id khong hop le.")
        norm_host = (host or "").strip().lower().rstrip(".")
        if not norm_host or is_host_blocked(norm_host, user_unlocked=(user_unlocked is True)):
            raise ValueError(f"Tu choi ghi phien WS/SSE toi host nhay cam hoac loopback: '{norm_host}'.")
        norm_proto = str(protocol or "ws").strip().lower()
        if norm_proto not in ("ws", "wss", "sse"):
            norm_proto = "ws"
        norm_path = str(path or "/").strip() or "/"
        if not norm_path.startswith("/"):
            norm_path = "/" + norm_path
        url_redacted = redact_ws_url(url)
        try:
            ts_start = float(started_at) if started_at is not None else time.time()
        except (TypeError, ValueError):
            ts_start = time.time()
        if ts_start > 1e12:  # convert JS epoch ms to seconds
            ts_start /= 1000.0

        conn.execute(
            """
            INSERT OR IGNORE INTO ws_sessions (
                id, host, protocol, url_redacted, path, subprotocol,
                frame_count, total_bytes, truncated, close_code, started_at, ended_at
            ) VALUES (?, ?, ?, ?, ?, ?, 0, 0, 0, NULL, ?, NULL)
            """,
            (sid, norm_host, norm_proto, url_redacted, norm_path, str(subprotocol or "")[:128], ts_start),
        )

        # Ring-buffer cap per host: keep newest MAX_WS_SESSIONS_PER_HOST sessions.
        rows = conn.execute(
            "SELECT id FROM ws_sessions WHERE host = ? ORDER BY started_at DESC, rowid DESC",
            (norm_host,),
        ).fetchall()
        if len(rows) > MAX_WS_SESSIONS_PER_HOST:
            evict_ids = [str(r["id"]) for r in rows[MAX_WS_SESSIONS_PER_HOST:]]
            self._delete_ws_sessions_tx(conn, evict_ids)

    def open_ws_session(
        self,
        *,
        session_id: str,
        host: str,
        protocol: str,
        url: str,
        path: str,
        subprotocol: str = "",
        started_at: float | None = None,
        user_unlocked: bool = False,
    ) -> WSSessionRecord:
        """Create a WS/SSE session (idempotent) enforcing sensitive-host guard & host ring-buffer."""
        with self._connect() as conn:
            self._open_ws_session_tx(
                conn,
                session_id=session_id,
                host=host,
                protocol=protocol,
                url=url,
                path=path,
                subprotocol=subprotocol,
                started_at=started_at,
                user_unlocked=(user_unlocked is True),
            )
            row = conn.execute("SELECT * FROM ws_sessions WHERE id = ?", (str(session_id).strip(),)).fetchone()
            assert row is not None
            return self._row_to_ws_session(row)

    def append_ws_frames(
        self,
        session_id: str,
        frames: list[dict[str, Any]],
        *,
        fallback_meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Append scrubbed text/JSON frames to a WS/SSE session enforcing all hard caps."""
        sid = str(session_id or "").strip()
        if not sid:
            raise ValueError("session_id khong hop le.")
        now = time.time()
        inserted = 0
        dropped_too_large = 0
        dropped_capped = 0

        with self._connect() as conn:
            sess = conn.execute(
                "SELECT host, path, frame_count, total_bytes, truncated, ended_at FROM ws_sessions WHERE id = ?",
                (sid,),
            ).fetchone()
            if sess is None:
                if not fallback_meta:
                    return {
                        "session_id": sid,
                        "host": "",
                        "path": "/",
                        "inserted": 0,
                        "frame_count": 0,
                        "total_bytes": 0,
                        "truncated": False,
                        "dropped_too_large": 0,
                        "dropped_capped": len(frames),
                        "session_missing": True,
                    }
                self._open_ws_session_tx(
                    conn,
                    session_id=sid,
                    host=str(fallback_meta.get("host") or ""),
                    protocol=str(fallback_meta.get("protocol") or "ws"),
                    url=str(fallback_meta.get("url") or ""),
                    path=str(fallback_meta.get("path") or "/"),
                    subprotocol=str(fallback_meta.get("subprotocol") or ""),
                    started_at=fallback_meta.get("started_at"),
                    user_unlocked=bool(fallback_meta.get("user_unlocked") is True),
                )
                sess = conn.execute(
                    "SELECT host, path, frame_count, total_bytes, truncated, ended_at FROM ws_sessions WHERE id = ?",
                    (sid,),
                ).fetchone()
                assert sess is not None

            sess_host = str(sess["host"] or "")
            sess_path = str(sess["path"] or "/")
            frame_count = int(sess["frame_count"] or 0)
            total_bytes = int(sess["total_bytes"] or 0)
            truncated = int(sess["truncated"] or 0)
            ended_at = float(sess["ended_at"]) if sess["ended_at"] is not None else now

            for f in frames:
                if not isinstance(f, dict):
                    continue
                raw_payload = f.get("payload_text")
                if not isinstance(raw_payload, str):
                    continue
                direction = str(f.get("direction") or "in").lower()
                if direction not in ("in", "out"):
                    continue
                try:
                    delta_ms = max(0, int(f.get("delta_ms") or 0))
                except (TypeError, ValueError):
                    delta_ms = 0
                event_name = str(f.get("event_name") or "").replace("\r", "").replace("\n", "")[:128]
                try:
                    ts = float(f.get("ts")) if f.get("ts") is not None else now
                except (TypeError, ValueError):
                    ts = now
                if ts > 1e12:  # convert JS epoch ms to seconds
                    ts /= 1000.0

                is_binary = bool(f.get("is_binary", False))
                if is_binary:
                    try:
                        raw_bytes = base64.b64decode(raw_payload.encode("ascii"), validate=True)
                    except (ValueError, binascii.Error, UnicodeEncodeError):
                        continue
                    payload_bytes = len(raw_bytes)
                    if payload_bytes > MAX_WS_FRAME_BYTES:
                        dropped_too_large += 1
                        continue
                    # Preserve original binary bytes untouched (never run text/JSON scrubbing on base64).
                    scrubbed = base64.b64encode(raw_bytes).decode("ascii")
                    is_json = False
                else:
                    scrubbed, is_json = scrub_ws_frame_payload(raw_payload, bool(f.get("is_json")))
                    payload_bytes = len(scrubbed.encode("utf-8"))
                    if payload_bytes > MAX_WS_FRAME_BYTES:
                        dropped_too_large += 1
                        continue

                if truncated or frame_count >= MAX_WS_FRAMES_PER_SESSION or (total_bytes + payload_bytes) > MAX_WS_SESSION_BYTES:
                    truncated = 1
                    dropped_capped += 1
                    break

                cur = conn.execute(
                    """
                    INSERT OR IGNORE INTO ws_frames (
                        session_id, seq, direction, delta_ms, event_name,
                        is_json, is_binary, payload_text, payload_bytes, ts
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        sid,
                        frame_count,
                        direction,
                        delta_ms,
                        event_name,
                        1 if is_json else 0,
                        1 if is_binary else 0,
                        scrubbed,
                        payload_bytes,
                        ts,
                    ),
                )
                if cur.rowcount > 0:
                    frame_count += 1
                    total_bytes += payload_bytes
                    inserted += 1
                    if ts > ended_at:
                        ended_at = ts

            conn.execute(
                """
                UPDATE ws_sessions
                SET frame_count = ?, total_bytes = ?, truncated = ?, ended_at = ?
                WHERE id = ?
                """,
                (frame_count, total_bytes, truncated, ended_at, sid),
            )

        return {
            "session_id": sid,
            "host": sess_host,
            "path": sess_path,
            "inserted": inserted,
            "frame_count": frame_count,
            "total_bytes": total_bytes,
            "truncated": bool(truncated),
            "dropped_too_large": dropped_too_large,
            "dropped_capped": dropped_capped,
        }

    def close_ws_session(
        self,
        session_id: str,
        *,
        close_code: int | None = None,
        truncated: bool = False,
        ended_at: float | None = None,
    ) -> bool:
        """Mark a WS/SSE session as closed (never clears truncated once set)."""
        sid = str(session_id or "").strip()
        if not sid:
            return False
        ts_end = float(ended_at) if ended_at is not None else time.time()
        if ts_end > 1e12:
            ts_end /= 1000.0
        code_val: int | None = None
        if close_code is not None:
            try:
                code_val = int(close_code)
            except (TypeError, ValueError):
                code_val = None
        with self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE ws_sessions
                SET close_code = COALESCE(?, close_code),
                    truncated = CASE WHEN ? THEN 1 ELSE truncated END,
                    ended_at = ?
                WHERE id = ?
                """,
                (code_val, 1 if truncated else 0, ts_end, sid),
            )
            return cur.rowcount > 0

    def get_ws_session(self, session_id: str) -> WSSessionRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM ws_sessions WHERE id = ?",
                (str(session_id or "").strip(),),
            ).fetchone()
            return self._row_to_ws_session(row) if row else None

    def list_ws_sessions(
        self,
        *,
        host: str | None = None,
        protocol: str | None = None,
        limit: int = 100,
    ) -> list[WSSessionRecord]:
        clauses: list[str] = []
        params: list[Any] = []
        if host:
            esc = host.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            clauses.append("host LIKE ? ESCAPE '\\'")
            params.append(f"%{esc}%")
        if protocol:
            clauses.append("protocol = ?")
            params.append(protocol.lower())
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM ws_sessions {where} ORDER BY started_at DESC, rowid DESC LIMIT ?"
        params.append(int(limit))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_ws_session(r) for r in rows]

    def get_ws_frames(
        self,
        session_id: str,
        *,
        direction: str | None = None,
    ) -> list[WSFrameRecord]:
        params: list[Any] = [str(session_id or "").strip()]
        sql = "SELECT * FROM ws_frames WHERE session_id = ?"
        if direction in ("in", "out"):
            sql += " AND direction = ?"
            params.append(direction)
        sql += " ORDER BY seq ASC"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            return [self._row_to_ws_frame(r) for r in rows]

    @staticmethod
    def _host_matches_target(host_raw: str, target: str) -> bool:
        h = str(host_raw or "").strip().lower().rstrip(".")
        h_no_port = h.split(":", 1)[0] if h.count(":") == 1 and not h.startswith("[") else h
        return (
            h == target
            or h.endswith("." + target)
            or h_no_port == target
            or h_no_port.endswith("." + target)
        )

    def prune_domain(self, domain: str) -> dict[str, int]:
        """Delete all endpoints, drift_events, ws_sessions, and ws_frames matching domain or subdomain."""
        target = (domain or "").strip().lower().rstrip(".")
        if not target:
            raise ValueError("Domain khong hop le.")
        with self._connect() as conn:
            rows = conn.execute("SELECT id, host FROM endpoints").fetchall()
            ids = [
                str(r["id"])
                for r in rows
                if self._host_matches_target(str(r["host"]), target)
            ]
            drift_deleted = 0
            ep_deleted = 0
            chunk_size = 500
            for i in range(0, len(ids), chunk_size):
                chunk = ids[i : i + chunk_size]
                placeholders = ",".join("?" for _ in chunk)
                cur_drift = conn.execute(
                    f"DELETE FROM drift_events WHERE endpoint_id IN ({placeholders})",
                    chunk,
                )
                drift_deleted += max(0, int(cur_drift.rowcount))
                cur_ep = conn.execute(
                    f"DELETE FROM endpoints WHERE id IN ({placeholders})",
                    chunk,
                )
                ep_deleted += max(0, int(cur_ep.rowcount))

            ws_rows = conn.execute("SELECT id, host FROM ws_sessions").fetchall()
            ws_ids = [
                str(r["id"])
                for r in ws_rows
                if self._host_matches_target(str(r["host"]), target)
            ]
            ws_sessions_deleted, ws_frames_deleted = self._delete_ws_sessions_tx(conn, ws_ids)

            return {
                "endpoints_deleted": ep_deleted,
                "drift_events_deleted": drift_deleted,
                "ws_sessions_deleted": ws_sessions_deleted,
                "ws_frames_deleted": ws_frames_deleted,
            }

    def prune_all(self) -> dict[str, int]:
        """Delete all endpoints, drift_events, ws_sessions, and ws_frames while preserving meta (pairing token)."""
        with self._connect() as conn:
            cur_drift = conn.execute("DELETE FROM drift_events")
            cur_ep = conn.execute("DELETE FROM endpoints")
            cur_ws_frames = conn.execute("DELETE FROM ws_frames")
            cur_ws_sessions = conn.execute("DELETE FROM ws_sessions")
            return {
                "endpoints_deleted": max(0, int(cur_ep.rowcount)),
                "drift_events_deleted": max(0, int(cur_drift.rowcount)),
                "ws_sessions_deleted": max(0, int(cur_ws_sessions.rowcount)),
                "ws_frames_deleted": max(0, int(cur_ws_frames.rowcount)),
            }