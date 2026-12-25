"""Offline Time-Series WebSocket Replay Server (stdlib + websockets).

Reads captured WebSocket/SSE sessions and frames from `forge.db` strictly read-only
(`?mode=ro`), loads all frames into RAM, and immediately closes the SQLite connection
before entering the async `delta_ms` replay loop (zero read locks held during `--loop`).

Routing:
- `ws://127.0.0.1:8767/session/<session_id>` : replay exact session ID
- `ws://127.0.0.1:8767/<original_path>`      : replay latest session matching path
- `ws://127.0.0.1:8767/`                     : replay --session or latest session

Per-connection query overrides:
- `?speed=2.0&loop=1&max_delay=5.0&direction=in|all&session=<id>`
"""

from __future__ import annotations

import asyncio
import base64
import http
import math
from pathlib import Path
import sqlite3
import sys
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from mock_server import (
    _host_matches_domain,
    is_allowed_loopback_origin,
    is_valid_loopback_host_header,
    validate_bind_host,
)

try:
    from websockets.asyncio.server import serve as ws_serve
    from websockets.exceptions import ConnectionClosed
    _WS_ASYNCIO_API = True
except ImportError:  # Fallback for older websockets (10.x - 12.x)
    from websockets.server import serve as ws_serve  # type: ignore
    from websockets.exceptions import ConnectionClosed  # type: ignore
    _WS_ASYNCIO_API = False

DEFAULT_REPLAY_HOST = "127.0.0.1"
DEFAULT_REPLAY_PORT = 8767
DEFAULT_REPLAY_SPEED = 1.0
DEFAULT_MAX_DELAY = 5.0
ZERO_DELAY_LOOP_GUARD_SEC = 0.05


def _open_readonly(db_path: str | Path) -> sqlite3.Connection:
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError(
            f"Khong tim thay file DB '{path}'. Hay thu thap traffic WS/SSE truoc."
        )
    uri = f"{path.resolve().as_uri()}?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    return conn


def _table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    row = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        (table_name,),
    ).fetchone()
    return row is not None


def _has_column(conn: sqlite3.Connection, table_name: str, column_name: str) -> bool:
    cols = {
        str(r["name"])
        for r in conn.execute(f"PRAGMA table_info({table_name})").fetchall()
    }
    return column_name in cols


def _row_to_session_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "host": str(row["host"]),
        "protocol": str(row["protocol"]),
        "url_redacted": str(row["url_redacted"]),
        "path": str(row["path"]),
        "subprotocol": str(row["subprotocol"] or ""),
        "frame_count": int(row["frame_count"] or 0),
        "total_bytes": int(row["total_bytes"] or 0),
        "truncated": bool(row["truncated"]),
        "close_code": int(row["close_code"]) if row["close_code"] is not None else None,
        "started_at": float(row["started_at"]),
        "ended_at": float(row["ended_at"]) if row["ended_at"] is not None else None,
    }


def _normalize_path(path: str) -> str:
    p = (path or "/").strip()
    if not p.startswith("/"):
        p = "/" + p
    if len(p) > 1 and p.endswith("/"):
        p = p.rstrip("/")
    return p or "/"


def load_ws_sessions_readonly(
    db_path: str | Path,
    *,
    domain: str | None = None,
    protocol: str | None = None,
) -> list[dict[str, Any]]:
    """Open forge.db strictly read-only and list WS/SSE sessions (safe on v0.2.1 DBs)."""
    conn = _open_readonly(db_path)
    try:
        if not _table_exists(conn, "ws_sessions"):
            return []
        rows = conn.execute(
            "SELECT * FROM ws_sessions ORDER BY started_at DESC, rowid DESC"
        ).fetchall()
        bin_counts: dict[str, int] = {}
        if _table_exists(conn, "ws_frames") and _has_column(conn, "ws_frames", "is_binary"):
            for br in conn.execute(
                "SELECT session_id, COUNT(*) AS cnt FROM ws_frames WHERE is_binary = 1 GROUP BY session_id"
            ).fetchall():
                bin_counts[str(br["session_id"])] = int(br["cnt"] or 0)
    finally:
        conn.close()

    sessions: list[dict[str, Any]] = []
    proto_filter = protocol.strip().lower() if protocol else None
    dom_filter = domain.strip() if domain else None
    for row in rows:
        item = _row_to_session_dict(row)
        item["binary_frame_count"] = bin_counts.get(item["id"], 0)
        if dom_filter and not _host_matches_domain(item["host"], dom_filter):
            continue
        if proto_filter and item["protocol"] != proto_filter:
            continue
        sessions.append(item)
    return sessions


def load_ws_session_frames_readonly(
    db_path: str | Path,
    *,
    session_id: str | None = None,
    path: str | None = None,
    domain: str | None = None,
    direction: str = "in",
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    """Load session metadata and all frames into RAM, closing SQLite `?mode=ro` immediately."""
    conn = _open_readonly(db_path)
    try:
        if not _table_exists(conn, "ws_sessions") or not _table_exists(conn, "ws_frames"):
            return None, []

        dom_filter = domain.strip() if domain else None
        chosen_row: sqlite3.Row | None = None

        if session_id:
            row = conn.execute(
                "SELECT * FROM ws_sessions WHERE id = ?",
                (session_id.strip(),),
            ).fetchone()
            if row is not None:
                if not dom_filter or _host_matches_domain(str(row["host"]), dom_filter):
                    chosen_row = row
        else:
            rows = conn.execute(
                "SELECT * FROM ws_sessions ORDER BY started_at DESC, rowid DESC"
            ).fetchall()
            target_norm = _normalize_path(path) if path and path not in ("", "/") else None
            for row in rows:
                if dom_filter and not _host_matches_domain(str(row["host"]), dom_filter):
                    continue
                if target_norm is not None:
                    if _normalize_path(str(row["path"])) != target_norm:
                        continue
                chosen_row = row
                break

        if chosen_row is None:
            return None, []

        session = _row_to_session_dict(chosen_row)
        bin_col = "is_binary" if _has_column(conn, "ws_frames", "is_binary") else "0 AS is_binary"
        dir_mode = (direction or "in").strip().lower()
        if dir_mode in ("in", "out"):
            frame_rows = conn.execute(
                f"""
                SELECT seq, direction, delta_ms, event_name, is_json, {bin_col}, payload_text, payload_bytes, ts
                FROM ws_frames
                WHERE session_id = ? AND direction = ?
                ORDER BY seq ASC
                """,
                (session["id"], dir_mode),
            ).fetchall()
        else:
            frame_rows = conn.execute(
                f"""
                SELECT seq, direction, delta_ms, event_name, is_json, {bin_col}, payload_text, payload_bytes, ts
                FROM ws_frames
                WHERE session_id = ?
                ORDER BY seq ASC
                """,
                (session["id"],),
            ).fetchall()

        frames = [
            {
                "seq": int(fr["seq"]),
                "direction": str(fr["direction"]),
                "delta_ms": max(0, int(fr["delta_ms"] or 0)),
                "event_name": str(fr["event_name"] or ""),
                "is_json": bool(fr["is_json"]),
                "is_binary": bool(fr["is_binary"]),
                "payload_text": str(fr["payload_text"]),
                "payload_bytes": int(fr["payload_bytes"] or 0),
                "ts": float(fr["ts"]),
            }
            for fr in frame_rows
        ]
        return session, frames
    finally:
        conn.close()


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None:
        return default
    val = raw.strip().lower()
    if val in ("1", "true", "yes", "on"):
        return True
    if val in ("0", "false", "no", "off"):
        return False
    return default


def _parse_speed(raw: str | None, default: float) -> float:
    if raw is None:
        return default
    try:
        val = float(raw)
    except ValueError:
        return default
    if not math.isfinite(val) or val <= 0:
        return default
    return val


def _parse_max_delay(raw: str | None, default: float) -> float:
    if raw is None:
        return default
    try:
        val = float(raw)
    except ValueError:
        return default
    if not math.isfinite(val):
        return default
    return val


class WSReplayServer:
    """Loopback-only asyncio WebSocket server replaying recorded time-series frames."""

    def __init__(
        self,
        db_path: str | Path,
        *,
        host: str = DEFAULT_REPLAY_HOST,
        port: int = DEFAULT_REPLAY_PORT,
        speed: float = DEFAULT_REPLAY_SPEED,
        loop: bool = False,
        max_delay: float = DEFAULT_MAX_DELAY,
        domain: str | None = None,
        default_session: str | None = None,
        direction: str = "in",
    ) -> None:
        self.host = validate_bind_host(host)
        self.db_path = Path(db_path)
        if not self.db_path.is_file():
            raise FileNotFoundError(
                f"Khong tim thay file DB '{self.db_path}'. Hay thu thap traffic WS/SSE truoc."
            )
        speed_f = float(speed)
        if not math.isfinite(speed_f) or speed_f <= 0:
            raise ValueError(f"--speed phai la so duong huu han (nhan duoc: {speed}).")
        max_delay_f = float(max_delay)
        if not math.isfinite(max_delay_f):
            raise ValueError(f"--max-delay phai la so huu han (nhan duoc: {max_delay}).")

        self.port = int(port)
        self.speed = speed_f
        self.loop = bool(loop)
        self.max_delay = max_delay_f
        self.domain = domain.strip() if domain else None
        self.default_session = default_session.strip() if default_session else None
        self.direction = direction if direction in ("in", "out", "all") else "in"
        self._server: Any = None

    @property
    def actual_port(self) -> int:
        if self._server is not None and getattr(self._server, "sockets", None):
            try:
                return int(self._server.sockets[0].getsockname()[1])
            except Exception:
                pass
        return self.port

    def _validate_handshake(self, headers: Any) -> tuple[bool, str]:
        try:
            if hasattr(headers, "get_all"):
                host_vals = headers.get_all("Host")
                if len(host_vals) != 1:
                    return False, "Forbidden: missing or duplicate Host header (loopback only)"
                host_hdr = host_vals[0]
            else:
                host_hdr = headers.get("Host") or headers.get("host")
        except Exception:
            return False, "Forbidden: malformed Host header (loopback only)"
        if not is_valid_loopback_host_header(str(host_hdr) if host_hdr is not None else None):
            return False, "Forbidden: invalid Host header (loopback only)"
        try:
            if hasattr(headers, "get_all"):
                origin_vals = headers.get_all("Origin")
                if len(origin_vals) > 1:
                    return False, "Forbidden: duplicate Origin header"
                origin = origin_vals[0] if origin_vals else None
            else:
                origin = headers.get("Origin") or headers.get("origin")
        except Exception:
            return False, "Forbidden: malformed Origin header"
        if origin is not None and not is_allowed_loopback_origin(str(origin)):
            return False, "Forbidden: Origin not allowed (only http://localhost:* or http://127.0.0.1:*)"
        return True, ""

    async def _process_request_v13(self, connection: Any, request: Any) -> Any:
        ok, reason = self._validate_handshake(request.headers)
        if not ok:
            return connection.respond(http.HTTPStatus.FORBIDDEN, f"{reason}\n")
        return None

    async def _process_request_legacy(self, _path: str, request_headers: Any) -> Any:
        ok, reason = self._validate_handshake(request_headers)
        if not ok:
            return (http.HTTPStatus.FORBIDDEN, [], f"{reason}\n".encode("utf-8"))
        return None

    async def _handle_client(self, websocket: Any) -> None:
        req = getattr(websocket, "request", None)
        raw_path = req.path if req is not None else getattr(websocket, "path", "/")
        parsed = urlsplit(raw_path or "/")
        req_path = parsed.path or "/"
        qs = parse_qs(parsed.query)

        session_id: str | None = None
        match_path: str | None = None
        if req_path.startswith("/session/"):
            session_id = unquote(req_path[len("/session/"):].strip("/")) or None
        elif qs.get("session"):
            session_id = qs["session"][0].strip() or None
        elif req_path not in ("", "/"):
            match_path = req_path
        elif self.default_session:
            session_id = self.default_session

        eff_speed = _parse_speed(qs["speed"][0] if qs.get("speed") else None, self.speed)
        eff_loop = _parse_bool(qs["loop"][0] if qs.get("loop") else None, self.loop)
        eff_max_delay = _parse_max_delay(qs["max_delay"][0] if qs.get("max_delay") else None, self.max_delay)
        raw_dir = qs["direction"][0].strip().lower() if qs.get("direction") else self.direction
        eff_direction = raw_dir if raw_dir in ("in", "out", "all") else self.direction

        # Read all frames into RAM and close SQLite ?mode=ro IMMEDIATELY before sleeping/replaying.
        session, frames = load_ws_session_frames_readonly(
            self.db_path,
            session_id=session_id,
            path=match_path,
            domain=self.domain,
            direction=eff_direction,
        )
        if session is None:
            await websocket.close(code=4404, reason="Session not found")
            return
        if not frames:
            await websocket.close(code=1000, reason="Empty session")
            return

        all_zero_delta = all(f["delta_ms"] <= 0 for f in frames)
        try:
            while True:
                for frame in frames:
                    wait_sec = (frame["delta_ms"] / 1000.0) / eff_speed
                    if eff_max_delay > 0:
                        wait_sec = min(wait_sec, eff_max_delay)
                    if wait_sec > 0:
                        await asyncio.sleep(wait_sec)
                    if frame.get("is_binary"):
                        await websocket.send(base64.b64decode(frame["payload_text"]))
                    else:
                        await websocket.send(frame["payload_text"])
                if not eff_loop:
                    break
                if all_zero_delta:
                    await asyncio.sleep(ZERO_DELAY_LOOP_GUARD_SEC)
            await websocket.close(code=1000, reason="Replay complete")
        except ConnectionClosed:
            return

    async def start(self) -> None:
        if _WS_ASYNCIO_API:
            self._server = await ws_serve(
                self._handle_client,
                self.host,
                self.port,
                process_request=self._process_request_v13,
            )
        else:
            self._server = await ws_serve(
                self._handle_client,
                self.host,
                self.port,
                process_request=self._process_request_legacy,
            )

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None


async def _run_replay_async(server: WSReplayServer) -> int:
    await server.start()
    if sys.stderr is not None:
        sessions = load_ws_sessions_readonly(server.db_path, domain=server.domain)
        max_delay_label = f"{server.max_delay}s" if server.max_delay > 0 else "unlimited"
        print(
            f"[WSReplay] Dang lang nghe tai ws://{server.host}:{server.actual_port} "
            f"({len(sessions)} phien, speed={server.speed}x, loop={server.loop}, "
            f"max_delay={max_delay_label}, Ctrl+C de dung)",
            file=sys.stderr,
            flush=True,
        )
    try:
        while True:
            await asyncio.sleep(3600)
    except (KeyboardInterrupt, asyncio.CancelledError):
        return 0
    finally:
        await server.stop()


def run_ws_replay_server(
    db_path: str | Path,
    *,
    host: str = DEFAULT_REPLAY_HOST,
    port: int = DEFAULT_REPLAY_PORT,
    speed: float = DEFAULT_REPLAY_SPEED,
    loop: bool = False,
    max_delay: float = DEFAULT_MAX_DELAY,
    domain: str | None = None,
    default_session: str | None = None,
    direction: str = "in",
) -> int:
    """Start the offline Time-Series WebSocket Replay Server and block until Ctrl+C."""
    server = WSReplayServer(
        db_path,
        host=host,
        port=port,
        speed=speed,
        loop=loop,
        max_delay=max_delay,
        domain=domain,
        default_session=default_session,
        direction=direction,
    )
    try:
        return asyncio.run(_run_replay_async(server))
    except KeyboardInterrupt:
        return 0
