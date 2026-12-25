"""Thin local WebSocket Bridge between Chrome MV3 Extension and Python MCP server.

Wire protocol (matched 1:1 with the MV3 Extension):
- Handshake from extension:
    {"type": "AUTH", "token": "<pairing_token>"}
  -> server replies {"type": "AUTH_OK"} (or closes 4401 on mismatch)
- 20s MV3 Heartbeat:
    {"type": "PING"} -> {"type": "PONG"}
- Passive API capture from extension:
    {"type": "CAPTURED_API", "method": "...", "url": "...", "status": 200,
     "req_body": null, "res_body": {...}, "unreplayable": false, "via": "fetch|xhr"}
- Live replay RPC from server -> extension:
    {"type": "REPLAY_FETCH", "req_id": "...", "origin": "...", "url": "...",
     "method": "GET", "headers": {}, "body": null}
  <- extension replies:
    {"type": "REPLAY_RESULT", "req_id": "...", "status": 200, "body": {...}, "error": null}

Calls sniffer_core.normalize_endpoint(method, url, req_body=None) expecting the fixed
4-tuple signature: (origin, clean_path, query_param_names, gql_op_name).
"""

from __future__ import annotations

import argparse
import asyncio
import ctypes
import hmac
import http
import json
import logging
import logging.handlers
import os
from pathlib import Path
import re
import sys
import tempfile
import time
import uuid
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

from forge_store import (
    ForgeStore,
    is_host_blocked,
    is_sensitive_host,
    make_endpoint_id,
    mask_sample_path,
    scrub_sensitive_payload,
    strip_sensitive_headers,
    strip_sensitive_query,
)
from har_loader import ANALYTICS_DOMAINS, ANALYTICS_HOST_PREFIXES, is_static_or_analytics
from sniffer_core import (
    S,
    drift_score,
    evaluate,
    name_params,
    normalize_endpoint,
    skeleton,
    strong_kind,
)

try:
    from websockets.asyncio.server import serve as ws_serve
    _WS_ASYNCIO_API = True
except ImportError:  # Fallback for older websockets (10.x - 12.x)
    from websockets.server import serve as ws_serve  # type: ignore
    _WS_ASYNCIO_API = False

log = logging.getLogger("forge.ws_bridge")

MAX_WS_MESSAGE_BYTES = 8 * 1024 * 1024  # 8 MiB cap to avoid 1009 disconnects on large JSON payloads
LOG_MAX_BYTES = 524288  # 512 KiB rotating log cap
LOG_BACKUP_COUNT = 2
DEFAULT_IDLE_TIMEOUT = 1800.0

ERROR_ALREADY_EXISTS = 183
EVENT_MODIFY_STATE = 0x0002
WAIT_OBJECT_0 = 0x00000000

_REDACT_HEADER_PATTERNS = (
    # JSON / Python dict style: "Authorization": "Bearer ...", 'Set-Cookie': '...'
    re.compile(
        r"""(["']?(?:authorization|proxy-authorization|set-cookie|cookie|x-forge-token)["']?\s*:\s*)(["'])(.*?)\2""",
        re.IGNORECASE,
    ),
    # Header line / exception text style: Authorization: Bearer xxx, Cookie: a=1; b=2, Set-Cookie: sid=xxx; Path=/
    re.compile(
        r"""(\b(?:authorization|proxy-authorization|set-cookie|cookie|x-forge-token)\s*:\s*)([^\r\n,}"']+)""",
        re.IGNORECASE,
    ),
    # Key=value style: Authorization=Bearer ..., Cookie=sid=123
    re.compile(
        r"""(\b(?:authorization|proxy-authorization|set-cookie|cookie|x-forge-token)\s*=\s*)([^\s\r\n,&;"']+)""",
        re.IGNORECASE,
    ),
    # URL query token style: ?token=abc or &token=abc
    re.compile(
        r"""([?&]token=)([^&\s\r\n"']+)""",
        re.IGNORECASE,
    ),
)

_KERNEL32_CACHE: Any = None


def ensure_safe_stdio() -> None:
    """Redirect None stdio streams to os.devnull for pythonw.exe safety (call before parse_args)."""
    if sys.stdout is None:
        sys.stdout = open(os.devnull, "w", encoding="utf-8", errors="replace")
    if sys.stderr is None:
        sys.stderr = open(os.devnull, "w", encoding="utf-8", errors="replace")


def _safe_stderr_print(msg: str) -> None:
    if sys.stderr is not None:
        try:
            print(msg, file=sys.stderr, flush=True)
        except Exception:
            pass


class RedactingFormatter(logging.Formatter):
    """Logging formatter that redacts pairing_token and sensitive headers on final output incl. tracebacks."""

    def __init__(
        self,
        fmt: str = "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt: str | None = None,
        secrets: list[str] | None = None,
    ) -> None:
        super().__init__(fmt=fmt, datefmt=datefmt)
        self._secrets: list[str] = []
        if secrets:
            for item in secrets:
                self.add_secret(item)

    def add_secret(self, secret: str | None) -> None:
        if secret and isinstance(secret, str) and secret not in self._secrets:
            self._secrets.append(secret)
            # Replace longer secrets first to avoid partial prefix masking.
            self._secrets.sort(key=len, reverse=True)

    def redact(self, text: str) -> str:
        out = text
        for secret in self._secrets:
            if secret in out:
                out = out.replace(secret, "[REDACTED_TOKEN]")
        # Apply quoted dict/JSON pattern first, then unquoted header/query patterns.
        out = _REDACT_HEADER_PATTERNS[0].sub(r"\1\2[REDACTED]\2", out)
        out = _REDACT_HEADER_PATTERNS[1].sub(r"\1[REDACTED]", out)
        out = _REDACT_HEADER_PATTERNS[2].sub(r"\1[REDACTED]", out)
        out = _REDACT_HEADER_PATTERNS[3].sub(r"\1[REDACTED]", out)
        return out

    def format(self, record: logging.LogRecord) -> str:
        rendered = super().format(record)
        return self.redact(rendered)


def configure_bridge_logging(
    log_file: str | Path | None,
    secrets_to_redact: list[str] | None = None,
) -> tuple[logging.Logger, RedactingFormatter, list[logging.Handler]]:
    """Configure rotating file logging (512 KiB, 2 backups) with final-output redaction."""
    logger = logging.getLogger("forge.ws_bridge")
    logger.setLevel(logging.INFO)
    logger.propagate = False

    formatter = RedactingFormatter(
        "%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        secrets=secrets_to_redact,
    )
    attached: list[logging.Handler] = []
    if log_file:
        path = Path(log_file)
        if path.parent and str(path.parent) != "":
            path.parent.mkdir(parents=True, exist_ok=True)
        fh = logging.handlers.RotatingFileHandler(
            str(path),
            maxBytes=LOG_MAX_BYTES,
            backupCount=LOG_BACKUP_COUNT,
            encoding="utf-8",
        )
        fh.setLevel(logging.INFO)
        fh.setFormatter(formatter)
        logger.addHandler(fh)
        attached.append(fh)
    return logger, formatter, attached


def _close_handlers(logger: logging.Logger, handlers: list[logging.Handler]) -> None:
    for h in handlers:
        try:
            h.flush()
            h.close()
        except Exception:
            pass
        try:
            logger.removeHandler(h)
        except Exception:
            pass


def install_exception_hooks(logger: logging.Logger) -> Any:
    """Install sys.excepthook so uncaught exceptions go to bridge.log; returns previous hook."""
    prev_hook = sys.excepthook

    def _hook(exc_type: Any, exc_value: Any, exc_tb: Any) -> None:
        if issubclass(exc_type, KeyboardInterrupt):
            prev_hook(exc_type, exc_value, exc_tb)
            return
        logger.error("Uncaught exception", exc_info=(exc_type, exc_value, exc_tb))

    sys.excepthook = _hook
    return prev_hook


def install_asyncio_exception_handler(
    loop: asyncio.AbstractEventLoop,
    logger: logging.Logger,
) -> None:
    """Install asyncio loop exception handler so uncaught async errors are logged."""

    def _handler(_loop: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
        msg = context.get("message") or "Unhandled asyncio exception"
        exc = context.get("exception")
        if exc is not None:
            logger.error(
                "Asyncio error: %s",
                msg,
                exc_info=(type(exc), exc, exc.__traceback__),
            )
        else:
            logger.error("Asyncio error: %s", msg)

    loop.set_exception_handler(_handler)


def _get_kernel32() -> Any:
    """Return kernel32 WinDLL(use_last_error=True) with explicit 64-bit safe signatures."""
    global _KERNEL32_CACHE
    if _KERNEL32_CACHE is not None:
        return _KERNEL32_CACHE
    if sys.platform != "win32":
        raise RuntimeError("Win32 kernel32 API chi kha dung tren Windows.")
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)

    k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    k32.CreateMutexW.restype = wintypes.HANDLE

    k32.CreateEventW.argtypes = [
        ctypes.c_void_p,
        wintypes.BOOL,
        wintypes.BOOL,
        wintypes.LPCWSTR,
    ]
    k32.CreateEventW.restype = wintypes.HANDLE

    k32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    k32.OpenEventW.restype = wintypes.HANDLE

    k32.SetEvent.argtypes = [wintypes.HANDLE]
    k32.SetEvent.restype = wintypes.BOOL

    k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k32.WaitForSingleObject.restype = wintypes.DWORD

    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    _KERNEL32_CACHE = k32
    return k32


def _unix_lock_path(port: int) -> Path:
    return Path(tempfile.gettempdir()) / f"ghost_forge_bridge_{int(port)}.lock"


def _unix_stop_path(port: int) -> Path:
    return Path(tempfile.gettempdir()) / f"ghost_forge_bridge_{int(port)}.stop"


class BridgeSingletonLock:
    """Process singleton lock per port (Win32 named mutex or fcntl.flock fallback)."""

    def __init__(self, port: int) -> None:
        self.port = int(port)
        self.name = f"Local\\GhostForgeBridge_{self.port}"
        self._handle: int | None = None
        self._fd: Any = None
        self.acquired = False

    def acquire(self) -> bool:
        if self.acquired:
            return True
        if sys.platform == "win32":
            k32 = _get_kernel32()
            ctypes.set_last_error(0)
            handle = k32.CreateMutexW(None, False, self.name)
            err = ctypes.get_last_error()
            if not handle:
                raise OSError(err, f'Khong the tao Mutex "{self.name}" (error={err}).')
            if err == ERROR_ALREADY_EXISTS:
                k32.CloseHandle(handle)
                return False
            self._handle = handle
            self.acquired = True
            return True

        import fcntl

        lock_path = _unix_lock_path(self.port)
        fh = open(lock_path, "a+", encoding="utf-8")
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            fh.close()
            return False
        self._fd = fh
        self.acquired = True
        return True

    def release(self) -> None:
        if not self.acquired:
            return
        if sys.platform == "win32":
            if self._handle is not None:
                try:
                    _get_kernel32().CloseHandle(self._handle)
                except Exception:
                    pass
                self._handle = None
        else:
            if self._fd is not None:
                try:
                    import fcntl

                    fcntl.flock(self._fd.fileno(), fcntl.LOCK_UN)
                except Exception:
                    pass
                try:
                    self._fd.close()
                except Exception:
                    pass
                self._fd = None
        self.acquired = False

    def __enter__(self) -> BridgeSingletonLock:
        self.acquire()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.release()


class BridgeStopSignal:
    """Clean cross-process stop signal (Win32 named Event or temp marker file fallback)."""

    def __init__(self, port: int) -> None:
        self.port = int(port)
        self.name = f"Local\\GhostForgeBridgeStop_{self.port}"
        self._handle: int | None = None
        self._stop_path = _unix_stop_path(self.port)

    def open(self) -> None:
        if sys.platform == "win32":
            k32 = _get_kernel32()
            ctypes.set_last_error(0)
            handle = k32.CreateEventW(None, True, False, self.name)
            if not handle:
                err = ctypes.get_last_error()
                raise OSError(err, f'Khong the tao Event "{self.name}" (error={err}).')
            self._handle = handle
        else:
            try:
                if self._stop_path.exists():
                    self._stop_path.unlink()
            except OSError:
                pass

    def is_set(self) -> bool:
        if sys.platform == "win32":
            if self._handle is None:
                return False
            return _get_kernel32().WaitForSingleObject(self._handle, 0) == WAIT_OBJECT_0
        return self._stop_path.exists()

    def close(self) -> None:
        if sys.platform == "win32":
            if self._handle is not None:
                try:
                    _get_kernel32().CloseHandle(self._handle)
                except Exception:
                    pass
                self._handle = None
        else:
            try:
                if self._stop_path.exists():
                    self._stop_path.unlink()
            except OSError:
                pass


def signal_bridge_stop(port: int) -> bool:
    """Signal a running standalone Bridge on `port` to shut down cleanly.

    Returns True if a running Bridge event/lock was found and signaled, else False.
    """
    port_i = int(port)
    if sys.platform == "win32":
        k32 = _get_kernel32()
        name = f"Local\\GhostForgeBridgeStop_{port_i}"
        ctypes.set_last_error(0)
        handle = k32.OpenEventW(EVENT_MODIFY_STATE, False, name)
        if not handle:
            return False
        try:
            return bool(k32.SetEvent(handle))
        finally:
            k32.CloseHandle(handle)

    import fcntl

    lock_path = _unix_lock_path(port_i)
    if not lock_path.exists():
        return False
    fh = open(lock_path, "a+", encoding="utf-8")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        _unix_stop_path(port_i).write_text("stop", encoding="utf-8")
        return True
    else:
        fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        return False
    finally:
        fh.close()


def _is_error_payload(body: Any) -> bool:
    """Detect HTTP-200 error envelopes (e.g. GraphQL errors without data) so they never poison baselines."""
    if not isinstance(body, dict):
        return False
    errs = body.get("errors")
    if isinstance(errs, list) and len(errs) > 0 and not body.get("data"):
        return True
    if body.get("error") and len(body) <= 3 and not body.get("data"):
        return True
    return False


def _template_to_regex(path_template: str) -> re.Pattern[str]:
    """Convert '/api/orders/{order_id}/items' into a matching regex."""
    base_path = path_template.split("#", 1)[0]
    parts = [p for p in base_path.split("/") if p]
    if not parts:
        return re.compile(r"^/$")
    rx_parts = [
        r"[^/]+" if (p.startswith("{") and p.endswith("}")) else re.escape(p)
        for p in parts
    ]
    return re.compile(r"^/" + "/".join(rx_parts) + r"/?$")


class WSBridge:
    """Manages authenticated Chrome Extension WS connections, passive sniffing, and REPLAY_FETCH RPC."""

    def __init__(
        self,
        store: ForgeStore,
        *,
        host: str = "127.0.0.1",
        port: int = 8765,
        pairing_token: str | None = None,
        allowed_ext_id: str | None = None,
        idle_timeout: float = 0.0,
    ) -> None:
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(f"Refusing non-loopback bind host: {host}")
        idle_val = float(idle_timeout)
        if idle_val < 0:
            raise ValueError(f"idle_timeout must be >= 0 (got {idle_timeout})")
        self.store = store
        self.host = host
        self.port = port
        self.pairing_token = store.get_or_create_pairing_token(pairing_token)
        self.allowed_ext_id = allowed_ext_id.strip() if allowed_ext_id else None
        self.idle_timeout = idle_val

        self._server: Any = None
        self._clients: set[Any] = set()
        self._pending_replays: dict[str, tuple[asyncio.Future[dict[str, Any]], Any]] = {}
        self.last_activity_ts: float = time.monotonic()

    @property
    def connected_clients(self) -> int:
        return len(self._clients)

    @property
    def actual_port(self) -> int:
        if self._server is not None and getattr(self._server, "sockets", None):
            try:
                return int(self._server.sockets[0].getsockname()[1])
            except Exception:
                pass
        return int(self.port)

    def touch_activity(self) -> None:
        """Record real business activity (CAPTURED_API / REPLAY_FETCH / REPLAY_RESULT)."""
        self.last_activity_ts = time.monotonic()

    def is_idle(self, now: float | None = None) -> bool:
        """Return True only when idle_timeout > 0, expired, and no replays are pending."""
        if self.idle_timeout <= 0:
            return False
        if self._pending_replays:
            return False
        current = time.monotonic() if now is None else now
        return (current - self.last_activity_ts) >= self.idle_timeout

    def _validate_origin(self, origin: str | None) -> tuple[bool, str]:
        if not origin:
            return False, "Missing Origin header"
        if not origin.startswith("chrome-extension://"):
            return False, f"Rejected Origin: {origin}"
        if self.allowed_ext_id:
            expected = f"chrome-extension://{self.allowed_ext_id}"
            if origin.rstrip("/") != expected:
                return False, f"Origin does not match allowed extension ID: {origin}"
        return True, ""

    def _check_token(self, provided: str | None) -> bool:
        if not provided or not isinstance(provided, str):
            return False
        return hmac.compare_digest(
            provided.encode("utf-8", errors="ignore"),
            self.pairing_token.encode("utf-8"),
        )

    def _extract_handshake_token(self, path: str, headers: Any) -> str | None:
        qs = parse_qs(urlparse(path).query)
        if "token" in qs and qs["token"]:
            return qs["token"][0]
        hdr = headers.get("X-Forge-Token") or headers.get("x-forge-token")
        return str(hdr) if hdr else None

    # ---- Handshake gate (supports websockets >= 13 and legacy 10-12) ----

    async def _process_request_v13(self, connection: Any, request: Any) -> Any:
        origin = request.headers.get("Origin")
        ok, reason = self._validate_origin(origin)
        if not ok:
            log.warning("WS handshake blocked: %s", reason)
            return connection.respond(http.HTTPStatus.FORBIDDEN, f"{reason}\n")

        tok = self._extract_handshake_token(request.path, request.headers)
        if tok is not None and not self._check_token(tok):
            log.warning("WS handshake blocked: invalid pairing token")
            return connection.respond(http.HTTPStatus.UNAUTHORIZED, "Invalid pairing token\n")
        return None

    async def _process_request_legacy(self, path: str, request_headers: Any) -> Any:
        origin = request_headers.get("Origin")
        ok, reason = self._validate_origin(origin)
        if not ok:
            log.warning("WS handshake blocked: %s", reason)
            return (http.HTTPStatus.FORBIDDEN, [], f"{reason}\n".encode("utf-8"))

        tok = self._extract_handshake_token(path, request_headers)
        if tok is not None and not self._check_token(tok):
            log.warning("WS handshake blocked: invalid pairing token")
            return (http.HTTPStatus.UNAUTHORIZED, [], b"Invalid pairing token\n")
        return None

    def _is_preauthenticated(self, websocket: Any) -> bool:
        req = getattr(websocket, "request", None)
        if req is not None:
            tok = self._extract_handshake_token(req.path, req.headers)
            return tok is not None and self._check_token(tok)
        path = getattr(websocket, "path", "")
        headers = getattr(websocket, "request_headers", {})
        tok = self._extract_handshake_token(path, headers)
        return tok is not None and self._check_token(tok)

    async def _handle_client(self, websocket: Any) -> None:
        authenticated = self._is_preauthenticated(websocket)

        if not authenticated:
            try:
                raw = await asyncio.wait_for(websocket.recv(), timeout=5.0)
                msg = json.loads(raw)
                if msg.get("type") == "AUTH" and self._check_token(msg.get("token")):
                    authenticated = True
                    await websocket.send(json.dumps({"type": "AUTH_OK"}))
                else:
                    await websocket.close(code=4401, reason="Invalid pairing token")
                    return
            except Exception:
                await websocket.close(code=4401, reason="Auth timeout or malformed AUTH")
                return
        else:
            await websocket.send(json.dumps({"type": "AUTH_OK"}))

        self._clients.add(websocket)
        auth_msg = f"[WSBridge] AUTH_OK - Chrome extension da ket noi (active={len(self._clients)})"
        log.info(auth_msg)
        _safe_stderr_print(auth_msg)
        try:
            async for raw in websocket:
                try:
                    msg = json.loads(raw)
                except (json.JSONDecodeError, TypeError):
                    continue
                if not isinstance(msg, dict):
                    continue
                try:
                    await self._dispatch_message(websocket, msg)
                except Exception as exc:
                    log.warning("Dropped malformed WS message: %s", exc)
                    _safe_stderr_print(f"[WSBridge] WARN - Dropped WS message ({type(exc).__name__})")
        finally:
            self._clients.discard(websocket)
            # Fail any in-flight replay RPCs bound to this disconnected socket immediately
            for req_id, (fut, owner_ws) in list(self._pending_replays.items()):
                if owner_ws is websocket and not fut.done():
                    fut.set_exception(
                        RuntimeError("Chrome extension disconnected while awaiting REPLAY_RESULT.")
                    )
                    self._pending_replays.pop(req_id, None)
            log.info("Chrome extension disconnected (active=%d)", len(self._clients))

    async def _dispatch_message(self, websocket: Any, msg: dict[str, Any]) -> None:
        mtype = msg.get("type")

        if mtype == "PING":
            await websocket.send(json.dumps({"type": "PONG"}))
            return

        if mtype == "REPLAY_RESULT":
            self.touch_activity()
            req_id = str(msg.get("req_id") or "")
            entry = self._pending_replays.pop(req_id, None)
            if entry is not None:
                fut, _ = entry
                if not fut.done():
                    fut.set_result(msg)
            return

        if mtype == "CAPTURED_API":
            self.touch_activity()
            result = self.ingest_captured_api(msg)
            if result:
                cap_msg = (
                    f"[WSBridge] CAPTURED_API - {result['method']} "
                    f"{result['host']}{result['path_template']} "
                    f"(id={result['endpoint_id']}, drift={result['drift_status']})"
                )
                log.info(cap_msg)
                _safe_stderr_print(cap_msg)
                await websocket.send(json.dumps({"type": "CAPTURED_ACK", **result}))
            return

        if mtype == "WS_SESSION_OPEN":
            self.touch_activity()
            sid = str(msg.get("session_id") or "").strip()
            result = self.ingest_ws_open(msg)
            if result:
                open_msg = (
                    f"[WSBridge] WS_SESSION OPEN - {result['protocol'].upper()} "
                    f"{result['host']}{result['path']} (session={result['session_id']})"
                )
                log.info(open_msg)
                _safe_stderr_print(open_msg)
                await websocket.send(json.dumps({"type": "WS_ACK", "event": "open", "accepted": True, **result}))
            else:
                drop_msg = f"[WSBridge] WS_SESSION DROP - open rejected (session={sid})"
                log.warning(drop_msg)
                _safe_stderr_print(drop_msg)
                await websocket.send(json.dumps({"type": "WS_ACK", "event": "open", "accepted": False, "session_id": sid, "reason": "rejected"}))
            return

        if mtype == "WS_FRAMES":
            self.touch_activity()
            sid = str(msg.get("session_id") or "").strip()
            result = self.ingest_ws_frames(msg)
            if result:
                if result.get("inserted", 0) > 0:
                    frm_msg = (
                        f"[WSBridge] WS_SESSION FRAMES - {result.get('host', '')}{result.get('path', '')} "
                        f"+{result['inserted']} frames (total={result['frame_count']}, "
                        f"truncated={result['truncated']}, session={result['session_id']})"
                    )
                    log.info(frm_msg)
                    _safe_stderr_print(frm_msg)
                await websocket.send(json.dumps({"type": "WS_ACK", "event": "frames", "accepted": True, **result}))
            else:
                drop_msg = f"[WSBridge] WS_SESSION DROP - frames rejected (session={sid})"
                log.warning(drop_msg)
                _safe_stderr_print(drop_msg)
                await websocket.send(json.dumps({"type": "WS_ACK", "event": "frames", "accepted": False, "session_id": sid, "reason": "rejected"}))
            return

        if mtype == "WS_SESSION_CLOSE":
            self.touch_activity()
            result = self.ingest_ws_close(msg)
            if result:
                cls_msg = (
                    f"[WSBridge] WS_SESSION CLOSE - session={result['session_id']} "
                    f"(code={result.get('close_code')}, truncated={result['truncated']})"
                )
                log.info(cls_msg)
                _safe_stderr_print(cls_msg)
                await websocket.send(json.dumps({"type": "WS_ACK", "event": "close", "accepted": True, **result}))
            return

    def _resolve_template(self, host: str, method: str, clean_path: str, gql_op_name: str | None) -> str:
        """Resolve GraphQL #OpName or match existing compiled template, else apply strong_kind + name_params."""
        if gql_op_name:
            return f"{clean_path}#{gql_op_name}"

        existing = self.store.list_endpoints(host=host, method=method, limit=500)
        for ep in existing:
            if ep.host == host and "#" not in ep.path_template and _template_to_regex(ep.path_template).match(clean_path):
                return ep.path_template

        segs = [s for s in clean_path.split("/") if s]
        tpl_segs = ["{id}" if strong_kind(s) else s for s in segs]
        return name_params(tpl_segs)

    def ingest_captured_api(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Process a CAPTURED_API message into forge.db and update DriftMonitor."""
        self.touch_activity()
        url = str(msg.get("url") or "")
        method = str(msg.get("method") or "GET").upper()
        if method in ("OPTIONS", "HEAD") or is_static_or_analytics(url):
            return None

        try:
            status = int(msg.get("status") or 0)
        except (TypeError, ValueError):
            status = 0
        unreplayable = bool(msg.get("unreplayable", False))

        res_body = msg.get("res_body")
        if isinstance(res_body, str):
            try:
                res_body = json.loads(res_body)
            except Exception:
                return None
        if res_body is None:
            return None

        req_body = msg.get("req_body")
        if isinstance(req_body, str):
            try:
                req_body = json.loads(req_body)
            except Exception:
                req_body = None

        # Fixed 4-tuple signature from sniffer_core.normalize_endpoint:
        # (origin, clean_path, query_param_names, gql_op_name)
        origin, clean_path, query_param_names, gql_op_name = normalize_endpoint(
            method, url, req_body=req_body
        )
        parsed_origin = urlparse(origin)
        host = (parsed_origin.netloc or urlparse(url).netloc).lower()
        user_unlocked = msg.get("user_unlocked") is True
        if not host or is_host_blocked(host, user_unlocked=user_unlocked):
            return None
        clean_path = clean_path or "/"

        tpl = self._resolve_template(host, method, clean_path, gql_op_name)

        # Keep only non-cache-buster query params returned by normalize_endpoint, stripped of secrets
        raw_qs = parse_qs(urlparse(url).query, keep_blank_values=False)
        allowed_q = set(query_param_names or [])
        filtered_q = {
            k: raw_qs[k][0]
            for k in raw_qs
            if raw_qs[k] and k in allowed_q
        }
        safe_q = strip_sensitive_query(filtered_q)
        safe_headers = strip_sensitive_headers(msg.get("req_headers") or msg.get("headers"))

        ep_id = make_endpoint_id(host, method, tpl)
        existing = self.store.get_endpoint(ep_id)

        drift_status = "OK"
        d_score = 0.0
        violations_list: list[Any] = []

        is_err_env = _is_error_payload(res_body)
        safe_res_body = scrub_sensitive_payload(res_body)
        safe_req_body = scrub_sensitive_payload(req_body) if req_body is not None else None

        if (
            existing
            and existing.res_schema
            and existing.res_schema.n >= 1
            and 200 <= status < 300
            and not is_err_env
        ):
            viols = evaluate(existing.res_schema, safe_res_body)
            d_score = drift_score(viols)
            drift_status = existing.drift_monitor.feed(d_score)
            violations_list = [
                {"path": p, "kind": k, "weight": round(w, 4)}
                for p, k, w in sorted(viols)
            ]
            self.store.record_drift_event(
                endpoint_id=ep_id,
                http_status=status,
                drift_score=d_score,
                drift_status=drift_status,
                violations=violations_list,
                drift_monitor=existing.drift_monitor,
                note="captured_api",
            )

        res_acc = (
            S().add(safe_res_body)
            if 200 <= status < 300 and not is_err_env and drift_status == "OK"
            else None
        )
        q_acc = S().add(safe_q) if safe_q else None
        rb_acc = S().add(safe_req_body) if safe_req_body is not None else None
        masked_path = mask_sample_path(clean_path, tpl)

        rec = self.store.upsert_endpoint(
            host=host,
            method=method,
            path_template=tpl,
            sample_paths=[masked_path],
            req_headers=safe_headers,
            query_schema=q_acc,
            req_body_schema=rb_acc,
            res_schema=res_acc,
            res_skeleton=skeleton(safe_res_body) if 200 <= status < 300 and not is_err_env else None,
            status_codes=[status] if status else [],
            hits=1,
            unreplayable=unreplayable,
            drift_monitor=existing.drift_monitor if existing else None,
            drift_status=drift_status,
            last_drift_score=d_score,
            merge_existing=True,
        )
        return {
            "endpoint_id": rec.id,
            "host": rec.host,
            "method": rec.method,
            "path_template": rec.path_template,
            "unreplayable": rec.unreplayable,
            "drift_status": drift_status,
            "drift_score": round(d_score, 4),
            "violations": violations_list,
        }

    @staticmethod
    def _is_analytics_host(hostname: str) -> bool:
        h = (hostname or "").strip().lower().rstrip(".")
        if not h:
            return True
        if any(h.startswith(pref) for pref in ANALYTICS_HOST_PREFIXES):
            return True
        for bad in ANALYTICS_DOMAINS:
            if h == bad or h.endswith("." + bad):
                return True
        return False

    def _validate_ws_meta(self, msg: dict[str, Any]) -> tuple[str, str, str, str, str, bool] | None:
        """Validate & normalize WS/SSE metadata. Returns (session_id, host, protocol, url, path, user_unlocked) or None."""
        sid = str(msg.get("session_id") or "").strip()
        url = str(msg.get("url") or "").strip()
        if not sid or not url:
            return None
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").lower()
        if scheme not in ("ws", "wss", "http", "https") or not parsed.netloc:
            return None
        user_unlocked = msg.get("user_unlocked") is True
        hostname = (parsed.hostname or "").lower().rstrip(".")
        if not hostname or is_host_blocked(hostname, user_unlocked=user_unlocked) or self._is_analytics_host(hostname):
            return None
        host = parsed.netloc.lower()
        if is_host_blocked(host, user_unlocked=user_unlocked):
            return None
        raw_proto = str(msg.get("protocol") or "").strip().lower()
        if raw_proto == "sse":
            protocol = "sse"
        elif scheme == "wss":
            protocol = "wss"
        else:
            protocol = "ws"
        path = parsed.path or "/"
        return sid, host, protocol, url, path, user_unlocked

    def ingest_ws_open(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Persist a new WS/SSE session (defense-in-depth host & URL redaction)."""
        self.touch_activity()
        meta = self._validate_ws_meta(msg)
        if meta is None:
            return None
        sid, host, protocol, url, path, user_unlocked = meta
        started_at = msg.get("started_at")
        ts_start: float | None = None
        if started_at is not None:
            try:
                ts_start = float(started_at)
                if ts_start > 1e12:
                    ts_start /= 1000.0
            except (TypeError, ValueError):
                ts_start = None
        rec = self.store.open_ws_session(
            session_id=sid,
            host=host,
            protocol=protocol,
            url=url,
            path=path,
            subprotocol=str(msg.get("subprotocol") or ""),
            started_at=ts_start,
            user_unlocked=user_unlocked,
        )
        return {
            "session_id": rec.id,
            "host": rec.host,
            "protocol": rec.protocol,
            "path": rec.path,
        }

    def ingest_ws_frames(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Persist a batch of WS/SSE text/JSON/binary frames with hard caps and scrubbing."""
        self.touch_activity()
        sid = str(msg.get("session_id") or "").strip()
        raw_frames = msg.get("frames")
        if not sid or not isinstance(raw_frames, list) or not raw_frames:
            return None
        fallback_meta: dict[str, Any] | None = None
        if msg.get("url"):
            meta = self._validate_ws_meta(msg)
            if meta is None:
                return None
            _sid, host, protocol, url, path, user_unlocked = meta
            fallback_meta = {
                "host": host,
                "protocol": protocol,
                "url": url,
                "path": path,
                "subprotocol": str(msg.get("subprotocol") or ""),
                "started_at": msg.get("started_at"),
                "user_unlocked": user_unlocked,
            }
        # Never allow ingesting frames for an unknown session without validated metadata
        if fallback_meta is None and self.store.get_ws_session(sid) is None:
            return None
        return self.store.append_ws_frames(sid, raw_frames, fallback_meta=fallback_meta)

    def ingest_ws_close(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        """Mark an existing WS/SSE session closed."""
        self.touch_activity()
        sid = str(msg.get("session_id") or "").strip()
        if not sid:
            return None
        close_code = msg.get("close_code")
        truncated = bool(msg.get("truncated", False))
        ended_at = msg.get("ended_at")
        ok = self.store.close_ws_session(
            sid,
            close_code=close_code,
            truncated=truncated,
            ended_at=ended_at,
        )
        if not ok:
            return None
        return {
            "session_id": sid,
            "close_code": close_code,
            "truncated": truncated,
        }

    async def execute_fetch(
        self,
        *,
        host: str,
        method: str,
        path: str,
        query: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        body: Any = None,
        timeout: float = 25.0,
    ) -> dict[str, Any]:
        """Dispatch REPLAY_FETCH to the connected Chrome Extension and await REPLAY_RESULT."""
        if not self._clients:
            raise RuntimeError(
                "Chua co Chrome Extension ket noi toi WebSocket Bridge "
                f"(ws://{self.host}:{self.port}). Hay mo trinh duyet va ket noi Extension."
            )

        ws = next(iter(self._clients))
        req_id = uuid.uuid4().hex
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[dict[str, Any]] = loop.create_future()
        self._pending_replays[req_id] = (fut, ws)

        # Strip synthetic GraphQL #OpName suffix before building HTTP URL
        http_path = path.split("#", 1)[0]
        scheme = "https"
        origin = f"{scheme}://{host}"
        qs = urlencode(query, doseq=True) if query else ""
        full_url = f"{origin}{http_path}" + (f"?{qs}" if qs else "")

        payload = {
            "type": "REPLAY_FETCH",
            "req_id": req_id,
            "origin": origin,
            "url": full_url,
            "method": method.upper(),
            "headers": strip_sensitive_headers(headers),
            "body": body,
        }
        try:
            self.touch_activity()
            await ws.send(json.dumps(payload))
            return await asyncio.wait_for(fut, timeout=timeout)
        finally:
            self._pending_replays.pop(req_id, None)

    async def start(self) -> None:
        try:
            if _WS_ASYNCIO_API:
                self._server = await ws_serve(
                    self._handle_client,
                    self.host,
                    self.port,
                    process_request=self._process_request_v13,
                    max_size=MAX_WS_MESSAGE_BYTES,
                )
            else:
                self._server = await ws_serve(
                    self._handle_client,
                    self.host,
                    self.port,
                    process_request=self._process_request_legacy,
                    max_size=MAX_WS_MESSAGE_BYTES,
                )
        except OSError as exc:
            raise RuntimeError(
                f"Cannot bind ws://{self.host}:{self.port} ({exc}). "
                "Another ghost-forge instance may already be running on this port. "
                f"Stop it with 'python cli.py stop --port {self.port}' or pass --port <port>."
            ) from exc
        self.last_activity_ts = time.monotonic()
        msg = (
            f"[WSBridge] v0.3.0 Listening on ws://{self.host}:{self.actual_port} "
            f"(db={self.store.db_path.resolve()}, Origin: chrome-extension://*, "
            "run 'python cli.py token' to view pairing token)"
        )
        log.info(msg)
        _safe_stderr_print(msg)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None


async def _run_standalone_bridge_async(
    *,
    db_path: str | Path,
    host: str,
    port: int,
    pairing_token: str | None,
    allowed_ext_id: str | None,
    idle_timeout: float,
    log_file: str | Path | None,
) -> int:
    logger, formatter, handlers = configure_bridge_logging(
        log_file,
        secrets_to_redact=[pairing_token] if pairing_token else None,
    )
    prev_hook = install_exception_hooks(logger)
    lock = BridgeSingletonLock(port)
    stop_signal = BridgeStopSignal(port)
    bridge: WSBridge | None = None

    try:
        if not lock.acquire():
            already_msg = (
                f'Ghost Forge Bridge da dang chay tren cong {port} - thoat em (exit 0).'
            )
            logger.info(already_msg)
            _safe_stderr_print(f"[WSBridge] {already_msg}")
            return 0

        store = ForgeStore(db_path)
        bridge = WSBridge(
            store,
            host=host,
            port=port,
            pairing_token=pairing_token,
            allowed_ext_id=allowed_ext_id,
            idle_timeout=idle_timeout,
        )
        formatter.add_secret(bridge.pairing_token)
        stop_signal.open()

        loop = asyncio.get_running_loop()
        install_asyncio_exception_handler(loop, logger)

        await bridge.start()
        logger.info(
            'Bridge standalone khoi dong tren ws://%s:%d (idle_timeout=%.1fs). Chay "python cli.py token" de xem pairing token.',
            bridge.host,
            bridge.actual_port,
            bridge.idle_timeout,
        )

        poll_interval = 0.1
        if idle_timeout > 0:
            poll_interval = max(0.02, min(0.1, idle_timeout / 10.0))

        while True:
            if stop_signal.is_set():
                logger.info('Nhan tin hieu stop tren cong %d - dang dong Bridge sach se.', port)
                break
            if bridge.is_idle():
                logger.info(
                    'Bridge dat idle timeout (%.1fs, khong con hoat dong nghiep vu) - tu thoat em (exit 0).',
                    bridge.idle_timeout,
                )
                break
            await asyncio.sleep(poll_interval)
        return 0
    except (KeyboardInterrupt, asyncio.CancelledError):
        logger.info("Bridge nhan yeu cau ngat - dang dong sach se.")
        return 0
    except Exception:
        logger.exception("Bridge dung do loi khong mong doi")
        raise
    finally:
        if bridge is not None:
            try:
                await bridge.stop()
            except Exception:
                logger.exception("Loi khi dong WSBridge")
        stop_signal.close()
        lock.release()
        sys.excepthook = prev_hook
        _close_handlers(logger, handlers)


def run_standalone_bridge(
    *,
    db_path: str | Path = "forge.db",
    host: str = "127.0.0.1",
    port: int = 8765,
    pairing_token: str | None = None,
    allowed_ext_id: str | None = None,
    idle_timeout: float = DEFAULT_IDLE_TIMEOUT,
    log_file: str | Path | None = None,
) -> int:
    """Run standalone WSBridge with singleton lock, stop signal, rotating log, and idle exit."""
    ensure_safe_stdio()
    return asyncio.run(
        _run_standalone_bridge_async(
            db_path=db_path,
            host=host,
            port=port,
            pairing_token=pairing_token,
            allowed_ext_id=allowed_ext_id,
            idle_timeout=idle_timeout,
            log_file=log_file,
        )
    )


def main(argv: list[str] | None = None) -> int:
    """Standalone CLI entry point (pythonw-safe)."""
    ensure_safe_stdio()
    parser = argparse.ArgumentParser(
        prog="ws_bridge",
        description="Run standalone Ghost Forge WebSocket Bridge.",
    )
    parser.add_argument("--db", default="forge.db", help="SQLite DB path (default: forge.db).")
    parser.add_argument("--host", default="127.0.0.1", help="Loopback bind host (default: 127.0.0.1).")
    parser.add_argument("--port", type=int, default=8765, help="WebSocket port (default: 8765).")
    parser.add_argument("--token", default=None, help="Pairing token override.")
    parser.add_argument("--allowed-ext-id", default=None, help="Optional Chrome Extension ID pin.")
    parser.add_argument(
        "--idle-timeout",
        type=float,
        default=DEFAULT_IDLE_TIMEOUT,
        help="Auto-exit after idle seconds with no real activity (default: 1800, 0 to disable).",
    )
    parser.add_argument("--log-file", default="bridge.log", help="Rotating log file path (default: bridge.log).")
    args = parser.parse_args(argv)
    try:
        return run_standalone_bridge(
            db_path=args.db,
            host=args.host,
            port=args.port,
            pairing_token=args.token,
            allowed_ext_id=args.allowed_ext_id,
            idle_timeout=args.idle_timeout,
            log_file=args.log_file,
        )
    except (RuntimeError, ValueError) as exc:
        _safe_stderr_print(f"Error: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())