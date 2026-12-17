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

import asyncio
import hmac
import http
import json
import logging
import re
import sys
import uuid
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

from forge_store import (
    ForgeStore,
    is_sensitive_host,
    make_endpoint_id,
    mask_sample_path,
    scrub_sensitive_payload,
    strip_sensitive_headers,
    strip_sensitive_query,
)
from har_loader import is_static_or_analytics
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
    ) -> None:
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError(f"Refusing non-loopback bind host: {host}")
        self.store = store
        self.host = host
        self.port = port
        self.pairing_token = store.get_or_create_pairing_token(pairing_token)
        self.allowed_ext_id = allowed_ext_id.strip() if allowed_ext_id else None

        self._server: Any = None
        self._clients: set[Any] = set()
        self._pending_replays: dict[str, tuple[asyncio.Future[dict[str, Any]], Any]] = {}

    @property
    def connected_clients(self) -> int:
        return len(self._clients)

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
        log.info("Chrome extension connected (active=%d)", len(self._clients))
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
            req_id = str(msg.get("req_id") or "")
            entry = self._pending_replays.pop(req_id, None)
            if entry is not None:
                fut, _ = entry
                if not fut.done():
                    fut.set_result(msg)
            return

        if mtype == "CAPTURED_API":
            result = self.ingest_captured_api(msg)
            if result:
                await websocket.send(json.dumps({"type": "CAPTURED_ACK", **result}))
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
        if not host or is_sensitive_host(host):
            return None
        clean_path = clean_path or "/"

        tpl = self._resolve_template(host, method, clean_path, gql_op_name)

        # Keep only non-cache-buster query params returned by normalize_endpoint, stripped of secrets
        raw_qs = parse_qs(urlparse(url).query, keep_blank_values=False)
        allowed_q = set(query_param_names or [])
        filtered_q = {
            k: raw_qs[k][0]
            for k in raw_qs
            if raw_qs[k] and (not allowed_q or k in allowed_q)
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
            "path_template": rec.path_template,
            "unreplayable": rec.unreplayable,
            "drift_status": drift_status,
            "drift_score": round(d_score, 4),
            "violations": violations_list,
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
        scheme = "http" if host.startswith(("localhost", "127.0.0.1")) else "https"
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
                "Stop the other process or pass --port <port>."
            ) from exc
        print(
            f"[WSBridge] Listening on ws://{self.host}:{self.port} "
            "(Origin: chrome-extension://*, run 'python cli.py token' to view pairing token)",
            file=sys.stderr,
            flush=True,
        )

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None