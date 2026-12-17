"""Pure-Python MCP stdio JSON-RPC 2.0 server exposing 3 fixed Meta-Tools.

Tools exposed:
1. list_live_endpoints  - Browse discovered API endpoints from forge.db.
2. inspect_endpoint     - Inspect JSON Schema (via sniffer_core.to_json_schema),
                          PII-safe skeleton, unreplayable flag, and drift history.
3. call_live_api        - Execute REPLAY_FETCH through WSBridge (GET-only by default,
                          1 req / 1.5s rate limit, real-time DriftMonitor + 401 guard).

Zero external MCP dependencies: speaks MCP JSON-RPC 2.0 directly over stdin/stdout.
All diagnostics go to stderr so stdout remains valid JSON-RPC.
"""

from __future__ import annotations

import asyncio
import json
import sys
import time
from collections import defaultdict
from typing import Any
from urllib.parse import quote

from forge_store import ForgeStore, export_json_schema, summarize_S
from sniffer_core import drift_score, evaluate
from ws_bridge import WSBridge

PROTOCOL_VERSION = "2024-11-05"
SERVER_INFO = {"name": "api-forge-mcp", "version": "0.1.0"}

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "list_live_endpoints",
        "description": (
            "List discovered web API endpoints stored in forge.db (from HAR files or "
            "live CAPTURED_API sniffing), including hit counts, unreplayable flags, "
            "and DriftMonitor health status."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Optional domain substring filter (e.g. 'api.example.com').",
                },
                "method": {
                    "type": "string",
                    "description": "Optional HTTP method filter (e.g. 'GET', 'POST').",
                },
                "search": {
                    "type": "string",
                    "description": "Optional substring filter on path template or host.",
                },
                "limit": {
                    "type": "integer",
                    "description": "Maximum endpoints to return (default 50, max 200).",
                    "default": 50,
                },
            },
        },
    },
    {
        "name": "inspect_endpoint",
        "description": (
            "Inspect the full JSON Schema (from sniffer_core.to_json_schema), path parameters, "
            "query schema, request body schema, PII-safe response skeleton, unreplayable status, "
            "and recent drift history for a specific endpoint_id."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["endpoint_id"],
            "properties": {
                "endpoint_id": {
                    "type": "string",
                    "description": "The endpoint_id returned by list_live_endpoints.",
                }
            },
        },
    },
    {
        "name": "call_live_api",
        "description": (
            "Replay a discovered endpoint live inside the user's authenticated browser tab "
            "via REPLAY_FETCH over the local WebSocket Bridge. Read-only (GET) and rate-limited "
            "(1 req / 1.5s) by default. Automatically runs sniffer_core DriftMonitor and 401 Auth Expired checks."
        ),
        "inputSchema": {
            "type": "object",
            "required": ["endpoint_id"],
            "properties": {
                "endpoint_id": {
                    "type": "string",
                    "description": "Target endpoint_id from list_live_endpoints.",
                },
                "path_params": {
                    "type": "object",
                    "description": "Key-value map for {param} placeholders in path_template.",
                },
                "query": {
                    "type": "object",
                    "description": "Optional query string parameters.",
                },
                "body": {
                    "description": "Optional JSON body (only allowed if server permits mutations).",
                },
                "headers": {
                    "type": "object",
                    "description": "Optional non-sensitive request headers (Cookie/Auth are stripped).",
                },
                "allow_mutation": {
                    "type": "boolean",
                    "description": "Explicitly confirm a non-GET call (requires server --allow-mutations).",
                    "default": False,
                },
            },
        },
    },
]


class HostRateLimiter:
    """Enforces a minimum interval (seconds) between requests per host."""

    def __init__(self, min_interval_sec: float = 1.5) -> None:
        self.min_interval = max(0.0, float(min_interval_sec))
        self._locks: dict[str, asyncio.Lock] = defaultdict(asyncio.Lock)
        self._last_call: dict[str, float] = {}

    async def acquire(self, host: str) -> float:
        """Wait if needed and return actual wait duration in seconds."""
        if self.min_interval <= 0:
            return 0.0
        async with self._locks[host]:
            now = time.monotonic()
            prev = self._last_call.get(host)
            waited = 0.0
            if prev is not None:
                elapsed = now - prev
                if elapsed < self.min_interval:
                    waited = self.min_interval - elapsed
                    await asyncio.sleep(waited)
            self._last_call[host] = time.monotonic()
            return waited


class MCPServer:
    """JSON-RPC 2.0 MCP server wired to ForgeStore and WSBridge."""

    def __init__(
        self,
        store: ForgeStore,
        bridge: WSBridge,
        *,
        allow_mutations: bool = False,
        rate_limit_sec: float = 1.5,
    ) -> None:
        self.store = store
        self.bridge = bridge
        self.allow_mutations = allow_mutations
        self.limiter = HostRateLimiter(rate_limit_sec)

    # ================= TOOL HANDLERS =================

    async def tool_list_live_endpoints(self, args: dict[str, Any]) -> dict[str, Any]:
        limit = min(max(int(args.get("limit") or 50), 1), 200)
        eps = self.store.list_endpoints(
            host=args.get("host"),
            method=args.get("method"),
            search=args.get("search"),
            limit=limit,
        )
        return {
            "bridge_connected": self.bridge.connected_clients > 0,
            "connected_extensions": self.bridge.connected_clients,
            "mutations_enabled": self.allow_mutations,
            "rate_limit_sec": self.limiter.min_interval,
            "count": len(eps),
            "endpoints": [
                {
                    "endpoint_id": ep.id,
                    "host": ep.host,
                    "method": ep.method,
                    "path_template": ep.path_template,
                    "path_params": ep.path_params(),
                    "hit_count": ep.hit_count,
                    "unreplayable": ep.unreplayable,
                    "drift_status": ep.drift_status,
                    "last_drift_score": round(ep.last_drift_score, 4),
                    "status_codes": ep.status_codes,
                }
                for ep in eps
            ],
        }

    async def tool_inspect_endpoint(self, args: dict[str, Any]) -> dict[str, Any]:
        ep_id = str(args.get("endpoint_id") or "").strip()
        ep = self.store.get_endpoint(ep_id)
        if not ep:
            return {"error": f"Khong tim thay endpoint_id '{ep_id}' trong forge.db."}

        return {
            "endpoint_id": ep.id,
            "host": ep.host,
            "method": ep.method,
            "path_template": ep.path_template,
            "path_params": ep.path_params(),
            "sample_paths": ep.sample_paths,
            "unreplayable": ep.unreplayable,
            "safe_req_headers": ep.req_headers,
            "query_schema": export_json_schema(ep.query_schema),
            "req_body_schema": export_json_schema(ep.req_body_schema),
            "res_schema": export_json_schema(ep.res_schema),
            "res_schema_compact": summarize_S(ep.res_schema),
            "res_skeleton": ep.res_skeleton,
            "status_codes": ep.status_codes,
            "hit_count": ep.hit_count,
            "drift": {
                "status": ep.drift_status,
                "ewma": round(ep.drift_monitor.ewma, 4),
                "last_score": round(ep.last_drift_score, 4),
                "recent_history": self.store.get_drift_history(ep.id, limit=5),
            },
        }

    async def tool_call_live_api(self, args: dict[str, Any]) -> dict[str, Any]:
        ep_id = str(args.get("endpoint_id") or "").strip()
        ep = self.store.get_endpoint(ep_id)
        if not ep:
            return {"error": f"Khong tim thay endpoint_id '{ep_id}' trong forge.db."}

        # 1) Safety gate: GET-only by default
        if ep.method != "GET":
            if not self.allow_mutations:
                return {
                    "blocked": True,
                    "reason": "READ_ONLY_DEFAULT",
                    "message": (
                        f"Chan request {ep.method} {ep.path_template}: mac dinh chi cho phep GET "
                        "de tranh rui ro sua/xoa du lieu hoac khoa tai khoan. "
                        "Khoi dong lai server voi --allow-mutations neu ban thuc su can ghi du lieu."
                    ),
                }
            if not args.get("allow_mutation", False):
                return {
                    "blocked": True,
                    "reason": "MUTATION_CONFIRMATION_REQUIRED",
                    "message": (
                        f"Endpoint {ep.method} {ep.path_template} la thao tac ghi. "
                        "Truyen allow_mutation=true de xac nhan."
                    ),
                }

        # 2) Build concrete path from path_template
        path_params = args.get("path_params") or {}
        concrete_path = ep.path_template
        missing = [p for p in ep.path_params() if p not in path_params]
        if missing:
            return {
                "error": "MISSING_PATH_PARAMS",
                "missing_params": missing,
                "path_template": ep.path_template,
            }
        for k, v in path_params.items():
            concrete_path = concrete_path.replace(
                "{" + str(k) + "}", quote(str(v), safe="")
            )

        # 3) Rate limit per host
        waited = await self.limiter.acquire(ep.host)

        # 4) Dispatch REPLAY_FETCH through Chrome Extension bridge
        try:
            resp = await self.bridge.execute_fetch(
                host=ep.host,
                method=ep.method,
                path=concrete_path,
                query=args.get("query") or {},
                headers=args.get("headers") or {},
                body=args.get("body"),
            )
        except Exception as exc:
            return {
                "error": "BRIDGE_ERROR",
                "message": str(exc),
                "endpoint_id": ep.id,
            }

        if resp.get("error"):
            return {
                "error": "BROWSER_FETCH_ERROR",
                "message": str(resp.get("error")),
                "endpoint_id": ep.id,
                "unreplayable": ep.unreplayable,
            }

        status = int(resp.get("status") or 0)
        raw_body = resp.get("body")
        parsed_body = raw_body
        if isinstance(raw_body, str):
            try:
                parsed_body = json.loads(raw_body)
            except Exception:
                parsed_body = raw_body

        result: dict[str, Any] = {
            "endpoint_id": ep.id,
            "host": ep.host,
            "method": ep.method,
            "path": concrete_path,
            "http_status": status,
            "rate_limit_wait_sec": round(waited, 3),
            "unreplayable": ep.unreplayable,
            "data": parsed_body,
        }
        if ep.unreplayable:
            result["unreplayable_note"] = (
                "Endpoint nay duoc danh dau unreplayable (co the yeu cau chu ky dong/nonce tu trang web)."
            )

        # 5) Immediate 401 / 403 Auth Expired detection
        if status in (401, 403):
            warning_msg = (
                f"{status} Auth Expired: Phien dang nhap tren tab {ep.host} da het han hoac "
                "bi tu choi quyen. Hay dang nhap lai tren trinh duyet roi goi lai."
            )
            self.store.record_drift_event(
                endpoint_id=ep.id,
                http_status=status,
                drift_score=1.0,
                drift_status="AUTH_EXPIRED",
                violations=[{"path": "$", "kind": "auth_expired", "weight": 1.0}],
                drift_monitor=ep.drift_monitor,
                note=warning_msg,
            )
            result["auth_warning"] = warning_msg
            result["drift_status"] = "AUTH_EXPIRED"
            return result

        # 6) Real-time sniffer_core Drift evaluation on JSON response
        if 200 <= status < 300 and ep.res_schema is not None and not isinstance(parsed_body, str):
            viols = evaluate(ep.res_schema, parsed_body)
            d_score = drift_score(viols)
            d_status = ep.drift_monitor.feed(d_score)
            viol_list = [
                {"path": p, "kind": k, "weight": round(w, 4)}
                for p, k, w in sorted(viols)
            ]
            self.store.record_drift_event(
                endpoint_id=ep.id,
                http_status=status,
                drift_score=d_score,
                drift_status=d_status,
                violations=viol_list,
                drift_monitor=ep.drift_monitor,
                note="live_mcp_call",
            )
            result["drift_status"] = d_status
            result["drift_score"] = round(d_score, 4)
            if d_status in ("DRIFTING", "BROKEN"):
                result["drift_warning"] = (
                    f"CANH BAO SCHEMA {d_status} (score={d_score:.2f}, ewma={ep.drift_monitor.ewma:.2f}): "
                    "Cau truc JSON tra ve da thay doi so voi schema goc. "
                    "Hay kiem tra violations hoac thu thap lai traffic."
                )
                result["drift_violations"] = viol_list

        return result

    # ================= JSON-RPC 2.0 DISPATCH =================

    async def handle_rpc(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        method = msg.get("method")
        req_id = msg.get("id")
        params = msg.get("params") or {}

        if req_id is None:
            return None

        try:
            if method == "initialize":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": PROTOCOL_VERSION,
                        "capabilities": {"tools": {}},
                        "serverInfo": SERVER_INFO,
                    },
                }

            if method == "ping":
                return {"jsonrpc": "2.0", "id": req_id, "result": {}}

            if method == "tools/list":
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {"tools": TOOL_DEFINITIONS},
                }

            if method == "tools/call":
                tname = params.get("name")
                targs = params.get("arguments") or {}
                if tname == "list_live_endpoints":
                    payload = await self.tool_list_live_endpoints(targs)
                elif tname == "inspect_endpoint":
                    payload = await self.tool_inspect_endpoint(targs)
                elif tname == "call_live_api":
                    payload = await self.tool_call_live_api(targs)
                else:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32601, "message": f"Unknown tool: {tname}"},
                    }
                is_err = bool(payload.get("error") or payload.get("blocked"))
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(payload, ensure_ascii=False, indent=2),
                            }
                        ],
                        "isError": is_err,
                    },
                }

            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": str(exc)},
            }

    async def serve_stdio(self) -> None:
        """Read newline-delimited JSON-RPC from stdin and write responses to stdout."""
        loop = asyncio.get_running_loop()
        print("[MCPServer] Ready on stdio (3 meta-tools: list_live_endpoints, inspect_endpoint, call_live_api)", file=sys.stderr, flush=True)

        while True:
            line = await loop.run_in_executor(None, sys.stdin.readline)
            if not line:
                break
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                err = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
                sys.stdout.write(json.dumps(err) + "\n")
                sys.stdout.flush()
                continue

            resp = await self.handle_rpc(msg)
            if resp is not None:
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()