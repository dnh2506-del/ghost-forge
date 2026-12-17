"""Unified CLI for the deterministic API compiler, OpenTabs exporter, and Live MCP + WS Bridge.

Commands:
  python cli.py compile <file1.har> [file2.har ...] [--db forge.db] [--min-fanout 3]
  python cli.py export --target opentabs [--db forge.db] [--host domain] [--out ./export]
  python cli.py serve [--db forge.db] [--host 127.0.0.1] [--port 8765] [--rate-limit 1.5]
  python cli.py token [--db forge.db]
  python cli.py reset-schema <endpoint_id> [--db forge.db]
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from forge_store import DEFAULT_DB_PATH, ForgeStore
from har_loader import load_har_files
from mcp_server import MCPServer
from opentabs_exporter import export_opentabs_plugin
from ws_bridge import WSBridge


def cmd_compile(args: argparse.Namespace) -> int:
    if args.min_fanout < 2:
        print("Error: --min-fanout must be >= 2.", file=sys.stderr)
        return 1
    missing = [p for p in args.har_files if not Path(p).is_file()]
    if missing:
        print(f"Loi: Khong tim thay file HAR: {', '.join(missing)}", file=sys.stderr)
        return 1

    summary = load_har_files(
        args.har_files,
        db_path=args.db,
        min_fanout=args.min_fanout,
    )
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    if args.target != "opentabs":
        print(f"Loi: Target chua duoc ho tro: {args.target}", file=sys.stderr)
        return 1

    try:
        summary = export_opentabs_plugin(
            db_path=args.db,
            host=args.host,
            output_dir=args.out,
            plugin_name=args.name,
            include_mutations=args.include_mutations,
        )
    except ValueError as exc:
        print(f"Loi: {exc}", file=sys.stderr)
        return 1

    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


async def _run_serve(args: argparse.Namespace) -> int:
    store = ForgeStore(args.db)
    bridge = WSBridge(
        store,
        host=args.host,
        port=args.port,
        pairing_token=args.token,
        allowed_ext_id=args.allowed_ext_id,
    )
    mcp = MCPServer(
        store,
        bridge,
        allow_mutations=args.allow_mutations,
        rate_limit_sec=args.rate_limit,
    )

    await bridge.start()
    try:
        if args.ws_only:
            print("[CLI] Running in --ws-only mode (Ctrl+C to stop)", file=sys.stderr, flush=True)
            await asyncio.Future()
        else:
            await mcp.serve_stdio()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await bridge.stop()
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        return asyncio.run(_run_serve(args))
    except KeyboardInterrupt:
        return 0
    except (RuntimeError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


def cmd_token(args: argparse.Namespace) -> int:
    store = ForgeStore(args.db)
    print(store.get_or_create_pairing_token())
    return 0


def cmd_reset_schema(args: argparse.Namespace) -> int:
    store = ForgeStore(args.db)
    ok = store.reset_endpoint_schema(args.endpoint_id)
    if not ok:
        print(f"Error: endpoint_id '{args.endpoint_id}' not found in {args.db}", file=sys.stderr)
        return 1
    print(json.dumps({"reset": True, "endpoint_id": args.endpoint_id}, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ghost-forge",
        description="Deterministic HAR/Live API compiler -> OpenTabs Plugin & Live MCP Server.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # 1) compile
    p_comp = sub.add_parser(
        "compile",
        help="Compile 1 or more .har files into SQLite (forge.db) using sniffer_core.",
    )
    p_comp.add_argument("har_files", nargs="+", help="Path(s) to .har files.")
    p_comp.add_argument("--db", default=DEFAULT_DB_PATH, help="SQLite DB path (default: forge.db).")
    p_comp.add_argument(
        "--min-fanout",
        type=int,
        default=3,
        help="Minimum sibling fanout for sniffer_core.collapse() (default: 3).",
    )
    p_comp.set_defaults(func=cmd_compile)

    # 2) export
    p_exp = sub.add_parser(
        "export",
        help="Export compiled schemas from forge.db to an external target (e.g. opentabs).",
    )
    p_exp.add_argument(
        "--target",
        required=True,
        choices=["opentabs"],
        help="Export target format.",
    )
    p_exp.add_argument("--db", default=DEFAULT_DB_PATH, help="SQLite DB path (default: forge.db).")
    p_exp.add_argument("--host", default=None, help="Filter endpoints by host domain.")
    p_exp.add_argument("--out", default="./export", help="Output directory (default: ./export).")
    p_exp.add_argument("--name", default=None, help="Override OpenTabs plugin slug name.")
    p_exp.add_argument(
        "--include-mutations",
        action="store_true",
        help="Include POST/PUT/PATCH/DELETE endpoints (default exports GET-only).",
    )
    p_exp.set_defaults(func=cmd_export)

    # 3) serve
    p_srv = sub.add_parser(
        "serve",
        help="Run the local WebSocket Bridge (127.0.0.1:8765) + MCP stdio server concurrently.",
    )
    p_srv.add_argument("--db", default=DEFAULT_DB_PATH, help="SQLite DB path (default: forge.db).")
    p_srv.add_argument("--host", default="127.0.0.1", help="Loopback bind host (default: 127.0.0.1).")
    p_srv.add_argument("--port", type=int, default=8765, help="WebSocket port (default: 8765).")
    p_srv.add_argument("--token", default=None, help="Pairing token (default: auto-generated & saved in forge.db).")
    p_srv.add_argument(
        "--allowed-ext-id",
        default=None,
        help="Optional Chrome Extension ID to pin exact Origin (chrome-extension://<id>).",
    )
    p_srv.add_argument(
        "--rate-limit",
        type=float,
        default=1.5,
        help="Min seconds between live calls per host (default: 1.5).",
    )
    p_srv.add_argument(
        "--allow-mutations",
        action="store_true",
        help="Allow POST/PUT/PATCH/DELETE via call_live_api (default: GET-only).",
    )
    p_srv.add_argument(
        "--ws-only",
        action="store_true",
        help="Run only the WebSocket Bridge without reading MCP JSON-RPC from stdin.",
    )
    p_srv.set_defaults(func=cmd_serve)

    # 4) token
    p_tok = sub.add_parser(
        "token",
        help="Print (or initialize) the persistent WebSocket Pairing Token stored in forge.db.",
    )
    p_tok.add_argument("--db", default=DEFAULT_DB_PATH, help="SQLite DB path (default: forge.db).")
    p_tok.set_defaults(func=cmd_token)

    # 5) reset-schema
    p_rst = sub.add_parser(
        "reset-schema",
        help="Clear compiled response schema and DriftMonitor for an endpoint so it can re-baseline.",
    )
    p_rst.add_argument("endpoint_id", help="Target endpoint_id to reset.")
    p_rst.add_argument("--db", default=DEFAULT_DB_PATH, help="SQLite DB path (default: forge.db).")
    p_rst.set_defaults(func=cmd_reset_schema)

    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf):
            try:
                reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())