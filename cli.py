"""Unified CLI for the deterministic API compiler, Auto-Mock Server, OpenTabs exporter, and Live MCP + WS Bridge.

Commands:
  python cli.py compile <file1.har> [file2.har ...] [--db forge.db] [--min-fanout 3]
  python cli.py export --target opentabs [--db forge.db] [--host domain] [--out ./export]
  python cli.py serve [--db forge.db] [--host 127.0.0.1] [--port 8765] [--rate-limit 1.5]
  python cli.py mock [--db forge.db] [--port 8766] [--seed 42] [--domain <host>]
  python cli.py replay-ws [--db forge.db] [--port 8767] [--speed 1.0] [--loop] [--max-delay 5.0] [--domain <host>] [--session <id>] [--list]
  python cli.py stop [--port 8765]
  python cli.py install-shortcut [--desktop-only | --startmenu-only] [--port 8765] [--idle-timeout 1800]
  python cli.py uninstall-shortcut
  python cli.py shortcut-status
  python cli.py token [--db forge.db]
  python cli.py reset-schema <endpoint_id> [--db forge.db]
  python cli.py prune (--domain <domain> | --all --yes) [--db forge.db]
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
from mock_server import DEFAULT_MOCK_HOST, DEFAULT_MOCK_PORT, DEFAULT_MOCK_SEED, run_mock_server
from opentabs_exporter import export_opentabs_plugin
from shortcut_win import (
    DEFAULT_BRIDGE_PORT,
    DEFAULT_IDLE_TIMEOUT as DEFAULT_SHORTCUT_IDLE_TIMEOUT,
    UnsupportedPlatformError,
    install_shortcuts,
    shortcut_status,
    uninstall_shortcuts,
)
from ws_bridge import (
    DEFAULT_IDLE_TIMEOUT,
    WSBridge,
    ensure_safe_stdio,
    run_standalone_bridge,
    signal_bridge_stop,
)
from ws_replay import (
    DEFAULT_MAX_DELAY,
    DEFAULT_REPLAY_HOST,
    DEFAULT_REPLAY_PORT,
    DEFAULT_REPLAY_SPEED,
    load_ws_sessions_readonly,
    run_ws_replay_server,
)

VERSION = "0.3.0"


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
    # Embedded WSBridge inside MCPServer must never auto-exit on idle.
    bridge = WSBridge(
        store,
        host=args.host,
        port=args.port,
        pairing_token=args.token,
        allowed_ext_id=args.allowed_ext_id,
        idle_timeout=0.0,
    )
    mcp = MCPServer(
        store,
        bridge,
        allow_mutations=args.allow_mutations,
        rate_limit_sec=args.rate_limit,
    )

    await bridge.start()
    try:
        await mcp.serve_stdio()
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await bridge.stop()
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        if args.ws_only:
            return run_standalone_bridge(
                db_path=args.db,
                host=args.host,
                port=args.port,
                pairing_token=args.token,
                allowed_ext_id=args.allowed_ext_id,
                idle_timeout=args.idle_timeout,
                log_file=args.log_file,
            )
        return asyncio.run(_run_serve(args))
    except KeyboardInterrupt:
        return 0
    except (RuntimeError, ValueError, OSError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


def cmd_mock(args: argparse.Namespace) -> int:
    try:
        return run_mock_server(
            args.db,
            host=args.host,
            port=args.port,
            seed=args.seed,
            domain=args.domain,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Loi: {exc}", file=sys.stderr)
        return 1


def cmd_replay_ws(args: argparse.Namespace) -> int:
    try:
        if args.list:
            sessions = load_ws_sessions_readonly(args.db, domain=args.domain)
            print(json.dumps({"count": len(sessions), "sessions": sessions}, ensure_ascii=False, indent=2))
            return 0
        return run_ws_replay_server(
            args.db,
            host=args.host,
            port=args.port,
            speed=args.speed,
            loop=args.loop,
            max_delay=args.max_delay,
            domain=args.domain,
            default_session=args.session,
        )
    except (FileNotFoundError, ValueError, OSError) as exc:
        print(f"Loi: {exc}", file=sys.stderr)
        return 1


def cmd_stop(args: argparse.Namespace) -> int:
    try:
        signaled = signal_bridge_stop(args.port)
    except OSError as exc:
        print(f"Loi khi gui tin hieu stop cho cong {args.port}: {exc}", file=sys.stderr)
        return 1
    if signaled:
        print(f'Da gui tin hieu dung sach cho Ghost Forge Bridge tren cong {args.port}.')
    else:
        print(f'Khong tim thay Ghost Forge Bridge dang chay tren cong {args.port}.')
    return 0


def cmd_install_shortcut(args: argparse.Namespace) -> int:
    try:
        summary = install_shortcuts(
            desktop_only=args.desktop_only,
            startmenu_only=args.startmenu_only,
            port=args.port,
            idle_timeout=args.idle_timeout,
        )
    except UnsupportedPlatformError as exc:
        print(str(exc))
        return 0
    except (RuntimeError, ValueError, OSError) as exc:
        print(f"Loi: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def cmd_uninstall_shortcut(_args: argparse.Namespace) -> int:
    try:
        summary = uninstall_shortcuts()
    except UnsupportedPlatformError as exc:
        print(str(exc))
        return 0
    except (RuntimeError, OSError) as exc:
        print(f"Loi: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


def cmd_shortcut_status(_args: argparse.Namespace) -> int:
    try:
        summary = shortcut_status()
    except UnsupportedPlatformError as exc:
        print(str(exc))
        return 0
    except (RuntimeError, OSError) as exc:
        print(f"Loi: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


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


def cmd_prune(args: argparse.Namespace) -> int:
    if args.domain and args.all:
        print("Loi: Khong the dung dong thoi --domain va --all.", file=sys.stderr)
        return 1
    if not args.domain and not args.all:
        print("Loi: Thieu tham so. Hay chi dinh --domain <domain> hoac --all --yes.", file=sys.stderr)
        return 1
    if args.all and not args.yes:
        print(
            "Tu choi xoa toan bo DB khi thieu co --yes. "
            "Hay chay lai voi: python cli.py prune --all --yes",
            file=sys.stderr,
        )
        return 1
    if not Path(args.db).is_file():
        print(f"Loi: Khong tim thay file DB '{args.db}'.", file=sys.stderr)
        return 1

    store = ForgeStore(args.db)
    if args.domain:
        try:
            res = store.prune_domain(args.domain)
        except ValueError as exc:
            print(f"Loi: {exc}", file=sys.stderr)
            return 1
        print(
            f"Da xoa {res['endpoints_deleted']} endpoint "
            f"(va {res['drift_events_deleted']} drift_events, "
            f"{res.get('ws_sessions_deleted', 0)} ws_sessions, "
            f"{res.get('ws_frames_deleted', 0)} ws_frames) cho domain '{args.domain}'."
        )
        return 0

    res = store.prune_all()
    print(
        f"Da xoa sach toan bo {res['endpoints_deleted']} endpoint "
        f"(va {res['drift_events_deleted']} drift_events, "
        f"{res.get('ws_sessions_deleted', 0)} ws_sessions, "
        f"{res.get('ws_frames_deleted', 0)} ws_frames) trong '{args.db}'."
    )
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ghost-forge",
        description="Deterministic HAR/Live API compiler -> Auto-Mock Server, OpenTabs Plugin & Live MCP Server.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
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
        help="Run only the standalone WebSocket Bridge without reading MCP JSON-RPC from stdin.",
    )
    p_srv.add_argument(
        "--idle-timeout",
        type=float,
        default=DEFAULT_IDLE_TIMEOUT,
        help="Idle auto-exit seconds for --ws-only mode (default: 1800, 0 to disable).",
    )
    p_srv.add_argument(
        "--log-file",
        default=None,
        help="Rotating log file path for --ws-only mode (512 KiB, 2 backups).",
    )
    p_srv.set_defaults(func=cmd_serve)

    # 3b) mock
    p_mock = sub.add_parser(
        "mock",
        help="Run offline Local Auto-Mock Server reading forge.db in read-only mode.",
    )
    p_mock.add_argument("--db", default=DEFAULT_DB_PATH, help="SQLite DB path (default: forge.db).")
    p_mock.add_argument("--host", default=DEFAULT_MOCK_HOST, help="Loopback bind host (default: 127.0.0.1).")
    p_mock.add_argument("--port", type=int, default=DEFAULT_MOCK_PORT, help="HTTP port (default: 8766).")
    p_mock.add_argument("--seed", type=int, default=DEFAULT_MOCK_SEED, help="Deterministic mock seed (default: 42).")
    p_mock.add_argument("--domain", default=None, help="Optional domain filter (matches exact host and *.<domain>).")
    p_mock.set_defaults(func=cmd_mock)

    # 3b2) replay-ws
    p_rws = sub.add_parser(
        "replay-ws",
        help="Replay recorded WebSocket/SSE time-series frames from forge.db (read-only ?mode=ro).",
    )
    p_rws.add_argument("--db", default=DEFAULT_DB_PATH, help="SQLite DB path (default: forge.db).")
    p_rws.add_argument("--host", default=DEFAULT_REPLAY_HOST, help="Loopback bind host (default: 127.0.0.1).")
    p_rws.add_argument("--port", type=int, default=DEFAULT_REPLAY_PORT, help="WebSocket replay port (default: 8767).")
    p_rws.add_argument("--speed", type=float, default=DEFAULT_REPLAY_SPEED, help="Replay speed multiplier > 0 (default: 1.0).")
    p_rws.add_argument("--loop", action="store_true", help="Loop session frames continuously until client disconnects.")
    p_rws.add_argument(
        "--max-delay",
        type=float,
        default=DEFAULT_MAX_DELAY,
        help="Max per-frame sleep in seconds (default: 5.0; <= 0 for unlimited).",
    )
    p_rws.add_argument("--domain", default=None, help="Optional domain filter (matches exact host and *.<domain>).")
    p_rws.add_argument("--session", default=None, help="Default session_id to replay when connecting to '/'.")
    p_rws.add_argument("--list", action="store_true", help="List recorded WS/SSE sessions as JSON and exit.")
    p_rws.set_defaults(func=cmd_replay_ws)

    # 3c) stop
    p_stop = sub.add_parser(
        "stop",
        help="Send a clean shutdown signal to a running standalone Ghost Forge Bridge.",
    )
    p_stop.add_argument("--port", type=int, default=DEFAULT_BRIDGE_PORT, help="Bridge WebSocket port (default: 8765).")
    p_stop.set_defaults(func=cmd_stop)

    # 3d) install-shortcut
    p_isc = sub.add_parser(
        "install-shortcut",
        help="Create Windows .lnk shortcut(s) launching the background Bridge via pythonw.exe.",
    )
    grp = p_isc.add_mutually_exclusive_group()
    grp.add_argument("--desktop-only", action="store_true", help="Create shortcut on Desktop only.")
    grp.add_argument("--startmenu-only", action="store_true", help="Create shortcut in Start Menu Programs only.")
    p_isc.add_argument("--port", type=int, default=DEFAULT_BRIDGE_PORT, help="Bridge WebSocket port (default: 8765).")
    p_isc.add_argument(
        "--idle-timeout",
        type=int,
        default=DEFAULT_SHORTCUT_IDLE_TIMEOUT,
        help="Idle auto-exit timeout in seconds (default: 1800, 0 to disable).",
    )
    p_isc.set_defaults(func=cmd_install_shortcut)

    # 3e) uninstall-shortcut
    p_usc = sub.add_parser(
        "uninstall-shortcut",
        help="Remove Ghost Forge Bridge .lnk shortcut(s) from Desktop and Start Menu Programs.",
    )
    p_usc.set_defaults(func=cmd_uninstall_shortcut)

    # 3f) shortcut-status
    p_sst = sub.add_parser(
        "shortcut-status",
        help="Show status of Ghost Forge Bridge .lnk shortcut(s).",
    )
    p_sst.set_defaults(func=cmd_shortcut_status)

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

    # 6) prune
    p_prn = sub.add_parser(
        "prune",
        help="Delete endpoints (and linked drift_events) by domain/subdomain or wipe all with --all --yes.",
    )
    p_prn.add_argument("--domain", default=None, help="Target domain (deletes exact host and *.<domain>).")
    p_prn.add_argument("--all", action="store_true", help="Delete all endpoints (requires --yes).")
    p_prn.add_argument("--yes", action="store_true", help="Confirm deleting all endpoints with --all.")
    p_prn.add_argument("--db", default=DEFAULT_DB_PATH, help="SQLite DB path (default: forge.db).")
    p_prn.set_defaults(func=cmd_prune)

    return parser


def main(argv: list[str] | None = None) -> int:
    ensure_safe_stdio()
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