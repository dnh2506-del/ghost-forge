"""Offline lifecycle tests for ws_bridge.py (temp DB, ephemeral ports, no real forge.db)."""

from __future__ import annotations

import asyncio
import io
import json
import logging
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import cli
from forge_store import ForgeStore
from mcp_server import MCPServer
from ws_bridge import (
    BridgeSingletonLock,
    WSBridge,
    _close_handlers,
    configure_bridge_logging,
    ensure_safe_stdio,
    install_exception_hooks,
    run_standalone_bridge,
    signal_bridge_stop,
)

try:
    from websockets.asyncio.client import connect as ws_connect
except ImportError:
    from websockets.client import connect as ws_connect  # type: ignore


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


class BridgeLifecycleTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.db_path = self.tmp_dir / "bridge_test.db"
        self.log_path = self.tmp_dir / "bridge.log"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_singleton_lock_and_second_instance_exits_zero(self) -> None:
        port = _free_port()
        lock1 = BridgeSingletonLock(port)
        lock2 = BridgeSingletonLock(port)
        self.assertTrue(lock1.acquire())
        try:
            self.assertFalse(lock2.acquire())
            rc = run_standalone_bridge(
                db_path=self.db_path,
                port=port,
                idle_timeout=0,
                log_file=self.log_path,
            )
            self.assertEqual(rc, 0)
            content = self.log_path.read_text(encoding="utf-8")
            self.assertIn("da dang chay", content)
        finally:
            lock1.release()

        # After release, lock can be acquired again cleanly
        self.assertTrue(lock2.acquire())
        lock2.release()

    def test_pythonw_none_streams_and_excepthook_logging(self) -> None:
        orig_out, orig_err, orig_hook = sys.stdout, sys.stderr, sys.excepthook
        logger, _fmt, handlers = configure_bridge_logging(self.log_path)
        try:
            sys.stdout = None  # type: ignore[assignment]
            sys.stderr = None  # type: ignore[assignment]
            ensure_safe_stdio()
            self.assertIsNotNone(sys.stdout)
            self.assertIsNotNone(sys.stderr)

            install_exception_hooks(logger)
            try:
                raise RuntimeError("boom_pythonw_test")
            except RuntimeError as exc:
                sys.excepthook(type(exc), exc, exc.__traceback__)
        finally:
            if sys.stdout is not orig_out and sys.stdout is not None:
                sys.stdout.close()
            if sys.stderr is not orig_err and sys.stderr is not None:
                sys.stderr.close()
            sys.stdout = orig_out
            sys.stderr = orig_err
            sys.excepthook = orig_hook
            _close_handlers(logger, handlers)

        log_text = self.log_path.read_text(encoding="utf-8")
        self.assertIn("boom_pythonw_test", log_text)
        self.assertIn("Traceback", log_text)

    def test_formatter_redacts_token_and_headers_in_traceback(self) -> None:
        secret_tok = "GF_SUPER_SECRET_PAIRING_TOKEN_999888"
        auth_val = "Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig"
        cookie_val = "sessionid=TOP_SECRET_COOKIE_123; csrftoken=XYZ"
        set_cookie_val = "sid=NEW_SECRET_SESSION_456; HttpOnly; Path=/"

        logger, _fmt, handlers = configure_bridge_logging(
            self.log_path,
            secrets_to_redact=[secret_tok],
        )
        try:
            try:
                raise ValueError(
                    f"Auth failed token={secret_tok} | "
                    f"Authorization: {auth_val}, "
                    f"Cookie: {cookie_val}, "
                    f"Set-Cookie: {set_cookie_val}"
                )
            except ValueError:
                logger.exception("Bridge failure while handling request %s", secret_tok)

            logger.error(
                "Dict dump: %s",
                {
                    "Authorization": auth_val,
                    "Cookie": cookie_val,
                    "Set-Cookie": set_cookie_val,
                },
            )
        finally:
            _close_handlers(logger, handlers)

        log_text = self.log_path.read_text(encoding="utf-8")
        self.assertIn("Traceback", log_text)
        self.assertNotIn(secret_tok, log_text)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9.secret.sig", log_text)
        self.assertNotIn("TOP_SECRET_COOKIE_123", log_text)
        self.assertNotIn("NEW_SECRET_SESSION_456", log_text)
        self.assertIn("[REDACTED_TOKEN]", log_text)
        self.assertIn("[REDACTED]", log_text)

    def test_embedded_wsbridge_defaults_no_idle_and_never_exits(self) -> None:
        store = ForgeStore(self.db_path)
        bridge = WSBridge(store, port=0)
        self.assertEqual(bridge.idle_timeout, 0.0)
        mcp = MCPServer(store, bridge)
        self.assertIs(mcp.bridge, bridge)
        # Simulate huge elapsed time; idle check must remain False
        bridge.last_activity_ts = time.monotonic() - 999999.0
        self.assertFalse(bridge.is_idle())

    def test_standalone_idle_exit_ignores_ping_pong_and_resets_on_captured_api(self) -> None:
        port = _free_port()
        token = "TEST_PAIR_TOKEN_FOR_IDLE_CHECK_12345"
        store = ForgeStore(self.db_path)
        store.get_or_create_pairing_token(override=token)

        result: dict[str, int] = {}

        def _runner() -> None:
            result["rc"] = run_standalone_bridge(
                db_path=self.db_path,
                port=port,
                pairing_token=token,
                idle_timeout=0.45,
                log_file=self.log_path,
            )

        t = threading.Thread(target=_runner, daemon=True)
        t.start()

        async def _ping_only_client() -> None:
            for _ in range(15):
                try:
                    async with ws_connect(
                        f"ws://127.0.0.1:{port}",
                        origin="chrome-extension://abcdefghijklmnop",
                    ) as ws:
                        await ws.send(json.dumps({"type": "AUTH", "token": token}))
                        ack = json.loads(await ws.recv())
                        self.assertEqual(ack["type"], "AUTH_OK")
                        # Continuously send PINGs past idle_timeout; Bridge must still auto-exit!
                        for _i in range(6):
                            await ws.send(json.dumps({"type": "PING"}))
                            pong = json.loads(await ws.recv())
                            self.assertEqual(pong["type"], "PONG")
                            await asyncio.sleep(0.12)
                        return
                except OSError:
                    await asyncio.sleep(0.05)

        try:
            asyncio.run(_ping_only_client())
        except Exception:
            # Connection closing when Bridge hits idle timeout is expected
            pass

        t.join(timeout=5.0)
        self.assertFalse(t.is_alive(), "Standalone bridge did not auto-exit on idle despite PING/PONG")
        self.assertEqual(result.get("rc"), 0)
        log_text = self.log_path.read_text(encoding="utf-8")
        self.assertIn("idle timeout", log_text)
        self.assertNotIn(token, log_text)

        # Unit check: CAPTURED_API resets last_activity_ts
        b = WSBridge(store, port=0, pairing_token=token, idle_timeout=0.5)
        b.last_activity_ts = time.monotonic() - 10.0
        self.assertTrue(b.is_idle())
        b.ingest_captured_api(
            {
                "method": "GET",
                "url": "https://api.example.com/items",
                "status": 200,
                "res_body": {"ok": True},
            }
        )
        self.assertFalse(b.is_idle())

    def test_clean_stop_signal_and_unused_port_stop_command(self) -> None:
        unused_port = _free_port()
        buf = io.StringIO()
        with patch.object(sys, "stdout", buf):
            rc_none = cli.main(["stop", "--port", str(unused_port)])
        self.assertEqual(rc_none, 0)
        self.assertIn("Khong tim thay", buf.getvalue())

        port = _free_port()
        result: dict[str, int] = {}

        def _runner() -> None:
            result["rc"] = run_standalone_bridge(
                db_path=self.db_path,
                port=port,
                pairing_token="STOP_TEST_TOKEN_ABCDEF",
                idle_timeout=0,
                log_file=self.log_path,
            )

        t = threading.Thread(target=_runner, daemon=True)
        t.start()

        signaled = False
        for _ in range(40):
            if signal_bridge_stop(port):
                signaled = True
                break
            time.sleep(0.05)

        self.assertTrue(signaled, "Failed to locate and signal running Bridge stop event")
        t.join(timeout=5.0)
        self.assertFalse(t.is_alive(), "Bridge did not exit cleanly after stop signal")
        self.assertEqual(result.get("rc"), 0)
        self.assertIn("stop", self.log_path.read_text(encoding="utf-8").lower())

    def test_captured_api_persists_jsonplaceholder_and_vndirect_with_concise_logs(self) -> None:
        token = "CAPTURE_TEST_TOKEN_SECRET_777"
        secret_body_val = "DO_NOT_LOG_THIS_BODY_VALUE_999"
        store = ForgeStore(self.db_path)
        store.get_or_create_pairing_token(override=token)
        err_buf = io.StringIO()

        async def _scenario() -> None:
            bridge = WSBridge(store, port=0, pairing_token=token)
            await bridge.start()
            try:
                async with ws_connect(
                    f"ws://127.0.0.1:{bridge.actual_port}",
                    origin="chrome-extension://abcdefghijklmnop",
                ) as ws:
                    await ws.send(json.dumps({"type": "AUTH", "token": token}))
                    auth_ack = json.loads(await ws.recv())
                    self.assertEqual(auth_ack["type"], "AUTH_OK")

                    for url, body in (
                        (
                            "https://jsonplaceholder.typicode.com/todos/1",
                            {"userId": 1, "id": 1, "title": secret_body_val, "completed": False},
                        ),
                        (
                            "https://finfo-api.vndirect.com.vn/v4/stock_prices",
                            {"data": [{"code": "FPT", "close": 120.5}], "note": secret_body_val},
                        ),
                    ):
                        await ws.send(
                            json.dumps(
                                {
                                    "type": "CAPTURED_API",
                                    "method": "GET",
                                    "url": url,
                                    "status": 200,
                                    "res_body": body,
                                    "unreplayable": False,
                                }
                            )
                        )
                        cap_ack = json.loads(await ws.recv())
                        self.assertEqual(cap_ack["type"], "CAPTURED_ACK")
            finally:
                await bridge.stop()

        with patch.object(sys, "stderr", err_buf):
            asyncio.run(_scenario())

        endpoints = store.list_endpoints(limit=20)
        hosts_paths = {(ep.host, ep.method, ep.path_template) for ep in endpoints}
        self.assertIn(("jsonplaceholder.typicode.com", "GET", "/todos/1"), hosts_paths)
        self.assertIn(("finfo-api.vndirect.com.vn", "GET", "/v4/stock_prices"), hosts_paths)

        stderr_text = err_buf.getvalue()
        self.assertIn("AUTH_OK", stderr_text)
        self.assertIn("CAPTURED_API", stderr_text)
        self.assertIn("jsonplaceholder.typicode.com/todos/1", stderr_text)
        self.assertIn("finfo-api.vndirect.com.vn/v4/stock_prices", stderr_text)
        self.assertNotIn(token, stderr_text)
        self.assertNotIn(secret_body_val, stderr_text)


if __name__ == "__main__":
    unittest.main()
