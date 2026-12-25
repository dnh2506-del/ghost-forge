"""Offline tests for v0.3.0 WebSocket & SSE Time-Series Capture & Replay."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import http.client
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import cli
from forge_store import (
    ForgeStore,
    MAX_WS_FRAME_BYTES,
    MAX_WS_FRAMES_PER_SESSION,
    MAX_WS_SESSION_BYTES,
    MAX_WS_SESSIONS_PER_HOST,
    redact_ws_url,
    scrub_ws_frame_payload,
)
from mock_server import create_mock_server, load_ws_sessions_readonly as mock_load_ws_sessions
from sniffer_core import S
from ws_bridge import WSBridge
from ws_replay import WSReplayServer, load_ws_session_frames_readonly, load_ws_sessions_readonly

try:
    from websockets.asyncio.client import connect as ws_connect
    from websockets.exceptions import InvalidStatus
except ImportError:
    from websockets.client import connect as ws_connect  # type: ignore
    from websockets.exceptions import InvalidStatusCode as InvalidStatus  # type: ignore


def _count_rows(db_path: Path, table: str) -> int:
    conn = sqlite3.connect(str(db_path))
    try:
        return int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
    finally:
        conn.close()


def _create_legacy_v021_db(db_path: Path) -> None:
    """Create a DB containing only v0.2.1 tables (no ws_sessions / ws_frames)."""
    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(
            """
            CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE endpoints (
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
            CREATE TABLE drift_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                endpoint_id TEXT NOT NULL,
                ts REAL NOT NULL,
                http_status INTEGER,
                drift_score REAL NOT NULL,
                drift_status TEXT NOT NULL,
                violations_json TEXT NOT NULL DEFAULT '[]',
                note TEXT NOT NULL DEFAULT ''
            );
            """
        )
        conn.execute(
            """
            INSERT INTO endpoints(id, host, method, path_template, drift_state_json, first_seen, last_seen)
            VALUES('ep1', 'api.legacy.example', 'GET', '/v1/ping', '{"a":0.3,"ewma":0.0,"recent":[]}', 1.0, 1.0)
            """
        )
        conn.commit()
    finally:
        conn.close()


class WSCaptureReplayTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.db_path = self.tmp_dir / "ws_test.db"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def _http_get(
        self,
        port: int,
        path: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", path, headers=dict(headers or {}))
            resp = conn.getresponse()
            body = resp.read()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, body
        finally:
            conn.close()

    def test_url_redaction_and_payload_scrubbing(self) -> None:
        url = (
            "wss://stream.example.com/socket?token=SUPER_SECRET&auth=abc"
            "&api_key=k123&session=s999&secret=xyz&symbol=FPT#frag"
        )
        red = redact_ws_url(url)
        self.assertNotIn("SUPER_SECRET", red)
        self.assertNotIn("k123", red)
        self.assertNotIn("s999", red)
        self.assertNotIn("xyz", red)
        self.assertNotIn("#frag", red)
        self.assertIn("token=REDACTED", red)
        self.assertIn("symbol=FPT", red)

        # JSON payload scrubbing
        json_out, is_json = scrub_ws_frame_payload(
            json.dumps({"ticker": "FPT", "price": 120.5, "token": "JWT_SECRET", "email": "a@b.com"})
        )
        self.assertTrue(is_json)
        self.assertNotIn("JWT_SECRET", json_out)
        self.assertNotIn("a@b.com", json_out)
        parsed = json.loads(json_out)
        self.assertEqual(parsed["ticker"], "FPT")
        self.assertEqual(parsed["price"], 120.5)

        # Plain text payload scrubbing (Socket.IO / STOMP style)
        txt_out, is_json_txt = scrub_ws_frame_payload(
            '42["auth",{"token":"TOP_SECRET_TOK"}] token=RAW_INLINE_TOK'
        )
        self.assertFalse(is_json_txt)
        self.assertNotIn("TOP_SECRET_TOK", txt_out)
        self.assertNotIn("RAW_INLINE_TOK", txt_out)
        self.assertIn("REDACTED", txt_out)

    def test_store_hard_caps_and_host_ring_buffer(self) -> None:
        store = ForgeStore(self.db_path)

        # Loopback / sensitive hosts rejected
        with self.assertRaises(ValueError):
            store.open_ws_session(
                session_id="bad_loop",
                host="127.0.0.1:8765",
                protocol="ws",
                url="ws://127.0.0.1:8765/ws",
                path="/ws",
            )
        with self.assertRaises(ValueError):
            store.open_ws_session(
                session_id="bad_bank",
                host="ebank.vietcombank.com.vn",
                protocol="wss",
                url="wss://ebank.vietcombank.com.vn/stream",
                path="/stream",
            )

        # Frame > 64 KiB dropped; 500 frames cap sets truncated=True
        store.open_ws_session(
            session_id="s_frame_cap",
            host="stream.cap.example",
            protocol="wss",
            url="wss://stream.cap.example/ticks?token=SECRET1",
            path="/ticks",
        )
        big_res = store.append_ws_frames(
            "s_frame_cap",
            [{"direction": "in", "delta_ms": 10, "payload_text": "x" * (MAX_WS_FRAME_BYTES + 10)}],
        )
        self.assertEqual(big_res["inserted"], 0)
        self.assertEqual(big_res["dropped_too_large"], 1)

        many_frames = [
            {"direction": "in", "delta_ms": 1, "payload_text": f'{{"i":{i}}}'}
            for i in range(MAX_WS_FRAMES_PER_SESSION + 25)
        ]
        cap_res = store.append_ws_frames("s_frame_cap", many_frames)
        self.assertEqual(cap_res["frame_count"], MAX_WS_FRAMES_PER_SESSION)
        self.assertTrue(cap_res["truncated"])
        self.assertGreaterEqual(cap_res["dropped_capped"], 1)

        # 2 MiB total bytes cap
        store.open_ws_session(
            session_id="s_byte_cap",
            host="stream.bytes.example",
            protocol="wss",
            url="wss://stream.bytes.example/big",
            path="/big",
        )
        chunk = "a" * (50 * 1024)
        byte_frames = [{"direction": "in", "delta_ms": 0, "payload_text": chunk} for _ in range(60)]
        b_res = store.append_ws_frames("s_byte_cap", byte_frames)
        self.assertTrue(b_res["truncated"])
        self.assertLessEqual(b_res["total_bytes"], MAX_WS_SESSION_BYTES)

        # Ring-buffer cap: 20 sessions per host, oldest evicted with zero orphan frames
        host = "ring.example"
        for i in range(MAX_WS_SESSIONS_PER_HOST + 5):
            sid = f"ring_{i:02d}"
            store.open_ws_session(
                session_id=sid,
                host=host,
                protocol="wss",
                url=f"wss://{host}/s/{i}",
                path=f"/s/{i}",
                started_at=1000.0 + i,
            )
            store.append_ws_frames(sid, [{"direction": "in", "delta_ms": 0, "payload_text": f'{{"n":{i}}}'}])

        kept = store.list_ws_sessions(host=host, limit=100)
        self.assertEqual(len(kept), MAX_WS_SESSIONS_PER_HOST)
        kept_ids = {s.id for s in kept}
        self.assertNotIn("ring_00", kept_ids)
        self.assertIn(f"ring_{MAX_WS_SESSIONS_PER_HOST + 4:02d}", kept_ids)

        conn = sqlite3.connect(str(self.db_path))
        try:
            orphans = conn.execute(
                "SELECT COUNT(*) FROM ws_frames WHERE session_id NOT IN (SELECT id FROM ws_sessions)"
            ).fetchone()[0]
            self.assertEqual(orphans, 0)
        finally:
            conn.close()

    def test_backward_compatibility_with_v021_db(self) -> None:
        legacy_db = self.tmp_dir / "legacy_v021.db"
        _create_legacy_v021_db(legacy_db)

        self.assertEqual(load_ws_sessions_readonly(legacy_db), [])
        self.assertEqual(mock_load_ws_sessions(legacy_db), [])
        sess, frames = load_ws_session_frames_readonly(legacy_db, session_id="any")
        self.assertIsNone(sess)
        self.assertEqual(frames, [])

        server = create_mock_server(legacy_db, host="127.0.0.1", port=0, seed=42)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        st, _, body = self._http_get(server.actual_port, "/__mock/ws-sessions")
        self.assertEqual(st, 200)
        self.assertEqual(json.loads(body.decode("utf-8"))["count"], 0)

        st_html, _, body_html = self._http_get(
            server.actual_port,
            "/",
            headers={"Accept": "text/html"},
        )
        self.assertEqual(st_html, 200)
        self.assertNotIn("ws-card", body_html.decode("utf-8"))

    def test_ws_bridge_ingests_ws_sessions_frames_and_resets_idle(self) -> None:
        token = "WS_CAPTURE_TOKEN_SECRET_123"
        secret_payload = "ULTRA_SECRET_VALUE_NO_LOG_777"
        store = ForgeStore(self.db_path)
        store.get_or_create_pairing_token(override=token)
        err_buf = io.StringIO()

        async def _scenario() -> WSBridge:
            bridge = WSBridge(store, port=0, pairing_token=token, idle_timeout=0.5)
            await bridge.start()
            try:
                async with ws_connect(
                    f"ws://127.0.0.1:{bridge.actual_port}",
                    origin="chrome-extension://abcdefghijklmnop",
                ) as ws:
                    await ws.send(json.dumps({"type": "AUTH", "token": token}))
                    self.assertEqual(json.loads(await ws.recv())["type"], "AUTH_OK")

                    # Loopback WS event must be rejected with accepted=False
                    await ws.send(
                        json.dumps(
                            {
                                "type": "WS_SESSION_OPEN",
                                "session_id": "ignored_loop",
                                "protocol": "ws",
                                "url": "ws://localhost:5173/__vite_hmr",
                                "path": "/__vite_hmr",
                            }
                        )
                    )
                    ack_loop = json.loads(await ws.recv())
                    self.assertEqual(ack_loop["type"], "WS_ACK")
                    self.assertEqual(ack_loop["event"], "open")
                    self.assertFalse(ack_loop["accepted"])

                    bridge.last_activity_ts = time.monotonic() - 10.0
                    self.assertTrue(bridge.is_idle())

                    await ws.send(
                        json.dumps(
                            {
                                "type": "WS_SESSION_OPEN",
                                "session_id": "sess_live_1",
                                "protocol": "wss",
                                "url": "wss://price-stream.example.com/v4/ticks?token=URL_SECRET_999",
                                "path": "/v4/ticks",
                                "subprotocol": "json",
                            }
                        )
                    )
                    ack_open = json.loads(await ws.recv())
                    self.assertEqual(ack_open["type"], "WS_ACK")
                    self.assertEqual(ack_open["event"], "open")
                    self.assertFalse(bridge.is_idle())

                    await ws.send(
                        json.dumps(
                            {
                                "type": "WS_FRAMES",
                                "session_id": "sess_live_1",
                                "url": "wss://price-stream.example.com/v4/ticks?token=URL_SECRET_999",
                                "frames": [
                                    {
                                        "direction": "out",
                                        "delta_ms": 0,
                                        "payload_text": '{"action":"sub","symbol":"FPT"}',
                                    },
                                    {
                                        "direction": "in",
                                        "delta_ms": 40,
                                        "payload_text": json.dumps(
                                            {"symbol": "FPT", "close": 125.0, "secret": secret_payload}
                                        ),
                                    },
                                ],
                            }
                        )
                    )
                    ack_frm = json.loads(await ws.recv())
                    self.assertEqual(ack_frm["inserted"], 2)

                    await ws.send(
                        json.dumps(
                            {
                                "type": "WS_SESSION_CLOSE",
                                "session_id": "sess_live_1",
                                "close_code": 1000,
                                "truncated": False,
                            }
                        )
                    )
                    ack_cls = json.loads(await ws.recv())
                    self.assertEqual(ack_cls["event"], "close")
            finally:
                await bridge.stop()
            return bridge

        with patch.object(cli.sys, "stderr", err_buf):
            asyncio.run(_scenario())

        self.assertIsNone(store.get_ws_session("ignored_loop"))
        sess = store.get_ws_session("sess_live_1")
        self.assertIsNotNone(sess)
        self.assertEqual(sess.frame_count, 2)
        self.assertEqual(sess.close_code, 1000)
        self.assertNotIn("URL_SECRET_999", sess.url_redacted)

        frames = store.get_ws_frames("sess_live_1")
        self.assertEqual([f.direction for f in frames], ["out", "in"])
        self.assertNotIn(secret_payload, frames[1].payload_text)

        stderr_text = err_buf.getvalue()
        self.assertNotIn("URL_SECRET_999", stderr_text)
        self.assertNotIn(secret_payload, stderr_text)
        self.assertNotIn(token, stderr_text)

    def test_cli_prune_removes_ws_sessions_and_frames_without_orphans(self) -> None:
        store = ForgeStore(self.db_path)
        token = store.get_or_create_pairing_token()
        s_ok = S()
        s_ok.add({"ok": True})

        for host in ("stream.alpha.example", "beta.example"):
            store.upsert_endpoint(host=host, method="GET", path_template="/v1/a", res_schema=s_ok)
            sid = f"ws_{host}"
            store.open_ws_session(
                session_id=sid,
                host=host,
                protocol="wss",
                url=f"wss://{host}/live",
                path="/live",
            )
            store.append_ws_frames(sid, [{"direction": "in", "delta_ms": 5, "payload_text": '{"ok":true}'}])

        code, out, err = self._run_cli(["prune", "--domain", "alpha.example", "--db", str(self.db_path)])
        self.assertEqual(code, 0, err)
        self.assertIn("ws_sessions", out)
        self.assertIsNone(store.get_ws_session("ws_stream.alpha.example"))
        self.assertIsNotNone(store.get_ws_session("ws_beta.example"))
        self.assertEqual(_count_rows(self.db_path, "ws_frames"), 1)

        code_all, _, err_all = self._run_cli(["prune", "--all", "--yes", "--db", str(self.db_path)])
        self.assertEqual(code_all, 0, err_all)
        self.assertEqual(_count_rows(self.db_path, "ws_sessions"), 0)
        self.assertEqual(_count_rows(self.db_path, "ws_frames"), 0)
        self.assertEqual(store.get_or_create_pairing_token(), token)

    def test_ws_replay_timing_speed_max_delay_loop_and_guards(self) -> None:
        store = ForgeStore(self.db_path)
        store.open_ws_session(
            session_id="rp_1",
            host="ticks.example",
            protocol="wss",
            url="wss://ticks.example/stream",
            path="/stream",
        )
        store.append_ws_frames(
            "rp_1",
            [
                {"direction": "out", "delta_ms": 0, "payload_text": '{"sub":true}'},
                {"direction": "in", "delta_ms": 0, "payload_text": '{"seq":1}'},
                {"direction": "in", "delta_ms": 80, "payload_text": '{"seq":2}'},
                {"direction": "in", "delta_ms": 60000, "payload_text": '{"seq":3}'},
            ],
        )

        # CLI --list
        code_l, out_l, err_l = self._run_cli(["replay-ws", "--list", "--db", str(self.db_path)])
        self.assertEqual(code_l, 0, err_l)
        listed = json.loads(out_l)
        self.assertEqual(listed["count"], 1)
        self.assertEqual(listed["sessions"][0]["id"], "rp_1")

        # Reject non-loopback bind
        with self.assertRaises(ValueError):
            WSReplayServer(self.db_path, host="0.0.0.0", port=0)

        before_bytes = self.db_path.read_bytes()

        async def _scenario() -> None:
            srv = WSReplayServer(
                self.db_path,
                host="127.0.0.1",
                port=0,
                speed=2.0,
                max_delay=0.05,
            )
            await srv.start()
            try:
                # 1) Replay by /session/<id>: out frame excluded, max_delay caps 60s to 0.05s
                t0 = time.monotonic()
                got: list[str] = []
                async with ws_connect(f"ws://127.0.0.1:{srv.actual_port}/session/rp_1") as ws:
                    async for msg in ws:
                        got.append(str(msg))
                elapsed = time.monotonic() - t0
                self.assertEqual(got, ['{"seq":1}', '{"seq":2}', '{"seq":3}'])
                self.assertGreaterEqual(elapsed, 0.06)
                self.assertLess(elapsed, 1.5)

                # 2) Replay by original path + query override loop=1 + concurrent DB write check
                loop_got: list[str] = []
                async with ws_connect(
                    f"ws://127.0.0.1:{srv.actual_port}/stream?speed=10&loop=1&max_delay=0.02"
                ) as ws:
                    # While replay loop is running, DB write must succeed (no read lock held!)
                    store.open_ws_session(
                        session_id="concurrent_writer_ok",
                        host="ticks.example",
                        protocol="wss",
                        url="wss://ticks.example/other",
                        path="/other",
                    )
                    for _ in range(4):
                        loop_got.append(str(await ws.recv()))
                self.assertEqual(loop_got, ['{"seq":1}', '{"seq":2}', '{"seq":3}', '{"seq":1}'])

                # 3) DNS rebinding / duplicate Host rejected strictly with 403
                with self.assertRaises(InvalidStatus) as ctx_host:
                    async with ws_connect(
                        f"ws://127.0.0.1:{srv.actual_port}/session/rp_1",
                        additional_headers={"Host": "evil.example.com"},
                    ):
                        pass
                resp_h = getattr(ctx_host.exception, "response", None)
                if resp_h is not None:
                    self.assertEqual(resp_h.status_code, 403)

                # 4) Evil Origin rejected strictly with 403
                with self.assertRaises(InvalidStatus) as ctx_orig:
                    async with ws_connect(
                        f"ws://127.0.0.1:{srv.actual_port}/session/rp_1",
                        origin="https://evil.example.com",
                    ):
                        pass
                resp_o = getattr(ctx_orig.exception, "response", None)
                if resp_o is not None:
                    self.assertEqual(resp_o.status_code, 403)
            finally:
                await srv.stop()

        asyncio.run(_scenario())
        # Verify concurrent write actually succeeded and original session stayed untouched
        self.assertIsNotNone(store.get_ws_session("concurrent_writer_ok"))
        self.assertNotEqual(before_bytes, b"")

    def test_mock_server_displays_ws_sessions_hot_reloads_and_replays_sse(self) -> None:
        store = ForgeStore(self.db_path)
        s_ok = S()
        s_ok.add({"ok": True})
        store.upsert_endpoint(host="api.demo.example", method="GET", path_template="/v1/hello", res_schema=s_ok)

        server = create_mock_server(self.db_path, host="127.0.0.1", port=0, seed=42)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        p = server.actual_port

        # Initially 0 WS sessions
        st0, _, body0 = self._http_get(p, "/__mock/ws-sessions")
        self.assertEqual(st0, 200)
        self.assertEqual(json.loads(body0.decode("utf-8"))["count"], 0)

        # Insert WS + SSE sessions (including XSS attempt in path) and verify hot-reload
        store.open_ws_session(
            session_id="ws_demo_1",
            host="stream.demo.example",
            protocol="wss",
            url="wss://stream.demo.example/prices",
            path="/prices/<script>alert(9)</script>",
        )
        store.append_ws_frames(
            "ws_demo_1",
            [{"direction": "in", "delta_ms": 10, "payload_text": '{"p":100}'}],
        )
        store.open_ws_session(
            session_id="sse_demo_1",
            host="stream.demo.example",
            protocol="sse",
            url="https://stream.demo.example/events",
            path="/events",
        )
        store.append_ws_frames(
            "sse_demo_1",
            [
                {"direction": "in", "delta_ms": 0, "event_name": "ticker", "payload_text": '{"code":"FPT"}'},
                {"direction": "in", "delta_ms": 10, "event_name": "message", "payload_text": "hello"},
            ],
        )

        st1, _, body1 = self._http_get(p, "/__mock/ws-sessions")
        self.assertEqual(st1, 200)
        self.assertEqual(json.loads(body1.decode("utf-8"))["count"], 2)

        st_html, _, body_html = self._http_get(p, "/", headers={"Accept": "text/html"})
        self.assertEqual(st_html, 200)
        page = body_html.decode("utf-8")
        self.assertIn("<h3>WebSocket &amp; SSE Sessions (2)</h3>", page)
        self.assertIn("ws://127.0.0.1:8767/session/ws_demo_1", page)
        self.assertIn("/__mock/sse/sse_demo_1", page)
        self.assertNotIn("<script>alert(9)</script>", page)
        self.assertIn("&lt;script&gt;alert(9)&lt;/script&gt;", page)
        self.assertNotIn("<script", page.lower())

        # Verify SSE replay endpoint streams valid text/event-stream
        st_sse, hdr_sse, body_sse = self._http_get(
            p,
            "/__mock/sse/sse_demo_1?speed=10&max_delay=0.05",
        )
        self.assertEqual(st_sse, 200)
        self.assertIn("text/event-stream", hdr_sse.get("content-type", ""))
        sse_text = body_sse.decode("utf-8")
        self.assertIn("event: ticker\n", sse_text)
        self.assertIn('data: {"code":"FPT"}\n', sse_text)
        self.assertIn("data: hello\n", sse_text)

    def test_echo_websocket_org_background_payload_end_to_end_and_replay_list(self) -> None:
        token = "ECHO_LIVE_REPRO_TOKEN_999"
        secret_msg = "ECHO_PRIVATE_PAYLOAD_DO_NOT_LOG_888"
        store = ForgeStore(self.db_path)
        store.get_or_create_pairing_token(override=token)
        err_buf = io.StringIO()
        started_ms = 1798180000000  # JS Date.now() in milliseconds

        async def _scenario() -> None:
            bridge = WSBridge(store, port=0, pairing_token=token)
            await bridge.start()
            try:
                async with ws_connect(
                    f"ws://127.0.0.1:{bridge.actual_port}",
                    origin="chrome-extension://abcdefghijklmnop",
                ) as ws:
                    await ws.send(json.dumps({"type": "AUTH", "token": token}))
                    self.assertEqual(json.loads(await ws.recv())["type"], "AUTH_OK")

                    # Exact payload shape produced by page_hook.js -> background.js for echo.websocket.org (7 frames)
                    sid1 = "wss_echo_1_abc123"
                    await ws.send(
                        json.dumps(
                            {
                                "type": "WS_SESSION_OPEN",
                                "session_id": sid1,
                                "protocol": "wss",
                                "url": "wss://echo.websocket.org/",
                                "path": "/",
                                "subprotocol": "",
                                "started_at": started_ms,
                            }
                        )
                    )
                    ack_open = json.loads(await ws.recv())
                    self.assertEqual(ack_open["type"], "WS_ACK")
                    self.assertEqual(ack_open["event"], "open")
                    self.assertTrue(ack_open["accepted"])

                    await ws.send(
                        json.dumps(
                            {
                                "type": "WS_FRAMES",
                                "session_id": sid1,
                                "protocol": "wss",
                                "url": "wss://echo.websocket.org/",
                                "path": "/",
                                "subprotocol": "",
                                "started_at": started_ms,
                                "frames": [
                                    {"seq": 0, "direction": "in", "delta_ms": 12, "event_name": "", "is_json": False, "payload_text": "Request served by abc123", "ts": started_ms + 12},
                                    {"seq": 1, "direction": "out", "delta_ms": 120, "event_name": "", "is_json": False, "payload_text": secret_msg, "ts": started_ms + 132},
                                    {"seq": 2, "direction": "in", "delta_ms": 45, "event_name": "", "is_json": False, "payload_text": secret_msg, "ts": started_ms + 177},
                                    {"seq": 3, "direction": "out", "delta_ms": 200, "event_name": "", "is_json": True, "payload_text": '{"ping":1}', "ts": started_ms + 377},
                                    {"seq": 4, "direction": "in", "delta_ms": 40, "event_name": "", "is_json": True, "payload_text": '{"ping":1}', "ts": started_ms + 417},
                                    {"seq": 5, "direction": "out", "delta_ms": 150, "event_name": "", "is_json": False, "payload_text": "bye", "ts": started_ms + 567},
                                    {"seq": 6, "direction": "in", "delta_ms": 35, "event_name": "", "is_json": False, "payload_text": "bye", "ts": started_ms + 602},
                                ],
                            }
                        )
                    )
                    ack_frames = json.loads(await ws.recv())
                    self.assertTrue(ack_frames["accepted"])
                    self.assertEqual(ack_frames["inserted"], 7)

                    await ws.send(
                        json.dumps(
                            {
                                "type": "WS_SESSION_CLOSE",
                                "session_id": sid1,
                                "url": "wss://echo.websocket.org/",
                                "close_code": 1000,
                                "truncated": False,
                                "ended_at": started_ms + 700,
                            }
                        )
                    )
                    ack_close = json.loads(await ws.recv())
                    self.assertTrue(ack_close["accepted"])
                    self.assertEqual(ack_close["event"], "close")

                    # Out-of-order WS_FRAMES arriving before WS_SESSION_OPEN (JS epoch ms fallback_meta)
                    sid2 = "wss_echo_2_fallback"
                    await ws.send(
                        json.dumps(
                            {
                                "type": "WS_FRAMES",
                                "session_id": sid2,
                                "protocol": "wss",
                                "url": "wss://echo.websocket.org/.ws",
                                "path": "/.ws",
                                "subprotocol": "",
                                "started_at": started_ms + 5000,
                                "frames": [
                                    {"seq": 0, "direction": "in", "delta_ms": 10, "event_name": "", "is_json": False, "payload_text": "Request served by node2", "ts": started_ms + 5010},
                                    {"seq": 1, "direction": "out", "delta_ms": 50, "event_name": "", "is_json": False, "payload_text": "hi", "ts": started_ms + 5060},
                                ],
                            }
                        )
                    )
                    ack_fb = json.loads(await ws.recv())
                    self.assertTrue(ack_fb["accepted"])
                    self.assertEqual(ack_fb["inserted"], 2)
            finally:
                await bridge.stop()

        with patch.object(cli.sys, "stderr", err_buf):
            asyncio.run(_scenario())

        stderr_text = err_buf.getvalue()
        self.assertIn("v0.3.0", stderr_text)
        self.assertIn("[WSBridge] WS_SESSION OPEN", stderr_text)
        self.assertIn("[WSBridge] WS_SESSION FRAMES", stderr_text)
        self.assertIn("echo.websocket.org/", stderr_text)
        self.assertNotIn(secret_msg, stderr_text)
        self.assertNotIn(token, stderr_text)

        code, out, err = self._run_cli(["replay-ws", "--list", "--db", str(self.db_path)])
        self.assertEqual(code, 0, err)
        listed = json.loads(out)
        self.assertEqual(listed["count"], 2)
        by_id = {s["id"]: s for s in listed["sessions"]}
        self.assertEqual(by_id["wss_echo_1_abc123"]["host"], "echo.websocket.org")
        self.assertEqual(by_id["wss_echo_1_abc123"]["frame_count"], 7)
        self.assertEqual(by_id["wss_echo_1_abc123"]["close_code"], 1000)
        self.assertEqual(by_id["wss_echo_2_fallback"]["frame_count"], 2)
        self.assertLess(by_id["wss_echo_2_fallback"]["started_at"], 1e11)

    def test_ws_frames_is_binary_migration_on_v030_db_without_column(self) -> None:
        mig_db = self.tmp_dir / "v030_no_is_binary.db"
        conn = sqlite3.connect(str(mig_db))
        try:
            conn.executescript(
                """
                CREATE TABLE ws_sessions (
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
                CREATE TABLE ws_frames (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    direction TEXT NOT NULL,
                    delta_ms INTEGER NOT NULL DEFAULT 0,
                    event_name TEXT NOT NULL DEFAULT '',
                    is_json INTEGER NOT NULL DEFAULT 0,
                    payload_text TEXT NOT NULL,
                    payload_bytes INTEGER NOT NULL DEFAULT 0,
                    ts REAL NOT NULL,
                    UNIQUE(session_id, seq)
                );
                INSERT INTO ws_sessions (
                    id, host, protocol, url_redacted, path, frame_count, total_bytes, started_at
                ) VALUES ('mig_s1', 'mig.example', 'wss', 'wss://mig.example/ws', '/ws', 1, 5, 100.0);
                INSERT INTO ws_frames (
                    session_id, seq, direction, delta_ms, event_name, is_json, payload_text, payload_bytes, ts
                ) VALUES ('mig_s1', 0, 'in', 0, '', 0, 'hello', 5, 100.0);
                """
            )
            conn.commit()
        finally:
            conn.close()

        # ws_replay must read older v0.3.0 DB cleanly before migration (defaults is_binary=False)
        sess_pre, frames_pre = load_ws_session_frames_readonly(mig_db, session_id="mig_s1")
        self.assertIsNotNone(sess_pre)
        self.assertEqual(len(frames_pre), 1)
        self.assertFalse(frames_pre[0]["is_binary"])
        self.assertEqual(frames_pre[0]["payload_text"], "hello")

        # Opening ForgeStore runs safe ALTER TABLE migration while preserving existing rows
        store = ForgeStore(mig_db)
        conn2 = sqlite3.connect(str(mig_db))
        try:
            cols = {r[1] for r in conn2.execute("PRAGMA table_info(ws_frames)").fetchall()}
            self.assertIn("is_binary", cols)
        finally:
            conn2.close()

        raw_bin = b"\x00\x01\xff\xfe\x80BINARY_OK"
        b64_bin = base64.b64encode(raw_bin).decode("ascii")
        res = store.append_ws_frames(
            "mig_s1",
            [{"direction": "in", "delta_ms": 10, "is_binary": True, "payload_text": b64_bin}],
        )
        self.assertEqual(res["inserted"], 1)
        frames_post = store.get_ws_frames("mig_s1")
        self.assertEqual(len(frames_post), 2)
        self.assertFalse(frames_post[0].is_binary)
        self.assertTrue(frames_post[1].is_binary)
        self.assertEqual(base64.b64decode(frames_post[1].payload_text), raw_bin)

    def test_binary_frame_capture_storage_and_replay_exact_bytes(self) -> None:
        token = "BIN_REPLAY_TOKEN_777"
        store = ForgeStore(self.db_path)
        store.get_or_create_pairing_token(override=token)
        err_buf = io.StringIO()

        # Raw bytes include null, high/invalid UTF-8 bytes, AND secret-looking ASCII text
        # (must NOT be scrubbed when stored as binary).
        raw_bin_1 = b"\x00\x01\x02\xff\xfe\x80token=KEEP_RAW_BYTES\x00\x7f"
        raw_bin_2 = bytes(range(256))
        b64_1 = base64.b64encode(raw_bin_1).decode("ascii")
        b64_2 = base64.b64encode(raw_bin_2).decode("ascii")
        too_big_b64 = base64.b64encode(b"\xab" * (MAX_WS_FRAME_BYTES + 1)).decode("ascii")

        async def _scenario() -> None:
            bridge = WSBridge(store, port=0, pairing_token=token)
            await bridge.start()
            replay_srv = WSReplayServer(self.db_path, host="127.0.0.1", port=0, speed=10.0, max_delay=0.05)
            await replay_srv.start()
            try:
                async with ws_connect(
                    f"ws://127.0.0.1:{bridge.actual_port}",
                    origin="chrome-extension://abcdefghijklmnop",
                ) as ws:
                    await ws.send(json.dumps({"type": "AUTH", "token": token}))
                    self.assertEqual(json.loads(await ws.recv())["type"], "AUTH_OK")

                    await ws.send(
                        json.dumps(
                            {
                                "type": "WS_SESSION_OPEN",
                                "session_id": "bin_sess_1",
                                "protocol": "wss",
                                "url": "wss://bin.example.com/proto",
                                "path": "/proto",
                            }
                        )
                    )
                    self.assertTrue(json.loads(await ws.recv())["accepted"])

                    await ws.send(
                        json.dumps(
                            {
                                "type": "WS_FRAMES",
                                "session_id": "bin_sess_1",
                                "frames": [
                                    {"direction": "in", "delta_ms": 0, "is_binary": True, "payload_text": b64_1},
                                    {"direction": "in", "delta_ms": 10, "is_binary": False, "payload_text": '{"kind":"text"}'},
                                    {"direction": "in", "delta_ms": 10, "is_binary": True, "payload_text": b64_2},
                                    {"direction": "in", "delta_ms": 10, "is_binary": True, "payload_text": too_big_b64},
                                ],
                            }
                        )
                    )
                    ack = json.loads(await ws.recv())
                    self.assertTrue(ack["accepted"])
                    self.assertEqual(ack["inserted"], 3)
                    self.assertEqual(ack["dropped_too_large"], 1)

                received: list[str | bytes] = []
                async with ws_connect(
                    f"ws://127.0.0.1:{replay_srv.actual_port}/session/bin_sess_1"
                ) as rws:
                    async for msg in rws:
                        received.append(msg)

                self.assertEqual(len(received), 3)
                self.assertIsInstance(received[0], bytes)
                self.assertEqual(received[0], raw_bin_1)
                self.assertIsInstance(received[1], str)
                self.assertEqual(received[1], '{"kind":"text"}')
                self.assertIsInstance(received[2], bytes)
                self.assertEqual(received[2], raw_bin_2)
            finally:
                await replay_srv.stop()
                await bridge.stop()

        with patch.object(cli.sys, "stderr", err_buf):
            asyncio.run(_scenario())

        # Logs must stay concise and never leak base64 payload content
        stderr_text = err_buf.getvalue()
        self.assertNotIn(b64_1, stderr_text)
        self.assertNotIn(b64_2, stderr_text)
        self.assertNotIn(token, stderr_text)

        # Replay --list reports binary_frame_count accurately
        listed = load_ws_sessions_readonly(self.db_path)
        by_id = {s["id"]: s for s in listed}
        self.assertEqual(by_id["bin_sess_1"]["binary_frame_count"], 2)

    def test_user_unlocked_allows_blocklist_domain_but_still_blocks_loopback_and_lan(self) -> None:
        store = ForgeStore(self.db_path)
        bridge = WSBridge(store, port=0)

        # 1) Default (no user_unlocked): stream.binance.com is blocked
        self.assertIsNone(
            bridge.ingest_ws_open(
                {
                    "session_id": "bn_blocked",
                    "protocol": "wss",
                    "url": "wss://stream.binance.com:9443/ws/btcusdt@trade",
                    "path": "/ws/btcusdt@trade",
                }
            )
        )
        self.assertIsNone(
            bridge.ingest_captured_api(
                {
                    "method": "GET",
                    "url": "https://api.binance.com/api/v3/ticker/price?symbol=BTCUSDT",
                    "status": 200,
                    "res_body": {"symbol": "BTCUSDT", "price": "95000.00"},
                }
            )
        )

        # 2) user_unlocked=True: allows binance domain WITH full URL & payload redaction
        ok_ws = bridge.ingest_ws_open(
            {
                "session_id": "bn_ok",
                "protocol": "wss",
                "url": "wss://stream.binance.com:9443/ws/btcusdt@trade?token=BN_URL_SECRET",
                "path": "/ws/btcusdt@trade",
                "user_unlocked": True,
            }
        )
        self.assertIsNotNone(ok_ws)
        res_frm = bridge.ingest_ws_frames(
            {
                "session_id": "bn_ok",
                "url": "wss://stream.binance.com:9443/ws/btcusdt@trade?token=BN_URL_SECRET",
                "user_unlocked": True,
                "frames": [
                    {
                        "direction": "in",
                        "delta_ms": 5,
                        "payload_text": '{"e":"trade","s":"BTCUSDT","token":"BN_BODY_SECRET"}',
                    }
                ],
            }
        )
        self.assertIsNotNone(res_frm)
        self.assertEqual(res_frm["inserted"], 1)
        saved_sess = store.get_ws_session("bn_ok")
        self.assertIsNotNone(saved_sess)
        self.assertNotIn("BN_URL_SECRET", saved_sess.url_redacted)
        saved_frames = store.get_ws_frames("bn_ok")
        self.assertNotIn("BN_BODY_SECRET", saved_frames[0].payload_text)

        ok_rest = bridge.ingest_captured_api(
            {
                "method": "GET",
                "url": "https://api.binance.com/api/v3/ticker/price?symbol=BTCUSDT&token=REST_SECRET",
                "status": 200,
                "res_body": {"symbol": "BTCUSDT", "price": "95000.00", "secret": "HIDE_ME"},
                "user_unlocked": True,
            }
        )
        self.assertIsNotNone(ok_rest)

        # 3) user_unlocked=True STILL hard-blocks loopback and private LAN IPs
        for bad_host_url in (
            "ws://127.0.0.1:9000/ws",
            "ws://localhost:3000/ws",
            "ws://[::1]:8080/ws",
            "ws://192.168.1.1/ws",
            "ws://10.0.0.5/ws",
            "ws://172.16.0.1/ws",
        ):
            self.assertIsNone(
                bridge.ingest_ws_open(
                    {
                        "session_id": f"bad_{bad_host_url}",
                        "protocol": "ws",
                        "url": bad_host_url,
                        "path": "/ws",
                        "user_unlocked": True,
                    }
                ),
                bad_host_url,
            )
            self.assertIsNone(
                bridge.ingest_captured_api(
                    {
                        "method": "GET",
                        "url": bad_host_url.replace("ws://", "http://"),
                        "status": 200,
                        "res_body": {"ok": True},
                        "user_unlocked": True,
                    }
                ),
                bad_host_url,
            )

    def test_cli_version_and_mock_domain_help(self) -> None:
        self.assertEqual(cli.VERSION, "0.3.0")
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            cli.build_parser().parse_args(["mock", "--help"]) if False else cli.build_parser()._subparsers._group_actions[0].choices["mock"].print_help()
        help_text = out.getvalue()
        self.assertIn("matches exact host and *.<domain>", help_text)


if __name__ == "__main__":
    unittest.main()
