"""Offline tests for `python cli.py prune` and Mock Server hot-reload after prune."""

from __future__ import annotations

import contextlib
import http.client
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

import cli
from forge_store import ForgeStore
from mock_server import create_mock_server
from sniffer_core import S


def _seed_prune_db(db_path: Path) -> tuple[ForgeStore, str, dict[str, str]]:
    store = ForgeStore(db_path)
    token = store.get_or_create_pairing_token()
    s_ok = S()
    s_ok.add({"ok": True, "value": 1})

    targets = [
        ("chotot.com", "GET", "/v1/home"),
        ("rum.chotot.com", "POST", "/v1/rum"),
        ("static.chotot.com", "GET", "/v1/config"),
        ("gateway.chotot.com", "GET", "/v1/public/ad"),
        ("api.vndirect.com.vn", "GET", "/v4/stocks"),
    ]
    ids: dict[str, str] = {}
    for host, method, path in targets:
        ep = store.upsert_endpoint(
            host=host,
            method=method,
            path_template=path,
            res_schema=s_ok,
            status_codes=[200],
            hits=1,
        )
        ids[host] = ep.id
        store.record_drift_event(
            endpoint_id=ep.id,
            http_status=200,
            drift_score=0.5,
            drift_status="DRIFTING",
            violations=[{"path": "$.value", "kind": "type", "weight": 0.5}],
            drift_monitor=ep.drift_monitor,
            note="seed",
        )
    return store, token, ids


def _count_rows(db_path: Path, table: str) -> int:
    conn = sqlite3.connect(str(db_path))
    try:
        return int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
    finally:
        conn.close()


class PruneCliTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.db_path = self.tmp_dir / "prune_test.db"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str]:
        out = io.StringIO()
        err = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def _http_get(self, port: int, path: str) -> tuple[int, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("GET", path)
            resp = conn.getresponse()
            return resp.status, resp.read()
        finally:
            conn.close()

    def test_prune_domain_deletes_exact_and_subdomains_without_orphans(self) -> None:
        store, token, ids = _seed_prune_db(self.db_path)
        self.assertEqual(_count_rows(self.db_path, "endpoints"), 5)
        self.assertEqual(_count_rows(self.db_path, "drift_events"), 5)

        code, out, err = self._run_cli(
            ["prune", "--domain", "chotot.com", "--db", str(self.db_path)]
        )
        self.assertEqual(code, 0, err)
        self.assertIn("4", out)
        self.assertIn("chotot.com", out)

        remaining = store.list_endpoints()
        self.assertEqual(len(remaining), 1)
        self.assertEqual(remaining[0].host, "api.vndirect.com.vn")

        # Zero orphan drift_events rows for deleted chotot endpoints.
        self.assertEqual(_count_rows(self.db_path, "drift_events"), 1)
        conn = sqlite3.connect(str(self.db_path))
        try:
            orphan_count = conn.execute(
                "SELECT COUNT(*) FROM drift_events WHERE endpoint_id NOT IN (SELECT id FROM endpoints)"
            ).fetchone()[0]
            self.assertEqual(orphan_count, 0)
            kept_token = conn.execute(
                "SELECT value FROM meta WHERE key = 'pairing_token'"
            ).fetchone()[0]
            self.assertEqual(kept_token, token)
        finally:
            conn.close()
        self.assertEqual(ids["api.vndirect.com.vn"], remaining[0].id)

    def test_prune_validation_and_all_requires_yes(self) -> None:
        _store, token, _ids = _seed_prune_db(self.db_path)

        # Missing both --domain and --all -> exit != 0, DB untouched.
        code_empty, _, err_empty = self._run_cli(["prune", "--db", str(self.db_path)])
        self.assertNotEqual(code_empty, 0)
        self.assertTrue(err_empty.strip())
        self.assertEqual(_count_rows(self.db_path, "endpoints"), 5)

        # Both --domain and --all -> exit != 0, DB untouched.
        code_both, _, _ = self._run_cli(
            ["prune", "--domain", "chotot.com", "--all", "--yes", "--db", str(self.db_path)]
        )
        self.assertNotEqual(code_both, 0)
        self.assertEqual(_count_rows(self.db_path, "endpoints"), 5)

        # --all without --yes -> exit != 0, DB untouched.
        code_no_yes, _, err_no_yes = self._run_cli(
            ["prune", "--all", "--db", str(self.db_path)]
        )
        self.assertNotEqual(code_no_yes, 0)
        self.assertIn("--yes", err_no_yes)
        self.assertEqual(_count_rows(self.db_path, "endpoints"), 5)
        self.assertEqual(_count_rows(self.db_path, "drift_events"), 5)

        # --all --yes -> wipes endpoints and drift_events, keeps pairing token.
        code_yes, out_yes, err_yes = self._run_cli(
            ["prune", "--all", "--yes", "--db", str(self.db_path)]
        )
        self.assertEqual(code_yes, 0, err_yes)
        self.assertIn("5", out_yes)
        self.assertEqual(_count_rows(self.db_path, "endpoints"), 0)
        self.assertEqual(_count_rows(self.db_path, "drift_events"), 0)
        self.assertEqual(ForgeStore(self.db_path).get_or_create_pairing_token(), token)

    def test_mock_server_hot_reload_after_prune(self) -> None:
        _seed_prune_db(self.db_path)
        server = create_mock_server(self.db_path, host="127.0.0.1", port=0, seed=42)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        p = server.actual_port

        st_before, body_before = self._http_get(p, "/__mock/routes")
        self.assertEqual(st_before, 200)
        self.assertEqual(json.loads(body_before.decode("utf-8"))["count"], 5)

        st_ct_before, _ = self._http_get(p, "/v1/public/ad")
        self.assertEqual(st_ct_before, 200)

        code, _, err = self._run_cli(
            ["prune", "--domain", "chotot.com", "--db", str(self.db_path)]
        )
        self.assertEqual(code, 0, err)

        # Without restarting mock server, pruned routes disappear automatically.
        st_after, body_after = self._http_get(p, "/__mock/routes")
        self.assertEqual(st_after, 200)
        data_after = json.loads(body_after.decode("utf-8"))
        self.assertEqual(data_after["count"], 1)
        self.assertEqual(data_after["routes"][0]["domain"], "api.vndirect.com.vn")

        st_ct_after, _ = self._http_get(p, "/v1/public/ad")
        self.assertEqual(st_ct_after, 404)

        st_vnd, _ = self._http_get(p, "/v4/stocks")
        self.assertEqual(st_vnd, 200)


if __name__ == "__main__":
    unittest.main()
