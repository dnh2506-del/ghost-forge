"""Offline tests for mock_server.py (100% stdlib, temp DB + ephemeral ports)."""

from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile
import threading
import unittest

from forge_store import ForgeStore
from mock_server import (
    create_mock_server,
    generate_mock_value,
    is_allowed_loopback_origin,
    is_valid_loopback_host_header,
    load_mock_routes,
    make_request_rng,
    validate_bind_host,
)
from sniffer_core import S

_UUID_RX = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_DATETIME_RX = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_DATE_RX = re.compile(r"^\d{4}-\d{2}-\d{2}$")
_EMAIL_RX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_URI_RX = re.compile(r"^https?://")


def _seed_sample_db(db_path: Path) -> None:
    store = ForgeStore(db_path)

    # 1) Parameterized product endpoint
    s_prod = S()
    for i in range(12):
        s_prod.add(
            {
                "id": i + 1,
                "name": f"Product {i}",
                "price": 19.99 + i,
                "in_stock": (i % 2 == 0),
                "status": "active" if i % 2 == 0 else "draft",
                "email": f"seller{i}@shop.example",
                "created_at": "2026-01-15T08:30:00Z",
                "release_date": "2026-01-10",
                "ref_id": "550e8400-e29b-41d4-a716-446655440000",
                "url": "https://shop.example/p/1",
                "tags": ["new", "sale"],
                "note": None if i % 3 == 0 else "ok",
            }
        )
    store.upsert_endpoint(
        host="api.alpha.example",
        method="GET",
        path_template="/api/v2/products/{product_id}",
        res_schema=s_prod,
        status_codes=[201],
        hits=12,
    )

    # 2) Static route sharing prefix with {product_id} (must take priority)
    s_featured = S()
    s_featured.add({"featured": True, "count": 5})
    store.upsert_endpoint(
        host="api.alpha.example",
        method="GET",
        path_template="/api/v2/products/featured",
        res_schema=s_featured,
        status_codes=[200, 204],
        hits=5,
    )

    # 3) Duplicate route across another domain (lower hit_count)
    s_beta = S()
    s_beta.add({"beta_flag": True})
    store.upsert_endpoint(
        host="api.beta.example",
        method="GET",
        path_template="/api/v2/products/{product_id}",
        res_schema=s_beta,
        status_codes=[200],
        hits=3,
    )

    # 4) POST endpoint
    s_post = S()
    s_post.add({"created": True, "order_id": 9001})
    store.upsert_endpoint(
        host="api.alpha.example",
        method="POST",
        path_template="/api/v2/orders",
        res_schema=s_post,
        status_codes=[201],
        hits=4,
    )


class MockServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.db_path = self.tmp_dir / "test_forge.db"
        _seed_sample_db(self.db_path)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _start_server(self, *, seed: int = 42, domain: str | None = None):
        server = create_mock_server(
            self.db_path,
            host="127.0.0.1",
            port=0,
            seed=seed,
            domain=domain,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server

    def _request(
        self,
        port: int,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            hdrs = dict(headers or {})
            conn.request(method, path, headers=hdrs)
            resp = conn.getresponse()
            body = resp.read()
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_headers, body
        finally:
            conn.close()

    def test_missing_and_empty_db_never_create_junk(self) -> None:
        missing = self.tmp_dir / "does_not_exist.db"
        with self.assertRaises(FileNotFoundError):
            load_mock_routes(missing)
        self.assertFalse(missing.exists())

        empty_db = self.tmp_dir / "empty.db"
        ForgeStore(empty_db)
        with self.assertRaises(ValueError):
            load_mock_routes(empty_db)

    def test_readonly_mode_does_not_modify_db_and_allows_concurrent_reader(self) -> None:
        before_bytes = self.db_path.read_bytes()
        store = ForgeStore(self.db_path)
        routes, _warnings = load_mock_routes(self.db_path)
        self.assertGreaterEqual(len(routes), 4)
        self.assertGreaterEqual(len(store.list_endpoints()), 4)
        self.assertEqual(self.db_path.read_bytes(), before_bytes)

    def test_refuses_non_loopback_bind(self) -> None:
        with self.assertRaises(ValueError):
            validate_bind_host("0.0.0.0")
        with self.assertRaises(ValueError):
            create_mock_server(self.db_path, host="0.0.0.0", port=0)

    def test_host_and_origin_validators(self) -> None:
        for ok_host in ("127.0.0.1", "127.0.0.1:8766", "localhost", "localhost:8766", "[::1]:8766"):
            self.assertTrue(is_valid_loopback_host_header(ok_host), ok_host)
        for bad_host in ("", None, "evil.com", "127.0.0.1.evil.com", "localhost:99999", "0.0.0.0:8766"):
            self.assertFalse(is_valid_loopback_host_header(bad_host), str(bad_host))

        self.assertTrue(is_allowed_loopback_origin("http://localhost:3000"))
        self.assertTrue(is_allowed_loopback_origin("http://127.0.0.1:5173"))
        self.assertFalse(is_allowed_loopback_origin("https://evil.com"))
        self.assertFalse(is_allowed_loopback_origin("http://localhost.evil.com:3000"))

    def test_draft7_generator_types_formats_combiners_and_depth_cap(self) -> None:
        schema = {
            "type": "object",
            "required": ["id", "email"],
            "properties": {
                "id": {"type": "integer", "minimum": 10, "maximum": 20},
                "ratio": {"type": "number", "minimum": 1.5, "maximum": 2.5},
                "flag": {"type": "boolean"},
                "empty": {"type": "null"},
                "fixed": {"const": "CONSTANT_VAL"},
                "mode": {"type": "string", "enum": ["fast", "safe"]},
                "email": {"type": "string", "format": "email"},
                "ts": {"type": "string", "format": "date-time"},
                "day": {"type": "string", "format": "date"},
                "uid": {"type": "string", "format": "uuid"},
                "link": {"type": "string", "format": "uri"},
                "choice": {"anyOf": [{"type": "string"}, {"type": "null"}]},
                "one": {"oneOf": [{"type": "integer", "minimum": 5, "maximum": 5}]},
                "arr": {"type": "array", "items": {"type": "string"}},
                "map_obj": {
                    "type": "object",
                    "additionalProperties": {"type": "integer"},
                    "propertyNames": {"pattern": "^[0-9]+$"},
                },
            },
        }
        val = generate_mock_value(schema, make_request_rng(42, "GET", "/demo"))
        self.assertTrue(10 <= val["id"] <= 20)
        self.assertTrue(1.5 <= val["ratio"] <= 2.5)
        self.assertIsInstance(val["flag"], bool)
        self.assertIsNone(val["empty"])
        self.assertEqual(val["fixed"], "CONSTANT_VAL")
        self.assertIn(val["mode"], ("fast", "safe"))
        self.assertRegex(val["email"], _EMAIL_RX)
        self.assertRegex(val["ts"], _DATETIME_RX)
        self.assertRegex(val["day"], _DATE_RX)
        self.assertRegex(val["uid"], _UUID_RX)
        self.assertRegex(val["link"], _URI_RX)
        self.assertIsInstance(val["choice"], str)
        self.assertEqual(val["one"], 5)
        self.assertTrue(1 <= len(val["arr"]) <= 3)
        self.assertEqual(len(val["map_obj"]), 2)
        self.assertTrue(all(k.isdigit() for k in val["map_obj"].keys()))

        # Deeply nested schema must terminate cleanly at max_depth=8
        deep: dict = {"type": "string"}
        for _ in range(25):
            deep = {"type": "object", "properties": {"child": deep}}
        out = generate_mock_value(deep, random.Random(1), max_depth=8)
        depth = 0
        cur = out
        while isinstance(cur, dict) and "child" in cur:
            depth += 1
            cur = cur["child"]
        self.assertLessEqual(depth, 8)

    def test_determinism_across_call_order_and_pythonhashseed(self) -> None:
        server = self._start_server(seed=77)
        p = server.actual_port

        _, _, b1 = self._request(p, "GET", "/api/v2/products/101")
        _, _, _ = self._request(p, "GET", "/api/v2/products/featured")
        _, _, _ = self._request(p, "POST", "/api/v2/orders")
        _, _, b2 = self._request(p, "GET", "/api/v2/products/101")
        self.assertEqual(b1, b2)

        # Two separate subprocesses with different PYTHONHASHSEED must emit identical JSON
        script = (
            "import json; "
            "from mock_server import load_mock_routes, make_request_rng, generate_mock_value; "
            f"routes, _ = load_mock_routes({str(self.db_path)!r}, domain='api.alpha.example'); "
            "r = [x for x in routes if x.path_template == '/api/v2/products/{product_id}'][0]; "
            "print(json.dumps(generate_mock_value(r.schema, make_request_rng(42, r.method, r.path_template)), sort_keys=True))"
        )
        repo_root = str(Path(__file__).resolve().parent.parent)
        outputs: list[str] = []
        for hseed in ("1", "987654"):
            env = os.environ.copy()
            env["PYTHONHASHSEED"] = hseed
            proc = subprocess.run(
                [sys.executable, "-c", script],
                cwd=repo_root,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            outputs.append(proc.stdout.strip())
        self.assertEqual(outputs[0], outputs[1])

    def test_route_priority_duplicate_warning_and_domain_filter(self) -> None:
        routes, warnings = load_mock_routes(self.db_path)
        self.assertEqual(len(warnings), 1)
        self.assertIn("api.alpha.example", warnings[0])
        self.assertIn("api.beta.example", warnings[0])
        self.assertIn("--domain", warnings[0])
        get_routes = [r for r in routes if r.method == "GET"]
        self.assertEqual(get_routes[0].path_template, "/api/v2/products/featured")

        server = self._start_server()
        p = server.actual_port

        st_feat, _, body_feat = self._request(p, "GET", "/api/v2/products/featured")
        self.assertEqual(st_feat, 200)
        feat_data = json.loads(body_feat.decode("utf-8"))
        self.assertIn("featured", feat_data)

        st_prod, _, body_prod = self._request(p, "GET", "/api/v2/products/abc-999")
        self.assertEqual(st_prod, 201)
        prod_data = json.loads(body_prod.decode("utf-8"))
        self.assertIn("name", prod_data)
        self.assertNotIn("beta_flag", prod_data)

        # Filtering by --domain selects beta exclusively with no duplicate warnings
        beta_routes, beta_warnings = load_mock_routes(self.db_path, domain="api.beta.example")
        self.assertEqual(beta_warnings, [])
        self.assertEqual(len(beta_routes), 1)
        beta_server = self._start_server(domain="api.beta.example")
        st_b, _, body_b = self._request(beta_server.actual_port, "GET", "/api/v2/products/123")
        self.assertEqual(st_b, 200)
        self.assertIn("beta_flag", json.loads(body_b.decode("utf-8")))

    def test_health_routes_404_host_guard_and_cors(self) -> None:
        server = self._start_server(seed=123)
        p = server.actual_port

        st_h, hdr_h, body_h = self._request(
            p,
            "GET",
            "/__mock/health",
            headers={"Origin": "http://localhost:3000"},
        )
        self.assertEqual(st_h, 200)
        health = json.loads(body_h.decode("utf-8"))
        self.assertEqual(health["status"], "ok")
        self.assertEqual(health["seed"], 123)
        self.assertEqual(health["host"], "127.0.0.1")
        self.assertEqual(health["port"], p)
        self.assertNotIn(str(self.tmp_dir), body_h.decode("utf-8"))
        self.assertEqual(hdr_h.get("access-control-allow-origin"), "http://localhost:3000")

        st_r, _, body_r = self._request(p, "GET", "/__mock/routes")
        self.assertEqual(st_r, 200)
        routes_resp = json.loads(body_r.decode("utf-8"))
        self.assertEqual(routes_resp["count"], 4)

        st_404, _, body_404 = self._request(p, "GET", "/api/unknown/endpoint")
        self.assertEqual(st_404, 404)
        self.assertEqual(json.loads(body_404.decode("utf-8"))["error"], "Not Found")

        # DNS rebinding Host header rejected with 403
        st_evil_host, hdr_evil, _ = self._request(
            p,
            "GET",
            "/__mock/health",
            headers={"Host": "evil.example.com:8766"},
        )
        self.assertEqual(st_evil_host, 403)
        self.assertNotIn("access-control-allow-origin", hdr_evil)

        # Preflight OPTIONS allowed for 127.0.0.1 origin, rejected for evil origin
        st_opt_ok, hdr_opt_ok, _ = self._request(
            p,
            "OPTIONS",
            "/api/v2/orders",
            headers={"Origin": "http://127.0.0.1:5173"},
        )
        self.assertEqual(st_opt_ok, 204)
        self.assertEqual(hdr_opt_ok.get("access-control-allow-origin"), "http://127.0.0.1:5173")

        st_opt_bad, hdr_opt_bad, _ = self._request(
            p,
            "OPTIONS",
            "/api/v2/orders",
            headers={"Origin": "https://evil.example.com"},
        )
        self.assertEqual(st_opt_bad, 403)
        self.assertNotIn("access-control-allow-origin", hdr_opt_bad)

    def test_root_index_html_json_and_xss_escape(self) -> None:
        xss_db = self.tmp_dir / "xss_forge.db"
        _seed_sample_db(xss_db)
        store = ForgeStore(xss_db)
        s_xss = S()
        s_xss.add({"ok": True})
        store.upsert_endpoint(
            host="api.<script>alert(1)</script>.example",
            method="GET",
            path_template="/items/<script>alert(2)</script>",
            res_schema=s_xss,
            status_codes=[200],
            hits=1,
        )
        server = create_mock_server(xss_db, host="127.0.0.1", port=0, seed=55)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        p = server.actual_port

        # Branch 1: HTML when Accept includes text/html and no GET / route exists
        st_html, hdr_html, body_html = self._request(
            p,
            "GET",
            "/",
            headers={"Accept": "text/html,application/xhtml+xml"},
        )
        self.assertEqual(st_html, 200)
        self.assertIn("text/html", hdr_html.get("content-type", ""))
        text = body_html.decode("utf-8")
        self.assertIn("ghost-forge Auto-Mock Server (v0.2.0)", text)
        self.assertIn("seed=55", text)
        self.assertIn('href="/__mock/routes"', text)
        self.assertIn('href="/__mock/health"', text)
        self.assertIn('href="/api/v2/products/12345"', text)
        self.assertIn("api.alpha.example", text)
        self.assertNotIn("<script>alert(1)</script>", text)
        self.assertNotIn("<script>alert(2)</script>", text)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", text)
        self.assertIn("&lt;script&gt;alert(2)&lt;/script&gt;", text)

        # Branch 2: JSON when Accept does not include text/html
        for accept_hdr in ({"Accept": "application/json"}, {}):
            st_j, hdr_j, body_j = self._request(p, "GET", "/", headers=accept_hdr)
            self.assertEqual(st_j, 200)
            self.assertIn("application/json", hdr_j.get("content-type", ""))
            data = json.loads(body_j.decode("utf-8"))
            self.assertEqual(data["status"], "ok")
            self.assertEqual(data["routes_url"], "/__mock/routes")
            self.assertEqual(data["health_url"], "/__mock/health")
            self.assertEqual(data["count"], 5)

        # Host guard still protects GET /
        st_bad_host, _, _ = self._request(
            p,
            "GET",
            "/",
            headers={"Host": "evil.example.com", "Accept": "text/html"},
        )
        self.assertEqual(st_bad_host, 403)

    def test_root_prefers_db_route_over_index_page(self) -> None:
        root_db = self.tmp_dir / "root_route.db"
        store = ForgeStore(root_db)
        s_root = S()
        s_root.add({"home": "mocked", "version": 2})
        store.upsert_endpoint(
            host="api.home.example",
            method="GET",
            path_template="/",
            res_schema=s_root,
            status_codes=[200],
            hits=3,
        )
        server = create_mock_server(root_db, host="127.0.0.1", port=0, seed=9)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)

        st, hdr, body = self._request(
            server.actual_port,
            "GET",
            "/",
            headers={"Accept": "text/html"},
        )
        self.assertEqual(st, 200)
        self.assertIn("application/json", hdr.get("content-type", ""))
        data = json.loads(body.decode("utf-8"))
        self.assertIn("home", data)
        self.assertIn("version", data)


if __name__ == "__main__":
    unittest.main()
