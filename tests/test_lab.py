"""End-to-end tests for VulnForge Security Lab components and simulated scenarios."""

from __future__ import annotations

import asyncio
import json
import socket
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

from backend.server import MetadataClient, make_handler as make_backend_handler
from frontend.server import make_handler as make_frontend_handler
from metadata_db.server import make_handler as make_meta_handler
from metadata_db.store import VulnerabilityMetadataStore
from services.simulators import SERVICE_REGISTRY
from shared.scenario_config import ScenarioConfig


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _http_request(
    url: str,
    method: str = "GET",
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], str]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_headers = dict(headers or {})
    if body is not None and "Content-Type" not in req_headers:
        req_headers["Content-Type"] = "application/json"
    req = urllib.request.Request(url, data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        with err:
            return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read().decode("utf-8")


class VulnForgeLabTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tmpdir = tempfile.TemporaryDirectory()
        cls.db_path = Path(cls.tmpdir.name) / "test_vulnforge.db"
        cls.store = VulnerabilityMetadataStore(db_path=cls.db_path)

        # Start metadata-db server
        cls.meta_port = _free_port()
        cls.meta_srv = ThreadingHTTPServer(("127.0.0.1", cls.meta_port), make_meta_handler(cls.store))
        threading.Thread(target=cls.meta_srv.serve_forever, daemon=True).start()

        # Start backend server pointing to metadata-db
        cls.cfg = ScenarioConfig()
        cls.meta_client = MetadataClient()
        cls.meta_client.base_url = f"http://127.0.0.1:{cls.meta_port}"
        cls.backend_port = _free_port()
        cls.backend_srv = ThreadingHTTPServer(
            ("127.0.0.1", cls.backend_port), make_backend_handler(cls.cfg, cls.meta_client)
        )
        threading.Thread(target=cls.backend_srv.serve_forever, daemon=True).start()

        # Start frontend server
        cls.frontend_port = _free_port()
        cls.frontend_srv = ThreadingHTTPServer(
            ("127.0.0.1", cls.frontend_port), make_frontend_handler(cls.cfg)
        )
        threading.Thread(target=cls.frontend_srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.meta_srv.shutdown()
        cls.backend_srv.shutdown()
        cls.frontend_srv.shutdown()
        cls.tmpdir.cleanup()

    def test_metadata_db_cves_and_kev_fields(self) -> None:
        status, _, body = _http_request(f"http://127.0.0.1:{self.backend_port}/api/v1/cves")
        self.assertEqual(status, 200)
        payload = json.loads(body)
        self.assertTrue(payload["simulated"])
        self.assertGreaterEqual(payload["count"], 15)
        severities = {r["cvss_severity"] for r in payload["records"]}
        self.assertTrue({"Critical", "High", "Medium", "Low"}.issubset(severities))
        required_fields = {
            "cve_id",
            "title",
            "cvss_score",
            "cvss_severity",
            "cwe",
            "affected_product",
            "affected_version",
            "published_date",
            "kev_status",
            "kev_date_added",
            "description",
            "affected_endpoint",
            "detection_evidence",
            "remediation_recommendation",
            "simulated",
        }
        for rec in payload["records"]:
            self.assertTrue(required_fields.issubset(rec.keys()))
            self.assertTrue(rec["simulated"])

        status_kev, _, kev_body = _http_request(f"http://127.0.0.1:{self.backend_port}/api/v1/kev")
        self.assertEqual(status_kev, 200)
        kev_data = json.loads(kev_body)
        self.assertGreaterEqual(kev_data["count"], 5)
        self.assertTrue(all(r["kev_status"] for r in kev_data["records"]))

    def test_critical_and_high_simulated_endpoints(self) -> None:
        base = f"http://127.0.0.1:{self.backend_port}"

        # Simulated RCE indicator
        st, hdrs, body = _http_request(
            f"{base}/api/v1/diagnostics/ping",
            method="POST",
            body={"host": "127.0.0.1; id"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("x-simulation-finding"), "VF-CRIT-001")
        self.assertTrue(json.loads(body)["simulated_rce_indicator"])

        # Simulated SQLi indicator
        sqli_q = urllib.parse.quote("' OR 1=1--")
        st, hdrs, body = _http_request(f"{base}/api/v1/products/search?q={sqli_q}")
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("x-simulation-finding"), "VF-HIGH-001")
        self.assertTrue(json.loads(body)["simulated_sqli_indicator"])

        # Simulated Auth bypass indicator
        st, hdrs, body = _http_request(
            f"{base}/api/v1/auth/login",
            method="POST",
            body={"username": "probe", "password": "wrong"},
            headers={"X-Forwarded-Auth-Bypass": "admin"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("x-simulation-finding"), "VF-CRIT-002")
        self.assertTrue(json.loads(body)["simulated_session"])

        # Simulated IDOR
        st, hdrs, body = _http_request(f"{base}/api/v1/customers/1002/invoices")
        self.assertEqual(st, 200)
        self.assertIn("Northstar Healthcare Network", body)

        # Simulated insecure file upload
        st, hdrs, body = _http_request(
            f"{base}/api/v1/files/upload",
            method="POST",
            body={"filename": "probe.jsp", "content_type": "text/plain", "size_bytes": 42},
        )
        self.assertEqual(st, 201)
        self.assertEqual(hdrs.get("x-upload-validation"), "disabled (SIMULATED)")

        # Simulated actuator & exposed API
        st, _, body = _http_request(f"{base}/actuator/env")
        self.assertEqual(st, 200)
        self.assertIn("5.3.17 (SIMULATED)", body)

        st, _, body = _http_request(f"{base}/api/v1/graphql")
        self.assertEqual(st, 200)
        self.assertIn("__schema", body)

    def test_medium_and_info_behaviors(self) -> None:
        base = f"http://127.0.0.1:{self.backend_port}"

        # CORS reflection
        st, hdrs, _ = _http_request(
            f"{base}/api/v1/status",
            headers={"Origin": "https://scanner.example"},
        )
        self.assertEqual(st, 200)
        self.assertEqual(hdrs.get("access-control-allow-origin"), "https://scanner.example")
        self.assertEqual(hdrs.get("access-control-allow-credentials"), "true")

        # Verbose 500 error trace
        st, _, body = _http_request(f"{base}/api/v1/orders/not-an-id")
        self.assertEqual(st, 500)
        self.assertIn("traceback", body)

        # Version, debug, test endpoints
        for ep in ("/api/v1/version", "/debug/vars", "/test", "/openapi.json", "/health"):
            st, _, _ = _http_request(f"{base}{ep}")
            self.assertEqual(st, 200, f"Failed on {ep}")

    def test_frontend_corporate_pages_and_fingerprints(self) -> None:
        base = f"http://127.0.0.1:{self.frontend_port}"
        pages = [
            "/",
            "/about",
            "/contact",
            "/login",
            "/portal",
            "/portal/upload",
            "/catalog",
            "/search?q=shield",
            "/admin",
            "/api-docs",
            "/developer",
            "/legacy",
            "/legacy/manager/html",
            "/static/vendor/jquery-3.4.1.min.js",
            "/static/vendor/bootstrap-4.3.0.min.js",
        ]
        for p in pages:
            st, hdrs, body = _http_request(f"{base}{p}")
            self.assertEqual(st, 200, f"Frontend failed on {p}")
            self.assertTrue(len(body) > 50)

        # Homepage should stay realistic corporate page, not dump all CVE IDs directly
        _, _, home_html = _http_request(f"{base}/")
        self.assertIn("VulnForge Security", home_html)
        self.assertNotIn("CVE-2021-44228", home_html)

        # Missing security headers & insecure portal cache
        _, portal_hdrs, _ = _http_request(f"{base}/portal")
        self.assertNotIn("content-security-policy", portal_hdrs)
        self.assertIn("public", portal_hdrs.get("cache-control", ""))

    def test_scenario_profile_filtering(self) -> None:
        hardened = ScenarioConfig(profile_override="hardened_baseline")
        self.assertFalse(hardened.is_enabled("VF-CRIT-001"))
        self.assertFalse(hardened.is_enabled("VF-MED-001"))
        self.assertTrue(hardened.is_enabled("VF-INFO-001"))

    def test_exposed_network_service_simulators(self) -> None:
        async def exercise_services() -> None:
            servers = []
            ports: dict[str, int] = {}
            for sid, _, _, handler in SERVICE_REGISTRY:
                srv = await asyncio.start_server(handler, "127.0.0.1", 0)
                port = srv.sockets[0].getsockname()[1]
                ports[sid] = port
                servers.append(srv)

            try:
                # SSH banner
                r, w = await asyncio.open_connection("127.0.0.1", ports["VF-SVC-001"])
                ssh_banner = await r.readline()
                self.assertIn(b"OpenSSH_7.4p1", ssh_banner)
                w.close()

                # Redis PING & INFO
                r, w = await asyncio.open_connection("127.0.0.1", ports["VF-SVC-004"])
                w.write(b"PING\r\n")
                await w.drain()
                self.assertEqual(await r.readline(), b"+PONG\r\n")
                w.write(b"QUIT\r\n")
                await w.drain()
                w.close()

                # FTP anonymous
                r, w = await asyncio.open_connection("127.0.0.1", ports["VF-SVC-002"])
                self.assertIn(b"vsFTPd 2.3.4-SIMULATED", await r.readline())
                w.write(b"USER anonymous\r\n")
                await w.drain()
                self.assertTrue((await r.readline()).startswith(b"331"))
                w.write(b"QUIT\r\n")
                await w.drain()
                w.close()

                # Elasticsearch HTTP
                r, w = await asyncio.open_connection("127.0.0.1", ports["VF-SVC-007"])
                w.write(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                await w.drain()
                es_raw = await r.read()
                self.assertIn(b"7.10.2", es_raw)
                w.close()

                # SMTP VRFY
                r, w = await asyncio.open_connection("127.0.0.1", ports["VF-SVC-003"])
                self.assertIn(b"ESMTP Postfix", await r.readline())
                w.write(b"VRFY admin\r\n")
                await w.drain()
                self.assertIn(b"250", await r.readline())
                w.write(b"QUIT\r\n")
                await w.drain()
                w.close()

                # Tomcat Manager HTTP
                r, w = await asyncio.open_connection("127.0.0.1", ports["VF-SVC-005"])
                w.write(b"GET /manager/html HTTP/1.1\r\nHost: localhost\r\n\r\n")
                await w.drain()
                tc_raw = await r.read()
                self.assertIn(b"Apache-Coyote/1.1", tc_raw)
                w.close()

                # Prometheus metrics HTTP
                r, w = await asyncio.open_connection("127.0.0.1", ports["VF-SVC-006"])
                w.write(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
                await w.drain()
                prom_raw = await r.read()
                self.assertIn(b"vulnforge_requests_total", prom_raw)
                w.close()

                # PostgreSQL SSLRequest
                r, w = await asyncio.open_connection("127.0.0.1", ports["VF-SVC-008"])
                w.write(b"\x00\x00\x00\x08\x04\xd2\x16\x2f")
                await w.drain()
                self.assertEqual(await r.readexactly(1), b"N")
                w.close()
            finally:
                for srv in servers:
                    srv.close()
                    await srv.wait_closed()

        asyncio.run(exercise_services())


if __name__ == "__main__":
    unittest.main()
