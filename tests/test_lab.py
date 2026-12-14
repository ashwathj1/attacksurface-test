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
        for act_path in ("/actuator", "/actuator/env", "/actuator/mappings", "/actuator/configprops", "/env"):
            st, _, body = _http_request(f"{base}{act_path}")
            self.assertEqual(st, 200, f"Failed on {act_path}")

        st, _, body = _http_request(f"{base}/api/v1/graphql")
        self.assertEqual(st, 200)
        self.assertIn("__schema", body)

    def test_kev_pack_http_routes(self) -> None:
        base = f"http://127.0.0.1:{self.backend_port}"
        checks = [
            ("GET", "/setup/setupadministrator.action", None, "Atlassian Confluence"),
            ("GET", "/${7*7}/", None, "SIMULATED_CVE_2022_26134"),
            ("POST", "/mgmt/tm/util/bash", {"command": "run"}, "SIMULATED_CVE_2022_1388"),
            ("GET", "/tmui/login.jsp/..;/tmui/locallb/workspace/fileRead.jsp?fileName=/etc/passwd", None, "vulnforge-sim"),
            ("POST", "/minio/bootstrap/v1/verify", {}, "MINIO_ROOT_PASSWORD"),
            ("GET", "/actuator/gateway/routes", None, "SIMULATED_CVE_2022_22947"),
            ("GET", "/_ignition/health-check", None, "can_execute_commands"),
            ("GET", "/api/index.php/v1/config/application?public=true", None, "SIMULATED_DEMO_PASSWORD_ONLY"),
            ("GET", "/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php", None, "errUnknownCmd"),
            ("GET", "/+CSCOT+/translation-table?type=mst", None, "INTERNAL_PASSWORD_ENABLED"),
            ("GET", "/remote/fgt_lang?lang=/../../../..//////////dev/cmdb/sslvpn_websession", None, "SIMULATED_FORTIOS_CVE_2018_13379"),
            ("POST", "/webui/logoutconfirm.html?logon_hash=1", {}, "0123456789abcdef"),
            ("GET", "/SetupWizard.aspx/", None, "ConnectWise ScreenConnect"),
            ("GET", "/app?service=page/SetupCompleted", None, "PaperCut MF"),
            ("GET", "/ui/vropspluginui/rest/services/uploadova", None, "SIMULATED_CVE_2021_21972"),
            ("GET", "/console/login/LoginForm.jsp", None, "Oracle WebLogic Server"),
            ("GET", "/oauth/idp/.well-known/openid-configuration", None, "SIMULATED_CVE_2023_4966"),
            ("GET", "/cgi-bin/.%2e/%2e%2e/etc/passwd", None, "vulnforge-sim"),
            ("GET", "/dana-na/auth/url_default/welcome.cgi", None, "vulnforge-sim"),
            ("GET", "/vpns/cfg/smb.conf", None, "VULNFORGE_SIM"),
            ("GET", "/global-protect/login.esp", None, "SIMULATED_CVE_2024_3400"),
            ("GET", "/owa/auth/logon.aspx", None, "SIMULATED_CVE_2021_26855"),
            ("GET", "/api/v2/cmdb/system/admin", None, "SIMULATED_CVE_2022_40684"),
            ("GET", "/api/v1/system/system-information", None, "SIMULATED_CVE_2024_21887"),
        ]
        for method, path, payload, expected in checks:
            st, _, body = _http_request(f"{base}{path}", method=method, body=payload)
            self.assertEqual(st, 200, f"KEV route {path} returned {st}")
            self.assertIn(expected, body, f"Missing expected marker in {path}")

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

                # Non-PostgreSQL OpenSLP probe should NOT stall on readexactly(4096)
                r, w = await asyncio.open_connection("127.0.0.1", ports["VF-SVC-008"])
                slp_probe = bytes.fromhex(
                    "0201000047000000000000000002656e000a3132333435363738393000"
                    "1c736572766963653a564d77617265496e667261737472756374757265000764656661756c7400000000"
                )
                w.write(slp_probe)
                await w.drain()
                pg_err = await asyncio.wait_for(r.read(), timeout=1.0)
                self.assertIn(b"PostgreSQL 12.4 SIMULATED", pg_err)
                w.close()

                # Jenkins 2.441 (CVE-2024-23897)
                r, w = await asyncio.open_connection("127.0.0.1", ports["VF-SVC-009"])
                w.write(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                await w.drain()
                jk_raw = await r.read()
                self.assertIn(b"X-Jenkins: 2.441", jk_raw)
                w.close()

                # ActiveMQ OpenWire (CVE-2023-46604)
                r, w = await asyncio.open_connection("127.0.0.1", ports["VF-SVC-010"])
                amq_raw = await asyncio.wait_for(r.read(128), timeout=1.0)
                self.assertIn(b"ActiveMQ", amq_raw)
                self.assertIn(b"5.18.2", amq_raw)
                w.close()

                # Apache Solr (CVE-2021-44228 / CVE-2019-17558)
                r, w = await asyncio.open_connection("127.0.0.1", ports["VF-SVC-011"])
                w.write(b"GET /solr/admin/info/system HTTP/1.1\r\nHost: localhost\r\n\r\n")
                await w.drain()
                solr_raw = await r.read()
                self.assertIn(b"8.11.0", solr_raw)
                w.close()

                # WebLogic T3 handshake (CVE-2020-14882)
                r, w = await asyncio.open_connection("127.0.0.1", ports["VF-SVC-012"])
                w.write(b"t3 12.2.1.4\nAS:255\nHL:19\n\n")
                await w.drain()
                wl_raw = await r.readline()
                self.assertIn(b"HELO:12.2.1.4.0", wl_raw)
                w.close()

                # MinIO bootstrap (CVE-2023-28432)
                r, w = await asyncio.open_connection("127.0.0.1", ports["VF-SVC-013"])
                w.write(b"POST /minio/bootstrap/v1/verify HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n")
                await w.drain()
                minio_raw = await r.read()
                self.assertIn(b"MINIO_ROOT_PASSWORD", minio_raw)
                w.close()

                # Memcached
                r, w = await asyncio.open_connection("127.0.0.1", ports["VF-SVC-014"])
                w.write(b"version\r\n")
                await w.drain()
                self.assertIn(b"VERSION 1.6.9", await r.readline())
                w.write(b"quit\r\n")
                await w.drain()
                w.close()
            finally:
                for srv in servers:
                    srv.close()
                    await srv.wait_closed()

        asyncio.run(exercise_services())


if __name__ == "__main__":
    unittest.main()
