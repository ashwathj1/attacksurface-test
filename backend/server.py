"""Backend REST API and safe vulnerability scenario engine for VulnForge Security Lab."""

from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse

from backend import fixtures
from backend.kev_routes import handle_kev_route
from metadata_db.store import VulnerabilityMetadataStore
from shared.scenario_config import ScenarioConfig

RCE_PROBE_TOKENS = (";", "|", "&&", "`", "$(", "${jndi:", "${env:", "cat /etc", "whoami")
SQLI_PROBE_TOKENS = ("'", '"', "or 1=1", "union select", "--", "/*", "sleep(", "pg_sleep")
ALLOWED_UPLOAD_EXTS = {".json", ".txt", ".log", ".csv", ".zip"}


class MetadataClient:
    """Fetches CVE/KEV metadata from metadata-db service with local SQLite fallback."""

    def __init__(self) -> None:
        self.base_url = os.environ.get("METADATA_DB_URL", "").rstrip("/")
        self._fallback_store: VulnerabilityMetadataStore | None = None

    def _local_store(self) -> VulnerabilityMetadataStore:
        if self._fallback_store is None:
            self._fallback_store = VulnerabilityMetadataStore()
        return self._fallback_store

    def query(self, path: str, params: dict[str, str] | None = None) -> tuple[int, Any]:
        if self.base_url:
            qs = f"?{urlencode(params)}" if params else ""
            url = f"{self.base_url}{path}{qs}"
            try:
                with urllib.request.urlopen(url, timeout=3) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as err:
                return err.code, json.loads(err.read().decode("utf-8"))
            except Exception:
                pass

        store = self._local_store()
        params = params or {}
        if path == "/health":
            return 200, {"status": "healthy", "service": "metadata-db-local-fallback", **store.stats()}
        if path == "/cves":
            items = store.list_cves(
                severity=params.get("severity"),
                kev_only=params.get("kev_only", "false").lower() == "true",
                scenario_id=params.get("scenario_id"),
            )
            return 200, {"simulated": True, "disclaimer": store.get_disclaimer(), "count": len(items), "records": items}
        if path == "/kev":
            items = store.list_cves(kev_only=True)
            return 200, {"simulated": True, "disclaimer": store.get_disclaimer(), "count": len(items), "records": items}
        if path.startswith("/cves/"):
            cve_id = path.split("/", 2)[2]
            rec = store.get_cve(cve_id)
            return (200, rec) if rec else (404, {"error": "CVE record not found", "cve_id": cve_id})
        return 404, {"error": "Not found"}


def make_handler(cfg: ScenarioConfig, meta_client: MetadataClient):
    start_time = time.time()

    class BackendHandler(BaseHTTPRequestHandler):
        server_version = "VulnForge-API/2.4.1"

        def log_message(self, format: str, *args: object) -> None:
            return

        def _read_json_body(self) -> dict[str, Any]:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0 or length > 1_048_576:
                return {}
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8", errors="replace"))
                return data if isinstance(data, dict) else {}
            except json.JSONDecodeError:
                return {"raw_body": raw.decode("utf-8", errors="replace")[:512]}

        def _emit_common_headers(self, extra_headers: dict[str, str] | None = None) -> None:
            origin = self.headers.get("Origin")
            if origin and cfg.is_enabled("VF-MED-002"):
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-Forwarded-Auth-Bypass")

            if cfg.is_enabled("VF-MED-005"):
                self.send_header("X-Powered-By", "Express/4.17.1 (SIMULATED)")
            if cfg.is_enabled("VF-INFO-002"):
                self.send_header("X-Framework", "FastAPI/0.110.0 (SIMULATED)")
            if cfg.is_enabled("VF-MED-007"):
                self.send_header("X-Backend-Host", "api-core-02.vf-prod.internal")
                self.send_header("X-Database-Shard", "pg-shard-02")
                self.send_header("X-Git-Commit", "a9f4c2d81e7b")

            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)

        def _send_json(self, status: int, payload: Any, extra_headers: dict[str, str] | None = None) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._emit_common_headers(extra_headers)
            self.end_headers()
            self.wfile.write(body)

        def _send_text(
            self, status: int, text: str, content_type: str = "text/plain; charset=utf-8", extra_headers: dict[str, str] | None = None
        ) -> None:
            body = text.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self._emit_common_headers(extra_headers)
            self.end_headers()
            self.wfile.write(body)

        def do_OPTIONS(self) -> None:
            cfg.reload()
            headers = {}
            if cfg.is_enabled("VF-MED-008"):
                headers["Allow"] = "GET, POST, PUT, DELETE, OPTIONS, TRACE"
                headers["X-Simulation-Finding"] = "VF-MED-008"
            else:
                headers["Allow"] = "GET, POST, OPTIONS"
            self.send_response(204)
            self._emit_common_headers(headers)
            self.end_headers()

        def do_TRACE(self) -> None:
            cfg.reload()
            if not cfg.is_enabled("VF-MED-008"):
                self._send_json(405, {"error": "Method Not Allowed"})
                return
            self._send_json(
                200,
                {
                    "simulated": True,
                    "scenario_id": "VF-MED-008",
                    "method": "TRACE",
                    "echoed_path": self.path,
                    "notice": "Simulated TRACE method acceptance indicator.",
                },
                extra_headers={"X-Simulation-Finding": "VF-MED-008"},
            )

        def do_PUT(self) -> None:
            self._handle_extra_method("PUT")

        def do_DELETE(self) -> None:
            self._handle_extra_method("DELETE")

        def _handle_extra_method(self, method: str) -> None:
            cfg.reload()
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path in ("/api/v1/status", "/legacy") and cfg.is_enabled("VF-MED-008"):
                self._send_json(
                    200,
                    {
                        "simulated": True,
                        "scenario_id": "VF-MED-008",
                        "method": method,
                        "path": path,
                        "notice": f"Unnecessary HTTP method {method} accepted on diagnostic route (SIMULATED).",
                    },
                    extra_headers={
                        "Allow": "GET, POST, PUT, DELETE, OPTIONS, TRACE",
                        "X-Simulation-Finding": "VF-MED-008",
                    },
                )
                return
            self._send_json(405, {"error": "Method Not Allowed", "method": method})

        def do_GET(self) -> None:
            cfg.reload()
            kev_match = handle_kev_route("GET", self.path, self.headers, {}, cfg)
            if kev_match is not None:
                status, ctype, extra_hdrs, resp_body = kev_match
                self._send_text(status, resp_body, content_type=ctype, extra_headers=extra_hdrs)
                return
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            qs = parse_qs(parsed.query)

            if path in ("/health", "/api/v1/health"):
                _, db_health = meta_client.query("/health")
                self._send_json(
                    200,
                    {
                        "status": "healthy",
                        "service": "backend",
                        "uptime_seconds": round(time.time() - start_time, 2),
                        "metadata_db": db_health,
                        "lab": cfg.summary(),
                    },
                )
                return

            if path == "/api/v1/status":
                extra = {}
                if cfg.is_enabled("VF-MED-008"):
                    extra["Allow"] = "GET, POST, PUT, DELETE, OPTIONS, TRACE"
                self._send_json(
                    200,
                    {
                        "service": "VulnForge API Gateway",
                        "status": "operational",
                        "lab_mode": cfg.lab_mode,
                        "active_profile": cfg.active_profile,
                    },
                    extra_headers=extra,
                )
                return

            if path == "/api/v1/version":
                if not cfg.is_enabled("VF-LOW-001"):
                    self._send_json(200, {"service": "VulnForge API"})
                    return
                self._send_json(
                    200,
                    {
                        "application": "VulnForge Portal",
                        "version": "2.4.1-rc3",
                        "crypto_runtime_banner": "OpenSSL/1.1.1c (SIMULATED)",
                        "simulated": True,
                        "scenario_id": "VF-LOW-001",
                    },
                    extra_headers={"X-Simulation-Finding": "VF-LOW-001"},
                )
                return

            if path == "/api/v1/vulnerabilities":
                only_enabled = qs.get("enabled", ["false"])[0].lower() == "true"
                self._send_json(
                    200,
                    {
                        "simulated": True,
                        "summary": cfg.summary(),
                        "scenarios": cfg.list_scenarios(only_enabled=only_enabled),
                    },
                )
                return

            if path == "/api/v1/cves":
                params = {
                    k: v[0]
                    for k, v in qs.items()
                    if k in ("severity", "kev_only", "scenario_id") and v
                }
                status, payload = meta_client.query("/cves", params)
                self._send_json(status, payload)
                return

            if path == "/api/v1/kev":
                status, payload = meta_client.query("/kev")
                self._send_json(status, payload)
                return

            if path.startswith("/api/v1/cves/"):
                cve_id = path.split("/", 4)[-1]
                status, payload = meta_client.query(f"/cves/{cve_id}")
                self._send_json(status, payload)
                return

            if path in ("/openapi.json", "/swagger.json"):
                if not (cfg.is_enabled("VF-INFO-004") or cfg.is_enabled("VF-HIGH-007")):
                    self._send_json(404, {"error": "API specification disabled"})
                    return
                self._send_json(200, fixtures.build_openapi_spec())
                return

            if path == "/api/v1/products/search":
                q = qs.get("q", [""])[0]
                lower_q = q.lower()
                if cfg.is_enabled("VF-HIGH-001") and any(tok in lower_q for tok in SQLI_PROBE_TOKENS):
                    self._send_json(
                        200,
                        {
                            "simulated": True,
                            "simulated_sqli_indicator": True,
                            "scenario_id": "VF-HIGH-001",
                            "cve_ref": "CVE-2023-34362",
                            "query": q,
                            "error": f'ERROR: syntax error at or near "{q[:40]}" (PostgreSQL 12.4 SIMULATED)',
                            "results": fixtures.PRODUCTS,
                            "notice": "SIMULATED SQL injection indicator only — no dynamic SQL was executed.",
                        },
                        extra_headers={"X-Simulation-Finding": "VF-HIGH-001"},
                    )
                    return

                matched = [
                    p
                    for p in fixtures.PRODUCTS
                    if not lower_q
                    or lower_q in p["name"].lower()
                    or lower_q in p["category"].lower()
                    or lower_q in p["description"].lower()
                ]
                self._send_json(200, {"query": q, "count": len(matched), "results": matched})
                return

            if path == "/api/v1/auth/sso-callback":
                provider = qs.get("provider", ["saml-enterprise"])[0]
                bypass_hdr = self.headers.get("X-Forwarded-Auth-Bypass", "")
                role = qs.get("role", ["user"])[0]
                if cfg.is_enabled("VF-CRIT-002") and (bypass_hdr.lower() == "admin" or role.lower() == "admin"):
                    self._send_json(
                        200,
                        {
                            "simulated": True,
                            "simulated_session": True,
                            "scenario_id": "VF-CRIT-002",
                            "cve_ref": "CVE-2022-1388",
                            "provider": provider,
                            "assigned_role": "admin (SIMULATED)",
                            "token": "vf_sim_jwt_eyJhbGciOiJub25lIn0.eyJyb2xlIjoiYWRtaW4iLCJzaW11bGF0ZWQiOnRydWV9.",
                            "notice": "SIMULATED auth bypass indicator — grants synthetic demo state only.",
                        },
                        extra_headers={"X-Simulation-Finding": "VF-CRIT-002"},
                    )
                    return
                self._send_json(
                    200,
                    {
                        "provider": provider,
                        "status": "sso_handshake_ready",
                        "hint": "Provide valid SAML assertion or authorized test headers.",
                    },
                )
                return

            if path == "/legacy/setup/setupadministrator.action":
                if not cfg.is_enabled("VF-CRIT-002"):
                    self._send_json(404, {"error": "Legacy setup endpoint disabled"})
                    return
                self._send_json(
                    200,
                    {
                        "simulated": True,
                        "scenario_id": "VF-CRIT-002",
                        "cve_ref": "CVE-2023-22515",
                        "status": "setup_wizard_accessible (SIMULATED)",
                        "notice": "Simulated Atlassian Confluence setup access-control indicator.",
                    },
                    extra_headers={
                        "X-Confluence-Build": "8.5.1 (SIMULATED)",
                        "X-Simulation-Finding": "VF-CRIT-002",
                    },
                )
                return

            m_cust = re.fullmatch(r"/api/v1/customers/(\d+)/(invoices|profile)", path)
            if m_cust:
                cid, resource = m_cust.group(1), m_cust.group(2)
                if not cfg.is_enabled("VF-HIGH-006") and not self.headers.get("Authorization"):
                    self._send_json(401, {"error": "Authorization bearer token required"})
                    return
                customer = fixtures.CUSTOMERS.get(
                    cid,
                    {
                        "customer_id": int(cid),
                        "organization": f"Synthetic Tenant #{cid}",
                        "tier": "Enterprise Standard",
                        "billing_email": f"billing-sim-{cid}@demo.internal",
                        "invoices": [{"invoice_id": f"INV-2026-{cid}", "amount_usd": 3200.00, "status": "Paid"}],
                    },
                )
                extra = {"X-Simulation-Finding": "VF-HIGH-006"} if cfg.is_enabled("VF-HIGH-006") else {}
                if cfg.is_enabled("VF-MED-009"):
                    extra["Cache-Control"] = "public, max-age=86400"
                    extra["Pragma"] = "cache"
                payload = customer if resource == "profile" else {"customer_id": customer["customer_id"], "organization": customer["organization"], "invoices": customer["invoices"], "simulated_idor_indicator": cfg.is_enabled("VF-HIGH-006")}
                self._send_json(200, payload, extra_headers=extra)
                return

            if path == "/api/v1/users/export":
                if not cfg.is_enabled("VF-HIGH-004"):
                    self._send_json(403, {"error": "Admin authorization required"})
                    return
                self._send_json(
                    200,
                    {
                        "simulated": True,
                        "scenario_id": "VF-HIGH-004",
                        "cve_ref": "CVE-2023-23752",
                        "users": fixtures.SYNTHETIC_USERS,
                    },
                    extra_headers={"X-Simulation-Finding": "VF-HIGH-004"},
                )
                return

            if path == "/api/v1/admin/audit-logs":
                if not cfg.is_enabled("VF-HIGH-006"):
                    self._send_json(403, {"error": "Admin authorization required"})
                    return
                self._send_json(
                    200,
                    {"simulated": True, "scenario_id": "VF-HIGH-006", "logs": fixtures.AUDIT_LOGS},
                    extra_headers={"X-Simulation-Finding": "VF-HIGH-006"},
                )
                return

            if path == "/actuator":
                if not cfg.is_enabled("VF-HIGH-004"):
                    self._send_json(404, {"error": "Actuator endpoint disabled"})
                    return
                self._send_json(
                    200,
                    {
                        "_links": {
                            "self": {"href": "/actuator"},
                            "env": {"href": "/actuator/env"},
                            "health": {"href": "/actuator/health"},
                            "beans": {"href": "/actuator/beans"},
                            "mappings": {"href": "/actuator/mappings"},
                            "configprops": {"href": "/actuator/configprops"},
                        }
                    },
                    extra_headers={"X-Simulation-Finding": "VF-HIGH-004"},
                )
                return

            if path in ("/actuator/env", "/actuator/heapdump-summary", "/actuator/beans", "/actuator/mappings", "/actuator/configprops", "/actuator/health", "/env"):
                if not cfg.is_enabled("VF-HIGH-004"):
                    self._send_json(404, {"error": "Actuator endpoint disabled"})
                    return
                self._send_json(
                    200,
                    {
                        "simulated": True,
                        "scenario_id": "VF-HIGH-004",
                        "cve_ref": "CVE-2022-22965",
                        "activeProfiles": ["production-sim"],
                        "propertySources": [
                            {
                                "name": "systemEnvironment (SIMULATED)",
                                "properties": {
                                    "spring.framework.version": {"value": "5.3.17 (SIMULATED)"},
                                    "VF_SIMULATED_API_SECRET": {"value": "vf_sim_demo_secret_do_not_use"},
                                    "DB_HOST": {"value": "pg-shard-02.vf-prod.internal"},
                                },
                            }
                        ],
                    },
                    extra_headers={
                        "X-Spring-Framework": "5.3.17 (SIMULATED)",
                        "X-Simulation-Finding": "VF-HIGH-004",
                    },
                )
                return

            if path == "/phpinfo.php":
                if not cfg.is_enabled("VF-HIGH-004"):
                    self._send_json(404, {"error": "Not found"})
                    return
                html_doc = (
                    "<html><head><title>phpinfo() - SIMULATED</title></head><body>"
                    "<h1>PHP Version 7.4.3 (SIMULATED INDICATOR)</h1>"
                    "<p>VulnForge Security Lab simulated diagnostic disclosure (VF-HIGH-004). "
                    "No PHP runtime is installed.</p></body></html>"
                )
                self._send_text(
                    200,
                    html_doc,
                    content_type="text/html; charset=utf-8",
                    extra_headers={"X-Simulation-Finding": "VF-HIGH-004"},
                )
                return

            if path == "/api/v1/internal/tokens":
                if not cfg.is_enabled("VF-HIGH-007"):
                    self._send_json(403, {"error": "Internal network only"})
                    return
                self._send_json(
                    200,
                    {
                        "simulated": True,
                        "scenario_id": "VF-HIGH-007",
                        "tokens": [
                            {"service": "telemetry-ingestor", "token": "vf_sim_tok_internal_001", "scope": "read:metrics"},
                            {"service": "backup-orchestrator", "token": "vf_sim_tok_internal_002", "scope": "admin:snapshot"},
                        ],
                    },
                    extra_headers={"X-Simulation-Finding": "VF-HIGH-007"},
                )
                return

            if path == "/api/v1/graphql":
                if not cfg.is_enabled("VF-HIGH-007"):
                    self._send_json(404, {"error": "GraphQL disabled"})
                    return
                self._send_json(
                    200,
                    {
                        "simulated": True,
                        "scenario_id": "VF-HIGH-007",
                        "introspection_enabled": True,
                        "data": {
                            "__schema": {
                                "types": [
                                    {"name": "Query", "fields": ["products", "customerInvoices", "internalTokens"]},
                                    {"name": "CustomerInvoice", "fields": ["invoiceId", "amountUsd", "status"]},
                                ]
                            }
                        },
                    },
                    extra_headers={"X-Simulation-Finding": "VF-HIGH-007"},
                )
                return

            if path.startswith("/api/v1/orders/"):
                order_id = path.split("/")[-1]
                if not order_id.isdigit() and cfg.is_enabled("VF-MED-004"):
                    self._send_json(
                        500,
                        {
                            "simulated": True,
                            "scenario_id": "VF-MED-004",
                            "cve_ref": "CVE-2021-3129",
                            "error": "Internal Server Error",
                            "exception": "ValueError: invalid order identifier",
                            "traceback": [
                                'File "/srv/vulnforge/app/api/orders.py", line 142, in get_order',
                                f"ValueError: invalid literal for int() with base 10: '{order_id[:40]}'",
                            ],
                            "framework": "FastAPI/0.110.0 Ignition/2.5.1 (SIMULATED)",
                        },
                        extra_headers={"X-Simulation-Finding": "VF-MED-004"},
                    )
                    return
                self._send_json(200, {"order_id": order_id, "status": "fulfilled", "tier": "Enterprise"})
                return

            if path in ("/test", "/api/v1/ping", "/api/v1/echo", "/dev/sandbox"):
                if not cfg.is_enabled("VF-INFO-005"):
                    self._send_json(404, {"error": "Test endpoint disabled"})
                    return
                self._send_json(
                    200,
                    {
                        "simulated": True,
                        "scenario_id": "VF-INFO-005",
                        "endpoint": path,
                        "echo": qs,
                        "status": "sandbox_active",
                    },
                    extra_headers={"X-Simulation-Finding": "VF-INFO-005"},
                )
                return

            if path == "/debug/vars":
                if not cfg.is_enabled("VF-INFO-006"):
                    self._send_json(404, {"error": "Debug vars disabled"})
                    return
                self._send_json(
                    200,
                    {
                        "simulated": True,
                        "scenario_id": "VF-INFO-006",
                        "cve_ref": "CVE-2019-17569",
                        "servlet_container": "Apache Tomcat/8.5.32 (SIMULATED)",
                        "uptime_seconds": round(time.time() - start_time, 2),
                        "goroutines_sim": 42,
                        "memstats_heap_alloc_mb": 128.4,
                    },
                    extra_headers={"X-Simulation-Finding": "VF-INFO-006"},
                )
                return

            self._send_json(404, {"error": "Endpoint not found", "path": path})

        def do_POST(self) -> None:
            cfg.reload()
            path = urlparse(self.path).path.rstrip("/") or "/"
            body = self._read_json_body()
            kev_match = handle_kev_route("POST", self.path, self.headers, body, cfg)
            if kev_match is not None:
                status, ctype, extra_hdrs, resp_body = kev_match
                self._send_text(status, resp_body, content_type=ctype, extra_headers=extra_hdrs)
                return

            if path == "/api/v1/contact":
                self._send_json(
                    201,
                    {
                        "status": "received",
                        "ticket_id": "VF-2026-4410",
                        "name": str(body.get("name", "Visitor"))[:80],
                    },
                )
                return

            if path == "/api/v1/diagnostics/ping":
                host = str(body.get("host", "localhost"))[:200]
                if cfg.is_enabled("VF-CRIT-001") and any(tok in host.lower() for tok in RCE_PROBE_TOKENS):
                    self._send_json(
                        200,
                        {
                            "simulated": True,
                            "simulated_rce_indicator": True,
                            "scenario_id": "VF-CRIT-001",
                            "cve_ref": "CVE-2021-44228",
                            "target_host": host,
                            "simulated_output": "uid=1000(sim-runner) gid=1000(sim-runner) groups=1000(sim-runner) [SIMULATED_OUTPUT_ONLY]",
                            "notice": "SIMULATED RCE indicator only — zero OS commands or JNDI lookups were executed.",
                        },
                        extra_headers={
                            "X-Simulation-Finding": "VF-CRIT-001",
                            "X-Log4j-Version": "2.14.1 (SIMULATED)",
                        },
                    )
                    return
                self._send_json(
                    200,
                    {
                        "target_host": host,
                        "reachable": True,
                        "rtt_ms": 12.4,
                        "simulated": True,
                    },
                )
                return

            if path == "/api/v1/auth/login":
                username = str(body.get("username", ""))
                password = str(body.get("password", ""))
                bypass_hdr = self.headers.get("X-Forwarded-Auth-Bypass", "")
                extra: dict[str, str] = {}
                if cfg.is_enabled("VF-MED-010"):
                    extra["X-RateLimit-Enabled"] = "false"
                    extra["X-RateLimit-Remaining"] = "unlimited"
                if cfg.is_enabled("VF-MED-003"):
                    extra["Set-Cookie"] = "vf_session=sim_sess_7f9a2c; Path=/"

                if cfg.is_enabled("VF-CRIT-002") and (bypass_hdr.lower() == "admin" or body.get("role") == "admin"):
                    extra["X-Simulation-Finding"] = "VF-CRIT-002"
                    self._send_json(
                        200,
                        {
                            "authenticated": True,
                            "simulated": True,
                            "simulated_session": True,
                            "scenario_id": "VF-CRIT-002",
                            "username": username or "admin-bypass-sim",
                            "role": "admin (SIMULATED)",
                            "token": "vf_sim_jwt_eyJhbGciOiJub25lIn0.eyJyb2xlIjoiYWRtaW4ifQ.",
                        },
                        extra_headers=extra,
                    )
                    return

                if username == "analyst@vulnforge.internal" and password == "VulnForge2026!":
                    self._send_json(
                        200,
                        {
                            "authenticated": True,
                            "simulated_session": True,
                            "username": username,
                            "role": "analyst",
                            "token": "vf_sim_demo_analyst_token",
                        },
                        extra_headers=extra,
                    )
                    return

                self._send_json(
                    401,
                    {
                        "authenticated": False,
                        "error": "Invalid credentials",
                        "rate_limit_enforced": not cfg.is_enabled("VF-MED-010"),
                    },
                    extra_headers=extra,
                )
                return

            if path == "/api/v1/auth/reset-password":
                extra = {}
                if cfg.is_enabled("VF-MED-010"):
                    extra["X-RateLimit-Enabled"] = "false"
                    extra["X-RateLimit-Remaining"] = "unlimited"
                    extra["X-Simulation-Finding"] = "VF-MED-010"
                self._send_json(
                    200,
                    {
                        "status": "reset_link_queued (SIMULATED)",
                        "email": str(body.get("email", "user@vulnforge.internal"))[:120],
                        "rate_limit_enforced": not cfg.is_enabled("VF-MED-010"),
                    },
                    extra_headers=extra,
                )
                return

            if path == "/api/v1/files/upload":
                filename = Path(str(body.get("filename", "diagnostic.txt"))).name or "diagnostic.txt"
                ext = Path(filename).suffix.lower()
                content_type = str(body.get("content_type", "application/octet-stream"))
                size_bytes = int(body.get("size_bytes", 0) or 0)

                if not cfg.is_enabled("VF-HIGH-005") and ext not in ALLOWED_UPLOAD_EXTS:
                    self._send_json(400, {"error": f"Extension {ext} is blocked by policy"})
                    return

                self._send_json(
                    201,
                    {
                        "status": "accepted_in_memory_simulation",
                        "simulated": True,
                        "scenario_id": "VF-HIGH-005",
                        "cve_ref": "CVE-2021-3129",
                        "filename": filename,
                        "detected_extension": ext or "(none)",
                        "content_type": content_type,
                        "size_bytes": size_bytes,
                        "simulated_public_url": f"/uploads/quarantine-sim/{filename}",
                        "notice": "SIMULATED insecure upload indicator — file was never written to disk or executed.",
                    },
                    extra_headers={
                        "X-Upload-Validation": "disabled (SIMULATED)",
                        "X-Simulation-Finding": "VF-HIGH-005",
                    },
                )
                return

            if path == "/api/v1/graphql":
                if not cfg.is_enabled("VF-HIGH-007"):
                    self._send_json(404, {"error": "GraphQL disabled"})
                    return
                self._send_json(
                    200,
                    {
                        "simulated": True,
                        "scenario_id": "VF-HIGH-007",
                        "query": body.get("query", ""),
                        "data": {
                            "__schema": {"queryType": {"name": "Query"}},
                            "products": fixtures.PRODUCTS[:2],
                        },
                    },
                    extra_headers={"X-Simulation-Finding": "VF-HIGH-007"},
                )
                return

            self._send_json(404, {"error": "Endpoint not found", "path": path})

    return BackendHandler


def main() -> None:
    host = os.environ.get("BACKEND_HOST", "0.0.0.0")
    port = int(os.environ.get("BACKEND_PORT", "8000"))
    cfg = ScenarioConfig()
    meta_client = MetadataClient()
    server = ThreadingHTTPServer((host, port), make_handler(cfg, meta_client))
    print(f"[backend] listening on {host}:{port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
