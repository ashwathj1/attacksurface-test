"""HTTP server for the VulnForge Security Lab corporate frontend."""

from __future__ import annotations

import mimetypes
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from frontend import pages
from shared.scenario_config import ScenarioConfig

STATIC_DIR = Path(__file__).resolve().parent / "static"


def make_handler(cfg: ScenarioConfig):
    class FrontendHandler(BaseHTTPRequestHandler):
        server_version = "VulnForge-Frontend/2.4.1"

        def log_message(self, format: str, *args: object) -> None:
            return

        def _apply_scenario_headers(self, path: str, legacy: bool = False) -> None:
            if not cfg.is_enabled("VF-MED-001"):
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Referrer-Policy", "strict-origin-when-cross-origin")
                self.send_header("Content-Security-Policy", "default-src 'self'")

            if cfg.is_enabled("VF-MED-005"):
                self.send_header("X-Powered-By", "Express/4.17.1 (SIMULATED)")
                if legacy:
                    self.send_header("X-AspNet-Version", "4.0.30319")

            if cfg.is_enabled("VF-INFO-002"):
                self.send_header("X-Framework", "React/16.13.1 (SIMULATED)")

            if cfg.is_enabled("VF-MED-007"):
                self.send_header("X-Backend-Host", "frontend-web-01.vf-prod.internal")
                self.send_header("X-Internal-Cluster", "vf-prod-us-east-1")
                self.send_header("X-Git-Commit", "a9f4c2d81e7b")

            if path in ("/portal", "/portal/upload") and cfg.is_enabled("VF-MED-009"):
                self.send_header("Cache-Control", "public, max-age=86400")
                self.send_header("Pragma", "cache")

            if path.startswith("/admin") and cfg.is_enabled("VF-HIGH-002"):
                self.send_header("X-Admin-Access-Control", "disabled (SIMULATED)")
                self.send_header("X-Simulation-Finding", "VF-HIGH-002")

        def _send_html(self, status: int, content: str, path: str, legacy: bool = False) -> None:
            body = content.encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._apply_scenario_headers(path, legacy=legacy)
            if path == "/login" and cfg.is_enabled("VF-MED-003"):
                self.send_header("Set-Cookie", "vf_prefs=theme=corporate; Path=/")
            self.end_headers()
            self.wfile.write(body)

        def _serve_static(self, rel_path: str) -> None:
            safe_path = (STATIC_DIR / rel_path.lstrip("/")).resolve()
            if not str(safe_path).startswith(str(STATIC_DIR.resolve())) or not safe_path.is_file():
                self._send_html(404, pages.render_error_page(404, "Static Asset Not Found", cfg), rel_path)
                return
            mime, _ = mimetypes.guess_type(str(safe_path))
            data = safe_path.read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", mime or "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self._apply_scenario_headers(rel_path)
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self) -> None:
            cfg.reload()
            parsed = urlparse(self.path)
            path = parsed.path if parsed.path == "/" else parsed.path.rstrip("/") or "/"
            qs = parse_qs(parsed.query)

            if parsed.path.startswith("/static/"):
                self._serve_static(parsed.path[len("/static/") :])
                return

            if path == "/health":
                body = b'{"status":"healthy","service":"frontend"}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if path == "/":
                self._send_html(200, pages.render_home(cfg), path)
                return
            if path == "/about":
                self._send_html(200, pages.render_about(cfg), path)
                return
            if path == "/contact":
                self._send_html(200, pages.render_contact(cfg), path)
                return
            if path == "/login":
                self._send_html(200, pages.render_login(cfg), path)
                return
            if path == "/portal":
                self._send_html(200, pages.render_portal(cfg), path)
                return
            if path == "/portal/upload":
                self._send_html(200, pages.render_upload(cfg), path)
                return
            if path == "/catalog":
                q = qs.get("q", [""])[0]
                self._send_html(200, pages.render_catalog(cfg, query=q), path)
                return
            if path == "/search":
                q = qs.get("q", [""])[0]
                self._send_html(200, pages.render_search(cfg, query=q), path)
                return
            if path in ("/admin", "/admin/console"):
                if not cfg.is_enabled("VF-HIGH-002"):
                    self._send_html(403, pages.render_error_page(403, "Admin Access Restricted", cfg), path)
                    return
                self._send_html(200, pages.render_admin(cfg), path)
                return
            if path == "/api-docs":
                self._send_html(200, pages.render_api_docs(cfg), path)
                return
            if path == "/developer":
                self._send_html(200, pages.render_developer(cfg), path)
                return
            if path == "/legacy":
                self._send_html(200, pages.render_legacy_home(cfg), path, legacy=True)
                return
            if path == "/legacy/manager/html":
                self._send_html(200, pages.render_legacy_manager(cfg), path, legacy=True)
                return
            if path == "/error-test":
                mode = qs.get("mode", [""])[0]
                trace = None
                if mode == "stacktrace" and cfg.is_enabled("VF-MED-004"):
                    trace = (
                        "Traceback (most recent call last) [SIMULATED]:\n"
                        '  File "/srv/vulnforge/app/api/orders.py", line 142, in resolve_order\n'
                        '    order_id = int(raw_id)\n'
                        "ValueError: invalid literal for int() with base 10: 'stacktrace'\n"
                        "Framework: FastAPI/0.110.0 | Starlette/0.36.3 | Ignition/2.5.1 (SIMULATED)"
                    )
                self._send_html(500, pages.render_error_page(500, "Simulated Application Error", cfg, trace), path)
                return

            self._send_html(404, pages.render_error_page(404, "Page Not Found", cfg), path)

    return FrontendHandler


def main() -> None:
    host = os.environ.get("FRONTEND_HOST", "0.0.0.0")
    port = int(os.environ.get("FRONTEND_PORT", "3000"))
    cfg = ScenarioConfig()
    server = ThreadingHTTPServer((host, port), make_handler(cfg))
    print(f"[frontend] listening on {host}:{port}")
    server.serve_forever()


if __name__ == "__main__":
    main()
