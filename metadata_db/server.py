"""HTTP JSON server exposing the vulnerability metadata database."""

from __future__ import annotations

import json
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from metadata_db.store import VulnerabilityMetadataStore


def make_handler(store: VulnerabilityMetadataStore):
    class MetadataHandler(BaseHTTPRequestHandler):
        server_version = "VulnForge-MetadataDB/1.0"

        def _send_json(self, status: int, payload: object) -> None:
            body = json.dumps(payload, indent=2).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Simulated-Lab", "VulnForge-Security-Lab")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            qs = parse_qs(parsed.query)

            if path == "/health":
                stats = store.stats()
                self._send_json(
                    200,
                    {
                        "status": "healthy",
                        "service": "metadata-db",
                        "total_cves": stats["total_cves"],
                        "kev_listed_cves": stats["kev_listed_cves"],
                    },
                )
                return

            if path == "/stats":
                self._send_json(200, store.stats())
                return

            if path == "/cves":
                severity = qs.get("severity", [None])[0]
                kev_only = qs.get("kev_only", ["false"])[0].lower() == "true"
                scenario_id = qs.get("scenario_id", [None])[0]
                items = store.list_cves(severity=severity, kev_only=kev_only, scenario_id=scenario_id)
                self._send_json(
                    200,
                    {
                        "simulated": True,
                        "disclaimer": store.get_disclaimer(),
                        "count": len(items),
                        "records": items,
                    },
                )
                return

            if path == "/kev":
                items = store.list_cves(kev_only=True)
                self._send_json(
                    200,
                    {
                        "simulated": True,
                        "disclaimer": store.get_disclaimer(),
                        "count": len(items),
                        "records": items,
                    },
                )
                return

            if path.startswith("/cves/"):
                cve_id = path.split("/", 2)[2]
                rec = store.get_cve(cve_id)
                if not rec:
                    self._send_json(404, {"error": "CVE record not found", "cve_id": cve_id})
                    return
                self._send_json(200, rec)
                return

            self._send_json(404, {"error": "Not found", "path": path})

    return MetadataHandler


def main() -> None:
    host = os.environ.get("METADATA_DB_HOST", "0.0.0.0")
    port = int(os.environ.get("METADATA_DB_PORT", "8001"))
    store = VulnerabilityMetadataStore()
    server = ThreadingHTTPServer((host, port), make_handler(store))
    print(f"[metadata-db] listening on {host}:{port} with {store.stats()['total_cves']} CVE records")
    server.serve_forever()


if __name__ == "__main__":
    main()
