"""Safe, non-destructive TCP and HTTP service simulators for distinct exposed ports."""

from __future__ import annotations

import asyncio
import json
import struct
from typing import Callable, Coroutine, Any


async def _read_line(reader: asyncio.StreamReader, timeout: float = 10.0) -> str | None:
    try:
        data = await asyncio.wait_for(reader.readline(), timeout=timeout)
    except (asyncio.TimeoutError, ConnectionError):
        return None
    if not data:
        return None
    return data.decode("utf-8", errors="replace").strip()


async def handle_ssh(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """VF-SVC-001: Simulated legacy OpenSSH 7.4p1 banner listener."""
    try:
        writer.write(b"SSH-2.0-OpenSSH_7.4p1 Ubuntu-10ubuntu0.3\r\n")
        await writer.drain()
        await _read_line(reader, timeout=5.0)
    except ConnectionError:
        pass
    finally:
        writer.close()


async def handle_ftp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """VF-SVC-002: Simulated anonymous FTP service."""
    try:
        writer.write(b"220 VulnForge FTP Server (vsFTPd 2.3.4-SIMULATED) ready.\r\n")
        await writer.drain()
        for _ in range(20):
            line = await _read_line(reader, timeout=15.0)
            if line is None:
                break
            upper = line.upper()
            if upper.startswith("USER "):
                writer.write(b"331 Please specify the password.\r\n")
            elif upper.startswith("PASS "):
                writer.write(b"230 Login successful (SIMULATED anonymous session).\r\n")
            elif upper == "SYST":
                writer.write(b"215 UNIX Type: L8\r\n")
            elif upper == "PWD":
                writer.write(b'257 "/pub/simulated" is the current directory\r\n')
            elif upper == "FEAT":
                writer.write(b"211-Features:\r\n UTF8\r\n211 End\r\n")
            elif upper == "QUIT":
                writer.write(b"221 Goodbye.\r\n")
                await writer.drain()
                break
            else:
                writer.write(b"502 Command not implemented in simulated FTP service.\r\n")
            await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()


async def handle_smtp(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """VF-SVC-003: Simulated Postfix SMTP banner and VRFY enumeration indicator."""
    try:
        writer.write(b"220 mail.vulnforge.internal ESMTP Postfix (Ubuntu)\r\n")
        await writer.drain()
        for _ in range(20):
            line = await _read_line(reader, timeout=15.0)
            if line is None:
                break
            upper = line.upper()
            if upper.startswith("EHLO"):
                writer.write(
                    b"250-mail.vulnforge.internal\r\n"
                    b"250-PIPELINING\r\n"
                    b"250-VRFY\r\n"
                    b"250 8BITMIME\r\n"
                )
            elif upper.startswith("HELO"):
                writer.write(b"250 mail.vulnforge.internal\r\n")
            elif upper.startswith("VRFY ") or upper.startswith("EXPN "):
                target = line.split(" ", 1)[1] if " " in line else "postmaster"
                writer.write(f"250 2.1.5 {target}@vulnforge.internal (SIMULATED)\r\n".encode("utf-8"))
            elif upper == "NOOP":
                writer.write(b"250 2.0.0 Ok\r\n")
            elif upper == "QUIT":
                writer.write(b"221 2.0.0 Bye\r\n")
                await writer.drain()
                break
            else:
                writer.write(b"502 5.5.2 Error: command not recognized in simulated SMTP listener\r\n")
            await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()


def _parse_resp_command(first_line: str, reader_lines: list[str]) -> str:
    return first_line.strip()


async def handle_redis(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """VF-SVC-004: Simulated unauthenticated Redis 5.0.7 RESP listener."""
    try:
        for _ in range(30):
            line = await _read_line(reader, timeout=15.0)
            if line is None:
                break
            cmd = line
            if line.startswith("*"):
                try:
                    argc = int(line[1:])
                except ValueError:
                    argc = 0
                parts: list[str] = []
                for _ in range(min(argc, 8)):
                    len_line = await _read_line(reader, timeout=5.0)
                    val_line = await _read_line(reader, timeout=5.0)
                    if val_line is not None:
                        parts.append(val_line)
                cmd = " ".join(parts)

            upper = cmd.upper().strip()
            if not upper:
                continue
            if upper == "PING":
                writer.write(b"+PONG\r\n")
            elif upper.startswith("INFO"):
                info = (
                    "# Server\r\n"
                    "redis_version:5.0.7\r\n"
                    "os:Linux 5.15.0-simulated x86_64\r\n"
                    "process_id:101\r\n"
                    "simulated_asm_lab:true\r\n"
                    "# Keyspace\r\n"
                    "db0:keys=2,expires=0,avg_ttl=0\r\n"
                ).encode("utf-8")
                writer.write(f"${len(info)}\r\n".encode("utf-8") + info + b"\r\n")
            elif upper == "DBSIZE":
                writer.write(b":2\r\n")
            elif upper.startswith("KEYS"):
                writer.write(
                    b"*2\r\n$18\r\nvf:sim:session:001\r\n$17\r\nvf:sim:config:lab\r\n"
                )
            elif upper == "QUIT":
                writer.write(b"+OK\r\n")
                await writer.drain()
                break
            else:
                writer.write(b"-ERR Simulated read-only ASM lab Redis instance\r\n")
            await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()


async def handle_postgres(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """VF-SVC-008: Simulated PostgreSQL 12.4 wire-protocol listener."""
    try:
        for _ in range(3):
            try:
                header = await asyncio.wait_for(reader.readexactly(8), timeout=10.0)
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
                break
            length, code = struct.unpack("!II", header)
            if code == 80877103:
                writer.write(b"N")
                await writer.drain()
                continue
            remaining = max(0, min(length - 8, 4096))
            if remaining:
                await asyncio.wait_for(reader.readexactly(remaining), timeout=5.0)
            msg_fields = (
                b"SFATAL\x00"
                b"C28P01\x00"
                b"Mpassword authentication failed for user (PostgreSQL 12.4 SIMULATED)\x00"
                b"\x00"
            )
            pkt = b"E" + struct.pack("!I", 4 + len(msg_fields)) + msg_fields
            writer.write(pkt)
            await writer.drain()
            break
    except ConnectionError:
        pass
    finally:
        writer.close()


async def _serve_http_request(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    responder: Callable[[str], tuple[int, str, dict[str, str], str]],
) -> None:
    try:
        req_line = await _read_line(reader, timeout=10.0)
        if not req_line:
            return
        parts = req_line.split(" ")
        path = parts[1] if len(parts) > 1 else "/"
        while True:
            hdr = await _read_line(reader, timeout=5.0)
            if hdr is None or hdr == "":
                break
        status, content_type, extra_headers, body = responder(path)
        body_bytes = body.encode("utf-8")
        reason = "OK" if status == 200 else "Not Found"
        lines = [
            f"HTTP/1.1 {status} {reason}",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(body_bytes)}",
            "Connection: close",
        ]
        for k, v in extra_headers.items():
            lines.append(f"{k}: {v}")
        raw_resp = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8") + body_bytes
        writer.write(raw_resp)
        await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()


def _tomcat_responder(path: str) -> tuple[int, str, dict[str, str], str]:
    headers = {
        "Server": "Apache-Coyote/1.1",
        "X-Tomcat-Version": "8.5.32 (SIMULATED)",
        "X-Simulation-Finding": "VF-SVC-005",
    }
    clean = path.split("?")[0]
    if clean in ("/", "/manager/html", "/host-manager/html"):
        html = (
            "<html><head><title>Apache Tomcat/8.5.32 - Manager (SIMULATED)</title></head>"
            "<body><h1>Apache Tomcat Web Application Manager (SIMULATED)</h1>"
            "<p>VulnForge Legacy Service Port 8081 | CVE-2020-1938 Simulated Indicator</p>"
            "<ul><li>/ROOT (running)</li><li>/manager (running)</li></ul></body></html>"
        )
        return 200, "text/html; charset=utf-8", headers, html
    if clean == "/status":
        return 200, "application/json", headers, json.dumps({"tomcat": "8.5.32", "simulated": True})
    return 404, "text/plain", headers, "404 Not Found (Apache Tomcat/8.5.32 SIMULATED)"


def _prometheus_responder(path: str) -> tuple[int, str, dict[str, str], str]:
    headers = {
        "Server": "Prometheus/2.37.0 (SIMULATED)",
        "X-Simulation-Finding": "VF-SVC-006",
    }
    clean = path.split("?")[0]
    if clean == "/metrics":
        metrics = (
            "# HELP vulnforge_requests_total Simulated HTTP requests counter\n"
            "# TYPE vulnforge_requests_total counter\n"
            'vulnforge_requests_total{cluster="vf-prod-us-east-1",simulated="true"} 14820\n'
            "# HELP go_goroutines Number of goroutines (SIMULATED)\n"
            "go_goroutines 42\n"
        )
        return 200, "text/plain; version=0.0.4", headers, metrics
    if clean == "/targets":
        targets = {
            "simulated": True,
            "activeTargets": [
                {"scrapeUrl": "http://10.24.0.14:8000/metrics", "health": "up", "job": "vulnforge-api"},
                {"scrapeUrl": "http://10.24.0.21:5432/metrics", "health": "up", "job": "pg-shard-02"},
            ],
        }
        return 200, "application/json", headers, json.dumps(targets, indent=2)
    if clean.startswith("/debug/pprof"):
        html = "<html><body><h1>/debug/pprof/ (SIMULATED)</h1><p>cmdline | goroutine | heap</p></body></html>"
        return 200, "text/html; charset=utf-8", headers, html
    return 200, "text/plain", headers, "Prometheus Simulator OK (paths: /metrics, /targets, /debug/pprof/)"


def _elasticsearch_responder(path: str) -> tuple[int, str, dict[str, str], str]:
    headers = {
        "X-Elastic-Product": "Elasticsearch",
        "X-Simulation-Finding": "VF-SVC-007",
    }
    clean = path.split("?")[0]
    if clean == "/":
        payload = {
            "name": "vf-es-node-01",
            "cluster_name": "vulnforge-telemetry-sim",
            "cluster_uuid": "vf-sim-cluster-0001",
            "version": {
                "number": "7.10.2",
                "build_flavor": "default",
                "lucene_version": "8.7.0",
            },
            "tagline": "You Know, for Search (SIMULATED)",
        }
        return 200, "application/json", headers, json.dumps(payload, indent=2)
    if clean == "/_cat/indices":
        text = (
            "green open vulnforge-access-logs-2026  simIdx01 1 0 4120 0 2.4mb 2.4mb\n"
            "green open vulnforge-audit-events-2026 simIdx02 1 0  980 0 640kb 640kb\n"
        )
        return 200, "text/plain; charset=utf-8", headers, text
    if clean == "/_cluster/health":
        return 200, "application/json", headers, json.dumps({"cluster_name": "vulnforge-telemetry-sim", "status": "green", "simulated": True})
    return 404, "application/json", headers, json.dumps({"error": "index_not_found_exception (SIMULATED)", "status": 404})


async def handle_tomcat(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await _serve_http_request(reader, writer, _tomcat_responder)


async def handle_prometheus(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await _serve_http_request(reader, writer, _prometheus_responder)


async def handle_elasticsearch(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await _serve_http_request(reader, writer, _elasticsearch_responder)


SERVICE_REGISTRY: list[tuple[str, str, int, Callable[[asyncio.StreamReader, asyncio.StreamWriter], Coroutine[Any, Any, None]]]] = [
    ("VF-SVC-001", "SVC_SSH_PORT", 2222, handle_ssh),
    ("VF-SVC-002", "SVC_FTP_PORT", 2121, handle_ftp),
    ("VF-SVC-003", "SVC_SMTP_PORT", 2525, handle_smtp),
    ("VF-SVC-004", "SVC_REDIS_PORT", 6379, handle_redis),
    ("VF-SVC-005", "LEGACY_ADMIN_PORT", 8081, handle_tomcat),
    ("VF-SVC-006", "SVC_PROMETHEUS_PORT", 9090, handle_prometheus),
    ("VF-SVC-007", "SVC_ELASTICSEARCH_PORT", 9200, handle_elasticsearch),
    ("VF-SVC-008", "SVC_POSTGRES_PORT", 5432, handle_postgres),
]
