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
                header = await asyncio.wait_for(reader.readexactly(8), timeout=5.0)
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
                break
            length, code = struct.unpack("!II", header)
            if code == 80877103 and length == 8:
                writer.write(b"N")
                await writer.drain()
                continue
            # Validate PostgreSQL StartupMessage bounds & v3 protocol (0x00030000)
            # to reject non-PostgreSQL probes (e.g. OpenSLP) immediately without stalling.
            if 8 <= length <= 1024 and code == 196608:
                remaining = length - 8
                if remaining:
                    try:
                        await asyncio.wait_for(reader.readexactly(remaining), timeout=2.0)
                    except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
                        break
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
    responder: Callable[[str, str], tuple[int, str, dict[str, str], str]],
) -> None:
    try:
        req_line = await _read_line(reader, timeout=10.0)
        if not req_line:
            return
        parts = req_line.split(" ")
        method = parts[0].upper() if parts else "GET"
        path = parts[1] if len(parts) > 1 else "/"
        content_len = 0
        while True:
            hdr = await _read_line(reader, timeout=5.0)
            if hdr is None or hdr == "":
                break
            if hdr.lower().startswith("content-length:"):
                try:
                    content_len = min(int(hdr.split(":", 1)[1].strip()), 65536)
                except ValueError:
                    content_len = 0
        if content_len > 0:
            try:
                await asyncio.wait_for(reader.readexactly(content_len), timeout=2.0)
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
                pass
        status, content_type, extra_headers, body = responder(method, path)
        body_bytes = body.encode("utf-8")
        reason = "OK" if status == 200 else ("Created" if status == 201 else "Not Found")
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


def _tomcat_responder(method: str, path: str) -> tuple[int, str, dict[str, str], str]:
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


def _prometheus_responder(method: str, path: str) -> tuple[int, str, dict[str, str], str]:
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


def _elasticsearch_responder(method: str, path: str) -> tuple[int, str, dict[str, str], str]:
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


def _jenkins_responder(method: str, path: str) -> tuple[int, str, dict[str, str], str]:
    """VF-SVC-009: Simulated Jenkins 2.441 (CVE-2024-23897 KEV)."""
    headers = {
        "X-Jenkins": "2.441",
        "X-Hudson": "1.395",
        "X-Jenkins-Session": "vf-sim-jenkins",
        "X-Simulation-Finding": "CVE-2024-23897",
    }
    clean = path.split("?")[0]
    if clean in ("/api/json", "/whoAmI/api/json"):
        return 200, "application/json", headers, json.dumps({"mode": "NORMAL", "nodeDescription": "VulnForge Jenkins Master (SIMULATED)", "useSecurity": False})
    html = (
        "<html><head><title>Dashboard [Jenkins]</title></head>"
        "<body><h1>Jenkins 2.441 (SIMULATED)</h1>"
        "<p>CVE-2024-23897 Simulated KEV Indicator</p></body></html>"
    )
    return 200, "text/html; charset=utf-8", headers, html


def _solr_responder(method: str, path: str) -> tuple[int, str, dict[str, str], str]:
    """VF-SVC-011: Simulated Apache Solr 8.11.0 (CVE-2021-44228 / CVE-2019-17558 KEV)."""
    headers = {"X-Simulation-Finding": "CVE-2021-44228"}
    clean = path.split("?")[0]
    if clean == "/solr/admin/info/system":
        payload = {
            "responseHeader": {"status": 0, "QTime": 2},
            "lucene": {"solr-spec-version": "8.11.0", "lucene-spec-version": "8.11.0"},
            "jvm": {"version": "11.0.12", "jmx": {"commandLineArgs": ["-Dlog4j.version=2.14.1"]}},
            "simulated": True,
        }
        return 200, "application/json", headers, json.dumps(payload, indent=2)
    if clean == "/solr/admin/cores":
        return 200, "application/json", headers, json.dumps({"responseHeader": {"status": 0}, "status": {"vulnforge_core": {"name": "vulnforge_core"}}})
    return 200, "text/html; charset=utf-8", headers, "<html><head><title>Solr Admin</title></head><body>Apache Solr 8.11.0 (SIMULATED)</body></html>"


def _minio_responder(method: str, path: str) -> tuple[int, str, dict[str, str], str]:
    """VF-SVC-013: Simulated MinIO RELEASE.2023-03-20 (CVE-2023-28432 KEV)."""
    headers = {"Server": "MinIO", "X-Simulation-Finding": "CVE-2023-28432"}
    clean = path.split("?")[0]
    if clean == "/minio/bootstrap/v1/verify":
        return 200, "application/json", headers, json.dumps({
            "MinioEnv": {
                "MINIO_ROOT_USER": "SIMULATED_MINIO_ADMIN",
                "MINIO_ROOT_PASSWORD": "SIMULATED_DEMO_PASSWORD_ONLY",
            },
            "simulated": True,
        })
    return 200, "text/html; charset=utf-8", headers, "<html><head><title>MinIO Console (SIMULATED)</title></head><body>MinIO RELEASE.2023-03-20 (SIMULATED)</body></html>"


async def handle_jenkins(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await _serve_http_request(reader, writer, _jenkins_responder)


async def handle_solr(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await _serve_http_request(reader, writer, _solr_responder)


async def handle_minio(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await _serve_http_request(reader, writer, _minio_responder)


async def handle_activemq(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """VF-SVC-010: Simulated Apache ActiveMQ 5.18.2 OpenWire banner (CVE-2023-46604 KEV)."""
    try:
        # Simplified ActiveMQ OpenWire WireFormatInfo signature frame for scanner fingerprinting
        payload = b"\x01ActiveMQ\x00\x00\x00\x0c\x01\x00\x00\x00\x0fProviderVersion\t\x00\x065.18.2\x00\x0cProviderName\t\x00\x08ActiveMQ"
        frame = struct.pack("!I", len(payload)) + payload
        writer.write(frame)
        await writer.drain()
        await _read_line(reader, timeout=3.0)
    except ConnectionError:
        pass
    finally:
        writer.close()


async def handle_weblogic(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """VF-SVC-012: Simulated Oracle WebLogic 12.2.1.4.0 T3 + HTTP (CVE-2020-14882 KEV)."""
    try:
        first_line = await _read_line(reader, timeout=5.0)
        if not first_line:
            return
        if first_line.startswith("t3 "):
            writer.write(b"HELO:12.2.1.4.0.false:AS:2048:HL:19:MS:10000000:PU:t3://0.0.0.0:7001:LP:base_domain:\n")
            await writer.drain()
            return
        # Treat as HTTP
        while True:
            hdr = await _read_line(reader, timeout=2.0)
            if hdr is None or hdr == "":
                break
        body = (
            "<html><head><title>Oracle WebLogic Server Administration Console (SIMULATED)</title></head>"
            "<body><h1>Oracle WebLogic Server 12.2.1.4.0 (SIMULATED)</h1>"
            "<p>CVE-2020-14882 Simulated KEV Indicator</p></body></html>"
        ).encode("utf-8")
        resp = (
            b"HTTP/1.1 200 OK\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n"
            b"X-Oracle-DMS-ECID: sim-weblogic-01\r\n"
            b"X-Simulation-Finding: CVE-2020-14882\r\n"
            + f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n".encode("utf-8")
            + body
        )
        writer.write(resp)
        await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()


async def handle_memcached(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """VF-SVC-014: Simulated unauthenticated Memcached 1.6.9 listener."""
    try:
        for _ in range(10):
            line = await _read_line(reader, timeout=10.0)
            if line is None:
                break
            cmd = line.lower().strip()
            if cmd == "version":
                writer.write(b"VERSION 1.6.9\r\n")
            elif cmd.startswith("stats"):
                writer.write(b"STAT pid 101\r\nSTAT version 1.6.9\r\nSTAT curr_items 4\r\nEND\r\n")
            elif cmd == "quit":
                break
            else:
                writer.write(b"ERROR\r\n")
            await writer.drain()
    except ConnectionError:
        pass
    finally:
        writer.close()


def _docker_api_responder(method: str, path: str) -> tuple[int, str, dict[str, str], str]:
    """VF-SVC-015: Simulated unauthenticated Docker Remote API (port 2375)."""
    headers = {"Server": "Docker/20.10.12 (linux)", "Api-Version": "1.41", "X-Simulation-Finding": "VF-SVC-015"}
    clean = path.split("?")[0]
    if clean in ("/version", "/v1.41/version"):
        return 200, "application/json", headers, json.dumps({"Version": "20.10.12", "ApiVersion": "1.41", "Os": "linux", "Arch": "amd64", "Simulated": True})
    if clean in ("/containers/json", "/v1.41/containers/json"):
        return 200, "application/json", headers, json.dumps([{"Id": "sim001", "Names": ["/vulnforge-api-sim"], "Image": "vulnforge/api:2.4.1", "State": "running"}])
    return 200, "application/json", headers, json.dumps({"Name": "vf-docker-node-01", "ContainersRunning": 5, "Simulated": True})


def _registry_responder(method: str, path: str) -> tuple[int, str, dict[str, str], str]:
    """VF-SVC-016: Simulated unauthenticated Docker Registry v2 (port 5000)."""
    headers = {"Docker-Distribution-Api-Version": "registry/2.0", "X-Simulation-Finding": "VF-SVC-016"}
    clean = path.split("?")[0]
    if clean == "/v2/_catalog":
        return 200, "application/json", headers, json.dumps({"repositories": ["vulnforge/core-api", "vulnforge/internal-auth", "vulnforge/billing-worker"]})
    return 200, "application/json", headers, json.dumps({})


def _kibana_responder(method: str, path: str) -> tuple[int, str, dict[str, str], str]:
    """VF-SVC-017: Simulated unauthenticated Kibana 7.10.2 (port 5601)."""
    headers = {"kbn-name": "kibana", "kbn-version": "7.10.2", "X-Simulation-Finding": "VF-SVC-017"}
    clean = path.split("?")[0]
    if clean == "/api/status":
        return 200, "application/json", headers, json.dumps({"name": "vf-kibana-sim", "version": {"number": "7.10.2"}, "status": {"overall": {"state": "green"}}})
    return 200, "text/html; charset=utf-8", headers, "<html><head><title>Kibana</title></head><body>Kibana 7.10.2 (SIMULATED)</body></html>"


def _yarn_responder(method: str, path: str) -> tuple[int, str, dict[str, str], str]:
    """VF-SVC-018: Simulated unauthenticated Apache Hadoop YARN ResourceManager (port 8088)."""
    headers = {"X-Simulation-Finding": "VF-SVC-018"}
    clean = path.split("?")[0]
    if clean == "/ws/v1/cluster/info":
        return 200, "application/json", headers, json.dumps({"clusterInfo": {"id": 1700000000000, "state": "STARTED", "hadoopVersion": "3.3.4", "simulated": True}})
    return 200, "text/html; charset=utf-8", headers, "<html><head><title>All Applications - Hadoop YARN</title></head><body>Hadoop YARN ResourceManager (SIMULATED)</body></html>"


def _nacos_responder(method: str, path: str) -> tuple[int, str, dict[str, str], str]:
    """VF-SVC-019: Simulated Alibaba Nacos 2.2.0 Auth Bypass (port 8848)."""
    headers = {"X-Simulation-Finding": "VF-SVC-019"}
    clean = path.split("?")[0]
    if clean.startswith("/nacos/v1/auth/users"):
        return 200, "application/json", headers, json.dumps({"pageItems": [{"username": "nacos", "password": "SIMULATED_HASH_ONLY"}], "totalCount": 1})
    return 200, "text/html; charset=utf-8", headers, "<html><head><title>Nacos</title></head><body>Nacos 2.2.0 (SIMULATED)</body></html>"


def _supervisord_responder(method: str, path: str) -> tuple[int, str, dict[str, str], str]:
    """VF-SVC-020: Simulated unauthenticated SupervisorD Web UI (port 9001)."""
    headers = {"Server": "Medusa/1.12", "X-Simulation-Finding": "VF-SVC-020"}
    return 200, "text/html; charset=utf-8", headers, "<html><head><title>Supervisor Status</title></head><body><h1>Supervisor Status (SIMULATED)</h1></body></html>"


def _rabbitmq_responder(method: str, path: str) -> tuple[int, str, dict[str, str], str]:
    """VF-SVC-021: Simulated RabbitMQ Management UI 3.9.13 (port 15672)."""
    headers = {"X-Simulation-Finding": "VF-SVC-021"}
    clean = path.split("?")[0]
    if clean == "/api/overview":
        return 200, "application/json", headers, json.dumps({"management_version": "3.9.13", "rabbitmq_version": "3.9.13", "cluster_name": "rabbit@vf-sim", "simulated": True})
    return 200, "text/html; charset=utf-8", headers, "<html><head><title>RabbitMQ Management</title></head><body>RabbitMQ 3.9.13 (SIMULATED)</body></html>"


def _glassfish_responder(method: str, path: str) -> tuple[int, str, dict[str, str], str]:
    """VF-SVC-022: Simulated GlassFish Server 4.1 Admin Console (port 4848)."""
    headers = {"Server": "GlassFish Server Open Source Edition  4.1", "X-Simulation-Finding": "VF-SVC-022"}
    return 200, "text/html; charset=utf-8", headers, "<html><head><title>GlassFish Server Open Source Edition 4.1</title></head><body>GlassFish Admin Console (SIMULATED)</body></html>"


async def handle_docker_api(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await _serve_http_request(reader, writer, _docker_api_responder)


async def handle_registry(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await _serve_http_request(reader, writer, _registry_responder)


async def handle_kibana(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await _serve_http_request(reader, writer, _kibana_responder)


async def handle_yarn(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await _serve_http_request(reader, writer, _yarn_responder)


async def handle_nacos(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await _serve_http_request(reader, writer, _nacos_responder)


async def handle_supervisord(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await _serve_http_request(reader, writer, _supervisord_responder)


async def handle_rabbitmq(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await _serve_http_request(reader, writer, _rabbitmq_responder)


async def handle_glassfish(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    await _serve_http_request(reader, writer, _glassfish_responder)


async def handle_mysql(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """VF-SVC-023: Simulated MySQL 5.7.38 initial handshake banner (port 3306)."""
    try:
        # MySQL Protocol v10 Initial Handshake Packet
        version = b"5.7.38-SIMULATED\x00"
        thread_id = struct.pack("<I", 101)
        salt1 = b"12345678\x00"
        caps_low = struct.pack("<H", 0xF7FF)
        charset = b"\x21"
        status = struct.pack("<H", 0x0002)
        caps_high = struct.pack("<H", 0x81FF)
        auth_len = b"\x15"
        reserved = b"\x00" * 10
        salt2 = b"123456789012\x00"
        plugin = b"mysql_native_password\x00"
        payload = b"\x0a" + version + thread_id + salt1 + caps_low + charset + status + caps_high + auth_len + reserved + salt2 + plugin
        pkt = struct.pack("<I", len(payload))[:3] + b"\x00" + payload
        writer.write(pkt)
        await writer.drain()
        await _read_line(reader, timeout=3.0)
    except ConnectionError:
        pass
    finally:
        writer.close()


async def handle_mongodb(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """VF-SVC-024: Simulated MongoDB 4.4.6 wire-protocol listener (port 27017)."""
    try:
        await asyncio.wait_for(reader.read(512), timeout=3.0)
    except (asyncio.TimeoutError, ConnectionError):
        pass
    finally:
        writer.close()


async def handle_telnet(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """VF-SVC-025: Simulated Telnet banner listener (port 2323)."""
    try:
        writer.write(b"\r\nVulnForge Legacy Telnetd (SIMULATED)\r\nlogin: ")
        await writer.drain()
        await _read_line(reader, timeout=5.0)
    except ConnectionError:
        pass
    finally:
        writer.close()


SERVICE_REGISTRY: list[tuple[str, str, int, Callable[[asyncio.StreamReader, asyncio.StreamWriter], Coroutine[Any, Any, None]]]] = [
    ("VF-SVC-001", "SVC_SSH_PORT", 2222, handle_ssh),
    ("VF-SVC-002", "SVC_FTP_PORT", 2121, handle_ftp),
    ("VF-SVC-003", "SVC_SMTP_PORT", 2525, handle_smtp),
    ("VF-SVC-004", "SVC_REDIS_PORT", 6379, handle_redis),
    ("VF-SVC-005", "LEGACY_ADMIN_PORT", 8081, handle_tomcat),
    ("VF-SVC-006", "SVC_PROMETHEUS_PORT", 9090, handle_prometheus),
    ("VF-SVC-007", "SVC_ELASTICSEARCH_PORT", 9200, handle_elasticsearch),
    ("VF-SVC-008", "SVC_POSTGRES_PORT", 5432, handle_postgres),
    ("VF-SVC-009", "SVC_JENKINS_PORT", 8082, handle_jenkins),
    ("VF-SVC-010", "SVC_ACTIVEMQ_PORT", 61616, handle_activemq),
    ("VF-SVC-011", "SVC_SOLR_PORT", 8983, handle_solr),
    ("VF-SVC-012", "SVC_WEBLOGIC_PORT", 7001, handle_weblogic),
    ("VF-SVC-013", "SVC_MINIO_PORT", 9000, handle_minio),
    ("VF-SVC-014", "SVC_MEMCACHED_PORT", 11211, handle_memcached),
    ("VF-SVC-015", "SVC_DOCKER_API_PORT", 2375, handle_docker_api),
    ("VF-SVC-016", "SVC_REGISTRY_PORT", 5000, handle_registry),
    ("VF-SVC-017", "SVC_KIBANA_PORT", 5601, handle_kibana),
    ("VF-SVC-018", "SVC_YARN_PORT", 8088, handle_yarn),
    ("VF-SVC-019", "SVC_NACOS_PORT", 8848, handle_nacos),
    ("VF-SVC-020", "SVC_SUPERVISORD_PORT", 9001, handle_supervisord),
    ("VF-SVC-021", "SVC_RABBITMQ_PORT", 15672, handle_rabbitmq),
    ("VF-SVC-022", "SVC_GLASSFISH_PORT", 4848, handle_glassfish),
    ("VF-SVC-023", "SVC_MYSQL_PORT", 3306, handle_mysql),
    ("VF-SVC-024", "SVC_MONGODB_PORT", 27017, handle_mongodb),
    ("VF-SVC-025", "SVC_TELNET_PORT", 2323, handle_telnet),
]
