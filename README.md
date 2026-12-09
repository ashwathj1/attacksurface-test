# VulnForge Security Lab

An intentionally vulnerable, **100% simulated** Dockerized corporate environment built exclusively for authorized Attack Surface Management (ASM / EASM / OASM) and TigerGate vulnerability assessment testing.

> **Safety Notice:** Every vulnerability, CVE, CISA KEV reference, and exposed network service in this repository is **SIMULATED**. No genuinely vulnerable software packages are installed, no shell commands or dynamic SQL statements are executed, and no real credentials or sensitive files are exposed.

## Quick Start

```bash
git clone <your-repo-url> vulnforge-lab
cd vulnforge-lab
cp .env.example .env
docker compose up -d
```

Once running:
- Corporate website: `http://<HOST>/`
- Health check: `http://<HOST>/health`
- API Documentation: `http://<HOST>/api-docs` (`/openapi.json`)
- Scenarios & CVE/KEV Registry API: `http://<HOST>/api/v1/vulnerabilities`, `http://<HOST>/api/v1/cves`, `http://<HOST>/api/v1/kev`

## Architecture

| Container | Role | Port(s) |
| --- | --- | --- |
| `nginx` | Reverse proxy, static config/directory exposures, banner headers | `80` (`HTTP_PORT`) |
| `frontend` | Corporate web portal (*VulnForge Security Lab*) & legacy UI | `3000` (internal) |
| `backend` | REST API, health check, safe vulnerability scenario handlers | `8000` (internal) |
| `metadata-db` | SQLite-backed CVE, CWE, and CISA KEV metadata service | `8001` (internal) |
| `network-services` | Safe TCP/HTTP protocol & banner simulators | `2121, 2222, 2525, 5432, 6379, 7001, 8081, 8082, 8983, 9000, 9090, 9200, 11211, 61616` |

## Configuration (`config/scenarios.json`)

Control which scenarios or categories are active by editing [config/scenarios.json](config/scenarios.json) or setting `LAB_PROFILE` in `.env`:
- `full`: All Critical/High, Medium, Low/Info, and Exposed Network Services enabled.
- `web_only`: Web/API scenarios enabled; exposed network service ports disabled.
- `hardened_baseline`: Only Informational fingerprinting enabled.

Web/API scenario toggles take effect dynamically; toggling exposed network ports requires `docker compose restart network-services`.

## Modularity: Adding New Scenarios or Services

1. **Add a web/API scenario**: Register a unique ID in [config/scenarios.json](config/scenarios.json), add optional CVE/KEV entries in [db/cve_kev_metadata.json](db/cve_kev_metadata.json), and handle the route in [backend/server.py](backend/server.py) or [frontend/server.py](frontend/server.py) guarded by `cfg.is_enabled("VF-...")`.
2. **Add an exposed network service**: Implement an async handler in [services/simulators.py](services/simulators.py), register `(scenario_id, env_var, port, handler)` in `SERVICE_REGISTRY`, and expose the port in [docker-compose.yml](docker-compose.yml).

## Verification

Run the local integration test suite (requires Python 3.11+):

```bash
python3 -m unittest discover -s tests -v
```

See [DEPLOYMENT.md](DEPLOYMENT.md) for AWS EC2, Google Cloud Compute Engine, and Ubuntu Server deployment instructions.
