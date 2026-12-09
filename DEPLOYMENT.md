# Deployment Guide (AWS EC2, GCP Compute Engine, Ubuntu Server)

## Security & Authorization Warning

Deploy **VulnForge Security Lab** only in authorized testing environments. Although all vulnerabilities are simulated and non-exploitable, restrict inbound firewall/security group rules to your authorized TigerGate scanner IPs whenever possible.

## 1. Prerequisites (Ubuntu Server 22.04 / 24.04 LTS)

Install Docker Engine and the Docker Compose plugin:

```bash
sudo apt-get update
sudo apt-get install -y ca-certificates curl git
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker "$USER"
newgrp docker
```

Verify installation:

```bash
docker --version
docker compose version
```

## 2. Clone and Start

```bash
git clone <your-repo-url> vulnforge-lab
cd vulnforge-lab
cp .env.example .env
docker compose up -d
docker compose ps
```

Verify health:

```bash
curl -s http://127.0.0.1/health | python3 -m json.tool
```

## 3. Cloud Firewall / Security Group Ports

Open the following inbound TCP ports **only to your authorized scanner IP/CIDR** (or intentionally public if conducting authorized EASM discovery):

| Port | Service |
| --- | --- |
| `80` | Main Nginx HTTP ingress (corporate site, API, exposed paths) |
| `2121` | Simulated Anonymous FTP |
| `2222` | Simulated Legacy OpenSSH Banner |
| `2525` | Simulated SMTP Banner / VRFY |
| `5432` | Simulated PostgreSQL Listener |
| `6379` | Simulated Unauthenticated Redis |
| `7001` | Simulated Oracle WebLogic (T3 + HTTP) |
| `8081` | Simulated Legacy Tomcat Manager |
| `8082` | Simulated Jenkins 2.441 |
| `8983` | Simulated Apache Solr 8.11.0 |
| `9000` | Simulated MinIO Bootstrap API |
| `9090` | Simulated Unauthenticated Prometheus & Debug Metrics |
| `9200` | Simulated Unauthenticated Elasticsearch API |
| `11211` | Simulated Unauthenticated Memcached |
| `61616` | Simulated Apache ActiveMQ OpenWire |

### AWS EC2 Notes
- Recommended instance: `t3.small` or `t3.micro` running Ubuntu 24.04 LTS.
- Configure the EC2 **Security Group** inbound rules for the TCP ports above, restricting source CIDR to your TigerGate egress IP where appropriate.
- Keep host SSH on port `22` restricted to your admin IP (separate from the simulated banner on port `2222`).

### Google Cloud Compute Engine (GCP) Notes
- Recommended VM: `e2-small` running Ubuntu 24.04 LTS.
- Create a VPC Firewall Rule targeting network tag `vulnforge-lab` allowing TCP `80,443,2121,2222,2525,5432,6379,7001,8081,8082,8983,9000,9090,9200,11211,61616` from your authorized scanner CIDR.

## 4. Stopping or Resetting

```bash
docker compose down
# To also reset the SQLite metadata volume:
docker compose down -v
```
