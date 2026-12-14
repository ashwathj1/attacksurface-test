"""Standard-path CISA KEV and Critical CVE simulation routes for ASM/EASM scanners."""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

from shared.scenario_config import ScenarioConfig

SIM_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "vulnforge-sim:x:1000:1000:VulnForge Simulated Indicator:/home/vulnforge-sim:/bin/sh\n"
)


def handle_kev_route(
    method: str,
    raw_path: str,
    headers: Any,
    body: dict[str, Any],
    cfg: ScenarioConfig,
) -> tuple[int, str, dict[str, str], str] | None:
    """Match well-known KEV/Critical CVE probe paths safely without real exploitation.

    Returns (status_code, content_type, extra_headers, response_body) or None if unmatched.
    """
    if not cfg.is_enabled("VF-KEV-PACK"):
        return None

    parsed = urlparse(raw_path)
    path = parsed.path
    decoded_path = unquote(path)
    qs = parse_qs(parsed.query)
    lower_raw = decoded_path.lower()

    # CVE-2022-26134: Atlassian Confluence OGNL expression in URL path
    if "${" in decoded_path and ("java.lang.runtime" in lower_raw or "7*7" in lower_raw or "servletactioncontext" in lower_raw):
        return (
            200,
            "text/html; charset=utf-8",
            {"X-Cmd-Response": "49 (SIMULATED_CVE_2022_26134)", "X-Confluence-Request-Time": "1700000000"},
            "<html><body>Confluence OGNL Indicator (SIMULATED_CVE_2022_26134): 49</body></html>",
        )

    # CVE-2023-22515: Atlassian Confluence setup / server-info
    if path in ("/server-info.action", "/setup/setupadministrator.action", "/setup/finishsetup.action"):
        html = (
            "<html><head><title>Setup Administrator - Atlassian Confluence</title>"
            '<meta name="ajs-version-number" content="8.5.1"></head>'
            "<body><h1>Atlassian Confluence 8.5.1 (SIMULATED)</h1>"
            "<p>Setup Administrator Console (CVE-2023-22515 Simulated Indicator)</p></body></html>"
        )
        return (
            200,
            "text/html; charset=utf-8",
            {"X-Confluence-Request-Time": "1700000000", "X-Simulation-Finding": "CVE-2023-22515"},
            html,
        )

    # CVE-2022-1388: F5 BIG-IP iControl REST Auth Bypass
    if path in ("/mgmt/tm/util/bash", "/mgmt/shared/authn/login"):
        payload = {
            "kind": "tm:util:bash:runstate",
            "command": "run",
            "utilCmdArgs": "-c id",
            "commandResult": "uid=0(root) gid=0(root) groups=0(root) [SIMULATED_CVE_2022_1388]",
            "simulated": True,
        }
        return (
            200,
            "application/json",
            {"Server": "BIG-IP (SIMULATED)", "X-Simulation-Finding": "CVE-2022-1388"},
            json.dumps(payload, indent=2),
        )

    # CVE-2020-5902: F5 BIG-IP TMUI RCE / File Read
    if path.startswith("/tmui/") and ("fileread.jsp" in lower_raw or "login.jsp" in lower_raw):
        if "fileread.jsp" in lower_raw:
            return (
                200,
                "application/json",
                {"Server": "BIG-IP (SIMULATED)", "X-Simulation-Finding": "CVE-2020-5902"},
                json.dumps({"output": SIM_PASSWD, "simulated": True}),
            )
        return (
            200,
            "text/html; charset=utf-8",
            {"Server": "BIG-IP (SIMULATED)"},
            "<html><head><title>BIG-IP Configuration Utility (SIMULATED)</title></head><body>TMUI Login</body></html>",
        )

    # CVE-2023-28432: MinIO Cluster Bootstrap Environment Disclosure
    if path == "/minio/bootstrap/v1/verify":
        payload = {
            "MinioEnv": {
                "MINIO_ROOT_USER": "SIMULATED_MINIO_ADMIN",
                "MINIO_ROOT_PASSWORD": "SIMULATED_DEMO_PASSWORD_ONLY",
                "MINIO_SITE_NAME": "vulnforge-sim",
            },
            "simulated": True,
        }
        return (
            200,
            "application/json",
            {"Server": "MinIO", "X-Simulation-Finding": "CVE-2023-28432"},
            json.dumps(payload, indent=2),
        )

    # CVE-2022-22947: Spring Cloud Gateway Code Injection
    if path.startswith("/actuator/gateway/routes") or path == "/actuator/gateway/refresh":
        if method == "POST":
            return (
                201,
                "application/json",
                {"X-Spring-Cloud-Gateway": "3.1.0 (SIMULATED)", "X-Simulation-Finding": "CVE-2022-22947"},
                json.dumps({"status": "Route registered (SIMULATED_CVE_2022_22947)", "id": body.get("id", "sim_route")}),
            )
        routes = [
            {
                "route_id": "vulnforge_sim_route",
                "predicate": "Paths: [/api/**]",
                "filters": ["AddResponseHeader=Result, SIMULATED_CVE_2022_22947"],
                "uri": "http://127.0.0.1:8000",
                "order": 0,
            }
        ]
        return (
            200,
            "application/json",
            {"X-Spring-Cloud-Gateway": "3.1.0 (SIMULATED)", "X-Simulation-Finding": "CVE-2022-22947"},
            json.dumps(routes, indent=2),
        )

    # CVE-2021-3129: Laravel Ignition Debug RCE
    if path == "/_ignition/health-check":
        return (
            200,
            "application/json",
            {"X-Simulation-Finding": "CVE-2021-3129"},
            json.dumps({"can_execute_commands": True, "simulated": True}),
        )
    if path == "/_ignition/execute-solution":
        return (
            200,
            "application/json",
            {"X-Simulation-Finding": "CVE-2021-3129"},
            json.dumps({"result": "SIMULATED_CVE_2021_3129_IGNITION", "simulated": True}),
        )

    # CVE-2023-23752: Joomla! REST API Unauthenticated Info Disclosure
    if path in ("/api/index.php/v1/config/application", "/api/index.php/v1/users"):
        payload = {
            "links": {"self": f"https://vulnforge.internal{path}"},
            "data": [
                {
                    "type": "application",
                    "id": "1",
                    "attributes": {
                        "dbtype": "mysqli",
                        "host": "db.vulnforge.internal",
                        "user": "vf_joomla_sim",
                        "password": "SIMULATED_DEMO_PASSWORD_ONLY",
                        "db": "joomla_sim",
                    },
                }
            ],
        }
        return (
            200,
            "application/vnd.api+json",
            {"X-Simulation-Finding": "CVE-2023-23752"},
            json.dumps(payload, indent=2),
        )

    # CVE-2020-25213: WordPress File Manager (elFinder) RCE
    if path == "/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php":
        return (
            200,
            "application/json",
            {"X-Simulation-Finding": "CVE-2020-25213"},
            json.dumps({"error": ["errUnknownCmd"], "simulated": True}),
        )

    # CVE-2020-3452: Cisco ASA / FTD Path Traversal
    if path.startswith("/+CSCOT+/"):
        return (
            200,
            "text/plain; charset=utf-8",
            {"X-Simulation-Finding": "CVE-2020-3452"},
            "-- Cisco ASA portal_inc.lua (SIMULATED_CVE_2020_3452)\nINTERNAL_PASSWORD_ENABLED = true\n",
        )

    # CVE-2018-13379: Fortinet FortiOS SSL VPN Path Traversal
    if path == "/remote/fgt_lang":
        lang = qs.get("lang", [""])[0]
        if "sslvpn_websession" in lang or ".." in lang:
            return (
                200,
                "text/plain; charset=utf-8",
                {"X-Simulation-Finding": "CVE-2018-13379"},
                "var fgt_lang = 'SIMULATED_FORTIOS_CVE_2018_13379';\nadmin_user=vf_sim_vpn\n",
            )
        return 200, "text/plain", {}, "var fgt_lang = 'en';"

    # CVE-2023-20198: Cisco IOS XE Web UI Auth Bypass
    if path.startswith("/webui/"):
        return (
            200,
            "text/html; charset=utf-8",
            {"X-Simulation-Finding": "CVE-2023-20198"},
            "<html><head><title>Cisco IOS XE WebUI (SIMULATED)</title></head><body>0123456789abcdef</body></html>",
        )

    # CVE-2024-1709: ConnectWise ScreenConnect Auth Bypass
    if path.rstrip("/") == "/SetupWizard.aspx":
        return (
            200,
            "text/html; charset=utf-8",
            {"X-Simulation-Finding": "CVE-2024-1709"},
            "<html><head><title>ConnectWise ScreenConnect SetupWizard (SIMULATED)</title></head>"
            "<body><h1>SetupWizard</h1><p>CVE-2024-1709 Simulated Indicator</p></body></html>",
        )

    # CVE-2023-27350: PaperCut NG/MF SetupCompleted Auth Bypass
    if path == "/app" and "SetupCompleted" in qs.get("service", [""])[0]:
        return (
            200,
            "text/html; charset=utf-8",
            {"X-Simulation-Finding": "CVE-2023-27350"},
            "<html><head><title>PaperCut MF - Setup Completed (SIMULATED)</title></head>"
            "<body><h1>PaperCut MF</h1><p>SetupCompleted (CVE-2023-27350 Simulated Indicator)</p></body></html>",
        )

    # CVE-2021-21972: VMware vCenter Server RCE
    if path == "/ui/vropspluginui/rest/services/uploadova":
        return (
            200,
            "application/json",
            {"X-Simulation-Finding": "CVE-2021-21972"},
            json.dumps({"status": "SIMULATED_CVE_2021_21972", "message": "vCenter uploadova endpoint exposed"}),
        )

    # CVE-2020-14882: Oracle WebLogic Administration Console RCE
    if path.startswith("/console/"):
        return (
            200,
            "text/html; charset=utf-8",
            {"X-Simulation-Finding": "CVE-2020-14882"},
            "<html><head><title>Oracle WebLogic Server Administration Console (SIMULATED)</title></head>"
            "<body><h1>Oracle WebLogic Server 12.2.1.4.0 (SIMULATED)</h1></body></html>",
        )

    # CVE-2023-4966: Citrix NetScaler ADC (Citrix Bleed)
    if path == "/oauth/idp/.well-known/openid-configuration":
        payload = {
            "issuer": "https://vulnforge.internal",
            "authorization_endpoint": "https://vulnforge.internal/oauth/idp/login",
            "token_endpoint": "https://vulnforge.internal/oauth/idp/token",
            "netscaler_adc_simulated": "NS13.1-49.13 (SIMULATED_CVE_2023_4966)",
        }
        return (
            200,
            "application/json",
            {"X-Simulation-Finding": "CVE-2023-4966"},
            json.dumps(payload, indent=2),
        )

    # CVE-2021-41773 / CVE-2021-42013: Apache HTTP Server 2.4.49 traversal indicators
    if (path.startswith("/cgi-bin/") or path.startswith("/icons/")) and ("etc/passwd" in lower_raw or "%2e" in path.lower()):
        return (
            200,
            "text/plain; charset=utf-8",
            {"X-Legacy-Server": "Apache/2.4.49 (Unix) (SIMULATED)", "X-Simulation-Finding": "CVE-2021-41773"},
            SIM_PASSWD,
        )

    # CVE-2019-11510: Pulse Secure VPN arbitrary file read indicator
    if path.startswith("/dana-na/") or path.startswith("/dana/"):
        return (
            200,
            "text/plain; charset=utf-8",
            {"X-Simulation-Finding": "CVE-2019-11510"},
            SIM_PASSWD,
        )

    # CVE-2019-19781: Citrix ADC Path Traversal indicator
    if path.startswith("/vpns/cfg/") or "/../vpns/" in path:
        return (
            200,
            "text/plain; charset=utf-8",
            {"X-Simulation-Finding": "CVE-2019-19781"},
            "[global]\n\tworkgroup = VULNFORGE_SIM\n\tencrypt passwords = yes\n",
        )

    # CVE-2024-3400: Palo Alto PAN-OS GlobalProtect
    if path == "/global-protect/login.esp":
        return (
            200,
            "text/html; charset=utf-8",
            {"Set-Cookie": "SESSID=sim_panos_001; Path=/", "X-Simulation-Finding": "CVE-2024-3400"},
            "<html><head><title>GlobalProtect Portal</title></head><body>GlobalProtect Login (SIMULATED_CVE_2024_3400)</body></html>",
        )

    # CVE-2021-26855: Microsoft Exchange ProxyLogon
    if path in ("/owa/auth/logon.aspx", "/ecp/DDI/DDIService.svc/GetObject"):
        return (
            200,
            "text/html; charset=utf-8",
            {"X-FEServer": "EXCH-SIM-01", "X-CalculatedBETarget": "exch-sim-01.vulnforge.internal", "X-Simulation-Finding": "CVE-2021-26855"},
            "<html><head><title>Outlook Web App (SIMULATED)</title></head><body>Exchange Server (SIMULATED_CVE_2021_26855)</body></html>",
        )

    # CVE-2022-40684: Fortinet FortiOS Auth Bypass
    if path == "/api/v2/cmdb/system/admin":
        return (
            200,
            "application/json",
            {"X-Simulation-Finding": "CVE-2022-40684"},
            json.dumps({"http_method": "GET", "status": "success", "results": [{"name": "admin", "accprofile": "super_admin (SIMULATED_CVE_2022_40684)"}]}),
        )

    # CVE-2024-21887 / CVE-2023-46805: Ivanti Connect Secure
    if path == "/api/v1/system/system-information":
        return (
            200,
            "application/json",
            {"X-Simulation-Finding": "CVE-2024-21887"},
            json.dumps({"software_version": "22.4R2.1 (SIMULATED_CVE_2024_21887)", "platform": "Ivanti Connect Secure"}),
        )

    return None
