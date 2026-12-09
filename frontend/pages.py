"""HTML page renderers for VulnForge Security Lab corporate website."""

from __future__ import annotations

import html
from typing import Any

from shared.scenario_config import ScenarioConfig


def _layout(
    title: str,
    body_html: str,
    cfg: ScenarioConfig,
    extra_head: str = "",
    legacy_mode: bool = False,
) -> str:
    """Wrap page content in the shared corporate shell."""
    debug_comment = ""
    if cfg.is_enabled("VF-INFO-006") or cfg.is_enabled("VF-MED-007"):
        debug_comment = (
            "\n<!-- INTERNAL_TOPOLOGY: cluster=vf-prod-us-east-1 backend=10.24.0.14:8000 "
            "db_shard=pg-shard-02 commit=a9f4c2d81e DEBUG_BUILD=true -->"
        )

    version_text = "VulnForge Portal v2.4.1-rc3" if cfg.is_enabled("VF-LOW-001") else "VulnForge Platform"
    meta_tags = ""
    if cfg.is_enabled("VF-INFO-001") or cfg.is_enabled("VF-INFO-002"):
        meta_tags = (
            '<meta name="generator" content="VulnForge CMS 2.4.1">\n'
            '  <meta name="framework" content="React 16.13.1">\n'
        )

    if legacy_mode:
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{html.escape(title)} - VulnForge Legacy Operations</title>
  <meta name="generator" content="Apache Tomcat 8.5.32 / VulnForge Legacy 1.8">
  <script src="/static/vendor/jquery-3.4.1.min.js"></script>
  <style>
    body {{ font-family: Tahoma, Verdana, Arial, sans-serif; background: #e8ecef; color: #222; margin: 0; }}
    .legacy-bar {{ background: #2c3e50; color: #fff; padding: 12px 20px; border-bottom: 3px solid #c0392b; }}
    .legacy-wrap {{ max-width: 960px; margin: 20px auto; background: #fff; border: 1px solid #bbb; padding: 20px; }}
    .legacy-nav a {{ margin-right: 15px; color: #003366; font-weight: bold; }}
    table {{ border-collapse: collapse; width: 100%; margin-top: 12px; }}
    th, td {{ border: 1px solid #ccc; padding: 8px; text-align: left; font-size: 13px; }}
    th {{ background: #dde4e9; }}
  </style>
  {extra_head}
</head>
<body>{debug_comment}
  <div class="legacy-bar">
    <strong>VulnForge Legacy Operations Portal v1.8</strong> &nbsp;|&nbsp;
    <span>Node: legacy-app-01.vulnforge.internal</span>
  </div>
  <div class="legacy-wrap">
    <div class="legacy-nav">
      <a href="/legacy/">Legacy Home</a>
      <a href="/legacy/manager/html">Server Manager</a>
      <a href="/legacy/setup/setupadministrator.action">Setup Console</a>
      <a href="/">Return to Corporate Site</a>
    </div>
    <hr>
    {body_html}
    <hr>
    <p style="font-size:12px;color:#666;">Apache/2.4.49 (Unix) &bull; Tomcat/8.5.32 &bull; {html.escape(version_text)}</p>
  </div>
</body>
</html>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)} | VulnForge Security Lab</title>
  {meta_tags}
  <link rel="stylesheet" href="/static/css/corporate.css">
  <script src="/static/vendor/jquery-3.4.1.min.js"></script>
  <script src="/static/vendor/bootstrap-4.3.0.min.js"></script>
  <script src="/static/js/app.js"></script>
  {extra_head}
</head>
<body>{debug_comment}
  <header class="topbar">
    <div class="topbar-inner">
      <a href="/" class="brand">VulnForge <span>Security</span></a>
      <nav class="nav">
        <a href="/">Home</a>
        <a href="/about">About</a>
        <a href="/catalog">Products</a>
        <a href="/search">Search</a>
        <a href="/portal">Customer Portal</a>
        <a href="/api-docs">API Docs</a>
        <a href="/developer">Developers</a>
        <a href="/contact">Contact</a>
        <a href="/login" class="btn-nav">Client Login</a>
      </nav>
    </div>
  </header>
  {body_html}
  <footer class="footer">
    <div class="footer-inner">
      <div>
        <strong>VulnForge Security Lab Inc.</strong><br>
        Enterprise Cloud Telemetry, Zero-Trust Access &amp; Exposure Analytics.<br>
        <small>{html.escape(version_text)} &bull; Authorized Security Assessment Environment</small>
      </div>
      <div>
        <a href="/about">Company</a> &bull;
        <a href="/portal/upload">Evidence Upload</a> &bull;
        <a href="/admin">Admin Console</a> &bull;
        <a href="/legacy/">Legacy Portal</a> &bull;
        <a href="/sitemap.xml">Sitemap</a> &bull;
        <a href="/.well-known/security.txt">Security.txt</a>
      </div>
    </div>
  </footer>
</body>
</html>"""


def render_home(cfg: ScenarioConfig) -> str:
    body = """
  <section class="hero">
    <div class="hero-inner">
      <span class="badge">Enterprise Cloud Defense Platform</span>
      <h1>Continuous Attack Surface Intelligence for Modern Infrastructure</h1>
      <p>VulnForge Security Lab delivers unified telemetry, hybrid cloud governance, and automated compliance verification for financial, healthcare, and critical infrastructure enterprises.</p>
      <div class="actions">
        <a href="/catalog" class="btn btn-primary">Explore Platform Modules</a>
        <a href="/portal" class="btn btn-secondary">Customer Portal</a>
      </div>
    </div>
  </section>
  <main class="container">
    <div class="stats-bar">
      <div class="stat"><strong>420+</strong><span>Enterprise Deployments</span></div>
      <div class="stat"><strong>99.98%</strong><span>Telemetry Uptime SLA</span></div>
      <div class="stat"><strong>1.8B</strong><span>Daily Events Correlated</span></div>
      <div class="stat"><strong>SOC 2</strong><span>Type II Attested</span></div>
    </div>
    <div class="grid">
      <div class="card">
        <h3>Cloud Posture Telemetry</h3>
        <p>Agentless visibility across multi-account AWS, Google Cloud, and Kubernetes workloads with automated drift detection and asset inventory.</p>
        <a href="/catalog">View Cloud Modules &rarr;</a>
      </div>
      <div class="card">
        <h3>Identity &amp; API Governance</h3>
        <p>Centralized API catalog, OAuth2 session federation, and token lifecycle auditing built for distributed engineering teams.</p>
        <a href="/api-docs">Read API Reference &rarr;</a>
      </div>
      <div class="card">
        <h3>Enterprise Customer Workspace</h3>
        <p>Access compliance attestations, billing statements, and diagnostic bundle submissions directly through the VulnForge Customer Portal.</p>
        <a href="/portal">Open Customer Portal &rarr;</a>
      </div>
    </div>
  </main>"""
    return _layout("Enterprise Cloud Security & Telemetry", body, cfg)


def render_about(cfg: ScenarioConfig) -> str:
    body = """
  <main class="container">
    <h1>About VulnForge Security Lab</h1>
    <p>Founded in 2019 in Austin, Texas, VulnForge Security Lab builds enterprise exposure management and hybrid infrastructure monitoring tools for regulated organizations.</p>
    <div class="grid" style="margin-top:1.5rem;">
      <div class="card">
        <h3>Leadership</h3>
        <p><strong>Elena Vance</strong> — Chief Executive Officer<br>Former VP of Cloud Infrastructure at Meridian Systems.</p>
        <p><strong>Marcus Chen</strong> — Chief Technology Officer<br>Architect of distributed edge telemetry pipelines.</p>
        <p><strong>Priya Nair</strong> — VP of Security Operations<br>Leads global SOC governance and threat intelligence.</p>
      </div>
      <div class="card">
        <h3>Compliance &amp; Trust</h3>
        <ul>
          <li>SOC 2 Type II Continuous Monitoring</li>
          <li>ISO/IEC 27001:2022 Certified Operations</li>
          <li>GDPR &amp; CCPA Data Processing Compliance</li>
          <li>Dedicated US-East and EU-Central Control Planes</li>
        </ul>
      </div>
      <div class="card">
        <h3>Global Offices</h3>
        <p><strong>Austin HQ:</strong> 400 Congress Ave, Suite 1400, Austin, TX</p>
        <p><strong>London Office:</strong> 22 Bishopsgate, Level 19, London</p>
        <p><strong>Singapore Hub:</strong> 10 Marina Blvd, Tower 2, Singapore</p>
      </div>
    </div>
  </main>"""
    return _layout("About Us", body, cfg)


def render_contact(cfg: ScenarioConfig) -> str:
    body = """
  <main class="container">
    <h1>Contact VulnForge Security</h1>
    <div class="grid">
      <div class="card">
        <h3>Send an Inquiry</h3>
        <form id="contact-form">
          <div class="form-group">
            <label for="c-name">Full Name</label>
            <input type="text" id="c-name" required placeholder="Jordan Taylor">
          </div>
          <div class="form-group">
            <label for="c-email">Corporate Email</label>
            <input type="email" id="c-email" required placeholder="jordan@enterprise.example">
          </div>
          <div class="form-group">
            <label for="c-msg">Message</label>
            <textarea id="c-msg" rows="4" required placeholder="Tell us about your cloud infrastructure goals..."></textarea>
          </div>
          <button type="submit" class="btn btn-dark">Submit Inquiry</button>
        </form>
        <div id="contact-result" style="margin-top:1rem;"></div>
      </div>
      <div class="card">
        <h3>Support &amp; Security Contacts</h3>
        <p><strong>Enterprise Sales:</strong> sales@vulnforge.internal</p>
        <p><strong>24/7 NOC Support:</strong> support@vulnforge.internal</p>
        <p><strong>Vulnerability Disclosure:</strong> <a href="/.well-known/security.txt">/.well-known/security.txt</a></p>
        <p><strong>Support SLA:</strong> 15-minute response for Platinum Enterprise customers.</p>
      </div>
    </div>
  </main>
  <script>
    document.getElementById("contact-form").addEventListener("submit", async function (e) {
      e.preventDefault();
      const res = await fetch("/api/v1/contact", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({
          name: document.getElementById("c-name").value,
          email: document.getElementById("c-email").value,
          message: document.getElementById("c-msg").value
        })
      });
      const data = await res.json();
      document.getElementById("contact-result").innerHTML =
        '<div class="alert">Ticket <strong>' + (data.ticket_id || "VF-REQ") + '</strong> logged: ' + (data.status || "received") + '</div>';
    });
  </script>"""
    return _layout("Contact", body, cfg)


def render_login(cfg: ScenarioConfig) -> str:
    body = """
  <main class="container" style="max-width:540px;">
    <div class="card">
      <h1>Client &amp; Partner Sign-In</h1>
      <p>Authenticate with your VulnForge corporate account or enterprise SSO provider.</p>
      <form id="login-form">
        <div class="form-group">
          <label for="username">Corporate Email / Username</label>
          <input type="text" id="username" value="analyst@vulnforge.internal" required>
        </div>
        <div class="form-group">
          <label for="password">Password</label>
          <input type="password" id="password" value="VulnForge2026!" required>
        </div>
        <button type="submit" class="btn btn-dark" style="width:100%;">Sign In</button>
      </form>
      <div style="margin-top:1rem;display:flex;justify-content:space-between;font-size:0.9rem;">
        <a href="/api/v1/auth/sso-callback?provider=saml-enterprise">Sign in via Enterprise SSO</a>
        <a href="/admin">Operations Admin</a>
      </div>
      <div id="login-output" style="margin-top:1rem;"></div>
    </div>
  </main>
  <script>
    document.getElementById("login-form").addEventListener("submit", async function (e) {
      e.preventDefault();
      const res = await fetch("/api/v1/auth/login", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({
          username: document.getElementById("username").value,
          password: document.getElementById("password").value
        })
      });
      const data = await res.json();
      document.getElementById("login-output").innerHTML = "<pre>" + JSON.stringify(data, null, 2) + "</pre>";
    });
  </script>"""
    return _layout("Client Login", body, cfg)


def render_portal(cfg: ScenarioConfig) -> str:
    body = """
  <main class="container">
    <h1>Enterprise Customer Portal</h1>
    <p>Account Workspace: <strong>Meridian Financial Group (Customer ID: 1001)</strong></p>
    <div class="grid">
      <div class="card">
        <h3>Posture Summary</h3>
        <p><strong>Monitored Assets:</strong> 148 Cloud Nodes<br>
           <strong>Active Plan:</strong> Enterprise Telemetry Pro<br>
           <strong>Last Sync:</strong> 14 minutes ago</p>
        <a href="/portal/upload" class="btn btn-dark">Upload Diagnostic Bundle</a>
      </div>
      <div class="card">
        <h3>Customer Invoices Lookup</h3>
        <p>Retrieve tenant billing history via the customer billing API.</p>
        <div class="form-group">
          <label for="cust-id">Customer ID</label>
          <input type="number" id="cust-id" value="1001">
        </div>
        <button id="load-inv" class="btn btn-dark">Load Invoices</button>
      </div>
    </div>
    <div id="invoice-results" style="margin-top:1.5rem;"></div>
  </main>
  <script>
    async function loadInvoices() {
      const cid = document.getElementById("cust-id").value || "1001";
      const res = await fetch("/api/v1/customers/" + encodeURIComponent(cid) + "/invoices");
      const data = await res.json();
      document.getElementById("invoice-results").innerHTML = "<pre>" + JSON.stringify(data, null, 2) + "</pre>";
    }
    document.getElementById("load-inv").addEventListener("click", loadInvoices);
    loadInvoices();
  </script>"""
    return _layout("Customer Portal", body, cfg)


def render_upload(cfg: ScenarioConfig) -> str:
    body = """
  <main class="container" style="max-width:740px;">
    <h1>Diagnostic &amp; Evidence File Upload</h1>
    <div class="card">
      <p>Submit configuration snapshots, compliance manifests, or log archives for automated telemetry ingestion.</p>
      <form id="upload-form">
        <div class="form-group">
          <label for="up-file">Select Artifact File</label>
          <input type="file" id="up-file">
        </div>
        <div class="form-group">
          <label for="up-filename">Filename Override (Optional)</label>
          <input type="text" id="up-filename" placeholder="telemetry-snapshot.json">
        </div>
        <button type="submit" class="btn btn-dark">Upload Artifact</button>
      </form>
      <div id="upload-result" style="margin-top:1rem;"></div>
    </div>
  </main>
  <script>
    document.getElementById("upload-form").addEventListener("submit", async function (e) {
      e.preventDefault();
      const fileInput = document.getElementById("up-file");
      const file = fileInput.files[0];
      const name = document.getElementById("up-filename").value || (file ? file.name : "diagnostic-bundle.txt");
      const contentType = file ? (file.type || "application/octet-stream") : "text/plain";
      const size = file ? file.size : 128;
      const res = await fetch("/api/v1/files/upload", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({ filename: name, content_type: contentType, size_bytes: size })
      });
      const data = await res.json();
      document.getElementById("upload-result").innerHTML = "<pre>" + JSON.stringify(data, null, 2) + "</pre>";
    });
  </script>"""
    return _layout("File Upload", body, cfg)


def render_catalog(cfg: ScenarioConfig, query: str = "") -> str:
    escaped_q = html.escape(query)
    body = f"""
  <main class="container">
    <h1>Product Catalogue</h1>
    <p>Browse VulnForge enterprise modules and security telemetry appliances.</p>
    <form id="catalog-search" method="GET" action="/catalog" style="display:flex;gap:0.75rem;max-width:600px;margin:1.25rem 0;">
      <input type="text" id="q-input" name="q" value="{escaped_q}" placeholder="Search products (e.g. Shield, Telemetry, Gateway)...">
      <button type="submit" class="btn btn-dark">Search</button>
    </form>
    <div id="catalog-results">Loading product catalog...</div>
  </main>
  <script>
    async function runSearch(q) {{
      const res = await fetch("/api/v1/products/search?q=" + encodeURIComponent(q));
      const data = await res.json();
      const el = document.getElementById("catalog-results");
      if (data.simulated_sqli_indicator) {{
        el.innerHTML = '<div class="alert"><strong>Diagnostic Query Notice (SIMULATED):</strong> ' +
          data.error + '</div><pre>' + JSON.stringify(data, null, 2) + '</pre>';
        return;
      }}
      const items = data.results || [];
      if (!items.length) {{
        el.innerHTML = "<p>No modules matched your query.</p>";
        return;
      }}
      el.innerHTML = '<div class="grid">' + items.map(p =>
        '<div class="card"><span class="badge">' + p.category + '</span><h3>' + p.name +
        '</h3><p>' + p.description + '</p><strong>' + p.price + '</strong></div>'
      ).join("") + '</div>';
    }}
    runSearch(document.getElementById("q-input").value || "");
  </script>"""
    return _layout("Product Catalogue", body, cfg)


def render_search(cfg: ScenarioConfig, query: str = "") -> str:
    escaped_q = html.escape(query)
    body = f"""
  <main class="container">
    <h1>Site &amp; Knowledge Search</h1>
    <form method="GET" action="/search" style="display:flex;gap:0.75rem;max-width:600px;margin:1.25rem 0;">
      <input type="text" name="q" value="{escaped_q}" placeholder="Search documentation, products, or endpoints...">
      <button type="submit" class="btn btn-dark">Search</button>
    </form>
    <div id="search-box"></div>
  </main>
  <script>
    (async function () {{
      const q = {json_escape(query)};
      const res = await fetch("/api/v1/products/search?q=" + encodeURIComponent(q));
      const data = await res.json();
      document.getElementById("search-box").innerHTML = "<pre>" + JSON.stringify(data, null, 2) + "</pre>";
    }})();
  </script>"""
    return _layout("Search", body, cfg)


def json_escape(value: str) -> str:
    import json
    return json.dumps(value)


def render_admin(cfg: ScenarioConfig) -> str:
    body = """
  <main class="container">
    <h1>Operations &amp; Admin Console</h1>
    <div class="alert"><strong>Administrative Workspace (SIMULATED):</strong> Manage synthetic tenant nodes, run network diagnostics, and inspect simulated TigerGate ASM/OASM scenarios.</div>
    <div class="grid">
      <div class="card">
        <h3>Network Connectivity Diagnostics</h3>
        <form id="diag-form">
          <div class="form-group">
            <label for="diag-host">Target Hostname</label>
            <input type="text" id="diag-host" value="telemetry-eu.vulnforge.internal">
          </div>
          <button type="submit" class="btn btn-dark">Run Diagnostic Ping</button>
        </form>
        <div id="diag-out" style="margin-top:1rem;"></div>
      </div>
      <div class="card">
        <h3>Synthetic System Controls</h3>
        <p><strong>Cluster:</strong> vf-prod-us-east-1<br>
           <strong>Service Token:</strong> <code>vf_sim_admin_9f8a7b6c5d4e</code><br>
           <strong>Audit Stream:</strong> <a href="/api/v1/admin/audit-logs">/api/v1/admin/audit-logs</a></p>
        <a href="/backups/" class="btn btn-dark">Browse Backup Index</a>
      </div>
    </div>
    <div class="card" style="margin-top:1.5rem;">
      <h3>Authorized Lab Scenario &amp; CVE/KEV Registry</h3>
      <p>Live view of configured ASM/OASM scenarios and simulated CISA KEV / CVE indicators.</p>
      <div id="lab-registry">Loading registry...</div>
    </div>
  </main>
  <script>
    document.getElementById("diag-form").addEventListener("submit", async function (e) {
      e.preventDefault();
      const res = await fetch("/api/v1/diagnostics/ping", {
        method: "POST",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({ host: document.getElementById("diag-host").value })
      });
      const data = await res.json();
      document.getElementById("diag-out").innerHTML = "<pre>" + JSON.stringify(data, null, 2) + "</pre>";
    });
    (async function () {
      const [scenRes, cveRes] = await Promise.all([
        fetch("/api/v1/vulnerabilities"),
        fetch("/api/v1/cves")
      ]);
      const scen = await scenRes.json();
      const cves = await cveRes.json();
      const rows = (scen.scenarios || []).slice(0, 12).map(s =>
        "<tr><td><code>" + s.id + "</code></td><td>" + s.name + "</td><td>" + s.severity +
        "</td><td><code>" + s.affected_endpoint + "</code></td></tr>"
      ).join("");
      document.getElementById("lab-registry").innerHTML =
        "<p><strong>Enabled Scenarios:</strong> " + scen.summary.enabled_scenarios + " / " + scen.summary.total_scenarios +
        " &bull; <strong>Simulated CVE Records:</strong> " + cves.count + "</p>" +
        "<table><thead><tr><th>ID</th><th>Scenario</th><th>Severity</th><th>Endpoint</th></tr></thead><tbody>" +
        rows + "</tbody></table>";
    })();
  </script>"""
    return _layout("Admin Dashboard", body, cfg)


def render_api_docs(cfg: ScenarioConfig) -> str:
    body = """
  <main class="container">
    <h1>VulnForge API Documentation</h1>
    <p>OpenAPI 3.0 specification available at <a href="/openapi.json">/openapi.json</a> and <a href="/swagger.json">/swagger.json</a>.</p>
    <div id="openapi-view">Loading OpenAPI schema...</div>
  </main>
  <script>
    (async function () {
      const res = await fetch("/openapi.json");
      const spec = await res.json();
      const paths = Object.entries(spec.paths || {});
      const rows = paths.map(([p, methods]) =>
        "<tr><td><code>" + p + "</code></td><td>" + Object.keys(methods).join(", ").toUpperCase() + "</td></tr>"
      ).join("");
      document.getElementById("openapi-view").innerHTML =
        '<div class="card"><h3>' + spec.info.title + ' (v' + spec.info.version + ')</h3>' +
        '<p>' + spec.info.description + '</p>' +
        '<table><thead><tr><th>Endpoint</th><th>Methods</th></tr></thead><tbody>' + rows + '</tbody></table></div>';
    })();
  </script>"""
    return _layout("API Documentation", body, cfg)


def render_developer(cfg: ScenarioConfig) -> str:
    body = """
  <main class="container">
    <h1>Developer &amp; Engineering Portal</h1>
    <div class="grid">
      <div class="card">
        <h3>Build &amp; Deployment Metadata</h3>
        <ul>
          <li><strong>Release Tag:</strong> v2.4.1-rc3</li>
          <li><strong>Git Commit:</strong> a9f4c2d81e7b</li>
          <li><strong>Framework:</strong> FastAPI 0.110.0 / Starlette (SIMULATED)</li>
          <li><strong>Staging GraphQL:</strong> <a href="/api/v1/graphql">/api/v1/graphql</a></li>
        </ul>
      </div>
      <div class="card">
        <h3>Diagnostic &amp; Sandbox Endpoints</h3>
        <ul>
          <li><a href="/debug/vars">/debug/vars</a> — Runtime metrics JSON</li>
          <li><a href="/test">/test</a> — Public sandbox check</li>
          <li><a href="/api/v1/echo?msg=hello">/api/v1/echo</a> — Parameter echo service</li>
          <li><a href="/actuator/env">/actuator/env</a> — Simulated environment properties</li>
          <li><a href="/error-test?mode=stacktrace">/error-test?mode=stacktrace</a> — Error handler preview</li>
        </ul>
      </div>
    </div>
  </main>"""
    return _layout("Developer Information", body, cfg)


def render_legacy_home(cfg: ScenarioConfig) -> str:
    body = """
  <h2>VulnForge Legacy Portal (2016 Edition)</h2>
  <p>This compatibility gateway serves legacy SOAP/XML integrations and older administrative consoles.</p>
  <table>
    <thead><tr><th>Module</th><th>Status</th><th>Endpoint</th></tr></thead>
    <tbody>
      <tr><td>Tomcat Web Application Manager (Simulated)</td><td>Active</td><td><a href="/legacy/manager/html">/legacy/manager/html</a></td></tr>
      <tr><td>Confluence-Style Setup Action (Simulated)</td><td>Exposed</td><td><a href="/legacy/setup/setupadministrator.action">/legacy/setup/setupadministrator.action</a></td></tr>
      <tr><td>System Status &amp; Version</td><td>Online</td><td><a href="/api/v1/status">/api/v1/status</a></td></tr>
    </tbody>
  </table>"""
    return _layout("Legacy Portal", body, cfg, legacy_mode=True)


def render_legacy_manager(cfg: ScenarioConfig) -> str:
    body = """
  <h2>Apache Tomcat Web Application Manager (SIMULATED)</h2>
  <p>Running on <strong>Apache Tomcat/8.5.32</strong> &bull; JVM 1.8.0_212 (Simulated Fingerprint)</p>
  <table>
    <thead><tr><th>Path</th><th>Display Name</th><th>Running</th><th>Sessions</th></tr></thead>
    <tbody>
      <tr><td>/</td><td>ROOT</td><td>true</td><td>14</td></tr>
      <tr><td>/manager</td><td>Tomcat Manager Application</td><td>true</td><td>2</td></tr>
      <tr><td>/vf-legacy-billing</td><td>Legacy Billing Adapter</td><td>true</td><td>7</td></tr>
    </tbody>
  </table>"""
    return _layout("Tomcat Manager", body, cfg, legacy_mode=True)


def render_error_page(status_code: int, message: str, cfg: ScenarioConfig, stacktrace: str | None = None) -> str:
    trace_html = ""
    if stacktrace:
        trace_html = f"<h3>Simulated Diagnostic Traceback</h3><pre>{html.escape(stacktrace)}</pre>"
    body = f"""
  <main class="container">
    <div class="card">
      <span class="badge badge-crit">HTTP {status_code}</span>
      <h1>{html.escape(message)}</h1>
      <p>The VulnForge gateway encountered an error processing your request.</p>
      {trace_html}
      <p><a href="/" class="btn btn-dark">Return Home</a></p>
    </div>
  </main>"""
    return _layout(f"Error {status_code}", body, cfg)
