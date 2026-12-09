"""Synthetic corporate data fixtures and OpenAPI builder for VulnForge Security Lab."""

from __future__ import annotations

from typing import Any


PRODUCTS: list[dict[str, str]] = [
    {
        "id": "VF-MOD-101",
        "name": "VulnForge Cloud Shield",
        "category": "Cloud Posture",
        "price": "$1,450 / month",
        "description": "Agentless multi-cloud posture telemetry for AWS, GCP, and Kubernetes clusters.",
    },
    {
        "id": "VF-MOD-102",
        "name": "VulnForge Edge Telemetry Gateway",
        "category": "Network Analytics",
        "price": "$980 / month",
        "description": "High-throughput ingress inspection and DNS/TLS metadata collector.",
    },
    {
        "id": "VF-MOD-103",
        "name": "VulnForge Identity Guard",
        "category": "Identity & Access",
        "price": "$1,200 / month",
        "description": "Enterprise SAML/OIDC session broker with continuous token hygiene auditing.",
    },
    {
        "id": "VF-MOD-104",
        "name": "VulnForge API Sentinel",
        "category": "API Security",
        "price": "$1,600 / month",
        "description": "Automated OpenAPI schema discovery and shadow endpoint inventory.",
    },
    {
        "id": "VF-MOD-105",
        "name": "VulnForge Compliance Vault",
        "category": "Governance",
        "price": "$850 / month",
        "description": "Continuous SOC 2 Type II and ISO 27001 evidence collection ledger.",
    },
]

CUSTOMERS: dict[str, dict[str, Any]] = {
    "1001": {
        "customer_id": 1001,
        "organization": "Meridian Financial Group",
        "tier": "Enterprise Platinum",
        "billing_email": "billing-sim@meridian-demo.internal",
        "invoices": [
            {"invoice_id": "INV-2026-881", "amount_usd": 14500.00, "status": "Paid", "date": "2026-10-01"},
            {"invoice_id": "INV-2026-912", "amount_usd": 14500.00, "status": "Due", "date": "2026-11-01"},
        ],
    },
    "1002": {
        "customer_id": 1002,
        "organization": "Northstar Healthcare Network",
        "tier": "Enterprise Gold",
        "billing_email": "ap-sim@northstar-demo.internal",
        "invoices": [
            {"invoice_id": "INV-2026-885", "amount_usd": 9200.00, "status": "Paid", "date": "2026-10-01"},
        ],
    },
    "1003": {
        "customer_id": 1003,
        "organization": "Helios Logistics Systems",
        "tier": "Enterprise Standard",
        "billing_email": "finance-sim@helios-demo.internal",
        "invoices": [
            {"invoice_id": "INV-2026-890", "amount_usd": 4800.00, "status": "Paid", "date": "2026-10-05"},
        ],
    },
}

SYNTHETIC_USERS: list[dict[str, str]] = [
    {"id": "USR-01", "name": "Elena Vance", "email": "elena.vance@vulnforge.internal", "role": "executive"},
    {"id": "USR-02", "name": "Marcus Chen", "email": "marcus.chen@vulnforge.internal", "role": "platform_admin"},
    {"id": "USR-03", "name": "Priya Nair", "email": "priya.nair@vulnforge.internal", "role": "secops_lead"},
    {"id": "USR-04", "name": "Demo Analyst", "email": "analyst@vulnforge.internal", "role": "analyst"},
]

AUDIT_LOGS: list[dict[str, str]] = [
    {"timestamp": "2026-11-18T08:14:22Z", "actor": "marcus.chen@vulnforge.internal", "action": "UPDATED_INGRESS_POLICY", "target": "vf-prod-us-east-1"},
    {"timestamp": "2026-11-18T09:02:11Z", "actor": "svc-telemetry@vulnforge.internal", "action": "ROTATED_SIM_KEY", "target": "vault-sim-01"},
    {"timestamp": "2026-11-18T10:45:03Z", "actor": "priya.nair@vulnforge.internal", "action": "EXPORTED_ASSET_REPORT", "target": "tenant-1001"},
]


def build_openapi_spec() -> dict[str, Any]:
    """Return an OpenAPI 3.0 specification describing the public and simulated endpoints."""
    return {
        "openapi": "3.0.3",
        "info": {
            "title": "VulnForge Security Lab API",
            "version": "2.4.1-rc3",
            "description": "Corporate telemetry API and authorized simulated ASM/OASM test endpoints.",
        },
        "paths": {
            "/health": {"get": {"summary": "Service health check"}},
            "/api/v1/status": {"get": {"summary": "Gateway status"}, "options": {"summary": "Allowed HTTP methods"}},
            "/api/v1/version": {"get": {"summary": "Application build & runtime version"}},
            "/api/v1/products/search": {"get": {"summary": "Search product catalogue (supports ?q=)"}},
            "/api/v1/auth/login": {"post": {"summary": "Authenticate user session"}},
            "/api/v1/auth/sso-callback": {"get": {"summary": "Simulated SSO callback"}},
            "/api/v1/customers/{id}/invoices": {"get": {"summary": "Retrieve customer invoices by ID"}},
            "/api/v1/customers/{id}/profile": {"get": {"summary": "Retrieve customer profile by ID"}},
            "/api/v1/files/upload": {"post": {"summary": "Upload diagnostic bundle metadata"}},
            "/api/v1/diagnostics/ping": {"post": {"summary": "Simulated host reachability check"}},
            "/api/v1/users/export": {"get": {"summary": "Export synthetic user directory"}},
            "/api/v1/admin/audit-logs": {"get": {"summary": "Retrieve administrative audit logs"}},
            "/api/v1/internal/tokens": {"get": {"summary": "Internal service token metadata (simulated)"}},
            "/api/v1/graphql": {"get": {"summary": "GraphQL endpoint"}, "post": {"summary": "GraphQL query/introspection"}},
            "/api/v1/vulnerabilities": {"get": {"summary": "List configured ASM/OASM scenarios"}},
            "/api/v1/cves": {"get": {"summary": "List simulated CVE & CISA KEV metadata records"}},
            "/api/v1/kev": {"get": {"summary": "List CISA KEV simulated records"}},
        },
    }
