"""SQLite-backed CVE, CWE, and CISA KEV vulnerability metadata store."""

from __future__ import annotations

from contextlib import contextmanager
import json
import os
import sqlite3
from pathlib import Path
from typing import Any, Iterator


DEFAULT_SEED_PATH = Path(__file__).resolve().parent.parent / "db" / "cve_kev_metadata.json"
DEFAULT_DB_PATH = Path("/tmp/vulnforge_metadata.db")


class VulnerabilityMetadataStore:
    """Manages SQLite storage and queries for simulated CVE/KEV records."""

    def __init__(self, db_path: str | Path | None = None, seed_path: str | Path | None = None) -> None:
        env_db = os.environ.get("METADATA_DB_PATH")
        env_seed = os.environ.get("CVE_DB_SEED_PATH")
        self.db_path = Path(db_path or env_db or DEFAULT_DB_PATH)
        self.seed_path = Path(seed_path or env_seed or DEFAULT_SEED_PATH)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()
        self.seed_from_json()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS cve_records (
                    cve_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    cvss_score REAL NOT NULL,
                    cvss_severity TEXT NOT NULL,
                    cwe TEXT NOT NULL,
                    affected_product TEXT NOT NULL,
                    affected_version TEXT NOT NULL,
                    published_date TEXT NOT NULL,
                    kev_status INTEGER NOT NULL,
                    kev_date_added TEXT,
                    description TEXT NOT NULL,
                    affected_endpoint TEXT NOT NULL,
                    detection_evidence TEXT NOT NULL,
                    remediation_recommendation TEXT NOT NULL,
                    scenario_id TEXT NOT NULL,
                    simulated INTEGER NOT NULL DEFAULT 1,
                    simulation_notice TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS metadata_info (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                )
                """
            )

    def seed_from_json(self) -> int:
        """Load or refresh CVE/KEV records from db/cve_kev_metadata.json."""
        with self.seed_path.open("r", encoding="utf-8") as fh:
            payload = json.load(fh)
        records = payload.get("records", [])
        with self._connect() as conn:
            conn.execute(
                "INSERT OR REPLACE INTO metadata_info (key, value) VALUES (?, ?)",
                ("metadata_version", str(payload.get("metadata_version", "1.0.0"))),
            )
            conn.execute(
                "INSERT OR REPLACE INTO metadata_info (key, value) VALUES (?, ?)",
                ("simulation_disclaimer", str(payload.get("simulation_disclaimer", ""))),
            )
            conn.execute("DELETE FROM cve_records")
            for rec in records:
                conn.execute(
                    """
                    INSERT INTO cve_records (
                        cve_id, title, cvss_score, cvss_severity, cwe,
                        affected_product, affected_version, published_date,
                        kev_status, kev_date_added, description, affected_endpoint,
                        detection_evidence, remediation_recommendation, scenario_id,
                        simulated, simulation_notice
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        rec["cve_id"],
                        rec["title"],
                        float(rec["cvss_score"]),
                        rec["cvss_severity"],
                        rec["cwe"],
                        rec["affected_product"],
                        rec["affected_version"],
                        rec["published_date"],
                        1 if rec.get("kev_status") else 0,
                        rec.get("kev_date_added"),
                        rec["description"],
                        rec["affected_endpoint"],
                        rec["detection_evidence"],
                        rec["remediation_recommendation"],
                        rec["scenario_id"],
                        1 if rec.get("simulated", True) else 0,
                        rec["simulation_notice"],
                    ),
                )
        return len(records)

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["kev_status"] = bool(item["kev_status"])
        item["kev_label"] = "CISA KEV" if item["kev_status"] else "Not Listed"
        item["simulated"] = bool(item["simulated"])
        return item

    def list_cves(
        self,
        severity: str | None = None,
        kev_only: bool = False,
        scenario_id: str | None = None,
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM cve_records WHERE 1=1"
        params: list[Any] = []
        if severity:
            query += " AND LOWER(cvss_severity) = LOWER(?)"
            params.append(severity)
        if kev_only:
            query += " AND kev_status = 1"
        if scenario_id:
            query += " AND UPPER(scenario_id) = UPPER(?)"
            params.append(scenario_id)
        query += " ORDER BY cvss_score DESC, cve_id ASC"
        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def get_cve(self, cve_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM cve_records WHERE UPPER(cve_id) = UPPER(?)",
                (cve_id,),
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def get_disclaimer(self) -> str:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT value FROM metadata_info WHERE key = 'simulation_disclaimer'"
            ).fetchone()
        return str(row["value"]) if row else ""

    def stats(self) -> dict[str, Any]:
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) AS c FROM cve_records").fetchone()["c"]
            kev_count = conn.execute("SELECT COUNT(*) AS c FROM cve_records WHERE kev_status = 1").fetchone()["c"]
            by_sev_rows = conn.execute(
                "SELECT cvss_severity, COUNT(*) AS c FROM cve_records GROUP BY cvss_severity"
            ).fetchall()
        by_severity = {r["cvss_severity"]: r["c"] for r in by_sev_rows}
        return {
            "total_cves": total,
            "kev_listed_cves": kev_count,
            "by_severity": by_severity,
            "simulated": True,
            "simulation_disclaimer": self.get_disclaimer(),
        }
