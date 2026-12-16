import os
import sqlite3
import json
from pathlib import Path

DB_PATH = Path(os.environ.get("AI_SOC_HOME", Path.home() / "ai-soc-project")) / "logs" / "alerts.db"


def initialize_reports_table():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS ai_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL,
                model TEXT NOT NULL,
                classification TEXT,
                severity TEXT,
                compromise_confirmed INTEGER,
                explanation TEXT,
                possible_false_positive TEXT,
                recommended_action TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (alert_id) REFERENCES alerts(id)
            )
        """)


def save_report(alert_id, model, report):
    """Save a complete AI-SOC investigation report."""

    mitre = report.get("mitre_attack") or {}

    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        cursor = conn.execute("""
            INSERT INTO ai_reports (
                alert_id,
                model,
                classification,
                severity,
                compromise_confirmed,
                explanation,
                possible_false_positive,
                recommended_action,
                mitre_technique_id,
                mitre_tactic,
                mitre_attack_json,
                ai_original_severity,
                severity_reason,
                severity_source,
                observed_outcome,
                evidence_assessment,
                evidence_supplied,
                correlation_status,
                evidence_id,
                correlation_method,
                clock_offset_detected,
                ai_original_explanation
            )
            VALUES (
                ?, ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?, ?, ?, ?,
                ?, ?, ?, ?, ?
            )
        """, (
            alert_id,
            model,
            report["classification"],
            report["severity"],
            int(report["compromise_confirmed"]),
            report["explanation"],
            report["possible_false_positive"],
            report["recommended_action"],
            mitre.get("technique_id"),
            mitre.get("tactic"),
            json.dumps(mitre) if mitre else None,
            report.get("ai_original_severity"),
            report.get("severity_reason"),
            report.get("severity_source"),
            report.get("observed_outcome", "unknown"),
            report.get("evidence_assessment"),
            int(bool(report.get("evidence_supplied", False))),
            report.get("correlation_status", "no_evidence"),
            report.get("evidence_id"),
            report.get("correlation_method"),
            int(bool(report.get("clock_offset_detected", False))),
            report.get("ai_original_explanation")
        ))

        return cursor.lastrowid

if __name__ == "__main__":
    initialize_reports_table()
    print("[+] AI reports table initialized.")
