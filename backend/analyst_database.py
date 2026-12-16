import os
import sqlite3
from pathlib import Path

DB_PATH = Path(os.environ.get("AI_SOC_HOME", Path.home() / "ai-soc-project")) / "logs" / "alerts.db"

VALID_DECISIONS = {
    "True Positive",
    "False Positive",
    "Needs Investigation"
}

VALID_STATUSES = {
    "Open",
    "Investigating",
    "Escalated",
    "Resolved"
}


def initialize_analyst_tables():
    """Create analyst decision and audit-history tables."""

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS analyst_reviews (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_id INTEGER NOT NULL UNIQUE,
                analyst_name TEXT NOT NULL,
                decision TEXT NOT NULL,
                status TEXT NOT NULL,
                notes TEXT,
                updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (report_id) REFERENCES ai_reports(id)
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS analyst_review_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_id INTEGER NOT NULL,
                analyst_name TEXT NOT NULL,
                decision TEXT NOT NULL,
                status TEXT NOT NULL,
                notes TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (report_id) REFERENCES ai_reports(id)
            )
        """)


def save_analyst_review(
    report_id,
    analyst_name,
    decision,
    status,
    notes=""
):
    """Save the latest analyst decision and its audit history."""

    if decision not in VALID_DECISIONS:
        raise ValueError("Invalid analyst decision")

    if status not in VALID_STATUSES:
        raise ValueError("Invalid investigation status")

    analyst_name = analyst_name.strip()
    notes = notes.strip()

    if not analyst_name:
        raise ValueError("Analyst name is required")

    with sqlite3.connect(DB_PATH, timeout=30) as conn:

        conn.execute("BEGIN IMMEDIATE")

        report = conn.execute(
            "SELECT id FROM ai_reports WHERE id = ?",
            (report_id,)
        ).fetchone()

        if report is None:
            raise ValueError("AI report not found")

        conn.execute("""
            INSERT INTO analyst_reviews (
                report_id,
                analyst_name,
                decision,
                status,
                notes
            )
            VALUES (?, ?, ?, ?, ?)

            ON CONFLICT(report_id)
            DO UPDATE SET
                analyst_name = excluded.analyst_name,
                decision = excluded.decision,
                status = excluded.status,
                notes = excluded.notes,
                updated_at = CURRENT_TIMESTAMP
        """, (
            report_id,
            analyst_name,
            decision,
            status,
            notes
        ))

        conn.execute("""
            INSERT INTO analyst_review_history (
                report_id,
                analyst_name,
                decision,
                status,
                notes
            )
            VALUES (?, ?, ?, ?, ?)
        """, (
            report_id,
            analyst_name,
            decision,
            status,
            notes
        ))

    return True


if __name__ == "__main__":
    initialize_analyst_tables()
    print("ANALYST DATABASE INITIALIZED")
