import os
import sqlite3
import time
from pathlib import Path

DB_PATH = Path(os.environ.get("AI_SOC_HOME", Path.home() / "ai-soc-project")) / "logs" / "alerts.db"

DEDUP_WINDOW = 60


def initialize_deduplication():
    """Initialize the alert grouping table."""

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alert_groups (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sid TEXT NOT NULL,
                source TEXT NOT NULL,
                destination TEXT NOT NULL,
                first_seen REAL NOT NULL,
                last_seen REAL NOT NULL,
                occurrence_count INTEGER DEFAULT 1,
                analysis_status TEXT DEFAULT 'pending',
                protocol TEXT
            )
        """)


def process_alert_group(alert, alert_id):
    """Group repeated alerts within a 60-second window."""

    current_time = time.time()

    sid = str(alert["sid"])
    protocol = alert["protocol"].upper()

    # Ignore changing source ports when grouping alerts.
    if sid == "10000011":
        source = alert["source"]
    else:
        source = alert["source"].rsplit(":", 1)[0]
    # Preserve the destination IP and port.
    destination = alert["destination"]

    with sqlite3.connect(DB_PATH) as conn:

        existing = conn.execute("""
            SELECT id, occurrence_count
            FROM alert_groups
            WHERE sid = ?
              AND source = ?
              AND destination = ?
              AND protocol = ?
              AND last_seen >= ?
            ORDER BY last_seen DESC
            LIMIT 1
        """, (
            sid,
            source,
            destination,
            protocol,
            current_time - DEDUP_WINDOW
        )).fetchone()

        if existing:
            group_id, count = existing

            conn.execute("""
                UPDATE alert_groups
                SET occurrence_count = ?,
                    last_seen = ?
                WHERE id = ?
            """, (
                count + 1,
                current_time,
                group_id
            ))

            return {
                "group_id": group_id,
                "is_new": False,
                "occurrence_count": count + 1
            }

        cursor = conn.execute("""
            INSERT INTO alert_groups (
                sid,
                source,
                destination,
                protocol,
                first_seen,
                last_seen,
                representative_alert_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            sid,
            source,
            destination,
            protocol,
            current_time,
            current_time,
            alert_id
        ))

        return {
            "group_id": cursor.lastrowid,
            "is_new": True,
            "occurrence_count": 1
        }


if __name__ == "__main__":
    initialize_deduplication()
    print("[+] Alert deduplication initialized.")
