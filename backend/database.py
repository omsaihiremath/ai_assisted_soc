import os
import sqlite3
from pathlib import Path

DB_PATH = Path(os.environ.get("AI_SOC_HOME", Path.home() / "ai-soc-project")) / "logs" / "alerts.db"


def initialize_database():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                gid TEXT,
                sid TEXT,
                rev TEXT,
                message TEXT,
                priority INTEGER,
                protocol TEXT,
                source TEXT,
                destination TEXT,
                created_at DATETIME DEFAULT CURRENT_TIMESTAMP
            )
        """)


def save_alert(alert):
    """Save a Snort alert and return its database ID."""

    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.execute("""
            INSERT INTO alerts (
                timestamp, gid, sid, rev, message,
                priority, protocol, source, destination
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            alert["timestamp"],
            alert["gid"],
            alert["sid"],
            alert["rev"],
            alert["message"],
            int(alert["priority"]),
            alert["protocol"],
            alert["source"],
            alert["destination"]
        ))

        return cursor.lastrowid

if __name__ == "__main__":
    initialize_database()
    print(f"Database initialized: {DB_PATH}")
