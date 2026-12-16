"""Create the AI-SOC SQLite database from schema.sql.

Usage:
    python backend/init_db.py

The database goes to $AI_SOC_HOME/logs/alerts.db (default ~/ai-soc-project).
Safe to run more than once: every table and index uses IF NOT EXISTS.
"""
import os
import sqlite3
from pathlib import Path

SCHEMA = Path(__file__).resolve().parent / "schema.sql"
DB_PATH = Path(os.environ.get("AI_SOC_HOME", Path.home() / "ai-soc-project")) / "logs" / "alerts.db"


def initialize():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(DB_PATH) as conn:
        conn.executescript(SCHEMA.read_text(encoding="utf-8"))
    print(f"[+] Database ready: {DB_PATH}")


if __name__ == "__main__":
    initialize()
