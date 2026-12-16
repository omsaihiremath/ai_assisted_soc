import os
import sqlite3
import time
import json
import signal
from pathlib import Path

from ai_analyzer import analyze_alert, MODEL
from evidence_correlation import correlate_alert
from report_database import initialize_reports_table, save_report


DB_PATH = Path(os.environ.get("AI_SOC_HOME", Path.home() / "ai-soc-project")) / "logs" / "alerts.db"

POLL_INTERVAL = 5
MAX_ATTEMPTS = 3
STALE_TIMEOUT = 600

running = True


def stop_worker(signum, frame):
    global running
    running = False
    print("\n[*] Shutdown requested. Finishing current operation...")


def initialize_worker():
    """Prepare database and recover interrupted jobs."""

    initialize_reports_table()

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE INDEX IF NOT EXISTS idx_groups_status
            ON alert_groups(analysis_status)
        """)

        columns = {
            row[1]
            for row in conn.execute(
                "PRAGMA table_info(alert_groups)"
            )
        }

        if "processing_started_at" not in columns:
            conn.execute("""
                ALTER TABLE alert_groups
                ADD COLUMN processing_started_at REAL
            """)

    recover_stale_jobs()


def recover_stale_jobs():
    """Recover interrupted jobs older than STALE_TIMEOUT."""

    cutoff = time.time() - STALE_TIMEOUT

    with sqlite3.connect(DB_PATH) as conn:
        rows = conn.execute("""
            SELECT id, analysis_attempts
            FROM alert_groups
            WHERE analysis_status = 'processing'
              AND processing_started_at IS NOT NULL
              AND processing_started_at < ?
        """, (cutoff,)).fetchall()

        for group_id, attempts in rows:
            new_status = (
                "failed" if attempts >= MAX_ATTEMPTS
                else "pending"
            )

            conn.execute("""
                UPDATE alert_groups
                SET analysis_status = ?,
                    processing_started_at = NULL,
                    last_error = 'Recovered interrupted AI job'
                WHERE id = ?
            """, (new_status, group_id))

        if rows:
            print(f"[*] Recovered {len(rows)} stale jobs.")


def claim_pending_group():
    """Atomically claim one pending group."""

    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        conn.row_factory = sqlite3.Row

        conn.execute("BEGIN IMMEDIATE")

        row = conn.execute("""
            SELECT
                g.id AS group_id,
                g.representative_alert_id,
                g.analysis_attempts,
                a.*
            FROM alert_groups AS g
            JOIN alerts AS a
                ON g.representative_alert_id = a.id
            WHERE g.analysis_status = 'pending'
              AND COALESCE(g.analysis_attempts, 0) < ?
	      AND (
                  CAST(a.sid AS TEXT) != '10000011'
                  OR (
                      a.created_at IS NOT NULL
                      AND datetime(a.created_at) <= 
  datetime('now', '-15 seconds')
                  )
              )            
            ORDER BY g.id ASC
            LIMIT 1
        """, (MAX_ATTEMPTS,)).fetchone()

        if row is None:
            return None

        group = dict(row)

        conn.execute("""
            UPDATE alert_groups
            SET analysis_status = 'processing',
                analysis_attempts =
                    COALESCE(analysis_attempts, 0) + 1,
                processing_started_at = ?
            WHERE id = ?
        """, (time.time(), group["group_id"]))

        return group


def update_group(group_id, status, duration=None, error=None):
    """Save the final processing result."""

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            UPDATE alert_groups
            SET analysis_status = ?,
                analysis_duration = ?,
                last_error = ?,
                analyzed_at = CASE
                    WHEN ? = 'completed'
                    THEN CURRENT_TIMESTAMP
                    ELSE analyzed_at
                END,
                processing_started_at = NULL
            WHERE id = ?
        """, (
            status,
            duration,
            error,
            status,
            group_id
        ))


def process_group(group):
    """Analyze one alert group and record processing time."""

    group_id = group["group_id"]

    alert = {
        key: group[key]
        for key in (
            "id",
            "timestamp",
            "gid",
            "sid",
            "rev",
            "message",
            "priority",
            "protocol",
            "source",
            "destination",
            "created_at"
        )
    }

    print(f"\n[*] Processing alert group {group_id}")

    start = time.perf_counter()

    try:
        correlation = correlate_alert(alert["id"])

        evidence = None

        if correlation.get("status") == "correlated":
            matched = correlation["evidence"]

            evidence = {
                "event_type": matched["event_type"],
                "authenticated_role": matched["authenticated_role"], 
	        "http_status": matched["http_status"],
                "admin_setting_modified": matched["admin_setting_modified"],
                "observed_outcome": matched["observed_outcome"],
                "correlation_status": "candidate_match",
                "evidence_id": matched["evidence_id"],
                "correlation_method": matched["correlation_method"],
                "clock_offset_detected": matched["clock_offset_detected"],
            }

            print(
                f"[+] Candidate evidence match: "
                f"alert {alert['id']} -> evidence {matched['evidence_id']}",
                flush=True
            )

        else:
            print(
                f"[*] No correlated evidence for alert {alert['id']}: "
                f"{correlation.get('status')}",
                flush=True
            )

        report = analyze_alert(alert, evidence=evidence)

        duration = time.perf_counter() - start

        report_id = save_report(
            alert["id"],
            MODEL,
            report
        )

        update_group(
            group_id,
            "completed",
            duration=duration
        )

        print(f"[+] Group {group_id} analyzed successfully")
        print(f"[+] AI report saved with ID: {report_id}")
        print(f"[+] Analysis duration: {duration:.2f} seconds")

        print(json.dumps(report, indent=2))

    except Exception as error:
        duration = time.perf_counter() - start

        with sqlite3.connect(DB_PATH) as conn:
            attempts = conn.execute("""
                SELECT analysis_attempts
                FROM alert_groups
                WHERE id = ?
            """, (group_id,)).fetchone()[0]

        status = (
            "failed" if attempts >= MAX_ATTEMPTS
            else "pending"
        )

        update_group(
            group_id,
            status,
            duration=duration,
            error=str(error)
        )

        print(f"[!] Group {group_id} failed: {error}")
        print(f"[!] Analysis duration: {duration:.2f} seconds")


def main():
    initialize_worker()

    signal.signal(signal.SIGINT, stop_worker)
    signal.signal(signal.SIGTERM, stop_worker)

    print("[*] AI-SOC Worker Started")
    print(f"[*] Model: {MODEL}")
    print("[*] Automatic analysis enabled")

    while running:
        recover_stale_jobs()

        group = claim_pending_group()

        if group:
            process_group(group)
        else:
            time.sleep(POLL_INTERVAL)

    print("[*] AI Worker Stopped")


if __name__ == "__main__":
    main()
