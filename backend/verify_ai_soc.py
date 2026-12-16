
import os
import sqlite3
from pathlib import Path

DB = Path(os.environ.get("AI_SOC_HOME", Path.home() / "ai-soc-project")) / "logs" / "alerts.db"

with sqlite3.connect(DB) as conn:

    print("\n=== 1. LATEST SNORT ALERTS ===")

    alerts = conn.execute("""
        SELECT id, sid, source, destination, created_at
        FROM alerts
        WHERE sid = '10000011'
        ORDER BY id DESC
        LIMIT 5
    """).fetchall()

    for row in alerts:
        print(row)

    print("\n=== 2. LATEST APPLICATION EVIDENCE ===")

    evidence = conn.execute("""
        SELECT
            id,
            event_timestamp,
            source_ip,
            source_port,
            http_status,
            observed_outcome,
            received_at
        FROM application_evidence
        WHERE event_type = 'authorization_test'
        ORDER BY id DESC
        LIMIT 5
    """).fetchall()

    for row in evidence:
        print(row)

    print("\n=== 3. LATEST AI INVESTIGATIONS ===")

    reports = conn.execute("""
        SELECT
            id,
            alert_id,
            severity,
            observed_outcome,
            correlation_status,
            evidence_id,
            created_at
        FROM ai_reports
        ORDER BY id DESC
        LIMIT 5
    """).fetchall()

    for row in reports:
        print(row)

    print("\n=== 4. WORKER QUEUE ===")

    groups = conn.execute("""
        SELECT analysis_status, COUNT(*)
        FROM alert_groups
        GROUP BY analysis_status
    """).fetchall()

    for row in groups:
        print(row)

print("\nAI-SOC DATABASE VERIFICATION COMPLETE")
