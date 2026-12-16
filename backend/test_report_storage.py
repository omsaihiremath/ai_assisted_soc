import sqlite3

from report_database import save_report, DB_PATH


ALERT_ID = 2556

report = {
    "classification": "Authorization Violation",
    "severity": "High",
    "compromise_confirmed": False,
    "explanation": (
        "The laboratory application reported that an authenticated "
        "student performed an administrator-only action. "
        "The associated Snort alert has a candidate evidence match."
    ),
    "possible_false_positive": (
        "Correlation requires analyst verification."
    ),
    "recommended_action": (
        "Review authorization controls and correlated evidence."
    ),
    "ai_original_severity": "Low",
    "severity_reason": (
        "Authenticated administrative action attempt."
    ),
    "severity_source": "AI-SOC deterministic triage rules",
    "observed_outcome": (
        "unauthorized_application_action_succeeded"
    ),
    "evidence_assessment": (
        "The laboratory application reported a fictional "
        "administrator-only setting change."
    ),
    "evidence_supplied": True,
    "correlation_status": "candidate_match",
    "evidence_id": 1613,
    "correlation_method": "source_port_and_receive_time",
    "clock_offset_detected": True,
    "ai_original_explanation": (
        "Original AI explanation retained for comparison."
    ),
}

print("=== REPORT STORAGE TEST ===")

report_id = save_report(
    ALERT_ID,
    "storage-validation",
    report
)

with sqlite3.connect(DB_PATH) as db:
    row = db.execute("""
        SELECT
            alert_id,
            severity,
            observed_outcome,
            correlation_status,
            evidence_id,
            correlation_method,
            clock_offset_detected,
            ai_original_explanation
        FROM ai_reports
        WHERE id = ?
    """, (report_id,)).fetchone()

assert row is not None
assert row[0] == ALERT_ID
assert row[1] == "High"
assert row[2] == "unauthorized_application_action_succeeded"
assert row[3] == "candidate_match"
assert row[4] == 1613
assert row[5] == "source_port_and_receive_time"
assert row[6] == 1

print("Report ID:", report_id)
print("Stored values:", row)

print("\nCORRELATION REPORT STORAGE TEST PASSED")
