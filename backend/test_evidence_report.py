from ai_analyzer import get_alert, analyze_alert
from evidence_correlation import correlate_alert

alert = get_alert(2556)
correlation = correlate_alert(2556)

assert alert is not None
assert correlation["status"] == "correlated"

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

print("Starting AI investigation...", flush=True)

report = analyze_alert(alert, evidence=evidence)

print("\n=== FINAL INVESTIGATION ===")
print("Severity:", report["severity"])
print("Outcome:", report["observed_outcome"])
print("Correlation:", report["correlation_status"])
print("Compromise:", report["compromise_confirmed"])
print("Explanation:", report["explanation"])

assert report["severity"] == "High"
assert report["observed_outcome"] == (
    "unauthorized_application_action_succeeded"
)
assert report["correlation_status"] == "candidate_match"
assert report["compromise_confirmed"] is False

print("\nEVIDENCE-AWARE REPORT VALIDATION PASSED")
