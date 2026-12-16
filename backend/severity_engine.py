"""Evidence-aware severity assessment for AI-SOC."""

SEVERITY_LEVELS = (
    "Informational",
    "Low",
    "Medium",
    "High",
    "Critical",
)

LAB_SIGNATURES = {
    "1000004": ("Informational", "Laboratory ICMP monitoring"),
    "1000005": ("Low", "Potential network reconnaissance"),
    "1000006": ("Informational", "General HTTP monitoring"),
    "1000007": ("Medium", "Encoded path-traversal attempt"),
    "1000008": ("Medium", "Repeated authentication failures"),
    "1000009": ("High", "SQL injection attempt"),
    "10000010": ("High", "Administrative endpoint access attempt"),
    "10000011": ("High", "Authenticated administrative action attempt"),
}


def assess_severity(alert, evidence=None):
    """Return a conservative, explainable triage assessment."""

    sid = str(alert.get("sid", ""))

    severity, reason = LAB_SIGNATURES.get(
        sid,
        ("Low", "Unclassified security detection requiring review")
    )

    outcome = "unknown"

    if isinstance(evidence, dict):
        status = evidence.get("http_status")

        if status == 403:
            outcome = "blocked"

        elif (
            evidence.get("event_type") == "authorization_test"
            and evidence.get("authenticated_role") == "student"
            and status == 200
            and evidence.get("admin_setting_modified") is True
        ):
            outcome = "unauthorized_application_action_succeeded"

        elif (
            status == 200
            and evidence.get("proof_file_accessed") is True
        ):
            outcome = "controlled_file_access"

    if outcome == "blocked":
        reason += ". Application evidence indicates the request was denied."

    elif outcome == "unauthorized_application_action_succeeded":
        reason += (
            ". Supplied application evidence indicates an "
            "unauthorized administrative action succeeded."
        )

    elif outcome == "controlled_file_access":
        reason += (
            ". Supplied evidence indicates the designated "
            "laboratory proof file was accessed."
        )

    return {
        "severity": severity,
        "reason": reason,
        "observed_outcome": outcome,
        "assessment_source": "AI-SOC deterministic triage rules",
        "evidence_supplied": isinstance(evidence, dict),
    }
