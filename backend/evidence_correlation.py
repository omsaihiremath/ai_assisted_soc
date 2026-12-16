"""
AI-SOC Application Evidence Correlation Engine

Correlates Snort IDS alerts with application-generated evidence.

Supported laboratory scenario:
    SID 10000011 - Authenticated unauthorized admin action

Correlation checks:
    - Snort signature
    - Source IP address
    - Source TCP port
    - Destination IP address
    - Application endpoint
    - Application event timestamp
    - Ubuntu evidence reception timestamp

The receiver timestamp is used to account for limited clock
differences between the Windows Mini PC and Ubuntu.

A correlation is not proof of operating-system compromise.
"""

import os
import sqlite3
import ipaddress

from pathlib import Path
from datetime import datetime, timezone, timedelta
from zoneinfo import ZoneInfo


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

DB_PATH = Path(os.environ.get("AI_SOC_HOME", Path.home() / "ai-soc-project")) / "logs" / "alerts.db"

AUTHORIZATION_SID = "10000011"

EXPECTED_DESTINATION = "192.168.50.20"

EXPECTED_ENDPOINT = (
    "/authorization/admin/vulnerable/action"
)

LAB_TIMEZONE = ZoneInfo("America/Los_Angeles")

# Maximum permitted application clock discrepancy.
MAX_CLOCK_OFFSET_SECONDS = 300

# Maximum time between Snort detection and evidence reception.
MAX_RECEIVE_DELAY_SECONDS = 30

# Direct timestamp matching tolerance.
TIME_WINDOW = timedelta(seconds=60)


# --------------------------------------------------
# TIMESTAMP FUNCTIONS
# --------------------------------------------------

def parse_alert_time(value):
    """
    Convert a Snort local timestamp into UTC.

    Example:
        11/30-18:07:37.000000

    Snort timestamps do not contain a year or timezone.
    This laboratory currently uses the year 2026.
    """

    text = str(value).strip()

    local_time = datetime.strptime(
        "2026/" + text,
        "%Y/%m/%d-%H:%M:%S.%f"
    )

    local_time = local_time.replace(
        tzinfo=LAB_TIMEZONE
    )

    return local_time.astimezone(timezone.utc)


def parse_evidence_time(value):
    """
    Convert an ISO-8601 application timestamp to UTC.
    """

    event_time = datetime.fromisoformat(
        str(value).replace("Z", "+00:00")
    )

    if event_time.tzinfo is None:
        raise ValueError(
            "Evidence timestamp must include a timezone"
        )

    return event_time.astimezone(timezone.utc)


def parse_received_time(value):
    """
    Parse SQLite CURRENT_TIMESTAMP as UTC.
    """

    received_time = datetime.strptime(
        str(value),
        "%Y-%m-%d %H:%M:%S"
    )

    return received_time.replace(
        tzinfo=timezone.utc
    )


# --------------------------------------------------
# NETWORK FUNCTIONS
# --------------------------------------------------

def parse_endpoint(value):
    """
    Extract IPv4 address and TCP port from an endpoint.

    Example:
        192.168.50.30:26506
    """

    address, port = str(value).rsplit(":", 1)

    ip = str(ipaddress.ip_address(address))
    port = int(port)

    if not 0 <= port <= 65535:
        raise ValueError("Invalid TCP port")

    return ip, port


# --------------------------------------------------
# CORRELATION ENGINE
# --------------------------------------------------

def correlate_alert(alert_id):
    """
    Find application evidence corresponding to a Snort alert.

    Returns:
        correlated
        ambiguous_match
        no_verified_match
        unsupported_signature
        alert_not_found
        unexpected_destination
    """

    with sqlite3.connect(DB_PATH) as db:

        db.row_factory = sqlite3.Row

        alert = db.execute(
            """
            SELECT *
            FROM alerts
            WHERE id = ?
            """,
            (alert_id,)
        ).fetchone()

        if alert is None:
            return {
                "status": "alert_not_found",
                "alert_id": alert_id
            }

        if str(alert["sid"]) != AUTHORIZATION_SID:
            return {
                "status": "unsupported_signature",
                "alert_id": alert_id
            }

        try:
            source_ip, source_port = parse_endpoint(
                alert["source"]
            )

            destination_ip, destination_port = parse_endpoint(
                alert["destination"]
            )

            alert_time = parse_alert_time(
                alert["timestamp"]
            )

        except (ValueError, TypeError):
            return {
                "status": "invalid_alert_data",
                "alert_id": alert_id
            }

        if (
            destination_ip != EXPECTED_DESTINATION
            or destination_port != 8080
        ):
            return {
                "status": "unexpected_destination",
                "alert_id": alert_id
            }

        evidence_rows = db.execute(
            """
            SELECT *
            FROM application_evidence
            WHERE event_type = 'authorization_test'
              AND source_ip = ?
              AND source_port = ?
              AND endpoint = ?
            ORDER BY id DESC
            """,
            (
                source_ip,
                source_port,
                EXPECTED_ENDPOINT
            )
        ).fetchall()

    matches = []

    for evidence in evidence_rows:

        try:
            event_time = parse_evidence_time(
                evidence["event_timestamp"]
            )

            received_time = parse_received_time(
                evidence["received_at"]
            )

            # Compare the Windows application timestamp
            # with the Snort detection timestamp.
            event_difference = abs(
                (event_time - alert_time).total_seconds()
            )

            # Compare Ubuntu's evidence reception time
            # with the Snort detection timestamp.
            receive_delay = (
                received_time - alert_time
            ).total_seconds()

            # Direct event-time correlation.
            direct_match = (
                event_difference <= TIME_WINDOW.total_seconds()
            )

            # Secondary correlation for clock differences.
            reception_match = (
                0 <= receive_delay <= MAX_RECEIVE_DELAY_SECONDS
                and event_difference <= MAX_CLOCK_OFFSET_SECONDS
            )

            if not direct_match and not reception_match:
                continue

            # Validate application outcome consistency.
            status = evidence["http_status"]

            setting_modified = bool(
                evidence["admin_setting_modified"]
            )

            outcome = evidence["observed_outcome"]

            if (
                status == 200
                and setting_modified
                and outcome == (
                    "unauthorized_application_action_succeeded"
                )
            ):
                evidence_valid = True

            else:
                evidence_valid = False

            if not evidence_valid:
                continue

            correlation_method = (
                "direct_event_timestamp"
                if direct_match
                else "source_port_and_receive_time"
            )

            matches.append({
                "evidence_id": evidence["id"],
                "event_id": evidence["event_id"],
                "event_type": evidence["event_type"],
                "authenticated_role": evidence["authenticated_role"],
                "http_status": status,
                "observed_outcome": outcome,
                "admin_setting_modified": setting_modified,
                "time_difference_seconds": round(
                    event_difference, 3
                ),
                "receive_delay_seconds": round(
                    receive_delay, 3
                ),
                "correlation_method": correlation_method,
                "clock_offset_detected": (
                    event_difference > 60
                )
            })

        except (ValueError, TypeError):
            continue

    # --------------------------------------------------
    # EVALUATE MATCHES
    # --------------------------------------------------

    if not matches:
        return {
            "status": "no_verified_match",
            "alert_id": alert_id
        }

    # Prefer direct timestamp matches.
    matches.sort(
        key=lambda item: (
            item["correlation_method"]
            != "direct_event_timestamp",
            abs(item["receive_delay_seconds"])
        )
    )

    # Do not automatically select one of several matches.
    if len(matches) > 1:
        return {
            "status": "ambiguous_match",
            "alert_id": alert_id,
            "candidate_count": len(matches),
            "candidate_evidence_ids": [
                item["evidence_id"]
                for item in matches
            ]
        }

    return {
        "status": "correlated",
        "alert_id": alert_id,
        "sid": AUTHORIZATION_SID,
        "source_ip": source_ip,
        "source_port": source_port,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
        "evidence": matches[0]
    }


# --------------------------------------------------
# MAIN
# --------------------------------------------------

if __name__ == "__main__":
    print(
        "AI-SOC Evidence Correlation Module Ready"
    )
