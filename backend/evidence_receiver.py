import os
import json
import hmac
import sqlite3
import ipaddress
from pathlib import Path
from datetime import datetime
from flask import Flask, request, jsonify

app = Flask(__name__)

DB_PATH = Path(os.environ.get("AI_SOC_HOME", Path.home() / "ai-soc-project")) / "logs" / "alerts.db"

EXPECTED_SOURCE = "192.168.50.20"
MAX_BODY_SIZE = 8192

app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_SIZE

API_KEY = os.environ.get("AI_SOC_EVIDENCE_KEY")

if not API_KEY:
    raise RuntimeError("AI_SOC_EVIDENCE_KEY is not configured")


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "running"})


@app.route("/evidence", methods=["POST"])
def receive_evidence():

    if request.remote_addr != EXPECTED_SOURCE:
        return jsonify({"error": "Source not allowed"}), 403

    supplied_key = request.headers.get("X-Evidence-Key", "")

    if not hmac.compare_digest(supplied_key, API_KEY):
        return jsonify({"error": "Unauthorized"}), 401

    event = request.get_json(silent=True)

    if not isinstance(event, dict):
        return jsonify({"error": "Invalid JSON"}), 400

    required = {
        "event_id",
        "timestamp",
        "event_type",
        "source_ip",
        "source_port",
        "authenticated_user",
        "authenticated_role",
        "endpoint",
        "http_status",
        "admin_setting_modified",
        "observed_outcome"
    }

    if not required.issubset(event):
        return jsonify({"error": "Missing required fields"}), 400

    if event["event_type"] != "authorization_test":
        return jsonify({"error": "Unsupported event type"}), 400

    try:
        datetime.fromisoformat(event["timestamp"])

        ipaddress.ip_address(event["source_ip"])

        source_port = int(event["source_port"])
        http_status = int(event["http_status"])

        if not (0 <= source_port <= 65535):
            raise ValueError("Invalid source port")

        if not (100 <= http_status <= 599):
            raise ValueError("Invalid HTTP status")

    except (ValueError, TypeError):
        return jsonify({"error": "Invalid event values"}), 400

    with sqlite3.connect(DB_PATH, timeout=30) as conn:
        cursor = conn.execute("""
            INSERT OR IGNORE INTO application_evidence (
                event_id,
                event_timestamp,
                event_type,
                source_ip,
                source_port,
                authenticated_user,
                authenticated_role,
                endpoint,
                http_status,
                admin_setting_modified,
                observed_outcome,
                raw_event_json
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event["event_id"],
            event["timestamp"],
            event["event_type"],
            event["source_ip"],
            source_port,
            event["authenticated_user"],
            event["authenticated_role"],
            event["endpoint"],
            http_status,
            int(bool(event["admin_setting_modified"])),
            event["observed_outcome"],
            json.dumps(event)
        ))

        inserted = cursor.rowcount == 1

    return jsonify({
        "status": "stored" if inserted else "duplicate",
        "event_id": event["event_id"]
    }), 201 if inserted else 200


if __name__ == "__main__":
    app.run(
        host="192.168.50.10",
        port=5050,
        debug=False
    )
