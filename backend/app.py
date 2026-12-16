import os
from flask import Flask, jsonify
import sqlite3
from pathlib import Path
from ai_analyzer import get_alert as get_alert_from_db, analyze_alert, MODEL
from report_database import initialize_reports_table, save_report

app = Flask(__name__)

DB_PATH = Path(os.environ.get("AI_SOC_HOME", Path.home() / "ai-soc-project")) / "logs" / "alerts.db"


def query_database(query, params=()):
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        cursor = conn.execute(query, params)
        return [dict(row) for row in cursor.fetchall()]


@app.route("/")
def home():
    return jsonify({
        "application": "AI-SOC Security Monitoring System",
        "status": "running",
        "version": "0.1"
    })


@app.route("/api/alerts", methods=["GET"])
def get_alerts():
    alerts = query_database("""
        SELECT *
        FROM alerts
        ORDER BY id DESC
        LIMIT 100
    """)

    return jsonify({
        "total_returned": len(alerts),
        "alerts": alerts
    })


@app.route("/api/alerts/<int:alert_id>", methods=["GET"])
def get_alert(alert_id):
    alerts = query_database(
        "SELECT * FROM alerts WHERE id = ?",
        (alert_id,)
    )

    if not alerts:
        return jsonify({"error": "Alert not found"}), 404

    return jsonify(alerts[0])


@app.route("/api/stats", methods=["GET"])
def get_stats():
    stats = query_database("""
        SELECT
            COUNT(*) AS total_alerts,
            COUNT(DISTINCT sid) AS unique_signatures
        FROM alerts
    """)

    return jsonify(stats[0])
@app.route("/api/analyze/<int:alert_id>", methods=["POST"])
def analyze_security_alert(alert_id):

    alert = get_alert_from_db(alert_id)

    if alert is None:
        return jsonify({
            "error": "Alert not found"
        }), 404

    try:
        report = analyze_alert(alert)

        initialize_reports_table()

        report_id = save_report(
            alert_id,
            MODEL,
            report
        )

        return jsonify({
            "status": "success",
            "alert_id": alert_id,
            "report_id": report_id,
            "model": MODEL,
            "analysis": report
        }), 201

    except Exception:
        app.logger.exception("AI analysis failed")

        return jsonify({
            "error": "AI analysis failed"
        }), 503

@app.route("/api/reports", methods=["GET"])
def get_reports():

    reports = query_database("""
        SELECT *
        FROM ai_reports
        ORDER BY id DESC
        LIMIT 100
    """)

    return jsonify({
        "total_returned": len(reports),
        "reports": reports
    })

if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False
    )

