import os
import sqlite3
import secrets
from pathlib import Path

from flask import (
    Flask, request, redirect, url_for,
    render_template_string, abort, session
)
from markupsafe import escape

from analyst_database import (
    initialize_analyst_tables,
    save_analyst_review,
    VALID_DECISIONS,
    VALID_STATUSES
)

DB_PATH = Path(os.environ.get("AI_SOC_HOME", Path.home() / "ai-soc-project")) / "logs" / "alerts.db"

app = Flask(__name__)
app.secret_key = os.environ.get("AI_SOC_FLASK_SECRET")

if not app.secret_key:
    raise RuntimeError(
        "Set AI_SOC_FLASK_SECRET before starting the analyst portal"
    )

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax"
)

initialize_analyst_tables()

PAGE = """
<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>AI-SOC Analyst Investigation Portal</title>
<style>
body {
    background:#101827;
    color:#e8eef7;
    font-family:Arial,sans-serif;
    max-width:1100px;
    margin:35px auto;
    padding:0 20px;
}
h1,h2 {color:#65d6ff}
a {color:#65d6ff}
.card {
    background:#1d293b;
    padding:22px;
    margin:18px 0;
    border-radius:12px;
}
table {width:100%;border-collapse:collapse}
th,td {padding:12px;text-align:left;border-bottom:1px solid #34445c}
input,select,textarea {
    padding:10px;
    margin:7px 0;
    background:#111827;
    color:white;
    border:1px solid #46566d;
    border-radius:5px;
}
textarea {width:95%;min-height:90px}
button {
    padding:11px 18px;
    background:#1674cc;
    color:white;
    border:0;
    border-radius:6px;
    cursor:pointer;
}
.badge {padding:6px 10px;border-radius:6px;background:#34445c}
</style>
</head>
<body>
<h1>AI-SOC Analyst Investigation Portal</h1>
<p>AI-assisted investigation with human analyst decisions</p>

{% if report %}
<div class="card">
<h2>Security Investigation — Report {{ report['id'] }}</h2>
<table>
<tr><th>Alert ID</th><td>{{ report['alert_id'] }}</td></tr>
<tr><th>Detection</th><td>{{ report['message'] }}</td></tr>
<tr><th>Source</th><td>{{ report['source'] }}</td></tr>
<tr><th>Destination</th><td>{{ report['destination'] }}</td></tr>
<tr><th>Final Severity</th><td>{{ report['severity'] }}</td></tr>
<tr><th>Original AI Severity</th><td>{{ report['ai_original_severity'] or 'Not available' }}</td></tr>
<tr><th>Severity Reason</th><td>{{ report['severity_reason'] or 'Not available' }}</td></tr>
<tr><th>MITRE Technique</th><td>{{ report['mitre_technique_id'] or 'Not assigned' }}</td></tr>
<tr><th>MITRE Tactic</th><td>{{ report['mitre_tactic'] or 'Not assigned' }}</td></tr>
<tr><th>Observed Outcome</th><td>{{ report['observed_outcome'] or 'Unknown' }}</td></tr>
<tr><th>Evidence Assessment</th><td>{{ report['evidence_assessment'] or 'No additional evidence' }}</td></tr>
<tr><th>Compromise Confirmed</th><td>{{ 'Yes' if report['compromise_confirmed'] else 'No' }}</td></tr>
</table>
</div>

<div class="card">
<h2>AI Investigation</h2>
<p><strong>Explanation:</strong> {{ report['explanation'] }}</p>
<p><strong>Possible False Positive:</strong> {{ report['possible_false_positive'] }}</p>
<p><strong>Recommended Action:</strong> {{ report['recommended_action'] }}</p>
</div>

<div class="card">
<h2>Analyst Decision</h2>
<form method="POST" action="{{ url_for('save_review', report_id=report['id']) }}">
<input type="hidden" name="csrf_token" value="{{ csrf_token }}">

<p>Analyst Name</p>
<input name="analyst_name" required maxlength="100"
       value="{{ review['analyst_name'] if review else '' }}">

<p>Decision</p>
<select name="decision">
{% for option in decisions %}
<option value="{{ option }}"
{% if review and review['decision'] == option %}selected{% endif %}>
{{ option }}
</option>
{% endfor %}
</select>

<p>Investigation Status</p>
<select name="status">
{% for option in statuses %}
<option value="{{ option }}"
{% if review and review['status'] == option %}selected{% endif %}>
{{ option }}
</option>
{% endfor %}
</select>

<p>Analyst Notes</p>
<textarea name="notes" maxlength="5000">{{ review['notes'] if review else '' }}</textarea>

<p><button type="submit">Save Analyst Decision</button></p>
</form>
</div>

{% else %}
<div class="card">
<h2>Recent AI Investigations</h2>
<table>
<tr>
<th>Report</th>
<th>Alert</th>
<th>Detection</th>
<th>Severity</th>
<th>Review Status</th>
</tr>
{% for item in reports %}
<tr>
<td><a href="{{ url_for('investigation', report_id=item['id']) }}">
{{ item['id'] }}</a></td>
<td>{{ item['alert_id'] }}</td>
<td>{{ item['message'] }}</td>
<td>{{ item['severity'] }}</td>
<td>{{ item['status'] or 'Not Reviewed' }}</td>
</tr>
{% endfor %}
</table>
</div>
{% endif %}

<p><a href="{{ url_for('index') }}">Back to Investigations</a></p>
</body>
</html>
"""


def query_one(sql, params=()):
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        row = conn.execute(sql, params).fetchone()
        return dict(row) if row else None


def query_all(sql, params=()):
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        return [
            dict(row)
            for row in conn.execute(sql, params).fetchall()
        ]


def csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(32)
    return session["csrf_token"]


@app.route("/")
def index():
    reports = query_all("""
        SELECT
            r.id,
            r.alert_id,
            r.severity,
            a.message,
            v.status
        FROM ai_reports AS r
        JOIN alerts AS a ON a.id = r.alert_id
        LEFT JOIN analyst_reviews AS v ON v.report_id = r.id
        ORDER BY r.id DESC
        LIMIT 100
    """)

    return render_template_string(
        PAGE,
        reports=reports,
        report=None
    )


@app.route("/investigation/<int:report_id>")
def investigation(report_id):
    report = query_one("""
        SELECT r.*, a.message, a.source, a.destination
        FROM ai_reports AS r
        JOIN alerts AS a ON a.id = r.alert_id
        WHERE r.id = ?
    """, (report_id,))

    if report is None:
        abort(404)

    review = query_one(
        "SELECT * FROM analyst_reviews WHERE report_id = ?",
        (report_id,)
    )

    return render_template_string(
        PAGE,
        report=report,
        review=review,
        decisions=sorted(VALID_DECISIONS),
        statuses=sorted(VALID_STATUSES),
        csrf_token=csrf_token()
    )


@app.route("/review/<int:report_id>", methods=["POST"])
def save_review(report_id):
    supplied = request.form.get("csrf_token", "")
    expected = session.get("csrf_token", "")

    if not expected or not secrets.compare_digest(supplied, expected):
        abort(403)

    try:
        save_analyst_review(
            report_id=report_id,
            analyst_name=request.form.get("analyst_name", ""),
            decision=request.form.get("decision", ""),
            status=request.form.get("status", ""),
            notes=request.form.get("notes", "")
        )
    except ValueError as error:
        return str(escape(error)), 400

    return redirect(url_for("investigation", report_id=report_id))


if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False
    )
