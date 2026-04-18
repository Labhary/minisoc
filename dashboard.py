import json
import sqlite3
from datetime import datetime

from flask import Flask, abort, jsonify, render_template, request, redirect, url_for

from core import alert as alert_store
from core import incident as incident_service
from core import incident_store

app = Flask(__name__)


def get_connection():
    incident_store.load_incidents()
    alert_store.connect().close()

    connection = sqlite3.connect(incident_store.DB_FILE)
    connection.row_factory = sqlite3.Row
    return connection


@app.route("/")
def index():
    with get_connection() as connection:
        incidents = fetch_incidents(connection)
        recent_alerts = fetch_recent_alerts(connection)

    status_counts = count_by(incidents, "status")
    severity_counts = count_by(incidents, "severity")

    return render_template(
        "dashboard.html",
        incidents=incidents,
        recent_alerts=recent_alerts,
        total_incidents=len(incidents),
        status_counts=status_counts,
        severity_counts=severity_counts,
    )


@app.route("/dashboard/data")
def dashboard_data():
    with get_connection() as connection:
        incidents = fetch_incidents(connection)
        recent_alerts = fetch_recent_alerts(connection)

    return jsonify(
        incidents=incidents,
        recent_alerts=recent_alerts,
        total_incidents=len(incidents),
        status_counts=count_by(incidents, "status"),
        severity_counts=count_by(incidents, "severity"),
    )


@app.route("/incidents/<case_id>")
def incident_detail(case_id):
    with get_connection() as connection:
        incident = fetch_incident(connection, case_id)

    if not incident:
        abort(404)

    return render_template("incident_detail.html", incident=incident)


@app.route("/incidents/<case_id>/resolve", methods=["POST"])
def resolve_incident(case_id):
    incident = incident_service.resolve_incident(case_id, note="Resolved from dashboard")
    if not incident:
        abort(404)

    return redirect(url_for("incident_detail", case_id=case_id))


@app.route("/incidents/<case_id>/note", methods=["POST"])
def add_note(case_id):
    note_text = request.form.get("note", "").strip()

    if not note_text:
        return redirect(url_for("incident_detail", case_id=case_id))

    incident = incident_service.add_note(case_id, note_text)
    if not incident:
        abort(404)

    return redirect(url_for("incident_detail", case_id=case_id))


@app.route("/incidents/<case_id>/owner", methods=["POST"])
def assign_owner(case_id):
    owner = request.form.get("owner", "")
    incident = incident_service.assign_owner(case_id, owner)
    if not incident:
        abort(404)

    return redirect(url_for("incident_detail", case_id=case_id))


@app.route("/incidents/<case_id>/reopen", methods=["POST"])
def reopen_incident(case_id):
    incident = incident_service.reopen_incident(case_id)
    if not incident:
        abort(404)

    return redirect(url_for("incident_detail", case_id=case_id))


@app.route("/incidents/<case_id>/severity", methods=["POST"])
def update_severity(case_id):
    severity = request.form.get("severity", "")
    try:
        incident = incident_service.override_severity(case_id, severity)
    except ValueError:
        abort(400)

    if not incident:
        abort(404)

    return redirect(url_for("incident_detail", case_id=case_id))


@app.route("/incidents/bulk/owner", methods=["POST"])
def bulk_assign_owner():
    incident_ids = selected_incident_ids()
    owner = request.form.get("owner", "")

    if not incident_ids:
        abort(400)

    updated = []
    missing = []
    for incident_id in incident_ids:
        incident = incident_service.assign_owner(incident_id, owner)
        if incident:
            updated.append(incident["id"])
        else:
            missing.append(incident_id)

    return jsonify(updated=updated, missing=missing)


@app.route("/incidents/bulk/resolve", methods=["POST"])
def bulk_resolve_incidents():
    incident_ids = selected_incident_ids()

    if not incident_ids:
        abort(400)

    updated = []
    missing = []
    for incident_id in incident_ids:
        incident = incident_service.resolve_incident(
            incident_id,
            note="Resolved from dashboard bulk action",
        )
        if incident:
            updated.append(incident["id"])
        else:
            missing.append(incident_id)

    return jsonify(updated=updated, missing=missing)


def selected_incident_ids():
    return [
        incident_id.strip()
        for incident_id in request.form.getlist("incident_ids")
        if incident_id.strip()
    ]


def fetch_incidents(connection):
    rows = connection.execute(
        """
        SELECT id, legacy_id, ip, user, alert_type, severity, owner, status, attempts,
               start, end, last_update, timeline, notes, history
        FROM incidents
        ORDER BY
            CASE WHEN severity = 'CRITICAL' THEN 0 ELSE 1 END,
            last_update DESC,
            id DESC
        """
    ).fetchall()
    return [incident_from_row(row) for row in rows]


def fetch_incident(connection, case_id):
    row = connection.execute(
        """
        SELECT id, legacy_id, ip, user, alert_type, severity, owner, status, attempts,
               start, end, last_update, timeline, notes, history
        FROM incidents
        WHERE id = ? OR legacy_id = ?
        """,
        (case_id, case_id),
    ).fetchone()

    if not row:
        return None

    return incident_from_row(row)


def fetch_recent_alerts(connection, limit=12):
    rows = connection.execute(
        """
        SELECT timestamp, type, severity, ip, user, payload
        FROM alerts
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()

    alerts = []
    for row in rows:
        alert = dict(row)
        alert["payload"] = json.loads(alert["payload"])
        alerts.append(alert)

    return alerts


def incident_from_row(row):
    incident = dict(row)
    incident["timeline"] = json.loads(incident["timeline"])
    incident["notes"] = json.loads(incident["notes"])
    incident["history"] = json.loads(incident["history"])
    incident["owner"] = incident.get("owner") or ""
    incident["age_label"] = age_label(incident["last_update"])
    incident["sla_class"] = sla_class(incident)
    return incident


def count_by(items, field):
    counts = {}
    for item in items:
        counts[item[field]] = counts.get(item[field], 0) + 1
    return counts


def age_label(timestamp):
    try:
        updated = datetime.strptime(timestamp, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return "Unknown"

    minutes = max(0, int((datetime.now() - updated).total_seconds() // 60))
    if minutes < 1:
        return "Just now"
    if minutes < 60:
        return f"{minutes}m"

    hours = minutes // 60
    if hours < 24:
        return f"{hours}h {minutes % 60}m"

    days = hours // 24
    return f"{days}d {hours % 24}h"


def sla_class(incident):
    try:
        updated = datetime.strptime(incident["last_update"], "%Y-%m-%d %H:%M:%S")
    except ValueError:
        return "sla-unknown"

    minutes = max(0, int((datetime.now() - updated).total_seconds() // 60))
    severity = incident["severity"]

    if severity == "CRITICAL":
        return "sla-breach" if minutes >= 30 else "sla-watch"
    if severity == "HIGH":
        return "sla-breach" if minutes >= 60 else "sla-watch"
    return "sla-ok" if minutes < 240 else "sla-watch"


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
