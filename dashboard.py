import json
import sqlite3
from datetime import datetime

from flask import Flask, abort, render_template, request, redirect, url_for

from core import alert as alert_store
from core import incident_store

app = Flask(__name__)


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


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


@app.route("/incidents/<case_id>")
def incident_detail(case_id):
    with get_connection() as connection:
        incident = fetch_incident(connection, case_id)

    if not incident:
        abort(404)

    return render_template("incident_detail.html", incident=incident)


@app.route("/incidents/<case_id>/resolve", methods=["POST"])
def resolve_incident(case_id):
    with get_connection() as connection:
        incident = fetch_incident(connection, case_id)
        if not incident:
            abort(404)

        history = incident["history"]
        history.append({
            "time": now(),
            "action": "resolved",
            "message": "Resolved from dashboard",
            "status": "RESOLVED",
            "severity": incident["severity"],
        })

        connection.execute(
            """
            UPDATE incidents
            SET status = ?, history = ?, last_update = ?
            WHERE id = ? OR legacy_id = ?
            """,
            (
                "RESOLVED",
                json.dumps(history),
                now(),
                case_id,
                case_id,
            ),
        )
        connection.commit()

    return redirect(url_for("incident_detail", case_id=case_id))


@app.route("/incidents/<case_id>/note", methods=["POST"])
def add_note(case_id):
    note_text = request.form.get("note", "").strip()

    if not note_text:
        return redirect(url_for("incident_detail", case_id=case_id))

    with get_connection() as connection:
        incident = fetch_incident(connection, case_id)
        if not incident:
            abort(404)

        notes = incident["notes"]
        history = incident["history"]

        notes.append({
            "time": now(),
            "note": note_text,
        })

        history.append({
            "time": now(),
            "action": "note",
            "message": note_text,
            "status": incident["status"],
            "severity": incident["severity"],
        })

        connection.execute(
            """
            UPDATE incidents
            SET notes = ?, history = ?, last_update = ?
            WHERE id = ? OR legacy_id = ?
            """,
            (
                json.dumps(notes),
                json.dumps(history),
                now(),
                case_id,
                case_id,
            ),
        )
        connection.commit()

    return redirect(url_for("incident_detail", case_id=case_id))


def fetch_incidents(connection):
    rows = connection.execute(
        """
        SELECT id, legacy_id, ip, user, alert_type, severity, status, attempts,
               start, end, last_update, timeline, notes, history
        FROM incidents
        ORDER BY last_update DESC, id DESC
        """
    ).fetchall()
    return [incident_from_row(row) for row in rows]


def fetch_incident(connection, case_id):
    row = connection.execute(
        """
        SELECT id, legacy_id, ip, user, alert_type, severity, status, attempts,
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
    return incident


def count_by(items, field):
    counts = {}
    for item in items:
        counts[item[field]] = counts.get(item[field], 0) + 1
    return counts


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)