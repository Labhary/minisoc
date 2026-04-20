import json
import sqlite3
from datetime import datetime
from io import BytesIO
from textwrap import wrap

from flask import Flask, abort, jsonify, render_template, request, redirect, url_for
from flask import Response

from core import alert as alert_store
from core import incident as incident_service
from core import incident_store

app = Flask(__name__)

MITRE_ATTACK = {
    "PORT_SCAN": {
        "tactic": "Reconnaissance",
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
    },
    "MULTI_STAGE_INTRUSION": {
        "tactic": "Reconnaissance",
        "technique_id": "T1046",
        "technique_name": "Network Service Discovery",
    },
    "SSH_BRUTE_FORCE": {
        "tactic": "Credential Access",
        "technique_id": "T1110",
        "technique_name": "Brute Force",
    },
    "SSH_BRUTE_FORCE_COMPROMISED": {
        "tactic": "Credential Access",
        "technique_id": "T1110",
        "technique_name": "Brute Force",
    },
    "INVALID_USER_SPRAY": {
        "tactic": "Credential Access",
        "technique_id": "T1110.003",
        "technique_name": "Password Spraying",
    },
    "REPEATED_SUDO_FAILURES": {
        "tactic": "Credential Access",
        "technique_id": "T1110",
        "technique_name": "Brute Force",
    },
    "SUSPICIOUS_LOGIN_NEW_IP": {
        "tactic": "Initial Access",
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
    },
    "POSSIBLE_SESSION_HIJACK": {
        "tactic": "Lateral Movement",
        "technique_id": "T1563",
        "technique_name": "Remote Service Session Hijacking",
    },
    "UNUSUAL_LOGIN_TIME": {
        "tactic": "Defense Evasion",
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
    },
    "PRIVILEGE_ESCALATION": {
        "tactic": "Privilege Escalation",
        "technique_id": "T1548",
        "technique_name": "Abuse Elevation Control Mechanism",
    },
    "HOST_COMPROMISE_CRITICAL": {
        "tactic": "Privilege Escalation",
        "technique_id": "T1548",
        "technique_name": "Abuse Elevation Control Mechanism",
    },
    "ACCOUNT_TAKEOVER_SUSPECTED": {
        "tactic": "Privilege Escalation",
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
    },
    "RECON_COMMAND_BURST": {
        "tactic": "Discovery",
        "technique_id": "T1087",
        "technique_name": "Account Discovery",
    },
    "POSSIBLE_DATA_EXFILTRATION": {
        "tactic": "Exfiltration",
        "technique_id": "T1041",
        "technique_name": "Exfiltration Over C2 Channel",
    },
    "DATA_EXFILTRATION": {
        "tactic": "Exfiltration",
        "technique_id": "T1041",
        "technique_name": "Exfiltration Over C2 Channel",
    },
}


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
    suppression_health = suppression_health_counts()

    return render_template(
        "dashboard.html",
        incidents=incidents,
        recent_alerts=recent_alerts,
        total_incidents=len(incidents),
        status_counts=status_counts,
        severity_counts=severity_counts,
        suppression_health=suppression_health,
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
        suppression_health=suppression_health_counts(),
    )


@app.route("/suppression-rules")
def suppression_rules():
    rules = incident_service.list_suppression_rules()
    return render_template("suppression_rules.html", rules=rules)


@app.route("/suppression-audit")
def suppression_audit():
    entries = incident_service.list_suppression_audit()
    return render_template("suppression_audit.html", entries=entries)


@app.route("/suppressed-alerts")
def suppressed_alerts():
    alerts = incident_service.list_suppressed_alerts()
    return render_template("suppressed_alerts.html", alerts=alerts)


@app.route("/suppression-rules/<int:rule_id>/delete", methods=["POST"])
def delete_suppression_rule(rule_id):
    incident_service.delete_suppression_rule(rule_id)
    return redirect(url_for("suppression_rules"))


@app.route("/incidents/<case_id>")
def incident_detail(case_id):
    with get_connection() as connection:
        incident = fetch_incident(connection, case_id)

    if not incident:
        abort(404)

    return render_template("incident_detail.html", incident=incident)


@app.route("/incidents/<case_id>/report.pdf")
def incident_report(case_id):
    with get_connection() as connection:
        incident = fetch_incident(connection, case_id)

    if not incident:
        abort(404)

    pdf = build_incident_pdf(incident)
    filename = f"{incident['id']}-report.pdf"
    return Response(
        pdf,
        mimetype="application/pdf",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@app.route("/incidents/<case_id>/resolve", methods=["POST"])
def resolve_incident(case_id):
    resolution_reason = request.form.get("resolution_reason", "UNSET")
    try:
        incident = incident_service.resolve_incident(
            case_id,
            note="Resolved from dashboard",
            resolution_reason=resolution_reason,
        )
    except ValueError:
        abort(400)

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


@app.route("/incidents/<case_id>/disposition", methods=["POST"])
def update_disposition(case_id):
    disposition = request.form.get("disposition", "")
    try:
        incident = incident_service.update_disposition(case_id, disposition)
    except ValueError:
        abort(400)

    if not incident:
        abort(404)

    return redirect(url_for("incident_detail", case_id=case_id))


@app.route("/incidents/<case_id>/suppress", methods=["POST"])
def suppress_incident_pattern(case_id):
    reason = request.form.get("reason", "").strip()
    expires_at = request.form.get("expires_at", "").strip()
    rule = incident_service.create_suppression_rule_from_incident(
        case_id,
        reason=reason,
        expires_at=expires_at,
    )
    if not rule:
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
               start, end, last_update, triage_recommendation, disposition,
               resolution_reason, timeline, notes, history
        FROM incidents
        ORDER BY
            CASE WHEN disposition = 'UNTRIAGED' THEN 0 ELSE 1 END,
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
               start, end, last_update, triage_recommendation, disposition,
               resolution_reason, timeline, notes, history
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
    incident["triage_recommendation"] = incident.get("triage_recommendation") or "NEEDS_REVIEW"
    incident["disposition"] = incident.get("disposition") or "UNTRIAGED"
    incident["resolution_reason"] = incident.get("resolution_reason") or "UNSET"
    incident["mitre"] = mitre_attack(incident["alert_type"])
    incident["mitre_tactic"] = incident["mitre"]["tactic"]
    incident["mitre_technique_id"] = incident["mitre"]["technique_id"]
    incident["mitre_technique_name"] = incident["mitre"]["technique_name"]
    incident["age_label"] = age_label(incident["last_update"])
    incident["sla_class"] = sla_class(incident)
    return incident


def count_by(items, field):
    counts = {}
    for item in items:
        counts[item[field]] = counts.get(item[field], 0) + 1
    return counts


def suppression_health_counts():
    rules = incident_service.list_suppression_rules()
    suppressed_alerts = incident_service.list_suppressed_alerts()
    active_rules = sum(1 for rule in rules if not rule["is_expired"])
    expired_rules = sum(1 for rule in rules if rule["is_expired"])
    return {
        "active_rules": active_rules,
        "expired_rules": expired_rules,
        "suppressed_alerts": len(suppressed_alerts),
    }


def mitre_tactic(alert_type):
    return mitre_attack(alert_type)["tactic"]


def mitre_attack(alert_type):
    return MITRE_ATTACK.get(
        alert_type,
        {
            "tactic": "Unmapped",
            "technique_id": "N/A",
            "technique_name": "Unknown",
        },
    )


def build_incident_pdf(incident):
    generated_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        "MiniSOC Incident Report",
        f"Generated: {generated_at}",
        "",
        f"Case ID: {incident['id']}",
        f"Alert Type: {incident['alert_type']}",
        f"MITRE ATT&CK Tactic: {incident['mitre_tactic']}",
        f"MITRE ATT&CK Technique: {incident['mitre_technique_id']} {incident['mitre_technique_name']}",
        f"Severity: {incident['severity']}",
        f"Status: {incident['status']}",
        f"Owner: {incident['owner'] or 'Unassigned'}",
        f"User: {incident['user']}",
        f"IP: {incident['ip']}",
        "",
        "Timeline",
    ]

    lines.extend(format_report_items(incident["timeline"], "event"))
    lines.extend(["", "Notes"])
    lines.extend(format_report_items(incident["notes"], "note"))
    lines.extend(["", "History"])
    lines.extend(format_report_items(incident["history"], "message", include_action=True))

    return simple_pdf(lines)


def format_report_items(items, message_key, include_action=False):
    if not items:
        return ["- None"]

    lines = []
    for item in items:
        message = item.get(message_key, "")
        if include_action:
            message = f"{item.get('action', 'event')}: {message}"
        lines.append(f"- {item.get('time', 'Unknown')}: {message}")
    return lines


def simple_pdf(lines):
    escaped_lines = []
    for line in lines:
        wrapped = wrap(str(line), width=92) or [""]
        escaped_lines.extend(wrapped)

    content = BytesIO()
    content.write(b"BT\n/F1 11 Tf\n14 TL\n50 780 Td\n")
    first = True
    for line in escaped_lines:
        if not first:
            content.write(b"T*\n")
        first = False
        content.write(f"({escape_pdf_text(line)}) Tj\n".encode("latin-1", errors="replace"))
    content.write(b"ET\n")
    stream = content.getvalue()

    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(stream)).encode("ascii") + b" >>\nstream\n" + stream + b"endstream",
    ]

    pdf = BytesIO()
    pdf.write(b"%PDF-1.4\n")
    offsets = [0]
    for index, obj in enumerate(objects, start=1):
        offsets.append(pdf.tell())
        pdf.write(f"{index} 0 obj\n".encode("ascii"))
        pdf.write(obj)
        pdf.write(b"\nendobj\n")

    xref_offset = pdf.tell()
    pdf.write(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    pdf.write(b"0000000000 65535 f \n")
    for offset in offsets[1:]:
        pdf.write(f"{offset:010d} 00000 n \n".encode("ascii"))
    pdf.write(
        f"trailer << /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_offset}\n%%EOF\n".encode("ascii")
    )
    return pdf.getvalue()


def escape_pdf_text(text):
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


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
