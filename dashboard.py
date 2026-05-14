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
from validation_scenarios import validation_matrix_scenarios, validation_matrix_summary

app = Flask(__name__)

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
TIMELINE_SECTIONS = (
    "Authentication",
    "Privilege escalation",
    "Persistence",
    "Lateral movement",
    "Exfiltration",
    "Analyst actions",
)

TIMELINE_EVENT_LABELS = {
    "failed_login": "Failed authentication attempt observed",
    "success_login": "Successful authentication observed",
    "invalid_user": "Invalid user authentication attempt observed",
    "sudo_failure": "Failed privilege escalation attempt observed",
    "privilege_escalation": "Privilege escalation activity observed",
    "persistence": "Persistence behavior observed",
    "persistence_command": "Persistence command observed",
    "lateral_movement": "Lateral movement activity observed",
    "lateral_movement_ssh": "SSH lateral movement activity observed",
    "data_exfiltration": "Potential data exfiltration observed",
    "exfiltration": "Potential data exfiltration observed",
    "port_scan": "Network service discovery observed",
    "command": "Suspicious command activity observed",
}

HISTORY_ACTION_LABELS = {
    "created": "Incident Created",
    "updated": "Incident Updated",
    "owner_changed": "Owner Changed",
    "severity_changed": "Severity Changed",
    "disposition_changed": "Disposition Changed",
    "resolved": "Resolved",
    "reopened": "Reopened",
    "status_changed": "Status Changed",
}

RELATED_SAME_IP = "Same IP"
RELATED_SAME_USER = "Same User"
RELATED_SAME_ALERT_FAMILY = "Same Alert Family"
RELATED_UNRELATED = "Unrelated"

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
    "SSH_PASSWORD_SPRAY": {
        "tactic": "Credential Access",
        "technique_id": "T1110.003",
        "technique_name": "Password Spraying",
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
    "LATERAL_MOVEMENT_SSH": {
        "tactic": "Lateral Movement",
        "technique_id": "T1021.004",
        "technique_name": "SSH",
    },
    "ACCOUNT_TAKEOVER_SUSPECTED": {
        "tactic": "Privilege Escalation",
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
    },
    "PERSISTENCE_AUTHORIZED_KEYS": {
        "tactic": "Persistence",
        "technique_id": "T1098.004",
        "technique_name": "SSH Authorized Keys",
    },
    "PERSISTENCE_CRON": {
        "tactic": "Persistence",
        "technique_id": "T1053.003",
        "technique_name": "Cron",
    },
    "PERSISTENCE_ADMIN_USER": {
        "tactic": "Persistence",
        "technique_id": "T1136.001",
        "technique_name": "Local Account",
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
    "DATA_EXFILTRATION_ATTEMPT": {
        "tactic": "Exfiltration",
        "technique_id": "T1041",
        "technique_name": "Exfiltration Over C2 Channel",
    },
    "DATA_EXFILTRATION_CONFIRMED": {
        "tactic": "Exfiltration",
        "technique_id": "T1041",
        "technique_name": "Exfiltration Over C2 Channel",
    },
    "SUSPICIOUS_OUTBOUND_CALLBACK": {
        "tactic": "Command and Control",
        "technique_id": "T1095",
        "technique_name": "Non-Application Layer Protocol",
    },
}

DEFAULT_ANALYST_GUIDANCE = [
    "Review the alert timeline and raw evidence for trigger context.",
    "Validate the source IP, user, and affected host against known activity.",
    "Check related cases, watchlist matches, and recent activity for recurrence.",
    "Document findings and set disposition before resolving or suppressing.",
]

INCIDENT_EVIDENCE_FIELDS = (
    ("command", "Command"),
    ("remote_target", "Remote Target"),
    ("tool", "Tool"),
    ("ip", "IP"),
    ("src_ip", "Source IP"),
    ("user", "User"),
    ("src_port", "Source Port"),
    ("mitre_tactic", "MITRE Tactic"),
    ("mitre_technique", "MITRE Technique"),
)

ANALYST_GUIDANCE = {
    "PORT_SCAN": [
        "Confirm the scanned ports and target host from the timeline.",
        "Check whether the source IP is known, internal, or previously observed.",
        "Look for follow-on login attempts or service probes from the same IP.",
        "Block or watchlist the source if scanning is unauthorized.",
    ],
    "SSH_BRUTE_FORCE": [
        "Review failed login count, usernames, and source IP reputation.",
        "Confirm whether any successful SSH login followed the failures.",
        "Check the targeted account for lockouts, MFA prompts, or password resets.",
        "Watchlist or suppress only after validating expected scanner behavior.",
    ],
    "PRIVILEGE_ESCALATION": [
        "Verify the elevated command, target user, and execution timestamp.",
        "Confirm whether the user normally performs administrative actions.",
        "Review nearby authentication and command history for compromise signs.",
        "Escalate containment if elevation appears unauthorized.",
    ],
    "SUSPICIOUS_OUTBOUND_CALLBACK": [
        "Identify the destination host, port, and process or command involved.",
        "Check whether the destination is approved business infrastructure.",
        "Review surrounding commands for download, shell, or persistence behavior.",
        "Contain the host if callback activity appears unauthorized.",
    ],
    "POSSIBLE_DATA_EXFILTRATION": [
        "Confirm the file path, transfer command, and destination endpoint.",
        "Estimate data sensitivity and transfer volume from available evidence.",
        "Check whether the user or host has approved data-transfer activity.",
        "Preserve evidence and escalate if sensitive data may have left the network.",
    ],
    "DATA_EXFILTRATION_ATTEMPT": [
        "Confirm the transfer command, source path, and destination endpoint.",
        "Determine whether the command completed successfully from shell, process, or network evidence.",
        "Check whether the user or host has approved data-transfer activity.",
        "Preserve command evidence and escalate if sensitive data may have left the network.",
    ],
    "DATA_EXFILTRATION_CONFIRMED": [
        "Contain the host and preserve command, destination, and file-transfer evidence.",
        "Estimate data sensitivity and transfer volume from available evidence.",
        "Review related compromise activity before and after the transfer.",
        "Escalate incident response if data exposure is likely.",
    ],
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
    severity_counts = severity_counts_from_incidents(incidents)
    suppression_health = suppression_health_counts()
    dashboard_widgets = dashboard_widget_counts(incidents)

    return render_template(
        "dashboard.html",
        incidents=incidents,
        preview_incidents=incidents[:8],
        recent_alerts=recent_alerts,
        total_incidents=len(incidents),
        status_counts=status_counts,
        severity_counts=severity_counts,
        suppression_health=suppression_health,
        dashboard_widgets=dashboard_widgets,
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
        severity_counts=severity_counts_from_incidents(incidents),
        suppression_health=suppression_health_counts(),
        dashboard_widgets=dashboard_widget_counts(incidents),
    )


@app.route("/suppression-rules")
def suppression_rules():
    rules = incident_service.list_suppression_rules()
    summary = {
        "active": sum(1 for rule in rules if not rule["is_expired"]),
        "expired": sum(1 for rule in rules if rule["is_expired"]),
        "total": len(rules),
    }
    return render_template("suppression_rules.html", rules=rules, summary=summary)


@app.route("/suppression-audit")
def suppression_audit():
    entries = incident_service.list_suppression_audit()
    summary = {
        "total": len(entries),
        "created": sum(1 for entry in entries if entry["action"] == "created"),
        "deleted": sum(1 for entry in entries if entry["action"] == "deleted"),
    }
    return render_template("suppression_audit.html", entries=entries, summary=summary)


@app.route("/suppressed-alerts")
def suppressed_alerts():
    alerts = incident_service.list_suppressed_alerts()
    type_counts = count_by(alerts, "alert_type") if alerts else {}
    summary = {
        "total": len(alerts),
        "critical_high": sum(1 for alert in alerts if alert["severity"] in {"CRITICAL", "HIGH"}),
        "top_type": top_count_items(type_counts, limit=1)[0][0] if type_counts else "None",
    }
    return render_template("suppressed_alerts.html", alerts=alerts, summary=summary)


@app.route("/validation-matrix")
def validation_matrix():
    scenarios = validation_matrix_scenarios()
    summary = validation_matrix_summary(scenarios)
    return render_template("validation_matrix.html", scenarios=scenarios, summary=summary)


@app.route("/watchlist")
def watchlist_management():
    entries = incident_service.list_watchlist_entries()
    summary = {
        "total": len(entries),
        "ip": sum(1 for entry in entries if entry["type"] == "IP"),
        "user": sum(1 for entry in entries if entry["type"] == "User"),
    }
    return render_template("watchlist.html", entries=entries, summary=summary)


@app.route("/watchlist/<int:entry_id>/delete", methods=["POST"])
def delete_watchlist_entry(entry_id):
    incident_service.delete_watchlist_entry(entry_id)
    return redirect(url_for("watchlist_management"))


@app.route("/suppression-rules/<int:rule_id>/delete", methods=["POST"])
def delete_suppression_rule(rule_id):
    incident_service.delete_suppression_rule(rule_id)
    return redirect(url_for("suppression_rules"))


@app.route("/incidents")
def incidents_page():
    with get_connection() as connection:
        incidents = fetch_incidents(connection)

    page_size_options = [10, 25, 50, 100]
    default_page_size = 25
    return render_template(
        "incidents.html",
        incidents=incidents[:default_page_size],
        all_incidents=incidents,
        page_size_options=page_size_options,
        default_page_size=default_page_size,
    )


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
    resolution_reason = request.form.get("resolution_reason", "").strip()
    if not resolution_reason or resolution_reason == "UNSET":
        abort(400)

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


@app.route("/incidents/<case_id>/checklist", methods=["POST"])
def complete_checklist_item(case_id):
    item_name = request.form.get("item_name", "").strip()
    if not item_name:
        return redirect(url_for("incident_detail", case_id=case_id))

    incident = incident_service.mark_checklist_item_complete(case_id, item_name)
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


@app.route("/incidents/<case_id>/investigate", methods=["POST"])
def investigate_incident(case_id):
    incident = incident_service.mark_investigating(case_id)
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


@app.route("/incidents/<case_id>/watchlist", methods=["POST"])
def watchlist_incident_ioc(case_id):
    entry_type = request.form.get("type", "")
    reason = request.form.get("reason", "").strip()
    try:
        entry = incident_service.create_watchlist_entry_from_incident(
            case_id,
            entry_type,
            reason=reason,
        )
    except ValueError:
        abort(400)

    if not entry:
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
               resolution_reason, timeline, notes, history, evidence, summary, recommendation,
               priority_score, priority_label, checklist
        FROM incidents
        ORDER BY
            priority_score DESC,
            CASE WHEN disposition = 'UNTRIAGED' THEN 0 ELSE 1 END,
            CASE WHEN severity = 'CRITICAL' THEN 0 ELSE 1 END,
            last_update DESC,
            id DESC
        """
    ).fetchall()
    incidents = [incident_from_row(row) for row in rows]
    add_recurrence_context(incidents)
    add_watchlist_context(incidents)
    return incidents


def fetch_incident(connection, case_id):
    row = connection.execute(
        """
        SELECT id, legacy_id, ip, user, alert_type, severity, owner, status, attempts,
               start, end, last_update, triage_recommendation, disposition,
               resolution_reason, timeline, notes, history, evidence, summary, recommendation,
               priority_score, priority_label, checklist
        FROM incidents
        WHERE id = ? OR legacy_id = ?
        """,
        (case_id, case_id),
    ).fetchone()

    if not row:
        return None

    incident = incident_from_row(row)
    add_recurrence_context([incident], connection)
    incident["related_cases"] = related_cases_for_incident(connection, incident)
    incident["related_case_groups"] = grouped_related_cases(incident["related_cases"])
    incident["watchlist"] = watchlist_context_for_incident(incident)
    return incident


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
    incident["evidence"] = json.loads(incident.get("evidence") or "{}")
    incident["checklist"] = json.loads(incident.get("checklist") or "[]")
    incident_service.ensure_checklist(incident)
    incident["summary"] = incident.get("summary") or f"{incident['alert_type']} detected for {incident['user']}"
    incident["recommendation"] = incident.get("recommendation") or incident.get("triage_recommendation") or "NEEDS_REVIEW"
    incident["priority_score"] = incident.get("priority_score") or priority_score_from_severity(incident["severity"])
    incident["priority_label"] = incident.get("priority_label") or priority_label_from_score(incident["priority_score"])
    incident["owner"] = incident.get("owner") or ""
    incident["triage_recommendation"] = normalize_triage_recommendation(
        incident.get("triage_recommendation") or "NEEDS_REVIEW"
    )
    incident["disposition"] = incident.get("disposition") or "UNTRIAGED"
    incident["resolution_reason"] = incident.get("resolution_reason") or "UNSET"
    incident["mitre"] = mitre_attack(incident["alert_type"])
    incident["mitre_tactic"] = incident["mitre"]["tactic"]
    incident["mitre_technique_id"] = incident["mitre"]["technique_id"]
    incident["mitre_technique_name"] = incident["mitre"]["technique_name"]
    incident["analyst_guidance"] = analyst_guidance(incident["alert_type"])
    incident["display_evidence"] = display_evidence(incident["evidence"])
    incident["ioc_values"] = incident_ioc_values(incident)
    incident["first_seen"] = incident.get("start") or incident.get("last_update")
    incident["last_seen"] = incident.get("end") or incident.get("last_update")
    incident["duration_label"] = incident_duration_label(incident["first_seen"], incident["last_seen"])
    incident["timeline_sections"] = grouped_timeline_sections(incident)
    incident["age_label"] = age_label(incident["last_update"])
    incident["sla_class"] = sla_class(incident)
    return incident


def normalize_triage_recommendation(value):
    return value if value in {"NEEDS_REVIEW", "LIKELY_TRUE_POSITIVE", "LIKELY_FALSE_POSITIVE"} else "NEEDS_REVIEW"


def priority_score_from_severity(severity):
    return {
        "CRITICAL": 90,
        "HIGH": 70,
        "MEDIUM": 50,
        "LOW": 30,
    }.get(severity, 0)


def priority_label_from_score(score):
    if score >= 90:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def display_evidence(evidence):
    return [
        {"label": label, "value": value}
        for field, label in INCIDENT_EVIDENCE_FIELDS
        if (value := evidence.get(field)) not in (None, "", [], {})
    ]


def incident_ioc_values(incident):
    evidence = incident.get("evidence") or {}
    hostname = (
        evidence.get("hostname")
        or evidence.get("host")
        or evidence.get("dst_host")
        or evidence.get("source_host")
        or ""
    )
    return [
        {"label": "IP", "value": incident.get("ip") or ""},
        {"label": "User", "value": incident.get("user") or ""},
        {"label": "Hostname", "value": hostname},
    ]


def incident_duration_label(start, end):
    start_time = parse_incident_time(start)
    end_time = parse_incident_time(end)
    if not start_time or not end_time:
        return "Unknown"

    seconds = int((end_time - start_time).total_seconds())
    if seconds < 0:
        seconds += 24 * 60 * 60
    if seconds == 0:
        return "Instantaneous"
    if seconds < 60:
        return f"{seconds}s"

    minutes, remaining_seconds = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m {remaining_seconds}s" if remaining_seconds else f"{minutes}m"

    hours, remaining_minutes = divmod(minutes, 60)
    return f"{hours}h {remaining_minutes}m" if remaining_minutes else f"{hours}h"


def parse_incident_time(value):
    if not value:
        return None
    text = str(value)
    for fmt in ("%Y-%m-%d %H:%M:%S", "%H:%M:%S"):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None


def grouped_timeline_sections(incident):
    grouped = {section: [] for section in TIMELINE_SECTIONS}
    for entry in incident.get("timeline", []):
        add_timeline_entry(grouped, display_timeline_entry(entry, incident))

    for note in incident.get("notes", []):
        add_timeline_entry(
            grouped,
            timeline_entry(
                time=note.get("time", ""),
                summary="Analyst Note Added",
                detail=note.get("note", ""),
                section="Analyst actions",
            ),
        )

    for item in incident.get("history", []):
        if item.get("action") == "note":
            continue
        add_timeline_entry(
            grouped,
            timeline_entry(
                time=item.get("time", ""),
                summary=history_action_label(item.get("action", "")),
                detail=item.get("message", ""),
                section="Analyst actions",
            ),
        )

    return [{"name": section, "entries": grouped[section]} for section in TIMELINE_SECTIONS]


def add_timeline_entry(grouped, entry):
    grouped[entry["section"]].append(entry)


def timeline_entry(time, summary, detail, section):
    return {
        "time": time or "",
        "summary": summary,
        "detail": detail or "",
        "section": section,
    }


def display_timeline_entry(entry, incident):
    event, time, detail = timeline_entry_fields(entry)
    section = timeline_section_for_event(event, incident.get("alert_type", ""))

    return timeline_entry(
        time=time or incident.get("start", ""),
        summary=event_label(event),
        detail=detail,
        section=section,
    )


def timeline_entry_fields(entry):
    if not isinstance(entry, dict):
        event = str(entry)
        time = event if ":" in event else ""
        return event, time, ""

    event = entry.get("event") or entry.get("type") or entry.get("action") or "event"
    time = entry.get("time") or entry.get("timestamp") or ""
    detail = entry.get("detail") or entry.get("message") or ""
    return event, time, detail


def event_label(event):
    normalized = str(event or "").strip()
    key = normalized.lower()
    if key in TIMELINE_EVENT_LABELS:
        return TIMELINE_EVENT_LABELS[key]
    return normalized.replace("_", " ").title() if normalized else "Timeline event observed"


def history_action_label(action):
    return HISTORY_ACTION_LABELS.get(action, str(action).replace("_", " ").title())


def timeline_section_for_event(event, alert_type):
    combined = f"{event} {alert_type}".lower()
    if any(token in combined for token in ("sudo", "privilege", "escalation", "root")):
        return "Privilege escalation"
    if any(token in combined for token in ("persistence", "cron", "authorized_keys", "service")):
        return "Persistence"
    if any(token in combined for token in ("lateral", "session_hijack", "ssh_lateral")):
        return "Lateral movement"
    if any(token in combined for token in ("exfil", "transfer", "download", "upload")):
        return "Exfiltration"
    return "Authentication"


def add_recurrence_context(incidents, connection=None):
    if connection is None:
        all_incidents = incidents
    else:
        rows = connection.execute(
            """
            SELECT id, ip, user
            FROM incidents
            """
        ).fetchall()
        all_incidents = [dict(row) for row in rows]

    for incident in incidents:
        previous_ip_cases = [
            candidate
            for candidate in all_incidents
            if candidate["id"] != incident["id"] and candidate["ip"] == incident["ip"]
        ]
        previous_user_cases = [
            candidate
            for candidate in all_incidents
            if candidate["id"] != incident["id"] and candidate["user"] == incident["user"]
        ]
        incident["recurrence"] = {
            "previous_ip_cases": len(previous_ip_cases),
            "previous_user_cases": len(previous_user_cases),
            "seen_before": bool(previous_ip_cases or previous_user_cases),
        }


def related_cases_for_incident(connection, incident):
    rows = connection.execute(
        """
        SELECT id, ip, user, alert_type, severity, status, last_update
        FROM incidents
        WHERE id != ?
        ORDER BY last_update DESC, id DESC
        """,
        (incident["id"],),
    ).fetchall()

    related_cases = []
    for row in rows:
        related = dict(row)
        relation_types = related_case_relation_types(incident, related)
        if not relation_types:
            continue
        related_cases.append(
            {
                "id": related["id"],
                "alert_type": related["alert_type"],
                "severity": related["severity"],
                "status": related["status"],
                "relation": related_case_relation_label(relation_types),
                "relation_types": relation_types,
            }
        )

    return related_cases


def related_case_relation(incident, related):
    relation_types = related_case_relation_types(incident, related)
    return related_case_relation_label(relation_types) if relation_types else RELATED_UNRELATED


def related_case_relation_types(incident, related):
    relation_types = []
    if related["ip"] == incident["ip"]:
        relation_types.append(RELATED_SAME_IP)
    if related["user"] == incident["user"]:
        relation_types.append(RELATED_SAME_USER)

    incident_alert_type = incident.get("alert_type")
    related_alert_type = related.get("alert_type")
    if bool(incident_alert_type and related_alert_type) and (
        alert_family(related_alert_type) == alert_family(incident_alert_type)
    ):
        relation_types.append(RELATED_SAME_ALERT_FAMILY)
    return relation_types


def related_case_relation_label(relation_types):
    labels = []
    relation_set = set(relation_types)
    if {RELATED_SAME_IP, RELATED_SAME_USER}.issubset(relation_set):
        labels.append("Same IP + User")
    elif RELATED_SAME_IP in relation_set:
        labels.append(RELATED_SAME_IP)
    elif RELATED_SAME_USER in relation_set:
        labels.append(RELATED_SAME_USER)

    if RELATED_SAME_ALERT_FAMILY in relation_set:
        labels.append(RELATED_SAME_ALERT_FAMILY)
    return " + ".join(labels)


def grouped_related_cases(related_cases):
    groups = {
        "same_ip": [],
        "same_user": [],
        "same_alert_family": [],
    }
    for related in related_cases:
        relation_types = set(related.get("relation_types", []))
        if RELATED_SAME_IP in relation_types:
            groups["same_ip"].append(related)
        if RELATED_SAME_USER in relation_types:
            groups["same_user"].append(related)
        if RELATED_SAME_ALERT_FAMILY in relation_types:
            groups["same_alert_family"].append(related)
    return groups


def alert_family(alert_type):
    family = str(alert_type or "")
    if family.startswith("SSH_BRUTE_FORCE") or family in {"SSH_PASSWORD_SPRAY", "INVALID_USER_SPRAY"}:
        return "SSH_AUTHENTICATION"
    if family.startswith("DATA_EXFILTRATION") or "EXFILTRATION" in family:
        return "EXFILTRATION"
    if family.startswith("LATERAL_MOVEMENT") or family == "POSSIBLE_SESSION_HIJACK":
        return "LATERAL_MOVEMENT"
    if family in {"PRIVILEGE_ESCALATION", "REPEATED_SUDO_FAILURES", "HOST_COMPROMISE_CRITICAL"}:
        return "PRIVILEGE_ESCALATION"
    if family in {"PORT_SCAN", "MULTI_STAGE_INTRUSION"}:
        return "RECONNAISSANCE"
    if family in {"SUSPICIOUS_LOGIN_NEW_IP", "UNUSUAL_LOGIN_TIME"}:
        return "LOGIN_ANOMALY"
    return family


def add_watchlist_context(incidents):
    for incident in incidents:
        incident["watchlist"] = watchlist_context_for_incident(incident)


def watchlist_context_for_incident(incident):
    matches = incident_service.watchlist_matches(incident["ip"], incident["user"])
    labels = [f"{entry['type']}: {entry['value']}" for entry in matches]
    return {
        "matches": matches,
        "is_watchlisted": bool(matches),
        "label": ", ".join(labels) if labels else "Clear",
    }


def count_by(items, field):
    counts = {}
    for item in items:
        counts[item[field]] = counts.get(item[field], 0) + 1
    return counts


def top_count_items(counts, limit=5):
    return sorted(counts.items(), key=lambda item: (-item[1], item[0]))[:limit]


def dashboard_widget_counts(incidents):
    active_incidents = [
        incident
        for incident in incidents
        if incident["status"] != "RESOLVED"
    ]
    owner_counts = count_by(active_incidents, "owner")
    if "" in owner_counts:
        owner_counts["Unassigned"] = owner_counts.pop("")

    return {
        "top_threats": top_count_items(count_by(active_incidents, "alert_type"), limit=5),
        "analyst_workload": top_count_items(owner_counts, limit=5),
        "dispositions": top_count_items(count_by(incidents, "disposition"), limit=5),
    }


def severity_counts_from_incidents(incidents):
    counts = {severity: 0 for severity in SEVERITIES}
    counts.update(count_by(incidents, "severity"))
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


def analyst_guidance(alert_type):
    return list(ANALYST_GUIDANCE.get(alert_type, DEFAULT_ANALYST_GUIDANCE))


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
