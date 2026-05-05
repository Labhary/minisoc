from datetime import datetime
from core import incident_store

# store incidents per (ip, user)
VALID_STATUSES = {"OPEN", "INVESTIGATING", "RESOLVED"}
VALID_TRIAGE_RECOMMENDATIONS = {
    "LIKELY_TRUE_POSITIVE",
    "NEEDS_REVIEW",
    "LIKELY_FALSE_POSITIVE",
}
ACTIONABLE_RECOMMENDATIONS = {
    "DATA_EXFILTRATION_ATTEMPT": "Validate whether the transfer command succeeded. Preserve command evidence and review destination authorization.",
    "DATA_EXFILTRATION_CONFIRMED": "Immediate containment required. Preserve transfer evidence, assess exposed data, and escalate incident response.",
    "LATERAL_MOVEMENT_SSH": "Investigate source host, verify if SSH activity is authorized, isolate system if suspicious.",
    "HOST_COMPROMISE_CRITICAL": "Immediate containment required. Isolate host, revoke credentials, review all recent activity.",
    "PRIVILEGE_ESCALATION": "Verify if privilege escalation was authorized. Check command and user context.",
    "PORT_SCAN": "Validate source IP, check for repeated scanning, consider blocking at firewall.",
}
VALID_DISPOSITIONS = {
    "UNTRIAGED",
    "TRUE_POSITIVE",
    "FALSE_POSITIVE",
    "BENIGN_POSITIVE",
}
VALID_RESOLUTION_REASONS = {
    "UNSET",
    "MALICIOUS_CONFIRMED",
    "FALSE_POSITIVE_TUNED",
    "AUTHORIZED_ACTIVITY",
    "DUPLICATE_INCIDENT",
    "MONITOR_ONLY",
}
TRUE_POSITIVE_ALERT_TYPES = {
    "HOST_COMPROMISE_CRITICAL",
    "MULTI_STAGE_INTRUSION",
    "SSH_BRUTE_FORCE_COMPROMISED",
}
GENERIC_CHECKLIST_STEPS = [
    "Review alert evidence",
    "Validate affected user and host",
    "Document analyst findings",
]
ALERT_CHECKLIST_STEPS = {
    "DATA_EXFILTRATION_CONFIRMED": [
        "Verify user legitimacy",
        "Review executed commands",
        "Validate destination IP",
        "Check for repeated attempts",
        "Confirm privilege escalation context",
    ],
}
SEVERITY_RANK = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}
PRIORITY_BASE_SCORE = {
    "LOW": 30,
    "MEDIUM": 50,
    "HIGH": 70,
    "CRITICAL": 90,
}
STATUS_RANK = {
    "OPEN": 1,
    "INVESTIGATING": 2,
    "RESOLVED": 3,
}
ALERT_EVIDENCE_FIELDS = (
    "command",
    "remote_target",
    "tool",
    "ip",
    "src_ip",
    "user",
    "src_port",
    "mitre_tactic",
    "mitre_technique",
)

incidents = {}


def configure_database(db_file):
    incident_store.configure_database(db_file)
    incidents.clear()
    incidents.update(load_incidents())


def get_incident_key(alert):
    return (alert["ip"], alert["user"])


def get_legacy_incident_id(alert):
    ip, user = get_incident_key(alert)
    return f"{ip}|{user}"


def load_incidents():
    return incident_store.load_incidents()


def save_incidents():
    incident_store.save_incidents(incidents)


def list_suppression_rules():
    return incident_store.list_suppression_rules()


def list_suppression_audit():
    return incident_store.list_suppression_audit()


def list_suppressed_alerts():
    return incident_store.list_suppressed_alerts()


def create_watchlist_entry(entry_type, value, reason=""):
    return incident_store.create_watchlist_entry(entry_type, value, reason=reason)


def create_watchlist_entry_from_incident(incident_id, entry_type, reason=""):
    selected_incident = get_incident(incident_id)
    if not selected_incident:
        return None

    normalized_type = incident_store.normalize_watchlist_type(entry_type)
    value = selected_incident["ip"] if normalized_type == "IP" else selected_incident["user"]
    return create_watchlist_entry(normalized_type, value, reason=reason)


def list_watchlist_entries():
    return incident_store.list_watchlist_entries()


def delete_watchlist_entry(entry_id):
    return incident_store.delete_watchlist_entry(entry_id)


def watchlist_matches(ip, user):
    return incident_store.watchlist_matches(ip, user)


def delete_suppression_rule(rule_id):
    return incident_store.delete_suppression_rule(rule_id)


def is_alert_suppressed(alert):
    return incident_store.suppression_rule_matches(alert)


def record_suppressed_alert(alert, rule):
    incident_store.record_suppressed_alert(alert, rule)


def create_suppression_rule(alert_type, user, ip, source_incident_id="", reason="", expires_at=""):
    return incident_store.create_suppression_rule(
        alert_type,
        user,
        ip,
        source_incident_id=source_incident_id,
        reason=reason,
        expires_at=expires_at,
    )


def create_suppression_rule_from_incident(incident_id, reason="", expires_at=""):
    incident = get_incident(incident_id)
    if not incident:
        return None

    return create_suppression_rule(
        incident["alert_type"],
        incident["user"],
        incident["ip"],
        source_incident_id=incident["id"],
        reason=reason,
        expires_at=expires_at,
    )


def list_incidents():
    incidents.clear()
    incidents.update(load_incidents())
    return sorted(
        incidents.values(),
        key=lambda incident: incident["last_update"],
        reverse=True,
    )


def get_incident(incident_id):
    incidents.clear()
    incidents.update(load_incidents())

    for incident in incidents.values():
        if incident["id"] == incident_id or incident.get("legacy_id") == incident_id:
            return incident
    return None


def resolve_incident(incident_id, note="Resolved from CLI", resolution_reason="UNSET"):
    if resolution_reason not in VALID_RESOLUTION_REASONS:
        raise ValueError(f"Invalid resolution reason: {resolution_reason}")

    incident = get_incident(incident_id)
    if not incident:
        return None

    now = current_time()
    incident["status"] = "RESOLVED"
    incident["resolution_reason"] = resolution_reason
    incident["last_update"] = now
    incident.setdefault("notes", []).append({
        "time": now,
        "note": note,
    })
    add_history(incident, "resolved", note, now)
    return persist_incident(incident)


def add_note(incident_id, note):
    incident = get_incident(incident_id)
    if not incident:
        return None

    now = current_time()
    incident.setdefault("notes", []).append({
        "time": now,
        "note": note,
    })
    add_history(incident, "note", note, now)
    incident["last_update"] = now
    return persist_incident(incident)


def assign_owner(incident_id, owner):
    incident = get_incident(incident_id)
    if not incident:
        return None

    previous_owner = incident.get("owner", "")
    owner = owner.strip()
    now = current_time()
    incident["owner"] = owner
    incident["last_update"] = now

    previous_label = previous_owner or "Unassigned"
    owner_label = owner or "Unassigned"
    if previous_owner != owner:
        add_history(
            incident,
            "owner_changed",
            f"Owner changed from {previous_label} to {owner_label}",
            now,
        )

    return persist_incident(incident)


def reopen_incident(incident_id, note="Reopened from dashboard"):
    incident = get_incident(incident_id)
    if not incident:
        return None

    now = current_time()
    incident["status"] = "OPEN"
    incident["last_update"] = now
    add_history(incident, "reopened", note, now)
    return persist_incident(incident)


def mark_investigating(incident_id, note="Marked investigating from dashboard"):
    incident = get_incident(incident_id)
    if not incident:
        return None

    now = current_time()
    incident["status"] = "INVESTIGATING"
    incident["last_update"] = now
    add_history(incident, "status_changed", note, now)
    return persist_incident(incident)


def override_severity(incident_id, severity):
    if severity not in SEVERITY_RANK:
        raise ValueError(f"Invalid severity: {severity}")

    incident = get_incident(incident_id)
    if not incident:
        return None

    previous_severity = incident["severity"]
    now = current_time()
    incident["severity"] = severity
    incident["triage_recommendation"] = triage_recommendation(incident)
    incident["last_update"] = now

    if previous_severity != severity:
        add_history(
            incident,
            "severity_changed",
            f"Severity changed from {previous_severity} to {severity}",
            now,
        )

    return persist_incident(incident)


def update_disposition(incident_id, disposition):
    if disposition not in VALID_DISPOSITIONS:
        raise ValueError(f"Invalid disposition: {disposition}")

    incident = get_incident(incident_id)
    if not incident:
        return None

    previous_disposition = incident.get("disposition", "UNTRIAGED")
    now = current_time()
    incident["disposition"] = disposition
    incident["last_update"] = now

    if previous_disposition != disposition:
        add_history(
            incident,
            "disposition_changed",
            f"Disposition changed from {previous_disposition} to {disposition}",
            now,
        )

    return persist_incident(incident)


def mark_checklist_item_complete(incident_id, item_name):
    incident = get_incident(incident_id)
    if not incident:
        return None

    checklist = ensure_checklist(incident)
    for item in checklist:
        if item["name"] != item_name:
            continue

        if not item["complete"]:
            item["complete"] = True
            now = current_time()
            incident["last_update"] = now
            add_history(
                incident,
                "checklist_completed",
                f"Completed checklist item: {item_name}",
                now,
            )
        return persist_incident(incident)

    return persist_incident(incident)


def incident_status(alert, compromise):
    if alert.get("severity") == "CRITICAL" or compromise:
        return "INVESTIGATING"
    return "OPEN"


def triage_recommendation(incident_or_alert):
    alert_type = incident_or_alert.get("type") or incident_or_alert.get("alert_type")
    if incident_or_alert.get("severity") == "CRITICAL":
        return "LIKELY_TRUE_POSITIVE"
    if alert_type in TRUE_POSITIVE_ALERT_TYPES:
        return "LIKELY_TRUE_POSITIVE"
    if incident_or_alert.get("severity") == "LOW":
        return "LIKELY_FALSE_POSITIVE"
    return "NEEDS_REVIEW"


def current_time():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def highest_severity(current, incoming):
    current_rank = SEVERITY_RANK.get(current, 0)
    incoming_rank = SEVERITY_RANK.get(incoming, 0)
    return incoming if incoming_rank > current_rank else current


def highest_status(current, incoming):
    current_rank = STATUS_RANK.get(current, 0)
    incoming_rank = STATUS_RANK.get(incoming, 0)
    return incoming if incoming_rank > current_rank else current


def add_history(incident, action, message, timestamp):
    history = incident.setdefault("history", [])
    entry = {
        "time": timestamp,
        "action": action,
        "message": message,
        "status": incident["status"],
        "severity": incident["severity"],
    }

    if is_duplicate_history_entry(history, entry):
        return False

    history.append(entry)
    return True


def is_duplicate_history_entry(history, entry):
    for existing in reversed(history):
        if history_entry_source(existing) and history_entry_source(existing) == history_entry_source(entry):
            return True
        if existing["action"] != entry["action"]:
            continue
        if existing["message"] != entry["message"]:
            continue
        return True

    return False


def history_entry_source(entry):
    message = entry["message"]
    for prefix in ("Created from ", "Updated from "):
        if message.startswith(prefix):
            return message.removeprefix(prefix)
    return None


def update_incident(alert, timeline, success, compromise):
    suppression_rule = is_alert_suppressed(alert)
    if suppression_rule:
        record_suppressed_alert(alert, suppression_rule)
        return None

    key = get_incident_key(alert)
    now = current_time()
    status = incident_status(alert, compromise)
    summary = build_incident_summary(alert)
    recommendation = build_incident_recommendation(alert)
    priority = compute_priority(alert)

    # NEW incident
    if key not in incidents:
        evidence = evidence_from_alert(alert)
        incidents[key] = {
            "id": None,
            "legacy_id": get_legacy_incident_id(alert),
            "ip": alert["ip"],
            "user": alert["user"],
            "alert_type": alert["type"],
            "severity": alert["severity"],
            "start": alert["start"],
            "end": alert["end"],
            "attempts": evidence.get("unique_port_count", alert["attempts"]),
            "timeline": timeline,
            "evidence": evidence,
            "summary": summary,
            "recommendation": recommendation,
            "priority_score": priority["score"],
            "priority_label": priority["label"],
            "status": status,
            "triage_recommendation": triage_recommendation(alert),
            "disposition": "UNTRIAGED",
            "resolution_reason": "UNSET",
            "last_update": now,
            "owner": "",
            "notes": [],
            "checklist": default_checklist(alert["type"], {**alert, "evidence": evidence}),
            "history": []
        }
        add_history(
            incidents[key],
            "created",
            f"Created from {alert['type']} alert",
            now,
        )

    # UPDATE existing incident
    else:
        inc = incidents[key]
        evidence = merge_evidence(inc.get("evidence", {}), alert)

        inc["alert_type"] = alert["type"]
        inc["severity"] = highest_severity(inc["severity"], alert["severity"])
        priority = compute_priority({"type": alert["type"], "severity": inc["severity"]})
        inc["triage_recommendation"] = triage_recommendation(inc)
        inc.setdefault("disposition", "UNTRIAGED")
        inc.setdefault("resolution_reason", "UNSET")
        inc["end"] = alert["end"]
        inc["attempts"] = evidence.get("unique_port_count", alert["attempts"])
        inc["timeline"] = timeline
        inc["evidence"] = evidence
        inc["checklist"] = checklist_for_updated_alert(inc, alert["type"])
        inc["summary"] = summary
        inc["recommendation"] = recommendation
        inc["priority_score"] = priority["score"]
        inc["priority_label"] = priority["label"]
        inc["last_update"] = now

        if inc["status"] != "RESOLVED":
            inc["status"] = highest_status(inc["status"], status)

        add_history(
            inc,
            "updated",
            f"Updated from {alert['type']} alert",
            now,
        )

    incident_store.save_incident_record(incidents[key])
    return incidents[key]


def build_incident_summary(alert):
    alert_type = alert["type"]
    user = alert["user"]

    if alert_type == "LATERAL_MOVEMENT_SSH":
        return f"{user} executed SSH to {alert.get('remote_target', '')}"

    if alert_type == "HOST_COMPROMISE_CRITICAL":
        return f"{user} likely compromised after successful login and privilege escalation"

    if alert_type == "PRIVILEGE_ESCALATION":
        return f"{user} executed {alert.get('command', '')} as root"

    if alert_type == "PORT_SCAN":
        return f"Port scan detected from {alert['ip']}"

    return f"{alert_type} detected for {user}"


def build_incident_recommendation(alert):
    return ACTIONABLE_RECOMMENDATIONS.get(
        alert["type"],
        triage_recommendation(alert),
    )


def default_checklist(alert_type, context=None):
    if alert_type == "DATA_EXFILTRATION_CONFIRMED":
        return exfiltration_checklist(context or {})

    return [
        {"name": step, "complete": False}
        for step in ALERT_CHECKLIST_STEPS.get(alert_type, GENERIC_CHECKLIST_STEPS)
    ]


def exfiltration_checklist(context):
    evidence = context.get("evidence") or {}
    steps = [
        contextual_step("Verify user legitimacy", context.get("user")),
        contextual_step("Review executed command", evidence.get("command") or context.get("command")),
        contextual_step("Validate destination", evidence.get("remote_target") or context.get("remote_target")),
        contextual_step("Check for repeated attempts", context.get("attempts")),
        "Confirm privilege escalation context",
    ]
    return [{"name": step, "complete": False} for step in steps]


def contextual_step(label, value):
    if value in (None, "", [], {}):
        return label
    return f"{label}: {value}"


def ensure_checklist(incident):
    checklist = incident.get("checklist") or default_checklist(incident["alert_type"], incident)
    incident["checklist"] = checklist
    return checklist


def checklist_for_updated_alert(incident, alert_type):
    checklist = ensure_checklist(incident)
    if alert_type != "DATA_EXFILTRATION_CONFIRMED":
        return checklist
    if any(item.get("complete") for item in checklist):
        return checklist

    exfil_steps = {item["name"] for item in default_checklist(alert_type, incident)}
    current_steps = {item["name"] for item in checklist}
    if current_steps == exfil_steps:
        return checklist
    return default_checklist(alert_type, incident)


def compute_priority(alert):
    score = PRIORITY_BASE_SCORE.get(alert.get("severity"), 0)
    alert_type = alert.get("type")

    if alert_type == "HOST_COMPROMISE_CRITICAL":
        score += 10
    if alert_type == "LATERAL_MOVEMENT_SSH":
        score += 5
    if alert_type == "PRIVILEGE_ESCALATION":
        score += 5

    attempts = alert.get("attempts", 0)
    if attempts > 10:
        score += 10
    elif attempts > 3:
        score += 5

    score = min(score, 100)
    if score >= 90:
        label = "CRITICAL"
    elif score >= 70:
        label = "HIGH"
    elif score >= 40:
        label = "MEDIUM"
    else:
        label = "LOW"

    return {"score": score, "label": label}


def evidence_from_alert(alert):
    evidence = {
        field: alert[field]
        for field in ALERT_EVIDENCE_FIELDS
        if alert.get(field) not in (None, "", [], {})
    }

    if alert["type"] != "PORT_SCAN":
        return evidence

    ports = sorted(set(alert.get("observed_ports") or alert.get("ports") or []))
    destination_ips = sorted(set(alert.get("destination_ips") or []))
    dst_ip = alert.get("dst_ip", "")
    if dst_ip and dst_ip not in destination_ips:
        destination_ips.append(dst_ip)
        destination_ips.sort()

    evidence.update({
        "src_ip": alert["ip"],
        "dst_ip": dst_ip,
        "destination_ips": destination_ips,
        "unique_port_count": alert.get("unique_port_count", len(ports)),
        "observed_ports": ports,
        "scan_start": alert.get("scan_start", alert.get("timestamp", "")),
        "scan_end": alert.get("scan_end", alert.get("timestamp", "")),
    })
    return evidence


def merge_evidence(existing, alert):
    incoming = evidence_from_alert(alert)
    if not incoming:
        return existing or {}

    existing = existing or {}
    merged = dict(existing)
    if "observed_ports" not in incoming:
        merged.update(incoming)
        return merged

    observed_ports = sorted(set(existing.get("observed_ports", [])) | set(incoming["observed_ports"]))
    destination_ips = sorted(
        set(existing.get("destination_ips", [])) | set(incoming.get("destination_ips", []))
    )

    merged.update(incoming)
    merged["observed_ports"] = observed_ports
    merged["unique_port_count"] = len(observed_ports)
    merged["destination_ips"] = destination_ips
    if len(destination_ips) == 1:
        merged["dst_ip"] = destination_ips[0]
    elif len(destination_ips) > 1:
        merged["dst_ip"] = ""

    if existing.get("scan_start"):
        merged["scan_start"] = min(existing["scan_start"], incoming["scan_start"])
    merged["scan_end"] = max(existing.get("scan_end", ""), incoming["scan_end"])
    return merged


def persist_incident(incident):
    ensure_checklist(incident)
    incident_store.save_incident_record(incident)
    incidents[(incident["ip"], incident["user"])] = incident
    return incident


def reset_persistence():
    incidents.clear()
    incident_store.reset_persistence()


incidents.update(load_incidents())
