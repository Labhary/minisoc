from datetime import datetime
from core import incident_store

# store incidents per (ip, user)
VALID_STATUSES = {"OPEN", "INVESTIGATING", "RESOLVED"}
SEVERITY_RANK = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}
STATUS_RANK = {
    "OPEN": 1,
    "INVESTIGATING": 2,
    "RESOLVED": 3,
}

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


def resolve_incident(incident_id, note="Resolved from CLI"):
    incident = get_incident(incident_id)
    if not incident:
        return None

    now = current_time()
    incident["status"] = "RESOLVED"
    incident["last_update"] = now
    incident.setdefault("notes", []).append({
        "time": now,
        "note": note,
    })
    add_history(incident, "resolved", note, now)
    incident_store.save_incident_record(incident)
    incidents[(incident["ip"], incident["user"])] = incident
    return incident


def incident_status(alert, compromise):
    if alert.get("severity") == "CRITICAL" or compromise:
        return "INVESTIGATING"
    return "OPEN"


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
    key = get_incident_key(alert)
    now = current_time()
    status = incident_status(alert, compromise)

    # NEW incident
    if key not in incidents:
        incidents[key] = {
            "id": None,
            "legacy_id": get_legacy_incident_id(alert),
            "ip": alert["ip"],
            "user": alert["user"],
            "alert_type": alert["type"],
            "severity": alert["severity"],
            "start": alert["start"],
            "end": alert["end"],
            "attempts": alert["attempts"],
            "timeline": timeline,
            "status": status,
            "last_update": now,
            "notes": [],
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

        inc["alert_type"] = alert["type"]
        inc["severity"] = highest_severity(inc["severity"], alert["severity"])
        inc["end"] = alert["end"]
        inc["attempts"] = alert["attempts"]
        inc["timeline"] = timeline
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


def reset_persistence():
    incidents.clear()
    incident_store.reset_persistence()


incidents.update(load_incidents())
