from collections import defaultdict
from datetime import datetime, timedelta
import os


# store history per (ip, user)
history = defaultdict(list)
active_ssh_sessions = {}

SESSION_WINDOW_SECONDS = 30 * 60
SSH_ENRICHED_EVENT_TYPES = {
    "privilege_escalation",
    "shell_command",
    "outbound_transfer",
}


def add_event(event):
    enrich_local_event_with_ssh_source(event)

    key = (event["ip"], event["user"])

    # keep only last 60 seconds
    now = event["timestamp"]
    history[key] = [
        e for e in history[key]
        if (now - e["timestamp"]).total_seconds() <= 60
    ]

    event_key = timeline_event_key(event)
    if event_key in {timeline_event_key(e) for e in history[key]}:
        return

    history[key].append(event)


def get_timeline(ip, user):
    key = (ip, user)
    events = history.get(key, [])

    timeline = []
    seen_events = set()
    success_detected = False
    compromise = False

    last_failed_time = None
    success_time = None

    for e in events:
        event_key = timeline_event_key(e)
        if event_key in seen_events:
            continue
        seen_events.add(event_key)

        event_type = e["event_type"]
        timestamp = e["timestamp"]

        timeline.append({
            "time": timestamp.strftime("%H:%M:%S"),
            "event": timeline_event_label(e)
        })

        if event_type == "failed_login":
            last_failed_time = timestamp

        if event_type == "success_login":
            success_detected = True
            success_time = timestamp

    # 🔥 Smart correlation
    if last_failed_time and success_time:
        delta = (success_time - last_failed_time).total_seconds()

        # success must happen within 10 seconds after failures
        if 0 <= delta <= 10:
            compromise = True

    return timeline, success_detected, compromise


def reset_state():
    history.clear()
    active_ssh_sessions.clear()


def enrich_local_event_with_ssh_source(event):
    if event["event_type"] == "success_login":
        active_ssh_sessions[event["user"]] = event
        return

    if event["event_type"] not in SSH_ENRICHED_EVENT_TYPES and event.get("ip") != "local":
        return

    session = active_ssh_sessions.get(event["user"])
    if not session:
        return

    age = (event["timestamp"] - session["timestamp"]).total_seconds()
    if age < 0 or age > SESSION_WINDOW_SECONDS:
        return

    event["ip"] = session["ip"]
    event["src_ip"] = session.get("src_ip", session["ip"])
    event["src_port"] = session.get("src_port")
    event["ssh_session"] = {
        "timestamp": session["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
        "ip": session["ip"],
        "src_ip": session.get("src_ip", session["ip"]),
        "src_port": session.get("src_port"),
        "user": session["user"],
    }


def timeline_event_key(event):
    timestamp = event["timestamp"].replace(microsecond=0)
    return (
        event.get("event_type"),
        timestamp,
        event.get("user"),
        event.get("ip"),
        event.get("command"),
    )


def timeline_event_label(event):
    event_type = event["event_type"]
    command = event.get("command", "")

    if event_type == "shell_command" and command:
        return command

    if event_type == "privilege_escalation" and command:
        parts = command.split(maxsplit=1)
        command_name = os.path.basename(parts[0])
        if len(parts) == 1:
            return f"sudo {command_name}"
        return f"sudo {command_name} {parts[1]}"

    return event_type
