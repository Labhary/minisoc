last_alert_time = {}

COOLDOWN_SECONDS = 30
HARMLESS_LOG_VIEWERS = (
    "/bin/cat",
    "/bin/less",
    "/bin/tail",
    "/usr/bin/cat",
    "/usr/bin/less",
    "/usr/bin/tail",
)


def detect(event):
    if event["event_type"] != "privilege_escalation":
        return None

    timestamp = event["timestamp"]
    user = event["user"]
    command = event.get("command", "root auth event")

    if is_harmless_log_view(command):
        return None

    if user in last_alert_time:
        if (timestamp - last_alert_time[user]).total_seconds() < COOLDOWN_SECONDS:
            return None

    last_alert_time[user] = timestamp

    return {
        "type": "PRIVILEGE_ESCALATION",
        "severity": "CRITICAL",
        "ip": event["ip"],
        "user": user,
        "attempts": 1,
        "command": command,
        "timeline": [timestamp.strftime("%H:%M:%S")],
        "start": timestamp.strftime("%H:%M:%S"),
        "end": timestamp.strftime("%H:%M:%S"),
        "duration": 0,
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S")
    }


def is_harmless_log_view(command):
    parts = command.split()
    if not parts or parts[0] not in HARMLESS_LOG_VIEWERS:
        return False
    return any(part.startswith("/var/log/") for part in parts[1:])
