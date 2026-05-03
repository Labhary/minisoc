import os
import shlex


last_alert_time = {}

COOLDOWN_SECONDS = 30
HARMLESS_LOG_VIEWERS = (
    "cat",
    "less",
    "tail",
    "grep",
)
HARMLESS_LOG_COMMANDS = ("journalctl",)
LOG_PATH_PREFIXES = ("/var/log/",)


def detect(event):
    if event["event_type"] != "privilege_escalation":
        return None

    timestamp = event["timestamp"]
    user = event["user"]
    command = event.get("command", "root auth event")

    if is_harmless_log_view(command) or is_minisoc_operator_command(command):
        return None

    if user in last_alert_time:
        if (timestamp - last_alert_time[user]).total_seconds() < COOLDOWN_SECONDS:
            return None

    last_alert_time[user] = timestamp

    alert = {
        "type": "PRIVILEGE_ESCALATION",
        "severity": "CRITICAL",
        "ip": alert_ip(event),
        "user": user,
        "attempts": 1,
        "command": command,
        "timeline": [timestamp.strftime("%H:%M:%S")],
        "start": timestamp.strftime("%H:%M:%S"),
        "end": timestamp.strftime("%H:%M:%S"),
        "duration": 0,
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S")
    }
    if event.get("ssh_session"):
        alert["ssh_session"] = event["ssh_session"]
    return alert


def is_harmless_log_view(command):
    try:
        parts = shlex.split(command)
    except ValueError:
        return False

    if not parts:
        return False

    executable = os.path.basename(parts[0])
    if executable in HARMLESS_LOG_COMMANDS:
        return True

    if executable not in HARMLESS_LOG_VIEWERS:
        return False

    return any(
        argument.startswith(LOG_PATH_PREFIXES)
        for argument in parts[1:]
    )


def is_minisoc_operator_command(command):
    try:
        parts = shlex.split(command)
    except ValueError:
        return False

    if len(parts) < 2:
        return False

    executable = os.path.basename(parts[0])
    if executable == "chown":
        return parts[1:] == ["-R", "juan-poker:juan-poker", "data"]

    script = os.path.basename(parts[1])
    if executable != "python3":
        return False

    if script == "main.py" and len(parts) == 2:
        return True

    if script == "cli.py" and "--reset-state" in parts[2:]:
        return True

    return False


def alert_ip(event):
    src_ip = event.get("src_ip")
    if src_ip and src_ip != "local":
        return src_ip
    return event["ip"]
