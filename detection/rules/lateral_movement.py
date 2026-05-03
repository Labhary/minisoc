import os
import re
import shlex


last_alert_time = {}
compromised_sessions = {}

COOLDOWN_SECONDS = 30
COMPROMISE_WINDOW_SECONDS = 30 * 60
REMOTE_SSH_TARGET = re.compile(r"^[^@\s:]+@[^@\s:]+$")
REMOTE_PATH_TARGET = re.compile(r"^[^@\s:]+@[^@\s:]+:.+")
SSH_OPTIONS_WITH_VALUE = {
    "-b",
    "-c",
    "-e",
    "-f",
    "-i",
    "-j",
    "-l",
    "-m",
    "-o",
    "-p",
    "-q",
    "-s",
    "-w",
}


def detect(event):
    if event["event_type"] not in ["shell_command", "privilege_escalation", "outbound_transfer"]:
        return None

    timestamp = event["timestamp"]
    key = (event["ip"], event["user"])
    if event["event_type"] == "privilege_escalation" and event.get("ssh_session"):
        compromised_sessions[key] = timestamp

    command = event.get("command", "")
    finding = lateral_movement_finding(command)
    if not finding:
        return None

    alert_key = (event["ip"], event["user"], command)
    if alert_key in last_alert_time:
        if (timestamp - last_alert_time[alert_key]).total_seconds() < COOLDOWN_SECONDS:
            return None

    last_alert_time[alert_key] = timestamp
    severity = "CRITICAL" if after_compromise(event) else "HIGH"

    return {
        "type": "LATERAL_MOVEMENT_SSH",
        "severity": severity,
        "ip": event["ip"],
        "user": event["user"],
        "attempts": 1,
        "command": command,
        "remote_target": finding["target"],
        "tool": finding["tool"],
        "timeline": [timestamp.strftime("%H:%M:%S")],
        "start": timestamp.strftime("%H:%M:%S"),
        "end": timestamp.strftime("%H:%M:%S"),
        "duration": 0,
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S")
    }


def after_compromise(event):
    key = (event["ip"], event["user"])
    compromised_at = compromised_sessions.get(key)
    if not compromised_at:
        return False

    age = (event["timestamp"] - compromised_at).total_seconds()
    return 0 <= age <= COMPROMISE_WINDOW_SECONDS


def lateral_movement_finding(command):
    try:
        parts = shlex.split(command)
    except ValueError:
        return None

    if not parts:
        return None

    tool = os.path.basename(parts[0]).lower()
    if tool == "ssh":
        target = _ssh_target(parts[1:])
    elif tool in {"scp", "rsync"}:
        target = _remote_path_target(parts[1:])
    else:
        return None

    if not target:
        return None

    return {"tool": tool, "target": target}


def _ssh_target(args):
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg == "--":
            continue
        if arg in SSH_OPTIONS_WITH_VALUE:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        if REMOTE_SSH_TARGET.match(arg):
            return arg.split("@", 1)[1]
    return None


def _remote_path_target(args):
    for arg in args:
        if arg.startswith("-"):
            continue
        if REMOTE_PATH_TARGET.match(arg):
            return arg
    return None
