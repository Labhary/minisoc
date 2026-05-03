from collections import defaultdict
import os
import shlex


# store recon commands per user/source
commands = defaultdict(list)
last_alert_time = {}

RECON_COMMANDS = {
    "whoami",
    "id",
    "hostname",
    "uname",
    "ip",
    "ifconfig",
    "ss",
    "netstat",
    "ps",
    "users",
    "who",
    "w",
    "groups",
    "env",
    "arp",
    "route",
}
COMMAND_THRESHOLD = 4
WINDOW_SECONDS = 60
COOLDOWN_SECONDS = 30


def detect(event):
    if event["event_type"] not in ["shell_command", "privilege_escalation"]:
        return None

    command = event.get("command", "")
    recon_command = _recon_command(command)

    if not recon_command:
        return None

    timestamp = event["timestamp"]
    user = event["user"]
    key = (event.get("ip", "local"), user)

    commands[key].append((timestamp, recon_command))
    commands[key] = [
        entry for entry in commands[key]
        if (timestamp - entry[0]).total_seconds() <= WINDOW_SECONDS
    ]

    if len(commands[key]) < COMMAND_THRESHOLD:
        return None

    if key in last_alert_time:
        if (timestamp - last_alert_time[key]).total_seconds() < COOLDOWN_SECONDS:
            return None

    last_alert_time[key] = timestamp
    start_time = commands[key][0][0]

    return {
        "type": "RECON_COMMAND_BURST",
        "severity": "MEDIUM",
        "ip": event["ip"],
        "user": user,
        "attempts": len(commands[key]),
        "commands": [entry[1] for entry in commands[key]],
        "timeline": [entry[0].strftime("%H:%M:%S") for entry in commands[key]],
        "start": start_time.strftime("%H:%M:%S"),
        "end": timestamp.strftime("%H:%M:%S"),
        "duration": int((timestamp - start_time).total_seconds()),
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S")
    }


def _recon_command(command):
    try:
        parts = shlex.split(command)
    except ValueError:
        return None

    if not parts:
        return None

    name = os.path.basename(parts[0]).lower()

    if name in RECON_COMMANDS:
        return name

    if name == "cat" and len(parts) >= 2:
        paths = set(parts[1:])
        if "/etc/passwd" in paths:
            return "cat /etc/passwd"
        if "/etc/shadow" in paths:
            return "cat /etc/shadow"

    if name == "ls" and len(parts) >= 2 and "/home" in parts[1:]:
        return "ls /home"

    if name == "find" and _is_find_root_name_search(parts):
        return "find / -name"

    return None


def _is_find_root_name_search(parts):
    if len(parts) < 4:
        return False

    if parts[1] != "/":
        return False

    return "-name" in parts[2:]
