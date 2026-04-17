from collections import defaultdict
import os
import shlex


# store recon commands per user
commands = defaultdict(list)
last_alert_time = {}

RECON_COMMANDS = {"whoami", "id", "uname", "netstat", "ss", "ps", "sudo -l"}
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

    commands[user].append((timestamp, recon_command))
    commands[user] = [
        entry for entry in commands[user]
        if (timestamp - entry[0]).total_seconds() <= WINDOW_SECONDS
    ]

    if len(commands[user]) < COMMAND_THRESHOLD:
        return None

    if user in last_alert_time:
        if (timestamp - last_alert_time[user]).total_seconds() < COOLDOWN_SECONDS:
            return None

    last_alert_time[user] = timestamp
    start_time = commands[user][0][0]

    return {
        "type": "RECON_COMMAND_BURST",
        "severity": "MEDIUM",
        "ip": event["ip"],
        "user": user,
        "attempts": len(commands[user]),
        "commands": [entry[1] for entry in commands[user]],
        "timeline": [entry[0].strftime("%H:%M:%S") for entry in commands[user]],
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

    names = [os.path.basename(part) for part in parts]

    if names[:2] == ["sudo", "-l"]:
        return "sudo -l"

    name = names[0]
    if name in RECON_COMMANDS:
        return name

    return None
