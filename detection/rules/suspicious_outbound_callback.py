import os
import shlex


last_alert_time = {}

COOLDOWN_SECONDS = 60


def detect(event):
    if event["event_type"] not in ["shell_command", "outbound_transfer"]:
        return None

    command = event.get("command", "")
    indicator = _callback_indicator(command)
    if not indicator:
        return None

    timestamp = event["timestamp"]
    user = event["user"]

    if user in last_alert_time:
        if (timestamp - last_alert_time[user]).total_seconds() < COOLDOWN_SECONDS:
            return None

    last_alert_time[user] = timestamp

    return {
        "type": "SUSPICIOUS_OUTBOUND_CALLBACK",
        "severity": "HIGH",
        "ip": event["ip"],
        "user": user,
        "attempts": 1,
        "command": command,
        "indicator": indicator,
        "timeline": [timestamp.strftime("%H:%M:%S")],
        "start": timestamp.strftime("%H:%M:%S"),
        "end": timestamp.strftime("%H:%M:%S"),
        "duration": 0,
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S")
    }


def _callback_indicator(command):
    lowered = command.lower()
    if "/dev/tcp/" in lowered and any(shell in lowered for shell in ("bash", "sh", "zsh")):
        return "shell over /dev/tcp"

    try:
        parts = shlex.split(command)
    except ValueError:
        return None

    if not parts:
        return None

    names = [os.path.basename(part).lower() for part in parts]
    command_name = names[0]

    if "mkfifo" in lowered and any(name in {"nc", "ncat", "netcat"} for name in names):
        if any(shell in names for shell in ("sh", "bash", "zsh")):
            return "fifo netcat shell"

    if command_name in {"nc", "ncat", "netcat"}:
        if any(option in parts for option in ("-e", "-c")):
            return "netcat exec callback"

    if command_name == "socat":
        if any("exec:" in part.lower() for part in parts):
            return "socat exec callback"

    if command_name in {"python", "python3", "perl", "php", "ruby"}:
        if "socket" in lowered and ".connect(" in lowered and any(
            shell in lowered for shell in ("/bin/sh", "/bin/bash", "cmd.exe")
        ):
            return f"{command_name} socket shell"

    return None
