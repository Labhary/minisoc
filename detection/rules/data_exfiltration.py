from collections import defaultdict
import os
import shlex


# store outbound transfer activity per user
transfers = defaultdict(list)
last_alert_time = {}

TRANSFER_COMMANDS = {"scp", "rsync", "curl", "wget"}
TRANSFER_THRESHOLD = 3
WINDOW_SECONDS = 120
COOLDOWN_SECONDS = 60


def detect(event):
    if event["event_type"] not in ["shell_command", "outbound_transfer"]:
        return None

    command = event.get("command", "")
    transfer_command = _transfer_command(command)

    if not transfer_command:
        return None

    timestamp = event["timestamp"]
    user = event["user"]

    transfers[user].append((timestamp, transfer_command))
    transfers[user] = [
        entry for entry in transfers[user]
        if (timestamp - entry[0]).total_seconds() <= WINDOW_SECONDS
    ]

    if len(transfers[user]) < TRANSFER_THRESHOLD:
        return None

    if user in last_alert_time:
        if (timestamp - last_alert_time[user]).total_seconds() < COOLDOWN_SECONDS:
            return None

    last_alert_time[user] = timestamp
    start_time = transfers[user][0][0]

    return {
        "type": "POSSIBLE_DATA_EXFILTRATION",
        "severity": "HIGH",
        "ip": event["ip"],
        "user": user,
        "attempts": len(transfers[user]),
        "commands": [entry[1] for entry in transfers[user]],
        "timeline": [entry[0].strftime("%H:%M:%S") for entry in transfers[user]],
        "start": start_time.strftime("%H:%M:%S"),
        "end": timestamp.strftime("%H:%M:%S"),
        "duration": int((timestamp - start_time).total_seconds()),
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S")
    }


def _transfer_command(command):
    try:
        parts = shlex.split(command)
    except ValueError:
        return None

    if not parts:
        return None

    name = os.path.basename(parts[0])
    if name in TRANSFER_COMMANDS:
        return name

    return None
