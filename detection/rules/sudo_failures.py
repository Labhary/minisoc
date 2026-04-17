from collections import defaultdict


# store failed sudo attempts per local user
failures = defaultdict(list)
last_alert_time = {}

FAILURE_THRESHOLD = 3
WINDOW_SECONDS = 60
COOLDOWN_SECONDS = 30


def detect(event):
    if event["event_type"] != "sudo_failure":
        return None

    timestamp = event["timestamp"]
    user = event["user"]

    failures[user].append(timestamp)
    failures[user] = [
        failure_time for failure_time in failures[user]
        if (timestamp - failure_time).total_seconds() <= WINDOW_SECONDS
    ]

    if len(failures[user]) < FAILURE_THRESHOLD:
        return None

    if user in last_alert_time:
        if (timestamp - last_alert_time[user]).total_seconds() < COOLDOWN_SECONDS:
            return None

    last_alert_time[user] = timestamp
    start_time = failures[user][0]

    return {
        "type": "REPEATED_SUDO_FAILURES",
        "severity": "HIGH",
        "ip": "local",
        "user": user,
        "attempts": len(failures[user]),
        "timeline": [failure_time.strftime("%H:%M:%S") for failure_time in failures[user]],
        "start": start_time.strftime("%H:%M:%S"),
        "end": timestamp.strftime("%H:%M:%S"),
        "duration": int((timestamp - start_time).total_seconds()),
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S")
    }
