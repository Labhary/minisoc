from collections import defaultdict


# store invalid usernames tried per source IP
attempts = defaultdict(list)
last_alert_time = {}

USER_THRESHOLD = 4
WINDOW_SECONDS = 60
COOLDOWN_SECONDS = 30


def detect(event):
    if event["event_type"] != "failed_login" or not event.get("invalid_user"):
        return None

    timestamp = event["timestamp"]
    ip = event["ip"]
    user = event["user"]

    attempts[ip].append((timestamp, user))
    attempts[ip] = [
        attempt for attempt in attempts[ip]
        if (timestamp - attempt[0]).total_seconds() <= WINDOW_SECONDS
    ]

    usernames = sorted({attempt[1] for attempt in attempts[ip]})

    if len(usernames) < USER_THRESHOLD:
        return None

    if ip in last_alert_time:
        if (timestamp - last_alert_time[ip]).total_seconds() < COOLDOWN_SECONDS:
            return None

    last_alert_time[ip] = timestamp
    start_time = attempts[ip][0][0]

    return {
        "type": "INVALID_USER_SPRAY",
        "severity": "HIGH",
        "ip": ip,
        "user": "multiple",
        "attempts": len(usernames),
        "usernames": usernames,
        "timeline": [attempt[0].strftime("%H:%M:%S") for attempt in attempts[ip]],
        "start": start_time.strftime("%H:%M:%S"),
        "end": timestamp.strftime("%H:%M:%S"),
        "duration": int((timestamp - start_time).total_seconds()),
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S")
    }
