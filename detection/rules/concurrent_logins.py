from collections import defaultdict


# store successful login source IPs per user
logins = defaultdict(list)
last_alert_time = {}

WINDOW_SECONDS = 60
COOLDOWN_SECONDS = 30


def detect(event):
    if event["event_type"] != "success_login":
        return None

    timestamp = event["timestamp"]
    user = event["user"]
    ip = event["ip"]

    logins[user].append((timestamp, ip))
    logins[user] = [
        login for login in logins[user]
        if (timestamp - login[0]).total_seconds() <= WINDOW_SECONDS
    ]

    unique_ips = sorted({login[1] for login in logins[user]})

    if len(unique_ips) < 2:
        return None

    if user in last_alert_time:
        if (timestamp - last_alert_time[user]).total_seconds() < COOLDOWN_SECONDS:
            return None

    last_alert_time[user] = timestamp
    start_time = logins[user][0][0]

    return {
        "type": "POSSIBLE_SESSION_HIJACK",
        "severity": "HIGH",
        "ip": ip,
        "user": user,
        "attempts": len(logins[user]),
        "source_ips": unique_ips,
        "timeline": [login[0].strftime("%H:%M:%S") for login in logins[user]],
        "start": start_time.strftime("%H:%M:%S"),
        "end": timestamp.strftime("%H:%M:%S"),
        "duration": int((timestamp - start_time).total_seconds()),
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S")
    }
