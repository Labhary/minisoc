from collections import defaultdict


# baseline successful login hours per user during the current process
login_hours = defaultdict(list)
last_alert_time = {}

MIN_BASELINE_LOGINS = 3
UNUSUAL_HOUR_DISTANCE = 4
COOLDOWN_SECONDS = 30 * 60


def detect(event):
    if event["event_type"] != "success_login":
        return None

    timestamp = event["timestamp"]
    user = event["user"]
    ip = event["ip"]
    hour = timestamp.hour
    baseline = login_hours[user]

    if len(baseline) < MIN_BASELINE_LOGINS:
        baseline.append(hour)
        return None

    distance = min(_hour_distance(hour, known_hour) for known_hour in baseline)
    baseline.append(hour)

    if distance < UNUSUAL_HOUR_DISTANCE:
        return None

    if user in last_alert_time:
        if (timestamp - last_alert_time[user]).total_seconds() < COOLDOWN_SECONDS:
            return None

    last_alert_time[user] = timestamp

    return {
        "type": "UNUSUAL_LOGIN_TIME",
        "severity": "MEDIUM",
        "ip": ip,
        "user": user,
        "attempts": 1,
        "login_hour": hour,
        "known_hours": sorted(set(baseline[:-1])),
        "timeline": [timestamp.strftime("%H:%M:%S")],
        "start": timestamp.strftime("%H:%M:%S"),
        "end": timestamp.strftime("%H:%M:%S"),
        "duration": 0,
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S")
    }


def _hour_distance(first, second):
    distance = abs(first - second)
    return min(distance, 24 - distance)
