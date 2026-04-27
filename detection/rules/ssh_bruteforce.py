from collections import defaultdict
from datetime import datetime


# store attempts per (ip, user)
attempts = defaultdict(list)
spray_attempts = defaultdict(list)

# prevent alert spam
last_alert_time = {}
last_alert_attempts = {}
last_spray_alert_time = {}

BRUTE_FORCE_MEDIUM_THRESHOLD = 5
BRUTE_FORCE_HIGH_THRESHOLD = 10
PASSWORD_SPRAY_USER_THRESHOLD = 4
WINDOW_SECONDS = 60
COOLDOWN_SECONDS = 30


def detect(event):
    """
    event = {
        'timestamp': datetime,
        'user': str,
        'ip': str
    }
    """

    timestamp = event["timestamp"]
    user = event["user"]
    ip = event["ip"]
    event_type = event["event_type"]

    key = (ip, user)

    # ONLY count failed attempts
    if event_type == "failed_login":
        attempts[key].append(timestamp)
        spray_attempts[ip].append((timestamp, user))

        # keep only last 60 seconds
        attempts[key] = [
            t for t in attempts[key]
            if (timestamp - t).total_seconds() <= WINDOW_SECONDS
        ]
        spray_attempts[ip] = [
            attempt for attempt in spray_attempts[ip]
            if (timestamp - attempt[0]).total_seconds() <= WINDOW_SECONDS
        ]

        spray_alert = detect_password_spray(timestamp, ip)
        if spray_alert:
            return spray_alert

    # keep only last 60 seconds
    attempts[key] = [
        t for t in attempts[key]
        if (timestamp - t).total_seconds() <= WINDOW_SECONDS
    ]

    # trigger ONLY when reaching 5 attempts
    if len(attempts[key]) >= BRUTE_FORCE_MEDIUM_THRESHOLD and event_type in ["failed_login", "success_login"]:

        # anti-spam (30s)
        if key in last_alert_time:
            if (timestamp - last_alert_time[key]).total_seconds() < COOLDOWN_SECONDS:
                escalated_to_high = (
                    event_type == "failed_login"
                    and len(attempts[key]) >= BRUTE_FORCE_HIGH_THRESHOLD
                    and last_alert_attempts.get(key, 0) < BRUTE_FORCE_HIGH_THRESHOLD
                )
                # allow success events to pass
                if event_type != "success_login" and not escalated_to_high:
                    return None

        last_alert_time[key] = timestamp
        last_alert_attempts[key] = len(attempts[key])

        # timeline
        timeline = [t.strftime("%H:%M:%S") for t in attempts[key]]

        start_time = attempts[key][0]
        end_time = timestamp if event_type == "success_login" else attempts[key][-1]
        duration = int((end_time - start_time).total_seconds())
        alert_type = "SSH_BRUTE_FORCE_COMPROMISED" if event_type == "success_login" else "SSH_BRUTE_FORCE"
        if event_type == "success_login":
            severity = "CRITICAL"
        elif len(attempts[key]) >= BRUTE_FORCE_HIGH_THRESHOLD:
            severity = "HIGH"
        else:
            severity = "MEDIUM"

        # return alert object instead of printing
        return {
            "type": alert_type,
            "severity": severity,
            "ip": ip,
            "user": user,
            "attempts": len(attempts[key]),
            "timeline": timeline,
            "start": start_time.strftime("%H:%M:%S"),
            "end": end_time.strftime("%H:%M:%S"),
            "duration": duration,
            "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S")
        }

    return None


def detect_password_spray(timestamp, ip):
    usernames = sorted({attempt[1] for attempt in spray_attempts[ip]})
    if len(usernames) < PASSWORD_SPRAY_USER_THRESHOLD:
        return None

    if ip in last_spray_alert_time:
        if (timestamp - last_spray_alert_time[ip]).total_seconds() < COOLDOWN_SECONDS:
            return None

    last_spray_alert_time[ip] = timestamp
    start_time = spray_attempts[ip][0][0]

    return {
        "type": "SSH_PASSWORD_SPRAY",
        "severity": "CRITICAL",
        "ip": ip,
        "user": "multiple",
        "attempts": len(usernames),
        "usernames": usernames,
        "timeline": [attempt[0].strftime("%H:%M:%S") for attempt in spray_attempts[ip]],
        "start": start_time.strftime("%H:%M:%S"),
        "end": timestamp.strftime("%H:%M:%S"),
        "duration": int((timestamp - start_time).total_seconds()),
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S")
    }
