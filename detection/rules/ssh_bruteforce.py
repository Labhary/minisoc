from collections import defaultdict
from datetime import datetime


# store attempts per (ip, user)
attempts = defaultdict(list)

# prevent alert spam
last_alert_time = {}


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

        # keep only last 60 seconds
        attempts[key] = [
            t for t in attempts[key]
            if (timestamp - t).total_seconds() <= 60
        ]

    # keep only last 60 seconds
    attempts[key] = [
        t for t in attempts[key]
        if (timestamp - t).total_seconds() <= 60
    ]

    # trigger ONLY when reaching 5 attempts
    if len(attempts[key]) >= 5 and event_type in ["failed_login", "success_login"]:

        # anti-spam (30s)
        if key in last_alert_time:
            if (timestamp - last_alert_time[key]).total_seconds() < 30:
                # allow success events to pass
                if event_type != "success_login":
                    return None

        last_alert_time[key] = timestamp

        # timeline
        timeline = [t.strftime("%H:%M:%S") for t in attempts[key]]

        start_time = attempts[key][0]
        end_time = timestamp if event_type == "success_login" else attempts[key][-1]
        duration = int((end_time - start_time).total_seconds())
        alert_type = "SSH_BRUTE_FORCE_COMPROMISED" if event_type == "success_login" else "SSH_BRUTE_FORCE"
        severity = "CRITICAL" if event_type == "success_login" else "HIGH"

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
