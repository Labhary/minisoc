from collections import defaultdict
from datetime import datetime, timedelta


# store history per (ip, user)
history = defaultdict(list)


def add_event(event):
    key = (event["ip"], event["user"])
    history[key].append(event)

    # keep only last 60 seconds
    now = event["timestamp"]
    history[key] = [
        e for e in history[key]
        if (now - e["timestamp"]).total_seconds() <= 60
    ]


def get_timeline(ip, user):
    key = (ip, user)
    events = history.get(key, [])

    timeline = []
    success_detected = False
    compromise = False

    last_failed_time = None
    success_time = None

    for e in events:
        event_type = e["event_type"]
        timestamp = e["timestamp"]

        timeline.append({
            "time": timestamp.strftime("%H:%M:%S"),
            "event": event_type
        })

        if event_type == "failed_login":
            last_failed_time = timestamp

        if event_type == "success_login":
            success_detected = True
            success_time = timestamp

    # 🔥 Smart correlation
    if last_failed_time and success_time:
        delta = (success_time - last_failed_time).total_seconds()

        # success must happen within 10 seconds after failures
        if 0 <= delta <= 10:
            compromise = True

    return timeline, success_detected, compromise


def reset_state():
    history.clear()
