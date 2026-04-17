from collections import defaultdict


# baseline successful login IPs per user during the current process
known_ips = defaultdict(set)


def detect(event):
    if event["event_type"] != "success_login":
        return None

    timestamp = event["timestamp"]
    user = event["user"]
    ip = event["ip"]

    if not known_ips[user]:
        known_ips[user].add(ip)
        return None

    if ip in known_ips[user]:
        return None

    previous_ips = sorted(known_ips[user])
    known_ips[user].add(ip)

    return {
        "type": "SUSPICIOUS_LOGIN_NEW_IP",
        "severity": "MEDIUM",
        "ip": ip,
        "user": user,
        "attempts": 1,
        "previous_ips": previous_ips,
        "timeline": [timestamp.strftime("%H:%M:%S")],
        "start": timestamp.strftime("%H:%M:%S"),
        "end": timestamp.strftime("%H:%M:%S"),
        "duration": 0,
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S")
    }
