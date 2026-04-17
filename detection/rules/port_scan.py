from collections import defaultdict


# store probed ports per source IP
probes = defaultdict(list)

# prevent alert spam
last_alert_time = {}

PORT_THRESHOLD = 5
WINDOW_SECONDS = 60
COOLDOWN_SECONDS = 30


def detect(event):
    if event["event_type"] != "port_probe":
        return None

    timestamp = event["timestamp"]
    ip = event["ip"]
    port = event["port"]

    probes[ip].append((timestamp, port))
    probes[ip] = [
        probe for probe in probes[ip]
        if (timestamp - probe[0]).total_seconds() <= WINDOW_SECONDS
    ]

    unique_ports = sorted({probe[1] for probe in probes[ip]})

    if len(unique_ports) < PORT_THRESHOLD:
        return None

    if ip in last_alert_time:
        if (timestamp - last_alert_time[ip]).total_seconds() < COOLDOWN_SECONDS:
            return None

    last_alert_time[ip] = timestamp
    start_time = probes[ip][0][0]

    return {
        "type": "PORT_SCAN",
        "severity": "HIGH",
        "ip": ip,
        "user": "unknown",
        "attempts": len(unique_ports),
        "ports": unique_ports,
        "timeline": [probe[0].strftime("%H:%M:%S") for probe in probes[ip]],
        "start": start_time.strftime("%H:%M:%S"),
        "end": timestamp.strftime("%H:%M:%S"),
        "duration": int((timestamp - start_time).total_seconds()),
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S")
    }
