from collections import defaultdict
import ipaddress


# store probed ports per source IP
probes = defaultdict(list)
aggregate_scans = {}
protected_hosts = set()

# prevent alert spam
last_alert_time = {}
last_alert_ports = {}

PORT_THRESHOLD = 5
WINDOW_SECONDS = 60
COOLDOWN_SECONDS = 30
AGGREGATION_IDLE_SECONDS = 300
EPHEMERAL_PORT_START = 32768


def detect(event):
    if event["event_type"] != "port_probe":
        return None
    if not is_inbound_scan_probe(event):
        return None

    timestamp = event["timestamp"]
    ip = event["ip"]
    port = event["port"]
    dst_ip = event.get("dst_ip", "")

    scan = aggregate_scan(ip, timestamp, port, dst_ip)
    probes[ip].append((timestamp, port, dst_ip))
    probes[ip] = [
        probe for probe in probes[ip]
        if (timestamp - probe[0]).total_seconds() <= WINDOW_SECONDS
    ]

    unique_ports = sorted({probe[1] for probe in probes[ip]})
    if len(unique_ports) < PORT_THRESHOLD:
        return None

    aggregate_ports = sorted(scan["ports"])
    aggregate_destination_ips = sorted(scan["destination_ips"])
    aggregate_count = len(aggregate_ports)
    previously_alerted_ports = last_alert_ports.get(ip, set())
    has_new_ports = bool(scan["ports"] - previously_alerted_ports)

    if ip in last_alert_time:
        in_cooldown = (timestamp - last_alert_time[ip]).total_seconds() < COOLDOWN_SECONDS
        if in_cooldown and not has_new_ports:
            return None

    last_alert_time[ip] = timestamp
    last_alert_ports[ip] = set(scan["ports"])
    start_time = scan["start"]
    severity = "CRITICAL" if aggregate_count >= 20 else "HIGH"

    return {
        "type": "PORT_SCAN",
        "severity": severity,
        "ip": ip,
        "user": "unknown",
        "attempts": aggregate_count,
        "unique_port_count": aggregate_count,
        "ports": aggregate_ports,
        "observed_ports": aggregate_ports,
        "src_ip": ip,
        "dst_ip": aggregate_destination_ips[0] if len(aggregate_destination_ips) == 1 else "",
        "destination_ips": aggregate_destination_ips,
        "scan_start": start_time.strftime("%Y-%m-%d %H:%M:%S"),
        "scan_end": timestamp.strftime("%Y-%m-%d %H:%M:%S"),
        "timeline": [probe[0].strftime("%H:%M:%S") for probe in probes[ip]],
        "start": start_time.strftime("%H:%M:%S"),
        "end": timestamp.strftime("%H:%M:%S"),
        "duration": int((timestamp - start_time).total_seconds()),
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S")
    }


def aggregate_scan(ip, timestamp, port, dst_ip):
    scan = aggregate_scans.get(ip)
    if not scan or (timestamp - scan["last_seen"]).total_seconds() > AGGREGATION_IDLE_SECONDS:
        scan = {
            "start": timestamp,
            "last_seen": timestamp,
            "ports": set(),
            "destination_ips": set(),
        }
        aggregate_scans[ip] = scan

    scan["last_seen"] = timestamp
    scan["ports"].add(port)
    if dst_ip:
        scan["destination_ips"].add(dst_ip)
    return scan


def is_inbound_scan_probe(event):
    src_ip = event.get("src_ip") or event.get("ip")
    dst_ip = event.get("dst_ip", "")
    dst_port = event.get("dst_port") or event.get("port")

    if not src_ip or not dst_ip or src_ip == dst_ip:
        return False
    if is_non_unicast_ip(src_ip) or is_non_unicast_ip(dst_ip):
        return False

    if is_protected_host_observation(event):
        protected_hosts.add(dst_ip)

    if src_ip in protected_hosts:
        return False
    if dst_ip not in protected_hosts:
        return False

    return True


def is_protected_host_observation(event):
    dst_ip = event.get("dst_ip", "")
    dst_port = event.get("dst_port") or event.get("port")
    return (
        event.get("action") == "BLOCK"
        and dst_ip
        and dst_port < EPHEMERAL_PORT_START
        and not is_non_unicast_ip(dst_ip)
    )


def is_non_unicast_ip(value):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return True

    if ip.is_loopback or ip.is_multicast or ip.is_unspecified:
        return True
    if ip.version == 4 and (str(ip) == "255.255.255.255" or str(ip).endswith(".255")):
        return True
    return False
