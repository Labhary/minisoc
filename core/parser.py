from datetime import datetime
import re

failed_pattern = re.compile(r"Failed password for (invalid user )?([^\s]+) from ([\d\.]+) port (\d+)")
success_pattern = re.compile(r"Accepted .* for ([^\s]+) from ([\d\.]+) port (\d+)")
ufw_action_pattern = re.compile(r"\[UFW\s+([A-Z]+)\]")
key_value_pattern = re.compile(r"\b([A-Z]+)=([^\s]+)")
sudo_pattern = re.compile(r"sudo: ([^\s]+) : .*USER=root ; COMMAND=(.+)")
sudo_failure_pattern = re.compile(r"sudo: pam_unix\(sudo:auth\): authentication failure; .*user=([^\s]+)")
su_pattern = re.compile(r"su: .*session opened for user root by ([^\s(]+)")
command_pattern = re.compile(r"(?:bash|sh|zsh)\[\d+\]: ([^\s:]+): COMMAND=(.+)")
outbound_transfer_pattern = re.compile(
    r"OUTBOUND_TRANSFER user=([^\s]+) SRC=([\d\.]+).*COMMAND=(.+)"
)


def parse_line(line):
    timestamp = parse_timestamp(line)
    if not timestamp:
        return None

    # FAILED
    failed_match = failed_pattern.search(line)
    if failed_match:
        return {
            "timestamp": timestamp,
            "user": failed_match.group(2),
            "ip": failed_match.group(3),
            "src_ip": failed_match.group(3),
            "src_port": int(failed_match.group(4)),
            "invalid_user": failed_match.group(1) is not None,
            "event_type": "failed_login",
            "raw": line
        }

    # SUCCESS
    success_match = success_pattern.search(line)
    if success_match:
        return {
            "timestamp": timestamp,
            "user": success_match.group(1),
            "ip": success_match.group(2),
            "src_ip": success_match.group(2),
            "src_port": int(success_match.group(3)),
            "event_type": "success_login",
            "raw": line
        }

    outbound_transfer_match = outbound_transfer_pattern.search(line)
    if outbound_transfer_match:
        return {
            "timestamp": timestamp,
            "user": outbound_transfer_match.group(1),
            "ip": outbound_transfer_match.group(2),
            "command": outbound_transfer_match.group(3),
            "event_type": "outbound_transfer",
            "raw": line
        }

    # PORT PROBE / FIREWALL
    firewall = parse_firewall_fields(line)
    if firewall:
        return {
            "timestamp": timestamp,
            "user": "unknown",
            "ip": firewall["src_ip"],
            "src_ip": firewall["src_ip"],
            "dst_ip": firewall["dst_ip"],
            "port": firewall["dst_port"],
            "dst_port": firewall["dst_port"],
            "protocol": firewall["protocol"],
            "action": firewall["action"],
            "event_type": "port_probe",
            "raw": line
        }

    # PRIVILEGE ESCALATION
    sudo_match = sudo_pattern.search(line)
    if sudo_match:
        return {
            "timestamp": timestamp,
            "user": sudo_match.group(1),
            "ip": "local",
            "command": sudo_match.group(2),
            "event_type": "privilege_escalation",
            "raw": line
        }

    sudo_failure_match = sudo_failure_pattern.search(line)
    if sudo_failure_match:
        return {
            "timestamp": timestamp,
            "user": sudo_failure_match.group(1),
            "ip": "local",
            "event_type": "sudo_failure",
            "raw": line
        }

    su_match = su_pattern.search(line)
    if su_match:
        return {
            "timestamp": timestamp,
            "user": su_match.group(1),
            "ip": "local",
            "command": "su root session",
            "event_type": "privilege_escalation",
            "raw": line
        }

    command_match = command_pattern.search(line)
    if command_match:
        return {
            "timestamp": timestamp,
            "user": command_match.group(1),
            "ip": "local",
            "command": command_match.group(2),
            "event_type": "shell_command",
            "raw": line
        }

    return None


def parse_timestamp(line):
    parts = line.split()
    if not parts:
        return None

    try:
        timestamp_str = parts[0].split("+")[0].split(".")[0]
        return datetime.strptime(timestamp_str, "%Y-%m-%dT%H:%M:%S")
    except ValueError:
        pass

    if len(parts) < 3:
        return None

    try:
        timestamp = datetime.strptime(" ".join(parts[:3]), "%b %d %H:%M:%S")
    except ValueError:
        return None

    return timestamp.replace(year=datetime.now().year)


def parse_firewall_fields(line):
    fields = dict(key_value_pattern.findall(line))
    src_ip = fields.get("SRC")
    dst_ip = fields.get("DST")
    dst_port = fields.get("DPT")
    protocol = fields.get("PROTO")

    if not src_ip or not dst_port:
        return None

    action_match = ufw_action_pattern.search(line)
    action = action_match.group(1) if action_match else ""
    if action not in {"BLOCK", "ALLOW"}:
        action = ""

    try:
        dst_port = int(dst_port)
    except ValueError:
        return None

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip or "",
        "dst_port": dst_port,
        "protocol": protocol or "",
        "action": action,
    }
