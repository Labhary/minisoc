from datetime import datetime
import re

failed_pattern = re.compile(r"Failed password for (invalid user )?([^\s]+) from ([\d\.]+)")
success_pattern = re.compile(r"Accepted .* for ([^\s]+) from ([\d\.]+)")
port_probe_pattern = re.compile(r"SRC=([\d\.]+).*DPT=(\d+)")
sudo_pattern = re.compile(r"sudo: ([^\s]+) : .*USER=root ; COMMAND=(.+)")
sudo_failure_pattern = re.compile(r"sudo: pam_unix\(sudo:auth\): authentication failure; .*user=([^\s]+)")
su_pattern = re.compile(r"su: .*session opened for user root by ([^\s(]+)")
command_pattern = re.compile(r"(?:bash|sh|zsh)\[\d+\]: ([^\s:]+): COMMAND=(.+)")
outbound_transfer_pattern = re.compile(
    r"OUTBOUND_TRANSFER user=([^\s]+) SRC=([\d\.]+).*COMMAND=(.+)"
)


def parse_line(line):
    parts = line.split()

    # safer timestamp extraction
    try:
        raw_ts = parts[0]
        timestamp_str = raw_ts.split("+")[0].split(".")[0]
        timestamp = datetime.strptime(timestamp_str, "%Y-%m-%dT%H:%M:%S")
    except Exception:
        return None

    # FAILED
    failed_match = failed_pattern.search(line)
    if failed_match:
        return {
            "timestamp": timestamp,
            "user": failed_match.group(2),
            "ip": failed_match.group(3),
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
    port_probe_match = port_probe_pattern.search(line)
    if port_probe_match:
        return {
            "timestamp": timestamp,
            "user": "unknown",
            "ip": port_probe_match.group(1),
            "port": int(port_probe_match.group(2)),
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
