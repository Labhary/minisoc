from datetime import datetime
import os
import pwd
import re
import shlex

failed_pattern = re.compile(r"Failed password for (invalid user )?([^\s]+) from ([\d\.]+) port (\d+)")
success_pattern = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive(?:/[^\s]+)?) "
    r"for (?P<user>[^\s]+) from (?P<src_ip>[\d\.]+) port (?P<src_port>\d+)"
)
ufw_action_pattern = re.compile(r"\[UFW\s+([A-Z]+)\]")
key_value_pattern = re.compile(r"\b([A-Z]+)=([^\s]+)")
sudo_pattern = re.compile(r"sudo:\s+([^\s]+)\s+:\s+.*USER=root ; COMMAND=(.+)")
sudo_failure_pattern = re.compile(r"sudo: pam_unix\(sudo:auth\): authentication failure; .*user=([^\s]+)")
su_pattern = re.compile(r"su: .*session opened for user root by ([^\s(]+)")
command_pattern = re.compile(r"(?:bash|sh|zsh)\[\d+\]: ([^\s:]+): COMMAND=(.+)")
outbound_transfer_pattern = re.compile(
    r"OUTBOUND_TRANSFER user=([^\s]+) SRC=([\d\.]+).*COMMAND=(.+)"
)
audit_msg_pattern = re.compile(r"\bmsg=audit\((?P<timestamp>\d+(?:\.\d+)?):(?P<id>\d+)\)")
audit_field_pattern = re.compile(r"\b([A-Za-z0-9_]+)=(\"(?:[^\"\\]|\\.)*\"|'[^']*'|[^\s]+)")
audit_execve_records = {}
emitted_audit_record_ids = set()
AUDIT_LATERAL_COMMANDS = {"ssh", "scp", "rsync"}
AUDIT_RECON_COMMANDS = {
    "whoami",
    "id",
    "hostname",
    "uname",
    "ip",
    "ifconfig",
    "ss",
    "netstat",
    "ps",
    "users",
    "who",
    "w",
    "groups",
    "env",
    "arp",
    "route",
}
AUDIT_PERSISTENCE_COMMANDS = {"crontab", "systemctl", "service"}
NOISY_AUDIT_COMMANDS = {
    "sh",
    "bash",
    "dash",
    "python3",
    "grep",
    "tail",
    "wc",
    "clear",
    "sleep",
    "true",
    "echo",
    "systemd-executor",
    "nm-dispatcher",
    "sadc",
    "sa1",
    "debian-sa1",
}


def reset_state():
    audit_execve_records.clear()
    emitted_audit_record_ids.clear()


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
        event = {
            "timestamp": timestamp,
            "user": success_match.group("user"),
            "ip": success_match.group("src_ip"),
            "src_ip": success_match.group("src_ip"),
            "src_port": int(success_match.group("src_port")),
            "event_type": "success_login",
            "raw": line
        }
        return event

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
            "src_ip": "local",
            "src_port": None,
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
            "src_ip": "local",
            "src_port": None,
            "command": command_match.group(2),
            "event_type": "shell_command",
            "raw": line
        }

    audit_event = parse_audit_command(line, timestamp)
    if audit_event:
        return audit_event

    return None


def parse_timestamp(line):
    audit_match = audit_msg_pattern.search(line)
    if audit_match:
        return datetime.fromtimestamp(float(audit_match.group("timestamp")))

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


def parse_audit_command(line, timestamp):
    audit_match = audit_msg_pattern.search(line)
    if not audit_match:
        return None

    record_id = audit_match.group("id")
    if record_id in emitted_audit_record_ids:
        return None

    fields = audit_fields(line)

    if "type=EXECVE" in line:
        command = audit_execve_command(fields)
        if not command:
            return None
        if not is_security_relevant_audit_command(command):
            return None

        record = audit_execve_records.setdefault(record_id, {})
        record["id"] = record_id
        record["timestamp"] = timestamp
        record["command"] = command
        record["raw"] = line
        return audit_shell_event(record, line)

    if "type=SYSCALL" in line:
        user = audit_user(fields)
        if not user:
            return None

        record = audit_execve_records.setdefault(record_id, {})
        record["id"] = record_id
        record["timestamp"] = timestamp
        record["user"] = user
        record["interactive"] = is_interactive_audit_tty(fields)
        record["raw"] = line
        return audit_shell_event(record, line)

    return None


def audit_fields(line):
    fields = {}
    named_fields = {}

    for key, value in audit_field_pattern.findall(line):
        parsed_value = unquote_audit_value(value)
        lower_key = key.lower()
        if key.isupper() and lower_key in {"auid", "uid", "euid", "acct", "user"}:
            named_fields[lower_key] = parsed_value
            continue
        fields[lower_key] = parsed_value

    for key, value in named_fields.items():
        fields[f"{key}_name"] = value

    return fields


def unquote_audit_value(value):
    if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
        try:
            return shlex.split(value)[0]
        except ValueError:
            return value[1:-1]
    return value


def audit_execve_command(fields):
    try:
        argc = int(fields.get("argc", "0"))
    except ValueError:
        return None

    args = []
    for index in range(argc):
        arg = fields.get(f"a{index}")
        if arg is None:
            return None
        args.append(arg)

    return " ".join(shlex.quote(arg) for arg in args)


def is_security_relevant_audit_command(command):
    try:
        parts = shlex.split(command)
    except ValueError:
        return False

    if not parts:
        return False

    name = os.path.basename(parts[0]).lower()
    if name in NOISY_AUDIT_COMMANDS:
        return False

    if name in AUDIT_LATERAL_COMMANDS:
        return True

    if name in AUDIT_RECON_COMMANDS:
        return True

    if name in AUDIT_PERSISTENCE_COMMANDS:
        return True

    if name == "cat":
        paths = set(parts[1:])
        return "/etc/passwd" in paths or "/etc/shadow" in paths

    if name == "ls":
        return "/home" in parts[1:]

    if name == "find":
        return len(parts) >= 4 and parts[1] == "/" and "-name" in parts[2:]

    return False


def is_interactive_audit_tty(fields):
    tty = fields.get("tty")
    return bool(tty and tty != "(none)")


def audit_user(fields):
    for key in ("acct_name", "user_name", "auid_name", "uid_name", "euid_name"):
        user = fields.get(key)
        if user and user not in {"unset", "-1", "4294967295"}:
            return user

    for key in ("acct", "user", "auid", "uid", "euid"):
        user = fields.get(key)
        if user and user not in {"unset", "-1", "4294967295"}:
            return resolve_user(user)
    return None


def resolve_user(user):
    if not user.isdigit():
        return user

    try:
        return pwd.getpwuid(int(user)).pw_name
    except KeyError:
        return user


def audit_shell_event(record, raw_line):
    record_id = record.get("id")
    if record_id in emitted_audit_record_ids:
        return None

    if "command" not in record or "user" not in record:
        return None

    if not record.get("interactive"):
        return None

    if record_id:
        emitted_audit_record_ids.add(record_id)

    return {
        "timestamp": record["timestamp"],
        "user": record["user"],
        "ip": "local",
        "src_ip": "local",
        "src_port": None,
        "command": record["command"],
        "audit_id": record_id,
        "event_type": "shell_command",
        "raw": raw_line,
    }
