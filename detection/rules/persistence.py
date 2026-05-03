import os
import shlex


last_alert_time = {}
compromised_sessions = {}

COOLDOWN_SECONDS = 30
COMPROMISE_WINDOW_SECONDS = 30 * 60


def detect(event):
    if event["event_type"] not in ["shell_command", "privilege_escalation"]:
        return None

    timestamp = event["timestamp"]
    key = (event["ip"], event["user"])
    if event["event_type"] == "privilege_escalation" and event.get("ssh_session"):
        compromised_sessions[key] = timestamp

    command = event.get("command", "")
    finding = persistence_finding(command)
    if not finding:
        return None

    alert_key = (finding["type"], event["ip"], event["user"])
    if alert_key in last_alert_time:
        if (timestamp - last_alert_time[alert_key]).total_seconds() < COOLDOWN_SECONDS:
            return None

    last_alert_time[alert_key] = timestamp

    severity = "CRITICAL" if after_compromise(event) else "HIGH"
    return {
        "type": finding["type"],
        "severity": severity,
        "ip": event["ip"],
        "user": event["user"],
        "attempts": 1,
        "command": command,
        "persistence_mechanism": finding["mechanism"],
        "timeline": [timestamp.strftime("%H:%M:%S")],
        "start": timestamp.strftime("%H:%M:%S"),
        "end": timestamp.strftime("%H:%M:%S"),
        "duration": 0,
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S")
    }


def after_compromise(event):
    key = (event["ip"], event["user"])
    compromised_at = compromised_sessions.get(key)
    if not compromised_at:
        return False

    age = (event["timestamp"] - compromised_at).total_seconds()
    return 0 <= age <= COMPROMISE_WINDOW_SECONDS


def persistence_finding(command):
    lowered = command.lower()
    parts = split_command(command)
    names = [os.path.basename(part).lower() for part in parts]

    if is_authorized_keys_change(lowered, names):
        return {
            "type": "PERSISTENCE_AUTHORIZED_KEYS",
            "mechanism": "SSH authorized_keys modification",
        }

    if is_cron_persistence(lowered, names):
        return {
            "type": "PERSISTENCE_CRON",
            "mechanism": "Cron persistence",
        }

    if is_admin_user_creation(lowered, names):
        return {
            "type": "PERSISTENCE_ADMIN_USER",
            "mechanism": "Sudo/admin user creation",
        }

    return None


def split_command(command):
    try:
        return shlex.split(command)
    except ValueError:
        return command.split()


def is_authorized_keys_change(lowered, names):
    if "authorized_keys" not in lowered:
        return False
    if ">" in lowered or ">>" in lowered:
        return True
    return any(name in {"tee", "cp", "mv", "touch"} for name in names)


def is_cron_persistence(lowered, names):
    if "/etc/cron" in lowered:
        return True
    if names[:2] == ["crontab", "-e"]:
        return True
    return bool(names and names[0] == "crontab" and "-l" not in lowered)


def is_admin_user_creation(lowered, names):
    admin_group = any(group in lowered for group in (" sudo", "=sudo", " admin", "=admin", " wheel", "=wheel"))
    if not admin_group:
        return False
    if any(name in {"useradd", "adduser"} for name in names):
        return True
    return any(name in {"usermod", "gpasswd"} for name in names)
