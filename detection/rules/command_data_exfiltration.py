import os
import re
import shlex

from detection.rules import lateral_movement


EXFIL_TOOLS = {"scp", "rsync", "curl", "wget"}
URL_TARGET = re.compile(r"^[a-z][a-z0-9+.-]*://([^/\s]+)", re.IGNORECASE)


def detect(event):
    if event["event_type"] != "shell_command":
        return None

    command = event.get("command", "")
    finding = data_exfiltration_finding(command)
    if not finding:
        return None

    timestamp = event["timestamp"]
    return {
        "type": "DATA_EXFILTRATION_ATTEMPT",
        "severity": "HIGH",
        "ip": event["ip"],
        "user": event["user"],
        "attempts": 1,
        "command": command,
        "remote_target": finding["target"],
        "tool": finding["tool"],
        "timeline": [timestamp.strftime("%H:%M:%S")],
        "start": timestamp.strftime("%H:%M:%S"),
        "end": timestamp.strftime("%H:%M:%S"),
        "duration": 0,
        "timestamp": timestamp.strftime("%Y-%m-%d %H:%M:%S"),
    }


def data_exfiltration_finding(command):
    try:
        parts = shlex.split(command)
    except ValueError:
        return None

    for index, part in enumerate(parts):
        tool = os.path.basename(part).lower()
        if tool not in EXFIL_TOOLS:
            continue

        args = parts[index + 1:]
        target = _remote_target(tool, args)
        return {"tool": tool, "target": target or ""}

    return None


def _remote_target(tool, args):
    if tool in {"scp", "rsync"}:
        finding = lateral_movement.lateral_movement_finding(
            " ".join([tool] + [shlex.quote(arg) for arg in args])
        )
        if finding:
            return finding["target"]
        return lateral_movement._remote_path_target(args)

    return _url_target(args)


def _url_target(args):
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in {"-o", "-O", "-P", "-T", "--output", "--output-document", "--user"}:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue

        match = URL_TARGET.match(arg)
        if match:
            return match.group(1)

    return None
