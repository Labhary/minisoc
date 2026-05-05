from datetime import datetime


alert_history = []
emitted_correlations = set()


def correlate_alert(alert):
    timestamp = _parse_alert_time(alert)
    alert_history.append(alert)
    _trim_history(timestamp)

    correlated_alerts = []
    direct_correlation = _build_direct_correlation(alert)
    if direct_correlation and not _already_emitted(direct_correlation):
        correlated_alerts.append(direct_correlation)
        alert_history.append(direct_correlation)

    for previous in alert_history[:-1]:
        correlated_alert = _build_correlation(previous, alert)
        if correlated_alert and not _already_emitted(correlated_alert):
            correlated_alerts.append(correlated_alert)

    return correlated_alerts


def reset_state():
    alert_history.clear()
    emitted_correlations.clear()


def _build_correlation(first, second):
    first_type = first["type"]
    second_type = second["type"]

    if {first_type, second_type} == {"PORT_SCAN", "SSH_BRUTE_FORCE"}:
        return _same_ip_correlation(
            "MULTI_STAGE_INTRUSION",
            "CRITICAL",
            first,
            second,
            10 * 60,
        )

    if {first_type, second_type} == {"SSH_BRUTE_FORCE_COMPROMISED", "PRIVILEGE_ESCALATION"}:
        return _same_user_correlation(
            "HOST_COMPROMISE_CRITICAL",
            "CRITICAL",
            first,
            second,
            10 * 60,
        )

    if {first_type, second_type} == {"SUSPICIOUS_LOGIN_NEW_IP", "PRIVILEGE_ESCALATION"}:
        return _same_user_correlation(
            "ACCOUNT_TAKEOVER_SUSPECTED",
            "HIGH",
            first,
            second,
            30 * 60,
        )

    if {first_type, second_type} == {"HOST_COMPROMISE_CRITICAL", "DATA_EXFILTRATION_ATTEMPT"}:
        correlated = _exfiltration_confirmation(first, second)
        if correlated:
            exfil_alert = first if first_type == "DATA_EXFILTRATION_ATTEMPT" else second
            correlated["command"] = exfil_alert.get("command", "")
            correlated["remote_target"] = exfil_alert.get("remote_target", "")
            correlated["tool"] = exfil_alert.get("tool", "")
            if exfil_alert.get("attempts", 1) > 1:
                correlated["confidence"] = "HIGH"
        return correlated

    return None


def _build_direct_correlation(alert):
    if alert["type"] != "PRIVILEGE_ESCALATION":
        return None

    session = alert.get("ssh_session")
    if not session:
        return None
    if session["user"] != alert["user"]:
        return None
    if session["ip"] != alert["ip"]:
        return None

    session_time = datetime.strptime(session["timestamp"], "%Y-%m-%d %H:%M:%S")
    alert_time = _parse_alert_time(alert)
    delta = (alert_time - session_time).total_seconds()
    if delta < 0 or delta > 30 * 60:
        return None

    return {
        "type": "HOST_COMPROMISE_CRITICAL",
        "severity": "CRITICAL",
        "ip": alert["ip"],
        "user": alert["user"],
        "attempts": alert.get("attempts", 1) + 1,
        "related_alerts": ["success_login", alert["type"]],
        "timeline": [
            {"time": session_time.strftime("%H:%M:%S"), "event": "success_login"},
            {"time": alert_time.strftime("%H:%M:%S"), "event": alert["type"]},
        ],
        "start": session_time.strftime("%H:%M:%S"),
        "end": alert_time.strftime("%H:%M:%S"),
        "duration": int(delta),
        "timestamp": alert_time.strftime("%Y-%m-%d %H:%M:%S"),
    }


def _same_ip_correlation(alert_type, severity, first, second, window_seconds):
    if first["ip"] != second["ip"]:
        return None
    if not _within_window(first, second, window_seconds):
        return None

    user = second["user"] if second["user"] != "unknown" else first["user"]
    return _correlated_alert(alert_type, severity, first, second, first["ip"], user)


def _same_user_correlation(alert_type, severity, first, second, window_seconds):
    if first["user"] != second["user"]:
        return None
    if not _within_window(first, second, window_seconds):
        return None

    ip = second["ip"] if second["ip"] != "local" else first["ip"]
    return _correlated_alert(alert_type, severity, first, second, ip, first["user"])


def _exfiltration_confirmation(first, second):
    if first["ip"] != second["ip"] or first["user"] != second["user"]:
        return None
    if not _within_window(first, second, 3 * 60):
        return None
    if not _matching_privilege_escalation(first, second, 3 * 60):
        return None

    return _correlated_alert(
        "DATA_EXFILTRATION_CONFIRMED",
        "CRITICAL",
        first,
        second,
        first["ip"],
        first["user"],
    )


def _matching_privilege_escalation(first, second, window_seconds):
    start_time = min(_parse_alert_time(first), _parse_alert_time(second))
    end_time = max(_parse_alert_time(first), _parse_alert_time(second))

    for alert in alert_history:
        if alert["type"] != "PRIVILEGE_ESCALATION":
            continue
        if alert["ip"] != first["ip"] or alert["user"] != first["user"]:
            continue

        alert_time = _parse_alert_time(alert)
        if start_time <= alert_time <= end_time:
            return True
        distance_from_window = max(
            abs((alert_time - start_time).total_seconds()),
            abs((alert_time - end_time).total_seconds()),
        )
        if distance_from_window <= window_seconds:
            return True

    return False


def _correlated_alert(alert_type, severity, first, second, ip, user):
    first_time = _parse_alert_time(first)
    second_time = _parse_alert_time(second)
    start_time = min(first_time, second_time)
    end_time = max(first_time, second_time)

    return {
        "type": alert_type,
        "severity": severity,
        "ip": ip,
        "user": user,
        "attempts": first.get("attempts", 1) + second.get("attempts", 1),
        "related_alerts": [first["type"], second["type"]],
        "timeline": [
            {"time": _parse_alert_time(first).strftime("%H:%M:%S"), "event": first["type"]},
            {"time": _parse_alert_time(second).strftime("%H:%M:%S"), "event": second["type"]},
        ],
        "start": start_time.strftime("%H:%M:%S"),
        "end": end_time.strftime("%H:%M:%S"),
        "duration": int((end_time - start_time).total_seconds()),
        "timestamp": end_time.strftime("%Y-%m-%d %H:%M:%S"),
    }


def _within_window(first, second, window_seconds):
    delta = abs((_parse_alert_time(second) - _parse_alert_time(first)).total_seconds())
    return delta <= window_seconds


def _trim_history(now):
    max_window_seconds = 30 * 60
    alert_history[:] = [
        alert for alert in alert_history
        if (now - _parse_alert_time(alert)).total_seconds() <= max_window_seconds
    ]


def _parse_alert_time(alert):
    return datetime.strptime(alert["timestamp"], "%Y-%m-%d %H:%M:%S")


def _already_emitted(correlated_alert):
    key = (
        correlated_alert["type"],
        correlated_alert["ip"],
        correlated_alert["user"],
        correlated_alert["start"],
        correlated_alert["end"],
    )
    if key in emitted_correlations:
        return True
    emitted_correlations.add(key)
    return False
