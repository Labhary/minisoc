from detection.rules import (
    command_data_exfiltration,
    concurrent_logins,
    data_exfiltration,
    invalid_user_spray,
    lateral_movement,
    persistence,
    port_scan,
    privilege_escalation,
    recon_command_burst,
    suspicious_outbound_callback,
    ssh_bruteforce,
    sudo_failures,
    suspicious_login,
    unusual_login_time,
)

RULES = (
    ssh_bruteforce,
    port_scan,
    privilege_escalation,
    suspicious_login,
    concurrent_logins,
    unusual_login_time,
    invalid_user_spray,
    sudo_failures,
    lateral_movement,
    persistence,
    recon_command_burst,
    command_data_exfiltration,
    data_exfiltration,
    suspicious_outbound_callback,
)


def process_event(event):
    """
    Send event to all detection rules
    """

    alerts = []

    for rule in RULES:
        alert = rule.detect(event)
        if alert:
            alerts.append(alert)

    return alerts


def reset_state():
    state_names = (
        "attempts",
        "aggregate_scans",
        "last_alert_attempts",
        "last_alert_time",
        "last_spray_alert_time",
        "last_alert_ports",
        "probes",
        "protected_hosts",
        "known_ips",
        "login_hours",
        "failures",
        "logins",
        "commands",
        "compromised_sessions",
        "transfers",
        "spray_attempts",
    )

    for rule in RULES:
        for name in state_names:
            state = getattr(rule, name, None)
            if hasattr(state, "clear"):
                state.clear()
