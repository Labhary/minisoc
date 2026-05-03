import argparse

from core.alert import reset_persistence as reset_alerts
from core.collector import AUDIT_LOG_FILE, LOG_FILE, UFW_LOG_FILE
from core.incident import (
    get_incident,
    list_incidents,
    reset_persistence as reset_incidents,
    resolve_incident,
)
from core.parser import reset_state as reset_parser
from detection.engine import reset_state as reset_detectors
from investigation.correlation import reset_state as reset_correlations
from investigation.timeline import reset_state as reset_timeline


def parse_args():
    parser = argparse.ArgumentParser(description="MiniSOC SSH log monitor")
    parser.add_argument(
        "--log",
        default=None,
        help=(
            f"Path to a single log file. Defaults to {LOG_FILE} in replay mode "
            f"and {LOG_FILE}, {UFW_LOG_FILE}, plus {AUDIT_LOG_FILE} in live mode."
        ),
    )
    parser.add_argument(
        "--replay",
        action="store_true",
        help="Read the selected log file from start to finish instead of following it live.",
    )
    parser.add_argument(
        "--list-incidents",
        action="store_true",
        help="List persisted incidents and exit.",
    )
    parser.add_argument(
        "--resolve",
        help="Resolve a persisted incident by incident id.",
    )
    parser.add_argument(
        "--show-incident",
        help="Show full details for a persisted incident by incident id.",
    )
    parser.add_argument(
        "--reset-state",
        action="store_true",
        help="Safely clear persisted incidents, alerts, and runtime replay state.",
    )
    return parser.parse_args()


def handle_command(args):
    if args.reset_state:
        reset_all_state()
        if not args.replay:
            print("State reset.")
            return True

    if args.list_incidents:
        for incident in list_incidents():
            print_incident_summary(incident)
        return True

    if args.resolve:
        incident = resolve_incident(args.resolve)
        if not incident:
            print(f"Incident not found: {args.resolve}")
            return True
        print_incident_summary(incident)
        return True

    if args.show_incident:
        incident = get_incident(args.show_incident)
        if not incident:
            print(f"Incident not found: {args.show_incident}")
            return True
        print_incident_detail(incident)
        return True

    return False


def print_incident_summary(incident):
    print(
        f"{incident['id']} | {incident['status']} | {incident['severity']} | "
        f"{incident['alert_type']} | {incident['start']} - {incident['end']}"
    )


def print_incident_update(incident_alert, incident):
    print("\n[INCIDENT UPDATE]")
    print(f"Alert: {incident_alert['type']} ({incident_alert['severity']})")
    print(f"IP: {incident['ip']}")
    print(f"User: {incident['user']}")
    print(f"Attempts: {incident['attempts']}")
    print(f"Status: {incident['status']}")

    print("Timeline:")
    for t in incident["timeline"]:
        print(f"{t['time']} → {t['event']}")

    print(f"\nStart: {incident['start']}")
    print(f"End:   {incident['end']}\n")


def print_incident_detail(incident):
    print_incident_summary(incident)
    print(f"IP: {incident['ip']}")
    print(f"User: {incident['user']}")
    print(f"Attempts: {incident['attempts']}")
    print(f"Last update: {incident['last_update']}")

    print("Timeline:")
    for item in incident["timeline"]:
        print(f"{item['time']} -> {item['event']}")

    print("Notes:")
    for note in incident.get("notes", []):
        print(f"{note['time']} -> {note['note']}")

    print("History:")
    for entry in incident.get("history", []):
        print(
            f"{entry['time']} -> {entry['action']} | "
            f"{entry['status']} | {entry['severity']} | {entry['message']}"
        )


def reset_all_state():
    reset_parser()
    reset_detectors()
    reset_correlations()
    reset_timeline()
    reset_alerts()
    reset_incidents()
