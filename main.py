from cli import handle_command, parse_args, print_incident_update
from core.collector import default_log_files, follow_logs
from core.parser import parse_line
from core.alert import save_alert
from core.incident import update_incident
from detection.engine import process_event
from investigation.correlation import correlate_alert
from investigation.timeline import add_event, get_timeline


def timeline_from_alert(alert):
    timeline = alert.get("timeline", [])
    if not timeline:
        return []
    if isinstance(timeline[0], dict):
        return timeline
    return [
        {"time": item, "event": alert["type"]}
        for item in timeline
    ]


def main():
    args = parse_args()

    if handle_command(args):
        return

    print("MiniSOC started...")

    log_files = (args.log,) if args.log else default_log_files(args.replay)

    for line in follow_logs(log_file=log_files, replay=args.replay):

        event = parse_line(line)

        if not event:
            continue

        # store event for investigation
        add_event(event)

        alerts = process_event(event)

        for alert in alerts:
            for incident_alert in [alert] + correlate_alert(alert):
                timeline, success, compromise = get_timeline(incident_alert["ip"], incident_alert["user"])

                if "related_alerts" in incident_alert:
                    timeline = incident_alert["timeline"]
                elif not timeline:
                    timeline = timeline_from_alert(incident_alert)

                save_alert(incident_alert)
                incident = update_incident(incident_alert, timeline, success, compromise)

                if incident:
                    print_incident_update(incident_alert, incident)


if __name__ == "__main__":
    main()
