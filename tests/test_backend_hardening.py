import tempfile
import unittest
from pathlib import Path

from core import alert as alert_store
from core import incident
from core.parser import parse_line
from detection.engine import process_event, reset_state as reset_detectors
from investigation import correlation
from investigation.timeline import add_event, reset_state as reset_timeline


class BackendHardeningTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.db_file = Path(self.tempdir.name) / "minisoc.db"
        incident.configure_database(self.db_file)
        alert_store.configure_database(self.db_file)
        incident.reset_persistence()
        alert_store.reset_persistence()
        self.reset_runtime_state()

    def tearDown(self):
        self.tempdir.cleanup()

    def reset_runtime_state(self):
        reset_detectors()
        reset_timeline()
        correlation.reset_state()

    def test_detector_replay_stability_after_reset(self):
        first_run = self.replay_alert_types()
        second_run = self.replay_alert_types()

        self.assertEqual(first_run, second_run)
        self.assertIn("POSSIBLE_SESSION_HIJACK", first_run)
        self.assertIn("RECON_COMMAND_BURST", first_run)
        self.assertIn("POSSIBLE_DATA_EXFILTRATION", first_run)

    def test_severity_ranking(self):
        self.assertEqual(incident.highest_severity("LOW", "CRITICAL"), "CRITICAL")
        self.assertEqual(incident.highest_severity("HIGH", "MEDIUM"), "HIGH")
        self.assertEqual(incident.highest_status("OPEN", "INVESTIGATING"), "INVESTIGATING")

    def test_incident_persistence_after_restart(self):
        created = incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        self.assertTrue(created["id"].startswith("CASE-"))
        self.assertNotEqual(created["id"], "203.0.113.10|analyst")

        case_id = created["id"]
        incident.incidents.clear()

        loaded = incident.get_incident(case_id)
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["id"], case_id)
        self.assertEqual(loaded["ip"], "203.0.113.10")
        self.assertEqual(loaded["user"], "analyst")

        legacy_lookup = incident.get_incident("203.0.113.10|analyst")
        self.assertEqual(legacy_lookup["id"], case_id)

        resolved = incident.resolve_incident(case_id)
        self.assertEqual(resolved["status"], "RESOLVED")

        incident.incidents.clear()
        self.assertEqual(incident.get_incident(case_id)["status"], "RESOLVED")

        incident.reset_persistence()
        incident.incidents.clear()
        self.assertEqual(incident.list_incidents(), [])

    def test_correlation_generation(self):
        correlation.reset_state()
        brute_force = self.alert("SSH_BRUTE_FORCE", "HIGH", ip="198.51.100.1")
        port_scan = self.alert("PORT_SCAN", "HIGH", ip="198.51.100.1", user="unknown")
        port_scan["timestamp"] = "2026-04-15 10:05:00"

        self.assertEqual(correlation.correlate_alert(brute_force), [])
        correlated = correlation.correlate_alert(port_scan)

        self.assertEqual(len(correlated), 1)
        self.assertEqual(correlated[0]["type"], "MULTI_STAGE_INTRUSION")
        self.assertEqual(correlated[0]["severity"], "CRITICAL")

    def test_duplicate_history_entries_are_not_appended(self):
        alert = self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM")
        created = incident.update_incident(
            alert,
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        original_history_count = len(created["history"])

        incident.update_incident(
            alert,
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )
        repeated = incident.update_incident(
            alert,
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        self.assertEqual(len(repeated["history"]), original_history_count)

    def test_legitimate_history_updates_are_recorded(self):
        alert = self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM")
        created = incident.update_incident(
            alert,
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )
        original_history_count = len(created["history"])

        escalated = self.alert("HOST_COMPROMISE_CRITICAL", "CRITICAL")
        updated = incident.update_incident(
            escalated,
            [{"time": "10:01:00", "event": "privilege_escalation"}],
            success=True,
            compromise=True,
        )

        self.assertEqual(len(updated["history"]), original_history_count + 1)
        self.assertEqual(updated["history"][-1]["severity"], "CRITICAL")

    def replay_alert_types(self):
        self.reset_runtime_state()
        alert_types = []
        sample_log = Path(__file__).resolve().parents[1] / "samples" / "auth.log"

        with open(sample_log, "r") as log:
            for line in log:
                event = parse_line(line)
                if not event:
                    continue

                add_event(event)
                for alert in process_event(event):
                    alert_types.append(alert["type"])
                    alert_types.extend(
                        correlated["type"]
                        for correlated in correlation.correlate_alert(alert)
                    )

        return alert_types

    def alert(self, alert_type, severity, ip="203.0.113.10", user="analyst"):
        return {
            "type": alert_type,
            "severity": severity,
            "ip": ip,
            "user": user,
            "attempts": 1,
            "timeline": ["10:00:00"],
            "start": "10:00:00",
            "end": "10:00:00",
            "duration": 0,
            "timestamp": "2026-04-15 10:00:00",
        }


if __name__ == "__main__":
    unittest.main()
