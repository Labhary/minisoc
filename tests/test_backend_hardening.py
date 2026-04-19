import tempfile
import unittest
from pathlib import Path

from core import alert as alert_store
from core import incident
from core.parser import parse_line
from dashboard import app as dashboard_app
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

    def test_incident_note_lifecycle_is_persisted(self):
        created = incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        updated = incident.add_note(created["id"], "Checked source host")

        self.assertEqual(updated["notes"][-1]["note"], "Checked source host")
        self.assertEqual(updated["history"][-1]["action"], "note")
        self.assertEqual(updated["history"][-1]["message"], "Checked source host")

        incident.incidents.clear()
        loaded = incident.get_incident(created["id"])
        self.assertEqual(loaded["notes"][-1]["note"], "Checked source host")
        self.assertEqual(loaded["history"][-1]["action"], "note")

    def test_incident_owner_reopen_and_severity_lifecycle(self):
        created = incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        assigned = incident.assign_owner(created["id"], "analyst1")
        self.assertEqual(assigned["owner"], "analyst1")
        self.assertEqual(assigned["history"][-1]["action"], "owner_changed")

        severity_updated = incident.override_severity(created["id"], "CRITICAL")
        self.assertEqual(severity_updated["severity"], "CRITICAL")
        self.assertEqual(severity_updated["history"][-1]["action"], "severity_changed")
        self.assertEqual(
            severity_updated["history"][-1]["message"],
            "Severity changed from MEDIUM to CRITICAL",
        )

        resolved = incident.resolve_incident(created["id"])
        self.assertEqual(resolved["status"], "RESOLVED")

        reopened = incident.reopen_incident(created["id"])
        self.assertEqual(reopened["status"], "OPEN")
        self.assertEqual(reopened["history"][-1]["action"], "reopened")

        incident.incidents.clear()
        loaded = incident.get_incident(created["id"])
        self.assertEqual(loaded["owner"], "analyst1")
        self.assertEqual(loaded["severity"], "CRITICAL")
        self.assertEqual(loaded["status"], "OPEN")

    def test_dashboard_note_and_resolve_use_incident_lifecycle(self):
        created = incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            note_response = client.post(
                f"/incidents/{created['id']}/note",
                data={"note": "Dashboard analyst note"},
            )
            resolve_response = client.post(f"/incidents/{created['id']}/resolve")

        self.assertEqual(note_response.status_code, 302)
        self.assertEqual(resolve_response.status_code, 302)

        loaded = incident.get_incident(created["id"])
        self.assertEqual(loaded["status"], "RESOLVED")
        self.assertEqual(
            [note["note"] for note in loaded["notes"]],
            ["Dashboard analyst note", "Resolved from dashboard"],
        )
        self.assertEqual(
            [entry["action"] for entry in loaded["history"][-2:]],
            ["note", "resolved"],
        )

    def test_incident_detail_shows_mitre_and_pdf_export(self):
        created = incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )
        incident.assign_owner(created["id"], "tier1")
        incident.add_note(created["id"], "Reviewed authentication source")

        with dashboard_app.test_client() as client:
            detail_response = client.get(f"/incidents/{created['id']}")
            pdf_response = client.get(f"/incidents/{created['id']}/report.pdf")

        detail_html = detail_response.get_data(as_text=True)
        self.assertEqual(detail_response.status_code, 200)
        self.assertIn("Credential Access", detail_html)
        self.assertIn("Export PDF Report", detail_html)

        self.assertEqual(pdf_response.status_code, 200)
        self.assertEqual(pdf_response.mimetype, "application/pdf")
        self.assertTrue(pdf_response.data.startswith(b"%PDF-"))
        self.assertIn(f"{created['id']}-report.pdf", pdf_response.headers["Content-Disposition"])
        self.assertIn(b"MiniSOC Incident Report", pdf_response.data)

    def test_dashboard_owner_reopen_and_severity_use_incident_lifecycle(self):
        created = incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )
        incident.resolve_incident(created["id"])

        with dashboard_app.test_client() as client:
            owner_response = client.post(
                f"/incidents/{created['id']}/owner",
                data={"owner": "tier2"},
            )
            severity_response = client.post(
                f"/incidents/{created['id']}/severity",
                data={"severity": "HIGH"},
            )
            reopen_response = client.post(f"/incidents/{created['id']}/reopen")

        self.assertEqual(owner_response.status_code, 302)
        self.assertEqual(severity_response.status_code, 302)
        self.assertEqual(reopen_response.status_code, 302)

        loaded = incident.get_incident(created["id"])
        self.assertEqual(loaded["owner"], "tier2")
        self.assertEqual(loaded["severity"], "HIGH")
        self.assertEqual(loaded["status"], "OPEN")
        self.assertEqual(
            [entry["action"] for entry in loaded["history"][-3:]],
            ["owner_changed", "severity_changed", "reopened"],
        )

    def test_dashboard_bulk_actions_use_incident_lifecycle(self):
        first = incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM", ip="203.0.113.20", user="analyst"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )
        second = incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH", ip="203.0.113.21", user="operator"),
            [{"time": "10:01:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            owner_response = client.post(
                "/incidents/bulk/owner",
                data={
                    "incident_ids": [first["id"], second["id"]],
                    "owner": "tier3",
                },
            )
            resolve_response = client.post(
                "/incidents/bulk/resolve",
                data={"incident_ids": [first["id"], second["id"]]},
            )

        self.assertEqual(owner_response.status_code, 200)
        self.assertEqual(resolve_response.status_code, 200)
        self.assertEqual(set(owner_response.get_json()["updated"]), {first["id"], second["id"]})
        self.assertEqual(set(resolve_response.get_json()["updated"]), {first["id"], second["id"]})

        first_loaded = incident.get_incident(first["id"])
        second_loaded = incident.get_incident(second["id"])
        self.assertEqual(first_loaded["owner"], "tier3")
        self.assertEqual(second_loaded["owner"], "tier3")
        self.assertEqual(first_loaded["status"], "RESOLVED")
        self.assertEqual(second_loaded["status"], "RESOLVED")
        self.assertEqual(first_loaded["history"][-1]["action"], "resolved")
        self.assertEqual(first_loaded["notes"][-1]["note"], "Resolved from dashboard bulk action")

    def test_dashboard_data_pins_critical_incidents_and_exposes_ops_fields(self):
        critical = incident.update_incident(
            self.alert("HOST_COMPROMISE_CRITICAL", "CRITICAL", ip="203.0.113.11", user="root"),
            [{"time": "10:00:00", "event": "privilege_escalation"}],
            success=True,
            compromise=True,
        )
        high = incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH", ip="203.0.113.12", user="operator"),
            [{"time": "10:01:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )
        incident.assign_owner(high["id"], "tier1")

        with dashboard_app.test_client() as client:
            response = client.get("/dashboard/data")

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()

        self.assertEqual(payload["incidents"][0]["id"], critical["id"])
        self.assertEqual(payload["incidents"][0]["severity"], "CRITICAL")
        self.assertEqual(payload["incidents"][1]["id"], high["id"])
        self.assertEqual(payload["incidents"][1]["owner"], "tier1")
        self.assertIn("age_label", payload["incidents"][0])
        self.assertIn("sla_class", payload["incidents"][0])
        self.assertEqual(payload["severity_counts"]["CRITICAL"], 1)
        self.assertEqual(payload["severity_counts"]["HIGH"], 1)

    def test_dashboard_page_has_owner_filter_charts_and_live_refresh(self):
        incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get("/")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('id="ownerFilter"', html)
        self.assertIn('id="severityChart"', html)
        self.assertIn('id="statusChart"', html)
        self.assertIn('id="incidentRows"', html)
        self.assertIn('id="selectAllIncidents"', html)
        self.assertIn('id="bulkAssignOwner"', html)
        self.assertIn('id="bulkResolve"', html)
        self.assertIn('id="exportCsv"', html)
        self.assertIn("visible /", html)
        self.assertIn("exportVisibleCsv", html)
        self.assertIn('row.hidden = !visible', html)
        self.assertIn('searchBox.addEventListener("input", filterRows)', html)
        self.assertIn('ownerFilter.addEventListener("input", filterRows)', html)
        self.assertIn('checkbox.checked = selectedIds.has(incident.id)', html)
        self.assertIn('const selectedIds = selectedIncidentIdSet()', html)
        self.assertNotIn('searchBox.addEventListener("keyup", filterRows)', html)
        self.assertIn("setInterval(refreshDashboard, 5000)", html)
        self.assertNotIn('http-equiv="refresh"', html)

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
