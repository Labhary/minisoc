from datetime import datetime
import json
from pathlib import Path
import sqlite3


DATA_DIR = Path(__file__).resolve().parents[1] / "data"
INCIDENT_FILE = DATA_DIR / "incidents.json"
DB_FILE = DATA_DIR / "minisoc.db"


def configure_database(db_file):
    global DB_FILE
    DB_FILE = Path(db_file)


def connect():
    DATA_DIR.mkdir(exist_ok=True)
    DB_FILE.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_FILE)
    connection.row_factory = sqlite3.Row
    init_db(connection)
    return connection


def init_db(connection):
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS incidents (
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
            triage_recommendation TEXT NOT NULL DEFAULT 'NEEDS_REVIEW',
            disposition TEXT NOT NULL DEFAULT 'UNTRIAGED',
            resolution_reason TEXT NOT NULL DEFAULT 'UNSET',
            last_update TEXT NOT NULL,
            notes TEXT NOT NULL,
            history TEXT NOT NULL,
            evidence TEXT NOT NULL DEFAULT '{}',
            summary TEXT NOT NULL DEFAULT '',
            recommendation TEXT NOT NULL DEFAULT '',
            priority_score INTEGER NOT NULL DEFAULT 0,
            priority_label TEXT NOT NULL DEFAULT '',
            checklist TEXT NOT NULL DEFAULT '[]',
            UNIQUE(ip, user)
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS suppression_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_type TEXT NOT NULL,
            user TEXT NOT NULL,
            ip TEXT NOT NULL,
            created_at TEXT NOT NULL,
            source_incident_id TEXT NOT NULL DEFAULT '',
            reason TEXT NOT NULL DEFAULT '',
            expires_at TEXT NOT NULL DEFAULT '',
            UNIQUE(alert_type, user, ip)
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS suppression_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            rule_id INTEGER,
            action TEXT NOT NULL,
            alert_type TEXT NOT NULL,
            user TEXT NOT NULL,
            ip TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT '',
            expires_at TEXT NOT NULL DEFAULT '',
            source_incident_id TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS suppressed_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            user TEXT NOT NULL,
            ip TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            suppression_rule_id INTEGER,
            suppression_rule_reason TEXT NOT NULL DEFAULT '',
            suppression_rule_expires_at TEXT NOT NULL DEFAULT '',
            source_incident_id TEXT NOT NULL DEFAULT '',
            payload TEXT NOT NULL
        )
        """
    )
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS ioc_watchlist (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            type TEXT NOT NULL,
            value TEXT NOT NULL,
            reason TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            UNIQUE(type, value)
        )
        """
    )
    ensure_owner_column(connection)
    ensure_triage_columns(connection)
    ensure_resolution_reason_column(connection)
    ensure_evidence_column(connection)
    ensure_summary_column(connection)
    ensure_recommendation_column(connection)
    ensure_priority_columns(connection)
    ensure_checklist_column(connection)
    ensure_suppression_rule_columns(connection)
    connection.commit()


def ensure_owner_column(connection):
    columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(incidents)").fetchall()
    }
    if "owner" not in columns:
        connection.execute("ALTER TABLE incidents ADD COLUMN owner TEXT NOT NULL DEFAULT ''")


def ensure_triage_columns(connection):
    columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(incidents)").fetchall()
    }
    if "triage_recommendation" not in columns:
        connection.execute(
            "ALTER TABLE incidents ADD COLUMN triage_recommendation TEXT NOT NULL DEFAULT 'NEEDS_REVIEW'"
        )
    if "disposition" not in columns:
        connection.execute(
            "ALTER TABLE incidents ADD COLUMN disposition TEXT NOT NULL DEFAULT 'UNTRIAGED'"
        )


def ensure_resolution_reason_column(connection):
    columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(incidents)").fetchall()
    }
    if "resolution_reason" not in columns:
        connection.execute(
            "ALTER TABLE incidents ADD COLUMN resolution_reason TEXT NOT NULL DEFAULT 'UNSET'"
        )


def ensure_evidence_column(connection):
    columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(incidents)").fetchall()
    }
    if "evidence" not in columns:
        connection.execute(
            "ALTER TABLE incidents ADD COLUMN evidence TEXT NOT NULL DEFAULT '{}'"
        )


def ensure_summary_column(connection):
    columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(incidents)").fetchall()
    }
    if "summary" not in columns:
        connection.execute("ALTER TABLE incidents ADD COLUMN summary TEXT NOT NULL DEFAULT ''")


def ensure_recommendation_column(connection):
    columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(incidents)").fetchall()
    }
    if "recommendation" not in columns:
        connection.execute("ALTER TABLE incidents ADD COLUMN recommendation TEXT NOT NULL DEFAULT ''")


def ensure_priority_columns(connection):
    columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(incidents)").fetchall()
    }
    if "priority_score" not in columns:
        connection.execute("ALTER TABLE incidents ADD COLUMN priority_score INTEGER NOT NULL DEFAULT 0")
    if "priority_label" not in columns:
        connection.execute("ALTER TABLE incidents ADD COLUMN priority_label TEXT NOT NULL DEFAULT ''")


def ensure_checklist_column(connection):
    columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(incidents)").fetchall()
    }
    if "checklist" not in columns:
        connection.execute("ALTER TABLE incidents ADD COLUMN checklist TEXT NOT NULL DEFAULT '[]'")


def ensure_suppression_rule_columns(connection):
    columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(suppression_rules)").fetchall()
    }
    if "reason" not in columns:
        connection.execute("ALTER TABLE suppression_rules ADD COLUMN reason TEXT NOT NULL DEFAULT ''")
    if "expires_at" not in columns:
        connection.execute("ALTER TABLE suppression_rules ADD COLUMN expires_at TEXT NOT NULL DEFAULT ''")


def load_incidents():
    if not DB_FILE.exists():
        migrate_json_incidents()

    loaded = {}
    with connect() as connection:
        rows = connection.execute("SELECT * FROM incidents").fetchall()

    for row in rows:
        incident = row_to_incident(row)
        loaded[(incident["ip"], incident["user"])] = incident

    return loaded


def save_incidents(incidents):
    with connect() as connection:
        for incident in incidents.values():
            save_incident(connection, incident)


def save_incident_record(incident):
    with connect() as connection:
        save_incident(connection, incident)


def create_suppression_rule(alert_type, user, ip, source_incident_id="", reason="", expires_at=""):
    created_at = current_time()
    with connect() as connection:
        cursor = connection.execute(
            """
            INSERT OR IGNORE INTO suppression_rules (
                alert_type, user, ip, created_at, source_incident_id, reason, expires_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (alert_type, user, ip, created_at, source_incident_id, reason, expires_at),
        )

        row = connection.execute(
            """
            SELECT id, alert_type, user, ip, created_at, source_incident_id, reason, expires_at
            FROM suppression_rules
            WHERE alert_type = ? AND user = ? AND ip = ?
            """,
            (alert_type, user, ip),
        ).fetchone()

        rule = suppression_rule_from_row(row)
        if cursor.rowcount:
            record_suppression_audit(connection, rule, "created")
        connection.commit()

    return rule


def suppression_rule_matches(alert):
    with connect() as connection:
        row = connection.execute(
            """
            SELECT id, alert_type, user, ip, created_at, source_incident_id, reason, expires_at
            FROM suppression_rules
            WHERE alert_type = ? AND user = ? AND ip = ?
            """,
            (alert["type"], alert["user"], alert["ip"]),
        ).fetchone()

    if not row:
        return None

    rule = suppression_rule_from_row(row)
    if rule["is_expired"]:
        return None
    return rule


def list_suppression_rules():
    with connect() as connection:
        rows = connection.execute(
            """
            SELECT id, alert_type, user, ip, created_at, source_incident_id, reason, expires_at
            FROM suppression_rules
            ORDER BY created_at DESC, id DESC
            """
        ).fetchall()

    return [suppression_rule_from_row(row) for row in rows]


def delete_suppression_rule(rule_id):
    with connect() as connection:
        row = connection.execute(
            """
            SELECT id, alert_type, user, ip, created_at, source_incident_id, reason, expires_at
            FROM suppression_rules
            WHERE id = ?
            """,
            (rule_id,),
        ).fetchone()
        if not row:
            return False

        rule = suppression_rule_from_row(row)
        cursor = connection.execute(
            "DELETE FROM suppression_rules WHERE id = ?",
            (rule_id,),
        )
        if cursor.rowcount:
            record_suppression_audit(connection, rule, "deleted")
        connection.commit()

    return cursor.rowcount > 0


def list_suppression_audit():
    with connect() as connection:
        rows = connection.execute(
            """
            SELECT id, rule_id, action, alert_type, user, ip, reason, expires_at,
                   source_incident_id, created_at
            FROM suppression_audit
            ORDER BY id DESC
            """
        ).fetchall()

    return [suppression_audit_from_row(row) for row in rows]


def record_suppressed_alert(alert, rule):
    with connect() as connection:
        connection.execute(
            """
            INSERT INTO suppressed_alerts (
                alert_type, severity, user, ip, timestamp, suppression_rule_id,
                suppression_rule_reason, suppression_rule_expires_at,
                source_incident_id, payload
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                alert["type"],
                alert["severity"],
                alert["user"],
                alert["ip"],
                alert["timestamp"],
                rule.get("id"),
                rule.get("reason", ""),
                rule.get("expires_at", ""),
                rule.get("source_incident_id", ""),
                json.dumps(alert),
            ),
        )
        connection.commit()


def list_suppressed_alerts():
    with connect() as connection:
        rows = connection.execute(
            """
            SELECT id, alert_type, severity, user, ip, timestamp,
                   suppression_rule_id, suppression_rule_reason,
                   suppression_rule_expires_at, source_incident_id, payload
            FROM suppressed_alerts
            ORDER BY id DESC
            """
        ).fetchall()

    return [suppressed_alert_from_row(row) for row in rows]


def create_watchlist_entry(entry_type, value, reason=""):
    normalized_type = normalize_watchlist_type(entry_type)
    created_at = current_time()
    with connect() as connection:
        connection.execute(
            """
            INSERT OR IGNORE INTO ioc_watchlist (type, value, reason, created_at)
            VALUES (?, ?, ?, ?)
            """,
            (normalized_type, value, reason, created_at),
        )
        row = connection.execute(
            """
            SELECT id, type, value, reason, created_at
            FROM ioc_watchlist
            WHERE type = ? AND value = ?
            """,
            (normalized_type, value),
        ).fetchone()
        connection.commit()

    return watchlist_entry_from_row(row)


def list_watchlist_entries():
    with connect() as connection:
        rows = connection.execute(
            """
            SELECT id, type, value, reason, created_at
            FROM ioc_watchlist
            ORDER BY created_at DESC, id DESC
            """
        ).fetchall()

    return [watchlist_entry_from_row(row) for row in rows]


def delete_watchlist_entry(entry_id):
    with connect() as connection:
        cursor = connection.execute(
            "DELETE FROM ioc_watchlist WHERE id = ?",
            (entry_id,),
        )
        connection.commit()

    return cursor.rowcount > 0


def watchlist_matches(ip, user):
    with connect() as connection:
        rows = connection.execute(
            """
            SELECT id, type, value, reason, created_at
            FROM ioc_watchlist
            WHERE (type = 'IP' AND value = ?)
               OR (type = 'User' AND value = ?)
            ORDER BY type ASC, created_at DESC, id DESC
            """,
            (ip, user),
        ).fetchall()

    return [watchlist_entry_from_row(row) for row in rows]


def watchlist_entry_from_row(row):
    return {
        "id": row["id"],
        "type": row["type"],
        "value": row["value"],
        "reason": row["reason"] or "",
        "created_at": row["created_at"],
    }


def normalize_watchlist_type(entry_type):
    normalized = entry_type.strip().lower()
    if normalized == "ip":
        return "IP"
    if normalized == "user":
        return "User"
    raise ValueError(f"Invalid watchlist type: {entry_type}")


def suppressed_alert_from_row(row):
    return {
        "id": row["id"],
        "alert_type": row["alert_type"],
        "severity": row["severity"],
        "user": row["user"],
        "ip": row["ip"],
        "timestamp": row["timestamp"],
        "suppression_rule_id": row["suppression_rule_id"],
        "suppression_rule_reason": row["suppression_rule_reason"] or "",
        "suppression_rule_expires_at": row["suppression_rule_expires_at"] or "",
        "source_incident_id": row["source_incident_id"] or "",
        "payload": json.loads(row["payload"]),
    }


def record_suppression_audit(connection, rule, action):
    connection.execute(
        """
        INSERT INTO suppression_audit (
            rule_id, action, alert_type, user, ip, reason, expires_at,
            source_incident_id, created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            rule["id"],
            action,
            rule["alert_type"],
            rule["user"],
            rule["ip"],
            rule.get("reason", ""),
            rule.get("expires_at", ""),
            rule.get("source_incident_id", ""),
            current_time(),
        ),
    )


def suppression_audit_from_row(row):
    return {
        "id": row["id"],
        "rule_id": row["rule_id"],
        "action": row["action"],
        "alert_type": row["alert_type"],
        "user": row["user"],
        "ip": row["ip"],
        "reason": row["reason"] or "",
        "expires_at": row["expires_at"] or "",
        "source_incident_id": row["source_incident_id"] or "",
        "created_at": row["created_at"],
    }


def suppression_rule_from_row(row):
    expires_at = row["expires_at"] or ""
    is_expired = suppression_rule_is_expired(expires_at)
    return {
        "id": row["id"],
        "alert_type": row["alert_type"],
        "user": row["user"],
        "ip": row["ip"],
        "created_at": row["created_at"],
        "source_incident_id": row["source_incident_id"],
        "reason": row["reason"] or "",
        "expires_at": expires_at,
        "is_expired": is_expired,
        "status": "EXPIRED" if is_expired else "ACTIVE",
    }


def suppression_rule_is_expired(expires_at):
    if not expires_at:
        return False

    try:
        expires = datetime.strptime(expires_at, "%Y-%m-%d %H:%M:%S")
    except ValueError:
        try:
            expires = datetime.strptime(expires_at, "%Y-%m-%d")
        except ValueError:
            return False

    return expires <= datetime.now()


def save_incident(connection, incident):
    payload = {
        "legacy_id": incident.get("legacy_id") or f"{incident['ip']}|{incident['user']}",
        "ip": incident["ip"],
        "user": incident["user"],
        "alert_type": incident["alert_type"],
        "severity": incident["severity"],
        "owner": incident.get("owner", ""),
        "start": incident["start"],
        "end": incident["end"],
        "attempts": incident["attempts"],
        "timeline": json.dumps(incident.get("timeline", [])),
        "status": incident["status"],
        "triage_recommendation": incident.get("triage_recommendation", "NEEDS_REVIEW"),
        "disposition": incident.get("disposition", "UNTRIAGED"),
        "resolution_reason": incident.get("resolution_reason", "UNSET"),
        "last_update": incident["last_update"],
        "notes": json.dumps(incident.get("notes", [])),
        "history": json.dumps(incident.get("history", [])),
        "evidence": json.dumps(incident.get("evidence", {})),
        "summary": incident.get("summary", ""),
        "recommendation": incident.get("recommendation", ""),
        "priority_score": incident.get("priority_score", 0),
        "priority_label": incident.get("priority_label", ""),
        "checklist": json.dumps(incident.get("checklist", [])),
    }

    existing = connection.execute(
        "SELECT case_number, id FROM incidents WHERE ip = ? AND user = ?",
        (incident["ip"], incident["user"]),
    ).fetchone()

    if existing:
        incident["id"] = existing["id"]
        connection.execute(
            """
            UPDATE incidents
            SET legacy_id = ?, alert_type = ?, severity = ?, owner = ?, start = ?, end = ?,
                attempts = ?, timeline = ?, status = ?, triage_recommendation = ?,
                disposition = ?, resolution_reason = ?, last_update = ?,
                notes = ?, history = ?, evidence = ?, summary = ?, recommendation = ?,
                priority_score = ?, priority_label = ?, checklist = ?
            WHERE case_number = ?
            """,
            (
                payload["legacy_id"],
                payload["alert_type"],
                payload["severity"],
                payload["owner"],
                payload["start"],
                payload["end"],
                payload["attempts"],
                payload["timeline"],
                payload["status"],
                payload["triage_recommendation"],
                payload["disposition"],
                payload["resolution_reason"],
                payload["last_update"],
                payload["notes"],
                payload["history"],
                payload["evidence"],
                payload["summary"],
                payload["recommendation"],
                payload["priority_score"],
                payload["priority_label"],
                payload["checklist"],
                existing["case_number"],
            ),
        )
    else:
        cursor = connection.execute(
            """
            INSERT INTO incidents (
                legacy_id, ip, user, alert_type, severity, owner, start, end, attempts,
                timeline, status, triage_recommendation, disposition, resolution_reason,
                last_update, notes, history, evidence, summary, recommendation,
                priority_score, priority_label, checklist
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                payload["legacy_id"],
                payload["ip"],
                payload["user"],
                payload["alert_type"],
                payload["severity"],
                payload["owner"],
                payload["start"],
                payload["end"],
                payload["attempts"],
                payload["timeline"],
                payload["status"],
                payload["triage_recommendation"],
                payload["disposition"],
                payload["resolution_reason"],
                payload["last_update"],
                payload["notes"],
                payload["history"],
                payload["evidence"],
                payload["summary"],
                payload["recommendation"],
                payload["priority_score"],
                payload["priority_label"],
                payload["checklist"],
            ),
        )
        incident["id"] = f"CASE-{cursor.lastrowid:06d}"
        connection.execute(
            "UPDATE incidents SET id = ? WHERE case_number = ?",
            (incident["id"], cursor.lastrowid),
        )

    connection.commit()


def row_to_incident(row):
    triage = row["triage_recommendation"] or "NEEDS_REVIEW"
    return {
        "id": row["id"],
        "legacy_id": row["legacy_id"],
        "ip": row["ip"],
        "user": row["user"],
        "alert_type": row["alert_type"],
        "severity": row["severity"],
        "owner": row["owner"],
        "start": row["start"],
        "end": row["end"],
        "attempts": row["attempts"],
        "timeline": json.loads(row["timeline"]),
        "status": row["status"],
        "triage_recommendation": normalize_triage_recommendation(triage),
        "disposition": row["disposition"] or "UNTRIAGED",
        "resolution_reason": row["resolution_reason"] or "UNSET",
        "last_update": row["last_update"],
        "notes": json.loads(row["notes"]),
        "history": json.loads(row["history"]),
        "evidence": json.loads(row["evidence"] or "{}"),
        "summary": row["summary"] or f"{row['alert_type']} detected for {row['user']}",
        "recommendation": row["recommendation"] or triage,
        "priority_score": row["priority_score"] or priority_score_from_severity(row["severity"]),
        "priority_label": row["priority_label"] or priority_label_from_score(
            row["priority_score"] or priority_score_from_severity(row["severity"])
        ),
        "checklist": json.loads(row["checklist"] or "[]"),
    }


def normalize_triage_recommendation(value):
    allowed = {"NEEDS_REVIEW", "LIKELY_TRUE_POSITIVE", "LIKELY_FALSE_POSITIVE"}
    return value if value in allowed else "NEEDS_REVIEW"


def priority_score_from_severity(severity):
    return {
        "CRITICAL": 90,
        "HIGH": 70,
        "MEDIUM": 50,
        "LOW": 30,
    }.get(severity, 0)


def priority_label_from_score(score):
    if score >= 90:
        return "CRITICAL"
    if score >= 70:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    return "LOW"


def migrate_json_incidents():
    if not INCIDENT_FILE.exists():
        return

    with connect() as connection:
        count = connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
        if count:
            return

        with open(INCIDENT_FILE, "r") as f:
            data = json.load(f)

        for legacy_id, incident in data.items():
            incident.setdefault("legacy_id", legacy_id)
            incident.setdefault("notes", [])
            incident.setdefault("history", [])
            incident.setdefault("timeline", [])
            incident.setdefault("evidence", {})
            incident.setdefault("summary", "")
            incident.setdefault("recommendation", "")
            incident.setdefault("priority_score", 0)
            incident.setdefault("priority_label", "")
            incident.setdefault("owner", "")
            incident.setdefault("triage_recommendation", "NEEDS_REVIEW")
            incident.setdefault("disposition", "UNTRIAGED")
            incident.setdefault("resolution_reason", "UNSET")
            incident.setdefault("last_update", current_time())
            incident["id"] = None
            save_incident(connection, incident)


def reset_persistence():
    with connect() as connection:
        connection.execute("DELETE FROM incidents")
        connection.execute("DELETE FROM suppression_rules")
        connection.execute("DELETE FROM suppression_audit")
        connection.execute("DELETE FROM suppressed_alerts")
        connection.execute("DELETE FROM ioc_watchlist")
        connection.execute("DELETE FROM sqlite_sequence WHERE name = 'incidents'")
        connection.execute("DELETE FROM sqlite_sequence WHERE name = 'suppression_rules'")
        connection.execute("DELETE FROM sqlite_sequence WHERE name = 'suppression_audit'")
        connection.execute("DELETE FROM sqlite_sequence WHERE name = 'suppressed_alerts'")
        connection.execute("DELETE FROM sqlite_sequence WHERE name = 'ioc_watchlist'")
        connection.commit()


def current_time():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
