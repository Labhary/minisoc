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
            last_update TEXT NOT NULL,
            notes TEXT NOT NULL,
            history TEXT NOT NULL,
            UNIQUE(ip, user)
        )
        """
    )
    ensure_owner_column(connection)
    connection.commit()


def ensure_owner_column(connection):
    columns = {
        row["name"]
        for row in connection.execute("PRAGMA table_info(incidents)").fetchall()
    }
    if "owner" not in columns:
        connection.execute("ALTER TABLE incidents ADD COLUMN owner TEXT NOT NULL DEFAULT ''")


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
        "last_update": incident["last_update"],
        "notes": json.dumps(incident.get("notes", [])),
        "history": json.dumps(incident.get("history", [])),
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
                attempts = ?, timeline = ?, status = ?, last_update = ?,
                notes = ?, history = ?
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
                payload["last_update"],
                payload["notes"],
                payload["history"],
                existing["case_number"],
            ),
        )
    else:
        cursor = connection.execute(
            """
            INSERT INTO incidents (
                legacy_id, ip, user, alert_type, severity, owner, start, end, attempts,
                timeline, status, last_update, notes, history
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                payload["last_update"],
                payload["notes"],
                payload["history"],
            ),
        )
        incident["id"] = f"CASE-{cursor.lastrowid:06d}"
        connection.execute(
            "UPDATE incidents SET id = ? WHERE case_number = ?",
            (incident["id"], cursor.lastrowid),
        )

    connection.commit()


def row_to_incident(row):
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
        "last_update": row["last_update"],
        "notes": json.loads(row["notes"]),
        "history": json.loads(row["history"]),
    }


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
            incident.setdefault("owner", "")
            incident.setdefault("last_update", current_time())
            incident["id"] = None
            save_incident(connection, incident)


def reset_persistence():
    with connect() as connection:
        connection.execute("DELETE FROM incidents")
        connection.execute("DELETE FROM sqlite_sequence WHERE name = 'incidents'")
        connection.commit()


def current_time():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")
