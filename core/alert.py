import json
from pathlib import Path
import sqlite3

DATA_DIR = Path(__file__).resolve().parents[1] / "data"
ALERT_FILE = DATA_DIR / "alerts.jsonl"
DB_FILE = DATA_DIR / "minisoc.db"


def configure_database(db_file):
    global DB_FILE
    DB_FILE = Path(db_file)


def connect():
    DATA_DIR.mkdir(exist_ok=True)
    DB_FILE.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(DB_FILE)
    init_db(connection)
    return connection


def init_db(connection):
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            type TEXT NOT NULL,
            severity TEXT NOT NULL,
            ip TEXT NOT NULL,
            user TEXT NOT NULL,
            payload TEXT NOT NULL
        )
        """
    )
    connection.commit()


def save_alert(alert):
    with connect() as connection:
        connection.execute(
            """
            INSERT INTO alerts (timestamp, type, severity, ip, user, payload)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                alert["timestamp"],
                alert["type"],
                alert["severity"],
                alert["ip"],
                alert["user"],
                json.dumps(alert),
            ),
        )
        connection.commit()


def reset_persistence():
    with connect() as connection:
        connection.execute("DELETE FROM alerts")
        connection.execute("DELETE FROM sqlite_sequence WHERE name = 'alerts'")
        connection.commit()
