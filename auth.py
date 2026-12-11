"""SQLite helpers for PII Shield user authentication."""

from __future__ import annotations
import json
import sqlite3
import sqlite3
from contextlib import closing
from pathlib import Path

from werkzeug.security import check_password_hash, generate_password_hash


def get_connection(database_path: str) -> sqlite3.Connection:
    connection = sqlite3.connect(database_path)
    connection.row_factory = sqlite3.Row
    return connection


def init_database(database_path: str) -> None:
    Path(database_path).parent.mkdir(parents=True, exist_ok=True)
    with closing(get_connection(database_path)) as connection:
        with connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    password_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS scan_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    filename TEXT NOT NULL,
                    redacted_text TEXT NOT NULL,
                    redaction_mode TEXT NOT NULL,
                    total_entities INTEGER NOT NULL DEFAULT 0,
                    entity_counts TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    risk_level TEXT NOT NULL,
                    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    FOREIGN KEY (user_id) REFERENCES users(id)
                        ON DELETE CASCADE
                )
                """
            )


def create_user(database_path: str, name: str, email: str, password: str) -> int:
    password_hash = generate_password_hash(password)
    with closing(get_connection(database_path)) as connection:
        with connection:
            cursor = connection.execute(
                "INSERT INTO users (name, email, password_hash) VALUES (?, ?, ?)",
                (name.strip(), email.strip().lower(), password_hash),
            )
            return int(cursor.lastrowid)


def get_user_by_email(database_path: str, email: str):
    with closing(get_connection(database_path)) as connection:
        return connection.execute(
            "SELECT id, name, email, password_hash FROM users WHERE email = ? COLLATE NOCASE",
            (email.strip().lower(),),
        ).fetchone()


def verify_password(user, password: str) -> bool:
    return bool(user and check_password_hash(user["password_hash"], password))

def save_scan(
    database_path: str,
    user_id: int,
    filename: str,
    redacted_text: str,
    redaction_mode: str,
    total_entities: int,
    entity_counts: dict,
    risk_score: int,
    risk_level: str,
) -> int:
    """Save a user's redacted scan and its metadata."""

    with closing(get_connection(database_path)) as connection:
        with connection:
            cursor = connection.execute(
                """
                INSERT INTO scan_history (
                    user_id, filename, redacted_text, redaction_mode,
                    total_entities, entity_counts, risk_score, risk_level
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    filename,
                    redacted_text,
                    redaction_mode,
                    total_entities,
                    json.dumps(entity_counts),
                    risk_score,
                    risk_level,
                ),
            )
            return int(cursor.lastrowid)


def get_user_scan_history(database_path: str, user_id: int):
    """Retrieve the latest 100 scans belonging to one user."""

    with closing(get_connection(database_path)) as connection:
        rows = connection.execute(
            """
            SELECT *
            FROM scan_history
            WHERE user_id = ?
            ORDER BY created_at DESC, id DESC
            LIMIT 100
            """,
            (user_id,),
        ).fetchall()

    history = []
    for row in rows:
        item = dict(row)
        item["entity_counts"] = json.loads(item["entity_counts"])
        history.append(item)

    return history