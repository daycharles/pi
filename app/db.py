"""SQLite persistence for GateWise.

We use SQLite for simplicity and reliability on a Raspberry Pi.
Schema is created automatically on startup.

This is intentionally lightweight (sqlite3 + SQL). If you later want
SQLAlchemy + migrations, this is the seam.

All timestamps are stored as ISO8601 strings in UTC.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterable, Iterator, Optional, Tuple


def init_db(db_path: str) -> None:
    """Create tables if missing and seed defaults."""
    Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    with get_conn(db_path) as conn:
        conn.executescript(
            """
            PRAGMA journal_mode=WAL;
            PRAGMA synchronous=NORMAL;
            PRAGMA foreign_keys=ON;

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                uid TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                role TEXT NOT NULL CHECK(role IN ('admin','user')),
                enabled INTEGER NOT NULL DEFAULT 1,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                ip TEXT,
                secret TEXT NOT NULL,
                paired_at TEXT NOT NULL,
                last_seen_at TEXT,
                last_sync_at TEXT,
                last_bundle_version INTEGER
            );

            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts TEXT NOT NULL,
                device_id TEXT NOT NULL,
                uid TEXT,
                result TEXT NOT NULL,
                reason TEXT,
                cache_state TEXT,
                blackout INTEGER,
                extra_json TEXT,
                FOREIGN KEY(device_id) REFERENCES devices(device_id)
            );

            CREATE TABLE IF NOT EXISTS blackout_windows (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                day TEXT NOT NULL,
                start TEXT NOT NULL,
                end TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )

        # Seed default settings (do not overwrite existing).
        _set_default(conn, "bundle_version", "1")
        _set_default(conn, "timezone", json.dumps("America/New_York"))
        _set_default(conn, "default_unlock_ms", json.dumps(5000))
        _set_default(conn, "max_cache_age_days", json.dumps(30))
        _set_default(conn, "stale_mode", json.dumps("warn_only"))
        _set_default(conn, "admin_password_hash", json.dumps(""))


def _set_default(conn: sqlite3.Connection, key: str, value: str) -> None:
    cur = conn.execute("SELECT value FROM settings WHERE key=?", (key,))
    row = cur.fetchone()
    if row is None:
        conn.execute("INSERT INTO settings (key,value) VALUES (?,?)", (key, value))


@contextmanager
def get_conn(db_path: str = None) -> Iterator[sqlite3.Connection]:
    from .config import settings
    if db_path is None:
        db_path = settings.DB_PATH
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def get_setting(conn: sqlite3.Connection, key: str, default: Any = None) -> Any:
    cur = conn.execute("SELECT value FROM settings WHERE key=?", (key,))
    row = cur.fetchone()
    if row is None:
        return default
    try:
        return json.loads(row["value"])
    except Exception:
        return row["value"]


def set_setting(conn: sqlite3.Connection, key: str, value: Any) -> None:
    conn.execute(
        "INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (key, json.dumps(value)),
    )


def upsert_setting(conn: sqlite3.Connection, key: str, value: Any) -> None:
    """Alias for set_setting."""
    set_setting(conn, key, value)


def bump_bundle_version(conn: sqlite3.Connection) -> int:
    v = int(get_setting(conn, "bundle_version", 1))
    v += 1
    set_setting(conn, "bundle_version", v)
    return v

# User CRUD
def list_users(conn: sqlite3.Connection) -> list:
    cur = conn.execute("SELECT id, uid, name, role, enabled, created_at, updated_at FROM users ORDER BY name")
    return [dict(row) for row in cur.fetchall()]


def upsert_user(conn: sqlite3.Connection, uid: str, name: str, role: str, enabled: int = 1) -> None:
    import datetime as dt
    now = dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
    conn.execute(
        """
        INSERT INTO users (uid, name, role, enabled, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?)
        ON CONFLICT(uid) DO UPDATE SET name=excluded.name, role=excluded.role, enabled=excluded.enabled, updated_at=excluded.updated_at
        """,
        (uid, name, role, enabled, now, now),
    )


def delete_user(conn: sqlite3.Connection, uid: str) -> None:
    conn.execute("DELETE FROM users WHERE uid=?", (uid,))


# Device CRUD
def list_devices(conn: sqlite3.Connection) -> list:
    cur = conn.execute("SELECT id, device_id, name, ip, secret, paired_at, last_seen_at, last_sync_at, last_bundle_version FROM devices")
    return [dict(row) for row in cur.fetchall()]


def upsert_device(conn: sqlite3.Connection, device_id: str, name: str, ip: str, secret: str) -> None:
    import datetime as dt
    now = dt.datetime.utcnow().replace(microsecond=0).isoformat() + "Z"
    conn.execute(
        """
        INSERT INTO devices (device_id, name, ip, secret, paired_at)
        VALUES (?, ?, ?, ?, ?)
        ON CONFLICT(device_id) DO UPDATE SET name=excluded.name, ip=excluded.ip, secret=excluded.secret
        """,
        (device_id, name, ip, secret, now),
    )


# Events
def list_events(conn: sqlite3.Connection, limit: int = 200) -> list:
    cur = conn.execute(
        "SELECT id, ts, device_id, uid, result, reason, cache_state, blackout, extra_json FROM events ORDER BY ts DESC LIMIT ?",
        (limit,),
    )
    return [dict(row) for row in cur.fetchall()]


# Blackout windows
def list_blackout_windows(conn: sqlite3.Connection) -> Dict:
    cur = conn.execute("SELECT day, start, end FROM blackout_windows ORDER BY day, start")
    windows: Dict = {}
    for row in cur.fetchall():
        day = row["day"]
        if day not in windows:
            windows[day] = []
        windows[day].append({"start": row["start"], "end": row["end"]})
    return windows


def list_blackout(conn: sqlite3.Connection) -> Dict:
    """Alias for list_blackout_windows."""
    return list_blackout_windows(conn)


def upsert_blackout_windows(conn: sqlite3.Connection, windows: Dict) -> None:
    # Clear and rebuild
    conn.execute("DELETE FROM blackout_windows")
    for day, times in windows.items():
        for window in times:
            conn.execute(
                "INSERT INTO blackout_windows (day, start, end) VALUES (?, ?, ?)",
                (day, window["start"], window["end"]),
            )