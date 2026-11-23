"""Saving alerts in a SQLite database.

SQLite is a small database stored in a single file (data/alerts.db, see
paths.py). It is built into Python, so nothing extra needs installing. The
dashboard reads the same file.

Running with sudo: live capture must run as "root" (the administrator), and
a file created by root normally belongs to root, so your normal user could no
longer change it later (e.g. ./demo.sh could not clear it). To avoid that,
when LayerGuard runs under sudo it gives the database file (and the data/
folder) back to the user who typed "sudo". sudo tells us who that is in the
SUDO_UID / SUDO_GID environment variables.

Every run gets a `run_id` (the time it started) and an `input_source`
(e.g. "pcap:mixed.pcap" or "live:eth0"), so results of different runs can
be told apart.
"""
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from .engine import Sink

SCHEMA = """
CREATE TABLE IF NOT EXISTS alerts (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id        TEXT NOT NULL,
    input_source  TEXT NOT NULL,
    timestamp     REAL NOT NULL,      -- packet time when the rule first fired (Unix time)
    time_iso      TEXT NOT NULL,      -- the same time, human readable (UTC)
    last_seen     REAL,               -- packet time of the latest repeat
    repeat_count  INTEGER NOT NULL,   -- identical alerts suppressed after the first
    attack        TEXT NOT NULL,
    layer         TEXT NOT NULL,
    severity      TEXT NOT NULL,
    rule          TEXT NOT NULL,
    source_ip     TEXT,
    source_mac    TEXT,
    target        TEXT NOT NULL,
    count         INTEGER NOT NULL,   -- peak measured value (ports, half-open, attempts...)
    explanation   TEXT NOT NULL
);
"""


class DatabaseNotWritable(Exception):
    """The database file exists but this user may not change it (e.g. it belongs to root)."""


def check_writable(db_path):
    """Stop early, with the exact fix, if we may not write to an existing database."""
    path = Path(db_path)
    if path.exists() and not os.access(path, os.W_OK):
        raise DatabaseNotWritable(
            f"Cannot write to {path}: the file belongs to another user (probably root, "
            f"from an old sudo run).\nGive it back to yourself with:\n"
            f"  sudo chown $USER:$USER {path}\n"
            f"or delete it (the folder is yours, so no sudo is needed):\n"
            f"  rm -f {path}")


def give_back_to_sudo_user(*paths):
    """If we run as root via sudo, make these files/folders belong to the real user.

    Does nothing for a normal (non-sudo) run, or for files that don't exist.
    """
    if os.geteuid() != 0 or "SUDO_UID" not in os.environ:
        return
    uid, gid = int(os.environ["SUDO_UID"]), int(os.environ.get("SUDO_GID", -1))
    for path in paths:
        if Path(path).exists():
            os.chown(path, uid, gid)


class AlertStore(Sink):
    """An engine "sink" that writes alerts to SQLite."""

    def __init__(self, db_path, input_source: str, reset: bool = False):
        db_path = Path(db_path)
        check_writable(db_path)
        new_folder = not db_path.parent.exists()
        db_path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(db_path))
        if reset:
            self.db.execute("DROP TABLE IF EXISTS alerts")
        self.db.executescript(SCHEMA)
        # The file exists now: under sudo, hand it back to you (and the folder,
        # but only if we just created it). The temporary "-journal" helper file
        # SQLite makes while writing is deleted again after every commit, so it
        # never stays behind as root.
        give_back_to_sudo_user(*([db_path.parent] if new_folder else []), db_path)
        self.path = db_path
        self.run_id = datetime.now(timezone.utc).isoformat(timespec="seconds")
        self.input_source = input_source
        self._pending = {}   # alert id -> Alert whose new numbers are not saved yet

    def alert_raised(self, alert):
        cursor = self.db.execute(
            """INSERT INTO alerts (run_id, input_source, timestamp, time_iso, last_seen,
                   repeat_count, attack, layer, severity, rule, source_ip, source_mac,
                   target, count, explanation)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (self.run_id, self.input_source, alert.timestamp, alert.time_iso, alert.last_seen,
             alert.repeat_count, alert.attack, alert.layer, alert.severity, alert.rule,
             alert.source_ip, alert.source_mac, alert.target, alert.count, alert.explanation))
        alert.id = cursor.lastrowid
        self.db.commit()   # commit right away, so a crash or Ctrl+C loses nothing

    def alert_updated(self, alert):
        # Don't write to disk on every repeat (a SYN flood repeats ~1400 times);
        # just remember it. flush() saves all pending updates at once.
        self._pending[alert.id] = alert

    def flush(self):
        if self._pending:
            self._save_numbers(self._pending.values())
            self._pending.clear()

    def finished(self, alerts):
        """Write the final repeat counts / peak values, then close the file."""
        self._save_numbers(alerts)
        self.db.close()

    def _save_numbers(self, alerts):
        for alert in alerts:
            self.db.execute(
                """UPDATE alerts SET repeat_count = ?, last_seen = ?, count = ?,
                       severity = ?, explanation = ? WHERE id = ?""",
                (alert.repeat_count, alert.last_seen, alert.count, alert.severity,
                 alert.explanation, alert.id))
        self.db.commit()


def reset_database(db_path):
    """Delete all saved alerts (used by --reset-db and the demo)."""
    AlertStore(db_path, input_source="reset", reset=True).db.close()


def load_alerts(db_path) -> list[dict]:
    """Read every saved alert back as a list of dicts (oldest first)."""
    db = sqlite3.connect(str(db_path))
    db.row_factory = sqlite3.Row
    rows = [dict(row) for row in db.execute("SELECT * FROM alerts ORDER BY timestamp")]
    db.close()
    return rows
