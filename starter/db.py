"""SQLite storage for BreachAlert."""
import json
import sqlite3
import threading
from contextlib import closing

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS watches (
    id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id),
    email TEXT NOT NULL, verified INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS exposures (
    watch_id TEXT NOT NULL REFERENCES watches(id), breach_name TEXT NOT NULL,
    first_seen_at TEXT, data_classes TEXT, breach_date TEXT, added_date TEXT,
    PRIMARY KEY (watch_id, breach_name));
CREATE TABLE IF NOT EXISTS outbox (
    watch_id TEXT NOT NULL REFERENCES watches(id), breach_name TEXT NOT NULL,
    PRIMARY KEY (watch_id, breach_name));
"""
_lock = threading.Lock()

def _connect(path):
    con = sqlite3.connect(path)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    con.execute("PRAGMA secure_delete = ON")
    con.executescript(SCHEMA)
    return con

def load(path, engine, seed_watches):
    """Fill the engine from the database. Seed the fixtures only into a new database."""
    with closing(_connect(path)) as con:
        if not con.execute("SELECT 1 FROM users").fetchone():
            engine.watched_emails = [dict(w) for w in seed_watches]
            save(path, engine)
            return
        engine.watched_emails = [
            {**dict(r), "verified": bool(r["verified"])} for r in con.execute("SELECT * FROM watches")]
        engine.exposures = [
            {**dict(r), "data_classes": json.loads(r["data_classes"])}
            for r in con.execute("SELECT * FROM exposures")]
        engine.notifications = [tuple(r) for r in con.execute("SELECT watch_id, breach_name FROM outbox")]

def save(path, engine):
    """Write the engine state in one transaction (all of it or nothing)."""
    with _lock, closing(_connect(path)) as con, con:
        watches = list(engine.watched_emails)
        ids = {w["id"] for w in watches}
        for table in ("outbox", "exposures", "watches"):
            con.execute(f"DELETE FROM {table}")
        con.executemany("INSERT OR IGNORE INTO users VALUES (?)", [(w["user_id"],) for w in watches])
        con.executemany("INSERT INTO watches VALUES (?,?,?,?)",
                        [(w["id"], w["user_id"], w["email"], int(w["verified"])) for w in watches])
        con.executemany("INSERT OR IGNORE INTO exposures VALUES (?,?,?,?,?,?)",
                        [(e["watch_id"], e["breach_name"], e.get("first_seen_at"),
                          json.dumps(e.get("data_classes", [])), e.get("breach_date"), e.get("added_date"))
                         for e in list(engine.exposures) if e["watch_id"] in ids])
        con.executemany("INSERT OR IGNORE INTO outbox VALUES (?,?)",
                        [n for n in list(engine.notifications) if n[0] in ids])
