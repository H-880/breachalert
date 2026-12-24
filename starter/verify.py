"""Email ownership verification with one-time links."""
import hashlib
import secrets
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timezone

from starter import live

LINK_SECONDS = 24 * 3600

def _connect(path):
    con = sqlite3.connect(path)
    con.execute("PRAGMA secure_delete = ON")
    con.execute("CREATE TABLE IF NOT EXISTS verifications "
                "(watch_id TEXT PRIMARY KEY, token_hash TEXT, expires REAL, verified_at TEXT)")
    con.execute("CREATE TABLE IF NOT EXISTS mail (watch_id TEXT PRIMARY KEY, email TEXT, link TEXT)")
    return con

def _hash(token):
    return hashlib.sha256(token.encode()).hexdigest()

def send_link(path, watch_id, email, base_url):
    """Return "sent" or "failed" for a real email, or "local" for the test mailbox."""
    token = secrets.token_urlsafe(32)
    with closing(_connect(path)) as con, con:
        con.execute("INSERT OR REPLACE INTO verifications VALUES (?,?,?,NULL)",
                    (watch_id, _hash(token), time.time() + LINK_SECONDS))
        link = f"{base_url}/verify?token={token}"
        if live.is_real(email):  # the link goes only to the owner's inbox
            con.execute("DELETE FROM mail WHERE watch_id = ?", (watch_id,))
        else:
            con.execute("INSERT OR REPLACE INTO mail VALUES (?,?,?)", (watch_id, email, link))
    if live.is_real(email):
        ok = live.send_mail(email, "Confirm your BreachAlert subscription",
                            f"Open this link to confirm. If you did not ask for it, ignore this mail.\n\n{link}")
        return "sent" if ok else "failed"
    return "local"

def find(path, token):
    """Return the watch ID for a valid, unused, unexpired token, else None."""
    with closing(_connect(path)) as con:
        row = con.execute("SELECT watch_id FROM verifications WHERE token_hash = ? AND expires > ?",
                          (_hash(token), time.time())).fetchone()
    return row[0] if row else None

def consume(path, token):
    """Use the token once and record when the address was verified."""
    watch_id = find(path, token)
    if not watch_id:
        return None
    with closing(_connect(path)) as con, con:
        used = con.execute(
            "UPDATE verifications SET token_hash = NULL, verified_at = ? WHERE token_hash = ?",
            (datetime.now(timezone.utc).isoformat(), _hash(token))).rowcount
        con.execute("DELETE FROM mail WHERE watch_id = ?", (watch_id,))
    return watch_id if used else None

def forget(path, watch_id):
    with closing(_connect(path)) as con, con:
        con.execute("DELETE FROM verifications WHERE watch_id = ?", (watch_id,))
        con.execute("DELETE FROM mail WHERE watch_id = ?", (watch_id,))

def mailbox(path):
    with closing(_connect(path)) as con:
        return con.execute("SELECT email, link FROM mail").fetchall()
