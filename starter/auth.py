"""Password hashing and login sessions."""
import hashlib
import hmac
import secrets
import sqlite3
import time
from contextlib import closing

SESSION_SECONDS = 3600
_sessions = {}  # token -> (user_id, expiry). A restart logs everyone out.
_failures = {}  # user_id -> (count, time of last failure)

def _connect(path):
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE IF NOT EXISTS accounts (user_id TEXT PRIMARY KEY, salt BLOB, hash BLOB)")
    return con

def _hash(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)

def set_password(path, user_id, password):
    salt = secrets.token_bytes(16)
    with closing(_connect(path)) as con, con:
        con.execute("INSERT OR REPLACE INTO accounts VALUES (?,?,?)", (user_id, salt, _hash(password, salt)))

def login(path, user_id, password):
    """Return a session token, or None. Five wrong tries lock the account for 5 minutes."""
    count, last = _failures.get(user_id, (0, 0))
    if count >= 5 and time.time() - last < 300:
        return None
    with closing(_connect(path)) as con:
        row = con.execute("SELECT salt, hash FROM accounts WHERE user_id = ?", (user_id,)).fetchone()
    if not row or not hmac.compare_digest(row[1], _hash(password, row[0])):
        _failures[user_id] = (count + 1, time.time())
        return None
    _failures.pop(user_id, None)
    token = secrets.token_urlsafe(32)
    _sessions[token] = (user_id, time.time() + SESSION_SECONDS)
    return token

def user_for(token):
    user_id, expiry = _sessions.get(token, (None, 0))
    return user_id if time.time() < expiry else None

def logout(token):
    _sessions.pop(token, None)

def create_user(path, user_id, password):
    """Create a new account. Never overwrite an existing one."""
    salt = secrets.token_bytes(16)
    with closing(_connect(path)) as con, con:
        return con.execute("INSERT OR IGNORE INTO accounts VALUES (?,?,?)",
                           (user_id, salt, _hash(password, salt))).rowcount == 1
