"""Mock provider, 24-hour cache, rate-limited queue and nightly scan."""
import json
import logging
import queue
import sqlite3
import threading
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone

from starter import db, live, plans, store

CACHE_SECONDS = 24 * 3600
log = logging.getLogger("breachalert")

class MockProvider:
    """Answers from the fictional fixtures. A real HIBP adapter would replace this."""
    def __init__(self, watches, responses):
        emails = {w["id"]: w["email"] for w in watches}
        self.answers = {}
        for record in responses:  # the first record for each address is used
            self.answers.setdefault(emails.get(record["email_id"]), record)

    def lookup(self, email):
        return dict(self.answers.get(email, {"http_status": 404, "breaches": []}))

def _connect(path):
    con = sqlite3.connect(path)
    con.execute("PRAGMA secure_delete = ON")
    con.execute("CREATE TABLE IF NOT EXISTS cache (watch_id TEXT PRIMARY KEY, record TEXT, expires REAL)")
    return con

def cache_get(path, watch_id):
    if store.client:
        return store.client.get("breachalert:cache:" + watch_id)
    with closing(_connect(path)) as con:
        row = con.execute("SELECT record FROM cache WHERE watch_id = ? AND expires > ?",
                          (watch_id, time.time())).fetchone()
    return row and row[0]

def cache_put(path, watch_id, record):
    if store.client:
        store.client.setex("breachalert:cache:" + watch_id, CACHE_SECONDS, record)
        return
    with closing(_connect(path)) as con, con:
        con.execute("INSERT OR REPLACE INTO cache VALUES (?,?,?)",
                    (watch_id, record, time.time() + CACHE_SECONDS))

def forget(path, watch_id):
    if store.client:
        store.client.delete("breachalert:cache:" + watch_id)
    with closing(_connect(path)) as con, con:
        con.execute("DELETE FROM cache WHERE watch_id = ?", (watch_id,))

class Scanner:
    def __init__(self, engine, path, provider, interval=2.0):
        self.engine, self.path, self.provider, self.interval = engine, path, provider, interval
        self.jobs = store.RedisQueue() if store.client else queue.Queue()
        self.pending = set()
        self.last = {}  # watch ID -> status of its latest queued check
        self.stop = threading.Event()

    def scan(self, watch_id, fresh=False):
        watch = self.engine.get_watch(watch_id)
        if not watch or not watch["verified"]:
            return {"status": "skipped"}
        hit = cache_get(self.path, watch_id)
        cached = bool(hit) and not fresh
        record = json.loads(hit) if cached else {}

        def fetch():
            if not cached:
                record.clear()
                record.update(self.provider.lookup(watch["email"]))
            return record

        result = self.engine.scan(watch_id, fetch)
        db.save(self.path, self.engine)
        if result.get("alerts_sent"):
            plans.alert(self.path, watch["user_id"], len(result["alerts_sent"]))
        if result.get("alerts_sent") and live.is_real(watch["email"]):
            live.send_mail(watch["email"], "BreachAlert: your address appears in a breach",
                           "Found in: " + ", ".join(result["alerts_sent"]) +
                           "\nChange reused passwords and watch for phishing.")
        # Cache successful answers only, and never for a watch deleted during the scan
        if not cached and result["status"] in ("success", "ok") and self.engine.get_watch(watch_id):
            cache_put(self.path, watch_id, json.dumps(record))
        return {**result, "cached": cached}

    def enqueue(self, watch_id, fresh=False):
        if watch_id in self.pending:
            return False
        self.pending.add(watch_id)
        self.last.pop(watch_id, None)
        self.jobs.put((watch_id, fresh, 0))
        return True

    def enqueue_all(self):
        for watch in list(self.engine.watched_emails):
            if watch["verified"] and plans.get(self.path, watch["user_id"])["plan"] == "family":
                self.enqueue(watch["id"], fresh=True)

    def run_one(self, wait=1.0):
        """Run one queued job. A rate-limited job is queued again, at most 3 times."""
        try:
            watch_id, fresh, tries = self.jobs.get(timeout=wait)
        except queue.Empty:
            return None
        self.pending.discard(watch_id)
        result = self.scan(watch_id, fresh)
        self.last[watch_id] = result["status"]
        log.warning("scan %s: %s", watch_id, result["status"])  # no email address in logs
        if result["status"] == "rate_limited" and tries < 3:
            self.stop.wait(result["retry_after_seconds"])
            self.pending.add(watch_id)
            self.jobs.put((watch_id, fresh, tries + 1))
        return result

    def _worker(self):
        while not self.stop.is_set():
            try:
                if self.run_one():
                    self.stop.wait(self.interval)  # space out provider calls
            except Exception:
                log.exception("scan job failed")

    def _nightly(self):
        while True:
            now = datetime.now(timezone.utc)
            midnight = (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
            if self.stop.wait((midnight - now).total_seconds()):
                return
            self.enqueue_all()  # new breaches need a fresh lookup, so skip the cache

    def start(self):
        self.stop.clear()
        for target in (self._worker, self._nightly):
            threading.Thread(target=target, daemon=True).start()
