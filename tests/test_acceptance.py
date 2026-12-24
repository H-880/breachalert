from unittest import mock
from starter import plans
"""One API test for each line of ACCEPTANCE.md. Writes TEST_REPORT.md with the actual results."""
import os
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

folder = tempfile.TemporaryDirectory()
os.environ["BREACHALERT_DB"] = str(Path(folder.name) / "test.db")

from fastapi.testclient import TestClient
import app
from starter import auth, scanner as scans, verify

ROWS = []
BREACH = {"Name": "FictionalNotes", "DataClasses": ["Passwords"]}

def tearDownModule():
    lines = ["# Acceptance test report", "",
             f"Run at {datetime.now(timezone.utc):%Y-%m-%d %H:%M} UTC", "",
             "| Scenario | Input | Expected | Actual | Result |", "|---|---|---|---|---|"]
    lines += ["| " + " | ".join(row) + " |" for row in ROWS]
    Path(app.__file__).parent.joinpath("TEST_REPORT.md").write_text(
        "\n".join(lines) + "\n", encoding="utf-8")

class AcceptanceTests(unittest.TestCase):
    def setUp(self):
        app.engine.rate_limit_until.clear()
        self.name = "acc_" + self._testMethodName[5:7]
        self.user = self.login(self.name)

    def tearDown(self):
        app.engine.rate_limit_until.clear()
        while not app.scanner.jobs.empty():
            app.scanner.jobs.get()
        app.scanner.pending.clear()

    def login(self, name):
        auth.set_password(app.DB_PATH, name, "test-password-1")
        client = TestClient(app.app)
        r = client.post("/api/login", json={"username": name, "password": "test-password-1"})
        self.assertEqual(r.status_code, 200)
        return client

    def add(self, *args, **kwargs):
        with mock.patch.dict(plans.LIMITS, {'free': 5}):
            return self._add(*args, **kwargs)

    def _add(self, email="alex@example.test", verified=True):
        watch = self.user.post("/api/watches", json={"email": email}).json()
        if verified:
            link = [l for e, l in verify.mailbox(app.DB_PATH) if e == email][-1]
            token = link.split("token=")[1]
            self.assertEqual(self.user.post("/verify?token=" + token).status_code, 200)
        return watch["id"]

    def scan(self, watch_id, **body):
        return self.user.post("/api/scan", json={"email_id": watch_id, **body}).json()

    def exposures(self):
        return [e["breach_name"] for e in self.user.get("/api/exposures").json()]

    def record(self, scenario, given, expected, actual, wanted):
        ROWS.append((scenario, given, expected, str(actual), "Pass" if actual == wanted else "FAIL"))
        self.assertEqual(actual, wanted)

    def test_1_unverified(self):
        w = self.add(verified=False)
        r = self.scan(w, breaches=[BREACH])
        check = self.user.post(f"/api/watches/{w}/check").status_code
        self.record("Unverified address not scanned", "200 scan and Check now", "skipped, 400, no exposure",
                    (r["status"], check, self.exposures()), ("skipped", 400, []))

    def test_2_one_alert(self):
        w = self.add()
        first = self.scan(w, breaches=[BREACH, BREACH])["alerts_sent"]
        second = self.scan(w, breaches=[BREACH])["alerts_sent"]
        self.record("Duplicate match sends one alert", "Same breach three times", "one alert only",
                    (first, second), (["FictionalNotes"], []))

    def test_3_rate_limit(self):
        w = self.add()
        first = self.scan(w, http_status=429, retry_after_seconds=300)["retry_after_seconds"]
        then = self.scan(w, breaches=[BREACH])["status"]
        self.record("429 honors retry delay", "429 with 300 s, then 200", "300, then blocked",
                    (first, then), (300, "rate_limited"))

    def test_4_bounded_retry(self):
        w = self.add()
        self.scan(w, breaches=[BREACH])
        r = self.scan(w, http_status=503)
        self.record("503 retries are bounded", "Repeated 503 after a breach", "4 attempts, exposure kept",
                    (r["status"], r["attempts"], self.exposures()), ("failed", 4, ["FictionalNotes"]))

    def test_5_not_found(self):
        w = self.add()
        self.scan(w, breaches=[BREACH])
        r = self.scan(w, http_status=404)
        self.record("404 means no breaches in this answer", "404 after a breach", "ok, 0 found, history kept",
                    (r["status"], r["breaches_found"], self.exposures()), ("ok", 0, ["FictionalNotes"]))

    def test_6_cross_user(self):
        w = self.add()
        self.scan(w, breaches=[BREACH])
        other = self.login("acc_other")
        codes = (other.post("/api/scan", json={"email_id": w}).status_code,
                 other.post(f"/api/watches/{w}/check").status_code,
                 other.post(f"/api/watches/{w}/resend").status_code,
                 other.delete(f"/api/watches/{w}").status_code)
        seen = (other.get("/api/watches").json(), other.get("/api/exposures").json())
        self.record("Cross-user access denied", "Second user uses the first user's watch", "404 and empty lists",
                    (codes, seen), ((404, 404, 404, 404), ([], [])))

    def test_7_deletion(self):
        w = self.add()
        app.scanner.scan(w)  # fills the 24-hour cache and the alert records
        unused = self.add("gone@example.test", verified=False)

        def left():
            queries = {"watches": "id", "exposures": "watch_id", "outbox": "watch_id",
                       "cache": "watch_id", "verifications": "watch_id", "mail": "watch_id"}
            con = scans._connect(app.DB_PATH)
            try:
                return sum(con.execute(f"SELECT COUNT(*) FROM {t} WHERE {c} IN (?, ?)", (w, unused)).fetchone()[0]
                           for t, c in queries.items())
            finally:
                con.close()

        before = left() > 0
        for watch_id in (w, unused):
            self.assertEqual(self.user.delete(f"/api/watches/{watch_id}").status_code, 200)
        self.record("Deletion clears stored data", "Delete a scanned and an unverified watch",
                    "rows before, none after", (before, left()), (True, 0))

if __name__ == "__main__":
    unittest.main()
