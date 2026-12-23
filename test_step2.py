import unittest
from starter.core import BreachMonitorEngine

class Step2Tests(unittest.TestCase):
    def setUp(self):
        self.engine = BreachMonitorEngine([{"id": "a1", "verified": True}])

    def send(self, time, **record):
        return self.engine.process_provider_response({"email_id": "a1", **record}, time)

    def test_429_blocks_until_delay_ends(self):
        self.send("2026-01-01T00:00:00Z", http_status=429, retry_after_seconds=300)
        ok = {"http_status": 200, "breaches": [{"Name": "X"}]}
        self.assertEqual(self.send("2026-01-01T00:04:59Z", **ok)["status"], "rate_limited")
        self.assertEqual(self.engine.exposures, [])
        self.assertEqual(self.send("2026-01-01T00:05:00Z", **ok)["status"], "success")

    def test_503_stops_after_three_retries(self):
        waits = []
        result = self.engine.scan("a1", lambda: {"http_status": 503}, sleep=waits.append)
        self.assertEqual((result["status"], result["attempts"], waits), ("failed", 4, [1, 2, 4]))

    def test_503_then_success(self):
        replies = iter([{"http_status": 503}, {"http_status": 200, "breaches": [{"Name": "X"}]}])
        result = self.engine.scan("a1", lambda: next(replies), sleep=lambda s: None)
        self.assertEqual((result["status"], result["attempts"]), ("success", 2))

    def test_nameless_breach_rejected(self):
        result = self.send("2026-01-01T00:00:00Z", http_status=200, breaches=[{"Name": "X"}, {}])
        self.assertEqual(result["status"], "invalid")
        self.assertEqual((self.engine.exposures, self.engine.notifications), ([], []))
