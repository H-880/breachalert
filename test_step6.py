import tempfile
import unittest
from pathlib import Path
from starter import scanner
from starter.core import BreachMonitorEngine

class CountingProvider:
    calls = 0
    def lookup(self, email):
        self.calls += 1
        return {"http_status": 200, "breaches": [{"Name": "X"}]}

class Step6Tests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        watches = [{"id": "a1", "user_id": "u1", "email": "a@example.test", "verified": True},
                   {"id": "a2", "user_id": "u1", "email": "b@example.test", "verified": False}]
        self.provider = CountingProvider()
        self.path = Path(folder.name) / "test.db"
        self.scanner = scanner.Scanner(BreachMonitorEngine(watches), self.path, self.provider)

    def test_cache_stops_second_lookup(self):
        self.assertEqual(self.scanner.scan("a1")["alerts_sent"], ["X"])
        second = self.scanner.scan("a1")
        self.assertEqual((second["cached"], second["alerts_sent"], self.provider.calls), (True, [], 1))

    def test_delete_clears_cache(self):
        self.scanner.scan("a1")
        scanner.forget(self.path, "a1")
        self.scanner.scan("a1")
        self.assertEqual(self.provider.calls, 2)

    def test_queue_has_no_duplicates(self):
        self.assertTrue(self.scanner.enqueue("a1"))
        self.assertFalse(self.scanner.enqueue("a1"))
        self.assertEqual(self.scanner.run_one()["status"], "success")
        self.assertIsNone(self.scanner.run_one(wait=0.01))

    def test_nightly_skips_unverified_and_cache(self):
        self.scanner.scan("a1")
        self.scanner.enqueue_all()
        self.assertEqual(self.scanner.jobs.qsize(), 1)
        self.scanner.run_one()
        self.assertEqual(self.provider.calls, 2)
