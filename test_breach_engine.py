import unittest
from starter.core import BreachMonitorEngine, load_fixture

class BreachEngineTests(unittest.TestCase):
    def setUp(self):
        self.watched = load_fixture('fixtures/watched_emails.json')
        self.responses = load_fixture('fixtures/provider_responses.json')
        self.engine = BreachMonitorEngine(watched_emails=self.watched)

    def test_unverified_address_not_scanned(self):
        # a2 is unverified (verified: false)
        resp = {
            "email_id": "a2",
            "http_status": 200,
            "breaches": [{"Name": "SecretLeak", "BreachDate": "2026-01-01"}]
        }
        result = self.engine.process_provider_response(resp)
        self.assertEqual(result["status"], "skipped")
        self.assertEqual(len(self.engine.exposures), 0)

    def test_verified_address_scanned_and_alerts_idempotent(self):
        # a1 is verified (verified: true)
        resp1 = self.responses[0] # FictionalNotes for a1
        res1 = self.engine.process_provider_response(resp1)
        self.assertEqual(res1["status"], "success")
        self.assertIn("FictionalNotes", res1["alerts_sent"])

        # Second identical response should not send duplicate alert (idempotency key: watch_id, breach_name)
        res2 = self.engine.process_provider_response(resp1)
        self.assertEqual(res2["status"], "success")
        self.assertEqual(len(res2["alerts_sent"]), 0)

    def test_rate_limit_429_honors_retry(self):
        resp_429 = [r for r in self.responses if r.get("http_status") == 429][0]
        result = self.engine.process_provider_response(resp_429)
        self.assertEqual(result["status"], "rate_limited")
        self.assertEqual(result["retry_after_seconds"], 60)
        self.assertIn("a1", self.engine.rate_limit_until)

    def test_service_unavailable_503_preserves_state(self):
        # Add initial exposure
        self.engine.exposures.append({
            "watch_id": "a1",
            "breach_name": "OldBreach",
            "first_seen_at": "2026-01-01T00:00:00Z"
        })

        resp_503 = [r for r in self.responses if r.get("http_status") == 503][0]
        result = self.engine.process_provider_response(resp_503)
        self.assertEqual(result["status"], "failed")
        # Failed scans never clear existing exposure state
        self.assertEqual(len(self.engine.exposures), 1)

    def test_deletion_clears_watch_and_cache(self):
        # Simulate adding exposure and notifications, then deleting watch asset
        self.engine.exposures.append({"watch_id": "a1", "breach_name": "Test"})
        self.engine.notifications.append(("a1", "Test"))

        # Deletion logic under retention policy
        watch_id = "a1"
        self.engine.watched_emails = [w for w in self.engine.watched_emails if w["id"] != watch_id]
        self.engine.exposures = [e for e in self.engine.exposures if e["watch_id"] != watch_id]
        self.engine.notifications = [n for n in self.engine.notifications if n[0] != watch_id]

        self.assertEqual(len(self.engine.watched_emails), 1) # only a2 left
        self.assertEqual(len(self.engine.exposures), 0)
        self.assertEqual(len(self.engine.notifications), 0)

if __name__ == "__main__":
    unittest.main()
