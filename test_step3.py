import tempfile
import unittest
from pathlib import Path
from starter import db
from starter.core import BreachMonitorEngine

SEED = [{"id": "a1", "user_id": "u1", "email": "alex@example.test", "verified": True}]
SCAN = {"email_id": "a1", "http_status": 200,
        "breaches": [{"Name": "X", "DataClasses": ["Passwords"]}]}

class Step3Tests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.path = Path(folder.name) / "test.db"

    def start(self):
        """Same as restarting the app."""
        engine = BreachMonitorEngine()
        db.load(self.path, engine, SEED)
        return engine

    def test_data_survives_restart_without_second_alert(self):
        engine = self.start()
        engine.process_provider_response(SCAN)
        db.save(self.path, engine)
        engine = self.start()
        self.assertEqual(engine.exposures[0]["data_classes"], ["Passwords"])
        self.assertEqual(engine.process_provider_response(SCAN)["alerts_sent"], [])

    def test_deleted_watch_stays_deleted(self):
        engine = self.start()
        engine.process_provider_response(SCAN)
        engine.watched_emails = []
        db.save(self.path, engine)
        engine = self.start()
        self.assertEqual((engine.watched_emails, engine.exposures, engine.notifications), ([], [], []))
