import os
import tempfile
import unittest
from pathlib import Path

folder = tempfile.TemporaryDirectory()
os.environ.setdefault("BREACHALERT_DB", str(Path(folder.name) / "test.db"))

from fastapi.testclient import TestClient
import app
from starter import auth, verify

class Step5Tests(unittest.TestCase):
    def setUp(self):
        auth.set_password(app.DB_PATH, "u5", "test-password-1")
        self.client = TestClient(app.app)
        self.client.post("/api/login", json={"username": "u5", "password": "test-password-1"})
        self.watch = self.client.post("/api/watches", json={"email": "v@example.test"}).json()
        self.addCleanup(self.client.delete, f"/api/watches/{self.watch['id']}")
        self.link = dict(verify.mailbox(app.DB_PATH))["v@example.test"].replace(app.BASE_URL, "")

    def verified(self):
        return app.engine.get_watch(self.watch["id"])["verified"]

    def test_opening_link_alone_does_not_verify(self):
        self.assertEqual(self.client.get(self.link).status_code, 200)
        self.assertFalse(self.verified())

    def test_link_works_once(self):
        self.assertEqual(self.client.post(self.link).status_code, 200)
        self.assertTrue(self.verified())
        self.assertEqual(self.client.post(self.link).status_code, 400)

    def test_expired_link_rejected(self):
        old = verify.LINK_SECONDS
        verify.LINK_SECONDS = -1
        self.addCleanup(setattr, verify, "LINK_SECONDS", old)
        self.client.post(f"/api/watches/{self.watch['id']}/resend")
        link = dict(verify.mailbox(app.DB_PATH))["v@example.test"].replace(app.BASE_URL, "")
        self.assertEqual(self.client.post(link).status_code, 400)
        self.assertFalse(self.verified())

    def test_delete_removes_link_and_mail(self):
        self.client.delete(f"/api/watches/{self.watch['id']}")
        self.assertEqual(self.client.post(self.link).status_code, 400)
        self.assertNotIn("v@example.test", dict(verify.mailbox(app.DB_PATH)))
