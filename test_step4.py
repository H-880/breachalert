import os
import tempfile
import unittest
from pathlib import Path

folder = tempfile.TemporaryDirectory()
os.environ["BREACHALERT_DB"] = str(Path(folder.name) / "test.db")

from fastapi.testclient import TestClient
import app
from starter import auth

class Step4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        for name in ("u1", "u2"):
            auth.set_password(app.DB_PATH, name, "test-password-1")

    def client(self, name=None):
        client = TestClient(app.app)
        if name:
            r = client.post("/api/login", json={"username": name, "password": "test-password-1"})
            self.assertEqual(r.status_code, 200)
        return client

    def test_login_required(self):
        client = self.client()
        self.assertEqual(client.get("/api/watches").status_code, 401)
        self.assertEqual(client.get("/api/exposures?user_id=u1").status_code, 401)
        self.assertEqual(client.post("/api/scan", json={"email_id": "a1"}).status_code, 401)

    def test_other_user_is_denied(self):
        other = self.client("u2")
        seen = other.get("/api/watches?user_id=u1").json()
        self.assertTrue(all(w["user_id"] == "u2" for w in seen))
        self.assertEqual(other.post("/api/scan", json={"email_id": "a1"}).status_code, 404)
        self.assertEqual(other.delete("/api/watches/a1").status_code, 404)

    def test_client_cannot_choose_owner_or_verified(self):
        watch = self.client("u2").post("/api/watches", json={
            "email": "new@example.test", "user_id": "u1", "verified": True, "id": "a1"}).json()
        self.assertEqual((watch["user_id"], watch["verified"]), ("u2", False))
        self.assertNotEqual(watch["id"], "a1")

    def test_logout_ends_session(self):
        client = self.client("u1")
        token = client.cookies.get("session")
        client.post("/api/logout")
        self.assertIsNone(auth.user_for(token))
