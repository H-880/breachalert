import os
import tempfile
import unittest
from pathlib import Path

folder = tempfile.TemporaryDirectory()
os.environ.setdefault("BREACHALERT_DB", str(Path(folder.name) / "test.db"))

from fastapi.testclient import TestClient
import app

class SignUpTests(unittest.TestCase):
    def test_sign_up_then_log_in_without_overwriting(self):
        client = TestClient(app.app)
        body = {"username": "new_user", "password": "test-password-1"}
        self.assertEqual(client.post("/api/signup", json=body).status_code, 200)
        self.assertEqual(client.post("/api/login", json=body).status_code, 200)
        again = {**body, "password": "another-password"}
        self.assertEqual(client.post("/api/signup", json=again).status_code, 400)

    def test_weak_password_rejected(self):
        body = {"username": "someone", "password": "short"}
        self.assertEqual(TestClient(app.app).post("/api/signup", json=body).status_code, 422)
