import tempfile, unittest
from pathlib import Path
from unittest import mock
from starter import plans

class PlanTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.db = Path(folder.name) / "t.db"

    def test_demo_upgrade_and_phone_code(self):
        self.assertEqual(plans.get(self.db, "bob")["limit"], 1)
        self.assertFalse(plans.send_code(self.db, "bob", "+919876543210"))
        sent = []
        with mock.patch.dict("os.environ", {"BILLING_DEMO": "1"}), \
             mock.patch.object(plans, "send_sms", lambda p, t: sent.append(t) or True):
            plans.upgrade(self.db, "bob", "")
            self.assertTrue(plans.send_code(self.db, "bob", "+919876543210"))
            self.assertTrue(plans.check_code(self.db, "bob", sent[0][-6:]))
        self.assertEqual((plans.get(self.db, "bob")["limit"], plans.get(self.db, "bob")["phone"]), (5, "+919876543210"))

    def test_other_users_payment_is_refused(self):
        paid = {"payment_status": "paid", "client_reference_id": "alice"}
        with mock.patch.object(plans, "_stripe", lambda *a, **k: paid):
            self.assertFalse(plans.confirm(self.db, "bob", "cs_test_abc"))
        self.assertEqual(plans.get(self.db, "bob")["plan"], "free")
