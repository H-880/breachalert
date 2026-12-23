import os
import unittest
from unittest import mock

from starter import live

class LiveTests(unittest.TestCase):
    def test_parse_breaches(self):
        record = live.parse({"ExposedBreaches": {"breaches_details": [
            {"breach": "Demo", "xposed_data": "Email addresses;Passwords", "xposed_date": "2020"}]}})
        self.assertEqual(record["breaches"][0]["DataClasses"], ["Email addresses", "Passwords"])

    def test_clean_and_unknown_answers(self):
        self.assertEqual(live.parse({"Error": "Not found"})["http_status"], 404)
        self.assertEqual(live.parse({"ExposedBreaches": None})["breaches"], [])
        self.assertEqual(live.parse({"surprise": 1})["http_status"], 503)

    def test_test_addresses_stay_local(self):
        with mock.patch.dict(os.environ, {"BREACHALERT_LIVE": "1"}):
            self.assertFalse(live.is_real("alex@example.test"))
            self.assertTrue(live.is_real("someone@example.com"))
