import unittest

from starter import hibp

class HibpTests(unittest.TestCase):
    def test_newest_first_and_sensitive_hidden(self):
        data = [{"Name": "Old", "AddedDate": "2020-01-01"}, {"Name": "New", "AddedDate": "2025-01-01"},
                {"Name": "Hidden", "AddedDate": "2026-01-01", "IsSensitive": True}]
        self.assertEqual([b["Name"] for b in hibp.tidy(data)], ["New", "Old"])
