import unittest
from email_sec import parse_dmarc, parse_spf


class TestEmailSec(unittest.TestCase):
    def test_dmarc_reject(self):
        res = parse_dmarc("v=DMARC1; p=reject; rua=mailto:dmarc@example.com; pct=100")
        self.assertTrue(res["valid"])
        self.assertEqual(res["policy"], "reject")
        self.assertEqual(res["warnings"], [])

    def test_dmarc_none_warns(self):
        res = parse_dmarc("v=DMARC1; p=none")
        self.assertTrue(res["valid"])
        self.assertGreaterEqual(len(res["warnings"]), 2)

    def test_spf_lookup_limit_and_plus_all(self):
        ok = parse_spf("v=spf1 include:_spf.a.de mx -all")
        self.assertTrue(ok["valid"])
        self.assertEqual(ok["dns_lookups"], 2)
        too_many = parse_spf("v=spf1 " + " ".join(f"include:s{i}.de" for i in range(11)) + " -all")
        self.assertFalse(too_many["valid"])
        self.assertEqual(too_many["dns_lookups"], 11)
        unsafe = parse_spf("v=spf1 +all")
        self.assertFalse(unsafe["valid"])


if __name__ == "__main__":
    unittest.main()
