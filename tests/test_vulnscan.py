#!/usr/bin/env python3
"""Tests for VulnScan Pro. Runs the built-in selftest and unit checks. stdlib only."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import vulnscan  # noqa: E402


class TestUnits(unittest.TestCase):
    def test_normalize_url_adds_scheme(self):
        self.assertEqual(vulnscan.normalize_url("example.com"), "http://example.com/")

    def test_normalize_url_keeps_https(self):
        self.assertTrue(vulnscan.normalize_url("https://example.com").startswith("https://"))

    def test_normalize_url_rejects_bad_scheme(self):
        with self.assertRaises(ValueError):
            vulnscan.normalize_url("ftp://example.com")

    def test_same_origin(self):
        self.assertTrue(vulnscan.same_origin("https://a.com/x", "https://a.com/y"))
        self.assertFalse(vulnscan.same_origin("https://a.com", "https://b.com"))

    def test_get_origin(self):
        self.assertEqual(vulnscan.get_origin("https://a.com:443/x?y=1"), "https://a.com")
        self.assertEqual(vulnscan.get_origin("http://a.com:8080/x"), "http://a.com:8080")

    def test_extract_links_forms(self):
        html = '<a href="/a">a</a><form action="/login" method="post"><input name="u"></form>'
        out = vulnscan.extract_links_forms_js("http://t.com/", html)
        self.assertTrue(any(u.endswith("/a") for u in out["links"]))
        self.assertEqual(out["forms"][0]["action"], "http://t.com/login")


class TestSelfTest(unittest.TestCase):
    def test_selftest_passes(self):
        self.assertEqual(vulnscan.selftest(), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
