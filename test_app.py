"""Tests for the interactive UI backend (no network, no real scans)."""
import unittest
import app


class TestApp(unittest.TestCase):
    def test_parse_ports_list_and_range(self):
        self.assertEqual(app.parse_ports("443,80,8000-8002"), [80, 443, 8000, 8001, 8002])

    def test_parse_ports_rejects_too_many(self):
        with self.assertRaises(ValueError):
            app.parse_ports("1-500")

    def test_local_host_scope(self):
        self.assertTrue(app.is_local_host("127.0.0.1"))
        self.assertTrue(app.is_local_host("192.168.1.10"))
        self.assertFalse(app.is_local_host("8.8.8.8"))
        self.assertFalse(app.is_local_host("example.com"))

    def test_ports_refuses_public_host(self):
        with self.assertRaises(ValueError):
            app.ports_result("8.8.8.8", "80")

    def test_password_strong_beats_weak(self):
        strong = app.password_result("correct horse battery staple")
        weak = app.password_result("password123")
        self.assertGreater(strong["metrics"][0]["value"], weak["metrics"][0]["value"])

    def test_url_flags_phishing_sample(self):
        result = app.url_result("http://paypa1-secure-login.example/verify")
        self.assertGreaterEqual(len(result["flags"]), 2)

    def test_logs_counts_errors(self):
        text = ('127.0.0.1 - - [24/Dec/2026:10:00:01 +0530] "GET / HTTP/1.1" 200 10\n'
                '127.0.0.1 - - [24/Dec/2026:10:00:02 +0530] "GET /x HTTP/1.1" 404 10')
        result = app.logs_result(text)
        self.assertEqual(result["metrics"][0]["value"], 2)
        self.assertEqual(result["metrics"][1]["value"], 1)

    def test_headers_grade(self):
        self.assertEqual(app.grade_headers(["a"] * 7), "A")
        self.assertEqual(app.grade_headers([]), "F")

    def test_headers_refuses_public_without_ownership(self):
        with self.assertRaises(ValueError):
            app.headers_result("https://example.com", False)

    def test_subdomains_requires_ownership(self):
        with self.assertRaises(ValueError):
            app.subdomains_result("example.com", False)

    def test_wifi_demo_rows(self):
        result = app.wifi_result("demo", lan=False)
        self.assertTrue(result["demo"])
        self.assertTrue(result["rows"])
        self.assertIn("risk", result["rows"][0])

    def test_ui_file_has_all_tabs(self):
        html = (app.ROOT / "docs" / "index.html").read_text(encoding="utf-8")
        for tool in ("wifi", "headers", "ports", "password", "logs", "url", "subdomains"):
            self.assertIn(tool, html)


if __name__ == "__main__":
    unittest.main()
