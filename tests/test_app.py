import unittest
from app import detect_sql_injection, detect_xss, detect_csrf, detect_directory_traversal, detect_security_headers, scan_url, app

class TestVulnerabilityScanner(unittest.TestCase):

    def test_detect_sql_injection(self):
        result = detect_sql_injection("http://example.com?user=")
        self.assertIn(result, ["Safe", "Critical"])

    def test_detect_xss(self):
        result = detect_xss("http://example.com?search=")
        self.assertIn(result, ["Safe", "High"])

    def test_detect_csrf(self):
        result = detect_csrf("http://example.com")
        self.assertIn(result, ["Safe", "Medium"])

    def test_detect_directory_traversal(self):
        result = detect_directory_traversal("http://example.com")
        self.assertIn(result, ["Safe", "High"])

    def test_detect_security_headers(self):
        result = detect_security_headers("http://example.com")
        self.assertIn(result, ["Safe", "Low"])

    def test_scan_url(self):
        url = "http://example.com"
        results = scan_url(url)
        self.assertTrue(isinstance(results, dict))
        self.assertIn("SQL Injection", results)
        self.assertIn("XSS", results)
        self.assertIn("CSRF", results)
        self.assertIn("Directory Traversal", results)
        self.assertIn("Missing Security Headers", results)

class FlaskAppTestCase(unittest.TestCase):
    def setUp(self):
        self.app = app.test_client()
        self.app.testing = True

    def test_index_page(self):
        response = self.app.get('/')
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'Scan Your Website for Vulnerabilities', response.data)


if __name__ == '__main__':
    unittest.main()
