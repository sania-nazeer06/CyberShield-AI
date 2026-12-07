import os
import sys
import unittest
from dotenv import load_dotenv

# Set PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

load_dotenv()

from backend.agents.url_agent import URLAgent
from backend.models import URLReputation

class TestURLAgent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.url_agent = URLAgent()

    def test_url_agent_scans_malicious_domain(self):
        """Verify that the URL Agent detects brand impersonation and suspicious TLD patterns."""
        # Querying a domain containing brand name + suspicious TLD
        target_url = "http://chase-security-verify.xyz/login"
        report = self.url_agent.analyze(target_url)
        
        self.assertIsInstance(report, URLReputation)
        self.assertEqual(report.domain, "chase-security-verify.xyz")
        self.assertTrue(report.risk_score >= 60, "Suspicious TLD + brand impersonation should have high risk score")
        self.assertTrue(len(report.patterns_found) > 0)
        self.assertNotEqual(report.safe_alternative, "")

    def test_url_agent_scans_safe_domain(self):
        """Verify that a standard official domain returns a low risk score."""
        target_url = "https://www.google.com"
        report = self.url_agent.analyze(target_url)
        
        self.assertIsInstance(report, URLReputation)
        self.assertEqual(report.domain, "www.google.com")
        self.assertTrue(report.risk_score < 30, "Official Google domain should have a low risk score")

if __name__ == "__main__":
    unittest.main()
