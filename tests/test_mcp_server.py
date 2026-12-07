import os
import sys
import json
import unittest

# Set PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.mcp_server.server import url_reputation_checker, threat_pattern_analyzer, security_knowledge_search

class TestMCPServerTools(unittest.TestCase):
    def test_01_url_reputation_checker(self):
        """Verify reputation checker flags brand typosquatting and suspicious TLDs."""
        # Test suspicious TLD and brand combination
        res_str = url_reputation_checker("http://paypal-security-update.xyz/signin")
        res = json.loads(res_str)
        
        self.assertEqual(res["domain"], "paypal-security-update.xyz")
        self.assertTrue(res["risk_score"] >= 70)
        self.assertTrue(any("brand impersonation" in p for p in res["patterns_found"]))
        self.assertTrue(any("Suspicious top-level domain" in p for p in res["patterns_found"]))

    def test_02_threat_pattern_analyzer(self):
        """Verify threat pattern analyzer detects cognitive manipulation indicators."""
        scam_text = (
            "URGENT: Your Chase bank account is suspended. Please click this link to verify your password "
            "immediately and restore access."
        )
        res_str = threat_pattern_analyzer(scam_text)
        res = json.loads(res_str)
        
        self.assertTrue(res["risk_score"] >= 50)
        techniques = [t["technique"] for t in res["techniques_identified"]]
        self.assertIn("Urgency & Coercion", techniques)
        self.assertIn("Credential Harvesting", techniques)

    def test_03_security_knowledge_search(self):
        """Verify knowledge search returns indexed definitions and prevention tips."""
        res_str = security_knowledge_search("internship scam")
        res = json.loads(res_str)
        
        self.assertEqual(res["threat_type"], "Internship Scam")
        self.assertTrue(len(res["explanation"]) > 50)
        self.assertTrue(len(res["defense_tips"]) >= 3)

if __name__ == "__main__":
    unittest.main()
