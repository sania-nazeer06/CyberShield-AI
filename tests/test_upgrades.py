import os
import sys
import unittest
from fastapi.testclient import TestClient

# Set PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from backend.app import app

class TestPlatformUpgrades(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.client = TestClient(app)

    def test_01_get_simulator_scenario(self):
        """Verify simulator retrieves valid scenario metadata."""
        response = self.client.get("/api/simulator/scenario")
        self.assertEqual(response.status_code, 200)
        data = response.json()
        
        self.assertIn("id", data)
        self.assertIn("category", data)
        self.assertIn("scenario_text", data)
        self.assertIn("roleplay_prompt", data)

    def test_02_grade_simulation_safe_response(self):
        """Verify that a safe simulator response returns a high score."""
        payload = {
            "scenario_id": "scen_smish",
            "scenario_text": "USPS ALERT: Click here to verify address...",
            "user_response": "I would ignore this suspicious SMS, block the sender's number immediately, and report it to our IT security team."
        }
        response = self.client.post("/api/simulator/grade", json=payload)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        
        self.assertTrue(data["score"] >= 80, f"Expected high score for safe response, got: {data['score']}")
        self.assertEqual(data["verdict"], "EXCELLENT: THREAT SECURED")
        self.assertTrue(len(data["strengths"]) > 0)
        self.assertTrue(len(data["recommendations"]) > 0)

    def test_03_grade_simulation_unsafe_response(self):
        """Verify that an unsafe simulator response returns a critical failure score."""
        payload = {
            "scenario_id": "scen_harvest",
            "scenario_text": "Netflix billing expired. Sign in at netflix-billing.com...",
            "user_response": "I will click the link and log in to fix my subscription so I don't lose access."
        }
        response = self.client.post("/api/simulator/grade", json=payload)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        
        self.assertTrue(data["score"] <= 30, f"Expected critical fail score, got: {data['score']}")
        self.assertEqual(data["verdict"], "CRITICAL FAIL: COMPROMISED")
        self.assertTrue(len(data["weaknesses"]) > 0)

    def test_04_generate_report(self):
        """Verify report generator compiles Markdown contents."""
        payload = {
            "query": "http://chase-security-verify.xyz",
            "threat_type": "Suspicious URL",
            "risk_score": 85,
            "evidence": ["High-risk TLD .xyz", "Chase brand impersonation"],
            "recommendation": "Avoid visiting the link. Report as spoofing.",
            "agent_trace": [
                "1. Input Guardrail: Sanitized",
                "2. Coordinator Agent: Routed to URL Agent",
                "3. URL Agent: Invoked reputational check"
            ]
        }
        response = self.client.post("/api/report/generate", json=payload)
        self.assertEqual(response.status_code, 200)
        data = response.json()
        
        self.assertIn("report_content", data)
        report_text = data["report_content"]
        self.assertIn("# CyberShield AI - Threat Analysis & Safety Report", report_text)
        self.assertIn("http://chase-security-verify.xyz", report_text)
        self.assertIn("High-risk TLD .xyz", report_text)
        self.assertIn("Coordinator Agent: Routed to URL Agent", report_text)

if __name__ == "__main__":
    unittest.main()
