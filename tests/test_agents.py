import os
import sys
import unittest
from dotenv import load_dotenv

# Set PYTHONPATH
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

load_dotenv()

from backend.memory.memory_manager import MemoryManager
from backend.agents.coordinator_agent import CoordinatorAgent
from backend.agents.phishing_agent import PhishingAgent
from backend.models import PhishingAnalysis

class TestCoreAgents(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.memory = MemoryManager(storage_path="backend/data/test_agents_memory.json")
        cls.coordinator = CoordinatorAgent(cls.memory)
        cls.phishing = PhishingAgent()

    @classmethod
    def tearDownClass(cls):
        # Clean up temporary test database
        if os.path.exists("backend/data/test_agents_memory.json"):
            try:
                os.remove("backend/data/test_agents_memory.json")
            except Exception:
                pass

    def test_phishing_agent_direct_analysis(self):
        """Verify that the Phishing Agent directly parses messages and produces structured reports."""
        email_sample = (
            "URGENT: Your Netflix subscription has expired. Click here to reactivate: "
            "http://netflix-billing-renew.com/login"
        )
        report = self.phishing.analyze(email_sample)
        
        self.assertIsInstance(report, PhishingAnalysis)
        self.assertTrue(report.risk_score >= 60)
        self.assertNotEqual(report.threat_type, "")
        self.assertTrue(len(report.evidence) > 0)
        self.assertNotEqual(report.safety_recommendation, "")

    def test_coordinator_routing_to_phishing(self):
        """Verify that the Coordinator correctly identifies a phishing SMS input and routes it."""
        sms_sample = (
            "Approved: Congratulations! You are approved for the remote job internship. "
            "Claim your code by messaging the HR coordinator on Telegram @ScamReward."
        )
        response = self.coordinator.process_request(sms_sample)
        
        # Should route to phishing agent
        self.assertEqual(response.intent, "phishing")
        self.assertEqual(response.routing_decision, "routed_to_phishing_agent")
        self.assertIsNotNone(response.phishing_analysis)
        self.assertEqual(response.phishing_analysis.threat_type, "Fake Job / Internship Scam")

    def test_coordinator_routing_to_awareness(self):
        """Verify that general educational queries route to the cyber awareness agent."""
        query = "Explain what spear phishing is and give me prevention tips."
        response = self.coordinator.process_request(query)
        
        self.assertEqual(response.intent, "awareness")
        self.assertEqual(response.routing_decision, "routed_to_awareness_agent")
        self.assertIsNotNone(response.awareness_education)
        self.assertTrue(len(response.awareness_education.preventive_tips) > 0)

if __name__ == "__main__":
    unittest.main()
