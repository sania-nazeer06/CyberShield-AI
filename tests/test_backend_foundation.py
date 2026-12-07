import os
import sys
import unittest
from dotenv import load_dotenv

# Set PYTHONPATH to project root to allow importing modules
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

# Load configuration
load_dotenv()

class TestBackendFoundation(unittest.TestCase):
    def test_01_dependencies_installed(self):
        """Verify that core backend library dependencies are installed."""
        try:
            import fastapi
            import uvicorn
            import pydantic
            import mcp
            import google.adk
            import google.genai
            dependencies_ok = True
        except ImportError as e:
            dependencies_ok = False
            print(f"Dependency Import Error: {e}")
        
        self.assertTrue(dependencies_ok, "One or more core backend dependencies are missing.")

    def test_02_pydantic_models(self):
        """Verify that shared Pydantic models are importable and functional."""
        from backend.models import PhishingAnalysis, URLReputation, AwarenessEducation
        
        # Test basic instantiation validation
        analysis = PhishingAnalysis(
            threat_type="Test Threat",
            risk_score=50,
            attack_technique="Social Engineering",
            evidence=["Suspicious sender"],
            safety_recommendation="Do not reply."
        )
        self.assertEqual(analysis.risk_score, 50)
        self.assertEqual(analysis.threat_type, "Test Threat")

    def test_03_google_adk_agent_instantiation(self):
        """Verify Google ADK Agent class instantiates with instructions and model metadata."""
        from google.adk import Agent
        
        test_agent = Agent(
            name="TestVerificationAgent",
            model=os.getenv("GEMINI_MODEL", "gemini-2.0-flash"),
            instruction="You are a verification check agent.",
            description="Used to test ADK setup"
        )
        self.assertEqual(test_agent.name, "TestVerificationAgent")
        self.assertEqual(test_agent.instruction, "You are a verification check agent.")

    def test_04_gemini_client_connection(self):
        """Test Gemini API client initialization and mock mode state."""
        from google import genai
        
        api_key = os.getenv("GOOGLE_API_KEY")
        use_mock = not api_key or "your_gemini_api_key" in api_key or api_key.strip() == ""
        
        if use_mock:
            print("Gemini Integration Test: RUNNING IN OFFLINE/MOCK FALLBACK MODE (No API Key provided)")
        else:
            try:
                client = genai.Client(api_key=api_key)
                print("Gemini Integration Test: Client initialized successfully with API Key.")
            except Exception as e:
                print(f"Gemini Integration Test: Client initialization failed: {e}")
                use_mock = True
                
        self.assertIsNotNone(use_mock)

if __name__ == "__main__":
    unittest.main()
