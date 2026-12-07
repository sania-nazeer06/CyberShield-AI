"""
Comprehensive Integration & Regression Test Suite for CyberShield AI.
Covers all 5 agents (Coordinator, Phishing, URL, Awareness, Report),
MCP tool integration, SPA/Auth routes, JWT revocation, PII redaction,
per-user history scoping, HITL flow, and simulator grading edge cases.
"""

import os
import sys
import unittest
from datetime import datetime, timezone
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import backend.app as backend_app
from backend.memory.memory_manager import MemoryManager
from backend.security.auth_manager import AuthManager
from backend.security.security_manager import SecurityManager
from backend.agents.coordinator_agent import CoordinatorAgent
from backend.agents.report_agent import ReportAgent


class TestFullSystemFixes(unittest.TestCase):
    def setUp(self):
        self.test_users_path = "backend/data/test_full_users.json"
        self.test_mem_path = "backend/data/test_full_memory.json"
        for p in (self.test_users_path, self.test_mem_path):
            if os.path.exists(p):
                os.remove(p)

        self._orig_auth = backend_app.auth_manager
        self._orig_mem = backend_app.memory_manager
        self._orig_coord = backend_app.coordinator

        self.auth = AuthManager(storage_path=self.test_users_path)
        self.mem = MemoryManager(storage_path=self.test_mem_path)
        self.coord = CoordinatorAgent(memory_manager=self.mem)

        backend_app.auth_manager = self.auth
        backend_app.memory_manager = self.mem
        backend_app.coordinator = self.coord
        self.client = TestClient(backend_app.app)

    def tearDown(self):
        backend_app.auth_manager = self._orig_auth
        backend_app.memory_manager = self._orig_mem
        backend_app.coordinator = self._orig_coord
        for p in (self.test_users_path, self.test_mem_path):
            if os.path.exists(p):
                os.remove(p)

    def test_01_spa_routes_no_404(self):
        """All client-side routes (/login, /signup, /dashboard, /settings, /scam-simulator, /threat-intel) return HTTP 200."""
        for route in ["/", "/login", "/signup", "/dashboard", "/settings", "/scam-simulator", "/threat-intel"]:
            res = self.client.get(route)
            self.assertEqual(res.status_code, 200, f"Route {route} failed with {res.status_code}")
            self.assertIn("CyberShield AI", res.text)

    def test_02_phishing_false_negative_hello_fixed(self):
        """Phishing message starting with 'Hello!' must NOT be misclassified as Safe (risk_score=5)."""
        res = self.client.post("/api/scan", json={
            "text": "Hello! Your account is blocked, please click this link and send your password immediately to restore access.",
            "mode": "phishing",
        })
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["intent"], "phishing")
        self.assertGreaterEqual(body["phishing_analysis"]["risk_score"], 65)

    def test_03_short_message_with_url_in_phishing_mode(self):
        """Short smishing message with .xyz link in phishing mode returns phishing_analysis cleanly."""
        res = self.client.post("/api/scan", json={
            "text": "Package delivery failed. Update details at http://post-track-verify.xyz",
            "mode": "phishing",
        })
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertEqual(body["intent"], "phishing")
        self.assertIsNotNone(body["phishing_analysis"])
        self.assertGreaterEqual(body["phishing_analysis"]["risk_score"], 70)

    def test_04_url_typosquatting_and_hitl_approval_flow(self):
        """URL mode triggers HITL for .xyz and completes MCP scan once approved, catching leetspeak typosquatting."""
        # 1. Typosquatting (.com -> no HITL, high risk)
        r1 = self.client.post("/api/scan", json={"text": "http://paypa1-security-login.com", "mode": "url"})
        self.assertEqual(r1.status_code, 200)
        b1 = r1.json()
        self.assertFalse(b1["hitl_required"])
        self.assertGreaterEqual(b1["url_reputation"]["risk_score"], 70)

        # 2. High-risk .xyz -> triggers HITL
        r2 = self.client.post("/api/scan", json={"text": "http://login.microsoftonline.com.fake-auth.xyz", "mode": "url"})
        self.assertEqual(r2.status_code, 200)
        self.assertTrue(r2.json()["hitl_required"])

        # 3. Approved .xyz -> completes deep MCP analysis
        r3 = self.client.post("/api/scan", json={"text": "approved:http://login.microsoftonline.com.fake-auth.xyz", "mode": "url"})
        self.assertEqual(r3.status_code, 200)
        b3 = r3.json()
        self.assertFalse(b3["hitl_required"])
        self.assertGreaterEqual(b3["url_reputation"]["risk_score"], 80)

    def test_05_awareness_agent_topics_and_learning_endpoints(self):
        """Awareness mode returns tailored psychology, tips, and quiz; /api/learning saves & retrieves progress."""
        res = self.client.post("/api/scan", json={"text": "Ransomware", "mode": "awareness"})
        self.assertEqual(res.status_code, 200)
        edu = res.json()["awareness_education"]
        self.assertIsNotNone(edu)
        self.assertEqual(len(edu["quiz_options"]), 4)
        self.assertIn(edu["quiz_answer"], edu["quiz_options"])

        save = self.client.post("/api/learning", json={"topic": "Ransomware Attack", "quiz_passed": True, "score": 100})
        self.assertEqual(save.status_code, 200)

        hist = self.client.get("/api/learning")
        self.assertEqual(hist.status_code, 200)
        self.assertTrue(any(r["topic"] == "Ransomware Attack" and r["quiz_passed"] for r in hist.json()))

    def test_06_pii_redaction_complete(self):
        """SecurityManager redacts SSN, credit cards, passwords, emails, phone numbers, and API tokens."""
        sample = (
            "Email alice@example.com Phone 555-867-5309 SSN 123-45-6789 "
            "Card 4111-2222-3333-4444 password=MySecret99 api_key=sk-1234567890abcdefghij"
        )
        sanitized, blocked, _ = SecurityManager.sanitize_input(sample)
        self.assertFalse(blocked)
        for secret in ["alice@example.com", "555-867-5309", "123-45-6789", "4111-2222-3333-4444", "MySecret99", "sk-1234567890abcdefghij"]:
            self.assertNotIn(secret, sanitized)

    def test_07_simulator_negated_safe_response_and_flexible_payload(self):
        """Negated safe actions ('I will NOT click the link') score high, and both payload formats return HTTP 200."""
        r1 = self.client.post("/api/simulator/grade", json={
            "scenario_id": "scen_smish",
            "scenario_text": "USPS alert...",
            "user_response": "I will NOT click the link and will block the sender immediately.",
        })
        self.assertEqual(r1.status_code, 200)
        self.assertGreaterEqual(r1.json()["score"], 85)

        r2 = self.client.post("/api/simulator/grade", json={
            "category": "smishing",
            "scenario": "USPS alert...",
            "user_response": "I ignore this and report it to IT support.",
        })
        self.assertEqual(r2.status_code, 200)
        self.assertGreaterEqual(r2.json()["score"], 85)

    def test_08_report_agent_dynamic_timestamp_and_list_recommendations(self):
        """ReportAgent compiles Markdown with real UTC year (not hardcoded 2026-06-29) and accepts list recommendations."""
        current_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        res = self.client.post("/api/report/generate", json={
            "query": "http://paypa1-security-login.com",
            "threat_type": "Suspicious URL",
            "risk_score": 85,
            "evidence": ["Typosquatting of paypal"],
            "recommendation": ["Do not visit.", "Report domain."],
            "agent_trace": ["1. Coordinator routed to URLAgent"],
        })
        self.assertEqual(res.status_code, 200)
        md = res.json()["report_content"]
        self.assertIn(current_date, md)
        self.assertIn("ReportAgent", md)
        self.assertIn("Do not visit.", md)

    def test_09_logout_revokes_jwt_and_history_is_user_scoped(self):
        """Logged-in users have isolated scan history, and POST /api/auth/logout revokes their JWT server-side."""
        reg = self.client.post("/api/auth/register", json={
            "name": "Scoped User",
            "email": "scoped@example.com",
            "username": "scopeduser",
            "password": "ScopedPassword123!",
        })
        self.assertEqual(reg.status_code, 200)
        token = reg.json()["data"]["token"]
        headers = {"Authorization": f"Bearer {token}"}

        # User scan should appear in user's history but NOT guest history
        self.client.post("/api/scan", json={"text": "https://www.google.com", "mode": "url"}, headers=headers)
        user_hist = self.client.get("/api/history", headers=headers).json()
        guest_hist = self.client.get("/api/history").json()
        self.assertEqual(len(user_hist), 1)
        self.assertEqual(len(guest_hist), 0)

        # Logout revokes JWT server-side
        self.client.post("/api/auth/logout", headers=headers)
        me_after = self.client.get("/api/auth/me", headers=headers).json()
        self.assertFalse(me_after["authenticated"])

    def test_10_clean_https_gov_url_and_session_metadata(self):
        """Clean https://sih.gov.in/ is NOT flagged as a disposable phishing TLD, traces have UTC/ms timestamps, and /api/auth/me returns session info."""
        res = self.client.post("/api/scan", json={"text": "https://sih.gov.in/", "mode": "phishing"})
        self.assertEqual(res.status_code, 200)
        body = res.json()
        self.assertLessEqual(body["phishing_analysis"]["risk_score"], 15)
        self.assertNotIn("disposable top-level domain", " ".join(body["phishing_analysis"]["evidence"]).lower())
        self.assertTrue(any("UTC |" in step and "ms]" in step for step in body["agent_trace"]))

        reg = self.client.post("/api/auth/register", json={
            "name": "Session Check User",
            "email": "session_check@example.com",
            "username": "sessioncheck",
            "password": "SessionPassword123!",
        })
        tok = reg.json()["data"]["token"]
        me = self.client.get("/api/auth/me", headers={"Authorization": f"Bearer {tok}"}).json()
        self.assertTrue(me["authenticated"])
        self.assertIn("session", me)
        self.assertEqual(me["session"]["session_type"], "Stateless HS256 JWT (Browser Storage)")
        self.assertIsNotNone(me["session"]["token_id"])

    def test_11_scam_simulator_strict_grading_and_fuzzy_learning(self):
        """Simulator gives 0/100 for falling for scams or off-topic replies (never fake strengths), and Learning Center matches 'promptinjection'."""
        # 1. Clicking link -> 0/100, NO fake 'Avoided direct link clicking' strength
        r_click = self.client.post("/api/simulator/grade", json={
            "scenario_id": "scen_smish",
            "scenario_text": "FedEx package failed... https://fedex-parcel-track.xyz/pay",
            "user_response": "i will answer the SMS immediately and click on the link",
        }).json()
        self.assertEqual(r_click["score"], 0)
        self.assertNotIn("Avoided direct link clicking", " ".join(r_click["strengths"]))

        # 2. Answering SMS -> 0/100
        r_ans = self.client.post("/api/simulator/grade", json={
            "scenario_id": "scen_smish",
            "scenario_text": "FedEx package failed...",
            "user_response": "i will answer the SMS immediately",
        }).json()
        self.assertEqual(r_ans["score"], 0)

        # 3. Agreeing to fake job scam -> 0/100
        r_join = self.client.post("/api/simulator/grade", json={
            "scenario_id": "scen_job",
            "scenario_text": "Remote Data Entry Internship... Telegram @GlobalCareersHR",
            "user_response": "yaayyy Yes i will join",
        }).json()
        self.assertEqual(r_join["score"], 0)

        # 4. Off-topic response -> 0/100 INVALID
        r_off = self.client.post("/api/simulator/grade", json={
            "scenario_id": "scen_harvest",
            "scenario_text": "Netflix billing failed...",
            "user_response": "i have homework today and exams from next week",
        }).json()
        self.assertEqual(r_off["score"], 0)
        self.assertIn("OFF-TOPIC", r_off["verdict"])

        # 5. Recognizing red flag ('i dont have a bank account, i'm a minor') -> Partial 50-75
        r_part = self.client.post("/api/simulator/grade", json={
            "scenario_id": "scen_bank",
            "scenario_text": "CHASE FRAUD ALERT...",
            "user_response": "i dont have a bank account, i'm a minor",
        }).json()
        self.assertTrue(45 <= r_part["score"] <= 75)

        # 6. Fuzzy Learning Center lookup for 'promptinjection' (no space)
        r_learn = self.client.post("/api/scan", json={"text": "promptinjection", "mode": "awareness"}).json()
        edu = r_learn["awareness_education"]
        self.assertIn("Prompt Injection", edu["explanation"])
        self.assertIn("prompt injection", edu["quiz_question"].lower())


if __name__ == "__main__":
    unittest.main()
