"""
Unit & Integration Tests for CyberShield AI Authentication System
Validates user registration, password strength rules, password hashing,
JWT token creation, account lockout rules, reset flows, and REST endpoints.
"""

import unittest
import os
import json
from fastapi.testclient import TestClient
import backend.app as backend_app
from backend.security.auth_manager import AuthManager

class TestAuthSystem(unittest.TestCase):
    def setUp(self):
        self.test_storage_path = "backend/data/test_users.json"
        if os.path.exists(self.test_storage_path):
            os.remove(self.test_storage_path)

        self.auth = AuthManager(storage_path=self.test_storage_path)
        # Isolate API auth_manager during tests so production users.json is not polluted
        self._orig_auth_manager = backend_app.auth_manager
        backend_app.auth_manager = self.auth
        self.client = TestClient(backend_app.app)

    def tearDown(self):
        backend_app.auth_manager = self._orig_auth_manager
        if os.path.exists(self.test_storage_path):
            os.remove(self.test_storage_path)

    def test_password_hashing(self):
        pwd = "SecurePassword123!"
        hashed = self.auth.hash_password(pwd)
        self.assertTrue(hashed.startswith("$pbkdf2-sha256$"))
        self.assertTrue(self.auth.verify_password(pwd, hashed))
        self.assertFalse(self.auth.verify_password("WrongPassword123!", hashed))

    def test_password_strength_validation(self):
        # Weak password (missing uppercase & special char)
        valid, errors = self.auth.validate_password_strength("weak1234")
        self.assertFalse(valid)
        self.assertTrue(len(errors) > 0)

        # Strong password
        valid, errors = self.auth.validate_password_strength("StrongPass123!")
        self.assertTrue(valid)
        self.assertEqual(len(errors), 0)

    def test_user_registration(self):
        success, msg, data = self.auth.register_user(
            name="Test User",
            email="test@example.com",
            username="testuser",
            password="ValidPassword123!"
        )
        self.assertTrue(success)
        self.assertIsNotNone(data)
        self.assertEqual(data["user"]["email"], "test@example.com")
        self.assertIsNotNone(data["token"])

        # Duplicate email test
        dup_success, dup_msg, _ = self.auth.register_user(
            name="Test User 2",
            email="test@example.com",
            username="testuser2",
            password="ValidPassword123!"
        )
        self.assertFalse(dup_success)
        self.assertIn("already exists", dup_msg)

    def test_login_and_lockout(self):
        self.auth.register_user(
            name="Lockout User",
            email="lockout@example.com",
            username="lockout",
            password="Password123!"
        )

        # Correct login
        success, msg, data = self.auth.login_user("lockout@example.com", "Password123!")
        self.assertTrue(success)

        # Failed attempts until lockout
        for i in range(4):
            fail_success, fail_msg, _ = self.auth.login_user("lockout@example.com", "WrongPwd!")
            self.assertFalse(fail_success)

        # 5th failed attempt triggers lockout
        lock_success, lock_msg, _ = self.auth.login_user("lockout@example.com", "WrongPwd!")
        self.assertFalse(lock_success)
        self.assertIn("locked", lock_msg)

    def test_api_endpoints(self):
        import secrets
        uid_suffix = secrets.token_hex(4)
        test_email = f"api_user_{uid_suffix}@example.com"
        test_user = f"apiuser_{uid_suffix}"

        # Test Register Endpoint
        res = self.client.post("/api/auth/register", json={
            "name": "API User",
            "email": test_email,
            "username": test_user,
            "password": "ApiPassword123!"
        })
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual(data["status"], "success")
        token = data["data"]["token"]

        # Test GET /api/auth/me Endpoint
        me_res = self.client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
        self.assertEqual(me_res.status_code, 200)
        me_data = me_res.json()
        self.assertTrue(me_data["authenticated"])
        self.assertEqual(me_data["user"]["email"], test_email)

        # Test Login Endpoint
        login_res = self.client.post("/api/auth/login", json={
            "login_identifier": test_user,
            "password": "ApiPassword123!"
        })
        self.assertEqual(login_res.status_code, 200)

        # Test Password Reset Flow
        forgot_res = self.client.post("/api/auth/forgot-password", json={"email": test_email})
        self.assertEqual(forgot_res.status_code, 200)
        reset_token = forgot_res.json()["reset_token"]

        reset_res = self.client.post("/api/auth/reset-password", json={
            "email": test_email,
            "token": reset_token,
            "new_password": "NewSecurePassword123!"
        })
        self.assertEqual(reset_res.status_code, 200)

if __name__ == "__main__":
    unittest.main()
