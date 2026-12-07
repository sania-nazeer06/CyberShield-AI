"""
CyberShield AI - Authentication & User Security Manager
Handles password hashing, JWT token management, user registration, 
login security, rate limiting/account lockout, and user profile management.
"""

import os
import json
import re
import secrets
import hashlib
from datetime import datetime, timedelta
from typing import Optional, Dict, Any, List, Tuple
import jwt

SECRET_KEY = os.getenv("JWT_SECRET_KEY", "cybershield_ai_super_secret_jwt_key_2026_x9k2p")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_HOURS = 24
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_MINUTES = 15

class AuthManager:
    _revoked_tokens = set()

    def __init__(self, storage_path: str = "backend/data/users.json"):
        self.storage_path = storage_path
        os.makedirs(os.path.dirname(self.storage_path), exist_ok=True)
        self.users: Dict[str, Dict[str, Any]] = {}  # Keyed by User ID
        self.load_users()

    def load_users(self):
        """Loads users database from JSON storage."""
        if os.path.exists(self.storage_path):
            try:
                with open(self.storage_path, "r", encoding="utf-8") as f:
                    self.users = json.load(f)
            except Exception as e:
                print(f"Error loading users storage: {e}. Initializing empty DB.")
                self.users = {}
        else:
            self.save_users()

    def save_users(self):
        """Persists users database to JSON storage."""
        try:
            with open(self.storage_path, "w", encoding="utf-8") as f:
                json.dump(self.users, f, indent=4, ensure_ascii=False)
        except Exception as e:
            print(f"Error saving users storage: {e}")

    # -------------------------------------------------------------
    # Password Security & Hashing Utilities
    # -------------------------------------------------------------
    @staticmethod
    def hash_password(password: str) -> str:
        """
        Hashes password using PBKDF2-HMAC-SHA256 with a random salt.
        Format: $pbkdf2-sha256$100000$salt_hex$hash_hex
        """
        salt = secrets.token_bytes(16)
        iterations = 100000
        key = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations)
        return f"$pbkdf2-sha256${iterations}${salt.hex()}${key.hex()}"

    @staticmethod
    def verify_password(password: str, hashed_password: str) -> bool:
        """Verifies plain password against stored PBKDF2 hash string."""
        try:
            parts = hashed_password.split('$')
            if len(parts) != 5 or parts[1] != 'pbkdf2-sha256':
                return False
            iterations = int(parts[2])
            salt = bytes.fromhex(parts[3])
            stored_key = parts[4]
            key = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, iterations)
            return secrets.compare_digest(key.hex(), stored_key)
        except Exception:
            return False

    @staticmethod
    def validate_password_strength(password: str) -> Tuple[bool, List[str]]:
        """
        Validates password against security rules:
        - Min 8 characters
        - Uppercase
        - Lowercase
        - Digit
        - Special character (@$!%*?&#)
        """
        errors = []
        if len(password) < 8:
            errors.append("At least 8 characters long")
        if not re.search(r'[A-Z]', password):
            errors.append("At least one uppercase letter (A-Z)")
        if not re.search(r'[a-z]', password):
            errors.append("At least one lowercase letter (a-z)")
        if not re.search(r'[0-9]', password):
            errors.append("At least one numeric digit (0-9)")
        if not re.search(r'[@$!%*?&#^()_\-+=\[\]{}|;:,.<>/]', password):
            errors.append("At least one special character (@$!%*?&)")
        
        return (len(errors) == 0, errors)

    @staticmethod
    def validate_email(email: str) -> bool:
        """Validates email format using standard regex."""
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        return bool(re.match(pattern, email.strip()))

    # -------------------------------------------------------------
    # JWT Session Token Management
    # -------------------------------------------------------------
    @staticmethod
    def create_access_token(user_id: str, email: str, name: str, role: str) -> str:
        """Generates a signed JWT access token with unique jti for revocation support."""
        expire = datetime.utcnow() + timedelta(hours=ACCESS_TOKEN_EXPIRE_HOURS)
        payload = {
            "sub": user_id,
            "email": email,
            "name": name,
            "role": role,
            "jti": secrets.token_hex(12),
            "exp": expire,
            "iat": datetime.utcnow()
        }
        token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
        return token

    @classmethod
    def revoke_token(cls, token: str) -> None:
        """Revokes a JWT access token server-side so it cannot be reused after logout."""
        if not token:
            return
        cls._revoked_tokens.add(token)
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
            if payload and payload.get("jti"):
                cls._revoked_tokens.add(payload["jti"])
        except Exception:
            pass

    @classmethod
    def decode_access_token(cls, token: str) -> Optional[Dict[str, Any]]:
        """Decodes and verifies JWT access token, rejecting revoked tokens."""
        if not token or token in cls._revoked_tokens:
            return None
        try:
            payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
            if payload.get("jti") and payload["jti"] in cls._revoked_tokens:
                return None
            return payload
        except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
            return None

    # -------------------------------------------------------------
    # User Account Operations & Authentication Flow
    # -------------------------------------------------------------
    def register_user(self, name: str, email: str, username: Optional[str], password: str) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        """Registers a new user account."""
        clean_email = email.strip().lower()
        clean_name = name.strip()
        clean_username = (username or clean_email.split('@')[0]).strip().lower()

        # 1. Validate Email
        if not self.validate_email(clean_email):
            return (False, "Invalid email address format.", None)

        # 2. Check Uniqueness
        for uid, user in self.users.items():
            if user["email"].lower() == clean_email:
                return (False, "An account with this email address already exists.", None)
            if user.get("username", "").lower() == clean_username:
                return (False, "This username is already taken. Please choose another.", None)

        # 3. Validate Password Rules
        valid_pwd, pwd_errors = self.validate_password_strength(password)
        if not valid_pwd:
            return (False, f"Password does not meet security requirements: {', '.join(pwd_errors)}", None)

        # 4. Create User Record
        user_id = f"usr_{secrets.token_hex(8)}"
        now_str = datetime.utcnow().isoformat()
        
        user_data = {
            "id": user_id,
            "name": clean_name,
            "email": clean_email,
            "username": clean_username,
            "hashed_password": self.hash_password(password),
            "role": "Student Account",
            "theme_preference": "navy",
            "created_at": now_str,
            "updated_at": now_str,
            "last_login": None,
            "account_status": "active",
            "failed_attempts": 0,
            "locked_until": None,
            "reset_token": None,
            "reset_token_expires": None
        }

        self.users[user_id] = user_data
        self.save_users()

        # Sanitize for output
        profile = self._sanitize_user(user_data)
        token = self.create_access_token(user_id, clean_email, clean_name, user_data["role"])
        return (True, "Account created successfully!", {"user": profile, "token": token})

    def login_user(self, login_identifier: str, password: str) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        """Authenticates user with username or email, enforcing lockout rules."""
        identifier = login_identifier.strip().lower()

        # Find user by email or username
        user_id = None
        user_record = None

        for uid, u in self.users.items():
            if u["email"].lower() == identifier or u.get("username", "").lower() == identifier:
                user_id = uid
                user_record = u
                break

        if not user_record:
            return (False, "Invalid email/username or password.", None)

        # Check account lockout status
        now = datetime.utcnow()
        if user_record.get("account_status") == "locked" and user_record.get("locked_until"):
            locked_until = datetime.fromisoformat(user_record["locked_until"])
            if now < locked_until:
                remaining_mins = int((locked_until - now).total_seconds() / 60) + 1
                return (False, f"Account locked due to multiple failed attempts. Try again in {remaining_mins} minutes.", None)
            else:
                # Unlock after time expires
                user_record["account_status"] = "active"
                user_record["failed_attempts"] = 0
                user_record["locked_until"] = None

        # Verify password
        if not self.verify_password(password, user_record["hashed_password"]):
            user_record["failed_attempts"] = user_record.get("failed_attempts", 0) + 1
            if user_record["failed_attempts"] >= MAX_FAILED_ATTEMPTS:
                user_record["account_status"] = "locked"
                user_record["locked_until"] = (now + timedelta(minutes=LOCKOUT_MINUTES)).isoformat()
                self.save_users()
                return (False, f"Too many failed attempts. Account locked for {LOCKOUT_MINUTES} minutes.", None)
            
            remaining = MAX_FAILED_ATTEMPTS - user_record["failed_attempts"]
            self.save_users()
            return (False, f"Invalid password. {remaining} attempt(s) remaining before account lockout.", None)

        # Login Successful! Reset failed counters
        user_record["failed_attempts"] = 0
        user_record["account_status"] = "active"
        user_record["locked_until"] = None
        user_record["last_login"] = now.isoformat()
        self.save_users()

        token = self.create_access_token(user_id, user_record["email"], user_record["name"], user_record["role"])
        profile = self._sanitize_user(user_record)
        return (True, "Login successful!", {"user": profile, "token": token})

    def request_password_reset(self, email: str) -> Tuple[bool, str, Optional[str]]:
        """Generates password reset token for given email."""
        clean_email = email.strip().lower()
        user_record = None
        user_id = None

        for uid, u in self.users.items():
            if u["email"].lower() == clean_email:
                user_id = uid
                user_record = u
                break

        if not user_record:
            # Return true for security to prevent user enumeration
            return (True, "If an account exists with this email, password reset instructions have been issued.", None)

        token = secrets.token_urlsafe(24)
        expires = (datetime.utcnow() + timedelta(hours=1)).isoformat()
        
        user_record["reset_token"] = token
        user_record["reset_token_expires"] = expires
        self.save_users()

        return (True, "Password reset code generated successfully.", token)

    def reset_password(self, email: str, token: str, new_password: str) -> Tuple[bool, str]:
        """Resets user password using reset token."""
        clean_email = email.strip().lower()
        user_record = None

        for uid, u in self.users.items():
            if u["email"].lower() == clean_email:
                user_record = u
                break

        if not user_record or not user_record.get("reset_token"):
            return (False, "Invalid reset token or email.")

        if user_record["reset_token"] != token.strip():
            return (False, "Invalid or expired password reset token.")

        if user_record.get("reset_token_expires"):
            exp = datetime.fromisoformat(user_record["reset_token_expires"])
            if datetime.utcnow() > exp:
                return (False, "Password reset token has expired. Please request a new one.")

        # Validate new password
        valid_pwd, errors = self.validate_password_strength(new_password)
        if not valid_pwd:
            return (False, f"Password does not meet security rules: {', '.join(errors)}")

        # Update Password & Clear Tokens
        user_record["hashed_password"] = self.hash_password(new_password)
        user_record["reset_token"] = None
        user_record["reset_token_expires"] = None
        user_record["failed_attempts"] = 0
        user_record["account_status"] = "active"
        user_record["locked_until"] = None
        user_record["updated_at"] = datetime.utcnow().isoformat()
        self.save_users()

        return (True, "Password reset successfully! You can now log in with your new password.")

    def update_theme_preference(self, user_id: str, theme_name: str) -> bool:
        """Updates stored theme preference for a user."""
        if user_id in self.users:
            self.users[user_id]["theme_preference"] = theme_name
            self.users[user_id]["updated_at"] = datetime.utcnow().isoformat()
            self.save_users()
            return True
        return False

    def get_user_by_id(self, user_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves sanitized user profile by ID."""
        if user_id in self.users:
            return self._sanitize_user(self.users[user_id])
        return None

    def _sanitize_user(self, user_data: Dict[str, Any]) -> Dict[str, Any]:
        """Returns user dictionary excluding sensitive fields."""
        sanitized = dict(user_data)
        sanitized.pop("hashed_password", None)
        sanitized.pop("reset_token", None)
        sanitized.pop("reset_token_expires", None)
        return sanitized
