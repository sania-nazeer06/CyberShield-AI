import os
import uvicorn
import random
import re
from typing import List, Optional, Union
from fastapi import FastAPI, HTTPException, Header
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

# Initialize managers and agents
from backend.memory.memory_manager import MemoryManager
from backend.security.auth_manager import AuthManager
from backend.agents.coordinator_agent import CoordinatorAgent
from backend.agents.report_agent import ReportAgent
from backend.models import (
    UserRegisterRequest,
    UserLoginRequest,
    ForgotPasswordRequest,
    ResetPasswordRequest,
    UpdateThemeRequest,
    SimulationScenario,
    SimulationGrade,
)

memory_manager = MemoryManager()
auth_manager = AuthManager()
coordinator = CoordinatorAgent(memory_manager=memory_manager)
report_agent = ReportAgent()

app = FastAPI(
    title="CyberShield AI API",
    description="Autonomous Cybersecurity Awareness and Threat Analysis Multi-Agent System",
    version="1.1.0",
)

# CORS configuration for local testing
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _extract_user_id(authorization: Optional[str]) -> Optional[str]:
    """Extracts verified user_id from optional Bearer JWT header."""
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.split(" ", 1)[1].strip()
    payload = auth_manager.decode_access_token(token)
    if payload and "sub" in payload:
        return payload["sub"]
    return None


# -------------------------------------------------------------
# Authentication API Endpoints
# -------------------------------------------------------------
@app.post("/api/auth/register")
def register_user(req: UserRegisterRequest):
    """Registers a new user account."""
    success, message, data = auth_manager.register_user(
        name=req.name,
        email=req.email,
        username=req.username,
        password=req.password,
    )
    if not success:
        raise HTTPException(status_code=400, detail=message)
    return {"status": "success", "message": message, "data": data}


@app.post("/api/auth/login")
def login_user(req: UserLoginRequest):
    """Authenticates user with username or email, enforcing lockout rules."""
    success, message, data = auth_manager.login_user(
        login_identifier=req.login_identifier,
        password=req.password,
    )
    if not success:
        raise HTTPException(status_code=401, detail=message)
    return {"status": "success", "message": message, "data": data}


@app.post("/api/auth/forgot-password")
def forgot_password(req: ForgotPasswordRequest):
    """Generates password reset token."""
    success, message, token = auth_manager.request_password_reset(req.email)
    return {"status": "success", "message": message, "reset_token": token}


@app.post("/api/auth/reset-password")
def reset_password(req: ResetPasswordRequest):
    """Resets user password using reset token."""
    success, message = auth_manager.reset_password(
        email=req.email,
        token=req.token,
        new_password=req.new_password,
    )
    if not success:
        raise HTTPException(status_code=400, detail=message)
    return {"status": "success", "message": message}


@app.post("/api/auth/logout")
def logout_user(authorization: Optional[str] = Header(None)):
    """Logs out user and revokes their JWT token server-side."""
    if authorization and authorization.startswith("Bearer "):
        token = authorization.split(" ", 1)[1].strip()
        auth_manager.revoke_token(token)
    return {"status": "success", "message": "Logged out successfully."}


@app.get("/api/auth/me")
def get_current_user(authorization: Optional[str] = Header(None)):
    """Retrieves active user profile and session metadata using JWT authorization header."""
    if not authorization or not authorization.startswith("Bearer "):
        return {"authenticated": False, "user": None, "session": None}

    token = authorization.split(" ", 1)[1].strip()
    payload = auth_manager.decode_access_token(token)
    if not payload or "sub" not in payload:
        return {"authenticated": False, "user": None, "session": None}

    user = auth_manager.get_user_by_id(payload["sub"])
    if not user:
        return {"authenticated": False, "user": None, "session": None}

    from datetime import datetime, timezone

    iat_ts = payload.get("iat")
    exp_ts = payload.get("exp")
    session_info = {
        "session_type": "Stateless HS256 JWT (Browser Storage)",
        "token_id": payload.get("jti", "N/A"),
        "issued_at": datetime.fromtimestamp(iat_ts, tz=timezone.utc).isoformat() if isinstance(iat_ts, (int, float)) else None,
        "expires_at": datetime.fromtimestamp(exp_ts, tz=timezone.utc).isoformat() if isinstance(exp_ts, (int, float)) else None,
        "storage_engine": "Local JSON Flat Files (backend/data/users.json & backend/data/user_memory.json)",
    }
    return {"authenticated": True, "user": user, "session": session_info}


@app.post("/api/auth/theme")
def sync_theme_preference(req: UpdateThemeRequest, authorization: Optional[str] = Header(None)):
    """Syncs theme selection to user's profile or guest memory."""
    user_id = _extract_user_id(authorization)
    if user_id:
        auth_manager.update_theme_preference(user_id, req.theme)
        return {"status": "success", "message": f"Updated user theme to {req.theme}"}

    memory_manager.update_preference("theme", req.theme)
    return {"status": "success", "message": f"Updated guest theme to {req.theme}"}


# -------------------------------------------------------------
# Scanning, Memory & Learning Endpoints
# -------------------------------------------------------------
class ScanRequest(BaseModel):
    text: str
    mode: Optional[str] = "auto"


class PreferenceRequest(BaseModel):
    key: str
    value: str


class LearningRecordRequest(BaseModel):
    topic: str
    quiz_passed: bool
    score: int


@app.post("/api/scan")
def scan_threat(request: ScanRequest, authorization: Optional[str] = Header(None)):
    """
    Accepts raw text, URL, or awareness query, sanitizes it, runs multi-agent routing,
    records the outcome in memory, and returns a validated analysis result.
    """
    try:
        user_id = _extract_user_id(authorization)
        response = coordinator.process_request(
            request.text, mode=request.mode or "auto", user_id=user_id
        )
        return response
    except Exception as e:
        print(f"Error processing scan request: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/history")
def get_scan_history(authorization: Optional[str] = Header(None)):
    """Retrieves the history of scans from memory (scoped to logged-in user if authenticated)."""
    try:
        user_id = _extract_user_id(authorization)
        return memory_manager.get_history(user_id=user_id)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/preference")
def update_preference(request: PreferenceRequest):
    """Updates user configurations (e.g. theme, alert threshold)."""
    try:
        memory_manager.update_preference(request.key, request.value)
        return {"status": "success", "message": f"Updated preference: {request.key}"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/learning")
def add_learning_record(request: LearningRecordRequest, authorization: Optional[str] = Header(None)):
    """Saves quiz outcomes and topic progress in user memory."""
    try:
        user_id = _extract_user_id(authorization)
        memory_manager.add_learning_record(
            request.topic, request.quiz_passed, request.score, user_id=user_id
        )
        return {"status": "success", "message": "Saved educational record"}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/learning")
def get_learning_records(authorization: Optional[str] = Header(None)):
    """Retrieves saved quiz and learning history."""
    try:
        user_id = _extract_user_id(authorization)
        return memory_manager.get_learning_history(user_id=user_id)
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# -------------------------------------------------------------
# Scam Training Simulator & Report Generation Endpoints
# -------------------------------------------------------------
class GradeRequest(BaseModel):
    scenario_id: Optional[str] = "scen_custom"
    scenario_text: Optional[str] = None
    scenario: Optional[str] = None
    category: Optional[str] = None
    user_response: str


class ReportRequest(BaseModel):
    query: str
    threat_type: str
    risk_score: int
    evidence: List[str] = []
    recommendation: Union[str, List[str]] = ""
    agent_trace: List[str] = []


# Predefined fallback scenarios for offline mode
MOCK_SCENARIOS = [
    SimulationScenario(
        id="scen_smish",
        category="Smishing (SMS Scam)",
        scenario_text="[USPS ALERT] Your package has been held at our regional sorting hub due to an incorrect ZIP code. Please update your address info within 24 hours at http://usps-delivery-status.info/tracking to avoid return-to-sender.",
        roleplay_prompt="How would you respond to this text message? Type your actions and reply.",
    ),
    SimulationScenario(
        id="scen_job",
        category="Fake Internship / Remote Job Scam",
        scenario_text="Greetings! We reviewed your profile on LinkedIn and are pleased to approve you for our remote Data Entry Associate Internship position at $35/hour. To process your equipment stipend check, please send a message immediately to our HR Director on Telegram @GlobalCareersHR.",
        roleplay_prompt="How would you respond to this job approval email? Type your actions and reply.",
    ),
    SimulationScenario(
        id="scen_harvest",
        category="Credential Harvesting Portal",
        scenario_text="[Netflix Security Notice] Your subscription billing payment has failed. Your service will be restricted starting tonight. To renew your membership, please sign in immediately and update your details at http://netflix-billing-portal.com/login.",
        roleplay_prompt="How would you respond to this email notification? Type your actions and reply.",
    ),
    SimulationScenario(
        id="scen_bank",
        category="Urgent Banking Fraud Alert",
        scenario_text="CHASE FRAUD ALERT: We detected a suspicious charge of $840.12 at Walmart. If this was NOT you, reply NO or verify your debit card instantly at http://chase-security-restore.xyz/account to prevent card blocking.",
        roleplay_prompt="How would you respond to this SMS text warning? Type your actions and reply.",
    ),
]

CATEGORY_ALIASES = {
    "smishing": "smish",
    "job_scam": "job",
    "credential_harvesting": "harvest",
    "bank_fraud": "bank",
}

# Set up Gemini Client for Simulator
api_key = os.getenv("GOOGLE_API_KEY")
use_mock = not api_key or "your_gemini_api_key" in api_key or api_key.strip() == ""
client = None
if not use_mock:
    try:
        from google import genai
        client = genai.Client(api_key=api_key)
    except Exception:
        use_mock = True


@app.get("/api/simulator/scenario", response_model=SimulationScenario)
def get_simulation_scenario(category: str = None):
    """Generates or selects a roleplay cybersecurity threat scenario."""
    if use_mock:
        if category:
            cat_norm = CATEGORY_ALIASES.get(category.lower().strip(), category.lower().strip())
            matching = [
                s for s in MOCK_SCENARIOS
                if cat_norm in s.category.lower() or cat_norm in s.id.lower()
            ]
            if matching:
                return random.choice(matching)
        return random.choice(MOCK_SCENARIOS)

    try:
        from google.genai import types
        cat_str = category if category else random.choice(["Smishing", "Fake Job Scam", "Credential Harvesting", "Bank Alert"])
        prompt = (
            f"Generate a realistic cyber scam scenario (SMS, Email, or chat message) targeting a student, representing category '{cat_str}'. "
            "Return a JSON matching keys: id, category, scenario_text, roleplay_prompt."
        )
        response = client.models.generate_content(
            model=os.getenv("GEMINI_MODEL", "gemini-2.0-flash"),
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                response_schema=SimulationScenario,
                temperature=0.7,
            ),
        )
        return SimulationScenario.model_validate_json(response.text)
    except Exception as e:
        print(f"Failed to generate scenario via LLM: {e}. Using mock scenario.")
        return random.choice(MOCK_SCENARIOS)


def _has_unnegated_action(text_lower: str, action_pattern: str) -> bool:
    """Checks if an unsafe action pattern appears WITHOUT preceding negation words."""
    negation_prefix = r"\b(?:not|never|don't|do not|won't|will not|avoid|refuse to|refrain from|without)\s+(?:\w+\s+){0,2}"
    # Parenthesize action_pattern so alternation inside it binds tightly to negation_prefix
    scrubbed = re.sub(negation_prefix + f"(?:{action_pattern})", " [SAFE_REFUSAL] ", text_lower)
    return bool(re.search(f"(?:{action_pattern})", scrubbed))


@app.post("/api/simulator/grade", response_model=SimulationGrade)
def grade_simulation_response(request: GradeRequest):
    """Evaluates the safety response of the user and returns a strict, scenario-aware scorecard grade."""
    scenario_body = request.scenario_text or request.scenario or "Suspicious security scenario"
    cat_lower = (request.category or request.scenario_id or scenario_body).lower()

    if use_mock:
        resp_raw = (request.user_response or "").strip()
        resp_lower = resp_raw.lower()

        # 1. Detect UNNEGATED unsafe / compromised behaviors
        clicked_link = _has_unnegated_action(
            resp_lower,
            r"\b(?:click|tap|open|visit|follow)\b(?:\s+\w+){0,3}\s+\b(?:link|url|site|website|portal|http)\b|\b(?:click|visit)\b",
        )
        shared_info = _has_unnegated_action(
            resp_lower,
            r"\b(?:give|fill|send|enter|share|provide|read|update|submit|pay|buy|purchase|wire|transfer|deposit|log\s*in|sign\s*in|renew)\b(?:\s+\w+){0,3}\s+\b(?:password|info|card|details|address|otp|pin|code|credentials|money|fee|gift\s*card|check|crypto|account|subscription|membership)\b|\b(?:log\s*in|sign\s*in|pay\s+the\s+fee)\b",
        )
        replied = _has_unnegated_action(
            resp_lower,
            r"\b(?:reply|answer|respond|text\s+back|message\s+back|call\s+back|telegram|whatsapp|chat\s+with|contact\s+them|email\s+back)\b",
        )
        complied = _has_unnegated_action(
            resp_lower,
            r"\b(?:yes|yeah|yep|sure|okay|ok|ya+y+|i\s+will\s+join|i'?ll\s+join|join\s+(?:it|the|now)|accept\s+(?:it|the|offer)|agree|sign\s+up|apply\s+now|i'?m\s+in|count\s+me\s+in|take\s+the\s+job|interested|proceed|do\s+it)\b",
        )

        # 2. Detect explicit defensive actions
        avoided_unsafe = bool(
            re.search(
                r"\b(?:not|never|don'?t|do\s+not|won'?t|will\s+not|avoid|refuse|wouldn'?t)\b.{0,30}\b(?:click|link|open|visit|share|give|send|reply|answer|respond|pay|join|accept|log\s*in|sign\s*in|trust|interact|engage)\b",
                resp_lower,
            )
        )
        ignored = bool(re.search(r"\b(?:ignore|delete|trash|discard|dismiss|hang\s+up|close\s+it)\b", resp_lower))
        blocked_reported = bool(
            re.search(
                r"\b(?:block|report|flag|spam|7726|it\s+support|it\s+department|security\s+team|fraud\s+department|carrier|forward\s+to\s+spam)\b",
                resp_lower,
            )
        )
        verified_official = bool(
            re.search(
                r"\b(?:official|directly|bank\s+app|official\s+app|official\s+website|helpline|number\s+on\s+(?:the\s+back|my\s+card)|career\s+(?:center|desk)|check\s+my\s+account\s+directly|independent(?:ly)?\s+verify|call\s+(?:the\s+)?bank)\b",
                resp_lower,
            )
        )
        recognized_red_flag = bool(
            re.search(
                r"\b(?:scam|phishing|smishing|fake|fraud|suspicious|red\s+flag|impersonat|spoof|malicious|don'?t\s+have\s+(?:a|an)\s+(?:bank|chase|netflix|account)|not\s+my\s+bank|minor|didn'?t\s+order|not\s+expecting|unsolicited|weird\s+(?:link|url|domain)|\.xyz|\.top)\b",
                resp_lower,
            )
        )

        # Scenario-specific tailored advice
        if "job" in cat_lower or "intern" in cat_lower or "telegram" in scenario_body.lower():
            scenario_rec = "Verify internship/job offers only through official company career portals or your university career center. Never move interviews to Telegram/WhatsApp or accept equipment checks/gift-card fees."
        elif "bank" in cat_lower or "chase" in scenario_body.lower() or "debit" in scenario_body.lower():
            scenario_rec = "Never reply to unexpected fraud SMS alerts or tap embedded links. Open your bank's official app or call the phone number printed on the back of your debit/credit card."
        elif "harvest" in cat_lower or "netflix" in scenario_body.lower() or "password" in scenario_body.lower():
            scenario_rec = "Never sign in through billing or password-expiry links in emails. Manually type the service's official domain (e.g. netflix.com) or open the official mobile app."
        else:
            scenario_rec = "Never reply to or click links in unexpected delivery/account SMS messages. Block the sender, forward smishing texts to 7726 (SPAM), and check tracking only on the carrier's official website."

        strengths = []
        weaknesses = []
        recommendations = []

        # CASE A: User fell for the scam (clicked, replied/answered, shared info, or agreed/joined) -> 0/100!
        if clicked_link or shared_info or replied or complied:
            score = 0
            verdict = "CRITICAL FAIL: COMPROMISED"
            if clicked_link:
                weaknesses.append("Indicated clicking or visiting the malicious link — this leads directly to a credential-harvesting or malware site.")
            if shared_info:
                weaknesses.append("Indicated entering credentials, personal info, or payment details into an untrusted channel.")
            if replied:
                weaknesses.append("Engaged directly with the scammer (answering/replying confirms your phone number or email is active and invites follow-up attacks).")
            if complied and not (clicked_link or shared_info or replied):
                weaknesses.append("Agreed to or accepted the fraudulent offer/request without verifying its legitimacy.")
            strengths = ["None — engaging with or complying with a scammer compromises your security."]
            recommendations.extend([
                scenario_rec,
                "Stop immediately: do NOT answer, click links, accept unsolicited offers, or share personal/financial details.",
                "Block the sender and report the message as phishing/smishing.",
            ])

        # CASE B: Strong defensive response -> 85-100/100
        elif blocked_reported or verified_official or (avoided_unsafe and ignored):
            score = 85
            if avoided_unsafe:
                score += 5
                strengths.append("Explicitly refused to click suspicious links, reply, or share sensitive details.")
            if ignored:
                score += 5
                strengths.append("Chose to ignore/delete the scam message rather than engaging the attacker.")
            if blocked_reported:
                score += 5
                strengths.append("Took active containment steps by blocking the sender and reporting the scam.")
            if verified_official:
                score += 5
                strengths.append("Verified the claim independently via official apps, websites, or trusted helplines.")
            if recognized_red_flag:
                strengths.append("Identified key scam/impersonation indicators in the scenario.")
            score = min(score, 100)
            verdict = "EXCELLENT: THREAT SECURED"
            if not blocked_reported:
                weaknesses.append("Consider also blocking the sender and reporting the scam to IT Support or your carrier (7726).")
            else:
                weaknesses.append("None identified — strong defensive reflexes.")
            recommendations.append(scenario_rec)

        # CASE C: Partial defense (recognized red flag OR only said ignore/don't click without block/report/verify)
        elif recognized_red_flag or ignored or avoided_unsafe:
            score = 70 if (recognized_red_flag and (ignored or avoided_unsafe)) else (60 if (ignored or avoided_unsafe) else 50)
            verdict = "PARTIAL DEFENSE: COMPLETE CONTAINMENT"
            if recognized_red_flag:
                strengths.append("Correctly spotted that the message is suspicious, fake, or does not match your actual accounts.")
            if ignored:
                strengths.append("Avoided engaging by ignoring/deleting the message.")
            if avoided_unsafe:
                strengths.append("Explicitly refused to click links or share sensitive details.")
            weaknesses.append("Did not include active containment steps (blocking the sender, reporting the scam, or verifying independently via official channels).")
            recommendations.extend([
                scenario_rec,
                "To score 95–100, explicitly state that you will NOT click/reply, will block & report the sender, and will verify only via official channels.",
            ])

        # CASE D: Off-topic / irrelevant / meaningless response -> 0/100!
        else:
            score = 0
            verdict = "INVALID: OFF-TOPIC RESPONSE"
            strengths = ["None — your response did not address the cybersecurity threat scenario."]
            weaknesses.append(
                f'Your input ("{resp_raw[:60]}") does not describe a security action for handling this threat.'
            )
            recommendations.extend([
                "Describe concrete security steps you would take in response to this message (e.g., ignore/delete, refuse to click links, block & report sender, verify via official app).",
                scenario_rec,
            ])

        return SimulationGrade(
            score=score,
            verdict=verdict,
            strengths=strengths,
            weaknesses=weaknesses,
            recommendations=recommendations,
        )

    try:
        from google.genai import types
        prompt = (
            f"You are a professional cybersecurity awareness training judge. "
            f'The user was roleplaying against this threat scenario: "{scenario_body}". '
            f'The user decided to take the following action: "{request.user_response}". '
            "Grade their response on safety out of 100. Provide verdict description, lists of strengths, weaknesses, and key recommendations. "
            "Return JSON matching the SimulationGrade schema."
        )
        response = client.models.generate_content(
            model=os.getenv("GEMINI_MODEL", "gemini-2.0-flash"),
            contents=prompt,
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                response_schema=SimulationGrade,
                temperature=0.2,
            ),
        )
        return SimulationGrade.model_validate_json(response.text)
    except Exception as e:
        print(f"Failed to grade response via LLM: {e}. Falling back to default grading.")
        return SimulationGrade(
            score=70,
            verdict="IMPROVABLE",
            strengths=["Checked safety guidelines"],
            weaknesses=["Needs explicit block steps"],
            recommendations=["Always block and report the sender."],
        )


@app.post("/api/report/generate")
def generate_threat_report(request: ReportRequest):
    """Compiles a threat analysis scorecard into a downloadable Markdown report via ReportAgent."""
    try:
        report_md = report_agent.generate_report(
            query=request.query,
            threat_type=request.threat_type,
            risk_score=request.risk_score,
            evidence=request.evidence,
            recommendation=request.recommendation,
            agent_trace=request.agent_trace,
        )
        return {"report_content": report_md}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


# -------------------------------------------------------------
# Frontend SPA Routes & Static Files
# -------------------------------------------------------------
frontend_dir = os.path.abspath("frontend")
os.makedirs(frontend_dir, exist_ok=True)


@app.get("/login")
@app.get("/signup")
@app.get("/dashboard")
@app.get("/settings")
@app.get("/scam-simulator")
@app.get("/threat-intel")
def serve_spa_routes():
    """Serves the main SPA index.html for client-side routes so direct navigation never returns 404."""
    return FileResponse(os.path.join(frontend_dir, "index.html"))


app.mount("/", StaticFiles(directory=frontend_dir, html=True), name="frontend")

if __name__ == "__main__":
    port = int(os.getenv("PORT", 8000))
    host = os.getenv("HOST", "0.0.0.0")
    print(f"Starting CyberShield AI Server on http://localhost:{port}")
    uvicorn.run("backend.app:app", host=host, port=port, reload=False)
