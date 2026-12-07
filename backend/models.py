from pydantic import BaseModel, Field
from typing import List, Optional

class PhishingAnalysis(BaseModel):
    threat_type: str = Field(..., description="The type of threat identified, e.g., Banking Phishing, SMS Smishing, Job Scam, etc.")
    risk_score: int = Field(..., ge=0, le=100, description="Risk score from 0 (completely safe) to 100 (highly malicious)")
    attack_technique: str = Field(..., description="Specific attack technique used, e.g., Urgency, Credential Harvesting, Authority Impersonation")
    evidence: List[str] = Field(..., description="List of suspicious elements or indicators found in the message")
    safety_recommendation: str = Field(..., description="Actionable safety recommendations for the user")

class URLReputation(BaseModel):
    domain: str = Field(..., description="The domain analyzed")
    risk_score: int = Field(..., ge=0, le=100, description="Risk score from 0 (safe) to 100 (high threat)")
    patterns_found: List[str] = Field(..., description="List of suspicious URL design patterns identified")
    safe_alternative: str = Field(..., description="Alternative safe behavior or correct official domain if known")

class AwarenessEducation(BaseModel):
    attacker_psychology: str = Field(..., description="Explanation of how the attacker manipulates the victim (e.g. fear, greed, curiosity)")
    explanation: str = Field(..., description="Simplification of the technical security concept into layperson's terms")
    preventive_tips: List[str] = Field(..., description="Key tips to prevent falling victim to this threat type in the future")
    quiz_question: str = Field(..., description="An interactive safety quiz question based on this topic")
    quiz_options: List[str] = Field(..., description="4 multiple-choice options for the quiz")
    quiz_answer: str = Field(..., description="The correct option from the options list")

class CoordinatorResponse(BaseModel):
    intent: str = Field(..., description="Detected user intent")
    routing_decision: str = Field(..., description="Which specialized agent was selected to handle the request")
    phishing_analysis: Optional[PhishingAnalysis] = Field(None, description="Analysis result from the Phishing Agent")
    url_reputation: Optional[URLReputation] = Field(None, description="Reputation result from the URL Agent")
    awareness_education: Optional[AwarenessEducation] = Field(None, description="Educational result from the Awareness Agent")
    memory_context_found: Optional[str] = Field(None, description="Historical reference reminder from the user's memory, if matching")
    hitl_required: bool = Field(False, description="True if a Human-in-the-Loop action or verification is required")
    hitl_prompt: Optional[str] = Field(None, description="The message prompting the user for approval or action")
    agent_trace: List[str] = Field(default_factory=list, description="Chronological execution trace logs")

class SimulationScenario(BaseModel):
    id: str = Field(..., description="Scenario ID")
    category: str = Field(..., description="Threat category")
    scenario_text: str = Field(..., description="Suspicious text payload")
    roleplay_prompt: str = Field(..., description="Roleplay instructions for the user")

class SimulationGrade(BaseModel):
    score: int = Field(..., ge=0, le=100, description="User's safety response score")
    verdict: str = Field(..., description="Grade summary, e.g. EXCELLENT, RISKY, CRITICAL")
    strengths: List[str] = Field(..., description="What the user did right")
    weaknesses: List[str] = Field(..., description="What the user did wrong")
    recommendations: List[str] = Field(..., description="Educational advice")

# Authentication Models
class UserRegisterRequest(BaseModel):
    name: str = Field(..., min_length=2, description="Full Name")
    email: str = Field(..., description="Email address")
    username: Optional[str] = Field(None, description="Optional Username")
    password: str = Field(..., min_length=8, description="Account Password")

class UserLoginRequest(BaseModel):
    login_identifier: str = Field(..., description="Email or Username")
    password: str = Field(..., description="Password")

class ForgotPasswordRequest(BaseModel):
    email: str = Field(..., description="Account Email")

class ResetPasswordRequest(BaseModel):
    email: str = Field(..., description="Account Email")
    token: str = Field(..., description="Password Reset Code/Token")
    new_password: str = Field(..., min_length=8, description="New Password")

class UpdateThemeRequest(BaseModel):
    theme: str = Field(..., description="Theme ID (navy, crimson, emerald)")

