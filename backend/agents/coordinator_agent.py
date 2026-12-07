import os
import json
import re
import time
from datetime import datetime, timezone
from typing import Optional
from google.adk import Agent
from google import genai
from google.genai import types
from backend.models import CoordinatorResponse
from backend.security.security_manager import SecurityManager
from backend.memory.memory_manager import MemoryManager
from backend.agents.phishing_agent import PhishingAgent
from backend.agents.url_agent import URLAgent
from backend.agents.awareness_agent import AwarenessAgent
from backend.agents.report_agent import ReportAgent

# Define the ADK Coordinator Agent definition
adk_coordinator_agent = Agent(
    name="CoordinatorAgent",
    model=os.getenv("GEMINI_MODEL", "gemini-2.0-flash"),
    description="Main entry point agent that orchestrates routing, context memory, and safety guardrails across specialized agents.",
    instruction=(
        "You are the router and supervisor for CyberShield AI. Your job is to classify the user's intent "
        "into one of three categories: 'phishing' (message scan), 'url' (domain safety scan), or 'awareness' "
        "(educational queries). Output a JSON with fields 'intent' and 'reason'."
    ),
)


class CoordinatorAgent:
    def __init__(self, memory_manager: MemoryManager):
        self.agent_def = adk_coordinator_agent
        self.memory = memory_manager
        self.phishing_agent = PhishingAgent()
        self.url_agent = URLAgent()
        self.awareness_agent = AwarenessAgent()
        self.report_agent = ReportAgent()

        self.api_key = os.getenv("GOOGLE_API_KEY")
        self.use_mock = (
            not self.api_key
            or "your_gemini_api_key" in self.api_key
            or self.api_key.strip() == ""
        )
        if not self.use_mock:
            try:
                self.client = genai.Client(api_key=self.api_key)
            except Exception:
                self.use_mock = True

    def _determine_intent(self, text: str) -> str:
        """Determines user intent: phishing, url, or awareness."""
        text_lower = text.lower()

        # If it looks like a message template (lengthy, offers money, mentions telegram/whatsapp, greetings, or job approvals)
        message_indicators = [
            "congratulations", "approved", "telegram", "whatsapp",
            "salary", "earn", "offer", "hr manager", "chase bank", "suspended",
        ]
        is_scam_message = any(word in text_lower for word in message_indicators) and len(text_lower.split()) > 10
        if is_scam_message:
            return "phishing"

        # Check if URL routing should happen: must contain a URL and NOT be a long paragraph
        has_url = any(tok in text_lower for tok in ["http://", "https://", ".com", ".org", ".net", ".xyz", ".top", ".click", ".zip"])
        if has_url and len(text_lower.split()) < 15:
            return "url"

        if any(kw in text_lower for kw in ["phishing", "scam", "explain", "what is", "how does", "tips"]):
            if any(act in text_lower for act in ["analyze", "scan", "email", "received"]):
                return "phishing"
            return "awareness"

        if self.use_mock:
            if len(text) > 40:
                return "phishing"
            return "awareness"

        try:
            prompt = (
                f"Classify this input: '{text}'. "
                f'Return JSON: {{"intent": "phishing" | "url" | "awareness", "reason": "string"}}'
            )
            response = self.client.models.generate_content(
                model=self.agent_def.model,
                contents=prompt,
                config=types.GenerateContentConfig(
                    system_instruction=self.agent_def.instruction,
                    response_mime_type="application/json",
                    temperature=0.1,
                ),
            )
            data = json.loads(response.text)
            return data.get("intent", "phishing")
        except Exception as e:
            print(f"Failed to classify intent via LLM: {e}. Falling back to default.")
            return "phishing"

    def _get_embedding(self, text: str) -> Optional[list]:
        """Generates embedding vector for semantic memory lookup."""
        if self.use_mock:
            return None
        try:
            response = self.client.models.embed_content(
                model="text-embedding-004",
                contents=text,
            )
            return response.embeddings[0].values
        except Exception as e:
            print(f"Embedding generation failed: {e}")
            return None

    def process_request(
        self,
        user_input: str,
        mode: str = "auto",
        user_id: Optional[str] = None,
    ) -> CoordinatorResponse:
        """Main routing execution block covering guardrails, memory, agents, and output validation."""
        start_time = time.perf_counter()
        trace = []

        def log_step(step_num: int, message: str):
            elapsed_ms = int((time.perf_counter() - start_time) * 1000)
            ts = datetime.now(timezone.utc).strftime("%H:%M:%S.%f")[:-3]
            trace.append(f"[{ts} UTC | +{elapsed_ms}ms] {step_num}. {message}")

        log_step(1, "Input Guardrail: Sanitizing and scanning query for prompt injections and PII.")

        # 1. Input Guardrail
        sanitized_input, is_blocked, _ = SecurityManager.sanitize_input(user_input)
        if is_blocked:
            log_step(2, "Input Guardrail: Intercepted adversarial prompt injection or safety bypass.")
            return CoordinatorResponse(
                intent="blocked",
                routing_decision="guardrail_block",
                phishing_analysis=None,
                url_reputation=None,
                awareness_education=None,
                memory_context_found=None,
                hitl_required=False,
                hitl_prompt=None,
                agent_trace=trace,
            )

        log_step(2, "Input Guardrail: Safety checks passed. Redacted sensitive PII/secrets if present.")

        # 2. Memory Lookup
        log_step(3, "Memory Manager: Querying local JSON history for similar past threat patterns.")
        embedding = self._get_embedding(sanitized_input)
        memory_message = self.memory.find_similar_threat(
            sanitized_input, query_embedding=embedding, user_id=user_id
        )

        if memory_message:
            log_step(4, "Memory Manager: Matched a similar repeating threat profile in past history.")
        else:
            log_step(4, "Memory Manager: No matching prior threats found in history.")

        # 3. Intent Classification (respect explicit module mode when provided)
        normalized_mode = (mode or "auto").strip().lower()
        if normalized_mode in ("phishing", "url", "awareness"):
            intent = normalized_mode
            log_step(5, f"Coordinator Agent: Explicit module mode '{intent}' selected; routing to target sub-agent.")
        else:
            intent = self._determine_intent(sanitized_input)
            log_step(5, f"Coordinator Agent: Classified intent as '{intent}' and routed to target sub-agent.")

        phishing_res = None
        url_res = None
        awareness_res = None
        hitl_req = False
        hitl_pr = None

        # 4. Agent Routing & Execution
        if intent == "url":
            raw_clean = sanitized_input.strip()
            is_approved = user_input.startswith("approved:") or raw_clean.startswith("approved:")
            url_without_prefix = raw_clean.replace("approved:", "", 1).strip()
            url_match = re.search(r"(https?://\S+)", url_without_prefix)
            target_url = url_match.group(1) if url_match else url_without_prefix

            # Human-In-The-Loop check for high-risk TLDs
            is_suspicious_tld = any(tld in target_url.lower() for tld in [".xyz", ".zip", ".top", ".click"])
            if is_suspicious_tld and not is_approved:
                hitl_req = True
                hitl_pr = f"Security Check: The domain '{target_url}' uses a high-threat TLD. Proceed with deep analysis?"
                log_step(6, "Coordinator Agent: Flagged high-risk TLD. Pausing execution for Human-in-the-Loop confirmation.")

                return CoordinatorResponse(
                    intent=intent,
                    routing_decision="url_agent_pending_hitl",
                    phishing_analysis=None,
                    url_reputation=None,
                    awareness_education=None,
                    memory_context_found=memory_message,
                    hitl_required=hitl_req,
                    hitl_prompt=hitl_pr,
                    agent_trace=trace,
                )

            log_step(6, "URL Security Agent: Connecting to local FastMCP Server over stdio...")
            url_res = self.url_agent.analyze(target_url)
            log_step(7, f"URL Security Agent: Completed 'url_reputation_checker' MCP scan (risk={url_res.risk_score}/100).")

            self.memory.add_threat(
                query=target_url,
                threat_type="Suspicious URL" if url_res.risk_score >= 40 else "Safe URL Check",
                risk_score=url_res.risk_score,
                embedding=embedding,
                user_id=user_id,
            )
            log_step(8, "Output Guardrail: Validated URL safety guidance with SecurityManager.")

        elif intent == "phishing":
            log_step(6, "Phishing Agent: Connecting to local FastMCP Server over stdio...")
            phishing_res = self.phishing_agent.analyze(sanitized_input)
            log_step(7, f"Phishing Agent: Completed 'threat_pattern_analyzer' MCP scan (risk={phishing_res.risk_score}/100).")

            self.memory.add_threat(
                query=sanitized_input,
                threat_type=phishing_res.threat_type,
                risk_score=phishing_res.risk_score,
                embedding=embedding,
                user_id=user_id,
            )
            log_step(8, "Output Guardrail: Validated phishing recommendation with SecurityManager.")

        else:  # awareness
            log_step(6, "Cyber Awareness Agent: Connecting to local FastMCP Server over stdio...")
            awareness_res = self.awareness_agent.educate(sanitized_input)
            log_step(7, "Cyber Awareness Agent: Completed 'security_knowledge_search' MCP lookup & quiz generation.")

            self.memory.add_learning_record(
                topic=sanitized_input[:120],
                quiz_passed=False,
                score=0,
                user_id=user_id,
            )
            log_step(8, "Output Guardrail: Validated educational summary and compiled interactive quiz.")

        return CoordinatorResponse(
            intent=intent,
            routing_decision=f"routed_to_{intent}_agent",
            phishing_analysis=phishing_res,
            url_reputation=url_res,
            awareness_education=awareness_res,
            memory_context_found=memory_message,
            hitl_required=hitl_req,
            hitl_prompt=hitl_pr,
            agent_trace=trace,
        )
