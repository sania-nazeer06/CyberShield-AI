import os
import sys
import json
import asyncio
from google.adk import Agent
from google import genai
from google.genai import types
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from backend.models import PhishingAnalysis
from backend.security.security_manager import SecurityManager

# Define the ADK Agent configuration
adk_phishing_agent = Agent(
    name="PhishingAgent",
    model=os.getenv("GEMINI_MODEL", "gemini-2.0-flash"),
    description="Analyzes messages, emails, and SMS for phishing and social engineering patterns.",
    instruction=(
        "You are an expert cybersecurity analyst specializing in identifying phishing, smishing, "
        "and social engineering scams. Analyze the user's message. Identify the threat type, "
        "calculate a risk score from 0 to 100, identify the attack technique, compile a list of "
        "evidence/indicators, and provide actionable safety recommendations. Be objective and cautious."
    ),
)


class PhishingAgent:
    def __init__(self):
        self.agent_def = adk_phishing_agent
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

    async def _call_mcp_tool(self, message: str) -> str:
        """Launches the MCP server and invokes threat_pattern_analyzer over stdio."""
        server_path = os.path.abspath("backend/mcp_server/server.py")
        server_params = StdioServerParameters(
            command=sys.executable,
            args=[server_path],
            env=os.environ.copy(),
        )
        try:
            async with stdio_client(server_params) as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    result = await session.call_tool(
                        "threat_pattern_analyzer", arguments={"message": message}
                    )
                    if result.content and len(result.content) > 0:
                        return result.content[0].text
                    raise Exception("Empty tool response")
        except Exception as e:
            print(f"MCP Phishing tool stdio call failed: {e}. Falling back to direct execution.")
            from backend.mcp_server.server import threat_pattern_analyzer

            return threat_pattern_analyzer(message)

    def _run_mcp_patterns(self, content: str) -> dict:
        """Runs the MCP threat_pattern_analyzer tool safely."""
        try:
            raw = asyncio.run(self._call_mcp_tool(content))
            return json.loads(raw)
        except Exception as e:
            print(f"Failed to run MCP threat_pattern_analyzer: {e}")
            return {"risk_score": 0, "techniques_identified": []}

    def analyze(self, content: str) -> PhishingAnalysis:
        """Analyzes a message text for phishing threats using MCP tools + LLM or heuristics."""
        mcp_data = self._run_mcp_patterns(content)

        if self.use_mock:
            res = self._mock_analyze(content, mcp_data)
            res.safety_recommendation = SecurityManager.validate_output(res.safety_recommendation)
            return res

        try:
            prompt = (
                f"Message to analyze:\n{content}\n\n"
                f"Static MCP Pattern Scan Findings:\n{json.dumps(mcp_data)}"
            )
            response = self.client.models.generate_content(
                model=self.agent_def.model,
                contents=prompt,
                config=types.GenerateContentConfig(
                    system_instruction=self.agent_def.instruction,
                    response_mime_type="application/json",
                    response_schema=PhishingAnalysis,
                    temperature=0.1,
                ),
            )
            data = json.loads(response.text)
            data["safety_recommendation"] = SecurityManager.validate_output(
                data.get("safety_recommendation", "")
            )
            return PhishingAnalysis(**data)
        except Exception as e:
            print(f"Gemini API call failed: {e}. Falling back to heuristic analysis.")
            res = self._mock_analyze(content, mcp_data)
            res.safety_recommendation = SecurityManager.validate_output(res.safety_recommendation)
            return res

    def _mock_analyze(self, content: str, mcp_data: dict = None) -> PhishingAnalysis:
        """Rules-based heuristic + MCP pattern analyzer fallback when Gemini API is unavailable."""
        content_lower = content.lower()
        mcp_data = mcp_data or {}
        mcp_score = int(mcp_data.get("risk_score", 0) or 0)
        mcp_techniques = mcp_data.get("techniques_identified", []) or []
        mcp_evidence = [t.get("explanation", "") for t in mcp_techniques if t.get("explanation")]
        mcp_tech_names = [t.get("technique", "") for t in mcp_techniques if t.get("technique")]

        # 1. Banking Phishing
        if "bank" in content_lower and any(
            w in content_lower for w in ["urgent", "verify", "suspended", "locked", "action required", "blocked"]
        ):
            evidence = [
                "Requests verification of sensitive credentials or urgent account action",
                "Creates an artificial sense of urgency to bypass critical thinking",
                "Impersonates a trusted financial institution",
            ]
            for ev in mcp_evidence:
                if ev not in evidence:
                    evidence.append(ev)
            return PhishingAnalysis(
                threat_type="Banking Phishing Email",
                risk_score=max(90, mcp_score),
                attack_technique="Urgency & Authority Impersonation",
                evidence=evidence[:5],
                safety_recommendation="Do not click any link. Log in directly via your bank's official application or website. Delete and report the message immediately.",
            )

        # 2. Fake Job / Internship Scam
        if any(w in content_lower for w in ["internship", "remote job", "data entry", "equipment stipend"]):
            evidence = [
                "Offers high compensation or fast approval for low-skill remote work",
                "May request communication through unofficial messaging channels (Telegram/WhatsApp)",
                "Matches known fake-check / registration-fee / equipment scam patterns",
            ]
            for ev in mcp_evidence:
                if ev not in evidence:
                    evidence.append(ev)
            return PhishingAnalysis(
                threat_type="Fake Job / Internship Scam",
                risk_score=max(85, mcp_score),
                attack_technique="Financial Extortion & Job Offer Bait",
                evidence=evidence[:5],
                safety_recommendation="Verify the offer through your university career desk or the company's official careers site. Never pay upfront fees, buy gift cards, or deposit checks to wire funds back.",
            )

        # 3. Delivery / Package Smishing
        if any(w in content_lower for w in ["package", "parcel", "delivery failed", "usps", "fedex", "dhl", "customs fee"]):
            return PhishingAnalysis(
                threat_type="Package Delivery Smishing",
                risk_score=max(80, mcp_score),
                attack_technique="Urgency & Delivery Impersonation",
                evidence=mcp_evidence or [
                    "Claims a package delivery issue requiring immediate link interaction",
                    "Common SMS smishing lure used to harvest payment cards or personal details",
                ],
                safety_recommendation="Do not click tracking links in unsolicited messages. Visit the carrier's official website directly and enter your tracking number.",
            )

        # 4. Subscription / Account Billing Phishing (Netflix, Amazon, PayPal, Microsoft, Apple)
        if any(b in content_lower for b in ["netflix", "paypal", "amazon", "microsoft", "apple"]) and any(
            w in content_lower for w in ["expired", "billing", "click", "login", "verify", "suspended", "reactivate", "password"]
        ):
            return PhishingAnalysis(
                threat_type="Account Credential Phishing",
                risk_score=max(85, mcp_score),
                attack_technique="Urgency & Credential Harvesting",
                evidence=mcp_evidence or [
                    "Impersonates a major online service claiming account/billing disruption",
                    "Directs user to click a link to sign in or reactivate service",
                ],
                safety_recommendation="Do not click links in the alert. Open the service's official app or type its official domain directly in your browser.",
            )

        # 5. HR / Payroll Attachment Lure
        if any(w in content_lower for w in ["salary revision", "hr update", "payroll", "open attachment"]):
            return PhishingAnalysis(
                threat_type="HR / Payroll Phishing Lure",
                risk_score=max(75, mcp_score),
                attack_technique="Curiosity & Workplace Authority Impersonation",
                evidence=mcp_evidence or [
                    "Uses salary or HR updates to pressure the recipient into opening an attachment",
                    "Common corporate phishing tactic used to deliver malware or credential stealers",
                ],
                safety_recommendation="Do not open the attachment. Confirm the communication directly with your HR department through your organization's verified internal portal.",
            )

        # 6. Combine MCP threat signals BEFORE checking benign conversation words!
        # (Fixes the bug where 'Hello! Click this link and send your password immediately' was scored as safe=5)
        evidence = list(mcp_evidence)
        risk = mcp_score
        techniques = list(mcp_tech_names)

        if ("click" in content_lower or "link" in content_lower) and not any("Credential" in t or "Link" in t for t in techniques):
            evidence.append("Contains link call-to-action.")
            risk += 25
            techniques.append("Call to Action Redirection")
        if ("urgent" in content_lower or "immediately" in content_lower) and not any("Urgency" in t for t in techniques):
            evidence.append("Uses urgent or panic-inducing vocabulary.")
            risk += 30
            techniques.append("Urgency")

        risk = min(risk, 100)

        if risk >= 65:
            return PhishingAnalysis(
                threat_type="High-Risk Phishing / Social Engineering Message",
                risk_score=risk,
                attack_technique=", ".join(techniques) if techniques else "Social Engineering & Urgency",
                evidence=evidence or ["Multiple social engineering and phishing indicators detected."],
                safety_recommendation="Do not click embedded links, open attachments, or share credentials. Block the sender and report the message.",
            )

        if risk >= 30:
            return PhishingAnalysis(
                threat_type="Suspicious Message",
                risk_score=risk,
                attack_technique=", ".join(techniques) if techniques else "Suspicious Social Engineering Indicators",
                evidence=evidence or ["Exhibits suspicious persuasion or link indicators."],
                safety_recommendation="Be cautious before clicking links or replying. Verify the sender's identity independently through an official channel.",
            )

        # 7. Only mark as Safe when NO threat patterns fired!
        stripped = content.strip()
        if stripped.startswith("https://") and " " not in stripped and risk < 30:
            return PhishingAnalysis(
                threat_type="Safe / Clean HTTPS URL",
                risk_score=10,
                attack_technique="None",
                evidence=[
                    f"Input is a standalone HTTPS link ({stripped}) with no phishing text or disposable TLD indicators. For deeper domain structure inspection, use URL Security Guard."
                ],
                safety_recommendation="No phishing language detected. Continue verifying domain authenticity before entering sensitive credentials.",
            )

        if any(w in content_lower for w in ["lunch", "meeting", "hello", "hey", "thanks", "see you"]):
            return PhishingAnalysis(
                threat_type="None (Safe Message)",
                risk_score=5,
                attack_technique="None",
                evidence=["Shows standard conversational language with no urgent call-to-action or suspicious links."],
                safety_recommendation="This message shows no obvious threat patterns. Continue practicing normal security habits.",
            )

        return PhishingAnalysis(
            threat_type="Low-Risk / Unclassified Message",
            risk_score=max(10, risk),
            attack_technique="None",
            evidence=evidence if evidence else ["No clear threat markers detected."],
            safety_recommendation="No obvious security indicators found. Continue to verify unexpected requests independently.",
        )
