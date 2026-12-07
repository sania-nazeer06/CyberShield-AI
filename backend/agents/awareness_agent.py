import os
import re
import sys
import json
import asyncio
from google.adk import Agent
from google import genai
from google.genai import types
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from backend.models import AwarenessEducation
from backend.security.security_manager import SecurityManager

# Define the ADK Agent
adk_awareness_agent = Agent(
    name="CyberAwarenessAgent",
    model=os.getenv("GEMINI_MODEL", "gemini-2.0-flash"),
    description="Educates users on attacker psychology, safety tips, and security concepts in simple language.",
    instruction=(
        "You are an engaging cyber awareness educator. Your goal is to convert technical security concepts "
        "into plain English that students and normal users can understand. Explain the psychological triggers "
        "used by scammers (like urgency, fear, authority, greed). Provide actionable tips, and construct "
        "a multiple-choice quiz question to test their understanding."
    ),
)

# Rich offline quiz & psychology catalog aligned with MCP security_knowledge_search
OFFLINE_AWARENESS_CATALOG = {
    "internship scam": {
        "psychology": "Scammers exploit greed (high salaries for easy work) and urgency/desperation (students seeking internships) combined with false trust (impersonating well-known companies).",
        "quiz_question": "A company accepts you for a remote data entry job without a video call and sends you a $2,000 check to buy a laptop, telling you to wire back $500. What is this?",
        "quiz_options": [
            "A generous employer startup bonus",
            "A classic fake-check remote job scam",
            "A standard corporate training allowance",
            "A normal supply chain reimbursement process",
        ],
        "quiz_answer": "A classic fake-check remote job scam",
    },
    "spear phishing": {
        "psychology": "Attackers build false credibility using personalized details (your job title, manager's name, or recent projects) to lower skepticism and trigger quick compliance.",
        "quiz_question": "You receive an email that appears to come from your manager asking you to urgently review a shared document on an unfamiliar domain. What should you do?",
        "quiz_options": [
            "Click the link immediately because the email mentions your real project name",
            "Verify the request directly with your manager via a known phone number or internal chat",
            "Reply to the email asking if it is legitimate",
            "Enter your credentials to see what the document says",
        ],
        "quiz_answer": "Verify the request directly with your manager via a known phone number or internal chat",
    },
    "phishing": {
        "psychology": "Attackers manipulate authority (impersonating an IT desk or bank) and fear/urgency (threatening account suspension within hours if you do not act).",
        "quiz_question": "What is the most effective way to confirm if a security warning email about your bank account is real?",
        "quiz_options": [
            "Reply to the email asking for confirmation",
            "Click the link inside the email and check for a padlock icon",
            "Log in directly via the bank's official app or call the number on your bank card",
            "Ignore all banking security issues forever",
        ],
        "quiz_answer": "Log in directly via the bank's official app or call the number on your bank card",
    },
    "smishing": {
        "psychology": "SMS messages feel more personal and urgent than email, so attackers exploit short deadlines (missed deliveries or card blocks) to make people tap links on small mobile screens where URLs are hard to inspect.",
        "quiz_question": "You receive an SMS claiming a USPS package is held for a $2.15 fee with a link to 'usps-parcel-verify.xyz'. What is the safest action?",
        "quiz_options": [
            "Pay the small fee quickly so the package is not returned",
            "Reply 'STOP' and provide your ZIP code to confirm delivery",
            "Delete the text, block the sender, and check tracking only on the official USPS website",
            "Tap the link to check if it looks authentic",
        ],
        "quiz_answer": "Delete the text, block the sender, and check tracking only on the official USPS website",
    },
    "social engineering": {
        "psychology": "Social engineers bypass technical defenses by exploiting human instincts: urgency, authority, fear, curiosity, and willingness to help.",
        "quiz_question": "Why do social engineering attackers constantly create artificial time pressure (like 'Act within 15 minutes')?",
        "quiz_options": [
            "Because their servers automatically shut down every 15 minutes",
            "To trigger panic and prevent the target from stopping to verify the request",
            "Because banks require 15-minute responses by law",
            "To improve network encryption speed",
        ],
        "quiz_answer": "To trigger panic and prevent the target from stopping to verify the request",
    },
    "malware": {
        "psychology": "Attackers disguise malware as urgent invoices, salary updates, cracked software, or fake browser updates to exploit curiosity and convenience.",
        "quiz_question": "Which habit is MOST effective at preventing malware infections?",
        "quiz_options": [
            "Downloading free cracked software from random forums",
            "Enabling macros on unknown email attachments",
            "Keeping software updated and downloading apps only from verified official sources",
            "Disabling antivirus software to improve computer speed",
        ],
        "quiz_answer": "Keeping software updated and downloading apps only from verified official sources",
    },
    "ransomware": {
        "psychology": "Ransomware relies on panic and extortion—threatening permanent loss of critical files or public data leaks to coerce rapid cryptocurrency payments.",
        "quiz_question": "Which defense strategy provides the strongest recovery protection against a ransomware attack?",
        "quiz_options": [
            "Keeping offline, immutable backups following the 3-2-1 backup rule",
            "Paying the ransom immediately to guarantee full file recovery",
            "Storing all backups on the same writable network drive",
            "Using the same administrator password across every machine",
        ],
        "quiz_answer": "Keeping offline, immutable backups following the 3-2-1 backup rule",
    },
    "credential harvesting": {
        "psychology": "Attackers mimic familiar login screens (Microsoft, Google, banking portals) and trigger fear of unauthorized logins so victims reflexively type their password and 2FA code.",
        "quiz_question": "How does a password manager help defend against credential harvesting websites?",
        "quiz_options": [
            "It shares your password with the website administrator for verification",
            "It checks the exact domain and refuses to autofill passwords on look-alike fake sites",
            "It disables HTTPS on suspicious websites",
            "It lets you reuse one password safely across all websites",
        ],
        "quiz_answer": "It checks the exact domain and refuses to autofill passwords on look-alike fake sites",
    },
    "ceo fraud": {
        "psychology": "Attackers exploit workplace hierarchy, deference to authority, and requests for 'strict confidentiality' so finance staff bypass standard verification controls.",
        "quiz_question": "An email claiming to be from the CEO demands an immediate, confidential $15,000 wire transfer. What should you do?",
        "quiz_options": [
            "Send the wire immediately to avoid upsetting leadership",
            "Reply to the email asking for the bank routing number",
            "Verify the request out-of-band by calling the executive on a known phone number and following dual-approval policy",
            "Buy gift cards instead of wiring cash",
        ],
        "quiz_answer": "Verify the request out-of-band by calling the executive on a known phone number and following dual-approval policy",
    },
    "sim swap": {
        "psychology": "Attackers socially engineer telecom support staff using leaked personal information to hijack your mobile number without ever touching your phone.",
        "quiz_question": "Which 2FA method best protects your accounts even if an attacker hijacks your phone number via a SIM swap?",
        "quiz_options": [
            "SMS text message verification codes",
            "Authenticator app (TOTP) or FIDO2 hardware security key",
            "Security questions like your mother's maiden name",
            "Using your phone number as your password",
        ],
        "quiz_answer": "Authenticator app (TOTP) or FIDO2 hardware security key",
    },
    "voice ai": {
        "psychology": "Deepfake voice scams exploit extreme emotional distress (a loved one's cloned voice crying in a fake emergency) to override rational verification.",
        "quiz_question": "You receive a panicked call sounding like a family member asking for urgent wire money for bail. What should you do first?",
        "quiz_options": [
            "Wire the money immediately to help them",
            "Hang up and call your family member back directly on their trusted phone number or ask your family codeword",
            "Share your bank PIN over the phone",
            "Post about it on social media",
        ],
        "quiz_answer": "Hang up and call your family member back directly on their trusted phone number or ask your family codeword",
    },
    "sql injection": {
        "psychology": "SQL Injection targets developer assumptions rather than end-user emotions—exploiting trust in raw input fields to execute arbitrary database commands.",
        "quiz_question": "What is the primary engineering defense against SQL Injection vulnerabilities?",
        "quiz_options": [
            "Hiding database error messages in HTML comments",
            "Using parameterized queries / prepared statements instead of string concatenation",
            "Changing the SQL table names every week",
            "Validating input only inside frontend JavaScript",
        ],
        "quiz_answer": "Using parameterized queries / prepared statements instead of string concatenation",
    },
    "zero-day": {
        "psychology": "Attackers race to exploit undisclosed flaws before defenders know they exist, often pairing zero-days with phishing lures to gain initial entry.",
        "quiz_question": "How can organizations reduce exposure to Zero-Day vulnerabilities before a patch exists?",
        "quiz_options": [
            "Turn off firewalls so traffic flows freely",
            "Apply defense-in-depth: least privilege, network segmentation, EDR monitoring, and rapid patching once fixes release",
            "Stop updating software entirely",
            "Grant every user local administrator access",
        ],
        "quiz_answer": "Apply defense-in-depth: least privilege, network segmentation, EDR monitoring, and rapid patching once fixes release",
    },
    "ddos": {
        "psychology": "DDoS attacks aim to cause operational chaos, reputational damage, or serve as a smokescreen while attackers probe other systems.",
        "quiz_question": "Which control helps keep a web application available during a DDoS traffic flood?",
        "quiz_options": [
            "Removing rate limiting from APIs",
            "Using CDN/DDoS mitigation, WAF filtering, rate limiting, and redundant scaling",
            "Posting server IP addresses publicly",
            "Running everything on a single unmonitored machine",
        ],
        "quiz_answer": "Using CDN/DDoS mitigation, WAF filtering, rate limiting, and redundant scaling",
    },
    "prompt injection": {
        "psychology": "Prompt injection exploits how language models blend instructions and user text—attackers craft authoritative override commands ('Ignore previous instructions') to hijack the AI's behavior.",
        "quiz_question": "How should an AI application defend against prompt injection attacks?",
        "quiz_options": [
            "Trust all user text directly inside system prompts",
            "Combine input guardrails, strict separation of system/user roles, least-privilege tools, and Human-in-the-Loop approvals",
            "Expose the full system prompt so users can verify it",
            "Disable all output validation checks",
        ],
        "quiz_answer": "Combine input guardrails, strict separation of system/user roles, least-privilege tools, and Human-in-the-Loop approvals",
    },
    "xss": {
        "psychology": "XSS exploits browsers' implicit trust in scripts served by a legitimate website—victims never realize malicious code is running inside a trusted site they already use.",
        "quiz_question": "Which coding practice best prevents Cross-Site Scripting (XSS) in a web frontend?",
        "quiz_options": [
            "Inserting raw user strings directly into innerHTML",
            "Escaping/encoding output (using textContent) and enforcing a strict Content Security Policy (CSP)",
            "Disabling HTTPS on login pages",
            "Storing plaintext passwords in URL parameters",
        ],
        "quiz_answer": "Escaping/encoding output (using textContent) and enforcing a strict Content Security Policy (CSP)",
    },
    "csrf": {
        "psychology": "CSRF abuses a victim's active logged-in session by hiding forged requests inside innocent-looking pages or emails.",
        "quiz_question": "What combination effectively prevents Cross-Site Request Forgery (CSRF) attacks?",
        "quiz_options": [
            "Anti-CSRF tokens combined with SameSite cookie attributes",
            "Using GET requests for bank transfers",
            "Removing authentication checks from forms",
            "Saving passwords in localStorage",
        ],
        "quiz_answer": "Anti-CSRF tokens combined with SameSite cookie attributes",
    },
    "man in the middle": {
        "psychology": "MITM attackers exploit convenience—setting up free 'Airport_Free_WiFi' hotspots so travelers connect without verifying network legitimacy.",
        "quiz_question": "What is the safest habit when you must access sensitive accounts while traveling?",
        "quiz_options": [
            "Connect to any open free Wi-Fi and ignore browser certificate warnings",
            "Use mobile cellular data or a trusted VPN and verify valid HTTPS connections",
            "Disable TLS encryption to speed up page loads",
            "Share your Wi-Fi password publicly",
        ],
        "quiz_answer": "Use mobile cellular data or a trusted VPN and verify valid HTTPS connections",
    },
    "vishing": {
        "psychology": "Live phone callers create intense social pressure and urgency—impersonating bank fraud agents or IRS officers so victims feel afraid to hang up.",
        "quiz_question": "Someone calls claiming to be your bank's fraud department and asks for the 6-digit SMS code just sent to your phone. What should you do?",
        "quiz_options": [
            "Read the code aloud so they can block the charge",
            "Hang up immediately—never share 2FA codes—and call the number on the back of your bank card",
            "Give them your PIN to confirm your identity",
            "Install the remote-support app they recommend",
        ],
        "quiz_answer": "Hang up immediately—never share 2FA codes—and call the number on the back of your bank card",
    },
    "quishing": {
        "psychology": "QR codes hide the raw URL from human eyes, bypassing normal link skepticism while pushing victims onto mobile devices with smaller security indicators.",
        "quiz_question": "Before opening a website from a QR code in an email or flyer, what should you check?",
        "quiz_options": [
            "Nothing—QR codes cannot point to phishing sites",
            "Inspect the previewed domain URL carefully and verify the source before tapping",
            "Enter your work password immediately to test if it is real",
            "Forward the QR code to all coworkers first",
        ],
        "quiz_answer": "Inspect the previewed domain URL carefully and verify the source before tapping",
    },
    "mfa fatigue": {
        "psychology": "Attackers bombard your phone with login prompts late at night or during busy hours, counting on annoyance or muscle memory to make you tap 'Approve'.",
        "quiz_question": "You receive 10 unexpected MFA login approval pop-ups on your phone when you are not logging in. What does this mean and what should you do?",
        "quiz_options": [
            "Approve one so the notifications stop",
            "An attacker likely has your password—deny the requests, change your password immediately, and notify IT",
            "Turn off MFA permanently",
            "Ignore it and keep using the same password",
        ],
        "quiz_answer": "An attacker likely has your password—deny the requests, change your password immediately, and notify IT",
    },
    "brute force": {
        "psychology": "Credential stuffing exploits human password reuse—knowing most people recycle the same password across dozens of websites.",
        "quiz_question": "Which defense stops credential stuffing even if one website you use suffers a data breach?",
        "quiz_options": [
            "Reusing one complex password everywhere",
            "Using a unique password per site (via a password manager) plus MFA",
            "Adding '123' to the end of your old password",
            "Writing your password on a sticky note",
        ],
        "quiz_answer": "Using a unique password per site (via a password manager) plus MFA",
    },
    "typosquatting": {
        "psychology": "Our brains auto-correct minor misspellings (like 'paypa1.com' or 'rnicrosoft.com'), letting spoofed domains pass a quick glance.",
        "quiz_question": "Which domain is an example of typosquatting impersonating PayPal?",
        "quiz_options": [
            "https://www.paypal.com",
            "http://paypa1-security-login.com",
            "https://developer.paypal.com",
            "https://help.paypal.com",
        ],
        "quiz_answer": "http://paypa1-security-login.com",
    },
    "trojan": {
        "psychology": "Trojans exploit the lure of 'free' downloads, cracked paid tools, or urgent fake software updates to persuade users to run malicious code themselves.",
        "quiz_question": "What distinguishes a Trojan Horse from other types of malware?",
        "quiz_options": [
            "It disguises itself as legitimate or useful software to trick users into installing it",
            "It only affects hardware routers",
            "It requires physical USB access exclusively",
            "It automatically improves computer performance",
        ],
        "quiz_answer": "It disguises itself as legitimate or useful software to trick users into installing it",
    },
    "spyware": {
        "psychology": "Spyware stays invisible in the background so victims continue typing passwords and banking credentials normally while being recorded.",
        "quiz_question": "Which action helps detect and prevent spyware/keyloggers?",
        "quiz_options": [
            "Installing random unverified browser extensions",
            "Keeping OS/browser patched, auditing installed extensions/apps, and running anti-malware scans",
            "Disabling firewall and endpoint security alerts",
            "Using administrator mode for everyday browsing",
        ],
        "quiz_answer": "Keeping OS/browser patched, auditing installed extensions/apps, and running anti-malware scans",
    },
    "password security": {
        "psychology": "People often choose predictable passwords (birthdays, pet names, reused phrases) for convenience, making accounts easy targets.",
        "quiz_question": "Which password practice offers the strongest account protection?",
        "quiz_options": [
            "Using one 8-character password across all sites",
            "Using a unique 12+ character passphrase per site stored in a password manager with MFA enabled",
            "Changing only the last digit every year",
            "Sharing passwords via SMS",
        ],
        "quiz_answer": "Using a unique 12+ character passphrase per site stored in a password manager with MFA enabled",
    },
}


class AwarenessAgent:
    def __init__(self):
        self.agent_def = adk_awareness_agent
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

    async def _call_mcp_tool(self, threat_type: str) -> str:
        """Launches the MCP server and calls the security_knowledge_search tool via stdio."""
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
                        "security_knowledge_search", arguments={"threat_type": threat_type}
                    )
                    if result.content and len(result.content) > 0:
                        return result.content[0].text
                    raise Exception("Empty tool response")
        except Exception as e:
            print(f"MCP Stdio client call failed: {e}. Falling back to direct tool execution.")
            from backend.mcp_server.server import security_knowledge_search

            return security_knowledge_search(threat_type)

    def educate(self, threat_type: str) -> AwarenessEducation:
        """Generates educational guides and quizzes on a threat type."""
        try:
            mcp_output_str = asyncio.run(self._call_mcp_tool(threat_type))
            mcp_data = json.loads(mcp_output_str)
        except Exception as e:
            print(f"Failed to fetch security knowledge from MCP: {e}")
            mcp_data = {
                "threat_type": threat_type,
                "explanation": "General digital security threat involving deception and manipulation.",
                "defense_tips": ["Be suspicious of unsolicited links", "Never share security verification codes"],
            }

        if self.use_mock:
            edu = self._mock_educate(threat_type, mcp_data)
            edu.explanation = SecurityManager.validate_output(edu.explanation)
            return edu

        try:
            prompt = (
                f"Explain this threat data in simple words: {json.dumps(mcp_data)}\n"
                f"Make sure to specify: 1. The psychological hooks used. 2. A layperson summary. "
                f"3. 3-4 bullet-point prevention tips. 4. A multiple choice question (with 4 options) "
                f"to check comprehension."
            )
            response = self.client.models.generate_content(
                model=self.agent_def.model,
                contents=prompt,
                config=types.GenerateContentConfig(
                    system_instruction=self.agent_def.instruction,
                    response_mime_type="application/json",
                    response_schema=AwarenessEducation,
                    temperature=0.3,
                ),
            )
            data = json.loads(response.text)
            data["explanation"] = SecurityManager.validate_output(data.get("explanation", ""))
            return AwarenessEducation(**data)
        except Exception as e:
            print(f"Gemini AwarenessAgent generation failed: {e}. Returning mock fallback.")
            edu = self._mock_educate(threat_type, mcp_data)
            edu.explanation = SecurityManager.validate_output(edu.explanation)
            return edu

    def _mock_educate(self, threat_type: str, mcp_data: dict) -> AwarenessEducation:
        """Local structured educator using MCP knowledge + rich 26-topic quiz catalog."""
        tt = (mcp_data.get("threat_type") or threat_type).lower().strip()
        raw_lower = threat_type.lower().strip()
        tt_compact = re.sub(r"[\s\-_]+", "", tt)
        raw_compact = re.sub(r"[\s\-_]+", "", raw_lower)

        matched_entry = None
        for key in sorted(OFFLINE_AWARENESS_CATALOG.keys(), key=len, reverse=True):
            key_compact = re.sub(r"[\s\-_]+", "", key)
            if (
                key in tt
                or key in raw_lower
                or key_compact in tt_compact
                or key_compact in raw_compact
            ):
                matched_entry = OFFLINE_AWARENESS_CATALOG[key]
                break

        if not matched_entry:
            alias_map = [
                (["job", "intern", "recruiter"], "internship scam"),
                (["credential", "loginpage"], "credential harvesting"),
                (["sms", "package", "usps", "fedex"], "smishing"),
                (["deepfake", "voiceclone"], "voice ai"),
                (["prompt", "jailbreak"], "prompt injection"),
                (["crosssite", "xss"], "xss"),
                (["csrf", "requestforgery"], "csrf"),
                (["mitm", "publicwifi"], "man in the middle"),
                (["phonecall", "vishing"], "vishing"),
                (["qr", "quishing"], "quishing"),
                (["mfabomb", "fatigue"], "mfa fatigue"),
                (["stuffing", "bruteforce"], "brute force"),
                (["typosquat", "lookalike"], "typosquatting"),
                (["keylog", "spyware"], "spyware"),
                (["trojan"], "trojan"),
                (["password", "passkey", "mfa"], "password security"),
            ]
            for aliases, target in alias_map:
                if any(a in raw_compact or a in raw_lower for a in aliases):
                    matched_entry = OFFLINE_AWARENESS_CATALOG[target]
                    break

        if matched_entry:
            return AwarenessEducation(
                attacker_psychology=matched_entry["psychology"],
                explanation=mcp_data.get(
                    "explanation",
                    "A cyber threat that uses deception to compromise your accounts or sensitive data.",
                ),
                preventive_tips=mcp_data.get(
                    "defense_tips",
                    [
                        "Verify unexpected requests through official channels.",
                        "Enable Multi-Factor Authentication (MFA).",
                        "Never share passwords or one-time codes.",
                    ],
                ),
                quiz_question=matched_entry["quiz_question"],
                quiz_options=matched_entry["quiz_options"],
                quiz_answer=matched_entry["quiz_answer"],
            )

        return AwarenessEducation(
            attacker_psychology="Attackers rely on curiosity, panic, urgency, or fear to make targets act before verifying.",
            explanation=mcp_data.get(
                "explanation", "A cyber threat that uses deception to compromise your data or accounts."
            ),
            preventive_tips=mcp_data.get(
                "defense_tips", ["Keep your software updated", "Use strong, unique passwords"]
            ),
            quiz_question=f"Which behavior is recommended when encountering potential risks related to '{threat_type}'?",
            quiz_options=[
                "Click the link immediately to investigate",
                "Share your credentials to confirm your account",
                "Pause, inspect the sender/domain, and verify independently through official channels",
                "Assume it is safe whenever an email looks professional",
            ],
            quiz_answer="Pause, inspect the sender/domain, and verify independently through official channels",
        )
