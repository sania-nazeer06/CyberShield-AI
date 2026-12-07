import os
from datetime import datetime, timezone
from typing import List, Union
from google.adk import Agent
from backend.security.security_manager import SecurityManager

# Define the ADK Report Agent configuration
adk_report_agent = Agent(
    name="ReportAgent",
    model=os.getenv("GEMINI_MODEL", "gemini-2.0-flash"),
    description="Synthesizes threat analysis findings, evidence, recommendations, and execution traces into structured security audit reports.",
    instruction=(
        "You are a cybersecurity reporting specialist. Compile structured, accurate, and actionable "
        "threat analysis reports in Markdown format without exaggerated safety claims."
    )
)


class ReportAgent:
    """Specialized agent that compiles threat scan outputs into structured Markdown audit reports."""

    def __init__(self):
        self.agent_def = adk_report_agent

    @staticmethod
    def _risk_level_label(risk_score: int) -> str:
        if risk_score >= 70:
            return "HIGH / CRITICAL RISK"
        if risk_score >= 40:
            return "MEDIUM / SUSPICIOUS"
        if risk_score >= 20:
            return "LOW RISK"
        return "SAFE / MINIMAL RISK"

    def generate_report(
        self,
        query: str,
        threat_type: str,
        risk_score: int,
        evidence: List[str],
        recommendation: Union[str, List[str]],
        agent_trace: List[str],
    ) -> str:
        """Compiles a validated Markdown threat analysis & safety audit report."""
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        risk_label = self._risk_level_label(risk_score)

        # Sanitize query to ensure no PII leaks into exported reports
        sanitized_query, _, _ = SecurityManager.sanitize_input(query)

        # Normalize recommendations to a list and apply output guardrails
        if isinstance(recommendation, list):
            recs = [SecurityManager.validate_output(str(r)) for r in recommendation if str(r).strip()]
        else:
            rec_str = SecurityManager.validate_output(str(recommendation or "").strip())
            recs = [rec_str] if rec_str else []

        if not recs:
            recs = ["Maintain standard cybersecurity caution and verify requests through official channels."]

        evidence_lines = (
            "\n".join(f"- [x] {SecurityManager.validate_output(str(e))}" for e in evidence)
            if evidence
            else "- No immediate malicious indicators identified."
        )
        rec_lines = "\n".join(f"- **Action:** {r}" for r in recs)
        trace_lines = (
            "\n".join(f"- {t}" for t in agent_trace)
            if agent_trace
            else "- No execution trace recorded."
        )

        report_md = f"""# CyberShield AI - Threat Analysis & Safety Report
**Audit Timestamp:** {timestamp}
**Analyzed Element:** `{sanitized_query}`
**Detected Threat Type:** {threat_type}
**Risk Score Assessment:** {risk_score}/100 ({risk_label})

---

## 🔍 Identified Risk & Evidence
The CyberShield AI Multi-Agent analysis flagged the following indicators:
{evidence_lines}

---

## 🛡️ Actionable Safety Recommendations
{rec_lines}
- **General Best Practice:** Always verify link domains using official apps or bookmarked websites; never share passwords, MFA/OTP codes, or financial credentials in response to unsolicited messages.

---

## ⚙️ Multi-Agent Diagnostic Execution Trace
Below is the execution history of the agents involved in this analysis:
{trace_lines}

---
*Report compiled automatically by CyberShield AI ReportAgent. Keep your credentials secure.*
"""
        return report_md
