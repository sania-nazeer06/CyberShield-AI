import os
import sys
import json
import asyncio
from google.adk import Agent
from google import genai
from google.genai import types
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from backend.models import URLReputation
from backend.security.security_manager import SecurityManager

# Define the ADK Agent
adk_url_agent = Agent(
    name="UrlSecurityAgent",
    model=os.getenv("GEMINI_MODEL", "gemini-2.0-flash"),
    description="Analyzes URLs to determine if they point to scam or phishing websites.",
    instruction=(
        "You analyze suspicious links and websites. You use your MCP tools to run domain checks, "
        "detect suspicious top-level domains, look for typosquatting, and synthesize a URL security report."
    ),
)


class URLAgent:
    def __init__(self):
        self.agent_def = adk_url_agent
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

    async def _call_mcp_tool(self, url: str) -> str:
        """Launches the MCP server and calls the url_reputation_checker tool via stdio."""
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
                    result = await session.call_tool("url_reputation_checker", arguments={"url": url})
                    if result.content and len(result.content) > 0:
                        return result.content[0].text
                    raise Exception("Empty tool response")
        except Exception as e:
            print(f"MCP Stdio client call failed: {e}. Falling back to direct tool execution.")
            from backend.mcp_server.server import url_reputation_checker

            return url_reputation_checker(url)

    def analyze(self, url: str) -> URLReputation:
        """Analyzes a URL using the MCP URL reputation checker tool."""
        try:
            mcp_output_str = asyncio.run(self._call_mcp_tool(url))
            mcp_data = json.loads(mcp_output_str)
        except Exception as e:
            print(f"Failed to fetch reputation from MCP: {e}")
            mcp_data = {
                "domain": url,
                "risk_score": 50,
                "patterns_found": ["Unable to fetch detailed reputation report"],
                "verdict": "SUSPICIOUS: Verification system failed to respond.",
            }

        risk = mcp_data.get("risk_score", 50)
        if risk >= 70:
            default_alt = "Do NOT open or enter credentials on this URL. Navigate directly to the official website by typing its verified domain in your browser."
        elif risk >= 40:
            default_alt = "Exercise caution and avoid entering login details or payment data. Verify the site through official bookmarks or search."
        else:
            default_alt = "No major structural risk patterns found, but always verify HTTPS and never enter credentials from unsolicited links."

        if self.use_mock:
            return URLReputation(
                domain=mcp_data.get("domain", url),
                risk_score=risk,
                patterns_found=mcp_data.get("patterns_found", []) or ["No suspicious domain structure patterns detected."],
                safe_alternative=SecurityManager.validate_output(default_alt),
            )

        try:
            prompt = (
                f"Review this raw reputation scan data from our tool: {json.dumps(mcp_data)}\n"
                f"Generate a final URL security report for the URL: '{url}'."
            )
            response = self.client.models.generate_content(
                model=self.agent_def.model,
                contents=prompt,
                config=types.GenerateContentConfig(
                    system_instruction=self.agent_def.instruction,
                    response_mime_type="application/json",
                    response_schema=URLReputation,
                    temperature=0.1,
                ),
            )
            data = json.loads(response.text)
            data["safe_alternative"] = SecurityManager.validate_output(
                data.get("safe_alternative", default_alt)
            )
            return URLReputation(**data)
        except Exception as e:
            print(f"Gemini URLAgent refinement failed: {e}. Returning raw tool output.")
            return URLReputation(
                domain=mcp_data.get("domain", url),
                risk_score=risk,
                patterns_found=mcp_data.get("patterns_found", []),
                safe_alternative=SecurityManager.validate_output(default_alt),
            )
