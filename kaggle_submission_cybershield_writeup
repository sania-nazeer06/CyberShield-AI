# CyberShield AI: Multi-Agent Cybersecurity Analysis & Awareness Portal

**Version:** `1.1.0`  
**Stack:** Python 3.12, FastAPI, FastMCP (stdio), Pydantic, PyJWT, Vanilla HTML/CSS/JS, optional Google Gemini (`gemini-2.0-flash`)

---

## 1. Problem Statement

Students and everyday internet users regularly encounter deceptive messages and links—including banking phishing alerts, parcel-delivery SMS lures (smishing), credential-harvesting portals, and fake remote internship offers. Conventional filters rarely explain *which* indicators make a message or URL risky or help users practice safe responses.

CyberShield AI addresses this gap by combining passive threat inspection, plain-language explanations, step-by-step execution traces, structured Markdown audit reports, and interactive training tools inside a single web application.

---

## 2. Architecture & Five-Agent Design

CyberShield AI implements five modular Python agent classes under `backend/agents/`, backed by a local **Model Context Protocol (`FastMCP`)** tool server (`backend/mcp_server/server.py`) communicating over `stdio`:

```text
User Input (Browser UI)
        │
        ▼  POST /api/scan {text, mode}
┌───────────────────────────────────────┐
│ SecurityManager (Input Guardrail)     │  Blocks 10 prompt-injection patterns
│ backend/security/security_manager.py  │  Redacts 6 PII/secret categories
└───────────────────┬───────────────────┘
                    ▼
┌───────────────────────────────────────┐
│ 1. CoordinatorAgent                   │  Queries user-scoped JSON memory
│ backend/agents/coordinator_agent.py   │  HITL gate on .xyz/.zip/.top/.click
│ (Sequential single-branch routing)    │  Records UTC+ms execution trace
└──────┬────────────┬────────────┬──────┘
       │            │            │
  mode=phishing  mode=url  mode=awareness
       ▼            ▼            ▼
┌────────────┐ ┌──────────┐ ┌──────────────┐
│2. Phishing │ │3. URL    │ │4. Awareness  │
│   Agent    │ │   Agent  │ │   Agent      │
└─────┬──────┘ └────┬─────┘ └──────┬───────┘
      └─────────────┼──────────────┘
                    ▼  stdio MCP RPC (with direct-call fallback)
┌───────────────────────────────────────┐
│ Local FastMCP Server (3 Tools)        │  - threat_pattern_analyzer
│ backend/mcp_server/server.py          │  - url_reputation_checker
│                                       │  - security_knowledge_search (26 topics)
└───────────────────┬───────────────────┘
                    ▼
┌───────────────────────────────────────┐
│ SecurityManager (Output Guardrail)    │  Removes absolute safety claims &
└───────────────────┬───────────────────┘  filters internal instruction markers
                    ▼
        Structured JSON Scorecard
     (+ On-Demand 5. ReportAgent via
        POST /api/report/generate)
```

### Agent Roles
1. **CoordinatorAgent:** Orchestrates input sanitization, repeating-threat similarity search (`MemoryManager`), HITL pausing on high-risk TLDs (`.xyz`, `.zip`, `.top`, `.click`), single-target routing, memory logging, and millisecond-timed UTC execution traces.
2. **PhishingAgent:** Invokes MCP `threat_pattern_analyzer` over stdio and scores suspicious messages using domain-specific heuristics (or optional `gemini-2.0-flash` when a valid API key is supplied).
3. **URLAgent:** Invokes MCP `url_reputation_checker` over stdio to inspect URL structure passively (high-risk TLDs, leetspeak brand typosquatting, alert keywords, subdomain stacking, IPv4 hosts, URL shorteners, `@` obfuscation, excessive hyphens, unencrypted HTTP) without visiting the remote page.
4. **AwarenessAgent:** Invokes MCP `security_knowledge_search` over stdio and pairs definitions across 26 indexed security topics with attacker psychology breakdowns, prevention tips, and four-option comprehension quizzes.
5. **ReportAgent:** Invoked via `POST /api/report/generate` to sanitize inputs, apply output guardrails, and compile downloadable Markdown (`.md`) audit reports with live UTC timestamps.

> **Google ADK & Offline Execution Note:** Each agent declares a `google.adk.Agent` metadata definition (`self.agent_def`), while runtime orchestration runs directly in Python. When `.env` contains no live `GOOGLE_API_KEY`, all analysis, awareness, and simulator features operate offline using real local `FastMCP` stdio tools and deterministic rules/catalogs.

---

## 3. Implemented Features

- **Workspace Access Gate:** Separates the public landing overview from a clean **Guest Sandbox** (live message/URL scanning and read-only learning) and the **Full Security Workspace** (6 panels for signed-in users).
- **Phishing Message Scanner & Passive URL Security Guard:** Real-time risk scorecards (`0–100`), repeating-threat memory alerts, HITL confirmation modal, Multi-Agent Activity Trace, and `.md` report downloads.
- **Learning Center (26 Indexed Topics):** Searchable threat repository with 23 horizontal quick-select pills, alias/fuzzy matching (e.g., `promptinjection`), interactive 4-option graded quizzes, and saved quiz progress.
- **Interactive Scam Simulator:** Four scenario categories (`Smishing SMS`, `Fake Job Offer`, `Account Verification`, `Urgent Bank Alert`) with strict negation-aware grading (`0/100` for unsafe or off-topic replies, `85–100` for active containment and official verification).
- **Personal Threat Intel & Profile Inspector:** Per-user scan counts, category distribution, risk trend chart, audited scan log, 3-theme appearance switcher (`Navy`, `Crimson`, `Emerald`), and live JWT Session Inspector (`GET /api/auth/me`).
- **Authentication & Local JSON Storage:** PBKDF2-HMAC-SHA256 password hashing (`100,000` iterations), 5-attempt/15-minute lockout, 24-hour HS256 JWT with server-side logout revocation (`jti`), and user-scoped JSON flat files (`backend/data/users.json` and `backend/data/user_memory.json`).

---

## 4. Automated Verification

Verified with Python `unittest` (`$env:PYTHONPATH="."; python -m unittest discover -s tests -v`):
- **40 / 40 tests passed** across 9 test files (`0` failures, `0` errors, `60.075s`) running under offline heuristic/catalog mode with real local `FastMCP` stdio calls and isolated temporary JSON test files.
- Separate static checks confirmed `node --check frontend/app.js` (`exit 0`), `0` missing/duplicate DOM IDs, and balanced CSS braces (`depth=0, extra=0`).
