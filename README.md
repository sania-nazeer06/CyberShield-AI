# CyberShield AI (v1.1.0)

CyberShield AI is a local full-stack cybersecurity analysis and user-awareness web application built with **FastAPI**, **FastMCP (Model Context Protocol)**, and **Vanilla HTML/CSS/JavaScript**. It helps users evaluate suspicious messages, passively inspect URLs without opening remote pages, learn about 26 cybersecurity threat topics with interactive quizzes, practice defensive reflexes in a four-category Scam Simulator, and export sanitized Markdown security audit reports.

---

## 1. Core Capabilities

- **5-Agent Modular Backend (`backend/agents/`):**
  1. **CoordinatorAgent (`coordinator_agent.py`):** Applies server-side input guardrails, checks user-scoped JSON scan memory for similar prior threats, enforces Human-in-the-Loop (HITL) confirmation on high-risk TLDs (`.xyz`, `.zip`, `.top`, `.click`), and routes each request sequentially to a single specialist agent with real UTC + millisecond execution traces.
  2. **PhishingAgent (`phishing_agent.py`):** Invokes the local FastMCP `threat_pattern_analyzer` tool over stdio and combines tool findings with heuristic rules (or optional Google Gemini `gemini-2.0-flash` when a real API key is configured) to score suspicious emails, SMS, job scams, and social engineering lures (`0–100`).
  3. **URLAgent (`url_agent.py`):** Invokes the local FastMCP `url_reputation_checker` tool over stdio for passive link analysis (high-risk TLDs, leetspeak brand typosquatting, alert keywords, subdomain stacking, IPv4 hosts, URL shorteners, `@` obfuscation, excessive hyphens, unencrypted HTTP) without visiting remote servers.
  4. **AwarenessAgent (`awareness_agent.py`):** Invokes the local FastMCP `security_knowledge_search` tool over stdio across 26 indexed topics and pairs definitions with attacker psychology explanations, prevention tips, and four-option multiple-choice quizzes.
  5. **ReportAgent (`report_agent.py`):** Sanitizes query input, validates evidence/recommendations through output guardrails, and compiles downloadable Markdown (`.md`) audit reports with dynamic UTC timestamps via `POST /api/report/generate`.
- **Server-Side Security Guardrails (`backend/security/security_manager.py`):** Blocks 10 prompt-injection regex patterns, redacts 6 PII/secret categories (credit cards, SSNs, passwords, API tokens, email addresses, phone numbers), and softens absolute safety claims in output text.
- **Interactive Scam Simulator (`backend/app.py`):** Provides 4 categories (`smishing`, `job_scam`, `credential_harvesting`, `bank_fraud`) with strict negation-aware offline grading (`0–100`) or optional Gemini grading.
- **Authentication & Access Tiers (`backend/security/auth_manager.py`):** PBKDF2-HMAC-SHA256 salted password hashing (`100,000` iterations), 5-rule password policy, 5-attempt / 15-minute per-account lockout, 24-hour HS256 JWT sessions with server-side `jti` revocation on logout, password reset token workflow, and separated **Full Security Workspace** (6 panels) vs. **Guest Sandbox** preview mode.
- **Appearance Themes:** Instant CSS-variable switching between `Navy Blue`, `Crimson Red`, and `Emerald Green`, persisted in `localStorage` and synced to `backend/data/users.json`.

---

## 2. Architecture Overview

```mermaid
flowchart LR
    Browser["Browser UI\n(index.html / login.html / app.js)"] -->|"HTTP JSON + Optional Bearer JWT"| API["FastAPI Server\n(backend/app.py)"]
    API --> AUTH["AuthManager\n(PBKDF2 + HS256 JWT)"]
    API --> COORD["CoordinatorAgent\n(Guardrails + Memory + HITL)"]
    API --> REP["ReportAgent\n(Markdown Export)"]
    COORD -->|"Phishing"| PHISH["PhishingAgent"]
    COORD -->|"URL"| URLA["URLAgent"]
    COORD -->|"Awareness"| AWARE["AwarenessAgent"]
    PHISH -->|"stdio MCP"| MCP["FastMCP Server\n(backend/mcp_server/server.py)"]
    URLA -->|"stdio MCP"| MCP
    AWARE -->|"stdio MCP"| MCP
    AUTH <--> UJSON[("backend/data/users.json")]
    COORD <--> MJSON[("backend/data/user_memory.json")]
```

### Important Technical Notes
- **Data Storage:** Uses local JSON flat files (`backend/data/users.json` and `backend/data/user_memory.json`). There is no SQL/relational database server.
- **Google ADK & Gemini Mode:** All five agents instantiate `google.adk.Agent` metadata definitions (`self.agent_def`). Runtime orchestration executes in Python; when `GOOGLE_API_KEY` in `.env` is unset or a placeholder (`your_gemini_api_key_here`), all agents and simulator endpoints run in deterministic offline mode using real local `FastMCP` stdio tools and local rule/catalog logic. Supplying a valid Gemini API key enables optional `gemini-2.0-flash` calls.

---

## 3. Repository Structure

```text
CyberShield-AI/
├── backend/
│   ├── agents/
│   │   ├── coordinator_agent.py   # Guardrails, memory lookup, HITL gate, sequential routing
│   │   ├── phishing_agent.py      # Message scanner (FastMCP threat_pattern_analyzer)
│   │   ├── url_agent.py           # Passive URL auditor (FastMCP url_reputation_checker)
│   │   ├── awareness_agent.py     # 26-topic educator & quiz generator (FastMCP security_knowledge_search)
│   │   └── report_agent.py        # Sanitized Markdown audit report compiler
│   ├── data/
│   │   ├── users.json             # Local JSON user accounts & auth state
│   │   └── user_memory.json       # Local JSON threat_history, learning_history, preferences
│   ├── mcp_server/
│   │   └── server.py              # FastMCP stdio server exposing 3 security tools
│   ├── memory/
│   │   └── memory_manager.py      # JSON persistence & cosine/Jaccard similarity matcher
│   ├── security/
│   │   ├── auth_manager.py        # PBKDF2 hashing, HS256 JWT, lockout, logout revocation
│   │   └── security_manager.py    # Prompt injection block, 6-type PII redaction, output guard
│   ├── models.py                  # Shared Pydantic schemas
│   └── app.py                     # FastAPI REST API, SPA routes, simulator, static host
├── frontend/
│   ├── index.html                 # Landing page, Access Gate, 6-panel workspace, modals
│   ├── login.html                 # Standalone sign-in page
│   ├── style.css                  # Responsive CSS & 3 dark themes
│   └── app.js                     # Client-side controller & API bindings
├── tests/                         # 9 unittest files (40 automated test cases)
├── requirements.txt               # Pinned dependencies (mcp<2.0.0, PyJWT, FastAPI, etc.)
├── Dockerfile                     # Container build definition
└── .env.example                   # Configuration template
```

---

## 4. Local Setup & Running the Application

### Prerequisites
- Python 3.12 (recommended; Python 3.10+ supported)

### Steps
1. **Install dependencies:**
   ```powershell
   pip install -r requirements.txt
   ```
2. **Configure environment (`.env`):**
   Copy `.env.example` to `.env`. Leave the placeholder key to run in offline FastMCP + heuristic mode, or insert a valid `GOOGLE_API_KEY` to enable optional `gemini-2.0-flash` calls.
3. **Start the server:**
   ```powershell
   $env:PYTHONPATH="."
   python backend/app.py
   ```
4. **Open in browser:**
   - Web Application: `http://localhost:8000`
   - Interactive OpenAPI Docs (Swagger UI): `http://localhost:8000/docs`

---

## 5. Automated Testing

Run the full 9-file `unittest` suite (40 test cases):
```powershell
$env:PYTHONPATH="."
python -m unittest discover -s tests -v
```

Latest verified run (offline Gemini fallback mode with real local `FastMCP` stdio calls and isolated temporary JSON test files):
- **40 tests executed, 40 passed, 0 failed, 0 errors** across `test_agents.py`, `test_auth.py`, `test_backend_foundation.py`, `test_evaluation.py`, `test_full_system.py`, `test_mcp_server.py`, `test_security.py`, `test_upgrades.py`, and `test_url_agent.py`.

---

## 6. REST API Endpoints (`backend/app.py`)

- **Authentication:** `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`, `POST /api/auth/forgot-password`, `POST /api/auth/reset-password`, `POST /api/auth/theme`
- **Scanning & Memory:** `POST /api/scan`, `GET /api/history`, `POST /api/preference`, `POST /api/learning`, `GET /api/learning`
- **Simulator & Reports:** `GET /api/simulator/scenario`, `POST /api/simulator/grade`, `POST /api/report/generate`
- **SPA Routes:** `GET /login`, `/signup`, `/dashboard`, `/settings`, `/scam-simulator`, `/threat-intel`
