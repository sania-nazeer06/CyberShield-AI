# Software Design Document (SDD) — CyberShield AI (v1.1.0)

**Project Title:** CyberShield AI — Multi-Agent Cybersecurity Analysis & Awareness Platform  
**Version:** `1.1.0`  
**Last Verified Against Codebase:** `2026-11-22`  

---

## 1. Introduction

### 1.1 Purpose
This Software Design Document (SDD) documents the verified architecture, module responsibilities, data schemas, security controls, and execution workflows actually implemented in **CyberShield AI (v1.1.0)**.

### 1.2 Scope
This document covers:
1. **Frontend Interface (`frontend/`):** Vanilla HTML5, CSS3, and ES6 JavaScript implementing the public overview, two-card Workspace Access Gate, six-panel workspace (`Dashboard`, `Learning Center`, `Scam Simulator`, `Threat Intel`, `System Theme`, `My Profile`), HITL confirmation modal, authentication modal, and standalone login page.
2. **Backend Web Application (`backend/app.py`, `backend/models.py`):** FastAPI ASGI application exposing 15 REST endpoints, 6 SPA routes, Pydantic data models, and Scam Simulator handlers.
3. **Five-Agent Core (`backend/agents/`):** `CoordinatorAgent`, `PhishingAgent`, `URLAgent`, `AwarenessAgent`, and `ReportAgent`.
4. **Local MCP Tool Server (`backend/mcp_server/server.py`):** `FastMCP` server communicating over `stdio` and exposing 3 cybersecurity tools.
5. **Security & Authentication (`backend/security/`):** `SecurityManager` guardrails and `AuthManager` PBKDF2/JWT authentication.
6. **Local JSON Persistence (`backend/memory/memory_manager.py`, `backend/data/`):** Flat-file JSON persistence in `users.json` and `user_memory.json`.

---

## 2. System Architecture

CyberShield AI is structured as a local single-node web server (`FastAPI` + `Uvicorn`) communicating with a local `FastMCP` Python subprocess over `stdio` pipes and reading/writing two local JSON flat files.

```mermaid
flowchart TB
    Browser["Browser Client\n(frontend/index.html, login.html, app.js, style.css)"] -->|"HTTP JSON + Optional Bearer JWT"| API["FastAPI Application\n(backend/app.py)"]
    API --> AUTH["AuthManager\n(backend/security/auth_manager.py)"]
    API --> COORD["CoordinatorAgent\n(backend/agents/coordinator_agent.py)"]
    API --> SIM["Scam Simulator Endpoints\n(backend/app.py)"]
    API --> REP["ReportAgent\n(backend/agents/report_agent.py)"]

    COORD --> SEC["SecurityManager\n(backend/security/security_manager.py)"]
    COORD --> MEM["MemoryManager\n(backend/memory/memory_manager.py)"]
    COORD -->|"mode=phishing"| PHISH["PhishingAgent"]
    COORD -->|"mode=url"| URLA["URLAgent"]
    COORD -->|"mode=awareness"| AWARE["AwarenessAgent"]

    PHISH -->|"stdio MCP"| MCP["FastMCP Server\n(backend/mcp_server/server.py)"]
    URLA -->|"stdio MCP"| MCP
    AWARE -->|"stdio MCP"| MCP

    AUTH <--> UJSON[("backend/data/users.json")]
    MEM <--> MJSON[("backend/data/user_memory.json")]
```

### Architectural Characteristics
- **Sequential Single-Branch Routing:** Each `POST /api/scan` call invokes `CoordinatorAgent.process_request()`, which executes input guardrails, memory lookup, and **one** specialist agent (`PhishingAgent`, `URLAgent`, or `AwarenessAgent`). Agents do not run in parallel.
- **Google ADK Metadata:** Each of the five agents instantiates a `google.adk.Agent` object (`self.agent_def`) holding `name`, `model`, `description`, and `instruction`. Runtime control flow is implemented directly in Python classes.
- **Offline-First Execution with Optional Gemini Integration:** When `GOOGLE_API_KEY` is missing or holds a placeholder in `.env`, all agents and simulator endpoints run offline using local `FastMCP` stdio tools, deterministic heuristics, and static catalogs. When a valid API key is supplied, `google-genai` calls `gemini-2.0-flash` (and `text-embedding-004` for memory embeddings), with automatic offline fallback on API error.

---

## 3. Component Design

### 3.1 Five Specialized Agents (`backend/agents/`)
1. **CoordinatorAgent (`coordinator_agent.py`):** Orchestrates `SecurityManager.sanitize_input()`, `MemoryManager.find_similar_threat()`, mode/intent selection, HITL confirmation check for `[".xyz", ".zip", ".top", ".click"]` URLs, specialist dispatch, memory logging, and real UTC + elapsed millisecond trace recording.
2. **PhishingAgent (`phishing_agent.py`):** Invokes MCP `threat_pattern_analyzer` over stdio, merges findings with scam-profile rules (`Banking Phishing`, `Fake Job / Internship Scam`, `Package Delivery Smishing`, `Account Credential Phishing`, `HR / Payroll Phishing Lure`, generic risk thresholds, clean HTTPS URL, and benign conversational checks), and runs `SecurityManager.validate_output()`.
3. **URLAgent (`url_agent.py`):** Invokes MCP `url_reputation_checker` over stdio to inspect URL syntax passively (no remote HTTP fetch), maps scores to `URLReputation`, and applies `SecurityManager.validate_output()`.
4. **AwarenessAgent (`awareness_agent.py`):** Invokes MCP `security_knowledge_search` over stdio and maps queries (including space/hyphen-insensitive and alias matching) to the 26-topic `OFFLINE_AWARENESS_CATALOG` to produce `AwarenessEducation` with a 4-option quiz.
5. **ReportAgent (`report_agent.py`):** Sanitizes the analyzed query via `SecurityManager.sanitize_input()`, validates evidence and recommendations via `SecurityManager.validate_output()`, and compiles a structured Markdown audit report with a live UTC timestamp.

### 3.2 Local MCP Server (`backend/mcp_server/server.py`)
Runs `FastMCP("CyberShield-Security-Tools")` over `stdio` and exposes three tools:
- `url_reputation_checker(url: str)`: Base score `10`; adds weighted points for high-risk TLDs (`+35`), brand/leetspeak typosquatting (`+45`), credential alert keywords (`+15` each), subdomain stacking (`+20`), direct IPv4 host (`+40`), URL shorteners (`+25`), `@` obfuscation (`+35`), excessive hyphens (`+15`), and explicit `http://` (`+10`), capped at `100`.
- `threat_pattern_analyzer(message: str)`: Accumulates weighted points for urgency (`+30`), credential harvesting (`+35`), financial/job lures (`+40`), authority impersonation (`+25`), disposable TLD (`+25`) or suspicious external link (`+15`), and off-platform Telegram/WhatsApp lures (`+20`), capped at `100`.
- `security_knowledge_search(threat_type: str)`: Queries 26 indexed cybersecurity topics and returns JSON containing `threat_type`, `explanation`, and `defense_tips`.

### 3.3 Security & Authentication (`backend/security/`)
- **`SecurityManager` (`security_manager.py`):**
  - Blocks 10 prompt-injection regex patterns.
  - Redacts 6 PII/secret categories in order: credit cards, SSNs, passwords, API tokens, emails, phone numbers.
  - Replaces 5 absolute-certainty phrases and filters 3 internal prompt-leak markers on output.
- **`AuthManager` (`auth_manager.py`):**
  - Password hashing: `PBKDF2-HMAC-SHA256`, `100,000` iterations, 16-byte random salt, `secrets.compare_digest()`.
  - Lockout: `5` consecutive failed login attempts trigger a `15`-minute per-account lockout.
  - Sessions: `HS256` JWT tokens (`24`-hour expiration) with `jti` claims; `POST /api/auth/logout` adds `jti` to in-memory `AuthManager._revoked_tokens`.
  - Password Reset: Generates a 1-hour hex `reset_token` saved in `users.json` and returned in the local demo JSON response.

### 3.4 Scam Training Simulator (`backend/app.py`)
- `GET /api/simulator/scenario`: Serves 4 categories (`smishing`, `job_scam`, `credential_harvesting`, `bank_fraud`) from `MOCK_SCENARIOS` (or Gemini when configured).
- `POST /api/simulator/grade`: Uses `_has_unnegated_action()` regex filtering to distinguish negated refusals from unsafe actions, awarding `0` for compromised or off-topic responses, `50–70` for partial defense, and `85–100` for active containment/verification.

---

## 4. Data Persistence Design (Local JSON Flat Files)

CyberShield AI stores all persistent application state in two formatted JSON flat files under `backend/data/`:

### 4.1 `backend/data/users.json`
Dictionary keyed by user UUID:
- `id`, `name`, `email`, `username`, `password_hash`, `role`, `theme_preference`, `account_status`, `created_at`, `last_login`, `failed_login_attempts`, `locked_until`, `reset_token`, `reset_token_expires`.

### 4.2 `backend/data/user_memory.json`
JSON object with three top-level keys:
- `threat_history`: List of `{id, timestamp, query, threat_type, risk_score, embedding, user_id}`.
- `learning_history`: List of `{timestamp, topic, quiz_passed, score, user_id}`.
- `user_preferences`: `{alert_threshold, theme}`.

History queries (`GET /api/history`, `GET /api/learning`, `find_similar_threat`) filter records by `user_id` (authenticated UUID vs. `"guest"`). Similarity matching uses cosine similarity (threshold `0.75`) when live embeddings are available, or Jaccard token overlap (threshold `0.35`) in offline mode.

---

## 5. REST API & SPA Interface Summary (`backend/app.py`)

| Endpoint | Method | Purpose |
| :--- | :---: | :--- |
| `/api/auth/register` | `POST` | Register new user & issue HS256 JWT |
| `/api/auth/login` | `POST` | Authenticate user, enforce lockout & issue JWT |
| `/api/auth/logout` | `POST` | Revoke Bearer JWT `jti` server-side |
| `/api/auth/me` | `GET` | Validate JWT & return profile + session metadata |
| `/api/auth/forgot-password` | `POST` | Generate 1-hour password reset token |
| `/api/auth/reset-password` | `POST` | Verify token & update PBKDF2 password hash |
| `/api/auth/theme` | `POST` | Persist theme preference (`navy`/`crimson`/`emerald`) |
| `/api/scan` | `POST` | Run CoordinatorAgent (`mode`: `phishing`/`url`/`awareness`/`auto`) |
| `/api/history` | `GET` | Return user-scoped `threat_history` |
| `/api/preference` | `POST` | Update preference key/value in `user_memory.json` |
| `/api/learning` | `POST` / `GET` | Save or fetch user-scoped `learning_history` |
| `/api/simulator/scenario` | `GET` | Retrieve scam roleplay scenario |
| `/api/simulator/grade` | `POST` | Grade user's intended security response (`0–100`) |
| `/api/report/generate` | `POST` | Compile sanitized Markdown audit report via `ReportAgent` |
| `/login`, `/signup`, `/dashboard`, `/settings`, `/scam-simulator`, `/threat-intel` | `GET` | Serve `frontend/index.html` (HTTP 200) |

---

## 6. Verification Summary

- **Automated Suite:** `python -m unittest discover -s tests -v` executed **40 tests across 9 files** (`40 passed, 0 failed, 0 errors` in `60.075s`) under offline Gemini mode with real local `FastMCP` stdio calls and isolated temporary JSON test files.
- **Static Frontend Checks:** `node --check frontend/app.js` passed (`exit 0`); DOM-ID audit confirmed `0` missing and `0` duplicate IDs; CSS brace-balance check confirmed `depth=0, extra=0`.
