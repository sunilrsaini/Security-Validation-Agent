# Sentinel Security Validation Agent (SVA)

An enterprise-grade, multi-channel **Security Validation Platform** designed for shift-left developer protection, automated CI/CD gatekeeping, and cryptographic compliance attestation.

Built with **FastAPI**, **LangGraph**, **PostgreSQL**, **React 19**, **TypeScript**, and **Orange Boosted 5.3** design standards.

---

## 🏗️ Master System Architecture

![Master System Architecture Diagram 1](./Master%20System%20Architecture%20Diagram%201.png)

### Architecture Overview (6-Tier Design)

| Tier | Component | Responsibility |
|------|-----------|----------------|
| **Tier 1** | **SDLC Ingestion Vectors & User Surfaces** | Multi-channel intake via Developer Workstation (**FastMCP Server** for Cursor / VS Code / JetBrains), **GitLab CI/CD Runner** (`sentinel_ci_gate.py` with exit codes `0`/`1`/`2`), and **Sentinel Web Application** (React 19 + Boosted 5.3 Operator Portal). |
| **Tier 2** | **Edge Ingress & Provenance Gateway** | Kubernetes NGINX Ingress Controller (TLS termination & host routing) + FastAPI Ingestion & Anti-Spoofing Gateway validating bearer tokens, scopes, and machine-vs-human provenance. |
| **Tier 3** | **High-Performance Scaling & Broker Tier** | Redis in-memory cache (`< 5ms` dashboard stats & catalog hydration) and queue isolator with concurrency semaphores across 3 priority queues: `queue_ide_fast` (`< 2s`), `queue_ci_pipeline` (`< 15s`), and `queue_heavy_audit` (deep scans). |
| **Tier 4** | **Application Core & Orchestration** | FastAPI modular monolith housing IAM & Role Governance (RBAC), Project Portfolio Service, Git Clone & Workspace Service, Differential Git-Diff Engine, and the **Pre-Scan Guard** (Orange Baseline v4.2 §7.3 PHP prohibition check that aborts & locks prohibited stacks with `HTTP 403`). |
| **Tier 5** | **LangGraph Multi-Engine Scanner Workflow** | Preflight coverage ledger, parallel rule-based analysis workers (**Semgrep**, **Trivy**, **TruffleHog**, **OWASP ZAP**, **Checkov**, **Sentinel Prompt Shield**, **Schemathesis**, **Microsoft Presidio**), finding aggregation & deduplication (CWE/CVSS), PoC verification heuristics, and Delta Gate & Attestation Generator. |
| **Tier 6** | **Persistence & Cryptographic Ledger** | PgBouncer transaction pooler fronting a PostgreSQL 16 Enterprise Cluster storing `projects`, `scans`, `findings`, `security_reports` (SHA-256 digest & PDF), and `system_audit_events`, with real-time SSE, CLI, and MCP feedback loopbacks. |

---

## ✨ Key Features

- **Multi-Channel Security Validation**: Seamless ingestion across **Web UI**, **CI/CD Pipelines**, and **IDE MCP** with tri-stream channel attribution.
- **Formal Decision Gate**: Structured approval workflows (*Approve Deployment*, *Risk Exception Override*, *Request Changes*, *Reject & Block*) backed by cryptographic audit trails.
- **RBAC & Role Governance**: Granular role-based dashboards (`SecurityAdminDashboard`, `SecurityUserDashboard`, `SystemAdminDashboard`) with an interactive RBAC matrix and strict role-switching governance.
- **Pre-Scan Guard (PHP Policy Hard Block)**: Automatically detects prohibited stacks (`.php`, `composer.json`) before launching heavy scans, logs the audit event, and enforces `HTTP 403` / exit code `2`.
- **Automated Reporting & Compliance**: Generates downloadable SHA-256-sealed PDF attestation reports, tracks live report evaluation dispatch, and maintains compliance audit logs.
- **Score Recovery Simulator & Remediation**: Transparent security score calculation, vulnerability trend analytics, and developer remediation enablement.
- **PgBouncer Ready**: Built-in support for PostgreSQL transaction pooling via `DATABASE_USE_PGBOUNCER=true`.

---

## 📁 Repository Structure

```text
Security-Validation-Agent-application/
├── Security-Validation-Backend/     # FastAPI + SQLAlchemy (Async) + LangGraph backend
│   ├── migrations/                  # Alembic migrations & SQL rule seeds
│   ├── scripts/                     # Catalog & attack-pack seeding utilities
│   ├── src/
│   │   ├── ai_engine/               # LangGraph multi-engine scanner orchestration
│   │   ├── api/                     # FastAPI routes & gateways
│   │   ├── core/                    # Security, RBAC, and core utilities
│   │   ├── models/                  # SQLAlchemy ORM models
│   │   ├── schemas/                 # Pydantic request/response schemas
│   │   ├── services/                # Business logic, git clone, reporting, auditing
│   │   ├── config.py                # Pydantic settings
│   │   ├── database.py              # Async DB engine & PgBouncer configuration
│   │   └── main.py                  # FastAPI application entrypoint
│   ├── tests/                       # Pytest suite (AST scanner, delta gate, PoC verifier, pipeline)
│   ├── Dockerfile
│   ├── .gitlab-ci.yml
│   └── pyproject.toml               # Poetry dependencies
│
├── Security-Validation-Frontend/    # React 19 + Vite + TypeScript + Tailwind frontend
│   ├── public/                      # Static assets & Sentinel logo
│   ├── scripts/                     # PDF generation helper
│   ├── src/
│   │   ├── components/              # Shared UI components, modals, drawers, navigation
│   │   │   └── screens/             # Dashboards, ScanLauncher, DecisionGate, ReportCenter, etc.
│   │   ├── hooks/                   # Custom React hooks (e.g., useIdleTimeout)
│   │   ├── schemas/                 # Zod validation schemas
│   │   ├── services/                # API & WebSocket client services
│   │   ├── types/                   # TypeScript interfaces
│   │   └── utils/                   # Permission & helper utilities
│   ├── Dockerfile
│   ├── nginx.conf
│   ├── .gitlab-ci.yml
│   └── package.json
│
├── DEMO/                            # Demo scenarios, playbooks, blueprints & presentation deck
├── DOCS/                            # Executive summary, implementation guide & architecture docs
├── Master System Architecture Diagram 1.png
└── README.md
```

---

## 🛠️ Tech Stack

### Backend (`Security-Validation-Backend`)
- **Framework**: FastAPI (`^0.115.0`) + Uvicorn
- **Language**: Python `3.11+`
- **Database**: PostgreSQL 16 (Async SQLAlchemy `2.0` + `asyncpg`) + Alembic + PgBouncer
- **AI / Agent Orchestration**: LangChain (`^0.3.0`) & LangGraph (`^0.2.20`)
- **Auth & Security**: `python-jose` (JWT), `passlib[bcrypt]`
- **Reporting**: ReportLab & `svglib`
- **Testing & Tooling**: Poetry, Pytest, `pytest-asyncio`, `httpx`, Black

### Frontend (`Security-Validation-Frontend`)
- **Framework**: React `19` + Vite `8` + TypeScript
- **Styling**: Tailwind CSS `4` (Orange Boosted 5.3 design tokens)
- **Visualization & Motion**: Recharts, Lucide React, Motion
- **Validation & Docs**: Zod, PDFKit
- **Deployment**: Docker + Nginx

---

## 🚀 Getting Started

### Prerequisites
- **Python 3.11+** & **Poetry**
- **Node.js 18+** & **npm**
- **PostgreSQL 16** (or Docker Desktop)

### 1. Backend Setup

```bash
cd Security-Validation-Backend

# Install dependencies
poetry install

# Configure environment variables (DATABASE_URL, secrets, etc.)
# Set DATABASE_USE_PGBOUNCER=true if connecting through PgBouncer

# Start database via Docker (if docker-compose.yml is configured)
docker-compose up -d

# Run the FastAPI development server
poetry run uvicorn src.main:app --reload
```

To run backend tests:
```bash
poetry run pytest
```

### 2. Frontend Setup

```bash
cd Security-Validation-Frontend

# Install dependencies
npm install

# Copy example env and configure API URL / GEMINI_API_KEY
cp .env.example .env.local

# Start the Vite dev server (http://localhost:3000)
npm run dev
```

To type-check and build for production:
```bash
npm run lint
npm run build
```

---

## 📚 Additional Documentation

- **Demo Hub & Scenario Playbooks**: [DEMO/README.md](./DEMO/README.md)
- **Documentation Package Index**: [DOCS/00_START_HERE.md](./DOCS/00_START_HERE.md)
- **Backend Architecture & PgBouncer Guide**: [Security-Validation-Backend/README.md](./Security-Validation-Backend/README.md)
- **Frontend Setup Guide**: [Security-Validation-Frontend/README.md](./Security-Validation-Frontend/README.md)

---

## 📄 License & Attribution

Internal enterprise security validation platform — Sentinel AI Team.
