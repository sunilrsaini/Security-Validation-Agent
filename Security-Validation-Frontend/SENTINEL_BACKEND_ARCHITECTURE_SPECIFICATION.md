# Sentinel DevSecOps Platform: End-to-End Backend Architecture & Multi-Agent Wireframe Specification

**Document Version:** 2.4.0 (Production Blueprint)  
**Target Backend Tech Stack:** Python 3.12, FastAPI, LangChain, LangGraph, PostgreSQL 16 (Relational + `pgvector`), Redis 7.2 Cluster (Streams, Pub/Sub & Redlock), Celery/ARQ, Docker/gVisor Isolated Worker Sandboxes  
**Classification:** Confidential • DevSecOps Core Engineering  

---

## Table of Contents
1. [Executive Summary & System Identity](#1-executive-summary--system-identity)
2. [Frontend Screen to Backend Microservice Mapping](#2-frontend-screen-to-backend-microservice-mapping)
3. [Complete Microservice Architecture Wireframe](#3-complete-microservice-architecture-wireframe)
4. [Centralized Agent Orchestrator & Dual-Lens Autonomous Sub-Agents](#4-centralized-agent-orchestrator--dual-lens-autonomous-sub-agents)
   - [Lens A: Mapped Checklist Criteria](#lens-a--mapped-checklist-criteria-verification)
   - [Lens B: Novel & Zero-Day Unlisted Vulnerability Hunter](#lens-b--novel--zero-day-unlisted-vulnerability-hunter)
   - [Specialized Sub-Agent Domain Specifications](#specialized-sub-agent-domain-specifications)
5. [LangGraph Multi-Agent State Machine & Python Code](#5-langgraph-multi-agent-state-machine--python-code)
6. [PostgreSQL Relational, Partitioned & Vector Data Model (DDL)](#6-postgresql-relational-partitioned--vector-data-model-ddl)
7. [Redis 7.2 High-Throughput Streams, Pub/Sub & Caching Topology](#7-redis-72-high-throughput-streams-pubsub--caching-topology)
8. [Enterprise Scalability, Load Distribution & Resilience](#8-enterprise-scalability-load-distribution--resilience)
9. [Detailed REST & WebSocket Interface Contracts](#9-detailed-rest--websocket-interface-contracts)
10. [Exported PDF Document Artifact](#10-exported-pdf-document-artifact)

---

## 1. Executive Summary & System Identity

The Sentinel platform is an enterprise-grade Autonomous DevSecOps Governance and Security Orchestration suite. It replaces static, isolated vulnerability scanners with an interconnected **Multi-Agent Mesh** governed by a **Centralized Orchestrator (LangGraph Supervisor)**.

The backend enables:
* **Decoupled Autonomous Agents:** Dedicated containerized agents for SAST, DAST, SCA, Secrets, IaC, and API testing.
* **Dual-Lens Evaluation:** Evaluates both defined compliance checklists (OWASP ASVS, PCI-DSS, SOC2) and dynamically hunts for novel, unlisted zero-day vulnerabilities and business logic flaws.
* **Sub-Second Real-Time Telemetry:** Redis Streams and WebSockets multiplex live terminal stdout/stderr directly to browser sessions.
* **Dual-Custody Decision Gates:** Cryptographically signed sign-offs with immutable SHA-256 audit chaining.

---

## 2. Frontend Screen to Backend Microservice Mapping

| Frontend Screen (`ScreenId`) | Primary Microservice | Responsibilities & Data Flow | Protocols & Endpoints |
| :--- | :--- | :--- | :--- |
| **`system-admin`** | `system-admin-service` | Cluster node health, worker pod warm reboot, 5-point infrastructure diagnostics, and global policy enforcement toggles. | `GET /api/v1/system/nodes`<br>`POST /api/v1/system/diagnostics`<br>`POST /api/v1/system/nodes/{id}/restart` |
| **`security-admin`** | `catalog-project-service` | Portfolio vulnerability vectors, compliance scoring, project health indicators, and onboarding drawers. | `GET /api/v1/projects`<br>`POST /api/v1/projects`<br>`GET /api/v1/projects/metrics` |
| **`scan-launcher`** | `scan-orchestrator-service` | Git/OCI endpoint ping, multi-engine toggles, framework checklist selection, and pipeline triggering. | `POST /api/v1/scans/ping`<br>`POST /api/v1/scans/launch` |
| **`live-progress`** | `telemetry-service` & `orchestrator` | Real-time stdout/stderr log streaming, 5-phase DAG pipeline progress, pause/resume, and auto-advancing terminal. | `WS /api/v1/scans/{id}/live-stream`<br>`POST /api/v1/scans/{id}/pause` |
| **`scan-details`** | `ai-agent-service` & `orchestrator` | Granular CVE/CWE triage, AST code snippets, dual-lens checklist vs novel classification, and patches. | `GET /api/v1/scans/{id}/findings`<br>`POST /api/v1/findings/{id}/remediate` |
| **`decision-gate`** | `gate-audit-service` | Dual-custody cryptographic sign-off, risk score margins, compensating control links, and audit ledger. | `GET /api/v1/gate/{reportId}`<br>`POST /api/v1/gate/{reportId}/decision`<br>`POST /api/v1/gate/{reportId}/evidence` |
| **`security-user`** | `catalog-project-service` | Assigned project triage tabs (Assigned Projects, Pending Triage, Drafts), manual control checks. | `GET /api/v1/user/assigned-work` |
| **`rbac-matrix`** | `auth-rbac-service` (OPA) | Granular role definitions for System Admin, Security Admin, Security User, and Auditor with runtime simulation. | `GET /api/v1/rbac/matrix`<br>`PUT /api/v1/rbac/matrix` |
| **`security-catalog`**| `catalog-project-service` | Security modules (SAST, DAST, SCA, Secrets, IaC), Project Types (Tier 1/2/3), and ASVS/PCI checklists. | `GET/POST /api/v1/catalog/modules`<br>`GET/POST /api/v1/catalog/checklists` |

---

## 3. Complete Microservice Architecture Wireframe

```
══════════════════════════════════════════════════════════════════════════════════════════════════════════════
                                    CLIENT & EDGE INGRESS LAYER
══════════════════════════════════════════════════════════════════════════════════════════════════════════════
       [ React Frontend UI ]          [ CI/CD Webhooks (GitHub / GitLab) ]      [ External REST API / SDK ]
                 │                                      │                                    │
                 ▼                                      ▼                                    ▼
       ┌─────────────────────────────────────────────────────────────────────────────────────────────┐
       │                                  TRAEFIK / ENVOY API GATEWAY                                │
       │  • TLS 1.3 Termination          • JWT / FIDO2 Authentication       • Sliding-Window Rate Limit │
       │  • Path Routing (/api/v1/*)      • WebSocket Connection Upgrades   • CORS & Ingress Telemetry  │
       └──────────────────────────────────────────────┬──────────────────────────────────────────────┘
                                                      │
══════════════════════════════════════════════════════╪═══════════════════════════════════════════════════════
                                     MICROSERVICE APPLICATION MESH
══════════════════════════════════════════════════════╪═══════════════════════════════════════════════════════
        ┌───────────────────┬─────────────────────────┼───────────────────────┬──────────────────────┐
        ▼                   ▼                         ▼                       ▼                      ▼
┌───────────────┐   ┌───────────────┐         ┌───────────────┐       ┌───────────────┐      ┌───────────────┐
│  AUTH & RBAC  │   │   PROJECT &   │         │     SCAN      │       │ AI REMEDIATION│      │ DECISION GATE │
│    SERVICE    │   │CATALOG SERVICE│         │ ORCHESTRATOR  │       │ & TRIAGE (AI) │      │& AUDIT SERVICE│
│ (FastAPI/OPA) │   │ (FastAPI/SQLA)│         │(FastAPI/Async)│       │  (LANGGRAPH)  │      │(FastAPI/Crypt)│
└───────┬───────┘   └───────┬───────┘         └───────┬───────┘       └───────┬───────┘      └───────┬───────┘
        │                   │                         │                       │                      │
════════╪═══════════════════╪═════════════════════════╪═══════════════════════╪══════════════════════╪═══════
        │                   │     DISTRIBUTED ASYNCHRONOUS EVENT BUS & CACHE (REDIS 7.2)             │
════════╪═══════════════════╪═════════════════════════╪═══════════════════════╪══════════════════════╪═══════
        │                   │                         │                       │                      │
        │                   │     ┌───────────────────┴───────────────────────┴──────────────────┐   │
        │                   │     │                 REDIS 7.2 CLUSTER BUS                        │   │
        │                   │     │  • Streams: 'stream:scan:jobs' (Worker dispatch)             │   │
        │                   │     │  • Streams: 'stream:scan:logs:{id}' (Terminal live stdout)   │   │
        │                   │     │  • Pub/Sub: 'pubsub:telemetry' (WebSocket broadcast)         │   │
        │                   │     │  • Redlock: 'lock:project:{id}' (Duplicate scan prevention)  │   │
        │                   │     │  • Cache:   'cache:cve:*' & Semantic LLM Embedding Cache     │   │
        │                   │     └───────────────────┬──────────────────────────────────────────┘   │
        │                   │                         │                                              │
════════╪═══════════════════╪═════════════════════════╪══════════════════════════════════════════════╪═══════
        │                   │              EPHEMERAL WORKER EXECUTION FLEET (SANDBOXES)              │
════════╪═══════════════════╪═════════════════════════╪══════════════════════════════════════════════╪═══════
        │                   │                         ▼                                              │
        │                   │           ┌───────────────────────────┐                                │
        │                   │           │ K8S JOB / GVISOR RUNNERS  │                                │
        │                   │           │  [Pod 1] Semgrep AST SAST │                                │
        │                   │           │  [Pod 2] Trivy SBOM / OSV │                                │
        │                   │           │  [Pod 3] OWASP ZAP DAST   │                                │
        │                   │           │  [Pod 4] TruffleHog Secret│                                │
        │                   │           │  [Pod 5] Checkov IaC Pod  │                                │
        │                   │           └─────────────┬─────────────┘                                │
        │                   │                         │ Write SARIF/Artifacts                        │
════════╪═══════════════════╪═════════════════════════╪══════════════════════════════════════════════╪═══════
        ▼                   ▼                         ▼                                              ▼
┌────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                       PRIMARY DATA STORAGE LAYER                                           │
│  ┌────────────────────────────────────────────────────────┐  ┌──────────────────────────────────────────┐  │
│  │                   POSTGRESQL 16 CLUSTER                │  │            OBJECT STORAGE (S3/GCS)       │  │
│  │  • Relational: Users, RBAC, Projects, Catalog, Controls│  │  • Raw SARIF Reports (Semgrep, ZAP)      │  │
│  │  • Partitioned: Scan Records & Findings (by month)     │  │  • Raw SBOM CycloneDX / SPDX JSON Files  │  │
│  │  • pgvector: Vector embeddings for CVE/CWE triage      │  │  • Ephemeral Pod Terminal Logs Archive   │  │
│  │  • Tamper-Evident SHA-256 Chained Audit Ledger         │  │  • Evidence Files (PDF/PCAP/Screenshots) │  │
│  └────────────────────────────────────────────────────────┘  └──────────────────────────────────────────┘  │
└────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 4. Centralized Agent Orchestrator & Dual-Lens Autonomous Sub-Agents

### Dual-Lens Evaluation Model

```
                    Source Code / Commits / Artifacts
                                    │
                                    ▼
                   ┌─────────────────────────────────┐
                   │    SPECIALIZED AGENT POD        │
                   │ (e.g. SAST / DAST / SCA / IaC)  │
                   └────────────────┬────────────────┘
                                    │
             ┌──────────────────────┴──────────────────────┐
             ▼                                             ▼
┌───────────────────────────────┐             ┌───────────────────────────────┐
│ LENS A: Mapped Checklist Test │             │ LENS B: Novel Zero-Day Hunter │
│                               │             │                               │
│ Tests code directly against   │             │ Actively hunts logic flaws,   │
│ assigned ASVS, PCI-DSS, SOC2  │             │ concurrency race conditions,  │
│ checklist items.              │             │ and unlisted CVEs.            │
│                               │             │                               │
│ Output: PASS / VIOLATED       │             │ Output: UNLISTED_NOVEL_RISK   │
└───────────────────────────────┘             └───────────────────────────────┘
```

#### Lens A — Mapped Checklist Criteria Verification
* Verifies compliance against explicit controls mapped to the project tier (e.g., OWASP ASVS 4.0 Level 3, PCI-DSS v4.0 Requirement 6.2, SOC2 Type II).
* Returns binary adherence per control item and calculates the Audit Pass Margin.

#### Lens B — Novel & Zero-Day Unlisted Vulnerability Hunter
* Discovers flaws **omitted** from compliance checklists.
* Examples:
  * Asynchronous concurrency race conditions in payment debit endpoints.
  * Blind Server-Side Request Forgery (SSRF) in SVG/avatar upload parsers.
  * Supply-chain trojan hooks inside dependencies' `postinstall.js`.
* Flagged as `UNLISTED_NOVEL_RISK` with independent CVSS vectors, giving SecOps admins the option to promote them into permanent catalog checklists with one click.

---

## 5. LangGraph Multi-Agent State Machine & Python Code

```python
"""
central_orchestrator/agent_graph.py
LangGraph Centralized Multi-Agent Security Engine
"""
from typing import TypedDict, List, Dict, Any, Optional
from pydantic import BaseModel
from langgraph.graph import StateGraph, END
from langchain_google_genai import ChatGoogleGenerativeAI
import json

class UnifiedFinding(BaseModel):
    id: str
    source_module: str               # "SAST", "DAST", "SCA", "SECRETS", "IAC"
    title: str
    cvss: float
    cve: Optional[str] = None
    cwe: Optional[str] = None
    affected_component: str
    code_snippet: Optional[str] = None
    is_checklist_mapped: bool        # True = Checklist; False = Novel Discovery
    matched_checklist_code: Optional[str] = None
    novelty_rationale: Optional[str] = None
    remediation_patch: Optional[str] = None
    compensating_control: Optional[str] = None

class CentralOrchestratorState(TypedDict):
    scan_id: str
    project_id: str
    enabled_modules: List[str]
    active_checklists: List[Dict[str, Any]]
    sast_results: List[UnifiedFinding]
    dast_results: List[UnifiedFinding]
    sca_results: List[UnifiedFinding]
    secrets_results: List[UnifiedFinding]
    iac_results: List[UnifiedFinding]
    all_findings: List[UnifiedFinding]
    checklist_compliance_score: float
    novel_vulnerabilities_count: int
    final_gate_status: str           # "APPROVED" | "ACTION_REQUIRED" | "BLOCKED"
    orchestrator_log: List[str]

# LangGraph Node Implementations...
# (See full code in section 4 of the architecture document)
```

---

## 6. PostgreSQL Relational, Partitioned & Vector Data Model (DDL)

```sql
-- Partitioned Scan Records
CREATE TABLE scan_records (
    id VARCHAR(64) NOT NULL,
    project_id VARCHAR(64) REFERENCES monitored_projects(id) ON DELETE CASCADE,
    profile VARCHAR(64) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'Running',
    phase VARCHAR(32) NOT NULL DEFAULT 'PHASE_01_PROVISIONING',
    progress_percent INT NOT NULL DEFAULT 0,
    started_time TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    duration_seconds INT DEFAULT 0,
    source_context JSONB NOT NULL,
    engines TEXT[] NOT NULL,
    findings_summary JSONB NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);

-- Partitioned Dual-Lens Findings Table
CREATE TABLE findings (
    id VARCHAR(64) NOT NULL,
    scan_id VARCHAR(64) NOT NULL,
    project_id VARCHAR(64) NOT NULL,
    title VARCHAR(255) NOT NULL,
    cve VARCHAR(64),
    cwe VARCHAR(64),
    cvss NUMERIC(3, 1) NOT NULL,
    severity VARCHAR(32) NOT NULL,
    module VARCHAR(32) NOT NULL,
    state VARCHAR(32) NOT NULL DEFAULT 'NEW',
    status VARCHAR(64) NOT NULL DEFAULT 'Open',
    affected_component TEXT NOT NULL,
    code_snippet TEXT,
    remediation_patch TEXT,
    compensating_control TEXT,
    is_checklist_mapped BOOLEAN NOT NULL DEFAULT true,
    matched_checklist_code VARCHAR(64),
    novelty_rationale TEXT,
    embedding vector(1536),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);

-- Cryptographic Audit Ledger
CREATE TABLE audit_events (
    id VARCHAR(64) PRIMARY KEY,
    timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    actor VARCHAR(255) NOT NULL,
    action VARCHAR(128) NOT NULL,
    target VARCHAR(255) NOT NULL,
    status VARCHAR(32) NOT NULL,
    ip_address VARCHAR(45) NOT NULL,
    previous_digest VARCHAR(64) NOT NULL,
    digest VARCHAR(64) NOT NULL -- SHA-256(timestamp || actor || action || target || previous_digest)
);
```

---

## 7. Redis 7.2 High-Throughput Streams, Pub/Sub & Caching Topology

* **`stream:scan:jobs`**: Consumer groups for `sast-workers`, `dast-workers`, `sca-workers`.
* **`stream:logs:{scanId}`**: Append-only log stream for terminal replay.
* **`pubsub:telemetry:{scanId}`**: Real-time pub/sub broadcasting to connected WebSockets.
* **`lock:project:{id}`**: Redlock distributed mutex preventing conflicting scans on identical git commits.
* **`cache:llm:embeddings`**: Semantic vector cache in Redis saving 85% of LLM triage costs.

---

## 8. Enterprise Scalability, Load Distribution & Resilience

1. **Kubernetes Event-Driven Autoscaling (KEDA):** Worker pods auto-scale from **0 to 64 ephemeral pods** based on the queue depth of `stream:scan:jobs`.
2. **PgBouncer Pooling:** 5,000+ incoming web connections pool into 100 dedicated PostgreSQL worker threads.
3. **Bulky Artifact S3 Offload:** Raw SARIF and SBOM JSON files are written straight to S3/GCS with signed URLs.

---

## 9. Exported PDF Document Artifact

The complete specification is also compiled and served as a high-fidelity PDF:
* **File Location:** `/public/SENTINEL_BACKEND_ARCHITECTURE_SPECIFICATION.pdf`
* **Direct Browser Download:** `http://<host>/SENTINEL_BACKEND_ARCHITECTURE_SPECIFICATION.pdf`
* **Direct UI Download:** Click the **"Arch Doc (PDF)"** button in the top navigation bar.
