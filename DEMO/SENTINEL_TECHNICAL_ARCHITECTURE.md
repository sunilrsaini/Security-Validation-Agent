# Sentinel Security Validation (SVA) — Technical Architecture

**Audience:** Engineering, platform, application security, and technical management  
**Purpose:** Describe the application evidenced by the repository, its components, data flows, interfaces, deployment shape, and technical readiness boundaries.

> **Scope and accuracy.** This document describes the code and Kubernetes manifests currently in this workspace. The separate architecture specification and audit-blueprint documents contain proposed or aspirational capabilities. Do not treat those capabilities as deployed unless verified in the target environment. In particular, this repository does not evidence a deployed scanner fleet, a production CI/CD blocking integration, an external LLM-backed verifier, or cryptographically signed/immutable attestations.

## 1. Executive summary

For a diagram-first view of the system, scan sequence, deployment, and finding-to-remediation flow, see [SENTINEL_HIGH_LEVEL_ARCHITECTURE.md](./SENTINEL_HIGH_LEVEL_ARCHITECTURE.md).

Sentinel is a **modular-monolith security validation application** with a React web interface and a Python/FastAPI backend. It onboards software projects, selects repository-based security checks, executes a LangGraph workflow of rule-backed analysis agents, consolidates candidate findings, applies a deterministic verification/gate step, and stores scan and finding records in PostgreSQL. The UI can receive scan progress using Server-Sent Events (SSE).

The business value is a common place to:

- Record project ownership, repository, domain/type, and security configuration.
- Run a repeatable set of source, dependency, secret, configuration, privacy, AI, container, and API-oriented checks.
- See findings with file/line evidence, severity, recommended remediation, and checklist mappings.
- Compare scan results and produce a report/decision for a human security or release process.
- Make security checks a consistent activity in the software delivery lifecycle (SDLC).

Today, the worker implementations chiefly inspect repository text against built-in and database-loaded regular-expression rules. They are **not equivalent to live DAST, a full compiler-grade taint engine, an external advisory service, or a full image scanner**. The technology names in some UI labels, API descriptions, and older specifications should not be presented as proof that those third-party engines are installed or invoked.

## 2. System context and architecture

### 2.1 Context diagram

```mermaid
flowchart LR
    U[Security user / admin / auditor] -->|HTTPS in deployed environment| FE[React web UI]
    FE -->|REST JSON + SSE| ING[NGINX Kubernetes Ingress]
    ING -->|HTTP service routing| API[FastAPI backend]
    API --> SVC[Application services]
    SVC --> DB[(PostgreSQL)]
    SVC -->|Git clone / branch checkout| GIT[GitLab or Git repository]
    SVC --> GRAPH[LangGraph orchestration]
    GRAPH --> PRE[Preflight / coverage ledger]
    GRAPH --> WORKERS[Selected rule-backed analysis workers]
    WORKERS --> AGG[Finding segregation]
    AGG --> VER[PoC/verdict heuristics]
    VER --> GATE[Delta gate and report]
    GATE --> DB
    API -->|SSE events / REST responses| FE
    FE -->|Static assets| WEBING[NGINX frontend container]
    WEBING --> ING
```

The browser does not talk directly to PostgreSQL or GitLab. The backend mediates repository access and scan persistence. The source defines a normal REST scan path and a streaming scan path; the visible live progress screen calls the streaming path.

### 2.2 Deployment topology in the repository

The checked-in manifests describe a non-production Kubernetes namespace (`2r0-livetrust-dev`) with:

| Component | Evidence in manifests | Notes |
|---|---|---|
| Frontend | React build served by NGINX; one Kubernetes deployment replica | Ingress host is `sentinal.sva.caas-cnp-apps-np.com.intraorange` (spelling as in manifest); TLS secret is declared. |
| Backend | FastAPI/Uvicorn container; one deployment replica, port 8080 | Backend ingress host is `api.sva.caas-cnp-apps-np.com.intraorange`; TLS secret is declared. |
| PostgreSQL | Percona PostgreSQL Operator cluster configuration, PostgreSQL 16, one configured instance replica | A weekly full-backup schedule and PVC-backed storage are declared. Validate the actual cluster/operator and backup health in the target environment. |
| Persistent storage | Backend PVC mounted at `/code/data`; repository workspaces are configured separately in application settings | The default workspace location and mounted path do not visibly match; confirm the runtime path and persistence/cleanup policy. |
| Edge | NGINX Ingress and cert-manager issuer annotations | TLS is declared at ingress. This alone does not establish end-to-end TLS to the pod, WAF coverage, or identity enforcement. |

The backend and frontend are deployed as separate containers, but the backend code itself is a **single FastAPI application**, not the microservice mesh shown in the older architecture specification. The repository does not show Redis, Celery/ARQ, gVisor worker pods, a service mesh, or a separate scanner cluster.

### 2.3 Runtime components

#### Frontend

- React 19 + TypeScript with Vite build tooling.
- NGINX serves the compiled static application in the production container.
- `src/services/api.ts` centralizes JSON requests, attaches the browser-stored bearer token when present, applies request timeouts, and dispatches a session-expired event on HTTP 401.
- `src/services/scanService.ts` supports streaming and synchronous scan requests, scan history/details, findings, report data, annotations, and remediation suggestions.
- Main user surfaces include project onboarding/portfolio, scan launcher, live progress, scan history/details, compliance/catalog, report center, decision gate, audit logs, user management, and RBAC matrix.

#### Backend

- Python 3.11+ per `pyproject.toml`; the Dockerfile uses Python 3.12.
- FastAPI + Uvicorn, Pydantic v2, SQLAlchemy async, asyncpg, PostgreSQL.
- LangGraph `StateGraph` connects preflight, a supervisor, selected workers, a finding segregator, a PoC/verdict stage, and the Delta Gate.
- Alembic migrations and seed data are present. Application startup also calls SQLAlchemy `create_all`; this should be reconciled with an approved production migration strategy.
- PDF/report generation utilities and API endpoints are present.

#### Data and workspace

- PostgreSQL is the source of durable application records.
- Main data domains include projects/catalog/domain-agent mappings; users; compliance modules, rules, controls and checklists; scans; findings; reports; annotations; and audit events.
- Repository checkout uses Git CLI in a backend-managed workspace. The clone service validates branch characters, invokes Git without a shell, supports an optional GitLab private-token header, and has a configurable timeout.
- `coverage-ledger.json` is written into the scanned workspace when that directory exists. The Delta Gate can also write Markdown dossiers to `audit-output/` in that workspace.
- The database scan/report records are separate from workspace files; do not assume the workspace artifacts are durable unless the deployed volume mapping and cleanup rules are verified.

## 3. Component responsibilities

| Component | Responsibility | Key implementation location |
|---|---|---|
| Web application | Project and scan configuration, progress display, findings/report review, administrative screens | `sentinel-security-validation_Latest/src/App.tsx`, `src/components/`, `src/services/` |
| API bootstrap | FastAPI app, health endpoint, OpenAPI documentation pages, CORS allowlist, router registration, startup table creation | `sentinel-security-backend/src/main.py` |
| Authentication | Password verification, JWT issuance/validation, user lookup, in-process token revocation | `src/core/auth.py`, `src/api/v1/auth.py`, `src/services/iam_service.py` |
| Project/catalog service | Create/read/update project metadata, catalog lookups, domain-to-agent recommendation | `src/services/portfolio_service.py`, `src/services/domain_agent_matrix_service.py` |
| Git service | Validate inputs, clone/update/check out a repository into a backend workspace | `src/services/git_clone_service.py`, `src/ai_engine/tools/git_tools.py` |
| Scan API/orchestration service | Accept scan configuration, persist scan lifecycle, execute the graph, persist findings and reports, emit SSE | `src/api/v1/orchestration.py`, `src/services/orchestration_service.py` |
| LangGraph harness | Coordinate preflight, selected workers, aggregation, verification, and gate decision | `src/ai_engine/harness.py`, `src/ai_engine/agents/supervisor/router.py` |
| Rule execution tools | Load built-in/database rules and scan repository files by pattern | `src/ai_engine/tools/scanner_tools.py` |
| PostgreSQL models | Persist project, scan, report, finding, compliance, and user records | `src/models/` |
| Kubernetes delivery | Run frontend/backend pods, ingress services, database operator configuration and PVCs | `kubernetes/` |

## 4. Scan process flow

### 4.1 User-to-result sequence

```mermaid
sequenceDiagram
    actor User
    participant UI as React UI
    participant API as FastAPI
    participant DB as PostgreSQL
    participant Git as Git service
    participant Graph as LangGraph
    participant Scan as Rule-backed workers

    User->>UI: Select project, branch, profile, engines, frameworks, threshold
    UI->>API: POST /api/v1/orchestration/validation-scan/stream
    API->>DB: Create scan record (Running)
    API-->>UI: SSE START
    API-->>UI: SSE PHASE / LOG (progress)
    API->>Git: Clone/check out target branch
    Git-->>API: Workspace result / clone status
    API->>Graph: Initial state (repository, branch, selected agents, threshold)
    Graph->>Graph: Preflight creates coverage ledger
    Graph->>Scan: Fan out to selected workers
    Scan-->>Graph: Candidate findings and checklist audits
    Graph->>Graph: Deduplicate and normalize
    Graph->>Graph: Apply deterministic/optional verifier
    Graph->>Graph: Calculate gate decision and digest
    Graph-->>API: Final state and report
    API->>DB: Persist findings, scan summary, report
    API-->>UI: SSE findings/progress and COMPLETE
    UI->>API: REST request for scan/report/details as needed
    API->>DB: Read saved records
    API-->>UI: JSON response
```

### 4.2 LangGraph workflow stages

1. **Preflight:** Resolves the workspace path and scans source text for framework hints, route-like entrypoints, components, and trust boundaries. It calculates a coverage summary and writes `coverage-ledger.json` if the workspace exists. This discovery uses source scanning/regular expressions; it is not a complete semantic call graph.
2. **Supervisor:** Normalizes requested agent aliases and chooses valid worker nodes. If the selection is missing or has no valid values, the router defaults to all nine workers. That fallback should be understood when demonstrating agent toggles.
3. **Worker fan-out:** The harness registers SAST, SCA, DAST, secrets, IaC, AI security, privacy, container, and API-contract worker nodes. Each calls shared rule/checklist utilities. The actual engine behavior is based primarily on file and line pattern matching in `scanner_tools.py`; the labels and prompts do not prove external scanner execution.
4. **Segregator:** Normalizes finding fields, groups by domain/severity/status, and deduplicates on rule, file, line, and title.
5. **PoC/verdict stage:** Applies deterministic checks for a limited set of candidate patterns and can call an LLM client only if one is supplied in the graph state. The standard orchestration state shown in this repository does not provide an LLM client; therefore management should not describe current default runs as LLM-based independent exploit verification.
6. **Delta Gate:** Counts confirmed findings, compares confirmed CVSS values to the configured threshold, assigns `BLOCK`, `WARNING`, or `PASS`, calculates a score, generates a SHA-256 digest, and composes report/dossier content. A digest is not a digital signature, trusted timestamp, or tamper-evident append-only ledger.

### 4.3 Streaming contract

`POST /api/v1/orchestration/validation-scan/stream` responds as `text/event-stream`. The frontend parses JSON `data:` events such as:

- `START` — scan identity and selected engines.
- `PHASE` — current progress phase (the UI models five phases).
- `LOG` — timestamped progress text.
- `MODULE` — worker status/summary.
- `FINDING` — findings-count update.
- `METRICS` — runtime/coverage metrics.
- `COMPLETE` — final scan and report payload.
- `ERROR` — stream error payload.

Treat progress/metrics as UI telemetry unless their derivation has been confirmed. The workers primarily scan files in the checked-out workspace; this code does not establish that CPU, network, endpoint-fuzzing, or commit-history counters are measured from live infrastructure.

## 5. Security worker coverage

| Worker | Intended focus | Current evidenced method / caveat |
|---|---|---|
| SAST | Risky source patterns and code findings | Reads supported source files line by line and matches regex rules; not compiler-grade AST/data-flow analysis. |
| SCA | Dependency risk | Checks supported manifest/lockfile-like files against configured patterns; no evidence here of a live NVD/OSV lookup or complete transitive dependency resolution. |
| Secrets | Credential-like strings | Pattern-matches text, masks matched values in findings, and applies placeholder heuristics; does not prove a detected credential is active. |
| DAST | Web/API exposure | Current shared scan tool inspects repository files/configuration for patterns; it does not demonstrate live HTTP requests or runtime fuzzing. |
| IaC | Terraform/Kubernetes/Docker configuration | Pattern-matches selected files; no evidence here that the cluster state is queried or a full CIS tool is invoked. |
| AI security | AI/LLM application patterns | Repository text is checked against AI-security rules; no runtime model/prompt testing is demonstrated. |
| Privacy | PII/privacy-related patterns | Repository text scanning; not a data inventory or legal compliance certification. |
| Container | Container configuration | Pattern-checks container-related files; no image pull, layer inspection, or registry scan is demonstrated. |
| API contract | API route/schema-related patterns | Repository text checks; not proof of a complete OpenAPI contract or authorization test. |

Rule patterns can come from built-in defaults and database-loaded security rules/checklists. Findings include evidence/location fields and remediation guidance; results remain candidates for security review and testing.

## 6. API surface (primary paths)

The app's primary API prefix is `/api/v1`. The same orchestration router is mounted at additional prefixes in `main.py`; use the intended `/api/v1` paths below for integration and avoid depending on compatibility aliases without a deliberate contract review.

| Area | Representative endpoints | Purpose |
|---|---|---|
| Health | `GET /health` | Basic service-alive response. |
| Authentication | `POST /api/v1/auth/login`, `POST /api/v1/auth/login/json`, `GET /api/v1/auth/me`, `POST /api/v1/auth/logout` | Token issue, current-user lookup, and logout. |
| Projects | `GET/POST /api/v1/projects/`, `GET/PUT/DELETE /api/v1/projects/{project_id}` | Portfolio management. |
| Catalog | `GET /api/v1/projects/catalog`, `/catalog/domains`, `/catalog/categories`, `/catalog/domain-agent-matrix` | Project taxonomy and recommended worker set. |
| Git | `/api/v1/git/clone`, `/validate`, `/branches`, `/cleanup` | Repository validation and workspace operations. |
| Scan | `POST /api/v1/orchestration/validation-scan`, `/validation-scan/stream`, `/scans` | Execute a synchronous or streamed scan. |
| Scan results | `GET /api/v1/orchestration/scans`, `/scans/{scan_id}`, `/scans/{scan_id}/findings`, `/findings` | Query scan and finding records. |
| Reports/gate | `/reports`, `/reports/{report_id}`, `/decision-gate`, `/decision-gate/{project_id}`, scan/report PDF routes | Retrieve report/gate data and PDF output. |
| Compliance | `/api/v1/compliance/...` | Modules, checklists, rules and controls. |
| Users | `/api/v1/users/...` | User and role administration functions. |
| Audit/notifications | `/api/v1/audit/...`, `/api/v1/notifications...` | Audit-event and notification interfaces. |
| Direct agent API | `/api/ai/agents`, `POST /api/ai/scan`, `/api/ai/ws/scan/{scan_id}` | Direct LangGraph agent catalog, scan, and WebSocket interface. |

Use the generated OpenAPI schema at `/api/v1/openapi.json` in an authorized environment to confirm request/response details for the deployed version.

## 7. Data model and lifecycle

### 7.1 Core persisted records

- **Project:** repository URL, branch, domain/type, owners, classification, environment, criticality, governance tags, agent toggles, and scan/risk summaries.
- **Domain-agent mapping:** mandatory agents, default optional agents, and optional selections by category.
- **Scan:** project, report reference, selected engines, source context (repository/branch/commit), status, severity summary, gate threshold/decision, score, and final report JSON.
- **Finding:** rule ID, severity/CVSS, CVE/CWE where available, title/description, module/agent, file and line, code evidence, remediation, status, checklist association, and new-discovery flag.
- **Compliance:** modules, rules, checklists, and controls used to organize security validation.
- **Report and annotation:** report metadata/digest/summary and reviewer notes associated with a finding/scan.
- **User:** identity, role, status, password hash, and MFA-related display/configuration fields.

### 7.2 Lifecycle

The orchestration service creates a Running scan record, attempts a repository checkout, invokes the workflow, persists unique findings and report/summary data, and updates the scan's status/decision/metrics. UI screens then query these records. Workspace content and database records have different retention paths and need separate retention policies.

## 8. Identity and security controls evidenced

Implemented patterns visible in the source include:

- Password hashing and verification using bcrypt.
- JWT bearer token creation and validation.
- Git branch-name validation, command argument arrays (rather than shell command interpolation), clone timeout handling, and optional token header rather than embedding that token in the URL.
- Secret-pattern finding redaction before saving a matched secret snippet.
- CORS origin allowlist.
- TLS termination declared on the two Kubernetes ingress resources.
- Database storage and backup resources declared in the PostgreSQL operator manifest.

These are component-level controls, not evidence that the full deployment has passed a security assessment.

### 8.1 Important production-readiness checks

Resolve these before using Sentinel as an authoritative production release control:

1. **API authorization:** The auth module issues and validates tokens, but the API route search in this workspace shows `get_current_user` used on the current-user endpoint and does not show consistent authentication/role dependencies on project, scan, compliance, or user-administration routes. Enforce server-side authentication and role/ownership authorization on every protected operation; frontend role-based visibility is not an authorization boundary.
2. **Secrets/configuration:** `config.py` has a development placeholder for `SECRET_KEY`. The checked-in backend deployment manifest does not visibly inject the database URL or JWT key from a Kubernetes Secret. Confirm secure runtime injection and rotation; do not use placeholder defaults in a shared deployment.
3. **Token revocation:** The revocation registry is process-local memory. With multiple replicas or restarts, revocation state is not shared or durable. The development manifest currently has one replica, but that is not a scalable revocation design.
4. **Workspace isolation and retention:** Confirm each scan is isolated from other tenants/runs, limit accessible files and network egress, persist only intended artifacts, and clean workspaces securely. The present manifests mount `/code/data`, while application defaults point to a home-directory workspace.
5. **Scanner validation:** Establish scanner accuracy, rule provenance/update cadence, unsupported file reporting, false-positive/false-negative measurement, and explicit coverage gaps before treating `PASS` as proof of safety.
6. **Gate integration:** The backend computes a decision, but no verified GitLab pipeline status/check or release-blocking callback is demonstrated. Integrate and test the decision with the approved Orange CI/CD platform before describing it as an enforced gate.
7. **Attestation integrity:** The SHA-256 digest currently represents a digest generated from selected report context; it is not shown as a signature with protected key material or a chained immutable audit record. Use signing/key custody and immutable audit storage if formal attestation is required.
8. **Operational resilience:** The checked-in application deployments each specify one replica. Validate health/readiness probes, resource sizing, timeouts, backups/restore, availability objectives, observability, and scaling behavior.
9. **Migration governance:** Coordinate runtime `create_all` behavior with Alembic migrations and a controlled schema deployment process.
10. **Demo result provenance:** The frontend's instant-scan handler can show a locally fabricated success-shaped result if the backend request fails. Verify which launch path is being used and that the browser is connected to the expected backend before presenting scan results as measured evidence.

## 9. Current limits and what not to claim

Do not claim these capabilities as already implemented based solely on labels, prompts, or the aspirational architecture documents:

- Independent, live exploit/PoC execution for every finding.
- Deployed Semgrep/Sonar, OWASP ZAP, Trivy/Grype, GitLeaks, or Checkov integrations.
- Complete transitive SBOM/CVE enrichment from external advisory feeds.
- Live target scanning, endpoint fuzzing, or container-image layer inspection.
- Automatic Jira issue creation or a release pipeline that is actually blocked by Sentinel.
- Production-grade per-route RBAC enforcement, durable multi-replica token revocation, cryptographic signatures, or immutable audit chaining.
- Certification that a project complies with PCI DSS, SOC 2, NIST, GDPR, or any other framework.

The UI may expose controls for some of these concepts. A control on screen is not proof of backend support or successful integration.

## 10. Recommended Orange SDLC integration

1. **Onboard:** Register the application, repository, owner/security contact, classification, criticality, and applicable controls.
2. **Pull request / merge request:** Run scoped checks on the proposed branch/commit and publish findings as a review artifact. Start advisory-only.
3. **Triage:** Security and development owners verify findings, assign remediation, and agree on risk acceptance/exception expiry where needed.
4. **Fix and re-scan:** Developers fix at source, dependencies, secrets, or infrastructure-as-code; Sentinel records a follow-up scan for the same scope.
5. **Release decision:** After accuracy, authorization and CI/CD integration are validated, use the policy outcome as one input to Orange's release approval workflow.
6. **Operate:** Schedule periodic checks, track trends and overdue findings, and periodically review rule coverage and risk exceptions.

Sentinel should complement—not replace—peer review, secure design, dependency governance, threat modeling, manual testing, penetration testing, vulnerability management, and production monitoring.

## 11. Repository references

- [Backend README](../sentinel-security-backend/README.md)
- [Backend dependency manifest](../sentinel-security-backend/pyproject.toml)
- [Backend API bootstrap](../sentinel-security-backend/src/main.py)
- [LangGraph harness](../sentinel-security-backend/src/ai_engine/harness.py)
- [Security rule scanner tools](../sentinel-security-backend/src/ai_engine/tools/scanner_tools.py)
- [Orchestration service](../sentinel-security-backend/src/services/orchestration_service.py)
- [Frontend scan service](../sentinel-security-validation_Latest/src/services/scanService.ts)
- [Backend Kubernetes deployment](../kubernetes/Backend/05_backend-deploy.yaml)
- [Frontend Kubernetes deployment](../kubernetes/Frontend/02_frontend-deploy.yaml)
- [Backend ingress](../kubernetes/Backend/06_no-backend-ingressl.yaml)
- [Frontend ingress](../kubernetes/Frontend/03_global-ingressl-no-auth2.yaml)
- [PostgreSQL cluster configuration](../kubernetes/Database/02-postgresql-env.yaml)
