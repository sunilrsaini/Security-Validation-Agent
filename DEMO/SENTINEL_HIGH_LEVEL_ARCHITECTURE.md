# Sentinel Security Validation (SVA) — High-Level Architecture

**Audience:** Orange management, security leadership, application owners, and delivery teams  
**Purpose:** Explain the system visually: what its major components are, how a scan moves through them, where information is stored, and how the output supports security decisions.

> **Architecture accuracy.** The diagrams below describe the application and Kubernetes resources represented in this repository. They distinguish actual application components from recommended Orange SDLC integrations. This is a modular application, not the microservice mesh described in some older proposal documents. Scanner workers currently rely mainly on repository file and rule-pattern checks; the component names indicate intended security domains and do not by themselves prove third-party scanner or live-target integrations.

## 1. One-minute management view

```mermaid
flowchart LR
    OWNER[Application owner selects project and code version]
    UI[Sentinel web application]
    API[Sentinel backend]
    REPO[Git repository]
    SCAN[Preflight and selected security checks]
    REVIEW[Findings, report, and gate recommendation]
    DB[(Project and scan records)]
    PEOPLE[Security and development teams]
    FIX[Fix and re-scan]
    RELEASE[Orange release approval]

    OWNER --> UI
    UI -->|Scan request and live progress| API
    API -->|Checkout requested branch| REPO
    REPO --> SCAN
    API --> SCAN
    SCAN --> REVIEW
    REVIEW --> DB
    DB --> UI
    REVIEW --> PEOPLE
    PEOPLE -->|Validate and prioritize| FIX
    FIX -->|New scan of corrected code| API
    PEOPLE --> RELEASE
```

**In plain language:** Sentinel receives a project and repository scope, checks the selected code/configuration, organizes candidate findings, stores the scan record, and presents evidence for the security and development teams to review. Those teams remediate and re-scan; Orange's normal release authority remains responsible for the release decision.

## 2. System context

```mermaid
flowchart TB
    subgraph Users["People and delivery process"]
        SEC[Security team / AppSec]
        DEV[Developers and application owners]
        MGT[Release and management stakeholders]
        CI[Orange CI/CD or merge-request workflow]
    end

    subgraph Platform["Sentinel application"]
        FE[React web UI]
        API[FastAPI application]
        ORCH[Scan orchestration service]
        AGENTS[LangGraph security-check workflow]
        DB[(PostgreSQL)]
        WS[(Backend repository workspace)]
    end

    GIT[GitLab or authorized Git repository]
    K8S[Kubernetes hosting runtime]
    INGRESS[NGINX Ingress and TLS configuration]

    SEC --> FE
    DEV --> FE
    MGT --> FE
    CI -. "Recommended integration; verify before relying on it" .-> API
    FE -->|HTTPS / REST / SSE| INGRESS
    INGRESS --> FE
    INGRESS --> API
    API --> ORCH
    ORCH -->|Read/write project, scan, finding, report data| DB
    ORCH -->|Clone or update selected branch| GIT
    GIT --> WS
    WS --> AGENTS
    ORCH --> AGENTS
    AGENTS --> ORCH
    ORCH -->|Progress, findings, report| FE
    K8S -. hosts .-> FE
    K8S -. hosts .-> API
```

The diagram shows a conceptual grouping: in the checked-in Kubernetes resources the frontend and backend are separate deployments/services, while the backend API, services, orchestration, and agents run within one FastAPI application/container deployment. PostgreSQL is configured separately through a Percona PostgreSQL Operator resource.

### External system boundary

| System/actor | Relationship to Sentinel | Status in this repository |
|---|---|---|
| Browser users | Use the web UI and receive scan results | Implemented UI/API calls. |
| GitLab/Git repository | Source repository cloned by backend | Git clone service is implemented; access depends on valid repository and configured credentials. |
| PostgreSQL | Persists projects, scans, findings, reports, controls, and user data | SQLAlchemy models and PostgreSQL deployment configuration are present. |
| Kubernetes / NGINX Ingress | Hosts frontend/backend services and routes inbound traffic | Deployment, service, ingress, and TLS declarations are present. Verify actual cluster state. |
| Orange CI/CD | Could invoke scans and consume decisions in a pipeline | Recommended integration; automatic release blocking is not evidenced. |
| Third-party scanner services | Could provide deeper analysis in a future integration | Names appear in documentation/labels, but actual external scanner execution is not established by the current rule-tool implementation. |

## 3. Application component architecture

```mermaid
flowchart TB
    subgraph Browser["Browser"]
        SCREENS[React screens<br/>Portfolio · Scan Launcher · Live Progress<br/>Findings · Reports · Administration]
        CLIENT[API client<br/>JSON requests · bearer token · SSE reader]
        SCREENS --> CLIENT
    end

    subgraph Backend["Backend: one FastAPI application"]
        ROUTES[FastAPI routers<br/>Auth · Projects · Git · Compliance<br/>Orchestration · Findings · Audit · Notifications]
        SERVICES[Application services<br/>IAM · Portfolio · Git clone · Compliance<br/>Orchestration · Reporting · Remediation]
        DBACCESS[SQLAlchemy async data access]
        GRAPH[LangGraph StateGraph]
        ROUTES --> SERVICES
        SERVICES --> DBACCESS
        SERVICES --> GRAPH

        subgraph Workflow["Scan workflow"]
            PREFLIGHT[1. Preflight<br/>workspace and coverage ledger]
            SUPERVISOR[2. Supervisor<br/>normalize requested worker selection]
            subgraph Workers["3. Selected worker nodes"]
                SAST[SAST]
                SCA[SCA]
                SECRETS[Secrets]
                DAST[DAST-oriented rules]
                IAC[IaC]
                AI[AI security]
                PRIV[Privacy]
                CONTAINER[Container]
                APISEC[API contract]
            end
            SEG[4. Segregator<br/>normalize and deduplicate]
            VERIFY[5. PoC/verdict heuristics]
            GATE[6. Delta Gate<br/>decision and report]
            PREFLIGHT --> SUPERVISOR
            SUPERVISOR --> SAST
            SUPERVISOR --> SCA
            SUPERVISOR --> SECRETS
            SUPERVISOR --> DAST
            SUPERVISOR --> IAC
            SUPERVISOR --> AI
            SUPERVISOR --> PRIV
            SUPERVISOR --> CONTAINER
            SUPERVISOR --> APISEC
            SAST --> SEG
            SCA --> SEG
            SECRETS --> SEG
            DAST --> SEG
            IAC --> SEG
            AI --> SEG
            PRIV --> SEG
            CONTAINER --> SEG
            APISEC --> SEG
            SEG --> VERIFY --> GATE
        end
        GRAPH --> PREFLIGHT
        GATE --> SERVICES
    end

    subgraph Storage["Data and workspaces"]
        POSTGRES[(PostgreSQL)]
        REPO[Git workspace<br/>source checkout and generated artifacts]
        RULES[Built-in and database-loaded<br/>security rules and checklists]
    end

    CLIENT <-->|REST JSON and SSE| ROUTES
    DBACCESS <--> POSTGRES
    SERVICES -->|Clone/update| REPO
    REPO --> PREFLIGHT
    Workers -->|Read files and rules| RULES
    RULES <--> POSTGRES
```

### Component responsibilities

| Component | What it does | What it returns or stores |
|---|---|---|
| React screens | Project and scan configuration, live progress, finding review, reporting, and administration | User actions and rendered results. |
| API client | Calls the backend and reads the scan stream | JSON payloads, bearer token when present, and SSE events. |
| FastAPI routers | Expose HTTP endpoints for projects, auth, Git, compliance, scans, reports, and related features | Validated request/response data and streaming responses. |
| Application services | Apply business workflow and coordinate the database, Git, report, and scan operations | Project/scan lifecycle and generated artifacts. |
| Git clone service | Validates repository/branch inputs and uses Git CLI to retrieve a branch in a backend workspace | Workspace path and clone result. |
| Preflight | Scans available workspace files for framework hints, route-like entrypoints, components, and trust boundaries | Coverage ledger and initial logs. |
| Supervisor | Normalizes scan worker names and selects valid worker nodes | Worker selection. If selection is absent/invalid, current logic can default to all registered workers. |
| Worker nodes | Inspect files relevant to their security domain using available rules | Candidate findings and checklist audit details. |
| Rule/checklist utilities | Load built-in or database-backed rules and match file content | Finding evidence, locations, and remediation guidance. |
| Segregator | Normalizes, groups, and deduplicates results | A consistent list of findings for verification. |
| PoC/verdict stage | Applies deterministic checks for supported patterns; may use an LLM only if one is supplied in graph state | Confirmed, needs-validation, or rejected finding sets. The standard orchestration path shown does not supply an LLM client. |
| Delta Gate | Applies the configured threshold to confirmed findings and prepares report content | `PASS`, `WARNING`, or `BLOCK` application decision, score, and SHA-256 digest. The digest is not a digital signature. |
| PostgreSQL | Stores application business records | Projects, users, checklists/rules, scans, findings, reports, and annotations. |
| Repository workspace | Holds checked-out code and generated scan artifacts | Source checkout, `coverage-ledger.json`, and optionally generated Markdown dossiers. Runtime retention/mounting must be confirmed. |

## 4. Deployment architecture represented by repository manifests

```mermaid
flowchart TB
    USERS[Browser users]
    subgraph K8S["Kubernetes namespace: 2r0-livetrust-dev"]
        direction TB
        FING[Frontend HTTPS Ingress<br/>sentinal.sva...]
        BING[Backend HTTPS Ingress<br/>api.sva...]
        FESVC[Frontend Service :80]
        BESVC[Backend Service :80]
        FEDEP[Frontend Deployment<br/>1 replica · NGINX :8080]
        BEDEP[Backend Deployment<br/>1 replica · Uvicorn :8080]
        BEPVC[(Backend PVC<br/>mounted at /code/data)]
        PGOP[Percona PostgreSQL Operator resource<br/>PostgreSQL 16 configuration]
        PGDATA[(Database storage PVC)]
        PGBACKUP[(pgBackRest backup repository<br/>weekly full backup schedule declared)]
        FING --> FESVC --> FEDEP
        BING --> BESVC --> BEDEP
        BEDEP --- BEPVC
        PGOP --- PGDATA
        PGOP --> PGBACKUP
    end
    USERS --> FING
    USERS --> BING
    FEDEP -->|API requests and SSE| BESVC
    BEDEP -->|Database connection configured at runtime| PGOP
```

**Deployment interpretation:** the frontend and API are exposed through separate ingress resources and services; both ingress resources declare TLS hosts/secrets. The manifests show one frontend and one backend replica. The PostgreSQL manifest declares one configured database instance replica and a backup schedule. A checked-in manifest is deployment intent—not proof that the live cluster is healthy, correctly secured, or running the same image version.

### Deployment items to confirm

- The frontend image's build-time API base URL matches the backend ingress hostname.
- The database connection string and JWT signing key are injected from an approved secret store at runtime.
- The backend workspace directory is mounted/persisted as intended. The manifest mounts `/code/data`, while application defaults point to a home-directory workspace.
- The PostgreSQL service endpoint, authentication, network policy, backups, and a restore test are confirmed.
- Readiness/liveness probes, resource sizing, availability, logs, metrics, and alerting are configured for the target environment.
- TLS termination, identity provider, ingress policy, and any WAF/network protections are confirmed in the actual cluster.

## 5. End-to-end scan process

```mermaid
sequenceDiagram
    autonumber
    actor User as Security user
    participant UI as React UI
    participant API as FastAPI API
    participant DB as PostgreSQL
    participant Git as Git repository
    participant WS as Backend workspace
    participant Graph as LangGraph workflow

    User->>UI: Select project, branch, checks, threshold
    UI->>API: POST /api/v1/orchestration/validation-scan/stream
    API->>DB: Save scan as Running
    API-->>UI: SSE START
    API-->>UI: SSE PHASE and LOG progress
    API->>Git: Clone/update requested branch
    Git-->>WS: Repository files
    API->>Graph: Start with repository, workspace, project, selected agents
    Graph->>WS: Discover source and write coverage ledger
    Graph->>Graph: Supervisor selects worker nodes
    par Worker analysis
        Graph->>WS: SAST-oriented file/rule checks
        Graph->>WS: SCA-oriented manifest/rule checks
        Graph->>WS: Secret pattern checks
        Graph->>WS: IaC, API, AI, privacy, container checks
    end
    Graph->>Graph: Normalize and deduplicate findings
    Graph->>Graph: Apply verdict heuristics
    Graph->>Graph: Calculate gate result and report
    Graph-->>API: Final scan state
    API->>DB: Save findings, summary, decision, report
    API-->>UI: SSE MODULE / FINDING / COMPLETE
    UI->>API: Read scan, findings, report as needed
    API->>DB: Retrieve persisted result
    API-->>UI: JSON result
    UI-->>User: Show scan evidence and outcome
```

### Scan stages at a glance

| Stage | Input | Processing | Output |
|---|---|---|---|
| 1. Request | Project, repository, branch/commit, selected checks, framework labels, threshold | API validates request shape and initializes scan record | Running scan and start event. |
| 2. Checkout | Repository URL, branch, optional access token | Git clone/update into configured workspace | Source/configuration files for analysis; clone errors should be treated as scope warnings. |
| 3. Preflight | Workspace files | Detects framework hints and route-like entrypoints; records components/trust boundaries | Coverage ledger and summary. |
| 4. Worker selection | Requested agent list | Supervisor maps aliases to available worker nodes | One or more rule-backed analyses. |
| 5. Analysis | Repository source and configuration files; active rules/checklists | Each worker searches files relevant to its domain | Candidate findings with location, evidence, severity, and remediation data. |
| 6. Consolidation | Worker outputs | Standardizes, groups, and deduplicates results | Common findings collection. |
| 7. Verification and gate | Consolidated findings and threshold | Limited heuristics classify findings; Delta Gate computes outcome from confirmed set | Verdicts, score, decision, report content, digest. |
| 8. Persistence and review | Final state | Writes scan/finding/report data to PostgreSQL and returns events | UI report/history for human security and release review. |

## 6. Finding-to-remediation process

```mermaid
flowchart TD
    F[Candidate finding produced]
    E[Review location, evidence, rule, and scope]
    V{Is the issue verified?}
    NV[Needs validation queue<br/>gather more code/runtime evidence]
    R[Reject or suppress with documented reason]
    P[Prioritize using impact, exposure, severity, and asset criticality]
    A[Assign development owner and due date]
    FIX[Fix source, dependency, secret, or configuration]
    TEST[Peer review and appropriate tests]
    RESCAN[Re-scan same branch/commit scope]
    CLOSED{Resolved with evidence?}
    RELEASE[Human release authority reviews result]
    EXC[Record risk exception, owner, approval, and expiry]

    F --> E --> V
    V -->|Not yet| NV --> E
    V -->|False positive| R
    V -->|Confirmed| P --> A --> FIX --> TEST --> RESCAN --> CLOSED
    CLOSED -->|No| A
    CLOSED -->|Yes| RELEASE
    P -->|Accepted risk| EXC --> RELEASE
```

Sentinel can help organize findings, evidence, and follow-up; humans remain responsible for confirming exploitability and business impact, assigning remediation, approving exceptions, and making the release decision.

## 7. Data flow and information stored

```mermaid
flowchart LR
    REQ[Project and scan request]
    REPO[Repository checkout]
    RULES[Built-in and database-loaded rules/checklists]
    FIND[Normalized findings]
    REPORT[Gate result and report]
    DB[(PostgreSQL)]
    ARTIFACTS[Workspace artifacts]
    UI[Frontend history and detail views]

    REQ --> DB
    REQ --> REPO
    REPO --> FIND
    RULES --> FIND
    FIND --> REPORT
    FIND --> DB
    REPORT --> DB
    REPO --> ARTIFACTS
    REPORT --> ARTIFACTS
    DB --> UI
    ARTIFACTS -. "Availability depends on workspace volume and retention setup" .-> UI
```

### Main data objects

- **Project:** ownership, repository, domain/type, classification, criticality, environment, tags, configured engines, and summary posture.
- **Scan:** scope, branch/commit context, profile, engine selection, status, duration, findings summary, score, decision, and report data.
- **Finding:** rule/module, severity/CVSS, source location/evidence, remediation guidance, verification status, and checklist association.
- **Compliance catalog:** modules, security rules, checklists, controls, and domain/agent recommendations.
- **Report and annotation:** report metadata/digest/summary and reviewer notes.
- **User:** identity, role, account status, and password hash.
- **Workspace artifacts:** checked-out repository, `coverage-ledger.json`, and generated audit documents where enabled.

## 8. Security and trust boundaries

1. **User/browser to ingress:** HTTPS is declared for the frontend and API hostnames. Confirm actual TLS configuration and identity policy.
2. **Ingress to application pods:** Kubernetes services route traffic to NGINX and Uvicorn containers. Confirm network policies, headers, rate limits, and backend exposure.
3. **Application to PostgreSQL:** Project, identity, finding, and report data cross into the database. Confirm least-privilege DB credentials, encryption requirements, backup access control, and retention.
4. **Application to Git provider:** Repository content and optional access credentials are used by the backend clone process. Scope tokens narrowly, keep them out of logs, and do not accept arbitrary unauthorized repository targets.
5. **Repository workspace to scanners:** Repository files are untrusted input. Isolate workspaces, prevent cross-scan/tenant access, control network egress, restrict file/resource consumption, and clean data safely.
6. **Finding/report to users:** Source snippets and security details can be sensitive. Enforce server-side project and role authorization before returning them.
7. **Decision to CI/CD/release:** A computed decision must cross a controlled integration boundary before it can become a release block. Current repository evidence does not establish that integration.

## 9. Current implementation versus recommended evolution

| Capability | Current evidence | Recommended next step |
|---|---|---|
| Web UI, backend APIs, project/catalog workflows | Present in source and deployment manifests | Validate deployed build and API contract. |
| PostgreSQL-backed project/scan/finding/report records | Models/services and DB deployment config are present | Confirm runtime DB connection, migration process, backups, and restore. |
| Repository checkout and workspace scanning | Git service and rule-based workers are present | Add per-scan isolation, access allowlists, cleanup, and explicit stale-workspace protections. |
| Nine security worker domains | Worker graph nodes exist; shared scanners primarily use file/line pattern rules | Integrate/version real scanner engines and measure coverage/precision for each domain. |
| SSE live progress | API stream endpoint and frontend consumer exist | Confirm proxy buffering/timeouts and ensure metrics reflect measured work. |
| Verification and gate result | Heuristic verdict stage and Delta Gate are present | Validate against curated benchmarks; keep uncertainty visible and require human review. |
| JWT and role-oriented UI | Token issue/validation and UI personas exist | Enforce authentication, role, and project ownership on every protected API route. |
| Release pipeline enforcement | No active GitLab status/check integration evidenced | Integrate in advisory mode, test failure/timeout policy, then consider controlled blocking. |
| Report digest | SHA-256 digest generation is present | Use managed signing keys and immutable audit storage if signed attestations are needed. |
| UI Jira setting | Request/UI option exists | Implement and govern an actual ticketing integration before claiming automatic ticket creation. |

## 10. Key interfaces

| Interface | Purpose |
|---|---|
| `GET /health` | Basic backend service health response. |
| `POST /api/v1/auth/login` or `/login/json` | Authenticate and issue a bearer token. |
| `/api/v1/projects/...` | Manage project records and retrieve catalog/domain-agent recommendations. |
| `/api/v1/git/...` | Validate repository and branch information and perform Git operations. |
| `POST /api/v1/orchestration/validation-scan` | Start a scan and return a non-streaming response. |
| `POST /api/v1/orchestration/validation-scan/stream` | Start a scan and receive progress/results as SSE. |
| `GET /api/v1/orchestration/scans/...` | Read saved scan details, findings, and report data. |
| `/api/v1/compliance/...` | Read/manage checklists, rules, modules, and controls. |
| `/api/v1/audit/...` and notifications routes | Read or create audit/notification data through available handlers. |

Confirm the deployed OpenAPI document and routing before depending on an endpoint; compatibility aliases exist in the backend bootstrap.

## 11. Management takeaways

- Sentinel is a common security workflow: **register → scan → review → fix → re-scan → decide**.
- The backend coordinates repository access, pattern-based checks, result consolidation, report generation, and database persistence.
- The security and development teams convert candidate findings into verified, owned remediation.
- Orange SDLC/CI/CD integration is a recommended next step; a generated gate decision is not the same as an enforced production release block.
- Treat scan results as evidence for risk review, not as proof that an application is secure or certified.

## 12. Related documents and implementation references

- [Functional guide and management walkthrough](./SENTINEL_FUNCTIONAL_GUIDE.md)
- [Detailed technical architecture and API/data notes](./SENTINEL_TECHNICAL_ARCHITECTURE.md)
- [Frontend scan launcher](../sentinel-security-validation_Latest/src/components/screens/ScanLauncher.tsx)
- [Frontend live progress screen](../sentinel-security-validation_Latest/src/components/screens/LiveValidationProgress.tsx)
- [Backend API bootstrap](../sentinel-security-backend/src/main.py)
- [Backend LangGraph harness](../sentinel-security-backend/src/ai_engine/harness.py)
- [Backend orchestration service](../sentinel-security-backend/src/services/orchestration_service.py)
- [Backend rule-based scanner tools](../sentinel-security-backend/src/ai_engine/tools/scanner_tools.py)
- [Kubernetes backend deployment](../kubernetes/Backend/05_backend-deploy.yaml)
- [Kubernetes frontend deployment](../kubernetes/Frontend/02_frontend-deploy.yaml)
- [Kubernetes database configuration](../kubernetes/Database/02-postgresql-env.yaml)
