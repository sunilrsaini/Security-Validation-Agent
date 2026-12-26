# Sentinel Security Validation Platform — Master Technical Architecture & Process Flow
## Complete System Blueprint: Monolith Core, Extensibility Adapters & End-to-End Operational Process Flows

**Platform**: Sentinel Security Validation Platform (Orange Enterprise Boosted 5.3 Edition)  
**Author**: Sunil Saini (`LWCG2390` — Security Architecture & AppSec Engineering)  
**Audience**: Executive Management, Head of DevSecOps, Platform Architecture Committee  
**Classification**: Orange Enterprise Internal — Master Architectural Specification  

---

## 🎨 Master Visual Legend & Color Coding

Across both the Structural Diagram and the Operational Process Flow Diagram, components and process steps are color-coded to clearly differentiate existing capabilities from newly proposed enhancements:

| Visual Style | Architecture Classification | Description & Status |
| :--- | :--- | :--- |
| **Orange / Dark Slate** | **CURRENT CORE (Unchanged)** | Existing production components: React 19 Frontend, FastAPI Modular Monolith, LangGraph Engine, and PostgreSQL Database. |
| 🟩 / 🔷 **BRIGHT CYAN / TEAL** (`:::newExtension`) | **NEW EXTENSION (Proposed)** | Newly introduced modules: Developer IDE MCP Server, GitLab CI Pre-Deploy Gate CLI, Redis Queue Broker, Differential Scanner, and Tri-Stream KPI Filters. |
| 🟥 **CRIMSON ACCENT** (`:::policyBlock`) | **POLICY REJECTION / BLOCKS** | Strict compliance policy gates and failure stops (e.g. Orange Baseline v4.2 §7.3 Strict PHP Hard Block). |
| 🟢 **EMERALD GREEN** (`:::passStep`) | **AUTHORIZED / PASS** | Successful gate validation, release authorization, and clean deployments. |

---

## 1. Master System Architecture Diagram (Component Topology)

```mermaid
flowchart TD
    %% =========================================================================
    %% CLASS DEFINITIONS & STYLING
    %% =========================================================================
    classDef existingCore fill:#1e293b,stroke:#ff7900,stroke-width:2px,color:#ffffff;
    classDef existingEngine fill:#0f172a,stroke:#64748b,stroke-width:1.5px,color:#e2e8f0;
    classDef existingDB fill:#1e3a8a,stroke:#3b82f6,stroke-width:2px,color:#ffffff;
    classDef newExtension fill:#00e5ff,stroke:#00838f,stroke-width:3px,color:#000000,font-weight:bold;
    classDef policyBlock fill:#dc2626,stroke:#7f1d1d,stroke-width:2px,color:#ffffff,font-weight:bold;
    classDef orangeUI fill:#262626,stroke:#ff7900,stroke-width:3px,color:#ffffff;

    %% =========================================================================
    %% TIER 1: CLIENT ACCESS & INGESTION VECTORS
    %% =========================================================================
    subgraph TIER1["TIER 1: SDLC INGESTION VECTORS & USER SURFACES"]
        direction TB

        subgraph VEC_IDE["⚡ DEVELOPER WORKSTATION (Shift-Left)"]
            IDE_USER["👨‍💻 Application Developer"]
            IDE_CLIENT["Editor Environment\n(Cursor / VS Code / JetBrains)"]
            M1_MCP["MODULE 1: Sentinel FastMCP Server\n• sentinel_scan_file\n• sentinel_scan_diff\n• sentinel_explain_and_patch\n• sentinel_check_policy_php\n• sentinel_simulate_score"]:::newExtension

            IDE_USER -->|"Edits code"| IDE_CLIENT
            IDE_CLIENT <-->|"JSON-RPC (stdio / SSE)"| M1_MCP
        end

        subgraph VEC_CI["🚀 GITLAB CI/CD RUNNER (Shift-Right Gate)"]
            GIT_PUSH["📦 Git Push / Merge Request\n(feature branch -> main)"]
            GL_RUNNER["GitLab Pipeline Runner\n(.gitlab-ci.yml 'security-gate')"]
            M2_CLI["MODULE 2: Sentinel CI Gate CLI\n• sentinel_ci_gate.py\n• Exit 0: PASS (Deploy unblocked)\n• Exit 1: BLOCK (Release halted)\n• Exit 2: PROHIBITED STACK (PHP)"]:::newExtension
            GL_JUNIT["GitLab MR Widget\n(Native JUnit XML & SAST JSON)"]:::newExtension

            GIT_PUSH -->|"Triggers pipeline"| GL_RUNNER
            GL_RUNNER -->|"Executes"| M2_CLI
            M2_CLI -->|"Emits test report"| GL_JUNIT
        end

        subgraph VEC_UI["🖥️ SENTINEL WEB APPLICATION (Operator Portal)"]
            SEC_USER["🛡️ AppSec Engineer / SecOps Admin\n(Sunil Saini - LWCG2390)"]
            UI_PORTAL["React 19 + Boosted 5.3 Web App\n• Security Admin / User Dashboard\n• Decision Gate (Cryptographic Sign)\n• Score Recovery Simulator\n• Provenance & Traceability Drawer"]:::orangeUI
            UI_FILTERS["Tri-Stream Channel Filter Tabs\n[ All | 🚀 CI/CD | 🖥️ Web UI | ⚡ IDE MCP ]"]:::newExtension

            SEC_USER -->|"Authenticates (SSO/MFA)"| UI_PORTAL
            UI_PORTAL --- UI_FILTERS
        end
    end

    %% =========================================================================
    %% TIER 2: EDGE INGRESS & AUTHENTICATION GATEWAY
    %% =========================================================================
    subgraph TIER2["TIER 2: EDGE INGRESS & PROVENANCE GATEWAY"]
        INGRESS["Kubernetes NGINX Ingress Controller\n(TLS Termination & Host Routing)"]:::existingCore
        AUTH_ROUTER["FastAPI Ingestion & Anti-Spoofing Gateway\n• Validates Bearer Tokens & Scopes\n• Injects Provenance Headers\n• Distinguishes Machine vs Human Calls"]:::existingCore

        M1_MCP -->|"REST /api/v1/orchestration/scan\n(Bearer st_pat_... | X-Trigger: IDE_LOCAL_MCP)"| INGRESS
        M2_CLI -->|"REST /api/v1/orchestration/scan\n(Bearer st_ci_... | X-Trigger: CI_CD_PIPELINE)"| INGRESS
        UI_PORTAL -->|"REST & SSE Streaming\n(User JWT Session Cookie)"| INGRESS

        INGRESS --> AUTH_ROUTER
    end

    %% =========================================================================
    %% TIER 3: HIGH-PERFORMANCE WORKLOAD QUEUE & CACHING TIER
    %% =========================================================================
    subgraph TIER3["TIER 3: HIGH-PERFORMANCE SCALING & BROKER TIER [NEW]"]
        REDIS_CACHE[("⚡ Redis In-Memory Cache\n• Fleet Dashboard Stats (< 5ms)\n• Project Compliance Scores\n• Security Module Catalog\n(TTL: 30s - 60s)")]:::newExtension
        
        REDIS_BROKER["🔄 Redis Message Broker & Queue Isolator\n• Concurrency Semaphores (Max 2 scans/project)"]:::newExtension
        
        Q_FAST["Queue A: queue_ide_fast\n(Concurrency: 16 | Target: < 2s)"]:::newExtension
        Q_PIPELINE["Queue B: queue_ci_pipeline\n(Concurrency: 8 | Target: < 15s)"]:::newExtension
        Q_HEAVY["Queue C: queue_heavy_audit\n(Concurrency: 2 | Deep Scans)"]:::newExtension

        AUTH_ROUTER -->|"Fast Read Queries (< 5ms)"| REDIS_CACHE
        AUTH_ROUTER -->|"Fast Job Dispatch (HTTP 202 Accepted in 30ms)"| REDIS_BROKER
        REDIS_BROKER --> Q_FAST
        REDIS_BROKER --> Q_PIPELINE
        REDIS_BROKER --> Q_HEAVY
    end

    %% =========================================================================
    %% TIER 4: SENTINEL APPLICATION SERVICES & MONOLITH ENGINE
    %% =========================================================================
    subgraph TIER4["TIER 4: APPLICATION CORE & ORCHESTRATION (FastAPI)"]
        direction TB

        SVC_IAM["IAM & Role Governance\n(LWCG2390 Exclusive Switcher)"]:::existingCore
        SVC_PORTFOLIO["Project Portfolio Service\n(Metadata, Owners, Criticality)"]:::existingCore
        SVC_GIT["Git Clone & Workspace Service\n(Secure Clone / Checkout into /code/data)"]:::existingCore
        DIFF_SCANNER["⚡ Differential Git-Diff Engine\n(Only scans modified files -> 10x Speedup)"]:::newExtension

        GUARD_PHP{"🚨 PRE-SCAN GUARD\nOrange Baseline v4.2 §7.3\n(Detects *.php, composer.json)"}:::policyBlock

        AUTH_ROUTER --> SVC_IAM
        AUTH_ROUTER --> SVC_PORTFOLIO
        Q_FAST & Q_PIPELINE & Q_HEAVY --> DIFF_SCANNER
        DIFF_SCANNER --> SVC_GIT
        SVC_GIT --> GUARD_PHP

        GUARD_PHP -->|"❌ PHP Detected"| BLOCK_ABORT["ABORT SCAN & LOCK RECORD\n• Set scan_status = BLOCKED_PROHIBITED_STACK\n• Set compliance_score = 0.0%\n• Raise HTTP 403 Forbidden\n• Emit SystemAuditEvent"]:::policyBlock
    end

    %% =========================================================================
    %% TIER 5: LANGGRAPH MULTI-ENGINE SECURITY HARNESS
    %% =========================================================================
    subgraph TIER5["TIER 5: LANGGRAPH MULTI-ENGINE SCANNER WORKFLOW"]
        direction TB

        GUARD_PHP -->|"✅ Clean Stack (Non-PHP)"| PREFLIGHT["1. Preflight & Coverage Ledger\n(coverage-ledger.json initialized)"]:::existingEngine
        
        subgraph ENGINES["2. Parallel Rule-Backed Analysis Workers"]
            E_SAST["Semgrep Enterprise\n(SAST Engine)"]:::existingEngine
            E_SCA["Trivy SBOM Guard\n(SCA Dependencies)"]:::existingEngine
            E_SEC["TruffleHog Scanner\n(Secrets & Keys)"]:::existingEngine
            E_DAST["OWASP ZAP Daemon\n(Dynamic DAST)"]:::existingEngine
            E_IAC["Checkov Scanner\n(IaC & Terraform)"]:::existingEngine
            E_AI["Sentinel Prompt Shield\n(LLM & AI Safety)"]:::existingEngine
            E_API["Schemathesis Fuzzer\n(API & BOLA)"]:::existingEngine
            E_PRIV["Microsoft Presidio\n(GDPR & PII)"]:::existingEngine
        end

        PREFLIGHT --> ENGINES

        AGGREGATOR["3. Finding Aggregation & Deduplication\n(Maps CWE, CVSS & Module IDs)"]:::existingEngine
        VERIFIER["4. PoC Verification Heuristics\n(Eliminates False Positives)"]:::existingEngine
        DELTA_GATE["5. Delta Gate & Attestation Generator\n(Computes Compliance Score & Mathematical Formula)"]:::existingEngine

        ENGINES --> AGGREGATOR
        AGGREGATOR --> VERIFIER
        VERIFIER --> DELTA_GATE
    end

    %% =========================================================================
    %% TIER 6: DATA PERSISTENCE & AUDIT LEDGER TIER
    %% =========================================================================
    subgraph TIER6["TIER 6: PERSISTENCE & CRYPTOGRAPHIC LEDGER"]
        direction TB

        PGBOUNCER["PgBouncer Connection Pooler\n(Transaction Pooling | 1,000+ Clients -> 25 DB Conns)"]:::newExtension

        subgraph PG_CLUSTER["PostgreSQL 16 Enterprise Cluster (Percona Operator)"]
            T_PROJECTS[("projects\n• id, name, domain, tier")]:::existingDB
            T_SCANS[("scans\n• id, score, decision\n• source_context (JSON Provenance)\n• channel (CI / UI / IDE)")]:::existingDB
            T_FINDINGS[("findings\n• id, cve, severity, line")]:::existingDB
            T_REPORTS[("security_reports\n• id, sha256_digest, pdf")]:::existingDB
            T_AUDIT[("system_audit_events\n• actor, action, channel, digest")]:::existingDB
        end

        DELTA_GATE --> PGBOUNCER
        SVC_PORTFOLIO & SVC_IAM --> PGBOUNCER
        BLOCK_ABORT --> PGBOUNCER
        PGBOUNCER --> T_PROJECTS & T_SCANS & T_FINDINGS & T_REPORTS & T_AUDIT
    end

    %% =========================================================================
    %% ASYNCHRONOUS FEEDBACK & EVENT LOOPBACK
    %% =========================================================================
    DELTA_GATE -.->|"Real-Time SSE Stream"| UI_PORTAL
    DELTA_GATE -.->|"Exit Code (0/1) & JSON Results"| M2_CLI
    DELTA_GATE -.->|"In-Editor Summary Markdown"| M1_MCP
    REDIS_CACHE -.->|"Sub-5ms UI Hydration"| UI_PORTAL
```

---

## 2. Master End-to-End Operational Process Flow Diagram

This flow diagram maps the complete lifecycle of a software change through all three process streams: **Developer Shift-Left**, **Automated CI/CD Pipeline Gate**, and **SecOps Web Governance**.

```mermaid
flowchart TD
    %% =========================================================================
    %% STYLING
    %% =========================================================================
    classDef existingStep fill:#1e293b,stroke:#ff7900,stroke-width:2px,color:#ffffff;
    classDef newStep fill:#00e5ff,stroke:#00838f,stroke-width:2.5px,color:#000000,font-weight:bold;
    classDef decisionStep fill:#0f172a,stroke:#3b82f6,stroke-width:2px,color:#ffffff;
    classDef blockStep fill:#dc2626,stroke:#7f1d1d,stroke-width:2.5px,color:#ffffff,font-weight:bold;
    classDef passStep fill:#16a34a,stroke:#14532d,stroke-width:2.5px,color:#ffffff,font-weight:bold;

    %% =========================================================================
    %% STREAM 1: DEVELOPER SHIFT-LEFT (IDE WORKFLOW)
    %% =========================================================================
    subgraph STREAM1["PROCESS 1: DEVELOPER SHIFT-LEFT (IN-EDITOR WORKFLOW)"]
        direction TB

        DEV_START(["Developer writing feature code in Cursor / VS Code"]):::existingStep
        DEV_SAVE["Developer requests in-editor scan\nor saves modified buffer"]:::newStep

        CHK_PHP_IDE{"Does code contain\nPHP or composer.json?\n(Orange Baseline §7.3)"}:::decisionStep

        BLOCK_PHP_IDE["🚨 IDE ALERT: ARCHITECTURAL VIOLATION\nPHP is strictly prohibited at Orange!\nAction: Migrate to Python/TypeScript/Go"]:::blockStep

        SCAN_DIFF_IDE["Module 1 (MCP) triggers differential AST scan\nvia FastAPI backend (Target: < 2 seconds)"]:::newStep

        CHK_VULN_IDE{"Any Security Findings\n(SQLi, Secrets, CVEs)?"}:::decisionStep

        AUTO_PATCH["Cursor AI presents 1-Click Code Patch\n(e.g., parameterized query statement)"]:::newStep
        DEV_APPLY["Developer accepts patch in editor;\nre-scans to verify clean state"]:::newStep
        DEV_COMMIT["Developer runs: git commit -m 'feat: clean code'\nand pushes branch to GitLab"]:::passStep

        DEV_START --> DEV_SAVE
        DEV_SAVE --> CHK_PHP_IDE
        CHK_PHP_IDE -->|"YES (Prohibited)"| BLOCK_PHP_IDE
        CHK_PHP_IDE -->|"NO (Clean Stack)"| SCAN_DIFF_IDE
        SCAN_DIFF_IDE --> CHK_VULN_IDE
        CHK_VULN_IDE -->|"Flaws Detected"| AUTO_PATCH
        AUTO_PATCH --> DEV_APPLY
        DEV_APPLY --> SCAN_DIFF_IDE
        CHK_VULN_IDE -->|"0 Flaws Found"| DEV_COMMIT
    end

    %% =========================================================================
    %% STREAM 2: GITLAB CI/CD PIPELINE SECURITY GATE
    %% =========================================================================
    subgraph STREAM2["PROCESS 2: GITLAB CI/CD PRE-DEPLOY SECURITY GATE (RUNNER WORKFLOW)"]
        direction TB

        DEV_COMMIT -->|"git push origin feature/auth\n(Creates Merge Request)"| CI_TRIGGER(["GitLab Pipeline Triggered on Runner"]):::existingStep

        CI_BUILD["Stage 1: Build & Compile OCI Container"]:::existingStep
        CI_TEST["Stage 2: Execute Unit & Integration Tests"]:::existingStep
        CI_GATE_START["Stage 3: security-gate\nExecutes: python sentinel_ci_gate.py"]:::newStep

        CHK_PHP_CI{"Orange Baseline §7.3\nPHP Pre-Scan Guard"}:::decisionStep

        BLOCK_PHP_CI["🚨 PIPELINE HARD BLOCK (Exit Code 2)\nProhibited PHP code detected in repo.\nRelease terminated immediately!"]:::blockStep

        RUN_ENGINES["FastAPI runs Differential AST Scan:\n• Semgrep SAST\n• Trivy SCA SBOM\n• TruffleHog Secrets\n(Target: < 15 seconds)"]:::newStep

        EVAL_THRESH{"Evaluate Security Gate Criteria:\n• Critical Flaws == 0?\n• Compliance Score >= 85.0%?"}:::decisionStep

        BLOCK_GATE_CI["❌ SECURITY GATE FAILED (Exit Code 1)\n• Generates security-gate-report.xml\n• Posts failures to GitLab MR Widget\n• Pipeline HALTED before deploy!"]:::blockStep

        PASS_GATE_CI["✅ SECURITY GATE PASSED (Exit Code 0)\n• Emits clean JUnit XML\n• Stores scan record (channel: CI_CD_PIPELINE)\n• Deployment Authorized!"]:::passStep

        CI_DEPLOY["Stage 4: deploy_production\nKubernetes Helm upgrade executes.\nRelease goes live!"]:::passStep

        CI_TRIGGER --> CI_BUILD
        CI_BUILD --> CI_TEST
        CI_TEST --> CI_GATE_START
        CI_GATE_START --> CHK_PHP_CI
        CHK_PHP_CI -->|"PHP Found"| BLOCK_PHP_CI
        CHK_PHP_CI -->|"Clean Stack"| RUN_ENGINES
        RUN_ENGINES --> EVAL_THRESH
        EVAL_THRESH -->|"Violates Threshold"| BLOCK_GATE_CI
        EVAL_THRESH -->|"Meets Threshold"| PASS_GATE_CI
        PASS_GATE_CI --> CI_DEPLOY
    end

    %% =========================================================================
    %% STREAM 3: SENTINEL WEB CONSOLE & GOVERNANCE
    %% =========================================================================
    subgraph STREAM3["PROCESS 3: SECOPS WEB APPLICATION GOVERNANCE & ATTESTATION"]
        direction TB

        SEC_OPEN(["SecOps Admin (LWCG2390) opens Sentinel Web Portal"]):::existingStep

        VIEW_KPI["Admin views Tri-Stream KPI Dashboard:\n• 🚀 CI/CD Gate Pass Rate (91.4%)\n• ⚡ Developer Pre-Commit Savings (48 flaws)\n• 🖥️ SecOps Attestation Rate (98%)"]:::newStep

        FILTER_FLEET["Admin clicks '🚀 GitLab CI' Channel Filter Tab\nInspects pipeline runs without developer IDE noise"]:::newStep

        CHK_REVIEW{"Is Manual Review or\nException Required?"}:::decisionStep

        SIMULATE_SCORE["Admin opens Score Recovery Simulator:\n• Evaluates 'What-If' patch impact\n• Applies 70% WAF compensating offset"]:::existingStep

        DISPATCH_REPORT["AppSec Engineer clicks 'Send for Evaluation'\n(ReportLiveStatusModal updates in real time)"]:::existingStep

        DECISION_GATE["Security Admin / CISO reviews DecisionGate.tsx:\n• Approves Deployment OR\n• Grants 30-Day Time-Bounded Risk Waiver"]:::existingStep

        CRYPTO_SIGN["Cryptographic Gate Finalization:\n• Generates SHA-256 Attestation Seal\n• Locks immutable SystemAuditEvent\n• Fully audit-ready for PCI-DSS & ISO 27001"]:::passStep

        SEC_OPEN --> VIEW_KPI
        VIEW_KPI --> FILTER_FLEET
        FILTER_FLEET --> CHK_REVIEW
        CHK_REVIEW -->|"Score Optimization"| SIMULATE_SCORE
        SIMULATE_SCORE --> DISPATCH_REPORT
        CHK_REVIEW -->|"Direct Review"| DISPATCH_REPORT
        DISPATCH_REPORT --> DECISION_GATE
        DECISION_GATE --> CRYPTO_SIGN
    end

    %% =========================================================================
    %% CROSS-STREAM GOVERNANCE LOOPBACK
    %% =========================================================================
    BLOCK_GATE_CI -.->|"Failed Scan record available in UI"| FILTER_FLEET
    PASS_GATE_CI -.->|"Clean Scan dossier ingested"| FILTER_FLEET
    CRYPTO_SIGN -.->|"Attestation seal linked to project"| CI_DEPLOY
```

---

## 3. Step-by-Step Flow Description

### Stream 1: Developer Shift-Left (In-Editor)
1. **Writing Code**: Developer modifies business logic inside Cursor or VS Code.
2. **Instant Policy Guard**: Before any full scan, `sentinel_check_policy_php` verifies that no prohibited `.php` files or `composer.json` manifests exist.
3. **Differential In-Editor Scan**: The FastMCP connector sends the active buffer to the FastAPI backend, executing a fast AST diff scan in **under 2 seconds**.
4. **1-Click AI Patching**: If a flaw (e.g. SQL injection) is detected, the IDE LLM automatically offers an approved, parameterized fix.
5. **Clean Git Commit**: The developer commits verified, compliant code to Git, preventing vulnerable commits from ever reaching the remote repository.

---

### Stream 2: GitLab CI/CD Pre-Deploy Security Gate (Automation)
1. **Pipeline Ingestion**: A Merge Request or push to `main` triggers `.gitlab-ci.yml`.
2. **Security Gate Execution**: Following build and unit tests, the `security-gate` stage runs `python sentinel_ci_gate.py`.
3. **Policy Gatekeeping**:
   - If PHP is detected &rarr; **Immediate Hard Block (Exit Code 2)**.
   - If Critical CVEs $> 0$ or Score $< 85\%$ &rarr; **Release Blocked (Exit Code 1)**.
   - If clean &rarr; **Authorized for Deployment (Exit Code 0)**.
4. **GitLab Widget Surface**: Generates `security-gate-report.xml`, displaying individual failing controls directly inside the GitLab Merge Request widget without forcing developers to dig through terminal logs.
5. **Production Deployment**: Only pipelines that successfully pass the security gate are permitted to proceed to the `deploy_production` Kubernetes stage.

---

### Stream 3: SecOps Web Application Governance (Human Oversight)
1. **Tri-Stream KPI Dashboard**: SecOps leaders view separated metrics that isolate automated pipeline pass rates from developer IDE pre-commit catches and human CISO gate reviews.
2. **Channel Filter Navigation**: Security auditors filter fleet tables by channel (`[All | 🚀 GitLab CI | 🖥️ Web UI | ⚡ IDE MCP]`), ensuring automated CI runs do not clutter human audit records.
3. **Score Recovery Simulator**: If an application requires remediation, engineers use the interactive simulator (`ScoreRecoverySimulator.tsx`) to project the compliance score boost resulting from code patches or WAF compensating offsets.
4. **Formal Decision Gate Attestation**: Security Administrators review the final dossier in `DecisionGate.tsx`, affixing a **cryptographic SHA-256 seal** that authorizes production release in full compliance with PCI-DSS v4.0 Requirement 10.
