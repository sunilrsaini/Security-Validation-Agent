# Sentinel Security Validation Platform — Master Demo Scenarios Index

Welcome to the comprehensive live demo and operational scenario documentation for the **Sentinel Security Validation Platform (Orange Boosted 5.3 Edition)**.

This index organizes all testable features, operational workflows, API endpoints, and database schemas into categorized modules located in the `DEMO/` directory.

---

## 🗂️ Scenario Category Index

```
DEMO/
├── 01_FORMAL_GATE_DECISION/             # Category 1: Formal Gate Decision Scenarios (4 Options)
│   ├── SCENARIO_01_APPROVE_DEPLOYMENT.md
│   ├── SCENARIO_02_RISK_EXCEPTION_OVERRIDE.md
│   ├── SCENARIO_03_REQUEST_CHANGES.md
│   ├── SCENARIO_04_REJECT_AND_BLOCK.md
│   └── DECISION_GATE_EXECUTION_MATRIX.md
│
├── 02_REPORT_EVALUATION_DISPATCH/       # Category 2: Attestation Report Dispatch & Live Tracking
│   └── REPORT_DISPATCH_AND_LIVE_TRACKING.md
│
├── 03_SCANNER_ENGINES_DIAGNOSTICS/      # Category 3: 13 Scanner Engines & Connectors Connection Testing
│   └── SCANNER_ENGINES_CONNECTION_TESTING.md
│
├── 04_RBAC_AND_ROLE_GOVERNANCE/         # Category 4: RBAC & LWCG2390 Exclusive Role Switching
│   └── SCENARIO_ROLE_SWITCHING_RESTRICTION.md
│
├── 05_SCORING_AND_COMPLIANCE_METRICS/   # Category 5: Security Score Calculation & Remediation
│   └── SECURITY_SCORE_CALCULATION_AND_REMEDIATION.md
│
├── 06_DEVSECOPS_PIPELINE_TESTING/       # Category 6: DevSecOps Testing Lifecycle & CI/CD Stages
│   └── DEVSECOPS_TESTING_STAGES_AND_TOOLS.md
│
├── 07_PENETRATION_TESTING_GUIDELINES/   # Category 7: Full Pentest Scope & Strict Orange PHP Policy
│   └── PENTEST_SCOPE_AND_ORANGE_PHP_PROHIBITION.md
│
├── 08_SECURITY_SKILLS_AND_REMEDIATION_ENABLEMENT/ # Category 8: Skills Enablement & Pass Strategy
│   └── SECURITY_SKILLS_AND_PASSING_STRATEGIES.md
│
├── 09_PHP_BLOCK_AND_SCORE_SIMULATOR/       # Category 9: Orange PHP Block Engine & Score Simulator
│   ├── ORANGE_PHP_HARD_BLOCK_ENGINE.md
│   └── SCORE_RECOVERY_SIMULATOR.md
│
├── 10_MCP_IDE_AND_GITLAB_CI_INTEGRATION/   # Category 10: IDE MCP Server & GitLab CI/CD Security Gate
│   ├── SENTINEL_ENTERPRISE_EXTENSIBILITY_BLUEPRINT.md # Master Comprehensive Blueprint
│   ├── STEP_BY_STEP_DEVELOPMENT_PLAN.md               # Detailed Step-by-Step Engineering Execution Plan
│   ├── GITLAB_CI_GATE_INTEGRATION_GUIDE.md            # Dedicated GitLab CI/CD Integration Manual
│   └── MCP_IDE_AND_GITLAB_CI_BLUEPRINT.md
│
├── 11_DATA_CATEGORIZATION_AND_TRANSPARENCY/ # Category 11: Pipeline vs. Web UI Data Categorization
│   └── PIPELINE_VS_UI_DATA_CATEGORIZATION.md
│
├── EXECUTIVE_PROPOSAL_MANAGER_PRESENTATION.md # Executive Briefing & Manager Decision Dossier
├── SENTINEL_COMPLETE_ARCHITECTURE_DIAGRAM.md   # Master Architecture Diagram (Existing Core + New Extensions)
├── DEMO_SCENARIOS_INDEX.md              # Master Index & Presentation Script (This Document)
└── README.md                            # Directory Quick-Start & Overview
```

---

## 📋 Category 1: Formal Gate Decision Scenarios (`01_FORMAL_GATE_DECISION`)

The **Decision Gate** (`DecisionGate.tsx`) provides CISO-grade cryptographic signing for project deployment releases. When an auditor or security administrator reviews a target project (e.g. `PRJ-MATC-87` / `matchnew`), they can submit one of 4 formal gate decisions.

| Scenario Document | Action | Verdict | Operational Impact | Database & API Persistence |
| :--- | :--- | :---: | :--- | :--- |
| [**SCENARIO_01_APPROVE_DEPLOYMENT.md**](./01_FORMAL_GATE_DECISION/SCENARIO_01_APPROVE_DEPLOYMENT.md) | **Approve Deployment** | `PASS` | Production deployment authorized; pipeline unblocked; releases proceed to Kubernetes. | `gate_decisions` table: `Approved`, `projects.scan_status = 'Approved'`, `scans.decision = 'PASS'`, SHA-256 seal. |
| [**SCENARIO_02_RISK_EXCEPTION_OVERRIDE.md**](./01_FORMAL_GATE_DECISION/SCENARIO_02_RISK_EXCEPTION_OVERRIDE.md) | **Risk Exception Override** | `CONDITIONAL_PASS` | Time-bounded waiver (e.g. 14/30 days); deployment unblocked conditionally; automated revocation SLA timer started. | `gate_decisions.risk_expiration = '2026-11-30'`, compensating controls logged, automated expiry daemon scheduled. |
| [**SCENARIO_03_REQUEST_CHANGES.md**](./01_FORMAL_GATE_DECISION/SCENARIO_03_REQUEST_CHANGES.md) | **Request Changes** | `PAUSED` | Pipeline halted; remediation ticket auto-dispatched to developers; re-scan required. | `gate_decisions` table: `Changes_Requested`, comment thread synced, Jira/GitLab MR feedback ticket pushed. |
| [**SCENARIO_04_REJECT_AND_BLOCK.md**](./01_FORMAL_GATE_DECISION/SCENARIO_04_REJECT_AND_BLOCK.md) | **Reject & Block** | `FAIL` | Hard pipeline termination; OCI image quarantined; Kubernetes admission webhook blocks deployment; CISO incident raised. | `gate_decisions` table: `Rejected_Blocked`, cluster admission blocked, SOC notification dispatched. |
| [**DECISION_GATE_EXECUTION_MATRIX.md**](./01_FORMAL_GATE_DECISION/DECISION_GATE_EXECUTION_MATRIX.md) | **Full Comparison Matrix** | *All 4* | Side-by-side comparative matrix of all 4 decisions, governance criteria, rollback procedures, and audit schemas. | Full schema mapping across 5 relational tables. |

---

## 📡 Category 2: Report Evaluation Dispatch & Live Milestone Tracking (`02_REPORT_EVALUATION_DISPATCH`)

* Document: [**REPORT_DISPATCH_AND_LIVE_TRACKING.md**](./02_REPORT_EVALUATION_DISPATCH/REPORT_DISPATCH_AND_LIVE_TRACKING.md)
* **Operational Flow**:
  1. **Security User** (Sunil Saini / AppSec Engineer) runs validation scan on `PRJ-MATC-87`.
  2. Clicks **`Send for Evaluation`** &rarr; Dispatches report to Security Admin.
  3. **Security Admin** (Elena Vance) receives real-time push notification with badge counter in header.
  4. Security Admin reviews the queue and clicks **`Accept for Evaluation`**.
  5. Security User receives push notification: *"Report accepted by Elena Vance. Evaluation in progress."*
  6. Interactive **4-Phase Live Status Modal** (`ReportLiveStatusModal.tsx`) visualizes real-time progress:
     * Phase 1: Scan & Attestation Verified
     * Phase 2: Dispatched for Evaluation
     * Phase 3: Under Security Admin Evaluation
     * Phase 4: Gate Decision Rendered & Finalized

---

## 🔍 Category 3: Scanner Engines & Connectors Diagnostics (`03_SCANNER_ENGINES_DIAGNOSTICS`)

* Document: [**SCANNER_ENGINES_CONNECTION_TESTING.md**](./03_SCANNER_ENGINES_DIAGNOSTICS/SCANNER_ENGINES_CONNECTION_TESTING.md)
* **Coverage**: All **13 Containerized Security Engines and Connectors**:
  * `SCAN-ENG-01`: Semgrep Enterprise AST (SAST)
  * `SCAN-ENG-02`: OWASP ZAP Dynamic Daemon (DAST)
  * `SCAN-ENG-03`: Trivy Software Bill of Materials (SCA & SBOM)
  * `SCAN-ENG-04`: Checkov Cloud & IaC Hardener (IaC)
  * `SCAN-ENG-05`: TruffleHog High-Entropy Guard (Secrets)
  * `SCAN-ENG-06`: SonarQube Enterprise CodeGate (Code Quality)
  * `SCAN-ENG-07`: HashiCorp Vault Secret Injector (Secrets/KMS)
  * `SCAN-ENG-08`: Sentinel Prompt Shield & LLM Guardrail (AI Security)
  * `SCAN-ENG-09`: Dockle & Rootless OCI Inspector (Containers)
  * `SCAN-ENG-10`: Schemathesis BOLA & OpenAPI Fuzzer (API Security)
  * `SCAN-ENG-11`: Microsoft Presidio PII Masker (Privacy & GDPR)
  * `SCAN-ENG-12`: Sentinel Dual-Phase PoC Verifier (Adversarial PoC)
  * `SCAN-ENG-13`: AST Surface Route Harvester (Reconnaissance)
* **Testing Methods**:
  * **Method A**: Interactive UI Modal (`ScannerEngineTestModal.tsx`) via **`Test Connection`** button on any engine card.
  * **Method B**: Concurrent Batch Probe via **`Probe All Engines (13)`** button on Tab 3 of Platform Console.
  * **Method C**: REST API Endpoints (`POST /api/v1/audit/scanner-integrations/{id}/test` and `/test-all`).

---

## 🛡️ Category 4: Role-Based Access Control (RBAC) & Governance (`04_RBAC_AND_ROLE_GOVERNANCE`)

* Document: [**SCENARIO_ROLE_SWITCHING_RESTRICTION.md**](./04_RBAC_AND_ROLE_GOVERNANCE/SCENARIO_ROLE_SWITCHING_RESTRICTION.md)
* **Governing Rule**:
  * **Role switching & simulation is strictly restricted to System Admin username `LWCG2390` only.**
  * All other users (e.g. `elena.vance`, `devsecops_svc`, auditors) are strictly locked to their assigned role.
* **UI & Behavioral Controls**:
  * Header dropdown displays role simulator options only when `primaryUser.username === 'LWCG2390'`.
  * Amber alert banner informs the administrator when in simulation mode: *"Simulating Role: Security User"*.
  * **`Exit Simulation & Revert to System Admin`** button safely restores full administrative authority.

---

## 📊 Category 5: Security Scoring & Compliance Metrics (`05_SCORING_AND_COMPLIANCE_METRICS`)

* Document: [**SECURITY_SCORE_CALCULATION_AND_REMEDIATION.md**](./05_SCORING_AND_COMPLIANCE_METRICS/SECURITY_SCORE_CALCULATION_AND_REMEDIATION.md)
* **Core Topics**:
  * **Mathematical Analysis of the 5% Score**: Exact deduction breakdown for target `matchnew` with 7 Critical, 8 High, 0 Medium, and 2 Low vulnerabilities.
  * **Governance Contradiction Resolution**: How to prevent/reconcile a project being marked `Approved` while bearing a `CRITICAL` 5% score.
  * **Industry Standard Formulas**: CVSS-weighted penalty models, CIS/ISO 27001 control checklists, and Orange composite scoring models.
  * **Phased Remediation Trajectory**: Trajectory modeling showing score recovery from `5%` &rarr; `61%` &rarr; `99%` &rarr; `100%`.
  * **Platform Architecture Recommendations**: Decoupled checklist compliance vs. vulnerability health, dynamic sigmoid functions, and automated gate enforcement guards.

---

## ⚙️ Category 6: DevSecOps Testing Lifecycle (`06_DEVSECOPS_PIPELINE_TESTING`)

* Document: [**DEVSECOPS_TESTING_STAGES_AND_TOOLS.md**](./06_DEVSECOPS_PIPELINE_TESTING/DEVSECOPS_TESTING_STAGES_AND_TOOLS.md)
* **Testing Stages**:
  * **Phase 1: Local Pre-Commit**: Pre-commit secret scanning with Gitleaks & TruffleHog.
  * **Phase 2: CI Commit & Build**: SAST (Semgrep/SonarQube), SCA SBOM (Trivy), IaC Security (Checkov), License compliance.
  * **Phase 3: Artifact Packaging**: Container hardening (Dockle), Distroless base standards, Cosign cryptographic signing.
  * **Phase 4: Staging / CD**: DAST (OWASP ZAP), API Contract Fuzzing (Schemathesis), OPA Gatekeeper / Kyverno Admission webhooks, Vault secret brokering.
  * **Phase 5: Production Runtime**: eBPF kernel intrusion defense (Falco), mTLS service mesh telemetry, continuous CSPM.

---

## 🎯 Category 7: Penetration Testing Guidelines & PHP Prohibition (`07_PENETRATION_TESTING_GUIDELINES`)

* Document: [**PENTEST_SCOPE_AND_ORANGE_PHP_PROHIBITION.md**](./07_PENETRATION_TESTING_GUIDELINES/PENTEST_SCOPE_AND_ORANGE_PHP_PROHIBITION.md)
* **Strict Orange Enterprise Rule**:
  * **PHP is strictly prohibited** across all modern services. Any project containing PHP artifacts triggers an immediate **`DIRECT BLOCK WITHOUT SCANNING`** verdict, aborting the release pipeline.
* **10-Domain Penetration Testing Scope (OWASP WSTG v4.2 & PTES)**:
  * Information Gathering, Authentication & MFA bypass, JWT & Session security, BOLA/IDOR & Authorization, Injection attacks (SQLi, OS command, SSRF, SSTI), Client-side DOM-XSS, Business logic race conditions, GraphQL & API attack surfaces, Weak cryptography, and Container/Cloud escapes.

---

## 🚀 Category 8: Security Enablement & Project Passing Strategy (`08_SECURITY_SKILLS_AND_REMEDIATION_ENABLEMENT`)

* Document: [**SECURITY_SKILLS_AND_PASSING_STRATEGIES.md**](./08_SECURITY_SKILLS_AND_REMEDIATION_ENABLEMENT/SECURITY_SKILLS_AND_PASSING_STRATEGIES.md)
* **Pillars of Success**:
  * **Developer Enablement**: Security Champions network and hands-on lab training (PortSwigger, Secure Code Warrior).
  * **Shift-Left Real-Time Tooling**: SonarLint IDE linting and pre-commit secret hooks.
  * **Architecture Governance**: STRIDE threat modeling and Orange Security Baseline v4.2 checklists.
  * **Passing Strategy**: Critical-first triage (5% &rarr; 99%), automated 1-click diffs, differential re-scans, and compensating controls under formal waivers.

---

## ⏱️ Recommended 10-Minute Executive Presentation Script

For executive stakeholders, security leads, and auditors, follow this chronological 10-minute demonstration:

```
+-----------------------------------------------------------------------------------------+
| Minute  | Scenario                           | Key Takeaway                               |
+---------+------------------------------------+--------------------------------------------+
| 00 - 02 | Category 4: RBAC & Governance      | Demonstrate LWCG2390 role simulation;      |
|         | (SCENARIO_ROLE_SWITCHING_RESTRICTION) demonstrate locked menu for other users.  |
|         |                                    |                                            |
| 02 - 04 | Category 2: Evaluation Dispatch    | Switch to Security User; dispatch report;   |
|         | (REPORT_DISPATCH_AND_LIVE_TRACKING)| switch to Security Admin; accept report;   |
|         |                                    | open live 4-phase milestone modal.         |
|         |                                    |                                            |
| 04 - 07 | Category 1: Formal Gate Decision   | Open Decision Gate for PRJ-MATC-87;        |
|         | (SCENARIO_01 to SCENARIO_04)       | demonstrate mandatory justification check; |
|         |                                    | submit "Approve" (or "Exception Override");|
|         |                                    | verify database persistence & SHA-256 seal.|
|         |                                    |                                            |
| 07 - 09 | Category 3: Scanner Diagnostics    | Open Platform Console -> Tab 3;            |
|         | (SCANNER_ENGINES_CONNECTION_TESTING)click "Test Connection" for Semgrep AST;   |
|         |                                    | click "Probe All Engines (13)" batch probe.|
|         |                                    |                                            |
| 09 - 10 | Wrap-up & Audit Trail              | Show PostgreSQL system_audit_events table; |
|         |                                    | review Orange Boosted 5.3 compliance.      |
+-----------------------------------------------------------------------------------------+
```

---

## 🚫 Category 9: Orange PHP Block Engine & Score Recovery Simulator (`09_PHP_BLOCK_AND_SCORE_SIMULATOR`)

* Documents:
  * [**ORANGE_PHP_HARD_BLOCK_ENGINE.md**](./09_PHP_BLOCK_AND_SCORE_SIMULATOR/ORANGE_PHP_HARD_BLOCK_ENGINE.md):
    * **Policy**: Orange Enterprise Baseline v4.2 §7.3 mandates that PHP is strictly prohibited across all business units.
    * **Engine**: The system inspects source files (`*.php`), package manifests (`composer.json`), and container specs (`FROM php`) before executing any scanner.
    * **Action**: Sets `scan_status = 'BLOCKED_PROHIBITED_STACK'`, logs `PROHIBITED_TECH_STACK_PHP` audit event, returns `HTTP 403 Forbidden`, and renders a pulsating crimson banner.
  * [**SCORE_RECOVERY_SIMULATOR.md**](./09_PHP_BLOCK_AND_SCORE_SIMULATOR/SCORE_RECOVERY_SIMULATOR.md):
    * **Component**: Interactive real-time score recovery widget (`ScoreRecoverySimulator.tsx`).
    * **Formula**: $\text{Score} = \max(0, 100 - (C \times 8.0 + H \times 4.8 + M \times 2.0 + L \times 0.3))$.
    * **WAF Shield**: Compensating control checkbox provides a 70% residual penalty discount.
    * **Integration**: Accessible directly by clicking any project score badge in the fleet table or via the "Score Simulator" tab in `ProjectDetailsDrawer.tsx`.

---

## 🔌 Category 10: IDE MCP Server & GitLab CI/CD Pre-Deploy Security Gate (`10_MCP_IDE_AND_GITLAB_CI_INTEGRATION`)

* Document: [**MCP_IDE_AND_GITLAB_CI_BLUEPRINT.md**](./10_MCP_IDE_AND_GITLAB_CI_INTEGRATION/MCP_IDE_AND_GITLAB_CI_BLUEPRINT.md)
  * **Shift-Left (IDE MCP Server)**: Exposes a standardized Model Context Protocol server (`sentinel_mcp_server.py`) for Cursor, VS Code, and JetBrains. Developers can invoke `sentinel_scan_file`, `sentinel_check_policy`, and `sentinel_simulate_recovery` in real time while typing, powered by the same FastAPI backend without code duplication.
  * **Shift-Right (GitLab CI/CD Gate)**: Mandatory `security-gate` stage in `.gitlab-ci.yml` running `sentinel_ci_gate.py`. Blocks deployment with `exit 1` if Critical CVEs $> 0$, compliance score $< 85\%$, or Orange Baseline §7.3 prohibited stacks (PHP) are detected. Emits native `gl-sast-report.json` and JUnit test artifacts.

---

## 📊 Category 11: Pipeline vs. Web UI Data Categorization & Transparency (`11_DATA_CATEGORIZATION_AND_TRANSPARENCY`)

* Document: [**PIPELINE_VS_UI_DATA_CATEGORIZATION.md**](./11_DATA_CATEGORIZATION_AND_TRANSPARENCY/PIPELINE_VS_UI_DATA_CATEGORIZATION.md)
  * **3-Dimensional Categorization Matrix**: Classifies all system events by **Trigger Origin** (`CI_CD_PIPELINE`, `UI_PORTAL_MANUAL`, `IDE_LOCAL_MCP`, `SCHEDULED_REGRESSION`), **Activity Type** (`AUTOMATED_BUILD_GATE`, `MANUAL_DEEP_AUDIT`, `SCORE_SIMULATION`, `COMPENSATING_OVERRIDE`, `FORMAL_GATE_DECISION`), and **Lifecycle Stage** (`DEV_LOCAL`, `CI_PRE_MERGE`, `CI_PRE_DEPLOY`, `PROD_RUNNING`).
  * **Data Model & Provenance JSON**: `scans` table and `system_audit_events` store origin-specific metadata (GitLab pipeline/job IDs, commit SHA, runner name vs. UI operator ID, role, session ID, MFA method).
  * **API Token & Header Defense**: Project CI Tokens cannot sign formal human gate decisions; UI user sessions cannot forge automated CI runner jobs.
  * **Orange Boosted 5.3 UX Transparency**: Fleet views and history logs feature dedicated channel filter tabs and color-coded badges (🚀 Purple for CI/CD, 🖥️ Orange for UI Operator, ⚡ Cyan for IDE MCP) for non-repudiation and audit readiness.

---

## 🛠️ Verification & Testing Commands

To verify frontend build integrity:
```powershell
npm run build --prefix sentinel-security-validation_Latest
```

To run the backend FastAPI test suite:
```powershell
cd sentinel-security-backend
.venv\Scripts\pytest
```

To test backend gate decision persistence:
```powershell
.venv\Scripts\python.exe scratch\test_decision.py
```

