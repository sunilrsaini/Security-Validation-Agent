# Sentinel Security Validation Platform — Demonstration Hub

This directory contains the demonstration materials, executive documentation, architectural diagrams, and scenario playbooks for the **Sentinel Security Validation Platform (Orange Boosted 5.3 Edition)**.

---

## 📂 Directory Structure & Scenario Categories

```
DEMO/
│
├── 01_FORMAL_GATE_DECISION/             # Category 1: Formal Gate Decision Scenarios
│   ├── SCENARIO_01_APPROVE_DEPLOYMENT.md
│   ├── SCENARIO_02_RISK_EXCEPTION_OVERRIDE.md
│   ├── SCENARIO_03_REQUEST_CHANGES.md
│   ├── SCENARIO_04_REJECT_AND_BLOCK.md
│   └── DECISION_GATE_EXECUTION_MATRIX.md
│
├── 02_REPORT_EVALUATION_DISPATCH/       # Category 2: Attestation Report Dispatch & Live Tracking
│   └── REPORT_DISPATCH_AND_LIVE_TRACKING.md
│
├── 03_SCANNER_ENGINES_DIAGNOSTICS/      # Category 3: Scanner Engines Connection & Health Probes
│   └── SCANNER_ENGINES_CONNECTION_TESTING.md
│
├── 04_RBAC_AND_ROLE_GOVERNANCE/         # Category 4: Role-Based Access Control & LWCG2390 Switcher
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
├── DEMO_SCENARIOS_INDEX.md              # Master Index & 10-Minute Executive Presentation Script
├── SVA_Project_Presentation.pptx        # Executive Slide Deck Presentation
└── architecture_diagram.png             # Sentinel High-Level Architecture Diagram
```

---

## 🚀 Quick Navigation

* **Start Here for Presentations**: [**DEMO_SCENARIOS_INDEX.md**](./DEMO_SCENARIOS_INDEX.md) — Complete 10-minute presentation guide with timings, talking points, and screen transitions.
* **Formal Gate Decision Matrix**: [**01_FORMAL_GATE_DECISION/DECISION_GATE_EXECUTION_MATRIX.md**](./01_FORMAL_GATE_DECISION/DECISION_GATE_EXECUTION_MATRIX.md) — Complete operational comparison across all 4 gate outcomes.
* **Report Evaluation Dispatch & Live Tracking**: [**02_REPORT_EVALUATION_DISPATCH/REPORT_DISPATCH_AND_LIVE_TRACKING.md**](./02_REPORT_EVALUATION_DISPATCH/REPORT_DISPATCH_AND_LIVE_TRACKING.md) — Workflow between Security User and Security Admin with 4-phase live tracker.
* **Engine Connection Testing**: [**03_SCANNER_ENGINES_DIAGNOSTICS/SCANNER_ENGINES_CONNECTION_TESTING.md**](./03_SCANNER_ENGINES_DIAGNOSTICS/SCANNER_ENGINES_CONNECTION_TESTING.md) — Diagnostic testing guide for all 13 containerized engines and mTLS endpoints.
* **RBAC & Role Governance**: [**04_RBAC_AND_ROLE_GOVERNANCE/SCENARIO_ROLE_SWITCHING_RESTRICTION.md**](./04_RBAC_AND_ROLE_GOVERNANCE/SCENARIO_ROLE_SWITCHING_RESTRICTION.md) — Strict security enforcement restricting role switching to username `LWCG2390`.
* **Security Scoring & Remediation**: [**05_SCORING_AND_COMPLIANCE_METRICS/SECURITY_SCORE_CALCULATION_AND_REMEDIATION.md**](./05_SCORING_AND_COMPLIANCE_METRICS/SECURITY_SCORE_CALCULATION_AND_REMEDIATION.md) — Mathematical evaluation of the 5% score, finding weighting, and remediation trajectory.
* **DevSecOps Pipeline Testing**: [**06_DEVSECOPS_PIPELINE_TESTING/DEVSECOPS_TESTING_STAGES_AND_TOOLS.md**](./06_DEVSECOPS_PIPELINE_TESTING/DEVSECOPS_TESTING_STAGES_AND_TOOLS.md) — End-to-end 5-phase CI/CD pipeline security testing lifecycle and tooling.
* **Penetration Testing & Orange PHP Policy**: [**07_PENETRATION_TESTING_GUIDELINES/PENTEST_SCOPE_AND_ORANGE_PHP_PROHIBITION.md**](./07_PENETRATION_TESTING_GUIDELINES/PENTEST_SCOPE_AND_ORANGE_PHP_PROHIBITION.md) — Complete 10-domain pentest scope and the strict rule directly blocking any PHP project without scanning.
* **Security Skills & Project Passing Strategy**: [**08_SECURITY_SKILLS_AND_REMEDIATION_ENABLEMENT/SECURITY_SKILLS_AND_PASSING_STRATEGIES.md**](./08_SECURITY_SKILLS_AND_REMEDIATION_ENABLEMENT/SECURITY_SKILLS_AND_PASSING_STRATEGIES.md) — Developer enablement, Security Champions, IDE linting, and critical-first remediation.
* **PHP Prohibition & Score Recovery Simulator**: [**09_PHP_BLOCK_AND_SCORE_SIMULATOR/ORANGE_PHP_HARD_BLOCK_ENGINE.md**](./09_PHP_BLOCK_AND_SCORE_SIMULATOR/ORANGE_PHP_HARD_BLOCK_ENGINE.md) & [**SCORE_RECOVERY_SIMULATOR.md**](./09_PHP_BLOCK_AND_SCORE_SIMULATOR/SCORE_RECOVERY_SIMULATOR.md) — Orange architectural policy hard block for PHP and interactive client-side score elevation simulator.
* **IDE MCP Server & GitLab CI/CD Security Gate**: [**10_MCP_IDE_AND_GITLAB_CI_INTEGRATION/MCP_IDE_AND_GITLAB_CI_BLUEPRINT.md**](./10_MCP_IDE_AND_GITLAB_CI_INTEGRATION/MCP_IDE_AND_GITLAB_CI_BLUEPRINT.md) — Complete architecture and code blueprints for shift-left in-editor MCP scanning and pre-deploy GitLab CI gatekeeping.
* **Pipeline vs. Web UI Data Categorization**: [**11_DATA_CATEGORIZATION_AND_TRANSPARENCY/PIPELINE_VS_UI_DATA_CATEGORIZATION.md**](./11_DATA_CATEGORIZATION_AND_TRANSPARENCY/PIPELINE_VS_UI_DATA_CATEGORIZATION.md) — 3-dimensional data categorization matrix, origin verification, and visual channel attribution across CI runners, UI operators, and IDEs.

---

## 🎨 Design & Standards Compliance
* Built according to **Orange Boosted 5.3** design standards and accessibility guidelines.
* Strict compliance with the official Orange color palette (`#ff7900` Orange, `#000000` Black, `#121212` Dark Neutral, `#ffffff` White).
* Cryptographic attestation audit trail backed by PostgreSQL and SHA-256 digital seals.

