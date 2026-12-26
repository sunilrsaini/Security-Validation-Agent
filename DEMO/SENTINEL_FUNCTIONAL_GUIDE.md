# Sentinel Security Validation (SVA) — Functional & User Workflow Guide

**Audience:** Orange management, security team, project owners, developers, and demo participants  
**Purpose:** Explain the business use case, user-facing behavior, SDLC fit, end-to-end use cases, expected outputs, and current operational boundaries.

> **Demo truth statement.** This guide describes the present application behavior visible in the workspace. Some labels and screen controls describe intended capabilities that are not fully wired to an external service. The current backend worker tools are predominantly repository-text pattern checks. Verify that a scan is connected to the expected backend before presenting its outcome as a real assessment.

## 1. Business use case

Sentinel is intended to give Orange's product and security teams a shared workflow for finding and prioritizing software security issues earlier in delivery. It brings project context, automated code/configuration checks, finding evidence, remediation guidance, and security review into one application.

### The business problem

Without a common workflow, security findings can be fragmented across repositories, scanners, spreadsheets, and teams. That makes it harder to answer:

- Which applications have been assessed, and against what scope?
- Which findings are critical or overdue, and who owns remediation?
- Which checks were run for a particular project and release?
- What was fixed, what remains open, and what decision was made?
- Which risks need a human security review rather than an automatic conclusion?

### What Sentinel contributes

| Business outcome | How the application supports it |
|---|---|
| Shared project inventory | Stores project/repository context, owners, domains/types, classification, criticality, tags, and scan summaries. |
| More consistent checks | Offers a configurable worker selection and catalog/checklist mapping, with domain/category recommendations. |
| Earlier issue visibility | Scans a selected repository branch and presents candidate findings with locations and remediation text. |
| Faster triage | Groups findings by module, severity, status, project, and scan; provides report and annotation surfaces. |
| Better release conversations | Produces a gate outcome and score for review, based on findings considered confirmed by current rules. |
| Evidence retention | Stores scans, findings, reports, and reviewer annotations in PostgreSQL and can generate report artifacts. |

This is a **security validation and governance aid**, not an automated guarantee that software is secure or compliant.

### Management-ready summary

> **Sentinel gives Orange teams a shared way to register applications, run repeatable repository security checks, route findings to owners, and review remediation evidence before release.**

The business outcome is earlier visibility and a more consistent security process—not the removal of security engineers or a promise that an automated scan can find every issue. The current implementation provides project/scan records, pattern-based checks, finding/report views, and an application-calculated gate decision. External scanner services and automatic release blocking must be validated and integrated separately.

### How Sentinel helps the security team

| Security-team challenge | Sentinel contribution | Human/security-team responsibility |
|---|---|---|
| Fragmented project and scan context | Central project inventory with repository, owner, classification, criticality, and scan history | Keep scope, owners, and classification accurate. |
| Repetitive first-pass review | Repeatable repository checks across selected security domains | Validate the evidence, reachability, and real-world impact. |
| Findings without clear ownership | Finding records include project, source location, category, severity, and remediation guidance | Assign a developer owner, due date, and priority. |
| Unclear remediation status | Scan history, reports, and annotation surfaces support review and follow-up | Confirm the fix in code and close only after a re-scan or other suitable evidence. |
| Late security feedback | The recommended SDLC placement is branch/merge-request validation before release | Integrate with Orange CI/CD and define exception/escalation policy. |
| Inconsistent release discussion | A consistent report and gate outcome provide a starting point for risk review | Make the release decision using approved Orange governance; do not rely on an unvalidated score alone. |

## 2. Who benefits and how it fits Orange SDLC

### Stakeholder value

| Stakeholder | Functional value |
|---|---|
| Application/product owner | Sees project posture, scan history, findings, and security follow-up status. |
| Developer team | Gets actionable file/line-level evidence and remediation guidance to address issues at source. |
| AppSec/security team | Can run or review checks across projects, standardize checklist coverage, prioritize by severity, and track remediation. |
| Release/change authority | Can review the scan's gate result and its evidence alongside the normal release criteria. The code computes a decision but does not demonstrate an active GitLab release block. |
| Compliance/audit team | Can retrieve scan/report history and annotations as supporting evidence. Reports are not a compliance certification. |
| Platform administrator | Has UI surfaces for users, catalogs, roles, and system/audit views; server-side authorization must be verified before relying on those UI roles for access control. |

### Suggested SDLC placement

```mermaid
flowchart LR
    A[Plan and classify application] --> B[Design security requirements]
    B --> C[Develop and commit]
    C --> D[Run Sentinel checks on branch/commit]
    D --> E{Review findings}
    E -->|Fix required| F[Developer remediation]
    F --> D
    E -->|No unresolved release blocker| G[Human release approval]
    G --> H[Deploy]
    H --> I[Periodic reassessment and trend review]
```

Recommended implementation in Orange:

1. **Onboard:** Register repository, ownership, classification, criticality, environment, and controls.
2. **Code change:** Run selected checks on a branch/commit during merge-request validation. Begin in advisory mode until scan quality and pipeline wiring are proven.
3. **Triage:** Security and development owners confirm impact and scope; create a remediation owner and due date.
4. **Remediate:** Fix vulnerable source, dependency versions, exposed credentials, privacy handling, or infrastructure configuration.
5. **Revalidate:** Re-run on the same release candidate and retain the result.
6. **Release:** Let Orange's approved release authority make the final decision. Only automate blocking after authorization, accuracy, availability, and pipeline integration are tested.
7. **Operate:** Recheck on changes and periodically; trend results and review exceptions.

### Management view: components and process

```mermaid
flowchart LR
    P[Project and repository] --> UI[Sentinel web application]
    UI --> API[Backend API and project/scan services]
    API --> GIT[Checkout selected branch]
    GIT --> PRE[Preflight and coverage discovery]
    PRE --> CHECKS[Selected repository checks]
    CHECKS --> TRIAGE[Normalize, deduplicate, and classify findings]
    TRIAGE --> GATE[Calculate report and gate recommendation]
    GATE --> DB[(Store scan, findings, and report)]
    DB --> REVIEW[Security and developer review]
    REVIEW --> FIX[Remediate and re-scan]
    FIX --> CHECKS
    REVIEW --> RELEASE[Orange release approval]
```

| Component | Plain-language purpose |
|---|---|
| Web application | Lets users register/select projects, configure checks, watch scan progress, and review findings and reports. |
| Backend API and services | Receives requests, applies application workflows, coordinates repository access, and returns results to the UI. |
| Repository checkout | Retrieves the requested repository branch into the backend workspace so checks operate on code/configuration. |
| Preflight and coverage discovery | Identifies framework hints, route-like entrypoints, components, and a high-level coverage summary. |
| Security check workers | Apply configured rules to source, dependency manifests, secrets, infrastructure, container, privacy, AI, or API-related files. |
| Finding consolidation and verification | Standardizes and deduplicates results, then applies the currently implemented verdict/heuristic flow. |
| Gate and report | Calculates an application decision and assembles report data for human review; it does not itself prove a CI/CD release was blocked. |
| PostgreSQL | Retains project, scan, finding, report, checklist, user, and annotation records. |
| Security and development teams | Validate findings, prioritize, assign, fix, re-scan, and make the governed release decision. |

#### End-to-end process in seven steps

1. **Register the application:** Record repository, owner, security contact, classification, criticality, and applicable security context.
2. **Choose scope:** Select branch/commit and relevant checks; ensure the repository is authorized for assessment.
3. **Retrieve code:** The backend attempts to clone or refresh the selected repository into its workspace.
4. **Discover and inspect:** Preflight creates a basic coverage ledger; selected workers inspect eligible files using the rules available to them.
5. **Consolidate results:** Findings are normalized, deduplicated, associated with categories/checklists where possible, and given a verification status.
6. **Review and fix:** Security and development owners verify the issue, agree severity and due date, remediate in source, and retain review evidence.
7. **Re-scan and decide:** Re-run on the same release candidate; a release authority reviews the result with other required Orange controls.

The diagram-first system overview is in [SENTINEL_HIGH_LEVEL_ARCHITECTURE.md](./SENTINEL_HIGH_LEVEL_ARCHITECTURE.md). Detailed technical data flow, API routes, persistence model, and implementation notes are in [SENTINEL_TECHNICAL_ARCHITECTURE.md](./SENTINEL_TECHNICAL_ARCHITECTURE.md).

## 3. User roles and permissions

The UI includes role-oriented experiences such as System Admin, Security Admin, Security User, and Auditor. These personas help organize the screens and workflows. They must not be interpreted as proof of complete backend RBAC: in the checked-in API, the current-user endpoint uses JWT authentication, but consistent authentication and role/ownership checks across the other API routes are not evidenced.

| Persona | Typical task in the application |
|---|---|
| System administrator | Review platform/user/system views and maintain platform configuration. |
| Security administrator | Onboard projects, configure checks, initiate scans, review gate outcomes, and coordinate remediation. |
| Security user/AppSec engineer | Review assigned projects and findings, add notes, and help validate/fix issues. |
| Auditor | Review project, scan, checklist, and report evidence; normally should not initiate scans or modify operational data. |
| Developer/project owner | Consume findings and remediation details, implement fixes, and request a re-scan through the organization's workflow. |

Production deployment must enforce these permissions server-side, with project-level authorization and auditable administrative actions.

## 4. Main functional areas

### 4.1 Project portfolio and onboarding

An authorized operator records:

- Project name and repository URL.
- Default branch and project type/domain.
- Application and security owners.
- Data classification, environment, review frequency, approval group, and criticality tier.
- Governance tags and automated validation engine settings.

The project catalog provides domain/category references and a domain-agent mapping endpoint. The mapping service can resolve mandatory and optional worker recommendations. The user can then select engines in the scan launcher. The actual scan request is driven by the submitted agent/engine list; do not assume the project's recommendation dynamically changes the backend scan unless it is visible in the submitted request.

### 4.2 Scan configuration

The scan launcher provides controls for:

- Target project and repository/branch/commit context.
- Standard or deep-labelled profile.
- Security worker selections (SAST, DAST, SCA, Secrets, IaC, AI Security, Privacy, Container, API Contract; the UI also has verifier/recon options).
- Compliance framework labels and a CVSS gate threshold.
- Git/repository connectivity check presentation.
- Optional Jira-related setting.

Functional boundary notes:

- The “ping” interaction in the scan launcher changes its displayed status/latency locally; it is not evidence that the target repository or endpoint was reached.
- The `auto_create_jira` option is present in scan payloads, but no Jira integration is evidenced in this repository.
- Some visible toggles (including `poc_verifier` and `recon_critic`) are not members of the supervisor's selectable nine-worker list, so the UI toggle is not proof that those are separately dispatched.
- If an empty or invalid agent selection reaches the supervisor, its current logic defaults to all available workers.

### 4.3 Launch and live progress

The live flow submits a request to `POST /api/v1/orchestration/validation-scan/stream`. The browser reads the SSE stream and updates the progress screen as events arrive.

The application flow is:

1. Create a scan record with project, scope, profile, and selected-engine metadata.
2. Attempt a Git clone or workspace refresh for the requested branch.
3. Run preflight discovery and create a coverage ledger when a workspace is available.
4. Execute selected workers through the LangGraph workflow.
5. Consolidate and verify findings, then calculate the gate result.
6. Persist the scan, findings, and report information.
7. Send completion information to the UI and allow the user to open findings/report/history.

Progress logs and module counters are useful demo telemetry, not necessarily independently measured runtime data. The underlying analysis code scans files; it does not demonstrate live fuzzing of a running target.

### 4.4 Findings and remediation

Finding records can include:

- Rule, module, title, description, severity, CVSS, and CVE/CWE where applicable.
- Project/scan identifiers and agent source.
- File path, line number, and an evidence snippet.
- Status/verification classification and a checklist association.
- Remediation guidance.

The intended security-team loop is:

1. **Validate:** Confirm the affected code, exposure, reachability, and business impact.
2. **Prioritize:** Consider severity/CVSS, exploitability, data sensitivity, exposure, and release timing.
3. **Assign:** Agree a responsible development owner and due date.
4. **Fix:** Apply the change in the source repository and review it normally.
5. **Re-scan:** Confirm the finding is resolved and check for regressions.
6. **Record:** Keep review notes/annotations and any approved exception with its owner and expiry.

The application provides suggestions and report content; it does not automatically change source code or establish that a suggested fix is safe to merge. A finding should not be marked fixed without verification.

### 4.5 Gate, reports, and audit evidence

The Delta Gate currently classifies findings into `CONFIRMED`, `NEEDS_VALIDATION`, and `REJECTED` collections and bases its decision/score on confirmed findings and the configured threshold. It generates report/dossier content and a SHA-256 digest.

Interpret results carefully:

- `BLOCK`, `WARNING`, and `PASS` are application decisions, not proof that an external CI pipeline enforced them.
- `NEEDS_VALIDATION` means a human or stronger test is required; it does not mean safe.
- The digest is not a cryptographic signature or proof of immutability.
- Framework-labelled scores are internal application outputs, not third-party certification.
- Reports should be paired with reviewed evidence, scope, commit, and tool/rule versions.

## 5. Functional use cases

### UC-01 — Onboard an application

**Primary actor:** Security administrator or application owner  
**Preconditions:** Project repository is accessible to the backend; required ownership/classification information is known.  
**Main flow:**

1. Open project onboarding and enter repository, branch, owner, security contact, domain/type, classification, environment, and criticality.
2. Select or confirm the recommended validation engines and governance tags.
3. Save the project.
4. Confirm the project appears in the portfolio and that the repository URL and scope are correct.

**Result:** A project record exists with its scan configuration and ownership context.

### UC-02 — Run a security validation scan

**Primary actor:** Security administrator or authorized security user  
**Preconditions:** Project is selected; backend/database are reachable; repository credentials are configured if required.  
**Main flow:**

1. Open the scan launcher and choose project, branch, scan profile, worker set, frameworks, and threshold.
2. Review scope and confirm the target is authorized for assessment.
3. Start the scan.
4. Monitor progress and review any warnings/errors.
5. On completion, open the scan detail and report.

**Result:** Scan status, findings, and a report/gate result are available in the application if the backend execution succeeded.

**Alternate flows:**

- **Repository access fails:** Treat the scan as incomplete or scope-unverified; do not present a clean result. Confirm the backend did not analyze stale workspace content.
- **Backend unavailable:** The instant-scan UI path can fall back to locally fabricated demo data. Identify this result as simulated and do not treat it as security evidence.
- **No worker selected:** The backend supervisor can run all registered workers as a default; confirm the selected list in the request/report.
- **Finding is ambiguous:** Keep it in human validation; do not dismiss it solely because a heuristic did not confirm it.

### UC-03 — Triage a finding

**Primary actor:** AppSec engineer with the project development owner  
**Main flow:**

1. Open the finding from scan details.
2. Review the rule, file/line, evidence snippet, severity, status, and checklist mapping.
3. Inspect the code and relevant runtime/configuration context independently.
4. Agree a remediation or exception, owner, and target date.
5. Record a note/annotation if the workflow requires a review trail.
6. Re-scan after the fix and compare the new result.

**Result:** The team has a verified remediation outcome or an explicitly owned risk decision.

### UC-04 — Review release posture

**Primary actor:** Release authority and security reviewer  
**Main flow:**

1. Select the scan for the exact release branch/commit.
2. Confirm scan completion, repository/branch/commit, workers selected, coverage, and any scan warnings.
3. Review confirmed and unresolved findings and accepted exceptions.
4. Read the Delta Gate outcome as a recommendation.
5. Make the release decision through the normal Orange approval process.

**Result:** A documented human decision informed by scan evidence. This workspace does not prove the scan result is wired to automatically stop a release.

### UC-05 — Review portfolio and audit history

**Primary actor:** Security manager, project owner, or auditor  
**Main flow:**

1. Filter/select a project or portfolio view.
2. Review scan recency, open findings/risk indicators, and latest report.
3. Inspect findings, annotations, checklists, and historical reports.
4. Identify overdue or repeatedly recurring issues and assign follow-up.

**Result:** A consolidated view of recorded application security validation activity.

## 6. How Sentinel helps resolve security issues

Sentinel is most useful as a repeatable **detect → validate → prioritize → remediate → revalidate** process:

| Issue category | Example response process |
|---|---|
| Unsafe source pattern | Inspect reported file/line, validate whether untrusted input reaches the sensitive operation, use safe APIs/parameterization/validation, add tests, and re-scan. |
| Dependency concern | Confirm package/version and advisory applicability, upgrade to a supported patched version, update lockfiles, run unit/integration tests, and re-scan. |
| Exposed credential | Treat as potentially compromised: revoke/rotate, remove from active configuration and history as appropriate, move to an approved secret manager, and re-scan. A masked snippet does not prove a key is live or inactive. |
| IaC/container configuration | Review the actual deployment context, apply least privilege and secure defaults, validate manifests through the deployment pipeline, and re-scan. |
| Privacy/AI/API concern | Have the relevant domain owner validate data flow, authorization, model/tool boundaries, and runtime behavior; repository pattern matching alone is insufficient. |

The technical security team should use Sentinel to reduce manual aggregation and make validation repeatable—not to bypass developer review, human risk acceptance, incident response, or specialist testing.

## 7. Demo walkthrough for management

### Suggested 7–10 minute sequence

1. **Frame the problem (1 minute):** “This is a shared application-security workflow from project inventory to scan evidence and remediation.”
2. **Show portfolio/onboarding (1–2 minutes):** Point out owner, repository, classification, criticality, domain, and engine recommendations.
3. **Configure a scan (1 minute):** Select a demo repository you are authorized to scan; show branch, selected checks, and threshold.
4. **Launch and explain progress (2 minutes):** Describe the repository checkout, preflight coverage discovery, rule-based workers, aggregation, and gate stages. Clarify progress telemetry vs measured live testing.
5. **Review a finding (1–2 minutes):** Show its location/evidence and explain the human validation, ownership, fix, and re-scan loop.
6. **Close on governance and next steps (1 minute):** Show the report/gate view and explain that release enforcement, production RBAC, scanner integrations, and signed attestations require validation/integration before relying on them as production controls.

### Safe presentation wording

- Say: “Sentinel organizes and executes the current repository checks, then presents findings for validation and remediation.”
- Say: “The gate result is an application decision that can be integrated with our SDLC after the control is validated.”
- Say: “This report supports security review and traceability; it is not a compliance certification.”
- Avoid: “We have fully autonomous penetration testing,” “this always blocks vulnerable releases,” or “a PASS proves the application is secure.”
- If the page displays synthetic fallback data, say plainly: “This is demo simulation data, not a result from a completed backend scan.”

## 8. Functional acceptance checklist

Use this checklist for a credible live demonstration and pilot:

- [ ] The expected frontend and backend deployment versions are confirmed.
- [ ] Health endpoint responds and UI's configured API base URL matches the backend ingress.
- [ ] The selected project/repository and branch are correct and authorized.
- [ ] Backend repository credentials are present without exposing them in browser logs or URLs.
- [ ] Clone succeeds and the scan analyzes the requested commit—not a stale workspace.
- [ ] The scan completion event is received from the backend; no frontend-generated fallback result is shown.
- [ ] The report identifies scope, commit, selected checks, coverage gaps, and any unsupported checks.
- [ ] Findings are treated as candidates until validated; remediation is reviewed and re-scanned.
- [ ] User permissions are enforced server-side for the pilot.
- [ ] A human release owner—not an unvalidated score alone—makes release decisions.

## 9. Pilot success measures

Measure the workflow, not just the number of findings:

- Percentage of in-scope projects with an owner, classification, and current scan.
- Scan completion rate and scan failures due to access, timeout, or unsupported repositories.
- Finding precision after human review; false-positive and false-negative sampling.
- Time from finding detection to owner assignment, remediation, and verified closure.
- Percentage of high-risk findings addressed before release.
- Coverage of relevant file types and explicitly reported blind spots.
- Availability and p95 scan duration for the intended project scale.
- Percentage of results linked to exact repository commit and reproducible rule/version data.

Set baselines and targets with Orange security and product owners before enabling automated release blocking.

## 10. Current caveats that affect functional interpretation

1. The worker functions use repository text/rule matching; they do not prove full semantic analysis, live DAST, full dependency resolution, or runtime exploitability.
2. The verification stage can use deterministic heuristics; the regular scan orchestration path shown does not inject an LLM client. Do not refer to it as autonomous LLM-based PoC validation without confirming deployed behavior.
3. The application computes `PASS`/`WARNING`/`BLOCK`; active GitLab CI/CD status checks or release blocking are not demonstrated in this workspace.
4. The scan launch UI contains controls that are not all wired to separate backend worker nodes; review the actual scan request and selected agent set.
5. The frontend instant-scan flow can create local simulated data on API failure. Confirm backend-origin completion before presenting findings or scores as real.
6. Token issuance and UI role views are present, but consistent route-level backend authorization is not demonstrated. Do not expose the pilot to untrusted users before closing this gap.
7. The application's digest is not a signature, and framework score labels are not external certification.
8. Production secret injection, workspace persistence/isolation, backups, recovery, scaling, and operational monitoring need deployment-level verification.

## 11. Technical references

For component-level implementation details and deployment readiness checks, see [SENTINEL_TECHNICAL_ARCHITECTURE.md](./SENTINEL_TECHNICAL_ARCHITECTURE.md). Relevant source references:

- [Frontend scan launcher](../sentinel-security-validation_Latest/src/components/screens/ScanLauncher.tsx)
- [Frontend live progress screen](../sentinel-security-validation_Latest/src/components/screens/LiveValidationProgress.tsx)
- [Frontend scan service](../sentinel-security-validation_Latest/src/services/scanService.ts)
- [Backend orchestration API](../sentinel-security-backend/src/api/v1/orchestration.py)
- [Backend orchestration service](../sentinel-security-backend/src/services/orchestration_service.py)
- [Agent harness](../sentinel-security-backend/src/ai_engine/harness.py)
- [Supervisor routing](../sentinel-security-backend/src/ai_engine/agents/supervisor/router.py)
- [Delta Gate implementation](../sentinel-security-backend/src/ai_engine/agents/delta_gate_agent/node.py)
