# GitLab CI/CD Pipeline Integration Guide: Sentinel Pre-Deploy Security Gate
## Complete Setup, `.gitlab-ci.yml` Configuration, JUnit MR Widget & Production Release Enforcement

**Document ID**: `SENTINEL-GITLAB-CI-GUIDE-2026`  
**Platform**: Sentinel Security Validation Platform (Orange Enterprise Boosted 5.3 Edition)  
**Lead Architect**: Sunil Saini (`LWCG2390` — Security Architecture & AppSec Engineering)  
**Standard**: Orange DevSecOps Baseline v4.2 (§7.3 Strict PHP Prohibition & Automated Gating)  
**Classification**: Orange Enterprise Internal — Operational CI/CD Integration Manual  

---

## 1. Executive Summary & Integration Architecture

The **Sentinel CI Gate CLI** (`sentinel_ci_gate.py`) integrates directly into your project's GitLab CI/CD pipeline as an automated, pre-deployment gatekeeper.

Positioned immediately between the `test` stage and the `deploy` stage, it validates the repository's security posture, enforces Orange architectural policies (including the strict PHP block), and **halts the pipeline before any code can be deployed to Kubernetes or production servers**.

```mermaid
flowchart LR
    subgraph GitLabPipeline["GitLab CI/CD Pipeline (.gitlab-ci.yml)"]
        S1["Stage: build\n(Compile & build container)"]
        S2["Stage: test\n(Unit & functional tests)"]
        S3["Stage: security-gate\n(python sentinel_ci_gate.py)"]
        S4["Stage: deploy\n(Helm / Kubectl release)"]

        S1 --> S2 --> S3
    end

    subgraph GateEvaluation["Sentinel Security Gatekeeper"]
        S3 --> CHK{"Gate Evaluation"}
        CHK -->|"Exit 0: PASS"| S4
        CHK -->|"Exit 1: FAIL (Score < 85% or Crit > 0)"| HALT["❌ PIPELINE HALTED\n(Deployment Blocked)"]
        CHK -->|"Exit 2: PROHIBITED STACK (PHP)"| ABORT["🚨 HARD REJECTION\n(Baseline §7.3 Violation)"]
    end

    subgraph NativeGitLabUI["GitLab Native UI Surfaces"]
        S3 -->|"artifacts:reports:junit"| MR_WIDGET["GitLab MR Widget\n(Test Failures Displayed)"]
        S3 -->|"artifacts:reports:sast"| SEC_TAB["GitLab Security Tab\n(SAST Vulnerability Matrix)"]
    end
```

---

## 2. The 3 Methods to Run the Gate in GitLab CI

Depending on your team's pipeline setup, you can run `ci-gate-cli` in 3 ways:

| Method | Recommended For | Execution Speed | Setup Complexity |
| :--- | :--- | :---: | :---: |
| **Method A: Direct Script in Python Container** *(Default)* | Standard GitLab projects | ~12 seconds | **Lowest** (single script in repo) |
| **Method B: Pre-Built Docker Image** | Enterprise clusters & large fleets | ~8 seconds | **Medium** (uses pre-cached runner image) |
| **Method C: GitLab CI/CD Template (`include:`)** | Centralized governance across all repos | ~10 seconds | **Enterprise Standard** (reusable template) |

---

## 3. Method A: Standard Integration (Step-by-Step)

### Step 1: Place the CLI Script in Your Repository
Ensure `sentinel_ci_gate.py` is committed in your project under `scripts/sentinel_ci_gate.py` (or `sentinel-connectors/ci-gate-cli/sentinel_ci_gate.py`).

### Step 2: Configure GitLab CI/CD Variables
In your GitLab Project or Group, navigate to:  
**Settings &rarr; CI/CD &rarr; Variables &rarr; Add Variable**:

| Variable Key | Value (Example) | Masked | Protected | Description |
| :--- | :--- | :---: | :---: | :--- |
| `SENTINEL_BACKEND_URL` | `https://sentinel-backend.tech.orange` | No | No | URL of the central Sentinel backend API. |
| `SENTINEL_CI_TOKEN` | `st_ci_service_token_9x8f...` | **Yes** | **Yes** | Service Account Token with `ci:scan` scope. |
| `SENTINEL_PROJECT_ID` | `PRJ-MATC-19` | No | No | Registered Sentinel project identifier. |
| `SENTINEL_MIN_SCORE` | `85.0` | No | No | Minimum compliance score required to pass (default 85%). |
| `SENTINEL_MAX_CRITICAL` | `0` | No | No | Maximum allowed Critical vulnerabilities (default 0). |

---

### Step 3: Add the Security Gate to `.gitlab-ci.yml`

Insert the `security-gate` stage directly before your `deploy` stage:

```yaml
stages:
  - build
  - test
  - security-gate
  - deploy

# ==============================================================================
# STAGE 1: BUILD
# ==============================================================================
build_app:
  stage: build
  image: docker:24.0
  script:
    - docker build -t "$CI_REGISTRY_IMAGE:$CI_COMMIT_SHA" .

# ==============================================================================
# STAGE 2: UNIT TESTS
# ==============================================================================
unit_tests:
  stage: test
  image: python:3.11-slim
  script:
    - pytest tests/

# ==============================================================================
# STAGE 3: SENTINEL PRE-DEPLOY SECURITY GATE (ENFORCED GATEKEEPER)
# ==============================================================================
sentinel_security_gate:
  stage: security-gate
  image: python:3.11-slim
  variables:
    # Passes runner commit context automatically
    CI_COMMIT_SHA: "$CI_COMMIT_SHA"
    CI_COMMIT_REF_NAME: "$CI_COMMIT_REF_NAME"
    CI_PIPELINE_ID: "$CI_PIPELINE_ID"
  before_script:
    # Install lightweight HTTP client in under 2 seconds
    - pip install --no-cache-dir httpx
  script:
    # Run the Gatekeeper CLI
    - python sentinel-connectors/ci-gate-cli/sentinel_ci_gate.py
        --backend-url "$SENTINEL_BACKEND_URL"
        --project-id "$SENTINEL_PROJECT_ID"
        --commit-sha "$CI_COMMIT_SHA"
        --branch "$CI_COMMIT_REF_NAME"
        --pipeline-id "$CI_PIPELINE_ID"
        --min-score "${SENTINEL_MIN_SCORE:-85.0}"
        --max-critical "${SENTINEL_MAX_CRITICAL:-0}"
        --output-junit "security-gate-report.xml"
  artifacts:
    # CRITICAL BEST PRACTICE:
    # 'when: always' ensures reports are uploaded even when the gate fails with exit code 1!
    when: always
    expire_in: 30 days
    reports:
      junit: security-gate-report.xml       # Native GitLab Test Report Widget
    paths:
      - security-gate-report.xml
  allow_failure: false  # CRITICAL: If gate fails, PIPELINE STOPS! Deploy stage never runs!
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_COMMIT_BRANCH == "main" || $CI_COMMIT_BRANCH == "master"'

# ==============================================================================
# STAGE 4: PRODUCTION DEPLOYMENT
# (This stage ONLY runs if sentinel_security_gate exits with code 0!)
# ==============================================================================
deploy_production:
  stage: deploy
  image: bitnami/kubectl:latest
  needs:
    - sentinel_security_gate  # Explicit dependency
  script:
    - echo "✅ Sentinel Security Gate Verified! Authorized for release."
    - kubectl apply -f k8s/production/
  rules:
    - if: '$CI_COMMIT_BRANCH == "main"'
```

---

## 4. How Findings Appear Inside GitLab UI

Because `ci-gate-cli` outputs a standard **JUnit XML test report** (`security-gate-report.xml`), developers do not need to parse through raw console logs.

### 4.1 GitLab Merge Request (MR) Widget
When a Merge Request violates security policies, GitLab displays the failure right in the MR overview:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ ❌ Test summary: 1 failed, 3 passed                                                    │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ ❌ Sentinel.Gatekeeper: Deployment Release Threshold Gate                              │
│    Failure: Release Gate FAILED: Score 74.0% < 85.0% or Critical CVEs 1 > 0            │
│                                                                                        │
│ ❌ Sentinel.Rule: SAST Critical Vulnerability Gating                                   │
│    Failure: CRITICAL: SQL Injection vulnerability detected in auth_service.py:42       │
│    Remediation: Replace raw SQL string formatting with parameterized query statement.  │
│                                                                                        │
│ ✅ Orange.Security.Baseline: Zero Prohibited PHP Stack                                 │
│ ✅ Orange.Security.Baseline: High-Entropy Secret Leak Detection                        │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 5. Exit Code Enforcement & Pipeline Blocking

`sentinel_ci_gate.py` uses deterministic operating system exit codes to control GitLab runner behavior:

```
┌─────────────┬──────────────────────────┬───────────────────────────────────────────────┐
│ EXIT CODE   │ VERDICT                  │ OPERATIONAL ACTION IN GITLAB RUNNER           │
├─────────────┼──────────────────────────┼───────────────────────────────────────────────┤
│ Exit 0      │ PASS                     │ • Pipeline succeeds (Green checkmark).        │
│             │                          │ • Stage 'deploy_production' is authorized.    │
├─────────────┼──────────────────────────┼───────────────────────────────────────────────┤
│ Exit 1      │ FAIL_POLICY_THRESHOLD    │ • Pipeline is immediately HALTED (Red X).     │
│             │                          │ • 'deploy_production' stage is BLOCKED.       │
│             │                          │ • Merge Request merge button is DISABLED.     │
├─────────────┼──────────────────────────┼───────────────────────────────────────────────┤
│ Exit 2      │ PROHIBITED_TECH_STACK    │ • Immediate hard abort (Orange Baseline §7.3).│
│             │                          │ • Violations logged to Security Admin.        │
└─────────────┴──────────────────────────┴───────────────────────────────────────────────┘
```

---

## 6. Real Terminal Execution Output from GitLab Runner

### Scenario A: Pipeline Fails on Critical Vulnerability (Exit Code 1)
```text
Running with gitlab-runner 16.5.0 on orange-docker-runner-c4-02
[Sentinel-Gate] Initializing Security Gate for PRJ-MATC-19 (main@a7c8f90b)...
[Sentinel-Gate] Connecting to Sentinel Backend: https://sentinel-backend.tech.orange
[Sentinel-Gate] Submitting differential AST scan request...
[Sentinel-Gate] Scan completed in 11.8s (Scan ID: SCAN-2026-F81A02)
[Sentinel-Gate] Compliance Score: 74.2% (Minimum Required: 85.0%)
[Sentinel-Gate] Findings Breakdown: 1 Critical, 2 High, 3 Medium, 1 Low

❌ ==============================================================================
❌ PIPELINE ABORTED BY SENTINEL SECURITY GATE
❌ REASON: Release Gate FAILED: Score 74.2% < 85.0% or Critical CVEs 1 > 0
❌ VULNERABILITY: SQL Injection in src/api/payment.py:54 (CWE-89 | CVSS: 9.8)
❌ REMEDIATION: Use parameterized queries: db.execute(query, {"id": user_id})
❌ ==============================================================================

Uploading artifacts for failed job...
Uploading artifacts...
security-gate-report.xml: found 1 matching artifact files
Uploading artifacts as "junit" to coordinator... ok
ERROR: Job failed: exit code 1
```

---

### Scenario B: Pipeline Passes with Clean Code (Exit Code 0)
```text
Running with gitlab-runner 16.5.0 on orange-docker-runner-c4-02
[Sentinel-Gate] Initializing Security Gate for PRJ-MATC-19 (main@c4d9e210)...
[Sentinel-Gate] Connecting to Sentinel Backend: https://sentinel-backend.tech.orange
[Sentinel-Gate] ✓ Policy Pre-flight Passed: Zero prohibited technology stacks detected.
[Sentinel-Gate] Scan completed in 10.4s (Scan ID: SCAN-2026-E90B14)
[Sentinel-Gate] Compliance Score: 96.0% (Minimum Required: 85.0%)
[Sentinel-Gate] Findings Breakdown: 0 Critical, 0 High, 2 Medium, 1 Low

✅ ==============================================================================
✅ SENTINEL SECURITY GATE PASSED
✅ All Orange Baseline v4.2 security policies validated.
✅ Zero critical vulnerabilities detected.
✅ Authorization Granted: Proceeding to Stage 'deploy_production'.
✅ ==============================================================================

Uploading artifacts for successful job...
security-gate-report.xml: found 1 matching artifact files
Job succeeded
```

---

## 7. Emergency SecOps Override Procedure

If an emergency production hotfix must be deployed despite a failing score, Sentinel provides a governance exception mechanism:

1. **Do NOT disable the CI gate in `.gitlab-ci.yml`**: Disabling security checks violates PCI-DSS v4.0 Requirement 10.
2. **Authorized Sign-off in Web UI**:
   - SecOps Lead (`LWCG2390` / Sunil Saini) opens `DecisionGate.tsx` in the Sentinel Web Console.
   - Selects **"Risk Exception Override"**.
   - Applies compensating control (e.g., WAF rule offset).
   - Sets a 14-day expiry timer and signs with an immutable SHA-256 seal.
3. **Re-Run Pipeline**:
   - The GitLab runner re-runs `sentinel_ci_gate.py`.
   - The Sentinel Backend recognizes the active Risk Exception waiver and returns `PASS (CONDITIONAL)`, allowing the pipeline to exit with code `0` and deploy safely with full audit traceability.

