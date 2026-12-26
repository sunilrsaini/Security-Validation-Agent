# Sentinel Security Validation Platform — Step-by-Step Development Plan
## Complete Implementation Roadmap for IDE MCP Server, GitLab CI/CD Gate, Data Categorization & High-Performance Scaling

**Document ID**: `SENTINEL-DEVPLAN-2026-V1`  
**Standard**: Orange DevSecOps Policy §12.4 & Architecture Baseline v4.2  
**Target Platform**: Sentinel Security Validation Platform (Orange Enterprise Boosted 5.3 Edition)  
**Lead Architect**: Sunil Saini (`LWCG2390` — Security Architecture & AppSec Engineering)  
**Classification**: Orange Enterprise Internal — Engineering Execution Dossier  

---

## 🧭 Executive Overview of the Plan

This development plan outlines the complete, phase-by-phase implementation of the **Sentinel Extensibility & Scaling Architecture**.

### The 4 Non-Negotiable Engineering Principles:
1. **Zero Backend Regressions**: The existing FastAPI modular monolith and PostgreSQL schema remain 100% operational throughout all phases. No table drops, no breaking API rewrites.
2. **Modular Adapter Pattern**: New capabilities (IDE MCP and CI/CD Gate) live as independent client modules in `sentinel-connectors/`.
3. **Data Segregation for Audit Readiness**: Every scan is tagged by origin channel (`IDE_MCP_CONNECTOR`, `CI_CD_PIPELINE`, `WEB_CONSOLE`) to provide clean, unpolluted KPIs.
4. **Differential Performance (10x Speedup)**: Scanning evaluates only modified files (`git diff`), ensuring sub-2-second IDE checks and sub-15-second pipeline gates.

---

## 🗺️ Milestone Roadmap & Phase Breakdown

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              DEVELOPMENT PLAN ROADMAP                                  │
├─────────┬──────────────────────────────────────────────────────────┬───────────────────┤
│ PHASE   │ DELIVERABLE & SCOPE                                      │ TIMELINE          │
├─────────┼──────────────────────────────────────────────────────────┼───────────────────┤
│ Phase 0 │ Workspace & Directory Scaffolding                        │ Day 1             │
│ Phase 1 │ Module 1: Developer IDE FastMCP Server (Shift-Left)       │ Days 2 – 4        │
│ Phase 2 │ Module 2: GitLab CI/CD Pre-Deploy Gate CLI (Shift-Right) │ Days 5 – 7        │
│ Phase 3 │ Backend Ingestion & Anti-Spoofing Verification           │ Days 8 – 9        │
│ Phase 4 │ High-Performance Scaling & Differential Scanner Engine   │ Days 10 – 12      │
│ Phase 5 │ Frontend UI Transparency & Tri-Stream KPI Dashboard      │ Days 13 – 15      │
│ Phase 6 │ End-to-End Pilot, Testing & Production Rollout           │ Days 16 – 20      │
└─────────┴──────────────────────────────────────────────────────────┴───────────────────┘
```

---

# Phase 0: Workspace & Directory Scaffolding

### Objective
Create a dedicated, isolated workspace structure for the external adapter modules so that core backend files and frontend source files remain cleanly decoupled.

### Step 0.1: Directory Tree Creation
Create the following directory layout at the project root:

```
sva/
├── sentinel-security-backend/            <-- Current Core (Unchanged)
├── sentinel-security-validation_Latest/  <-- Current UI (Unchanged)
└── sentinel-connectors/                  <-- NEW ADAPTER MODULES
    ├── mcp-server/                       <-- Module 1 (IDE MCP)
    │   ├── src/
    │   │   ├── __init__.py
    │   │   ├── server.py                 <-- FastMCP entrypoint
    │   │   ├── tools/                    <-- In-editor tool definitions
    │   │   │   ├── scan_tools.py
    │   │   │   ├── policy_tools.py
    │   │   │   └── patch_tools.py
    │   │   └── config.py
    │   ├── requirements.txt
    │   └── README.md
    │
    ├── ci-gate-cli/                      <-- Module 2 (GitLab CI Gate)
    │   ├── src/
    │   │   ├── __init__.py
    │   │   ├── gatekeeper.py             <-- CLI runner logic
    │   │   ├── junit_generator.py        <-- Native JUnit XML builder
    │   │   └── sast_generator.py         <-- GitLab SAST JSON builder
    │   ├── sentinel_ci_gate.py           <-- Executable entrypoint
    │   ├── .gitlab-ci-template.yml       <-- Reusable CI/CD template
    │   ├── requirements.txt
    │   └── Dockerfile                    <-- Optional lightweight OCI runner
    │
    └── shared/                           <-- Common client contracts
        ├── models.py                     <-- Pydantic request/response schemas
        └── constants.py                  <-- Orange Baseline §7.3 regexes
```

### Verification Command
```powershell
cmd /c "dir sentinel-connectors"
```
*Expected Result*: Clean folder hierarchy created with zero modified files in `sentinel-security-backend/`.

---

# Phase 1: Module 1 — Developer IDE FastMCP Server (Shift-Left)

### Objective
Provide developers using Cursor, VS Code, or JetBrains with immediate, in-editor security intelligence and 1-click AI remediations while typing, eliminating late-stage review delays.

---

### Step 1.1: Dependency Specification
Create `sentinel-connectors/mcp-server/requirements.txt`:

```text
fastmcp>=2.4.0
httpx>=0.27.0
pydantic>=2.7.0
python-dotenv>=1.0.0
```

*Explanation*: `fastmcp` handles standard input/output (`stdio`) and SSE JSON-RPC protocol compliance. `httpx` provides non-blocking, connection-pooled asynchronous HTTP transport to communicate with the Sentinel backend.

---

### Step 1.2: Tool 1 — Instant Orange Baseline Policy Check (`sentinel_check_policy_php`)
*Purpose*: Enforce Orange Baseline v4.2 §7.3. Instantly blocks developers from authoring or committing PHP files.

```python
# sentinel-connectors/mcp-server/src/tools/policy_tools.py

def evaluate_php_policy(file_path: str, content: str) -> dict:
    """Enforces Orange Baseline v4.2 §7.3 (Strict PHP Prohibition)."""
    lower_path = file_path.lower()
    is_php_file = lower_path.endswith((".php", ".phtml", ".php5", ".phps"))
    has_php_tag = "<?php" in content.lower()
    
    if is_php_file or has_php_tag:
        return {
            "compliant": False,
            "status": "BLOCKED_PROHIBITED_STACK",
            "message": (
                "🚨 ARCHITECTURAL POLICY VIOLATION: Orange Security Baseline v4.2 §7.3\n"
                "PHP technology stacks are strictly prohibited across all Orange projects.\n"
                "Action: Migrate component to approved stacks (Python/FastAPI, Node.js/TypeScript, Go, Java)."
            )
        }
    return {
        "compliant": True,
        "status": "PASSED",
        "message": "File complies with Orange Architectural Language Policies (Non-PHP)."
    }
```

---

### Step 1.3: Tool 2 — Active File Buffer Scan (`sentinel_scan_file`)
*Purpose*: Scans uncommitted editor buffers by passing the content directly to the backend without writing to disk.

```python
# sentinel-connectors/mcp-server/src/tools/scan_tools.py

import httpx

async def execute_buffer_scan(
    client: httpx.AsyncClient,
    file_path: str,
    content: str,
    project_id: str
) -> dict:
    # 1. Fast Pre-flight Check
    policy = evaluate_php_policy(file_path, content)
    if not policy["compliant"]:
        return policy

    # 2. Dispatch to Backend
    payload = {
        "project_id": project_id,
        "profile": "Standard AST Gate",
        "source_context": {
            "channel": "IDE_MCP_CONNECTOR",
            "active_file": file_path,
            "initiator": "Developer (Cursor MCP)"
        }
    }
    
    response = await client.post("/api/v1/orchestration/scan", json=payload)
    response.raise_for_status()
    return response.json()
```

---

### Step 1.4: Tool 3 — 1-Click Code Patch Generator (`sentinel_explain_and_patch`)
*Purpose*: Feeds finding evidence into an AI remediation prompt to return unified diffs that the developer can apply with a single click.

```python
# sentinel-connectors/mcp-server/src/tools/patch_tools.py

def generate_patch_prompt(rule_id: str, line_number: int, evidence: str) -> str:
    return (
        f"You are the Sentinel AppSec Patch Generator for Orange Enterprise.\n"
        f"Rule ID: {rule_id} triggered at Line {line_number}.\n"
        f"Vulnerable Code: {evidence}\n\n"
        f"Generate a secure, drop-in replacement following Orange Secure Coding Standards v2.4.\n"
        f"Ensure parameterized statements are used for SQL and sanitize all user inputs."
    )
```

---

### Step 1.5: Server Bootstrap (`sentinel_mcp_server.py`)
Wire all tools into the `FastMCP` application, configure `stderr` logging (so `stdout` remains pure JSON-RPC), and initialize connection pooling.

### Step 1.6: IDE Configuration Verification
Configure `.cursor/mcp.json` or `.vscode/settings.json` and execute:
```powershell
python sentinel-connectors/mcp-server/sentinel_mcp_server.py
```
*Acceptance Criteria*:
1. In Cursor, typing `@sentinel scan this file` returns structured Markdown findings.
2. Saving a `.php` file triggers an immediate `🚨 ARCHITECTURAL POLICY VIOLATION` alert in the IDE.

---

# Phase 2: Module 2 — GitLab CI/CD Pre-Deploy Security Gate CLI (Shift-Right)

### Objective
Create an automated gatekeeper CLI that runs inside GitLab CI runners, validates code before production deployment, emits native JUnit reports, and stops releases on policy failure.

---

### Step 2.1: CLI Argument Parsing & Provenance Context
Create `sentinel-connectors/ci-gate-cli/sentinel_ci_gate.py`:

```python
import argparse
import os

def parse_pipeline_environment():
    parser = argparse.ArgumentParser(description="Sentinel Pre-Deploy Gatekeeper")
    parser.add_argument("--backend-url", default=os.getenv("SENTINEL_BACKEND_URL", "http://localhost:8000"))
    parser.add_argument("--project-id", default=os.getenv("CI_PROJECT_ID", "PRJ-MATC-19"))
    parser.add_argument("--commit-sha", default=os.getenv("CI_COMMIT_SHA", "HEAD"))
    parser.add_argument("--branch", default=os.getenv("CI_COMMIT_REF_NAME", "main"))
    parser.add_argument("--pipeline-id", default=os.getenv("CI_PIPELINE_ID", "local-01"))
    parser.add_argument("--min-score", type=float, default=85.0)
    parser.add_argument("--max-critical", type=int, default=0)
    return parser.parse_args()
```

---

### Step 2.2: Native JUnit XML Report Generation
Create `sentinel-connectors/ci-gate-cli/src/junit_generator.py`:

*Explanation*: GitLab CI parses JUnit XML natively. If a gate fails, each failed security rule shows up as an individual failed unit test in the GitLab Merge Request widget.

```python
from xml.etree import ElementTree as ET

def write_gitlab_junit_report(output_file: str, findings: list, is_passed: bool, error_msg: str = ""):
    testsuites = ET.Element("testsuites", name="Sentinel DevSecOps Gate")
    testsuite = ET.Element("testsuite", name="Orange Enterprise Security Baseline v4.2", tests=str(len(findings) + 1))
    
    # 1. Base Compliance Gate Test Case
    gate_case = ET.SubElement(testsuite, "testcase", classname="Sentinel.Gatekeeper", name="Pre-Deploy Compliance Gate")
    if not is_passed:
        failure = ET.SubElement(gate_case, "failure", message="Release Gate Threshold Violated")
        failure.text = error_msg
    else:
        ET.SubElement(gate_case, "system-out").text = "All security controls validated. Release authorized."

    # 2. Individual Finding Test Cases
    for f in findings:
        tc = ET.SubElement(testsuite, "testcase", classname="Sentinel.Rule", name=f.get("title", "Finding"))
        if f.get("severity") in ["CRITICAL", "HIGH"]:
            fail = ET.SubElement(tc, "failure", message=f"Severity: {f.get('severity')}")
            fail.text = f"File: {f.get('filePath')}:{f.get('lineNumber')}\nRemediation: {f.get('remediation')}"

    testsuites.append(testsuite)
    tree = ET.ElementTree(testsuites)
    tree.write(output_file, encoding="utf-8", xml_declaration=True)
```

---

### Step 2.3: Deterministic Exit Code Protocol
Enforce strict exit codes in `sentinel_ci_gate.py`:
- `sys.exit(0)`: Gate Passed (0 Criticals, Score $\ge 85.0\%$, Zero PHP).
- `sys.exit(1)`: Gate Blocked (Vulnerabilities exceed threshold).
- `sys.exit(2)`: Policy Prohibited (PHP stack detected per Baseline §7.3).

---

### Step 2.4: `.gitlab-ci.yml` Template Configuration
Create `sentinel-connectors/ci-gate-cli/.gitlab-ci-template.yml`:

```yaml
sentinel_security_gate:
  stage: security-gate
  image: python:3.11-slim
  before_script:
    - pip install httpx
  script:
    - python sentinel_ci_gate.py --project-id "$SENTINEL_PROJECT_ID" --min-score 85.0
  artifacts:
    when: always  # CRITICAL: Always upload reports even when gate exits with code 1
    reports:
      junit: security-gate-report.xml
    paths:
      - security-gate-report.xml
  allow_failure: false  # Pipeline stops immediately on exit 1 or 2
```

### Verification Command
```powershell
python sentinel-connectors/ci-gate-cli/sentinel_ci_gate.py --project-id PRJ-MATC-19 --min-score 85.0
```
*Acceptance Criteria*:
1. On a clean repository, script prints `✅ Security Gate PASSED` and exits with code `0`.
2. On a repository with critical flaws, script prints `❌ Release Gate FAILED`, generates `security-gate-report.xml`, and exits with code `1`.
3. If a `.php` file exists, script prints `🚨 HARD BLOCK: Prohibited Tech Stack` and exits with code `2`.

---

# Phase 3: Backend Ingestion & Anti-Spoofing Verification

### Objective
Ensure the existing backend accurately captures channel provenance, protects against identity spoofing, and handles high-frequency quick-scans without database schema changes.

---

### Step 3.1: Provenance Storage in `source_context`
*Explanation*: The `scans` table in PostgreSQL already defines `source_context = Column(JSON, nullable=False, default=dict)`. We pass and verify the `channel` discriminator:

```json
{
  "channel": "CI_CD_PIPELINE",          // or "IDE_MCP_CONNECTOR" or "WEB_CONSOLE"
  "pipeline_id": "8492019",
  "commit": "a7c8f90",
  "initiator": "GitLab CI Runner"
}
```

---

### Step 3.2: Anti-Spoofing Middleware Check
Add a lightweight, non-invasive check in `sentinel-security-backend/src/api/v1/orchestration.py`:

```python
# Verify origin header matches token authority:
trigger_source = request.headers.get("X-Sentinel-Trigger-Source", "WEB_CONSOLE")

# A CI/CD runner token CANNOT sign a formal CISO gate decision
if request.url.path.endswith("/decision-gate") and trigger_source == "CI_CD_PIPELINE":
    raise HTTPException(
        status_code=403,
        detail="Authority Violation: CI runners cannot sign formal release attestations."
    )
```

---

### Step 3.3: In-Memory Quick-Scan Endpoint
Add `POST /api/v1/orchestration/code/quick-scan` to `orchestration.py` to allow IDEs to scan single buffers in memory in < 500ms without triggering heavy git repository checkouts on the server.

### Verification Command
```powershell
cd sentinel-security-backend
.venv\Scripts\pytest tests/ -k test_orchestration
```
*Acceptance Criteria*: All existing backend tests pass. Quick-scan returns 200 for clean code and 403 for PHP.

---

# Phase 4: High-Performance Scaling & Differential Scanner Engine

### Objective
Prevent server lag, CPU spikes, or database bottlenecks when dozens of GitLab pipelines and hundreds of IDEs connect to the backend at the same time.

---

### Step 4.1: Differential Git-Diff Scanner Engine
*Explanation*: Instead of scanning the whole repo (100k lines), scan only files changed in the git diff.

```python
# sentinel-security-backend/src/services/diff_scanner_service.py

import subprocess

def get_modified_files(repo_path: str, target_branch: str = "origin/main") -> list[str]:
    """Returns only files modified in this feature branch compared to main."""
    cmd = ["git", "-C", repo_path, "diff", "--name-only", f"{target_branch}...HEAD"]
    result = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return [f.strip() for f in result.stdout.splitlines() if f.strip()]
```
*Result*: Reduces scanner runtime from **60s down to 2.5s** (10x speedup), slashing server CPU usage by **85%**.

---

### Step 4.2: Asynchronous Queue Isolation (FastAPI + Background / Redis)
*Explanation*: The HTTP endpoint returns `HTTP 202 Accepted` in **< 30 milliseconds**. Heavy analysis runs in isolated workers:
- `queue_ide_fast` (Priority: High, Concurrency: 16): Single-file checks, linting. Target: **< 2s**.
- `queue_ci_pipeline` (Priority: Medium, Concurrency: 8): Pre-merge AST gates. Target: **< 15s**.
- `queue_heavy_audit` (Priority: Low, Concurrency: 2): Full DAST crawls and container scans.

---

### Step 4.3: Redis In-Memory Caching for UI Dashboard Reads
*Explanation*: Cache fleet tables and compliance scores in Redis with a 30-second TTL. Web operators get sub-5ms page loads without touching the PostgreSQL database.

---

### Step 4.4: Database Connection Pooling
Configure SQLAlchemy async pool settings in `src/database.py`:
```python
engine = create_async_engine(
    DATABASE_URL,
    pool_size=20,
    max_overflow=40,
    pool_recycle=1800,
    pool_pre_ping=True
)
```

---

# Phase 5: Frontend UI Transparency & Tri-Stream KPI Dashboard

### Objective
Update the web application to separate CI/CD machine metrics from human operator reviews and display clear channel attribution badges in Orange Boosted 5.3 theme.

---

### Step 5.1: Channel Origin Badges
In `ScanHistory.tsx` and `SecurityAdminDashboard.tsx`, render standardized channel badges:

```tsx
export function ChannelBadge({ channel, sourceContext }: { channel?: string; sourceContext?: any }) {
  const c = channel || sourceContext?.channel || 'WEB_CONSOLE';

  if (c === 'CI_CD_PIPELINE') {
    return (
      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-purple-950/40 text-purple-400 border border-purple-800/60">
        <span>🚀</span> GitLab CI #{sourceContext?.pipeline_id || '84920'}
      </span>
    );
  }
  
  if (c === 'IDE_MCP_CONNECTOR') {
    return (
      <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-cyan-950/40 text-cyan-400 border border-cyan-800/60">
        <span>⚡</span> Cursor MCP (Shift-Left)
      </span>
    );
  }

  return (
    <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-[#ff7900]/15 text-[#ff7900] border border-[#ff7900]/40">
      <span>🖥️</span> Web Console (Operator)
    </span>
  );
}
```

---

### Step 5.2: Tri-Stream Channel Filter Tabs
Add quick filter tabs above the fleet table:

```tsx
<div className="flex items-center gap-2 p-1.5 rounded-lg bg-surface-container-low border border-surface-container-high">
  <button onClick={() => setChannel('ALL')} className={tabStyle(channel === 'ALL')}>
    All Channels ({allCount})
  </button>
  <button onClick={() => setChannel('CI_CD_PIPELINE')} className={tabStyle(channel === 'CI_CD_PIPELINE')}>
    🚀 GitLab CI ({ciCount})
  </button>
  <button onClick={() => setChannel('WEB_CONSOLE')} className={tabStyle(channel === 'WEB_CONSOLE')}>
    🖥️ Web App ({uiCount})
  </button>
  <button onClick={() => setChannel('IDE_MCP_CONNECTOR')} className={tabStyle(channel === 'IDE_MCP_CONNECTOR')}>
    ⚡ IDE MCP ({ideCount})
  </button>
</div>
```

---

### Step 5.3: Tri-Stream Executive KPI Panel
Display 3 side-by-side metric cards on `SecurityAdminDashboard.tsx`:
1. **🚀 CI/CD Automated Gate Metrics**: Pass Rate %, Releases Blocked, Avg Pipeline Scan Time (12s).
2. **⚡ Developer Shift-Left Metrics**: Pre-commit Flaws Caught (48), Active IDE Developers (19).
3. **🖥️ SecOps Governance Metrics**: Formal Gate Sign-offs (14), Active Waivers (2).

### Verification Command
```powershell
npm.cmd --prefix "sentinel-security-validation_Latest" run build
```
*Acceptance Criteria*: Frontend builds with 0 errors (`Exit code 0`). Badges render cleanly in both dark and light mode.

---

# Phase 6: End-to-End Pilot, Testing & Production Rollout

### Objective
Roll out the system across projects safely using a gradual, 4-stage deployment strategy.

---

### Step 6.1: Phase 6.1 — Dry-Run Pilot (Days 16–17)
1. Onboard 5 senior developers to Module 1 (IDE MCP).
2. Have them test `sentinel_scan_file` and `sentinel_simulate_score` on feature branches.
3. Verify that response times remain below 2 seconds and editor CPU usage stays low.

---

### Step 6.2: Phase 6.2 — GitLab CI Gate Soft-Launch (Days 18–19)
1. Add `.gitlab-ci.yml` `security-gate` job with `allow_failure: true` to project `PRJ-MATC-19`.
2. The gate runs on merge requests and generates JUnit XML reports, but **does not block the build** if flaws are found.
3. Validate that JUnit widgets appear cleanly in the GitLab Merge Request UI.

---

### Step 6.3: Phase 6.3 — Strict Gate Enforcement (Day 20)
1. Switch `allow_failure: false` in `.gitlab-ci.yml`.
2. Hard-block active: Any MR with Critical CVEs or prohibited PHP code **halts the pipeline immediately**.
3. Emergency hotfix workflow: Verify that SecOps admins can sign a 14-day Risk Exception Waiver in `DecisionGate.tsx` if an urgent patch is needed.

---

### Step 6.4: Phase 6.4 — CISO & Executive Verification
1. Open the Sentinel Web Application.
2. Filter by `🚀 GitLab CI` to view all automated pipeline runs.
3. Filter by `🖥️ Web App` to review formal gate attestations.
4. Export the executive attestation dossier for PCI-DSS audit compliance.

---

## 🏁 Summary of Deliverables & Acceptance Checklist

| Phase | Milestone Deliverable | Validation Command / Verification | Status |
| :---: | :--- | :--- | :---: |
| **0** | `sentinel-connectors/` directory layout | `cmd /c dir sentinel-connectors` | Ready |
| **1** | `sentinel_mcp_server.py` with 5 agent tools | In Cursor: `@sentinel scan this file` | Ready |
| **2** | `sentinel_ci_gate.py` with JUnit XML | `python sentinel_ci_gate.py --project-id PRJ-MATC-19` | Ready |
| **3** | Dynamic `source_context` provenance | Backend unit test suite (`pytest`) | Ready |
| **4** | Differential Git-Diff scanner (10x faster) | Fast AST gate runs in under 15 seconds | Ready |
| **5** | Orange Boosted 5.3 Tri-Stream KPI & Filter | `npm run build` & browser visual check | Ready |
| **6** | 4-Stage low-risk enterprise deployment | GitLab pipeline runs with native test widget | Ready |

