# 🚫 Orange Strict PHP Hard Block Engine
## Enterprise Policy Enforcement Architecture & Operational Scenarios

> **Framework**: Orange Enterprise Security Baseline v4.2 (§7.3 — Prohibited Technologies)  
> **Platform**: Sentinel Security Validation Platform  
> **Module**: Central Orchestration Guard & Project Onboarding Arbiter  
> **Auditor Signature**: Sunil Saini (`LWCG2390` / System Admin)

---

## 1. Executive Summary & Policy Mandate

Under Orange Enterprise Architecture & CyberDefense Group directives, the **PHP runtime environment and ecosystem are strictly prohibited** across all production environments, microservices, and internal tooling.

To prevent any bypass or unvetted source execution:
- **Zero Scanning Rule**: Whenever any project containing PHP source files (`*.php`), package manifests (`composer.json`, `composer.lock`), or container base images (`FROM php`) is submitted for scanning, **all scanner engines (SAST, DAST, SCA, Secrets, IaC) are instantly blocked**.
- **Cryptographic Attestation**: The system writes a tamper-evident audit ledger event `PROHIBITED_TECH_STACK_PHP` with SHA-256 seal into PostgreSQL.
- **Immediate Rejection**: The API immediately returns an `HTTP 403 Forbidden` response with policy violation metadata.
- **UI Crimson Banner**: Both the fleet posture table and project dossier render a pulsating crimson architectural policy alert banner.

---

## 2. Multi-Layer Detection Matrix

The detection engine inspects four distinct layers before launching any worker container or agent process:

| Layer | Target Pattern | Action Triggered |
|---|---|---|
| **Repository Source Code** | `**/*.php`, `**/*.phtml`, `**/*.php3-8` | Immediate Execution Abort |
| **Dependency Manifests** | `composer.json`, `composer.lock` | Immediate Execution Abort |
| **Container & OCI Specifications** | `Dockerfile` containing `FROM php`, `php:alpine`, `php-fpm` | Immediate Execution Abort |
| **Platform Metadata** | `project_type` = `php`, `governance_tags` contains `php` | Blocked at Scan & Onboarding |

---

## 3. Operational Flow Diagram

```mermaid
flowchart TD
    A["Scan Request Initiated (Live SSE or Sync)"] --> B["Resolve Project Metadata & Workspace Dir"]
    B --> C{"Orange Policy Gate: detect_php_stack()"}
    C -- "PHP Detected in Files / Dockerfile / Tags" --> D["SET scan_status = 'BLOCKED_PROHIBITED_STACK'"]
    D --> E["SET risk_score = 100 / compliance_score = 0.0%"]
    E --> F["INSERT SystemAuditEvent: PROHIBITED_TECH_STACK_PHP"]
    F --> G["HTTP 403 Forbidden / SSE Error Event Dispatched"]
    G --> H["Frontend Renders Pulsating Crimson Policy Banner"]
    C -- "No PHP Detected (Clean Stack)" --> I["PROCEED to Multi-Agent AST Execution (SAST, DAST, SCA...)"]
```

---

## 4. Backend Implementation Details

### Detection Helper (`src/services/orchestration_service.py`)
```python
@classmethod
def detect_php_stack(cls, repo_dir: Optional[str] = None, project: Optional[Any] = None, request: Optional[Any] = None) -> Dict[str, Any]:
    evidence = []
    # 1. Project Type & Governance Tags
    if project:
        if "php" in (project.project_type or "").lower():
            evidence.append(f"Project Type is '{project.project_type}'")
        if "php" in " ".join(project.governance_tags or []).lower():
            evidence.append("Governance tags indicate PHP stack")
    
    # 2. Filesystem Inspection
    if repo_dir and os.path.isdir(repo_dir):
        for root, dirs, files in os.walk(repo_dir):
            if ".git" in dirs: dirs.remove(".git")
            for f in files:
                if f.lower().endswith(".php"):
                    evidence.append(f"PHP source file found: {f}")
                elif f.lower() in ["composer.json", "composer.lock"]:
                    evidence.append(f"PHP manifest found: {f}")
                elif f.lower().startswith("dockerfile"):
                    # Inspect base image
                    ...
    return {"detected": len(evidence) > 0, "evidence": evidence}
```

### Pre-Scan Guard Execution
```python
php_check = cls.detect_php_stack(repo_dir=repo_dir, project=project, request=request)
if php_check["detected"]:
    project.scan_status = "BLOCKED_PROHIBITED_STACK"
    project.risk_score = 100
    # Commit audit event & raise HTTP 403 Forbidden
```

---

## 5. UI Presentation & Verification Checklist

1. **Dashboard Fleet Table**:
   - Status badge displays pulsating crimson pill: `🚫 PHP BLOCKED`
   - Health state: `CRITICAL`
   - Compliance score: `0.0%`
2. **Project Details Drawer**:
   - Top banner renders high-contrast crimson warning: `ARCHITECTURAL POLICY VIOLATION — Orange Security Baseline v4.2 §7.3`
   - Explains the hard block reason and references immutable audit event `PROHIBITED_TECH_STACK_PHP`.
3. **Live Validation Runner**:
   - When a blocked project is launched, the runner halts instantly, logs an `ALERT` diagnostic line, and prevents execution of Phase 1–5 worker pods.

