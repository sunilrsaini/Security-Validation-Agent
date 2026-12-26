# Scenario 1: Approve Deployment (Formal Gate Decision)

## 1. Executive Summary & Context
* **Scenario ID**: `GATE-SCEN-01`
* **Action**: **Approve Deployment**
* **Verdict**: `PASS` / `Approved`
* **Trigger Screen**: `Decision Gate` (`DecisionGate.tsx`)
* **Authorized Roles**: `system-admin` (Sunil Saini / LWCG2390) and `security-admin` (Elena Vance)

The **Approve Deployment** scenario is exercised when an active target project (e.g. `PRJ-MATC-87` / `matchnew`) meets all mandatory Orange Security Baseline standards, regulatory compliance thresholds (PCI-DSS v4.0 & SOC 2 Type II), and either has **zero critical release blockers** or has all residual findings fully mitigated by active, verified compensating controls.

---

## 2. Operational Flow & Step-by-Step Walkthrough

```mermaid
sequenceDiagram
    autonumber
    actor Admin as Security Admin (Elena Vance)
    participant UI as Decision Gate (DecisionGate.tsx)
    participant API as Fast API (/api/v1/orchestration)
    participant DB as PostgreSQL (gate_decisions)
    participant WS as WebSocket Bus (ws_manager)
    participant CI as CI/CD Pipeline (GitLab / Jenkins)

    Admin->>UI: Selects project PRJ-MATC-87 & reviews dossier
    Admin->>UI: Selects "Approve Deployment" radio option
    Admin->>UI: Enters justification note
    Admin->>UI: Clicks "Submit Formal Decision (Approve)"
    UI->>API: POST /orchestration/decision-gate/PRJ-MATC-87/decision
    API->>DB: INSERT into gate_decisions (Status: Approved, SHA-256 Seal)
    API->>DB: UPDATE projects (scan_status: Approved, risk_rating: LOW)
    API->>DB: UPDATE scans (decision: PASS)
    API->>DB: INSERT into system_audit_events (GATE_APPROVAL_GRANTED)
    API->>WS: Broadcast real-time push notification
    API-->>UI: 200 OK with refreshed live dossier
    API->>CI: Webhook: Gate Unblocked (Release Authorized)
    UI-->>Admin: Displays cryptographic approval seal & unblocks pipeline
```

---

## 3. UI Execution Steps

1. Navigate to **Decision Gate** from the main sidebar.
2. Select target project **`matchnew` (`PRJ-MATC-87`)** from the top project rail.
3. In the right-hand **Formal Gate Decision** panel:
   * Select radio option: **`Approve Deployment`** ("*Authorize release to target production clusters.*").
   * Enter the mandatory justification in **Auditor Justification & Compensating Evidence Note (\*)** (Enforced as mandatory on both UI and FastAPI backend):
     > *"All automated SAST/DAST findings audited. Cloudflare WAF filter CC-01 verified active. Zero critical release blockers. Compliance margin 98.2% satisfies PCI-DSS v4.0."*
   * Check **"Broadcast decision to Slack channel #security-approvals and Jira"**.
4. Click the primary button: **`Submit Formal Decision (Approve)`** (<span className="material-symbols-outlined text-[16px]">verified</span>).

---

## 4. Backend API Contract & Payload

### Request
```http
POST /api/v1/orchestration/decision-gate/PRJ-MATC-87/decision HTTP/1.1
Host: localhost:8000
Content-Type: application/json
Authorization: Bearer <TOKEN>

{
  "decision": "approve",
  "justification": "All automated SAST/DAST findings audited. Cloudflare WAF filter CC-01 verified active. Zero critical release blockers. Compliance margin 98.2% satisfies PCI-DSS v4.0.",
  "riskExpiration": null,
  "autoBroadcast": true,
  "actorName": "Sunil Saini",
  "actorRole": "System Admin",
  "reportId": "REP-PRJ-MATC-87-1869"
}
```

### Response
```json
{
  "projectId": "PRJ-MATC-87",
  "projectName": "matchnew",
  "reportId": "REP-PRJ-MATC-87-1869",
  "status": "Approved",
  "complianceScore": 98.2,
  "auditPassMargin": 98.2,
  "requiredMargin": 90.0,
  "branch": "release_nprod_azure",
  "commitHash": "a91fbc4",
  "comments": [
    {
      "id": "DEC-PRJ-MATC-87-1730391200",
      "author": "Sunil Saini (System Admin)",
      "time": "Oct 31, 14:39 UTC",
      "avatar": "SS",
      "avatarBg": "bg-primary text-on-primary",
      "text": "Formal Gate Decision: [APPROVE] • Status: Approved. Justification: \"All automated SAST/DAST findings audited...\"",
      "ruleCode": "DECISION-APPROVE",
      "isFormalDecision": true,
      "sha256": "4b9e1c2a8f...[64 hex chars]"
    }
  ]
}
```

---

## 5. PostgreSQL Database Persistence

When this scenario executes, the backend writes to **5 tables in PostgreSQL**:

1. **`gate_decisions` table**:
   * Inserts row with `decision = 'approve'`, `status = 'Approved'`, `justification`, and unique `sha256_digest`.
2. **`projects` table**:
   * Updates `scan_status = 'Approved'`
   * Updates `risk_rating = 'LOW'`
3. **`scans` table**:
   * Updates latest scan row: `decision = 'PASS'`
4. **`security_reports` table**:
   * Updates report row: `status = 'APPROVED'`
5. **`system_audit_events` table**:
   * Inserts immutable audit record with `action = 'GATE_APPROVAL_GRANTED'` and cryptographic digest.

---

## 6. What Happens Next (Downstream Systems)

| Affected Subsystem | Downstream Action |
| :--- | :--- |
| **CI/CD Pipeline (GitLab / Azure Pipelines)** | Deployment gate status changes from `BLOCKED` to `PASSED`. CI/CD pipeline triggers the next stage: deployment to staging and production Kubernetes clusters. |
| **Kubernetes Admission Controller** | Pod deployment admission check verifies signed gate attestation and allows rollout of target container images. |
| **Live Telemetry & Dashboard** | Status badge turns **Green (`Approved`)** across Operator Workspace, Security User Dashboard, and Platform Console. |
| **Slack / Jira Broadcast** | Automated notification dispatched to `#security-approvals`: `"[PASS] Release Approved for matchnew (PRJ-MATC-87) by Sunil Saini"`. |

