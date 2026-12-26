# Scenario 3: Request Changes (Formal Gate Decision)

## 1. Executive Summary & Context
* **Scenario ID**: `GATE-SCEN-03`
* **Action**: **Request Changes**
* **Verdict**: `NEEDS_REVIEW` / `Changes Requested`
* **Trigger Screen**: `Decision Gate` (`DecisionGate.tsx`)
* **Authorized Roles**: `system-admin` (Sunil Saini / LWCG2390) and `security-admin` (Elena Vance)

The **Request Changes** scenario is exercised when an active project fails security policies or has unresolved High/Critical vulnerabilities (such as unvalidated SQL parameters, insecure JWT verification, or plain-text credentials in IaC templates) that **can and must be remediated** by the application development team before deployment can be sanctioned.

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
    actor Dev as Developer / AppSec Engineer (Sunil Saini)

    Admin->>UI: Selects project PRJ-MATC-87
    Admin->>UI: Selects "Request Changes"
    Admin->>UI: Specifies required remediation tasks & rule citations
    Admin->>UI: Clicks "Return to Author for Changes"
    UI->>API: POST /orchestration/decision-gate/PRJ-MATC-87/decision
    API->>DB: INSERT gate_decisions (Status: Changes Requested)
    API->>DB: UPDATE projects (scan_status: Changes Requested, risk_rating: HIGH)
    API->>DB: UPDATE scans (decision: NEEDS_REVIEW)
    API->>DB: INSERT system_audit_events (GATE_CHANGES_REQUESTED)
    API->>WS: Broadcast push notification to Developer & AppSec leads
    API-->>UI: 200 OK with refreshed live dossier
    UI-->>Admin: Updates dossier to "Changes Requested"
    WS-->>Dev: Push Notification received: "Changes Requested on PRJ-MATC-87"
```

---

## 3. UI Execution Steps

1. Open **Decision Gate** (`DecisionGate.tsx`).
2. Select target project **`matchnew` (`PRJ-MATC-87`)**.
3. In the right-hand **Formal Gate Decision** panel:
   * Select radio option: **`Request Changes`** ("*Return to engineering team for remediation.*").
   * In **Auditor Justification & Compensating Evidence Note (\*)** (Mandatory field):
     > *"Gate blocked due to 15 unvalidated parameter findings in handler.ts. Developers must apply input validation per OWASP ASVS v4.0 Requirement 5.1. Apply remediation code diffs from AI Suggestions workspace and trigger a differential scan prior to gate resubmission."*
   * Check **"Broadcast decision to Slack channel #security-approvals and Jira"**.
4. Click the action button: **`Return to Author for Changes`** (<span className="material-symbols-outlined text-[16px]">reply</span>).

---

## 4. Backend API Contract & Payload

### Request
```http
POST /api/v1/orchestration/decision-gate/PRJ-MATC-87/decision HTTP/1.1
Host: localhost:8000
Content-Type: application/json
Authorization: Bearer <TOKEN>

{
  "decision": "request_changes",
  "justification": "Gate blocked due to 15 unvalidated parameter findings in handler.ts. Developers must apply input validation per OWASP ASVS v4.0 Requirement 5.1. Apply remediation code diffs and trigger a differential scan.",
  "riskExpiration": null,
  "autoBroadcast": true,
  "actorName": "Elena Vance",
  "actorRole": "Security Admin",
  "reportId": "REP-PRJ-MATC-87-1869"
}
```

### Response
```json
{
  "projectId": "PRJ-MATC-87",
  "projectName": "matchnew",
  "status": "Changes Requested",
  "complianceScore": 74.0,
  "comments": [
    {
      "id": "DEC-PRJ-MATC-87-1730391800",
      "author": "Elena Vance (Security Admin)",
      "time": "Oct 31, 14:50 UTC",
      "avatar": "EV",
      "avatarBg": "bg-primary text-on-primary",
      "text": "Formal Gate Decision: [REQUEST_CHANGES] • Status: Changes Requested. Justification: \"Gate blocked due to 15 unvalidated parameter findings...\"",
      "ruleCode": "DECISION-REQUEST_CHANGES",
      "isFormalDecision": true,
      "sha256": "f2c1b84e...[64 hex chars]"
    }
  ]
}
```

---

## 5. PostgreSQL Database Persistence

1. **`gate_decisions` table**:
   * Stored with `decision = 'request_changes'`, `status = 'Changes Requested'`, and SHA-256 seal.
2. **`projects` table**:
   * Updates `scan_status = 'Changes Requested'`, `risk_rating = 'HIGH'`.
3. **`scans` table**:
   * Updates latest scan: `decision = 'NEEDS_REVIEW'`.
4. **`security_reports` table**:
   * Updates report row: `status = 'CHANGES_REQUESTED'`.
5. **`system_audit_events` table**:
   * Logs `action = 'GATE_CHANGES_REQUESTED'`.

---

## 6. What Happens Next (Downstream Systems)

| Affected Subsystem | Downstream Action |
| :--- | :--- |
| **CI/CD Pipeline** | Execution is halted at the gate stage. Staging/Prod rollout jobs are not spawned. |
| **Developer Workspace (Security User Dashboard)** | The project workspace indicates **`Changes Requested`**. Findings Workspace unlocks **Code Suggestion & Patch Modifier Modal** with ready-to-merge remediation snippets. |
| **Jira / Issue Tracker** | Automated change tasks are dispatched to the project board with direct CWE references and line-number pointers. |
| **Re-Scan Loop** | Developer patches code &rarr; pushes new commit &rarr; runs new scan &rarr; re-submits report for Gate Evaluation. |

