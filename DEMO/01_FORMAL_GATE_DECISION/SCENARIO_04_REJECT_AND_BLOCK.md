# Scenario 4: Reject & Block (Formal Gate Decision)

## 1. Executive Summary & Context
* **Scenario ID**: `GATE-SCEN-04`
* **Action**: **Reject & Block**
* **Verdict**: `BLOCK` / `Rejected`
* **Trigger Screen**: `Decision Gate` (`DecisionGate.tsx`)
* **Authorized Roles**: `system-admin` (Sunil Saini / LWCG2390) and `security-admin` (Elena Vance)

The **Reject & Block** scenario is exercised under severe security policy violations—such as the discovery of an unmitigated **Remote Code Execution (RCE)** zero-day, exposed cryptographic private keys, hardcoded database credentials, or critical compliance failure margins (< 70%) that pose an imminent threat to Orange enterprise data, tenant isolation, or regulatory licensure.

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
    participant Reg as Container Registry / OCI
    participant K8s as Kubernetes Admission Controller
    actor CISO as CISO / SecOps Incident Lead

    Admin->>UI: Selects project PRJ-MATC-87
    Admin->>UI: Selects "Reject & Block"
    Admin->>UI: Documents critical defect & threat assessment
    Admin->>UI: Clicks "Submit Formal Decision (Reject & Block)"
    UI->>API: POST /orchestration/decision-gate/PRJ-MATC-87/decision
    API->>DB: INSERT gate_decisions (Status: Rejected)
    API->>DB: UPDATE projects (scan_status: Rejected, risk_rating: CRITICAL)
    API->>DB: UPDATE scans (decision: BLOCK)
    API->>DB: INSERT system_audit_events (GATE_RELEASE_REJECTED)
    API->>Reg: Quarantines build image tag
    API->>K8s: Admission Controller injects strict deployment block
    API->>WS: Broadcast critical severity push notification
    WS-->>CISO: Critical Alert: Pipeline Terminated for PRJ-MATC-87
    API-->>UI: 200 OK with refreshed dossier
    UI-->>Admin: Displays Crimson "Rejected" banner & quarantine receipt
```

---

## 3. UI Execution Steps

1. Open **Decision Gate** (`DecisionGate.tsx`).
2. Select target project **`matchnew` (`PRJ-MATC-87`)**.
3. In the right-hand **Formal Gate Decision** panel:
   * Select radio option: **`Reject & Block`** ("*Terminate release pipeline due to unacceptable risk.*").
   * In **Auditor Justification & Compensating Evidence Note (\*)** (Mandatory field):
     > *"CRITICAL GATE TERMINATION: CVSS 9.8 unauthenticated remote code execution vulnerability detected in dependencies. Zero compensating network controls present. Immediate deployment termination and artifact quarantine enforced per Orange Security Baseline v4.2 Policy SEC-BL-99."*
   * Check **"Broadcast decision to Slack channel #security-approvals and Jira"**.
4. Click the action button: **`Reject & Block`** (<span className="material-symbols-outlined text-[16px]">cancel</span>).

---

## 4. Backend API Contract & Payload

### Request
```http
POST /api/v1/orchestration/decision-gate/PRJ-MATC-87/decision HTTP/1.1
Host: localhost:8000
Content-Type: application/json
Authorization: Bearer <TOKEN>

{
  "decision": "reject",
  "justification": "CRITICAL GATE TERMINATION: CVSS 9.8 unauthenticated RCE detected in dependencies. Zero compensating controls. Immediate deployment termination and artifact quarantine enforced per Policy SEC-BL-99.",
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
  "status": "Rejected",
  "complianceScore": 48.0,
  "comments": [
    {
      "id": "DEC-PRJ-MATC-87-1730392100",
      "author": "Elena Vance (Security Admin)",
      "time": "Oct 31, 14:55 UTC",
      "avatar": "EV",
      "avatarBg": "bg-error text-on-error",
      "text": "Formal Gate Decision: [REJECT] • Status: Rejected. Justification: \"CRITICAL GATE TERMINATION: CVSS 9.8 unauthenticated RCE detected...\"",
      "ruleCode": "DECISION-REJECT",
      "isFormalDecision": true,
      "sha256": "7d9b4c10...[64 hex chars]"
    }
  ]
}
```

---

## 5. PostgreSQL Database Persistence

1. **`gate_decisions` table**:
   * Stored with `decision = 'reject'`, `status = 'Rejected'`, and immutable SHA-256 seal.
2. **`projects` table**:
   * Updates `scan_status = 'Rejected'`, `risk_rating = 'CRITICAL'`.
3. **`scans` table**:
   * Updates latest scan: `decision = 'BLOCK'`.
4. **`security_reports` table**:
   * Updates report row: `status = 'BLOCKED'`.
5. **`system_audit_events` table**:
   * Logs high-impact audit entry with `action = 'GATE_RELEASE_REJECTED'`.

---

## 6. What Happens Next (Downstream Systems)

| Affected Subsystem | Downstream Action |
| :--- | :--- |
| **CI/CD Pipeline** | The build pipeline fails immediately with Exit Code 1. Further automation jobs are aborted. |
| **Container Registry (OCI / Harbor)** | The target container image digest is tagged as `:quarantined`. Pull operations from production cluster service accounts are rejected. |
| **Kubernetes Admission Controller** | Admission webhooks actively reject any attempt to schedule or deploy pods matching this commit hash. |
| **CISO / Incident Escalation** | High-priority alerting triggers in `#security-incidents` and PagerDuty to the Security Operations Center (SOC). |
| **UI Dashboard Display** | Fleet overview badges turn **Crimson Red (`CRITICAL / REJECTED`)** across all dashboards. |

