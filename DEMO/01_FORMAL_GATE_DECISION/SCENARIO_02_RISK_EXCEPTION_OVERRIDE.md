# Scenario 2: Risk Exception Override (Formal Gate Decision)

## 1. Executive Summary & Context
* **Scenario ID**: `GATE-SCEN-02`
* **Action**: **Risk Exception Override**
* **Verdict**: `EXCEPTION` / `Risk Accepted`
* **Trigger Screen**: `Decision Gate` (`DecisionGate.tsx`)
* **Authorized Roles**: `system-admin` (Sunil Saini / LWCG2390) and `security-admin` (Elena Vance)

The **Risk Exception Override** scenario is exercised when an active project contains identified security findings that cannot be resolved prior to an urgent deployment deadline, but **acceptable business risk is justified by compensating controls** (e.g. edge WAF filtering, VPN isolation, mutual TLS constraints) and formal executive signoff.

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
    participant Scheduler as Compliance SLA Timer

    Admin->>UI: Selects project PRJ-MATC-87
    Admin->>UI: Selects "Risk Exception Override"
    Admin->>UI: Defines Expiration Date (e.g., 2026-11-30)
    Admin->>UI: Enters waiver rationale & compensating control ticket
    Admin->>UI: Clicks "Submit Risk Exception Override"
    UI->>API: POST /orchestration/decision-gate/PRJ-MATC-87/decision
    API->>DB: INSERT gate_decisions (Status: Risk Accepted, Expiration: 2026-11-30)
    API->>DB: UPDATE projects (scan_status: Risk Accepted, risk_rating: MEDIUM)
    API->>DB: UPDATE scans (decision: EXCEPTION)
    API->>DB: INSERT system_audit_events (GATE_RISK_EXCEPTION_GRANTED)
    API->>Scheduler: Registers automatic expiration trigger
    API->>WS: Broadcast real-time push notification
    API-->>UI: 200 OK with refreshed live dossier
    UI-->>Admin: Displays amber "Risk Accepted" badge & expiration timer
```

---

## 3. UI Execution Steps

1. Open **Decision Gate** (`DecisionGate.tsx`).
2. Select target project **`matchnew` (`PRJ-MATC-87`)**.
3. In the right-hand **Formal Gate Decision** panel:
   * Select radio option: **`Risk Exception Override`** ("*Grant conditional waiver with compensating controls.*").
   * **Exception Expiration Date Field appears dynamically**:
     * Enter/Select waiver expiration date: `2026-11-30`.
   * In **Auditor Justification & Compensating Evidence Note (\*)** (Mandatory field):
     > *"Waiver granted for 30 days pending Q4 microservice migration. WAF Rule WAF-RULE-8841-INSPECT strictly blocks untrusted ASN.1 payloads at ingress. Approved by CISO delegation ticket SEC-EXC-4819."*
   * Check **"Broadcast decision to Slack channel #security-approvals and Jira"**.
4. Click the action button: **`Submit Risk Exception Override`** (<span className="material-symbols-outlined text-[16px]">policy</span>).

---

## 4. Backend API Contract & Payload

### Request
```http
POST /api/v1/orchestration/decision-gate/PRJ-MATC-87/decision HTTP/1.1
Host: localhost:8000
Content-Type: application/json
Authorization: Bearer <TOKEN>

{
  "decision": "exception",
  "justification": "Waiver granted for 30 days pending Q4 microservice migration. WAF Rule WAF-RULE-8841-INSPECT strictly blocks untrusted ASN.1 payloads at ingress. Approved by CISO delegation ticket SEC-EXC-4819.",
  "riskExpiration": "2026-11-30",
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
  "status": "Risk Accepted",
  "riskExpiration": "2026-11-30",
  "complianceScore": 92.5,
  "comments": [
    {
      "id": "DEC-PRJ-MATC-87-1730391500",
      "author": "Elena Vance (Security Admin)",
      "time": "Oct 31, 14:45 UTC",
      "avatar": "EV",
      "avatarBg": "bg-primary text-on-primary",
      "text": "Formal Gate Decision: [EXCEPTION] • Status: Risk Accepted. Justification: \"Waiver granted for 30 days...\" Expiration: 2026-11-30",
      "ruleCode": "DECISION-EXCEPTION",
      "isFormalDecision": true,
      "sha256": "8a3d12f9e...[64 hex chars]"
    }
  ]
}
```

---

## 5. PostgreSQL Database Persistence

1. **`gate_decisions` table**:
   * Stored with `decision = 'exception'`, `status = 'Risk Accepted'`, `risk_expiration = '2026-11-30'`, and cryptographic SHA-256 seal.
2. **`projects` table**:
   * Updates `scan_status = 'Risk Accepted'`, `risk_rating = 'MEDIUM'`.
3. **`scans` table**:
   * Updates latest scan: `decision = 'EXCEPTION'`.
4. **`security_reports` table**:
   * Updates report row: `status = 'CONDITIONAL_WAIVER'`.
5. **`system_audit_events` table**:
   * Logs `action = 'GATE_RISK_EXCEPTION_GRANTED'` with full waiver parameters.

---

## 6. What Happens Next (Downstream Systems)

| Affected Subsystem | Downstream Action |
| :--- | :--- |
| **CI/CD Pipeline** | Conditionally unblocked for this specific commit/branch tag under the registered waiver ticket. |
| **Compliance Expiration Monitor** | The background SLA daemon tracks the `2026-11-30` deadline. At 7 days prior to expiry, warning push notifications are triggered to the engineering owner. |
| **Automatic Expiration Revert** | If not renewed or resolved by `2026-11-30`, the status automatically reverts to `Changes Requested` and downstream release gates re-lock. |
| **Governance Dashboards** | Displays an Amber **`Risk Accepted`** status badge with the exact countdown timer. |

