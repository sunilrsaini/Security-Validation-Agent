# Formal Gate Decision: Execution Matrix & Scenario Comparison

| Feature / Dimension | Scenario 1: Approve Deployment | Scenario 2: Risk Exception Override | Scenario 3: Request Changes | Scenario 4: Reject & Block |
| :--- | :--- | :--- | :--- | :--- |
| **API Decision Code** | `approve` | `exception` | `request_changes` | `reject` |
| **Dossier Status** | `Approved` | `Risk Accepted` | `Changes Requested` | `Rejected` |
| **Project Health State** | `PASSED` | `DEGRADED` (Monitored) | `DEGRADED` | `CRITICAL` |
| **Project Risk Rating** | `LOW` | `MEDIUM` | `HIGH` | `CRITICAL` |
| **Scan Verdict** | `PASS` | `EXCEPTION` | `NEEDS_REVIEW` | `BLOCK` |
| **Report Status** | `APPROVED` | `CONDITIONAL_WAIVER` | `CHANGES_REQUESTED` | `BLOCKED` |
| **Expiration Required?** | ❌ No |  **Yes** (Mandatory Expiration Date) | ❌ No | ❌ No |
| **CI/CD Pipeline Impact** | **Unblocked & Deployed** | **Conditionally Unblocked** | **Paused** (Awaiting Fix) | **Terminated & Aborted** |
| **OCI Image Status** | Released (`:latest` / `:prod`) | Released under Waiver | Staged (Not Released) | **Quarantined** (`:quarantined`) |
| **K8s Admission Webhook** | Allowed | Allowed (Waiver Header) | Blocked | **Strictly Rejected** |
| **Audit Action Code** | `GATE_APPROVAL_GRANTED` | `GATE_RISK_EXCEPTION_GRANTED` | `GATE_CHANGES_REQUESTED` | `GATE_RELEASE_REJECTED` |
| **Push Notification Level** | `info` (Green) | `info` (Amber) | `warning` (Blue/Amber) | `critical` (Crimson Red) |

---

## Database Persistence Schema

Every decision commits directly to the `gate_decisions` table in PostgreSQL:

```sql
SELECT 
    id, 
    project_id, 
    decision, 
    status, 
    justification, 
    risk_expiration, 
    actor_name, 
    sha256_digest, 
    created_at 
FROM gate_decisions 
ORDER BY created_at DESC;
```

Along with simultaneous updates to `projects`, `scans`, `security_reports`, and `system_audit_events`.

