# Category: Report Evaluation Dispatch & Live Milestone Tracking

## 1. Overview & Context
This workflow allows an **Operational Security Engineer (Security User)** to scan a project, review the generated security attestation dossier, and dispatch it for formal gate evaluation to the **Security Admin (SecOps Gate Lead)**.

The entire lifecycle is synchronized across users in real time via WebSockets, PostgreSQL, and localStorage.

---

## 2. End-to-End Operational Lifecycle

```mermaid
sequenceDiagram
    autonumber
    actor User as Security User (Sunil Saini)
    participant U_UI as Security User Dashboard
    participant API as FastAPI Backend (/api/v1)
    participant WS as WebSocket Bus (/ws/notifications)
    participant S_UI as Security Admin Dashboard
    actor Admin as Security Admin (Elena Vance)

    User->>U_UI: Launches validation scan -> Scan completes
    U_UI->>User: Displays "Attestation Report Available (Ready to Send)"
    User->>U_UI: Clicks "Send for Evaluation" (or "Submit Report for Gate Signoff")
    U_UI->>API: Dispatches evaluation record (Stage: EVALUATION_REQUESTED)
    API->>WS: Broadcasts Push Notification to Security Admin
    WS-->>S_UI: Bell Badge increments & Toast: "Gate Evaluation Requested for PRJ-MATC-87"
    S_UI-->>Admin: "Orange Gate Dispatch Queue" banner appears with "Accept for Evaluation" button
    Admin->>S_UI: Clicks "Accept for Evaluation"
    S_UI->>API: Updates stage to UNDER_EVALUATION (Evaluated by: Elena Vance)
    API->>WS: Broadcasts Push Notification to Security User
    WS-->>U_UI: Toast: "Report accepted by Elena Vance. Evaluation in progress."
    U_UI->>User: Live Status badge updates to "Under Evaluation (In Progress)"
    User->>U_UI: Clicks "Track Live Status" -> 4-Phase Stepper Modal opens
    Admin->>S_UI: Opens Decision Gate -> Signs formal decision
    API->>WS: Broadcasts "Gate Decision Rendered"
    U_UI->>User: Live Status updates to "Evaluation Completed (Approved)"
```

---

## 3. Four-Phase Milestone Stepper

When any user clicks **`Track Live Status`** (<span className="material-symbols-outlined text-[14px]">timeline</span>), the **Report Live Status Modal** opens with the 4-phase tracker:

1. **Phase 1: Scan & Attestation Verified**
   * *Status*: Completed
   * *Actor*: Automated Pipeline Engine
   * *Details*: SAST, DAST, and SCA security controls executed and verified. Zero critical release blockers.
2. **Phase 2: Dispatched for Evaluation**
   * *Status*: Dispatched
   * *Actor*: Operational Security Engineer
   * *Details*: Dispatched attestation dossier with timestamp and reviewer assignment request.
3. **Phase 3: SecOps Gate Reviewer Evaluation (In Progress)**
   * *Status*: In Progress
   * *Actor*: SecOps Gate Reviewer (`Elena Vance`)
   * *Details*: Architectural threat model evaluation and compliance margins review active.
4. **Phase 4: Evaluation Completed & Gate Signoff**
   * *Status*: Completed / Decision Rendered
   * *Actor*: SecOps CISO Gate Lead
   * *Details*: Formal gate decision stamped into PostgreSQL ledger with cryptographic SHA-256 seal.

---

## 4. Key Files & Components

* **Frontend**:
  * [`SecurityUserDashboard.tsx`](file:///c:/Users/LWCG2390/OneDrive%20-%20orange.com/Projects/sva/sentinel-security-validation_Latest/src/components/screens/SecurityUserDashboard.tsx) (Report Dispatch & Gate Card, Attestation Reports list, Send CTA)
  * [`ReportLiveStatusModal.tsx`](file:///c:/Users/LWCG2390/OneDrive%20-%20orange.com/Projects/sva/sentinel-security-validation_Latest/src/components/common/ReportLiveStatusModal.tsx) (Interactive 4-phase milestone stepper)
  * [`SecurityAdminDashboard.tsx`](file:///c:/Users/LWCG2390/OneDrive%20-%20orange.com/Projects/sva/sentinel-security-validation_Latest/src/components/screens/SecurityAdminDashboard.tsx) (Orange Gate Dispatch Queue with Accept CTA)
  * [`reportEvaluationService.ts`](file:///c:/Users/LWCG2390/OneDrive%20-%20orange.com/Projects/sva/sentinel-security-validation_Latest/src/services/reportEvaluationService.ts) (Lifecycle stage management and notification dispatch)
* **Backend**:
  * [`notifications.py`](file:///c:/Users/LWCG2390/OneDrive%20-%20orange.com/Projects/sva/sentinel-security-backend/src/api/v1/notifications.py) (WebSocket real-time broadcast channel)

