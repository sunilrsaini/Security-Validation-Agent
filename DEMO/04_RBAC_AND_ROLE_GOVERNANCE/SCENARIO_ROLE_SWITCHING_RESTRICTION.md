# Category: Role-Based Access Control (RBAC) & Role Governance

# Scenario: Strict Role Switching & Role Simulation Restriction

## 1. Executive Summary & Governance Policy
* **Scenario ID**: `RBAC-SCEN-01`
* **Governing Rule**: **Role Switching & Role Simulation is strictly restricted to System Admin username `LWCG2390` only.**
* **Security Baseline**: Orange Group CyberDefense Policy — Identity & Privileged Access Management (PAM)
* **Target Components**:
  * Root Application Controller: `App.tsx`
  * Global Header & Identity Switcher: `Header.tsx`
  * Main Navigation Sidebar: `Sidebar.tsx`
  * Add Project Modal Guard: `AddProjectModal.tsx`
  * Security Checklist Catalog: `SecurityCatalog.tsx`

In multi-tenant enterprise security governance, arbitrary privilege escalation or cross-persona impersonation poses severe compliance risks. In Sentinel, while **System Admin (`LWCG2390` / Sunil Saini)** requires full audit simulation capabilities to verify and preview dashboards from the perspective of different security actors, **all other users are strictly locked into their assigned RBAC tier**.

---

## 2. RBAC Persona Hierarchy & Access Control Matrix

| Role Identifier | Display Persona | Target User | Role Switching Allowed? | Permitted Workspaces & Screens |
| :--- | :--- | :--- | :---: | :--- |
| **`system-admin`** | **Platform Owner / Lead Admin** | **`LWCG2390`** (Sunil Saini) | **YES (Exclusive)** | Full access to all 11 screens: System Admin Console, Security Admin Dashboard, Operator Workspace, Decision Gate, User Management, Roles & Permissions, Engine Diagnostics. |
| **`security-admin`** | **SecOps Lead / Gate Authority** | Elena Vance | **NO (Locked)** | Security Admin Dashboard, Launch Scan, Findings Workspace, Scan Management, Report Center, Decision Gate, Compliance Audit. *(Restricted from System Admin Console and Role Switching)* |
| **`security-user`** | **Operational AppSec Engineer** | DevSecOps Engineers | **NO (Locked)** | Operator Workspace (`security-user`), Launch Scan, Findings Workspace, Scan Management, Report Center. *(Restricted from Decision Gate signing, Platform Console, User Management, Role Switching)* |
| **`auditor`** | **External Compliance Assessor** | Bureau Veritas / BSI | **NO (Locked)** | Read-only access: Scan History, Compliance Audit, Report Center. |

---

## 3. Enforcement Architecture & Implementation

```mermaid
sequenceDiagram
    autonumber
    actor User as Authenticated User
    participant App as App.tsx (Root Controller)
    participant Header as Header.tsx (Role Dropdown)
    participant Perms as permissions.ts (RBAC Engine)
    participant Toast as Orange Boosted Notification

    User->>App: User session loaded (authService.getMe())
    App->>App: Evaluate isLwcgSystemAdmin:<br/>primaryUser.role === 'system-admin' && primaryUser.username === 'LWCG2390'
    alt User is LWCG2390 (System Admin)
        App->>Header: Pass canSwitchRole = true
        Header-->>User: Enable Persona Switching Dropdown with 4 role options
        User->>Header: Selects "Security User (AppSec Engineer)"
        Header->>App: handleRoleChange('security-user')
        App->>Perms: getRolePermissions('security-user')
        App->>App: Set active user role to 'security-user' (Simulating Role)
        App-->>User: Display Amber Banner: "Simulating Security User (LWCG2390)"
        App-->>User: Renders "Exit Simulation & Revert to System Admin" button
    else User is Other Principal (e.g. Elena Vance, devsecops_svc)
        App->>Header: Pass canSwitchRole = false
        Header-->>User: Dropdown locked: Displays static badge with no click handler
        User->>App: (If forged/injected) handleRoleChange()
        App-->>Toast: "Permission Denied: Role switching is allowed for System Admin (LWCG2390) username only."
    end
```

---

## 4. Source Code Enforcement Verifications

### A. Root Security Guard in `App.tsx`
```typescript
// Runtime Role Switching Eligibility Check:
// Role switching and runtime role simulation is strictly restricted to System Admin (username: LWCG2390) ONLY!
const isLwcgSystemAdmin =
  primaryUser.role === 'system-admin' &&
  (primaryUser.username?.trim().toUpperCase() === 'LWCG2390' ||
    (primaryUser.name?.toLowerCase().includes('sunil') &&
      (!primaryUser.username || primaryUser.username.trim().toUpperCase() === 'LWCG2390')));

const canSwitchRole = isLwcgSystemAdmin;
const isSimulatingRole = isLwcgSystemAdmin && user.role !== 'system-admin';

const handleRoleChange = (newRole: UserRole) => {
  if (!canSwitchRole) {
    setProjectToast('Permission Denied: Role switching is allowed for System Admin (LWCG2390) username only.');
    setTimeout(() => setProjectToast(null), 4000);
    return;
  }

  const perms = getRolePermissions(newRole);
  setUser((prev) => ({
    ...prev,
    role: newRole,
    roleTitle: perms.roleTitle,
  }));

  // Automatic screen relocation if destination screen is disallowed under target persona
  if (!isScreenAllowedForRole(currentScreen, newRole)) {
    const fallbackScreen = getDefaultScreenForRole(newRole);
    setCurrentScreen(fallbackScreen);
    setProjectToast(`Role switched to ${perms.displayName}. Navigated to ${fallbackScreen} per RBAC policy.`);
  } else {
    setProjectToast(`Role switched to ${perms.displayName}. Enforcing permissions.`);
  }
};
```

### B. UI Presentation in `Header.tsx`
* When `canSwitchRole === false`:
  * The user profile avatar menu displays the static role badge (e.g., `AppSec Engineer`).
  * The role selector option list is completely omitted or disabled.
  * Attempting to invoke the role selector triggers an immediate security alert.

### C. Persistent Role Simulation Banner
When `LWCG2390` is simulating another persona:
* A high-visibility **Orange Warning Banner** appears across the top:
  ```
  [!] Simulating Role: Security User (AppSec Engineer). Actions taken will be audited under LWCG2390.
  [Exit Simulation & Revert to System Admin]
  ```
* Clicking **`Exit Simulation & Revert to System Admin`** instantly restores full privileges, cleans simulated session cookies, and routes back to `Platform Console`.

---

## 5. Live Demo Execution Steps

1. **Verify Default State as System Admin (`LWCG2390`)**:
   * Confirm top-right profile displays: `Sunil Saini` (`LWCG2390`) — `Platform Owner`.
   * Open user menu: 4 role simulation options are available:
     1. `System Admin`
     2. `Security Admin`
     3. `Operator Workspace (Security User)`
     4. `Auditor (Read-Only)`
2. **Execute Role Simulation**:
   * Click **`Operator Workspace (Security User)`**.
   * Observe:
     * Screen smoothly transitions to `Operator Workspace`.
     * Sidebar dynamically collapses restricted admin links (`Platform Console`, `User Management`, `Roles & Permissions`).
     * Top banner alerts: *"Simulating Role: Security User"*.
     * The `+ Add Project` button becomes disabled/hidden with security badge.
3. **Simulate Role Reversion**:
   * Click **`Exit Simulation & Revert to System Admin`** button in the top banner.
   * Observe: User immediately returns to full System Admin privileges with all 11 navigation modules unlocked.
4. **Negative Test (Non-LWCG2390 User)**:
   * When signed in as `elena.vance` or any service account, role switching dropdown is completely locked and inaccessible.

