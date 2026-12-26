# 📊 Interactive Score Recovery Simulator
## Predictive Remediation Modeling & Real-Time Score Preview

> **Platform**: Sentinel Security Validation Platform  
> **Module**: Interactive Scoring & AI Remediation Planner  
> **Component**: `ScoreRecoverySimulator.tsx`  
> **Auditor Signature**: Sunil Saini (`LWCG2390` / System Admin)

---

## 1. Executive Summary

The **Interactive Score Recovery Simulator** enables software architects, DevSecOps leads, and auditors to simulate post-remediation security score elevation **before changing code or waiting for CI/CD re-runs**.

By adjusting interactive sliders for open findings across each severity tier (Critical, High, Medium, Low) and applying compensating controls (e.g. perimeter WAF rules), developers immediately observe their projected score rise from baseline (e.g., **5% → 61.6% → 99.4% → 100%**).

---

## 2. Mathematical Scoring Formula

The simulator uses the **exact mathematical model** enforced in Sentinel's PostgreSQL database:

$$\text{Raw Penalty} = (C \times 8.0) + (H \times 4.8) + (M \times 2.0) + (L \times 0.3)$$

$$\text{Effective Penalty} = \text{Raw Penalty} \times (1 - \text{WAF Discount})$$

$$\text{Projected Score} = \max(0, \min(100, 100.0 - \text{Effective Penalty}))$$

Where:
- $C$ = Remaining Critical vulnerabilities ($-8.0$ points per finding)
- $H$ = Remaining High vulnerabilities ($-4.8$ points per finding)
- $M$ = Remaining Medium vulnerabilities ($-2.0$ points per finding)
- $L$ = Remaining Low vulnerabilities ($-0.3$ points per finding)
- $\text{WAF Discount}$ = $0.70$ (70% penalty offset when verified WAF compensating controls are active)

---

## 3. Real-World Scenario: `matchnew` (7 Crit, 8 High, 2 Low)

### Baseline Posture (Before Remediation)
- **Vulnerabilities**: 7 Critical, 8 High, 0 Medium, 2 Low
- **Raw Penalty**: $(7 \times 8.0) + (8 \times 4.8) + (0 \times 2.0) + (2 \times 0.3) = 56.0 + 38.4 + 0.6 = 95.0$
- **Baseline Score**: $100.0 - 95.0 =$ **`5.0%` (Critical Alert - Gate Blocked)**

### Step 1: Remediate 7 Critical CVEs (Slider: 7 / 7)
- **Eliminated Penalty**: $7 \times 8.0 = 56.0$ points
- **Residual Penalty**: $38.4 + 0.6 = 39.0$
- **Projected Score**: $100.0 - 39.0 =$ **`61.0%` (+56.0% gain)**

### Step 2: Remediate 8 High Vulnerabilities (Slider: 8 / 8)
- **Eliminated Penalty**: $8 \times 4.8 = 38.4$ points
- **Residual Penalty**: $0.6$
- **Projected Score**: $100.0 - 0.6 =$ **`99.4%` (Gate Pass Achieved, > 85%)**

### Step 3: Complete Hygiene (Fix 2 Low Flaws)
- **Residual Penalty**: $0.0$
- **Projected Score**: **`100.0%` (Pristine Posture)**

### Alternative Scenario: WAF Compensating Control Waiver
- If engineering cannot immediately patch all CVEs before a planned release:
- Active WAF provides **70% penalty discount**:
  $$\text{Effective Penalty} = 95.0 \times 0.30 = 28.5$$
  $$\text{Projected Score} = 100.0 - 28.5 = \mathbf{71.5\%}$$

---

## 4. UI Access Points

1. **Fleet Table Score Badge Click**:
   - In `SecurityAdminDashboard.tsx`, clicking any project's score badge (e.g. `5%`) instantly opens the **Score Recovery Simulator Modal**.
2. **Project Details Drawer Tab**:
   - Inside `ProjectDetailsDrawer.tsx`, the new **📊 Score Simulator** tab displays the full-spectrum tuning sliders alongside project metadata.
3. **1-Click Differential Re-Scan**:
   - Clicking `Trigger Differential Re-Scan With Patches` initiates an immediate validation scan to certify the patches in PostgreSQL.

