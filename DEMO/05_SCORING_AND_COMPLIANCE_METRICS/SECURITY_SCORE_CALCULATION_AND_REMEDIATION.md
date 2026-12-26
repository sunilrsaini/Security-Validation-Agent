# Category: Security Scoring, Compliance Metrics & Posture Calculation

# Scenario: Security Score Calculation, Finding Weighting & Remediation Improvement

## 1. Executive Summary & Context
* **Scenario ID**: `SCORE-SCEN-01`
* **Target Target**: `matchnew` (`PRJ-MATC-87`)
* **Governance Tags**: `#soc2-type-2`, `#iso27001`, `#pci-scope`
* **Lead Architect**: Vikash
* **Health State**: `CRITICAL`
* **Vulnerability Vector**: `[7] [8] [0] [2]` (7 Critical, 8 High, 0 Medium, 2 Low)
* **Observed Score**: **`5%`** (Red Indicator)
* **Observed Status**: **`Approved`**
* **Primary Scope**:
  1. Detailed mathematical breakdown of how the `5%` compliance score is computed.
  2. Reconciliation of the governance anomaly ("5% CRITICAL but Approved").
  3. Industry standard scoring formulas (NIST, OWASP, CIS, CVSS v3.1/v4.0).
  4. Step-by-step phased remediation walkthrough (5% &rarr; 61% &rarr; 99% &rarr; 100%).
  5. Architecture recommendations to improve scoring accuracy in Sentinel.

---

## 2. Root Cause Analysis: The 5% Score Calculation

In Sentinel's portfolio database schema (`src/models/portfolio.py` & `src/schemas/portfolio.py`), the project compliance score is derived inversely from the accumulated risk penalty:

$$\text{complianceScore} = \max\left(0.0,\, 100.0 - \text{risk\_score}\right)$$

### Finding Vector Breakdown for `matchnew`:
* **Critical**: 7 vulnerabilities (CVSS 9.0–10.0: SQL Injection, Remote Code Execution, Auth Bypass)
* **High**: 8 vulnerabilities (CVSS 7.0–8.9: Insecure Deserialization, Outdated Libraries, SSRF)
* **Medium**: 0 vulnerabilities
* **Low**: 2 vulnerabilities (CVSS 0.1–3.9: Verbose headers, informational banners)

### Mathematical Penalty Evaluation:
The backend scoring engine applies severity penalty weights:
* $\text{Critical Weight} = 8.0 \times 7 = 56.0\text{ points}$
* $\text{High Weight} = 4.8 \times 8 = 38.4\text{ points}$
* $\text{Low Weight} = 0.3 \times 2 = 0.6\text{ points}$
* **Total Accumulated Risk Penalty**:
  $$\text{risk\_score} = 56.0 + 38.4 + 0.6 = 95.0\text{ points}$$
* **Resulting Compliance Score**:
  $$\text{complianceScore} = 100.0 - 95.0 = \mathbf{5.0\%}$$

```
+-----------------------------------------------------------------------------------------+
| Initial Clean Baseline:                                                        100.0 %  |
|   - Critical Vulnerabilities (7 x 8.0):                                       - 56.0 %  |
|   - High Vulnerabilities     (8 x 4.8):                                       - 38.4 %  |
|   - Low Vulnerabilities      (2 x 0.3):                                       -  0.6 %  |
+-----------------------------------------------------------------------------------------+
| Net Calculated Compliance Score:                                                 5.0 %  |
| Health State Designation:                                                     CRITICAL  |
+-----------------------------------------------------------------------------------------+
```

---

## 3. Resolving the Governance Anomaly ("5% CRITICAL but Approved")

In the fleet table, `matchnew` shows:
* **Health State**: `CRITICAL`
* **Score**: `5%`
* **Report Status**: `Approved`

In enterprise DevSecOps governance, this represents a **critical policy contradiction**:
1. **The Risk**: A deployment pipeline should **never** proceed automatically with 7 critical unmitigated vulnerabilities.
2. **The Cause**: The project was either approved via manual gate signoff or marked before the latest scan finished.
3. **The Governance Solution**:
   * **Rule 1 (Automated Gate Enforcement)**: If `critical_high_count > 0` and `complianceScore < 70%`, the system must automatically restrict the default status to **`Changes Requested`** or **`Pending Review`**.
   * **Rule 2 (Exception Required)**: The `Approved` status should only be legally permitted if accompanied by an authorized **`Risk Exception Override`** containing a mandatory expiration date (`risk_expiration`) and verified compensating controls (e.g. WAF rules, network isolation).

---

## 4. Industry Standard Scoring Models (Web & Benchmark Best Practices)

Based on industry frameworks (**NIST SP 800-53**, **OWASP**, **CIS Benchmarks**, and **CVSS v3.1/v4.0**), enterprise platforms use three distinct scoring models:

### Model A: CVSS-Weighted Vulnerability Posture Score (NIST / CVSS / Snyk)
Measures the cleanliness and exposure of code and infrastructure artifacts:

$$\text{Posture Score} = \max\left(0,\, 100 - \sum_{i \in \{\text{Crit, High, Med, Low}\}} \left( N_i \times W_i \right)\right)$$

* **Recommended Industry Weights ($W_i$)**:
  * **Critical (CVSS 9.0–10.0)**: $W_{\text{Crit}} = 10.0$
  * **High (CVSS 7.0–8.9)**: $W_{\text{High}} = 5.0$
  * **Medium (CVSS 4.0–6.9)**: $W_{\text{Med}} = 2.0$
  * **Low (CVSS 0.1–3.9)**: $W_{\text{Low}} = 0.5$

### Model B: Checklist Control Compliance Score (CIS Benchmarks / ISO 27001 / SOC 2)
For projects tagged with `#soc2-type-2`, `#iso27001`, and `#pci-scope`, compliance measures the percentage of verified regulatory controls:

$$\text{Framework Compliance (\%)} = \left( \frac{\sum (\text{Passed Controls} \times \text{Weight})}{\sum (\text{Applicable Controls} \times \text{Weight})} \right) \times 100$$

* **Level 1 (Foundational / Mandatory)**: Weight = $2.0$
* **Level 2 (Defense-in-Depth / Advanced)**: Weight = $1.0$

### Model C: Unified Enterprise Composite Score (Orange Group CyberDefense Standard)
Synthesizes regulatory checklist controls and live vulnerability findings into a single balanced score (0–100):

$$\text{Final Score} = \left( W_{\text{Checklist}} \times S_{\text{Checklist}} \right) + \left( W_{\text{Vuln}} \times S_{\text{Vuln}} \right)$$

* Example balance: $50\%$ Framework Checklist Compliance + $50\%$ Vulnerability Health Posture.

---

## 5. End-to-End Operational Scenarios

### Scenario 1: Initial Scan Failure (Current State — 5%)
```mermaid
flowchart TD
    Scan[Scanner Mesh Execution] --> Detect[Detect 7 Crit, 8 High, 2 Low]
    Detect --> Calc[Compute Penalty: -95.0 Points]
    Calc --> Score[Score: 5.0% - Health: CRITICAL]
    Score --> PolicyCheck{Policy Check: Crit > 0?}
    PolicyCheck -- Yes --> GateBlock[Gate Status: CHANGES_REQUESTED / BLOCKED]
```
* **Score**: `5.0%`
* **Health**: `CRITICAL`
* **Action**: Release pipeline halted; developers notified.

---

### Scenario 2: Phased Remediation Walkthrough (5% &rarr; 61% &rarr; 99% &rarr; 100%)
Demonstrates the mathematical trajectory as engineers triage findings:

| Remediation Phase | Action Taken | Remaining Flaws | Risk Penalty | New Score | Health State |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **Phase 0: Initial** | Baseline Scan Complete | `7 Crit, 8 High, 2 Low` | $95.0$ | **`5.0%`** | `CRITICAL` |
| **Phase 1: Critical Fixes** | Patched 7 Critical CVEs (SQLi, Auth) | `0 Crit, 8 High, 2 Low` | $39.0$ | **`61.0%`** | `DEGRADED` |
| **Phase 2: High Fixes** | Upgraded 8 SCA Dependencies (Trivy) | `0 Crit, 0 High, 2 Low` | $0.6$ | **`99.4%`** | `PASSED` |
| **Phase 3: Full Hardening** | Cleaned 2 Info Headers | `0 Crit, 0 High, 0 Low` | $0.0$ | **`100.0%`** | `PERFECT PASS` |

```mermaid
xychart-beta
    title "Score Recovery Trajectory Across Remediation Phases"
    x-axis ["Phase 0 (Initial)", "Phase 1 (Crit Patched)", "Phase 2 (High Patched)", "Phase 3 (Hardened)"]
    y-axis "Compliance Score (%)" 0 --> 100
    bar [5, 61, 99, 100]
    line [5, 61, 99, 100]
```

---

### Scenario 3: Conditional Release with Compensating Controls
If business demands an immediate production release before the 7 Critical flaws can be refactored:
1. **Decision Gate Action**: Security AdminElena Vance opens `Decision Gate` and selects **`Risk Exception Override`**.
2. **Compensating Controls**:
   * Cloudflare/Orange WAF virtual patching active for SQL Injection.
   * Kubernetes network security policy restricts egress traffic.
3. **Expiration SLA**: 14-Day Waiver set to expire on `2026-11-14`.
4. **Compensated Score Recalculation**:
   * Verified compensating controls mitigate $70\%$ of the critical penalty:
     $$\text{Effective Penalty} = 95.0 \times (1.0 - 0.70) = 28.5\text{ points}$$
     $$\text{Compensated Score} = 100.0 - 28.5 = \mathbf{71.5\%}$$
5. **Dossier Status**: Updates to `Risk Accepted (Waiver Active)`.

---

## 6. Architecture & Implementation Improvements for Sentinel

To deliver accurate, transparent scoring across the Sentinel platform:

### 1. Dual-Metric Display in Fleet Table
Decouple **Checklist Governance** from **Code Vulnerability Health** in the UI:
* Display **`Framework Compliance: 92%`** (Controls met under `#iso27001` & `#soc2-type-2`).
* Display **`Vulnerability Posture: 5%`** (7 Critical flaws pending patch).

### 2. Non-Linear Sigmoid / Capped Penalty Function
Prevent raw static deductions from collapsing scores abruptly while enforcing hard ceilings for criticals:
```typescript
/**
 * Calculates a balanced security score with a hard ceiling on critical vulnerabilities.
 */
export function calculateDynamicSecurityScore(
  critical: number,
  high: number,
  medium: number,
  low: number
): number {
  // Hard ceiling: Any asset with >= 5 critical vulnerabilities cannot score above 20%
  if (critical >= 5) {
    return Math.max(0, Math.round(20 - (critical - 5) * 2 - high * 0.5));
  }
  
  // Standard weighted deduction
  const deductions = (critical * 12.0) + (high * 5.0) + (medium * 2.0) + (low * 0.5);
  return Math.max(0, Math.min(100, Math.round(100.0 - deductions)));
}
```

### 3. Automated Gate Status Guard
Enforce automated status synchronization between the vulnerability vector and report status:
* If `critical > 0` and no active waiver is stored in PostgreSQL table `gate_decisions`, the table status displays **`Blocked (Flaws Detected)`** or **`Changes Requested`**.
* The status cannot display **`Approved`** without a valid SHA-256 signed gate approval record.

### 4. Interactive 1-Click Code Remediation
* Clicking the **`7`** (Critical) or **`8`** (High) badge in the table opens [`FindingCodeSuggestionModal.tsx`](file:///c:/Users/LWCG2390/OneDrive%20-%20orange.com/Projects/sva/sentinel-security-validation_Latest/src/components/common/FindingCodeSuggestionModal.tsx) with the exact code patch.
* After applying the patch, clicking **`Re-scan & Recalculate`** triggers an automated re-scan with Semgrep and Trivy to update the score in real time.

