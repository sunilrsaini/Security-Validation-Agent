# Category: Scanner Engines & Security Connectors Testing

## 1. Overview & Architecture
Sentinel integrates **13 specialized containerized security engines and connectors** running as daemon worker pods in the cluster mesh. Each engine communicates over **gRPC with mutual TLS (mTLS TLSv1.3)** verified against the internal Orange Corporate Root CA.

---

## 2. Integrated Engine Roster

| Engine ID | Name | Category | Version | Daemon Endpoint |
| :--- | :--- | :--- | :--- | :--- |
| **`SCAN-ENG-01`** | **Semgrep Enterprise AST** | SAST (Static AST) | `v1.68.0` | `grpc+mtls://scan-eng-01.mesh.internal.orange.com:8443` |
| **`SCAN-ENG-02`** | **OWASP ZAP Dynamic Daemon** | DAST (Dynamic AST) | `v2.14.0` | `grpc+mtls://scan-eng-02.mesh.internal.orange.com:8443` |
| **`SCAN-ENG-03`** | **Trivy Software Bill of Materials** | SCA & Dependency SBOM | `v0.50.1` | `grpc+mtls://scan-eng-03.mesh.internal.orange.com:8443` |
| **`SCAN-ENG-04`** | **Checkov Cloud & IaC Hardener** | IaC & Cloud Posture | `v3.2.14` | `grpc+mtls://scan-eng-04.mesh.internal.orange.com:8443` |
| **`SCAN-ENG-05`** | **TruffleHog High-Entropy Guard** | Secret Leakage & Keys | `v3.65.0` | `grpc+mtls://scan-eng-05.mesh.internal.orange.com:8443` |
| **`SCAN-ENG-06`** | **SonarQube Enterprise CodeGate** | Architecture Linters | `v10.4-LTS`| `grpc+mtls://scan-eng-06.mesh.internal.orange.com:8443` |
| **`SCAN-ENG-07`** | **HashiCorp Vault Secret Injector** | Dynamic Secrets & KMS | `v1.15.4` | `grpc+mtls://scan-eng-07.mesh.internal.orange.com:8443` |
| **`SCAN-ENG-08`** | **Sentinel Prompt Shield & Guardrail** | AI & LLM Model Security | `v2.5.0` | `grpc+mtls://scan-eng-08.mesh.internal.orange.com:8443` |
| **`SCAN-ENG-09`** | **Dockle & Rootless OCI Inspector** | Container Hardening | `v0.4.8` | `grpc+mtls://scan-eng-09.mesh.internal.orange.com:8443` |
| **`SCAN-ENG-10`** | **Schemathesis BOLA & OpenAPI Fuzzer**| API Contract & BOLA | `v3.25.1` | `grpc+mtls://scan-eng-10.mesh.internal.orange.com:8443` |
| **`SCAN-ENG-11`** | **Microsoft Presidio PII Masker** | Data Privacy & GDPR | `v2.2.35` | `grpc+mtls://scan-eng-11.mesh.internal.orange.com:8443` |
| **`SCAN-ENG-12`** | **Sentinel Dual-Phase PoC Verifier** | Adversarial Exploit Verifier| `v4.0.0-PROV`| `grpc+mtls://scan-eng-12.mesh.internal.orange.com:8443` |
| **`SCAN-ENG-13`** | **AST Surface Route Harvester** | Surface Coverage & Recon | `v1.2.0` | `grpc+mtls://scan-eng-13.mesh.internal.orange.com:8443` |

---

## 3. How to Test Connections (3 Methods)

### Method A: Single-Engine Connection Test (UI)
1. On the **System Administration Console** (`Platform Console`), select the **`Scanner Engines & Connectors (13)`** tab.
2. Click **`Test Connection`** (<span className="material-symbols-outlined text-[14px]">sensors</span>) on any card.
3. The **Engine Diagnostics Probe Modal** opens:
   * Real-time roundtrip ping measurement (e.g. `28 ms – 56 ms`).
   * Mutual authentication cipher verification (`ECDHE-RSA-AES256-GCM-SHA384`).
   * Daemon socket endpoint status and queue backlog check.
   * Live streaming diagnostic console output.
   * Cryptographic probe audit entry recorded in PostgreSQL.

### Method B: Concurrent Batch Probe of All 13 Engines (UI)
* At the top of the grid on Tab 3, click **`Probe All Engines (13)`** (<span className="material-symbols-outlined text-[16px]">health_and_safety</span>).
* Executes asynchronous health probes across all 13 pods concurrently and displays a summary confirmation.

### Method C: Automated Backend Probe API (REST / cURL)
```bash
# Probe single engine
curl -X POST http://localhost:8000/api/v1/audit/scanner-integrations/SCAN-ENG-01/test

# Probe all 13 engines simultaneously
curl -X POST http://localhost:8000/api/v1/audit/scanner-integrations/test-all
```

---

## 4. Key Files & Components
* **Frontend**:
  * [`SystemAdminDashboard.tsx`](file:///c:/Users/LWCG2390/OneDrive%20-%20orange.com/Projects/sva/sentinel-security-validation_Latest/src/components/screens/SystemAdminDashboard.tsx) (Tab 3: Engines & Connectors, Probe All CTA)
  * [`ScannerEngineTestModal.tsx`](file:///c:/Users/LWCG2390/OneDrive%20-%20orange.com/Projects/sva/sentinel-security-validation_Latest/src/components/common/ScannerEngineTestModal.tsx) (Live probe dialog & diagnostic stream)
  * [`auditService.ts`](file:///c:/Users/LWCG2390/OneDrive%20-%20orange.com/Projects/sva/sentinel-security-validation_Latest/src/services/auditService.ts) (API bindings)
* **Backend**:
  * [`audit.py`](file:///c:/Users/LWCG2390/OneDrive%20-%20orange.com/Projects/sva/sentinel-security-backend/src/api/v1/audit.py) (`POST /scanner-integrations/{id}/test`)
  * [`audit_service.py`](file:///c:/Users/LWCG2390/OneDrive%20-%20orange.com/Projects/sva/sentinel-security-backend/src/services/audit_service.py) (`test_scanner_engine()` and `test_all_scanner_engines()`)

