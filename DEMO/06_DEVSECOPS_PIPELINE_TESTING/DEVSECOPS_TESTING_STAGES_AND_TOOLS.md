# Category: DevSecOps & Pipeline Testing Lifecycle

# Comprehensive DevSecOps Pipeline Security Testing Stages

## 1. Executive Summary & Philosophy
In enterprise DevSecOps (aligned with CNCF and OWASP guidelines), security is not an isolated gate at the end of the development lifecycle. Instead, it is embedded continuously across the Software Development Life Cycle (SDLC) through a **Shift-Left** (early detection) and **Shift-Right** (runtime observability) paradigm.

This document details every security test performed across the automated DevOps CI/CD pipeline, the tools deployed, and the criteria required to achieve a clean release pass.

---

## 2. End-to-End DevSecOps Pipeline Architecture

```mermaid
flowchart LR
    A["Phase 1: Local / Pre-Commit<br/>(Secret Guard & Linters)"] --> B["Phase 2: CI Build / Commit<br/>(SAST, SCA & IaC)"]
    B --> C["Phase 3: Artifact Packaging<br/>(Container Scan & Cosign)"]
    C --> D["Phase 4: Staging / CD<br/>(DAST, API Fuzz & OPA)"]
    D --> E["Phase 5: Production Runtime<br/>(Falco & CSPM)"]
```

---

## 3. Detailed Testing Stages & DevOps Controls

### Phase 1: Pre-Commit & Local Development (Shift-Left)
* **Objective**: Prevent secrets, unhygienic code, and insecure configurations from entering version control.
* **Key Automated Tests**:
  * **Secret Leak Prevention**: Scans local staged changes for API keys, AWS tokens, private keys, and passwords.
  * **Static Code Linters**: Enforces language-specific best practices, input safety patterns, and code quality.
* **Industry Tooling**:
  * `Gitleaks`, `TruffleHog` (Pre-commit secret hooks)
  * `SonarLint` (IDE real-time analysis)
  * `ESLint` / `TypeScript-ESLint`, `Flake8` / `Ruff`, `Go Vet`
* **Gate Pass Criteria**: Zero uncommitted or staged plaintext secrets; linting passes with zero high-severity warnings.

---

### Phase 2: CI Commit & Build Phase (Continuous Integration)
* **Objective**: Deep static analysis of first-party code, open-source libraries, and cloud infrastructure code.
* **Key Automated Tests**:
  1. **SAST (Static Application Security Testing)**:
     * Analyzes source code without executing it.
     * Identifies injection vulnerabilities (SQLi, Command Injection), XSS, insecure deserialization, and authentication bypasses.
     * *Tools*: `Semgrep Enterprise`, `SonarQube Enterprise`, `Checkmarx`.
  2. **SCA (Software Composition Analysis) & SBOM**:
     * Inspects third-party dependencies (`package.json`, `pom.xml`, `go.mod`, `requirements.txt`).
     * Compares dependencies against the National Vulnerability Database (NVD) and OSV.
     * Generates a standardized **Software Bill of Materials (SBOM)** in CycloneDX or SPDX format.
     * *Tools*: `Trivy`, `Snyk Open Source`, `CycloneDX-CLI`.
  3. **IaC Security (Infrastructure-as-Code)**:
     * Audits Terraform, Helm charts, CloudFormation, and Kubernetes YAML manifests against CIS benchmarks.
     * Detects public cloud storage buckets, overly permissive IAM policies, and open security groups (`0.0.0.0/0`).
     * *Tools*: `Checkov`, `tfsec`, `KubeLinter`.
  4. **Open-Source License Compliance**:
     * Detects viral copyleft licenses (e.g. AGPL-3.0, GPL-3.0) that conflict with enterprise commercial software distribution.
* **Gate Pass Criteria**: Zero Critical or High vulnerabilities in direct dependencies; 100% IaC compliance with baseline CIS benchmarks.

---

### Phase 3: Artifact & Container Security Packaging
* **Objective**: Ensure packaged deployable artifacts and container images are hardened, rootless, and tamper-proof.
* **Key Automated Tests**:
  1. **Container Image Vulnerability Scanning**:
     * Scans base OS distribution packages (Debian, Alpine, RHEL), shared libraries, and embedded binaries inside Docker/OCI images.
     * *Tools*: `Trivy Container`, `Clair`, `Grype`.
  2. **Container Configuration Hardening (CIS Docker/K8s)**:
     * Verifies rootless user execution (`USER 10001` or non-root UID).
     * Enforces read-only root filesystems (`readOnlyRootFilesystem: true`).
     * Verifies that all Linux capabilities are dropped (`capDrop: ["ALL"]`).
     * Checks for the absence of `setuid` and `setgid` binaries.
     * *Tools*: `Dockle`, `CIS Docker Benchmark Runner`.
  3. **Minimal Base Image Standards**:
     * Requires the use of minimal images (e.g., Google Distroless or Alpine Linux) to minimize the attack surface.
  4. **Cryptographic Supply Chain Signing**:
     * Generates cryptographic signatures and in-toto provenance metadata for images before publishing to the private registry.
     * *Tools*: `Cosign` (Sigstore), `Notation`.
* **Gate Pass Criteria**: Zero Critical base OS CVEs; rootless execution verified; container image cryptographically signed by CI pipeline key.

---

### Phase 4: Staging & CD Deployment Phase (Continuous Delivery)
* **Objective**: Exercise dynamic runtime interfaces and enforce policy-as-code admission gates before production deployment.
* **Key Automated Tests**:
  1. **DAST (Dynamic Application Security Testing)**:
     * Executes automated black-box or grey-box security attacks against deployed staging environments.
     * Verifies HTTP security headers (`Content-Security-Policy`, `HSTS`, `X-Content-Type-Options`).
     * Tests authentication, session timeout, cookie attributes (`Secure`, `HttpOnly`, `SameSite=Strict`), and error handling.
     * *Tools*: `OWASP ZAP Dynamic Daemon`, `Burp Suite Enterprise`.
  2. **API Contract & Fuzz Testing**:
     * Parses OpenAPI / Swagger / GraphQL specifications and fuzzes endpoints with boundary values, mutated payloads, and malformed structures.
     * Tests for Broken Object Level Authorization (BOLA), rate limiting, and mass assignment.
     * *Tools*: `Schemathesis`, `RESTler`.
  3. **Policy-as-Code Kubernetes Admission Controllers**:
     * Intercepts pod deployment requests at the Kubernetes API server.
     * Rejects unsigned container images, images pulling from untrusted registries, or pods requesting `privileged: true`.
     * *Tools*: `OPA Gatekeeper`, `Kyverno`.
  4. **Dynamic Secrets & KMS Verification**:
     * Confirms that all application secrets (passwords, TLS certs, tokens) are dynamically brokered at runtime rather than read from static environment variables.
     * *Tools*: `HashiCorp Vault Secret Injector`, `AWS Secrets Manager`.
* **Gate Pass Criteria**: DAST passes with zero unauthenticated endpoints; admission controller validates signature and rootless compliance.

---

### Phase 5: Production & Runtime Observability (Shift-Right)
* **Objective**: Detect active zero-day exploits, unauthorized intrusions, and configuration drift in live environments.
* **Key Automated Tests & Monitoring**:
  1. **Container Runtime Security**:
     * Monitors Linux eBPF kernel system calls inside production pods.
     * Alerts on unauthorized shell execution (`/bin/sh` or `/bin/bash` in production), unexpected outbound connections, or modification of `/etc`.
     * *Tools*: `Falco`, `Cilium Tetragon`.
  2. **Mutual TLS (mTLS) Mesh Telemetry**:
     * Enforces end-to-end TLSv1.3 mutual authentication for all inter-service microservice communications.
     * *Tools*: `Istio Service Mesh`, `Linkerd`.
  3. **Cloud Security Posture Management (CSPM)**:
     * Scans live cloud infrastructure (AWS, GCP, Azure, Orange Cloud) continuously for configuration drift against ISO 27001 and CIS benchmarks.
* **Gate Pass Criteria**: 100% telemetry synced; zero active Falco runtime intrusion alerts.

---

## 4. DevOps Security Testing Summary Matrix

| Stage | Security Test Type | Primary Engine | Execution Timing | Release Gate Impact |
| :--- | :--- | :--- | :--- | :---: |
| **Local** | Secret Scanning | `TruffleHog` / `Gitleaks` | Pre-Commit Hook | **Blocking** (Git reject) |
| **CI** | SAST (Source Code) | `Semgrep` / `SonarQube` | Commit / Merge Request | **Blocking** (Build fail) |
| **CI** | SCA & Dependency SBOM | `Trivy` / `Snyk` | Build Step | **Blocking** (Build fail) |
| **CI** | IaC Misconfiguration | `Checkov` / `tfsec` | Infrastructure PR | **Blocking** (Pipeline pause) |
| **Packaging**| Container Hardening | `Dockle` / `Clair` | Docker Build Step | **Blocking** (Registry reject)|
| **Packaging**| Image Provenance | `Cosign` / `Sigstore` | Post-Build Publish | **Blocking** (No release) |
| **CD Staging**| DAST | `OWASP ZAP` | Staging Deploy | **Conditional Gate** |
| **CD Staging**| API Contract Fuzzing | `Schemathesis` | Integration Test Suite| **Conditional Gate** |
| **CD Deploy** | Admission Controller | `OPA Gatekeeper` / `Kyverno` | K8s Cluster Apply | **Hard Cluster Reject** |
| **Runtime** | eBPF Intrusion Defense | `Falco` | Continuous 24/7 | **SOC Incident Alert** |

