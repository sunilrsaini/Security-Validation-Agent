import asyncio
from sqlalchemy import select
from src.database import AsyncSessionLocal
from src.models.compliance import ComplianceModule, Checklist

MODULES_DATA = [
    {
        "id": "MOD-SAST",
        "code": "SAST-CORE",
        "name": "Static Application Security Testing (SAST)",
        "scanner_engine": "SonarQube Enterprise + Semgrep AST Engine",
        "category": "CODE_ANALYSIS",
        "description": "Deep abstract syntax tree and taint-flow analysis on source code for injection, access-control, deserialization, and CWE violations.",
        "tags": ["sast_agent", "source-code", "ast", "taint-analysis"],
        "is_active": True
    },
    {
        "id": "MOD-SCA",
        "code": "SCA-SUPPLY",
        "name": "Software Composition Analysis (SCA)",
        "scanner_engine": "Trivy Scanner + Grype CycloneDX SBOM Verifier",
        "category": "SUPPLY_CHAIN",
        "description": "Software supply chain inspection across package manifests, lockfiles, SBOMs, and public CVE advisory registries.",
        "tags": ["sca_agent", "dependencies", "sbom", "cve"],
        "is_active": True
    },
    {
        "id": "MOD-DAST",
        "code": "DAST-DYN",
        "name": "Dynamic Application Security Testing (DAST)",
        "scanner_engine": "OWASP ZAP Dynamic Proxy + Sentinel Micro-Fuzzer",
        "category": "DYNAMIC_TESTING",
        "description": "Authorized black-box and grey-box runtime endpoint scanning, ingress fuzzing, auth boundaries, and CORS verification.",
        "tags": ["dast_agent", "api", "runtime", "fuzzing"],
        "is_active": True
    },
    {
        "id": "MOD-SECRETS",
        "code": "SEC-GUARD",
        "name": "Secrets & Credential Leakage Scanner (SECRETS)",
        "scanner_engine": "GitLeaks Deep Scan + Shannon Entropy Analyzer",
        "category": "CREDENTIALS",
        "description": "Zero-tolerance detection and redaction for API keys, tokens, certificates, cloud credentials, and connection strings.",
        "tags": ["secrets_agent", "credentials", "entropy", "redaction"],
        "is_active": True
    },
    {
        "id": "MOD-IAC",
        "code": "IAC-POLICY",
        "name": "Cloud & Infrastructure as Code (IaC)",
        "scanner_engine": "Checkov + Terraform Compliance Engine",
        "category": "INFRASTRUCTURE",
        "description": "Kubernetes manifest, Terraform HCL, Dockerfile, and CI/CD posture validation enforcing CIS benchmarks and least privilege.",
        "tags": ["iac_agent", "kubernetes", "terraform", "docker"],
        "is_active": True
    },
    {
        "id": "MOD-AI_SECURITY",
        "code": "AI-GUARD",
        "name": "AI & LLM Model Security (AI-SEC)",
        "scanner_engine": "Sentinel LLM Guardrail Engine + Prompt Shield",
        "category": "API_SECURITY",
        "description": "OWASP Top 10 for LLM compliance, direct/indirect prompt injection defense, system prompt exfiltration, and model tool abuse guardrails.",
        "tags": ["ai_security_agent", "llm", "prompt-injection", "guardrails"],
        "is_active": True
    },
    {
        "id": "MOD-CONTAINER",
        "code": "CONT-HARD",
        "name": "Container & OCI Artifact Hardening (CONTAINER)",
        "scanner_engine": "Dockle + Trivy Rootless OCI Inspector",
        "category": "INFRASTRUCTURE",
        "description": "Rootless container daemon posture, Docker socket mounting defense, multi-stage build minimization, and CIS Docker benchmarks.",
        "tags": ["container_agent", "docker", "oci", "k8s"],
        "is_active": True
    },
    {
        "id": "MOD-API_SECURITY",
        "code": "API-BOLA",
        "name": "API Contract & BOLA Security (API-SEC)",
        "scanner_engine": "Schemathesis + Spectral OpenAPI Linter",
        "category": "API_SECURITY",
        "description": "Broken Object Level Authorization (BOLA/IDOR), Broken Function Level Authorization (BFLA), mass assignment, and schema fuzzing.",
        "tags": ["api_contract_agent", "bola", "idor", "openapi"],
        "is_active": True
    },
    {
        "id": "MOD-PRIVACY",
        "code": "PRIV-GDPR",
        "name": "Data Privacy & PII Compliance (PRIVACY)",
        "scanner_engine": "Microsoft Presidio + Sentinel PII Taint Tracker",
        "category": "CODE_ANALYSIS",
        "description": "Automated GDPR/CCPA PII leak detection, unencrypted telemetry interception, data retention policy compliance, and token pseudonymization.",
        "tags": ["privacy_agent", "gdpr", "pii", "ccpa"],
        "is_active": True
    },
    {
        "id": "MOD-VERIFIER",
        "code": "POC-VERIFY",
        "name": "Adversarial PoC & Exploit Verifier (VERIFIER)",
        "scanner_engine": "Sentinel Dual-Phase Falsification Arbiter",
        "category": "DYNAMIC_TESTING",
        "description": "Deterministic exploit validation, test-token defusing, ORM parameterization defense confirmation, and unverified finding segregation.",
        "tags": ["poc_verifier_agent", "falsification", "poc", "exploit"],
        "is_active": True
    },
    {
        "id": "MOD-RECON",
        "code": "RECON-SURF",
        "name": "Reconnaissance & Surface Coverage (RECON)",
        "scanner_engine": "AST Route Harvester + Trust Boundary Auditor",
        "category": "CODE_ANALYSIS",
        "description": "Discovers unmapped HTTP routes, FastAPI/Express endpoints, external trust boundary crossing, and monorepo coverage ledger gaps.",
        "tags": ["recon_critic_agent", "recon", "surface", "coverage-ledger"],
        "is_active": True
    },
    {
        "id": "MOD-GATE",
        "code": "GATE-DELTA",
        "name": "Delta Gate Aggregator & Arbiter (GATE)",
        "scanner_engine": "Sentinel Governance & Attestation Compiler",
        "category": "GOVERNANCE",
        "description": "Multi-agent findings aggregator, deduplicator, confidence reconciler, and 5-section cryptographic attestation report compiler.",
        "tags": ["delta_gate_agent", "aggregation", "compliance", "attestation"],
        "is_active": True
    }
]

ADDITIONAL_CHECKLISTS = [
    # AI Security Checklists
    {
        "id": "CHK-AI-01",
        "code": "CHK-AI-01",
        "title": "LLM Prompt Injection & System Prompt Protection",
        "agent_name": "ai_security_agent",
        "category": "LLM01 / Prompt Injection Mitigation",
        "module_id": "MOD-AI_SECURITY",
        "module_name": "AI & LLM Model Security (AI-SEC)",
        "severity": "CRITICAL",
        "enforcement": "BLOCKING",
        "compliance_framework": "OWASP Top 10 for LLM:2025",
        "standard_ref": "LLM01:2025 - Prompt Injection",
        "description": "Verify that user inputs passed to LLM prompts are isolated with XML delimiters and guarded against prompt injection and jailbreaking.",
        "purpose": "Prevent malicious actors from hijacking LLM system instructions or exfiltrating proprietary system prompts.",
        "risk_addressed": "System prompt leak, unauthorized action execution, guardrail bypass.",
        "required_evidence": "Input sanitization wrapper + Prompt Shield attestation telemetry.",
        "sla_days": 1.0,
        "controls": [
            {
                "id": "CTRL-AI-01",
                "title": "Enforce strict XML tag prompt wrapping and guardrail filter",
                "method": "AUTOMATED",
                "ruleBinding": "sentinel:AI-PROMPT-INJ-001",
                "passCriteria": "Zero unbounded user inputs concatenated directly into system prompt",
                "remediationGuidance": "Wrap all user inputs inside delimiter blocks like <user_input> and pass through input classifier."
            }
        ]
    },
    {
        "id": "CHK-AI-02",
        "code": "CHK-AI-02",
        "title": "LLM Unbounded Tool Agency & SSRF Defense",
        "agent_name": "ai_security_agent",
        "category": "LLM08 / Excessive Agency",
        "module_id": "MOD-AI_SECURITY",
        "module_name": "AI & LLM Model Security (AI-SEC)",
        "severity": "HIGH",
        "enforcement": "BLOCKING",
        "compliance_framework": "OWASP Top 10 for LLM:2025",
        "standard_ref": "LLM08:2025 - Excessive Agency",
        "description": "Ensure AI tool calls (function calling) enforce human-in-the-loop confirmation for state-mutating actions.",
        "purpose": "Prevent autonomous agent tools from executing destructive commands without authorization.",
        "risk_addressed": "Data destruction, SSRF via agent HTTP tools, unvalidated shell command execution.",
        "required_evidence": "Tool execution policy manifest + RBAC confirmation hooks.",
        "sla_days": 2.0,
        "controls": [
            {
                "id": "CTRL-AI-02",
                "title": "Enforce confirmation gate for state-mutating agent tool invocations",
                "method": "AUTOMATED",
                "ruleBinding": "sentinel:AI-TOOL-AGENCY-002",
                "passCriteria": "Destructive functions require cryptographic approval tokens",
                "remediationGuidance": "Restrict tool functions to read-only or attach permission gate callbacks."
            }
        ]
    },
    # Container Checklists
    {
        "id": "CHK-CONT-01",
        "code": "CHK-CONT-01",
        "title": "Rootless Container Execution & Docker Socket Protection",
        "agent_name": "container_agent",
        "category": "Container Runtime Hardening",
        "module_id": "MOD-CONTAINER",
        "module_name": "Container & OCI Artifact Hardening (CONTAINER)",
        "severity": "CRITICAL",
        "enforcement": "BLOCKING",
        "compliance_framework": "CIS Docker Benchmark v1.6",
        "standard_ref": "CIS 4.1 - Non-Root Container User",
        "description": "Containers must not run as root UID 0 and must never mount host /var/run/docker.sock into application containers.",
        "purpose": "Prevent container escape and host node compromise.",
        "risk_addressed": "Container breakout, full host node privilege escalation.",
        "required_evidence": "Dockerfile USER directive + Kubernetes securityContext.runAsNonRoot: true.",
        "sla_days": 1.0,
        "controls": [
            {
                "id": "CTRL-CONT-01",
                "title": "Verify non-root user and absence of docker.sock volume mounts",
                "method": "AUTOMATED",
                "ruleBinding": "sentinel:CONT-ROOTLESS-001",
                "passCriteria": "Dockerfile defines explicit non-root USER and compose files do not mount docker.sock",
                "remediationGuidance": "Add 'USER 10001:10001' and remove docker.sock from volume mounts."
            }
        ]
    },
    # API Contract Checklists
    {
        "id": "CHK-API-01",
        "code": "CHK-API-01",
        "title": "Broken Object Level Authorization (BOLA/IDOR) Defense",
        "agent_name": "api_contract_agent",
        "category": "API01 / BOLA Mitigation",
        "module_id": "MOD-API_SECURITY",
        "module_name": "API Contract & BOLA Security (API-SEC)",
        "severity": "CRITICAL",
        "enforcement": "BLOCKING",
        "compliance_framework": "OWASP API Security Top 10",
        "standard_ref": "API1:2023 - Broken Object Level Authorization",
        "description": "Every API route accepting resource IDs in URL paths or request bodies must validate caller tenant ownership.",
        "purpose": "Prevent horizontal privilege escalation where User A accesses User B's confidential records.",
        "risk_addressed": "Mass data breach, unauthorized tenant data access.",
        "required_evidence": "Tenant ownership validation filter + unit/integration test assertions.",
        "sla_days": 1.0,
        "controls": [
            {
                "id": "CTRL-API-01",
                "title": "Verify object tenant ownership check on resource ID parameters",
                "method": "AUTOMATED",
                "ruleBinding": "sentinel:API-BOLA-TENANT-001",
                "passCriteria": "Tenant ID matched against authenticated session token on all entity fetches",
                "remediationGuidance": "Query database using `WHERE id = :id AND tenant_id = :session_tenant_id`."
            }
        ]
    },
    # Privacy Checklists
    {
        "id": "CHK-PRIV-01",
        "code": "CHK-PRIV-01",
        "title": "PII Exposure & Telemetry Redaction Governance",
        "agent_name": "privacy_agent",
        "category": "Data Privacy & GDPR Governance",
        "module_id": "MOD-PRIVACY",
        "module_name": "Data Privacy & PII Compliance (PRIVACY)",
        "severity": "HIGH",
        "enforcement": "BLOCKING",
        "compliance_framework": "GDPR / CCPA / ISO 27701",
        "standard_ref": "GDPR Article 32 - Security of Processing",
        "description": "Ensure personal identifying information (PII, SSN, credit cards, emails, phone numbers) is masked in logs and telemetry.",
        "purpose": "Prevent regulatory compliance fines and customer privacy violations.",
        "risk_addressed": "GDPR regulatory violation, PII leak in central logging systems.",
        "required_evidence": "Presidio masking filter + log sanitizer verification telemetry.",
        "sla_days": 2.0,
        "controls": [
            {
                "id": "CTRL-PRIV-01",
                "title": "Enforce automated regex and Presidio PII sanitizer in logging middleware",
                "method": "AUTOMATED",
                "ruleBinding": "sentinel:PRIV-MASKING-001",
                "passCriteria": "Zero plaintext credit card, SSN, or password tokens in application loggers",
                "remediationGuidance": "Use structured logger with masking interceptor on sensitive keys."
            }
        ]
    },
    # PoC Verifier Checklists
    {
        "id": "CHK-POC-01",
        "code": "CHK-POC-01",
        "title": "Exploit Falsification & False Positive Defusing",
        "agent_name": "poc_verifier_agent",
        "category": "Adversarial Verification Gate",
        "module_id": "MOD-VERIFIER",
        "module_name": "Adversarial Exploit & PoC Verifier (VERIFIER)",
        "severity": "MEDIUM",
        "enforcement": "WARNING",
        "compliance_framework": "Sentinel Adversarial Verification Blueprint",
        "standard_ref": "SAVB Phase 3 - Adversarial Falsification",
        "description": "Validates whether raw static scan candidates represent real reachable exploits or defused false alarms.",
        "purpose": "Eliminate CI/CD alert fatigue and prevent blocking builds on mock/test credentials or defended ORM queries.",
        "risk_addressed": "Developer velocity degradation, triage bottlenecks from static false alarms.",
        "required_evidence": "PoC verification test report + reachability AST call-graph digest.",
        "sla_days": 3.0,
        "controls": [
            {
                "id": "CTRL-POC-01",
                "title": "Execute deterministic falsification pass on all high/critical candidates",
                "method": "AUTOMATED",
                "ruleBinding": "sentinel:POC-FALSIFY-001",
                "passCriteria": "All candidates triaged into CONFIRMED, NEEDS_VALIDATION, or REJECTED",
                "remediationGuidance": "Provide exploit curl/script proof for confirmed flaws; document compensating control for defused items."
            }
        ]
    },
    # Recon Critic Checklists
    {
        "id": "CHK-RECON-01",
        "code": "CHK-RECON-01",
        "title": "Attack Surface & Monorepo Coverage Ledger Completeness",
        "agent_name": "recon_critic_agent",
        "category": "Surface Recon & Trust Boundary Audit",
        "module_id": "MOD-RECON",
        "module_name": "Reconnaissance & Surface Coverage (RECON)",
        "severity": "HIGH",
        "enforcement": "BLOCKING",
        "compliance_framework": "OWASP ASVS v4.0",
        "standard_ref": "ASVS 1.1 - Secure Software Development Lifecycle Architecture",
        "description": "Verifies that all discoverable microservices, REST endpoints, and trust boundaries are accounted for in coverage-ledger.json.",
        "purpose": "Ensure zero uninspected shadow API endpoints or unmonitored code directories bypass security scanning.",
        "risk_addressed": "Shadow API exposure, blind spots in security gate coverage.",
        "required_evidence": "coverage-ledger.json certified with SHA-256 integrity seal.",
        "sla_days": 1.0,
        "controls": [
            {
                "id": "CTRL-RECON-01",
                "title": "Validate 100% coverage ledger entrypoint completeness",
                "method": "AUTOMATED",
                "ruleBinding": "sentinel:RECON-LEDGER-001",
                "passCriteria": "Zero undocumented external endpoints in coverage ledger audit",
                "remediationGuidance": "Run AST scanner to enumerate all framework decorators and record in coverage ledger."
            }
        ]
    }
]

async def main():
    async with AsyncSessionLocal() as session:
        print("Synchronizing all 12 specialized Security Modules...")
        existing_mods = await session.execute(select(ComplianceModule))
        existing_mod_ids = {m.id: m for m in existing_mods.scalars().all()}

        modules_added = 0
        for m_data in MODULES_DATA:
            if m_data["id"] in existing_mod_ids:
                # Update existing module metadata
                mod = existing_mod_ids[m_data["id"]]
                mod.name = m_data["name"]
                mod.scanner_engine = m_data["scanner_engine"]
                mod.category = m_data["category"]
                mod.description = m_data["description"]
                mod.tags = m_data["tags"]
                mod.is_active = True
            else:
                new_mod = ComplianceModule(
                    id=m_data["id"],
                    code=m_data["code"],
                    name=m_data["name"],
                    scanner_engine=m_data["scanner_engine"],
                    category=m_data["category"],
                    description=m_data["description"],
                    tags=m_data["tags"],
                    is_active=True
                )
                session.add(new_mod)
                modules_added += 1

        await session.commit()
        print(f"Modules synchronized: {modules_added} newly created, {len(existing_mod_ids)} updated.")

        print("Synchronizing Agent Checklists for all agents...")
        existing_chks = await session.execute(select(Checklist.id))
        existing_chk_ids = set(existing_chks.scalars().all())

        chks_added = 0
        for c in ADDITIONAL_CHECKLISTS:
            if c["id"] not in existing_chk_ids:
                chk = Checklist(
                    id=c["id"],
                    code=c["code"],
                    title=c["title"],
                    agent_name=c["agent_name"].lower(),
                    project_name="All Projects",
                    category=c["category"],
                    module_id=c["module_id"],
                    module_name=c["module_name"],
                    severity=c["severity"],
                    enforcement=c["enforcement"],
                    compliance_framework=c["compliance_framework"],
                    standard_ref=c["standard_ref"],
                    description=c["description"],
                    purpose=c["purpose"],
                    risk_addressed=c["risk_addressed"],
                    required_evidence=c["required_evidence"],
                    default_selected=True,
                    selected=True,
                    owner_policy_source="Sentinel Security Guild Directive",
                    status="ACTIVE",
                    sla_days=c.get("sla_days", 1.0),
                    author="Sentinel Multi-Agent Mesh",
                    version="v1.0.0",
                    applicable_scope="Production & Staging Environments",
                    applicable_project_type_ids=["prj-type-web", "prj-type-api", "prj-type-cloud", "prj-type-ai"],
                    controls=c.get("controls", []),
                    items=c.get("controls", [])
                )
                session.add(chk)
                chks_added += 1

        if chks_added > 0:
            await session.commit()
        print(f"Checklists synchronized: {chks_added} new checklists added across specialized agents.")

if __name__ == "__main__":
    asyncio.run(main())

