import os
import json
from sqlalchemy import or_
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy.orm import selectinload
from typing import List, Optional, Dict, Any

from src.models.compliance import ComplianceModule, Checklist, SecurityRule, ComplianceControl, SecurityEngineConfig
from src.schemas.compliance import (
    ComplianceModuleCreate,
    ChecklistCreate,
    SecurityRuleCreate,
    SecurityRuleUpdate,
)


class ComplianceService:
    @staticmethod
    async def create_module(db: AsyncSession, module_in: ComplianceModuleCreate) -> ComplianceModule:
        new_module = ComplianceModule(
            name=module_in.name,
            description=module_in.description,
            tags=module_in.tags
        )
        db.add(new_module)
        await db.commit()
        await db.refresh(new_module)
        return new_module

    @staticmethod
    async def list_modules(db: AsyncSession) -> List[ComplianceModule]:
        result = await db.execute(select(ComplianceModule).options(selectinload(ComplianceModule.checklists)))
        modules = list(result.scalars().all())
        if not modules:
            await ComplianceService.seed_initial_checklists(db)
            result = await db.execute(select(ComplianceModule).options(selectinload(ComplianceModule.checklists)))
            modules = list(result.scalars().all())
        return modules

    # --- Security Engine & Prompt Database Operations ---
    @staticmethod
    async def get_engine_config(db: AsyncSession, engine_id: str) -> Optional[SecurityEngineConfig]:
        """
        Retrieves complete configuration, scanning methodology, evaluation criteria,
        threat intel strategy, and LLM prompts for a given engine (sast, sca, dast, secrets, iac, triage, delta_gate).
        """
        normalized_id = engine_id.lower().replace("_agent", "").replace("mod-", "")
        result = await db.execute(select(SecurityEngineConfig).where(SecurityEngineConfig.id == normalized_id))
        return result.scalars().first()

    @staticmethod
    async def list_engine_configs(db: AsyncSession) -> List[SecurityEngineConfig]:
        """
        Retrieves all 7 registered security engine configurations from the database.
        """
        result = await db.execute(select(SecurityEngineConfig).order_by(SecurityEngineConfig.id.asc()))
        return list(result.scalars().all())

    # --- Agent Checklist Database Operations (Pure Database Driven) ---
    @staticmethod
    async def list_checklists(
        db: AsyncSession,
        agent_name: Optional[str] = None,
        module_id: Optional[str] = None,
        project_name: Optional[str] = None
    ) -> List[Checklist]:
        """
        Retrieves security checklists directly from the PostgreSQL checklists table.
        Optionally filters by agent_name, module_id, or project_name.
        """
        query = select(Checklist).where(Checklist.status != "DEPRECATED")
        if agent_name:
            query = query.where(Checklist.agent_name == agent_name.lower())
        if module_id:
            query = query.where(Checklist.module_id == module_id)
        if project_name and project_name != "ALL":
            query = query.where(
                or_(
                    Checklist.project_name == project_name,
                    Checklist.project_name == "All Projects",
                    Checklist.project_name.is_(None)
                )
            )
        
        query = query.order_by(Checklist.code.asc())
        result = await db.execute(query)
        checklists = list(result.scalars().all())

        # If table is uninitialized, seed all 55 agent checklists
        if not checklists:
            await ComplianceService.seed_initial_checklists(db)
            result = await db.execute(query)
            checklists = list(result.scalars().all())

        return checklists

    @staticmethod
    async def get_checklist_by_id(db: AsyncSession, checklist_id: str) -> Optional[Checklist]:
        """
        Retrieves a single checklist by its primary ID or code.
        """
        result = await db.execute(
            select(Checklist).where((Checklist.id == checklist_id) | (Checklist.code == checklist_id))
        )
        return result.scalars().first()

    @staticmethod
    async def create_checklist(db: AsyncSession, checklist_in: ChecklistCreate) -> Checklist:
        """
        Persists a new security checklist into the PostgreSQL database.
        """
        new_checklist = Checklist(
            code=checklist_in.code,
            title=checklist_in.title,
            agent_name=checklist_in.agent_name.lower(),
            project_name=checklist_in.project_name or "All Projects",
            project_id=checklist_in.project_id,
            category=checklist_in.category,
            module_id=checklist_in.module_id,
            module_name=checklist_in.module_name,
            severity=checklist_in.severity.upper(),
            enforcement=checklist_in.enforcement.upper(),
            compliance_framework=checklist_in.compliance_framework,
            standard_ref=checklist_in.standard_ref,
            description=checklist_in.description,
            purpose=checklist_in.purpose,
            risk_addressed=checklist_in.risk_addressed,
            required_evidence=checklist_in.required_evidence,
            default_selected=checklist_in.default_selected,
            selected=checklist_in.selected,
            owner_policy_source=checklist_in.owner_policy_source,
            status=checklist_in.status,
            sla_days=checklist_in.sla_days,
            author=checklist_in.author,
            version=checklist_in.version,
            applicable_scope=checklist_in.applicable_scope,
            applicable_project_type_ids=checklist_in.applicable_project_type_ids,
            controls=checklist_in.controls,
            items=checklist_in.items or checklist_in.controls,
        )
        db.add(new_checklist)
        await db.commit()
        await db.refresh(new_checklist)
        return new_checklist

    @staticmethod
    async def update_checklist(db: AsyncSession, checklist_id: str, update_dict: Dict[str, Any]) -> Optional[Checklist]:
        """
        Updates an existing checklist in the database.
        """
        checklist = await ComplianceService.get_checklist_by_id(db, checklist_id)
        if not checklist:
            return None

        for key, value in update_dict.items():
            if hasattr(checklist, key) and value is not None:
                setattr(checklist, key, value)

        await db.commit()
        await db.refresh(checklist)
        return checklist

    @staticmethod
    async def delete_checklist(db: AsyncSession, checklist_id: str) -> bool:
        """
        Deletes or marks deprecated a checklist by id.
        """
        checklist = await ComplianceService.get_checklist_by_id(db, checklist_id)
        if not checklist:
            return False
        await db.delete(checklist)
        await db.commit()
        return True

    @staticmethod
    async def seed_initial_checklists(db: AsyncSession) -> int:
        """
        Seeds initial compliance modules and all agent checklists into PostgreSQL
        from src/data/seed_compliance_data.json if the database tables are empty.
        """
        existing_mods = await db.execute(select(ComplianceModule.id).limit(1))
        existing_chk = await db.execute(select(Checklist.id).limit(1))
        
        has_mods = existing_mods.scalars().first() is not None
        has_chks = existing_chk.scalars().first() is not None
        
        if has_mods and has_chks:
            # Check for any items missing project_name and backfill
            null_proj = await db.execute(select(Checklist).where(Checklist.project_name.is_(None)))
            unassigned = list(null_proj.scalars().all())
            if unassigned:
                for item in unassigned:
                    item.project_name = "All Projects"
                await db.commit()
            return 0

        seed_file = os.path.join(os.path.dirname(__file__), "..", "data", "seed_compliance_data.json")
        if not os.path.exists(seed_file):
            return 0

        try:
            with open(seed_file, "r", encoding="utf-8") as f:
                seed_data = json.load(f)
        except Exception as e:
            print(f"[Warning] Failed to read seed compliance data: {e}")
            return 0

        # 1. Seed Compliance Modules if missing
        if not has_mods and "modules" in seed_data:
            for m in seed_data["modules"]:
                db_mod = ComplianceModule(
                    id=m["id"],
                    code=m.get("code"),
                    name=m["name"],
                    scanner_engine=m.get("scanner_engine"),
                    category=m.get("category"),
                    description=m.get("description"),
                    tags=m.get("tags", []),
                    is_active=m.get("is_active", True),
                )
                db.add(db_mod)
            await db.commit()

        # 2. Seed Agent Checklists if missing
        seeded_count = 0
        if not has_chks and "checklists" in seed_data:
            for c_data in seed_data["checklists"]:
                db_chk = Checklist(
                    id=c_data["id"],
                    code=c_data["code"],
                    title=c_data["title"],
                    agent_name=c_data["agent_name"].lower(),
                    project_name=c_data.get("project_name", "All Projects"),
                    project_id=c_data.get("project_id"),
                    category=c_data["category"],
                    module_id=c_data.get("module_id"),
                    module_name=c_data.get("module_name"),
                    severity=c_data.get("severity", "HIGH"),
                    enforcement=c_data.get("enforcement", "BLOCKING"),
                    compliance_framework=c_data.get("compliance_framework", "OWASP Top 10:2025"),
                    standard_ref=c_data.get("standard_ref"),
                    description=c_data.get("description"),
                    purpose=c_data.get("purpose"),
                    risk_addressed=c_data.get("risk_addressed"),
                    required_evidence=c_data.get("required_evidence"),
                    default_selected=c_data.get("default_selected", True),
                    selected=c_data.get("selected", True),
                    owner_policy_source=c_data.get("owner_policy_source"),
                    status=c_data.get("status", "ACTIVE"),
                    sla_days=float(c_data.get("sla_days", 1)),
                    author=c_data.get("author", "Sentinel SecOps"),
                    version=c_data.get("version", "v1.0.0"),
                    applicable_scope=c_data.get("applicable_scope"),
                    applicable_project_type_ids=c_data.get("applicable_project_type_ids", []),
                    controls=c_data.get("controls", []),
                    items=c_data.get("controls", []),
                )
                db.add(db_chk)
                seeded_count += 1

            if seeded_count > 0:
                await db.commit()

        return seeded_count


    # --- Security Rules Database Operations (Pure Database Driven) ---
    @staticmethod
    async def list_rules(db: AsyncSession, module_type: Optional[str] = None) -> List[SecurityRule]:
        """
        Retrieves active security rules directly from the PostgreSQL security_rules table.
        """
        query = select(SecurityRule).where(SecurityRule.is_active == True)
        if module_type:
            query = query.where(SecurityRule.module_type == module_type.upper())
        result = await db.execute(query)
        rules = list(result.scalars().all())
        
        # If the database table is completely uninitialized, load baseline rules from seed file into PostgreSQL
        if not rules:
            await ComplianceService.seed_initial_security_rules(db)
            result = await db.execute(query)
            rules = list(result.scalars().all())
            
        return rules

    @staticmethod
    async def get_rule_by_id(db: AsyncSession, rule_id: str) -> Optional[SecurityRule]:
        """
        Retrieves a single security rule from the database by its unique rule_id.
        """
        result = await db.execute(select(SecurityRule).where(SecurityRule.rule_id == rule_id))
        return result.scalars().first()

    @staticmethod
    async def create_rule(db: AsyncSession, rule_in: SecurityRuleCreate) -> SecurityRule:
        """
        Persists a new custom security rule into PostgreSQL.
        """
        rule = SecurityRule(
            rule_id=rule_in.rule_id,
            module_type=rule_in.module_type.upper(),
            title=rule_in.title,
            description=rule_in.description,
            severity=rule_in.severity.upper(),
            cvss=rule_in.cvss,
            cve=rule_in.cve,
            cwe=rule_in.cwe,
            patterns=rule_in.patterns,
            remediation_guidance=rule_in.remediation_guidance,
            is_active=rule_in.is_active,
        )
        db.add(rule)
        await db.commit()
        await db.refresh(rule)
        return rule

    @staticmethod
    async def update_rule(db: AsyncSession, rule_id: str, rule_update: SecurityRuleUpdate) -> Optional[SecurityRule]:
        """
        Updates an existing security rule in the PostgreSQL database.
        """
        rule = await ComplianceService.get_rule_by_id(db, rule_id)
        if not rule:
            return None

        update_data = rule_update.model_dump(exclude_unset=True)
        for field, value in update_data.items():
            if field == "severity" and value:
                value = value.upper()
            setattr(rule, field, value)

        await db.commit()
        await db.refresh(rule)
        return rule

    @staticmethod
    async def delete_rule(db: AsyncSession, rule_id: str) -> bool:
        """
        Deactivates or deletes a security rule from the PostgreSQL database.
        """
        rule = await ComplianceService.get_rule_by_id(db, rule_id)
        if not rule:
            return False

        await db.delete(rule)
        await db.commit()
        return True

    @staticmethod
    async def seed_initial_security_rules(db: AsyncSession) -> int:
        """
        Seeds initial baseline and domain attack pack rules into PostgreSQL from src/data/seed_security_rules.json,
        synchronizing any new rules that are not yet present in the security_rules table.
        """
        seed_file = os.path.join(os.path.dirname(__file__), "..", "data", "seed_security_rules.json")
        if not os.path.exists(seed_file):
            return 0

        try:
            with open(seed_file, "r", encoding="utf-8") as f:
                rules_data = json.load(f)
        except Exception as e:
            print(f"[Warning] Failed to read seed security rules file: {e}")
            return 0

        existing_res = await db.execute(select(SecurityRule.rule_id))
        existing_rule_ids = set(existing_res.scalars().all())

        seeded_count = 0
        for r_data in rules_data:
            if r_data["rule_id"] in existing_rule_ids:
                continue

            db_rule = SecurityRule(
                rule_id=r_data["rule_id"],
                module_type=r_data["module_type"],
                title=r_data["title"],
                description=r_data["description"],
                severity=r_data["severity"],
                cvss=r_data["cvss"],
                cve=r_data.get("cve"),
                cwe=r_data.get("cwe"),
                patterns=r_data.get("patterns", []),
                remediation_guidance=r_data.get("remediation_guidance"),
                is_active=r_data.get("is_active", True),
            )
            db.add(db_rule)
            existing_rule_ids.add(r_data["rule_id"])
            seeded_count += 1

        if seeded_count > 0:
            await db.commit()
        return seeded_count

    # --- Compliance Controls Operations ---
    @staticmethod
    async def list_compliance_controls(
        db: AsyncSession,
        project_id: Optional[str] = None,
        framework: Optional[str] = None,
        status: Optional[str] = None,
    ) -> List[ComplianceControl]:
        """
        Retrieves compliance controls directly from PostgreSQL.
        Seeds baseline controls for PRJ-MATC-87 if table is empty.
        """
        query = select(ComplianceControl)
        if project_id and project_id != "ALL":
            query = query.where(ComplianceControl.project_id == project_id)
        if framework and framework != "ALL":
            query = query.where(ComplianceControl.framework == framework)
        if status and status != "ALL":
            query = query.where(ComplianceControl.status == status)

        query = query.order_by(ComplianceControl.id.asc())
        result = await db.execute(query)
        controls = list(result.scalars().all())

        if not controls and not framework and not status:
            await ComplianceService.seed_initial_compliance_controls(db)
            result = await db.execute(query)
            controls = list(result.scalars().all())

        return controls

    @staticmethod
    async def update_compliance_control(
        db: AsyncSession,
        control_id: str,
        update_data: Dict[str, Any]
    ) -> Optional[ComplianceControl]:
        """
        Updates an existing compliance control.
        """
        result = await db.execute(select(ComplianceControl).where(ComplianceControl.id == control_id))
        ctrl = result.scalars().first()
        if not ctrl:
            return None

        for field, val in update_data.items():
            if hasattr(ctrl, field) and val is not None:
                setattr(ctrl, field, val)

        await db.commit()
        await db.refresh(ctrl)
        return ctrl

    @staticmethod
    async def seed_initial_compliance_controls(db: AsyncSession, force_reseed: bool = False) -> int:
        """
        Seeds standard regulatory compliance control checkpoints for fleet projects dynamically.
        Dynamically inspects each project's:
          - automated_validation_engines (e.g. SAST, DAST, SCA, SECRETS, IAC)
          - criticality_tier (tier-0, tier-1, tier-2)
          - real findings in the database (linking actual findings to control gaps)
        
        Controls are project-specific so that projects only receive checkpoints for their armed
        engines and governance tier, yielding distinct, realistic control counts per project.
        """
        from src.models.portfolio import Project
        from src.models.vulnerability import Finding
        from sqlalchemy import delete

        if force_reseed:
            await db.execute(delete(ComplianceControl))
            await db.commit()
        else:
            existing_check = await db.execute(select(ComplianceControl.id).limit(1))
            if existing_check.scalars().first():
                return 0

        projects_res = await db.execute(select(Project))
        projects = list(projects_res.scalars().all())
        if not projects:
            return 0

        # Engine-aware catalog of controls across regulatory standards
        # Each control specifies which scanner engine or scope triggers its applicability.
        CONTROL_CATALOG = [
            # --- SAST & CODE ANALYSIS CONTROLS ---
            {
                "id_prefix": "PCI-6.4.2",
                "framework": "PCI-DSS v4.0",
                "domain": "Software Security & Web Applications",
                "requirement": "Manual or automated review of public-facing web applications to detect and prevent injection and deserialization attacks.",
                "scanner_binding": "Semgrep Engine v1.68 + SonarQube",
                "method": "AUTOMATED",
                "engine_required": "SAST",
                "base_status": "COMPENSATING_CONTROL",
                "evidence_telemetry": "AST engine validates code injection and parameter deserialization barriers in CI.",
                "remediation_action": "Remediate open injection and deserialization findings flagged in AST scans.",
            },
            {
                "id_prefix": "SOC2-CC7.2",
                "framework": "SOC 2 Type II",
                "domain": "Continuous Monitoring & Vulnerability Sweeps",
                "requirement": "Vulnerability scans are performed continuously in build pipelines and after any significant codebase changes.",
                "scanner_binding": "Sentinel AST Scheduled Engine",
                "method": "AUTOMATED",
                "engine_required": "SAST",
                "base_status": "COMPLIANT",
                "evidence_telemetry": "Automated AST scan executed on commit. Pipeline gate enforced.",
                "remediation_action": None,
            },
            {
                "id_prefix": "ISO-A.8.28",
                "framework": "ISO 27001",
                "domain": "Secure Coding Principles",
                "requirement": "Secure coding principles shall be applied to software development to ensure safe error handling and input sanitization.",
                "scanner_binding": "Semgrep OSS Ruleset v1.68",
                "method": "AUTOMATED",
                "engine_required": "SAST",
                "base_status": "COMPLIANT",
                "evidence_telemetry": "Automated linting and static analysis rules verify secure memory and exception safety.",
                "remediation_action": None,
            },
            # --- SECRETS & CREDENTIAL MANAGEMENT CONTROLS ---
            {
                "id_prefix": "SOC2-CC6.6",
                "framework": "SOC 2 Type II",
                "domain": "Data Protection & Credential Management",
                "requirement": "Controls are in place to prevent the introduction of hardcoded credentials, tokens, or unencrypted secrets in source code.",
                "scanner_binding": "TruffleHog High-Entropy Guard + Gitleaks",
                "method": "AUTOMATED",
                "engine_required": "SECRETS",
                "base_status": "COMPLIANT",
                "evidence_telemetry": "Zero secret leakage detected in repository. Entropy threshold verified.",
                "remediation_action": None,
            },
            {
                "id_prefix": "PCI-3.5.1",
                "framework": "PCI-DSS v4.0",
                "domain": "Cryptographic Architecture & Key Management",
                "requirement": "Cryptographic keys used for encryption of sensitive data are protected against unauthorized substitution and disclosure.",
                "scanner_binding": "HashiCorp Vault KMS Broker",
                "method": "HYBRID",
                "engine_required": "SECRETS",
                "base_status": "COMPLIANT",
                "evidence_telemetry": "Centralized secret vault broker used for KMS credential dispersion with 90-day rotation.",
                "remediation_action": None,
            },
            {
                "id_prefix": "CIS-5.2",
                "framework": "CIS v8.0",
                "domain": "Account & Credential Hardening",
                "requirement": "Ensure non-root credential handling and restrict service account tokens from long-lived git storage.",
                "scanner_binding": "Gitleaks Enterprise v8.18",
                "method": "AUTOMATED",
                "engine_required": "SECRETS",
                "base_status": "COMPLIANT",
                "evidence_telemetry": "Pre-receive Git hooks block commits containing unencrypted bearer tokens or private key material.",
                "remediation_action": None,
            },
            # --- SCA & SOFTWARE SUPPLY CHAIN CONTROLS ---
            {
                "id_prefix": "ISO-A.12.6.1",
                "framework": "ISO 27001",
                "domain": "Management of Technical Vulnerabilities",
                "requirement": "Timely information about technical vulnerabilities of third-party dependencies is obtained and evaluated for risk.",
                "scanner_binding": "Trivy SBOM Engine v0.51 + Snyk",
                "method": "AUTOMATED",
                "engine_required": "SCA",
                "base_status": "COMPLIANT",
                "evidence_telemetry": "CycloneDX Software Bill of Materials (SBOM) attested against OSV and NVD CVE catalogs.",
                "remediation_action": None,
            },
            {
                "id_prefix": "NIST-SI-2",
                "framework": "NIST SP 800-53",
                "domain": "Flaw Remediation & Supply Chain",
                "requirement": "Identify, report, and correct information system flaws from open-source dependencies within organizational SLA windows.",
                "scanner_binding": "Trivy Dependency Auditor",
                "method": "AUTOMATED",
                "engine_required": "SCA",
                "base_status": "COMPLIANT",
                "evidence_telemetry": "Package dependency manifest verified against known CVE advisories with automated triage.",
                "remediation_action": None,
            },
            # --- DAST & RUNTIME DYNAMIC APPLICATION TESTING CONTROLS ---
            {
                "id_prefix": "PCI-6.4.3",
                "framework": "PCI-DSS v4.0",
                "domain": "Payment Page & Endpoint Dynamic Script Integrity",
                "requirement": "All runtime web endpoints and scripts that execute in the consumer browser are managed via dynamic CSP and header checks.",
                "scanner_binding": "OWASP ZAP Dynamic Daemon v2.15",
                "method": "AUTOMATED",
                "engine_required": "DAST",
                "base_status": "COMPLIANT",
                "evidence_telemetry": "Dynamic fuzzing tests confirm active Content-Security-Policy strict-dynamic and X-Frame-Options headers.",
                "remediation_action": None,
            },
            {
                "id_prefix": "CIS-6.4",
                "framework": "CIS v8.0",
                "domain": "Ingress & Network Boundary Hardening",
                "requirement": "Ensure all external ingress endpoints enforce TLS 1.3 with forward secrecy ciphers and anti-fuzz protections.",
                "scanner_binding": "OWASP ZAP Dynamic Daemon",
                "method": "AUTOMATED",
                "engine_required": "DAST",
                "base_status": "COMPLIANT",
                "evidence_telemetry": "Dynamic probe confirmed TLS 1.3 only, HSTS preload header enabled, and weak ciphers disabled.",
                "remediation_action": None,
            },
            {
                "id_prefix": "NIST-SI-4",
                "framework": "NIST SP 800-53",
                "domain": "System Monitoring & Dynamic Intrusion Detection",
                "requirement": "The system monitors runtime HTTP payloads to detect dynamic injection attacks and indicators of compromise.",
                "scanner_binding": "OWASP ZAP + Cloudflare WAF Ingress",
                "method": "AUTOMATED",
                "engine_required": "DAST",
                "base_status": "COMPLIANT",
                "evidence_telemetry": "Active dynamic fuzzing verified that malformed payloads trigger HTTP 400/403 with zero information leak.",
                "remediation_action": None,
            },
            # --- IAC & CLOUD INFRASTRUCTURE CONTROLS ---
            {
                "id_prefix": "CIS-5.4",
                "framework": "CIS v8.0",
                "domain": "Infrastructure-as-Code Configuration",
                "requirement": "Ensure Kubernetes manifests and Terraform definitions restrict container privileges and root execution.",
                "scanner_binding": "Checkov Cloud & IaC Hardener v3.2",
                "method": "AUTOMATED",
                "engine_required": "IAC",
                "base_status": "COMPLIANT",
                "evidence_telemetry": "IaC policy enforcement validates runAsNonRoot: true and drop capabilities: ALL across all pod specs.",
                "remediation_action": None,
            },
            {
                "id_prefix": "NIST-AC-3",
                "framework": "NIST SP 800-53",
                "domain": "Access Enforcement & Microsegmentation",
                "requirement": "The infrastructure enforces approved authorizations for logical access across microsegmentation network boundaries.",
                "scanner_binding": "Checkov IaC Scanner + OPA Policy",
                "method": "AUTOMATED",
                "engine_required": "IAC",
                "base_status": "COMPENSATING_CONTROL",
                "evidence_telemetry": "Kubernetes NetworkPolicies enforce default-deny ingress across non-whitelisted service pods.",
                "remediation_action": None,
            },
            # --- GOVERNANCE & TIER-SPECIFIC BASELINE CONTROLS ---
            {
                "id_prefix": "SOC2-CC6.1",
                "framework": "SOC 2 Type II",
                "domain": "Logical Access Controls & Perimeter Protection",
                "requirement": "The entity implements logical access security measures to restrict access to infrastructure and data to authorized users.",
                "scanner_binding": "OPA Admission Controller + Okta SSO",
                "method": "AUTOMATED",
                "engine_required": None,  # Fleet-wide baseline governance
                "base_status": "COMPLIANT",
                "evidence_telemetry": "FIDO2 / WebAuthn mandatory hardware key authentication active on all administrative routes.",
                "remediation_action": None,
            },
            {
                "id_prefix": "ISO-A.9.4.2",
                "framework": "ISO 27001",
                "domain": "Secure Log-on Procedures",
                "requirement": "Where required by access control policy, access to systems and applications shall be controlled by a secure log-on procedure.",
                "scanner_binding": "Okta SCIM + OPA Policy Engine",
                "method": "AUTOMATED",
                "engine_required": None,  # Fleet-wide baseline governance
                "base_status": "COMPLIANT",
                "evidence_telemetry": "Zero Trust step-up MFA enforced on all privileged sessions with cryptographic session tokens.",
                "remediation_action": None,
            },
            # --- HIGH CRITICALITY / MISSION CRITICAL (TIER-0) CONTROLS ---
            {
                "id_prefix": "PCI-12.8",
                "framework": "PCI-DSS v4.0",
                "domain": "Service Provider & Critical Scope Governance",
                "requirement": "Maintain policies and procedures to manage service providers with cardholder data environment access.",
                "scanner_binding": "Sentinel Vendor Attestation Gate",
                "method": "MANUAL",
                "engine_required": None,
                "tier_required": ["tier-0"],
                "base_status": "COMPLIANT",
                "evidence_telemetry": "Tier-0 mission-critical classification verified. Signed Attestation of Compliance (AOC) on file.",
                "remediation_action": None,
            },
            {
                "id_prefix": "NIST-CA-7",
                "framework": "NIST SP 800-53",
                "domain": "Continuous Continuous Security Assessment",
                "requirement": "Monitor the information system and environment of operation on a continuous basis for mission-critical workloads.",
                "scanner_binding": "Sentinel Policy Daemon v2.4",
                "method": "AUTOMATED",
                "engine_required": None,
                "tier_required": ["tier-0"],
                "base_status": "COMPLIANT",
                "evidence_telemetry": "Tier-0 continuous telemetry feed active with automated SOC alerts dispatched within 60 seconds.",
                "remediation_action": None,
            },
        ]

        # Fetch findings per project to dynamically reflect actual vulnerabilities into gaps
        findings_res = await db.execute(select(Finding))
        all_findings = list(findings_res.scalars().all())

        added_count = 0
        for p in projects:
            p_findings = [f for f in all_findings if f.project_id == p.id]

            # Determine armed engines for project (handle dict, list, or case variations)
            engines_cfg = p.automated_validation_engines or {}
            enabled_engines = set()
            if isinstance(engines_cfg, dict):
                for k, v in engines_cfg.items():
                    if v:
                        enabled_engines.add(k.upper())
            elif isinstance(engines_cfg, list):
                for item in engines_cfg:
                    enabled_engines.add(str(item).upper())
            
            # Default fallback if empty: SAST and SECRETS are standard for all code repos
            if not enabled_engines:
                enabled_engines = {"SAST", "SECRETS"}

            # Filter catalog controls relevant to this specific project
            project_controls = []
            for item in CONTROL_CATALOG:
                # Engine check
                eng = item.get("engine_required")
                if eng and eng not in enabled_engines:
                    continue

                # Tier check
                tier_req = item.get("tier_required")
                if tier_req and p.criticality_tier not in tier_req:
                    continue

                project_controls.append(item)

            for t in project_controls:
                c_id = f"{t['id_prefix']}-{p.id}"
                status = t["base_status"]
                telemetry = t["evidence_telemetry"]
                remediation = t["remediation_action"]

                # If project has real critical/high findings in this domain, tie them directly to relevant controls
                if t.get("engine_required") == "SAST" and "6.4.2" in t["id_prefix"]:
                    sast_findings = [f for f in p_findings if (f.module or "").upper() == "SAST" or f.severity in ("CRITICAL", "HIGH")]
                    if sast_findings:
                        top_f = sast_findings[0]
                        status = "GAP_IDENTIFIED"
                        telemetry = f"Detected {top_f.severity} issue: '{top_f.title}' at {top_f.file_path}:{top_f.line_number} (Module: {top_f.module or 'SAST'})."
                        remediation = top_f.remediation or "Remediate open vulnerability using recommended code patch."

                elif t.get("engine_required") == "SECRETS" and "CC6.6" in t["id_prefix"]:
                    sec_f = [f for f in p_findings if (f.module or "").upper() == "SECRETS" or "secret" in (f.title or "").lower()]
                    if sec_f:
                        status = "GAP_IDENTIFIED"
                        telemetry = f"Detected secret finding: '{sec_f[0].title}' in {sec_f[0].file_path}."
                        remediation = sec_f[0].remediation or "Revoke credential, rotate keys, and inject environment secret store."

                elif t.get("engine_required") == "SCA" and "12.6.1" in t["id_prefix"]:
                    sca_f = [f for f in p_findings if (f.module or "").upper() == "SCA" or f.cve]
                    if sca_f:
                        top_sca = sca_f[0]
                        status = "COMPENSATING_CONTROL" if top_sca.severity != "CRITICAL" else "GAP_IDENTIFIED"
                        telemetry = f"Discovered CVE advisory in dependency: {top_sca.title} ({top_sca.cve or 'CVE Catalog'})."
                        remediation = top_sca.remediation or "Upgrade affected library package to non-vulnerable version."

                elif t.get("engine_required") == "DAST" and "6.4.3" in t["id_prefix"]:
                    dast_f = [f for f in p_findings if (f.module or "").upper() == "DAST"]
                    if dast_f:
                        top_dast = dast_f[0]
                        status = "GAP_IDENTIFIED"
                        telemetry = f"DAST fuzzing detected vulnerability: '{top_dast.title}' on target endpoint."
                        remediation = top_dast.remediation or "Implement input boundary validation and HTTP security headers."

                ctrl = ComplianceControl(
                    id=c_id,
                    framework=t["framework"],
                    domain=t["domain"],
                    requirement=t["requirement"],
                    scanner_binding=t["scanner_binding"],
                    method=t["method"],
                    project_id=p.id,
                    project_name=p.name,
                    status=status,
                    evidence_telemetry=telemetry,
                    last_evaluated="15m ago",
                    remediation_action=remediation,
                )
                db.add(ctrl)
                added_count += 1

        if added_count > 0:
            await db.commit()
        return added_count


