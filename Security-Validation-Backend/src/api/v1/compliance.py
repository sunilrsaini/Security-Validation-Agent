from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from typing import List, Optional

from src.database import get_db

from src.models.compliance import Checklist
from src.schemas.compliance import (
    ComplianceModuleCreate, ComplianceModuleResponse,
    ChecklistCreate, ChecklistResponse,
    SecurityRuleCreate, SecurityRuleUpdate, SecurityRuleResponse,
    ComplianceControlResponse
)
from src.services.compliance_service import ComplianceService

router = APIRouter()

@router.post("/modules", response_model=ComplianceModuleResponse)
async def create_module(module_in: ComplianceModuleCreate, db: AsyncSession = Depends(get_db)):
    """Create a new compliance module/project type."""
    new_module = await ComplianceService.create_module(db, module_in)
    return ComplianceModuleResponse(
        id=new_module.id,
        name=new_module.name,
        description=new_module.description,
        tags=new_module.tags,
        checklists=[]
    )

@router.get("/modules", response_model=List[ComplianceModuleResponse])
async def list_modules(db: AsyncSession = Depends(get_db)):
    """List all compliance modules with their associated checklists."""
    modules = await ComplianceService.list_modules(db)
    
    response = []
    for m in modules:
        checklists_resp = []
        for c in m.checklists:
            checklists_resp.append(ChecklistResponse(**serialize_checklist(c)))
            
        response.append(ComplianceModuleResponse(
            id=m.id,
            name=m.name,
            description=m.description,
            tags=m.tags,
            checklists=checklists_resp
        ))
    return response

@router.get("/catalog/modules")
async def list_catalog_modules(db: AsyncSession = Depends(get_db)):
    """
    List security scanner engines and ruleset configurations from security_engines_config table.
    """
    from src.models.compliance import SecurityEngineConfig
    result = await db.execute(select(SecurityEngineConfig).order_by(SecurityEngineConfig.id.asc()))
    engines = result.scalars().all()
    if engines:
        return [
            {
                "id": e.id,
                "code": f"MOD-{e.name}",
                "name": e.display_title,
                "display_title": e.display_title,
                "scannerEngine": e.tool_engine,
                "tool_engine": e.tool_engine,
                "category": e.category,
                "description": e.description,
                "scan_methodology": e.scan_methodology,
                "evaluation_criteria": e.evaluation_criteria,
                "vulnerability_detection_vectors": e.vulnerability_detection_vectors,
                "live_web_threat_intel_strategy": e.live_web_threat_intel_strategy,
                "system_prompt": e.system_prompt,
                "user_prompt": e.user_prompt,
                "checklist_categories": e.checklist_categories,
                "default_enabled": e.default_enabled,
                "applicable_domains": e.applicable_domains,
                "isActive": True,
            }
            for e in engines
        ]
    return []

@router.get("/project-types")
async def list_project_types(domain: Optional[str] = None, db: AsyncSession = Depends(get_db)):
    """
    List standard project archetypes. Dynamically queries the master canonical project_catalog
    table (90 archetypes across 9 domains) and enriches with domain-to-agent mapping matrix.
    """
    from src.models.portfolio import ProjectCatalogItem, DomainAgentMapping, Project

    query = select(ProjectCatalogItem).order_by(ProjectCatalogItem.id.asc())
    if domain and domain != "ALL":
        query = query.where(ProjectCatalogItem.domain == domain)

    cat_res = await db.execute(query)
    cat_items = cat_res.scalars().all()

    if not cat_items:
        # Fallback to baseline default list if table has not been migrated
        return [
            {
                "id": "PRJTYP-MICRO",
                "code": "PRJTYP-MICRO",
                "name": "Cloud-Native Microservices",
                "domain": "DevOps & Cloud",
                "category": "Cloud Architecture",
                "riskTier": "Tier 1 - Mission Critical",
                "description": "High-throughput distributed microservices handling transactional ingress and payments",
                "requiredModuleIds": ["MOD-SAST", "MOD-DAST", "MOD-SCA", "MOD-SECRETS"],
                "techStackTags": ["Go", "Node.js", "Docker", "Kubernetes", "gRPC"],
                "baselineChecklistCount": 12,
                "activeProjectsCount": 8,
            },
            {
                "id": "PRJTYP-WEB",
                "code": "PRJTYP-WEB",
                "name": "Enterprise Web Applications",
                "domain": "Software Applications",
                "category": "Web Application",
                "riskTier": "Tier 2 - Business Impact",
                "description": "Customer-facing web portals and admin dashboards with external session auth",
                "requiredModuleIds": ["MOD-SAST", "MOD-DAST", "MOD-SCA"],
                "techStackTags": ["React", "TypeScript", "Python / FastAPI", "GraphQL"],
                "baselineChecklistCount": 9,
                "activeProjectsCount": 5,
            },
            {
                "id": "PRJTYP-FINTECH",
                "code": "PRJTYP-FINTECH",
                "name": "Payment & Cryptographic Hub",
                "domain": "Industry Solutions",
                "category": "FinTech",
                "riskTier": "Tier 1 - Mission Critical",
                "description": "PCI-DSS in-scope cardholder data enclaves and HSM tokenization vaults",
                "requiredModuleIds": ["MOD-SAST", "MOD-DAST", "MOD-SCA", "MOD-SECRETS", "MOD-DELTA"],
                "techStackTags": ["Java", "Spring Boot", "HSM", "PostgreSQL", "mTLS"],
                "baselineChecklistCount": 16,
                "activeProjectsCount": 3,
            },
            {
                "id": "PRJTYP-DATA",
                "code": "PRJTYP-DATA",
                "name": "BigData & AI Pipelines",
                "domain": "Data Engineering & Analytics",
                "category": "Data Engineering",
                "riskTier": "Tier 3 - Standard Support",
                "description": "Data analytics, ETL orchestrations, and machine learning inference pipelines",
                "requiredModuleIds": ["MOD-SAST", "MOD-SCA", "MOD-SECRETS"],
                "techStackTags": ["Python", "Spark", "Airflow", "Kafka"],
                "baselineChecklistCount": 7,
                "activeProjectsCount": 4,
            },
        ]

    # Load domain-to-agent mapping matrix
    map_res = await db.execute(select(DomainAgentMapping))
    domain_mappings = {m.domain: m for m in map_res.scalars().all()}

    # Load currently active projects to calculate live activeProjectsCount
    prj_res = await db.execute(select(Project.project_type))
    project_types_in_use = [p[0] for p in prj_res.all() if p[0]]

    # Map existing checklists to calculate baseline counts
    chk_res = await db.execute(select(Checklist.applicable_project_type_ids))
    all_chk_pids = [pid for row in chk_res.all() if row[0] for pid in row[0]]

    results = []
    for it in cat_items:
        mapping = domain_mappings.get(it.domain)
        mandatory = mapping.mandatory_agents if mapping else ["SAST", "SCA", "SECRETS"]
        cat_optional = (mapping.optional_by_category or {}).get(it.category, []) if mapping else []
        def_optional = mapping.default_optional if mapping else []

        # Derive armed agent modules
        all_agents = list(dict.fromkeys(mandatory + cat_optional + def_optional[:1]))
        req_modules = [f"MOD-{a.upper()}" for a in all_agents]

        # Classify Risk Tier
        dom_lower = it.domain.lower()
        cat_lower = it.category.lower()
        name_lower = it.name.lower()
        if any(k in dom_lower or k in cat_lower or k in name_lower for k in [
            "fintech", "payment", "bank", "hsm", "crypto", "health", "hippa", "cyber", "iam", "zero trust", "critical", "security"
        ]):
            tier = "Tier 1 - Mission Critical"
        elif any(k in dom_lower or k in cat_lower for k in [
            "ai & machine learning", "agentic", "cloud", "devops", "enterprise", "backend", "web"
        ]):
            tier = "Tier 2 - Business Impact"
        else:
            tier = "Tier 3 - Standard Support"

        # Curate Tech Stack Tags
        tags = [it.category]
        if "ai" in dom_lower or "ai" in cat_lower or "ml" in dom_lower:
            tags.extend(["Python", "PyTorch", "LLMOps"])
        elif "cloud" in dom_lower or "cloud" in cat_lower or "devops" in dom_lower:
            tags.extend(["Kubernetes", "Docker", "Terraform"])
        elif "mobile" in cat_lower:
            tags.extend(["Kotlin", "Swift", "iOS/Android"])
        elif "web" in cat_lower:
            tags.extend(["TypeScript", "React", "Node.js"])
        elif "data" in dom_lower or "stream" in cat_lower:
            tags.extend(["Spark", "Kafka", "PostgreSQL"])
        elif "fintech" in dom_lower or "crypto" in cat_lower:
            tags.extend(["mTLS", "HSM", "Java / Spring"])
        else:
            tags.extend(["Enterprise", "Cloud", "SecOps"])

        # Checklists bound count for this archetype
        pt_id = f"PRJTYP-{it.id}"
        bound_count = sum(1 for pid in all_chk_pids if pid in (pt_id, it.id, it.name))

        # Backward compatibility aliases for primary archetypes
        aliases = []
        if it.id == "10":
            aliases.append("PRJTYP-MICRO")
        elif it.id == "01":
            aliases.append("PRJTYP-WEB")
        elif "fintech" in cat_lower or it.id == "57":
            aliases.append("PRJTYP-FINTECH")

        for alias in aliases:
            bound_count += sum(1 for pid in all_chk_pids if pid == alias)

        # Active projects in this archetype
        active_count = sum(1 for p in project_types_in_use if p.lower() in (it.name.lower(), it.category.lower(), pt_id.lower()))

        results.append({
            "id": pt_id,
            "code": pt_id,
            "name": it.name,
            "domain": it.domain,
            "category": it.category,
            "riskTier": tier,
            "description": f"{it.category} architecture adhering to {it.standard_security_framework}.",
            "requiredModuleIds": req_modules,
            "techStackTags": list(dict.fromkeys(tags))[:4],
            "baselineChecklistCount": max(bound_count, len(req_modules) * 3),
            "activeProjectsCount": active_count,
            "standard_security_framework": it.standard_security_framework,
            "aliases": aliases,
        })

    return results


def serialize_checklist(c: Checklist) -> dict:
    created = c.created_at.strftime("%Y-%m-%d") if c.created_at else "2026-10-01"
    updated = c.updated_at.strftime("%Y-%m-%d") if c.updated_at else created
    return {
        "id": c.id,
        "code": c.code,
        "title": c.title,
        "agent_name": c.agent_name,
        "agentName": c.agent_name,
        "project_name": getattr(c, "project_name", None) or "All Projects",
        "projectName": getattr(c, "project_name", None) or "All Projects",
        "project_id": getattr(c, "project_id", None) or "",
        "projectId": getattr(c, "project_id", None) or "",
        "category": c.category,
        "module_id": c.module_id or "",
        "moduleId": c.module_id or "",
        "module_name": c.module_name or "",
        "moduleName": c.module_name or "",
        "severity": c.severity,
        "enforcement": c.enforcement,
        "compliance_framework": c.compliance_framework,
        "complianceFramework": c.compliance_framework,
        "standard_ref": c.standard_ref or "",
        "standardRef": c.standard_ref or "",
        "description": c.description or "",
        "purpose": c.purpose or "",
        "risk_addressed": c.risk_addressed or "",
        "riskAddressed": c.risk_addressed or "",
        "required_evidence": c.required_evidence or "",
        "requiredEvidence": c.required_evidence or "",
        "default_selected": bool(c.default_selected),
        "defaultSelected": bool(c.default_selected),
        "selected": bool(c.selected),
        "owner_policy_source": c.owner_policy_source or "",
        "ownerPolicySource": c.owner_policy_source or "",
        "status": c.status or "ACTIVE",
        "sla_days": float(c.sla_days or 1.0),
        "slaDays": float(c.sla_days or 1.0),
        "author": c.author or "Sentinel SecOps",
        "version": c.version or "v1.0.0",
        "applicable_scope": c.applicable_scope or "",
        "applicableScope": c.applicable_scope or "",
        "applicable_project_type_ids": c.applicable_project_type_ids or [],
        "applicableProjectTypeIds": c.applicable_project_type_ids or [],
        "controls": c.controls or [],
        "items": c.items or c.controls or [],
        "created_at": created,
        "createdAt": created,
        "updated_at": updated,
        "updatedAt": updated,
    }

@router.get("/checklists")
async def list_checklists(
    agent_name: Optional[str] = Query(None, description="Filter checklists by agent name (sast_agent, sca_agent, dast_agent, secrets_agent, iac_agent, delta_gate_agent)"),
    module_id: Optional[str] = Query(None, description="Filter checklists by module ID (e.g. MOD-SAST, MOD-SCA)"),
    project_name: Optional[str] = Query(None, description="Filter checklists by project name"),
    db: AsyncSession = Depends(get_db)
):
    """List security checklists stored in the database, with optional agent_name, module_id, or project_name filter."""
    checklists = await ComplianceService.list_checklists(db, agent_name=agent_name, module_id=module_id, project_name=project_name)
    return [serialize_checklist(c) for c in checklists]

@router.get("/checklists/{checklist_id}")
async def get_checklist(checklist_id: str, db: AsyncSession = Depends(get_db)):
    """Get single checklist by ID or code."""
    checklist = await ComplianceService.get_checklist_by_id(db, checklist_id)
    if not checklist:
        raise HTTPException(status_code=404, detail=f"Checklist '{checklist_id}' not found.")
    return serialize_checklist(checklist)

@router.post("/checklists")
async def create_checklist(checklist_in: ChecklistCreate, db: AsyncSession = Depends(get_db)):
    """Add a security checklist to the database."""
    existing = await ComplianceService.get_checklist_by_id(db, checklist_in.code)
    if existing:
        raise HTTPException(status_code=400, detail=f"Checklist with code '{checklist_in.code}' already exists.")
    new_checklist = await ComplianceService.create_checklist(db, checklist_in)
    return serialize_checklist(new_checklist)

@router.delete("/checklists/{checklist_id}")
async def delete_checklist(checklist_id: str, db: AsyncSession = Depends(get_db)):
    """Delete a security checklist."""
    success = await ComplianceService.delete_checklist(db, checklist_id)
    if not success:
        raise HTTPException(status_code=404, detail=f"Checklist '{checklist_id}' not found.")
    return {"status": "deleted", "id": checklist_id}


# --- Security Rules Endpoints ---
@router.get("/rules", response_model=List[SecurityRuleResponse])
async def list_security_rules(
    module_type: Optional[str] = Query(None, description="Filter rules by blade type: SAST, SCA, DAST, SECRETS, IAC"),
    db: AsyncSession = Depends(get_db)
):
    """List security scanning rules stored in the database."""
    return await ComplianceService.list_rules(db, module_type=module_type)

@router.post("/rules", response_model=SecurityRuleResponse)
async def create_security_rule(
    rule_in: SecurityRuleCreate,
    db: AsyncSession = Depends(get_db)
):
    """Create a new custom security rule in the database."""
    existing = await ComplianceService.get_rule_by_id(db, rule_in.rule_id)
    if existing:
        raise HTTPException(status_code=400, detail=f"Rule with id '{rule_in.rule_id}' already exists.")
    return await ComplianceService.create_rule(db, rule_in)

@router.get("/rules/{rule_id}", response_model=SecurityRuleResponse)
async def get_security_rule(
    rule_id: str,
    db: AsyncSession = Depends(get_db)
):
    """Get a security rule by rule_id from the database."""
    rule = await ComplianceService.get_rule_by_id(db, rule_id)
    if not rule:
        raise HTTPException(status_code=404, detail=f"Rule '{rule_id}' not found.")
    return rule

@router.put("/rules/{rule_id}", response_model=SecurityRuleResponse)
async def update_security_rule(
    rule_id: str,
    rule_update: SecurityRuleUpdate,
    db: AsyncSession = Depends(get_db)
):
    """Update a security rule in the database."""
    updated = await ComplianceService.update_rule(db, rule_id, rule_update)
    if not updated:
        raise HTTPException(status_code=404, detail=f"Rule '{rule_id}' not found.")
    return updated

@router.delete("/rules/{rule_id}")
async def delete_security_rule(
    rule_id: str,
    db: AsyncSession = Depends(get_db)
):
    """Delete a security rule from the database."""
    deleted = await ComplianceService.delete_rule(db, rule_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Rule '{rule_id}' not found.")
    return {"status": "success", "message": f"Rule '{rule_id}' deleted successfully."}


# --- Regulatory Compliance Controls Endpoints ---
@router.get("/controls", response_model=List[ComplianceControlResponse])
async def list_compliance_controls(
    project_id: Optional[str] = Query(None, description="Filter controls by project ID"),
    framework: Optional[str] = Query(None, description="Filter controls by framework"),
    status: Optional[str] = Query(None, description="Filter controls by status"),
    db: AsyncSession = Depends(get_db)
):
    """List regulatory compliance controls stored in PostgreSQL."""
    controls = await ComplianceService.list_compliance_controls(db, project_id=project_id, framework=framework, status=status)
    return [
        ComplianceControlResponse(
            id=c.id,
            framework=c.framework,
            domain=c.domain,
            requirement=c.requirement,
            scanner_binding=c.scanner_binding,
            scannerBinding=c.scanner_binding,
            method=c.method,
            project_id=c.project_id,
            projectId=c.project_id,
            project_name=c.project_name,
            projectName=c.project_name,
            status=c.status,
            evidence_telemetry=c.evidence_telemetry,
            evidenceTelemetry=c.evidence_telemetry,
            last_evaluated=c.last_evaluated,
            lastEvaluated=c.last_evaluated,
            remediation_action=c.remediation_action,
            remediationAction=c.remediation_action,
        )
        for c in controls
    ]

@router.put("/controls/{control_id}", response_model=ComplianceControlResponse)
async def update_compliance_control(
    control_id: str,
    update_data: dict,
    db: AsyncSession = Depends(get_db)
):
    """Update a regulatory compliance control in PostgreSQL."""
    ctrl = await ComplianceService.update_compliance_control(db, control_id, update_data)
    if not ctrl:
        raise HTTPException(status_code=404, detail=f"Compliance control '{control_id}' not found.")
    return ComplianceControlResponse(
        id=ctrl.id,
        framework=ctrl.framework,
        domain=ctrl.domain,
        requirement=ctrl.requirement,
        scanner_binding=ctrl.scanner_binding,
        scannerBinding=ctrl.scanner_binding,
        method=ctrl.method,
        project_id=ctrl.project_id,
        projectId=ctrl.project_id,
        project_name=ctrl.project_name,
        projectName=ctrl.project_name,
        status=ctrl.status,
        evidence_telemetry=ctrl.evidence_telemetry,
        evidenceTelemetry=ctrl.evidence_telemetry,
        last_evaluated=ctrl.last_evaluated,
        lastEvaluated=ctrl.last_evaluated,
        remediation_action=ctrl.remediation_action,
        remediationAction=ctrl.remediation_action,
    )

@router.post("/controls/sync")
async def sync_compliance_controls(
    db: AsyncSession = Depends(get_db)
):
    """
    Forces dynamic re-synchronization of compliance controls based on each project's
    actual armed validation engines (SAST, DAST, SCA, SECRETS, IAC) and tier.
    """
    added = await ComplianceService.seed_initial_compliance_controls(db, force_reseed=True)
    return {"status": "success", "controls_seeded": added}


