from pydantic import BaseModel
from typing import List, Optional, Any, Dict
from datetime import datetime

class ChecklistControlItem(BaseModel):
    id: str
    title: str
    method: str = "AUTOMATED" # AUTOMATED, HYBRID, MANUAL
    ruleBinding: Optional[str] = None
    passCriteria: Optional[str] = None
    remediationGuidance: Optional[str] = None

class ChecklistBase(BaseModel):
    code: str
    title: str
    agent_name: str # sast_agent, sca_agent, dast_agent, secrets_agent, iac_agent, delta_gate_agent
    project_name: Optional[str] = "All Projects"
    project_id: Optional[str] = None
    category: str
    module_id: Optional[str] = None
    module_name: Optional[str] = None
    severity: str = "HIGH"
    enforcement: str = "BLOCKING"
    compliance_framework: str = "OWASP Top 10:2025"
    standard_ref: Optional[str] = None
    description: Optional[str] = None
    purpose: Optional[str] = None
    risk_addressed: Optional[str] = None
    required_evidence: Optional[str] = None
    default_selected: bool = True
    selected: bool = True
    owner_policy_source: Optional[str] = None
    status: str = "ACTIVE"
    sla_days: float = 1.0
    author: str = "Sentinel SecOps"
    version: str = "v1.0.0"
    applicable_scope: Optional[str] = None
    applicable_project_type_ids: List[str] = []
    controls: List[Dict[str, Any]] = []
    items: List[Dict[str, Any]] = []

class ChecklistCreate(ChecklistBase):
    pass

class ChecklistResponse(ChecklistBase):
    id: str
    # Frontend camelCase convenience aliases
    agentName: Optional[str] = None
    projectName: Optional[str] = None
    projectId: Optional[str] = None
    moduleId: Optional[str] = None
    moduleName: Optional[str] = None
    complianceFramework: Optional[str] = None
    standardRef: Optional[str] = None
    riskAddressed: Optional[str] = None
    requiredEvidence: Optional[str] = None
    defaultSelected: Optional[bool] = None
    ownerPolicySource: Optional[str] = None
    slaDays: Optional[float] = None
    applicableScope: Optional[str] = None
    applicableProjectTypeIds: Optional[List[str]] = None
    createdAt: Optional[str] = None
    updatedAt: Optional[str] = None

    class Config:
        from_attributes = True


class ComplianceModuleBase(BaseModel):
    name: str
    description: Optional[str] = None
    tags: List[str] = []

class ComplianceModuleCreate(ComplianceModuleBase):
    pass

class ComplianceModuleResponse(ComplianceModuleBase):
    id: str
    checklists: List[ChecklistResponse] = []

    class Config:
        from_attributes = True

class SecurityRuleBase(BaseModel):
    rule_id: str
    module_type: str # SAST, SCA, DAST, SECRETS, IAC
    title: str
    description: str
    severity: str = "MEDIUM"
    cvss: float = 5.0
    cve: Optional[str] = None
    cwe: Optional[str] = None
    patterns: List[str] = []
    remediation_guidance: Optional[str] = None
    is_active: bool = True

class SecurityRuleCreate(SecurityRuleBase):
    pass

class SecurityRuleUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None
    cvss: Optional[float] = None
    cve: Optional[str] = None
    cwe: Optional[str] = None
    patterns: Optional[List[str]] = None
    remediation_guidance: Optional[str] = None
    is_active: Optional[bool] = None

class SecurityRuleResponse(SecurityRuleBase):
    id: str
    created_at: Optional[datetime] = None

    class Config:
        from_attributes = True


class ComplianceControlBase(BaseModel):
    id: str
    framework: str
    domain: str
    requirement: str
    scanner_binding: Optional[str] = None
    scannerBinding: Optional[str] = None
    method: str = "AUTOMATED"
    project_id: str
    projectId: Optional[str] = None
    project_name: str
    projectName: Optional[str] = None
    status: str = "COMPLIANT"
    evidence_telemetry: Optional[str] = None
    evidenceTelemetry: Optional[str] = None
    last_evaluated: str = "Just now"
    lastEvaluated: Optional[str] = None
    remediation_action: Optional[str] = None
    remediationAction: Optional[str] = None

class ComplianceControlCreate(ComplianceControlBase):
    pass

class ComplianceControlResponse(ComplianceControlBase):
    class Config:
        from_attributes = True

