from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime

class SourceContextSchema(BaseModel):
    branch: str
    commit: str = "HEAD"
    initiator: str = "SecOps Lead"
    pipeline: Optional[str] = None
    repo_url: Optional[str] = None

class FindingsBreakdownSchema(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0

class ValidationScanRequest(BaseModel):
    project_id: str = Field(..., description="Target Project Identifier (e.g. PRJ-MATC-87)")
    project_name: Optional[str] = Field(None, description="Project Display Name")
    repo_url: Optional[str] = Field(None, description="Target GitLab / Git repository URL")
    gitlab_url: Optional[str] = Field(None, description="Alias for repo_url")
    branch: str = Field(default="main", description="Target branch name")
    commit: Optional[str] = Field(None, description="Target commit hash or CAE tag")
    profile: Optional[str] = Field(default="Standard AST Gate", description="Scan Profile")
    engines: Optional[List[str]] = Field(default_factory=lambda: ["SAST", "DAST", "SCA", "SECRETS", "IAC"])
    selected_agents: Optional[List[str]] = Field(None, description="Alias for engines")
    compliance_frameworks: Optional[List[str]] = Field(default_factory=lambda: ["PCI-DSS v4.0", "SOC 2 Type II", "OWASP Top 10:2025"])
    compliance_suite: Optional[List[str]] = Field(None, description="Alias for compliance_frameworks")
    gate_threshold: float = Field(default=7.0, description="Automated Decision Gate CVSS threshold")
    audit_mode: str = Field(default="standard", description="standard or deep")
    token: Optional[str] = Field(None, description="Optional private access token")
    auto_create_jira: bool = Field(default=True, description="Auto-create Jira Security Ticket on failure")

class ScanResponse(BaseModel):
    id: str
    projectId: str
    projectName: str
    reportId: str
    profile: str
    isNightly: bool = False
    isLatest: bool = True
    status: str = "Completed"
    progress: int = 100
    startedTime: str
    duration: str
    sourceContext: Dict[str, Any]
    engines: List[str]
    findingsBreakdown: Dict[str, int]
    pciScore: str
    decision: str = "PASS"
    complianceScore: float = 96.0
    gateThreshold: float = 7.0
    finalReport: Optional[Dict[str, Any]] = None
    errorReason: Optional[str] = None
    createdAt: Optional[str] = None

    # Snake_case aliases for backend consistency
    project_id: Optional[str] = None
    project_name: Optional[str] = None
    report_id: Optional[str] = None
    started_time: Optional[str] = None
    source_context: Optional[Dict[str, Any]] = None
    findings_breakdown: Optional[Dict[str, int]] = None
    pci_score: Optional[str] = None
    compliance_score: Optional[float] = None
    gate_threshold: Optional[float] = None
    final_report: Optional[Dict[str, Any]] = None

    class Config:
        from_attributes = True

class FindingResponse(BaseModel):
    id: str
    scan_id: Optional[str] = None
    project_id: Optional[str] = None
    project_name: Optional[str] = None
    rule_id: str
    severity: str
    cvss: float
    cve: Optional[str] = None
    cwe: Optional[str] = None
    title: str
    description: str
    module: Optional[str] = None
    file_path: str
    line_number: Optional[int] = None
    code_snippet: Optional[str] = None
    remediation: Optional[str] = None
    agent_source: str
    status: str
    checklist_id: Optional[str] = None
    is_new_discovery: bool = False
    created_at: Optional[str] = None

    class Config:
        from_attributes = True
