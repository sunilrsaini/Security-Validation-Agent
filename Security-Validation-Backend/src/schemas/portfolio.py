from pydantic import BaseModel, Field, ConfigDict, model_validator
from typing import List, Optional, Dict, Any
from datetime import datetime

class LeadArchitect(BaseModel):
    name: str
    initials: str
    avatarColor: str

class ArmedEngines(BaseModel):
    sast: bool = False
    dast: bool = False
    sca: bool = False
    secrets: bool = False
    iac: bool = False

class VulnVector(BaseModel):
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0

class ProjectBase(BaseModel):
    name: str
    gitlab_url: str
    default_branch: str = "main"
    domain: Optional[str] = None
    project_type: str
    owner: str
    security_owner: str
    description: str = ""
    data_classification: str
    environment: str
    review_frequency: str
    approval_group: str
    criticality_tier: str # e.g. "tier-0", "tier-1", "tier-2"
    governance_tags: List[str] = Field(default_factory=list) # Dropdown values as in current design
    automated_validation_engines: Dict[str, Any] = Field(default_factory=dict) # Same as current design

class ProjectCreate(BaseModel):
    """
    Schema for creating a new project.
    Only client-supplied payload columns are expected here;
    backend-computed columns (risk_rating, scan_status, checklist_profile_id,
    findings counts, etc.) are initialized/updated by the backend.
    """
    id: Optional[str] = None
    name: str
    gitlab_url: str
    default_branch: str = "main"
    domain: Optional[str] = None
    project_type: str
    owner: str
    security_owner: str
    description: str = ""
    data_classification: str
    environment: str
    review_frequency: str
    approval_group: str
    criticality_tier: str
    governance_tags: List[str] = Field(default_factory=list)
    automated_validation_engines: Dict[str, Any] = Field(default_factory=dict)

    model_config = ConfigDict(populate_by_name=True, extra="allow")

    @model_validator(mode="before")
    @classmethod
    def resolve_aliases_and_defaults(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data

        # Resolve gitlab_url
        if not data.get("gitlab_url"):
            data["gitlab_url"] = (
                data.get("gitlabUrl")
                or data.get("repo_url")
                or data.get("repoUrl")
                or ""
            )

        # Resolve default_branch
        if not data.get("default_branch"):
            data["default_branch"] = data.get("defaultBranch") or "main"

        # Resolve project_type
        if not data.get("project_type"):
            data["project_type"] = data.get("projectType") or "web-app"

        # Resolve owner
        if not data.get("owner"):
            owner = data.get("architectName")
            if not owner and isinstance(data.get("leadArchitect"), dict):
                owner = data.get("leadArchitect", {}).get("name")
            data["owner"] = owner or "SecOps Owner"

        # Resolve security_owner
        if not data.get("security_owner"):
            data["security_owner"] = (
                data.get("securityOwner") or data.get("owner") or "Security Lead"
            )

        # Resolve description
        if data.get("description") is None:
            data["description"] = ""

        # Resolve data_classification
        if not data.get("data_classification"):
            data["data_classification"] = data.get("dataClassification") or "INTERNAL"

        # Resolve environment
        if not data.get("environment"):
            data["environment"] = "production"

        # Resolve review_frequency
        if not data.get("review_frequency"):
            data["review_frequency"] = data.get("reviewFrequency") or "monthly"

        # Resolve approval_group
        if not data.get("approval_group"):
            data["approval_group"] = data.get("approvalGroup") or "SecOps"

        # Resolve criticality_tier
        if not data.get("criticality_tier"):
            data["criticality_tier"] = (
                data.get("criticalityTier")
                or data.get("criticality")
                or data.get("Criticality Tier")
                or "tier-1"
            )

        # Resolve governance_tags
        if "governance_tags" not in data or data.get("governance_tags") is None:
            tags = (
                data.get("governanceTags")
                or data.get("tags")
                or data.get("Governance & Environment Scope Tags")
                or []
            )
            data["governance_tags"] = tags

        # Resolve automated_validation_engines
        if (
            "automated_validation_engines" not in data
            or data.get("automated_validation_engines") is None
        ):
            engines = (
                data.get("automatedValidationEngines")
                or data.get("armed_engines")
                or data.get("armedEngines")
                or data.get("Automated Validation Engines")
                or {}
            )
            if hasattr(engines, "model_dump"):
                engines = engines.model_dump()
            data["automated_validation_engines"] = engines

        return data

class ProjectUpdate(BaseModel):
    """
    Schema for updating an existing project.
    Can be used by user edits or backend scan processes.
    """
    name: Optional[str] = None
    gitlab_url: Optional[str] = None
    default_branch: Optional[str] = None
    project_type: Optional[str] = None
    owner: Optional[str] = None
    security_owner: Optional[str] = None
    description: Optional[str] = None
    data_classification: Optional[str] = None
    environment: Optional[str] = None
    review_frequency: Optional[str] = None
    approval_group: Optional[str] = None
    criticality_tier: Optional[str] = None
    governance_tags: Optional[List[str]] = None
    automated_validation_engines: Optional[Dict[str, Any]] = None

    # Backend-managed columns
    risk_rating: Optional[str] = None
    scan_status: Optional[str] = None
    checklist_profile_id: Optional[str] = None
    last_scan_at: Optional[datetime] = None
    next_scan_at: Optional[datetime] = None
    open_findings_count: Optional[int] = None
    critical_high_count: Optional[int] = None
    resolution_progress: Optional[int] = None
    risk_score: Optional[int] = None

    model_config = ConfigDict(populate_by_name=True, extra="ignore")

class ProjectResponse(BaseModel):
    """
    Full representation of a Project, including both client-supplied
    and backend-updated columns.
    """
    id: str
    name: str
    gitlab_url: str
    default_branch: str
    domain: Optional[str] = None
    project_type: str
    owner: str
    security_owner: str
    description: str
    data_classification: str

    # 9 Backend-managed columns
    risk_rating: str
    scan_status: str
    checklist_profile_id: str
    last_scan_at: Optional[datetime] = None
    next_scan_at: Optional[datetime] = None
    open_findings_count: int = 0
    critical_high_count: int = 0
    resolution_progress: int = 0
    risk_score: int = 0

    # Scope & Governance
    environment: str
    review_frequency: str
    approval_group: str
    criticality_tier: str
    governance_tags: List[str] = Field(default_factory=list)
    automated_validation_engines: Dict[str, Any] = Field(default_factory=dict)

    # Timestamps
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None

    # Optional compatibility accessors for older frontend consumers
    tags: Optional[List[str]] = None
    repo_url: Optional[str] = None
    leadArchitect: Optional[Dict[str, str]] = None
    lead_architect: Optional[str] = None
    healthState: Optional[str] = None
    complianceScore: Optional[float] = None
    latestScanRef: Optional[str] = None
    reportStatus: Optional[str] = None
    lastRun: Optional[Any] = None
    vulnVector: Optional[Dict[str, int]] = None
    automated_engines: Optional[Dict[str, bool]] = None

    model_config = ConfigDict(from_attributes=True, populate_by_name=True)

    @model_validator(mode="after")
    def populate_compatibility_fields(self) -> "ProjectResponse":
        if self.tags is None:
            self.tags = self.governance_tags
        if self.repo_url is None:
            self.repo_url = self.gitlab_url
        if self.lead_architect is None:
            self.lead_architect = self.owner
        if self.automated_engines is None:
            self.automated_engines = self.automated_validation_engines or {
                "sast": True, "dast": False, "sca": True, "secrets": True, "iac": False
            }
        if self.vulnVector is None:
            self.vulnVector = {
                "critical": self.critical_high_count // 2,
                "high": self.critical_high_count - (self.critical_high_count // 2),
                "medium": max(0, self.open_findings_count - self.critical_high_count),
                "low": 2 if self.open_findings_count > 0 else 0,
            }
        if self.leadArchitect is None:
            parts = (self.owner or "").split()
            initials = "".join(p[0].upper() for p in parts[:2]) if parts else "SE"
            self.leadArchitect = {
                "name": self.owner,
                "initials": initials,
                "avatarColor": (
                    "bg-primary/20 text-primary"
                    if self.criticality_tier == "tier-0"
                    else "bg-secondary/20 text-secondary"
                ),
            }
        if self.healthState is None:
            if self.critical_high_count > 0:
                self.healthState = "CRITICAL"
            elif self.open_findings_count > 0:
                self.healthState = "DEGRADED"
            else:
                self.healthState = "PASSED"
        if self.complianceScore is None:
            self.complianceScore = max(0.0, 100.0 - float(self.risk_score))
        if self.latestScanRef is None:
            self.latestScanRef = f"SCAN-{self.id[:8]}" if self.last_scan_at else None
        if self.reportStatus is None:
            self.reportStatus = (
                "Staged"
                if self.scan_status == "not_scanned"
                else self.scan_status.replace("_", " ").title()
            )
        if self.lastRun is None:
            self.lastRun = self.last_scan_at or self.created_at
        return self

# Aliases for backward compatibility
MonitoredProjectCreate = ProjectCreate
MonitoredProjectResponse = ProjectResponse
