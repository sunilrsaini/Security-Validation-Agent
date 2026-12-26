from sqlalchemy import Column, String, Integer, Boolean, DateTime, JSON, func
from src.database import Base
import uuid

def generate_uuid():
    return f"PRJ-{uuid.uuid4().hex[:8].upper()}"

class Project(Base):
    """
    SQLAlchemy Model representing the Project entity in Sentinel Security.
    """
    __tablename__ = "projects"

    # Core identification & VCS payload fields
    id = Column(String, primary_key=True, default=generate_uuid)
    name = Column(String, nullable=False, index=True)
    gitlab_url = Column(String, nullable=False)
    default_branch = Column(String, nullable=False, default="main")
    domain = Column(String, nullable=True, index=True) # Domain from Project Catalog
    project_type = Column(String, nullable=False)
    owner = Column(String, nullable=False)
    security_owner = Column(String, nullable=False)
    description = Column(String, nullable=False, default="")
    data_classification = Column(String, nullable=False)

    # 9 Backend-managed / updated columns (updated by backend process)
    risk_rating = Column(String, nullable=False, default="LOW")
    scan_status = Column(String, nullable=False, default="not_scanned")
    checklist_profile_id = Column(String, nullable=False, default="CHK-PROFILE-DEFAULT")
    last_scan_at = Column(DateTime(timezone=True), nullable=True)
    next_scan_at = Column(DateTime(timezone=True), nullable=True)
    open_findings_count = Column(Integer, nullable=False, default=0)
    critical_high_count = Column(Integer, nullable=False, default=0)
    resolution_progress = Column(Integer, nullable=False, default=0)
    risk_score = Column(Integer, nullable=False, default=0)

    # Governance, Scope & Configuration payload fields
    environment = Column(String, nullable=False)
    review_frequency = Column(String, nullable=False)
    approval_group = Column(String, nullable=False)
    criticality_tier = Column(String, nullable=False) # Criticality Tier
    governance_tags = Column(JSON, nullable=False, default=list) # Governance & Environment Scope Tags
    automated_validation_engines = Column(JSON, nullable=False, default=dict) # Automated Validation Engines

    # Timestamps
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())

    # --- Backward compatibility accessors for existing dashboard consumers ---
    @property
    def tags(self):
        return self.governance_tags or []

    @property
    def repo_url(self):
        return self.gitlab_url

    @property
    def armed_engines(self):
        return self.automated_validation_engines or {}

    @property
    def lead_architect_name(self):
        return self.owner

    @property
    def lead_architect_initials(self):
        parts = (self.owner or "").split()
        return "".join(p[0].upper() for p in parts[:2]) if parts else "SE"

    @property
    def lead_architect_avatar(self):
        if self.criticality_tier == "tier-0":
            return "bg-primary/20 text-primary"
        elif self.criticality_tier == "tier-1":
            return "bg-secondary/20 text-secondary"
        return "bg-surface-container-high text-on-surface"

    @property
    def health_state(self):
        if self.scan_status == "BLOCKED_PROHIBITED_STACK":
            return "CRITICAL"
        if self.critical_high_count > 0:
            return "CRITICAL"
        if self.open_findings_count > 0:
            return "DEGRADED"
        return "PASSED"

    @property
    def compliance_score(self):
        if self.scan_status == "BLOCKED_PROHIBITED_STACK":
            return 0.0
        return max(0.0, 100.0 - float(self.risk_score))

    @property
    def latest_scan_ref(self):
        return f"SCAN-{self.id[:8]}" if self.last_scan_at else None

    @property
    def report_status(self):
        if self.scan_status == "BLOCKED_PROHIBITED_STACK":
            return "Blocked (PHP Prohibited)"
        if self.scan_status == "not_scanned":
            return "Staged"
        return self.scan_status.replace("_", " ").title()

    @property
    def last_run(self):
        return self.last_scan_at or self.created_at


class ProjectCatalogItem(Base):
    """
    SQLAlchemy Model representing the canonical 90 Project Catalog & Domain reference standards.
    """
    __tablename__ = "project_catalog"

    id = Column(String, primary_key=True)  # e.g., "01", "11", "57"
    name = Column(String, nullable=False, unique=True, index=True)
    domain = Column(String, nullable=False, index=True)
    category = Column(String, nullable=False)
    standard_security_framework = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())


class DomainAgentMapping(Base):
    """
    SQLAlchemy Model representing the Enterprise Domain and Project Category
    to Security Agent Mapping Matrix.
    Persists mandatory, optional, and default security worker blades per domain and category.
    """
    __tablename__ = "domain_agent_mappings"

    id = Column(String, primary_key=True, default=generate_uuid)
    domain = Column(String, nullable=False, unique=True, index=True)
    mandatory_agents = Column(JSON, nullable=False, default=list) # e.g. ["SAST", "SCA", "SECRETS"]
    optional_by_category = Column(JSON, nullable=False, default=dict) # e.g. {"Web Application": ["DAST", "API_CONTRACT"]}
    default_optional = Column(JSON, nullable=False, default=list) # e.g. ["DAST", "API_CONTRACT"]
    description = Column(String, nullable=True)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at = Column(DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now())


